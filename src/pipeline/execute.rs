use super::contract::{validate_input, validate_output};
use super::{Context, Effects, Event, Kind, Node, Output, Pipeline, Progress, Run, Runner};
use crate::error::{Error, Result};
use serde_json::Value;
use std::time::{Duration, Instant};

impl Pipeline {
    pub(super) fn current<'a>(&'a self, run: &Run) -> Result<&'a Node> {
        let id = run
            .current
            .as_ref()
            .ok_or_else(|| Error::Internal("Pipeline has no current node".into()))?;
        self.nodes
            .get(id)
            .ok_or_else(|| Error::Internal(format!("Pipeline node not found: {id}")))
    }

    /// 两种执行入口共用校验、计数、超时和错误分类，只有副作用的提交方式不同。
    pub(super) async fn invoke<R: Runner>(
        &self,
        run: &mut Run,
        node: &Node,
        runner: &R,
    ) -> Result<Event> {
        if !runner.supports(node) {
            return Err(Error::Unsupported(node.id.clone()));
        }
        let id = &node.id;
        let payload = run.payloads.get(id);
        if matches!(node.kind, Kind::Verify(_)) {
            validate_input(&node.input, payload.unwrap_or(&Value::Null))?;
        }
        let context: Context =
            run.context
                .view(id, payload, self.evidence(run, id), &run.sensitive);
        let attempts = run.attempts.entry(id.clone()).or_default();
        *attempts = attempts.saturating_add(1);
        let can_retry = *attempts <= node.retries;
        let started = Instant::now();
        let output = match runner.run(node, &context).await {
            Err(error) if retryable(&error) => Output::Fail {
                reason: error.to_string(),
                retry: true,
            },
            Err(error) => return Err(error),
            Ok(_)
                if node
                    .timeout
                    .is_some_and(|limit| started.elapsed() > Duration::from_secs(limit)) =>
            {
                Output::Fail {
                    reason: "Pipeline node timeout".into(),
                    retry: true,
                }
            }
            Ok(value) => value,
        };
        // 手动 execute 允许 Runner 收集输入，但输入节点不能签发身份或指定路由。
        if matches!(node.kind, Kind::Input)
            && let Output::Pass {
                data,
                routes,
                identity,
                at,
            } = output
        {
            if !routes.is_empty() || identity.is_some() {
                return Err(Error::AuthFailed(
                    "Pipeline input cannot provide routes or identity".into(),
                ));
            }
            return Ok(Event::Input {
                node: id.clone(),
                data,
                at,
            });
        }
        validate_output(node, &output)?;
        Ok(match output {
            Output::Pass {
                routes,
                data,
                identity,
                at,
            } => Event::Pass {
                node: id.clone(),
                routes,
                data,
                identity,
                at,
            },
            Output::Fail { reason, retry } => Event::Fail {
                node: id.clone(),
                reason,
                retry: retry && can_retry,
            },
        })
    }

    /// 执行一个节点。单次副作用在当前 Run 内复用。
    pub async fn execute<R: Runner>(&self, run: &mut Run, runner: &R) -> Result<Progress> {
        if let Some(progress) = self.stopped(run)? {
            return Ok(progress);
        }
        let node = self.current(run)?;
        if let Some(key) = node.effect_key()
            && let Some(effect) = run.effects.get(key).cloned()
        {
            return self.replay(run, node, effect);
        }
        let event = self.invoke(run, node, runner).await?;
        self.apply(run, event)
    }

    /// 开始前已取消或超过截止时间时返回 Retry。已提交的结果始终如实返回。
    /// 运行中的 Future 由调用方的运行时负责中断。
    pub async fn execute_until<R: Runner, C: Fn() -> bool + Send + Sync>(
        &self,
        run: &mut Run,
        runner: &R,
        deadline: Instant,
        cancelled: &C,
    ) -> Result<Progress> {
        if let Some(progress) = self.stopped(run)? {
            return Ok(progress);
        }
        let node = self.current(run)?;
        if cancelled() || Instant::now() >= deadline {
            return Ok(Progress::Retry {
                node: node.id.clone(),
                reason: "Pipeline execution boundary reached".into(),
            });
        }
        self.execute(run, runner).await
    }

    async fn drive(
        &self,
        run: &mut Run,
        mut step: impl AsyncFnMut(&mut Run) -> Result<Progress>,
    ) -> Result<Progress> {
        loop {
            if let Some(progress) = self.stopped(run)? {
                return Ok(progress);
            }
            if run.current.is_none() {
                return self.advance(run);
            }
            let node = self.current(run)?;
            if matches!(node.kind, Kind::Input)
                || (matches!(node.kind, Kind::Verify(_)) && !run.submitted.contains(&node.id))
            {
                return Ok(self.need(&node.id));
            }
            let progress = step(run).await?;
            if !matches!(progress, Progress::Need { .. }) {
                return Ok(progress);
            }
        }
    }

    /// 自动推进到需要输入、重试、拒绝或完成。
    pub async fn run<R: Runner>(&self, run: &mut Run, runner: &R) -> Result<Progress> {
        self.drive(run, async |state| self.execute(state, runner).await)
            .await
    }

    /// 通过调用方的 Effects 存储协调单次副作用。
    pub async fn run_with<R: Runner, E: Effects>(
        &self,
        run: &mut Run,
        runner: &R,
        effects: &E,
    ) -> Result<Progress> {
        self.drive(run, async |state| {
            self.execute_with(state, runner, effects).await
        })
        .await
    }
}
fn retryable(error: &Error) -> bool {
    matches!(
        error,
        Error::StoreError(_)
            | Error::Transient(_)
            | Error::LdapError(_)
            | Error::EmailFailed(_)
            | Error::SmsFailed(_)
            | Error::SyncError(_)
    )
}
