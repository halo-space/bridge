use super::contract::{project, validate_output};
use super::{Context, Effects, Event, Kind, Node, Output, Pipeline, Progress, Reason, Run, Runner};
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
        run: &Run,
        node: &Node,
        runner: &R,
        payload: Option<Value>,
    ) -> Result<Output> {
        let id = &node.id;
        let mut context: Context =
            run.context
                .view(id, payload, self.evidence(run, id), &run.sensitive);
        // 由引擎标记拒绝后的副作用，不能由用户输入伪造。
        context.meta.remove("pipeline.denied");
        if run.pending_denial.is_some() {
            context
                .meta
                .insert("pipeline.denied".into(), Value::Bool(true));
        }
        let attempts = run.attempts.get(id).copied().unwrap_or_default();
        let can_retry = attempts < node.retries;
        let started = Instant::now();
        let mut output = match runner.run(node, &context).await {
            Err(error) if retryable(&error) && can_retry => Output::Fail {
                reason: Reason::Unavailable,
                retry: true,
            },
            Err(error) => return Err(error),
            // 锁定、限流和全局拒绝的含义由策略决定，不能被超时或重试额度覆盖。
            Ok(Output::Fail { reason, .. })
                if matches!(reason, Reason::Limited { .. } | Reason::Locked { .. }) =>
            {
                let retry = matches!(reason, Reason::Limited { .. });
                return Ok(Output::Fail { reason, retry });
            }
            Ok(denial @ Output::Deny { .. }) => denial,
            // 发送、审计等外部操作已明确成功。超时不能撤销结果，更不能重复执行。
            Ok(pass @ Output::Pass { .. }) if matches!(node.kind, Kind::Effect(_)) => pass,
            Ok(_)
                if node
                    .timeout
                    .is_some_and(|limit| started.elapsed() > Duration::from_secs(limit)) =>
            {
                Output::Fail {
                    reason: Reason::Timeout,
                    retry: true,
                }
            }
            Ok(value) => value,
        };
        if let Output::Fail { retry, .. } = &mut output {
            *retry &= can_retry;
        }
        if !matches!(node.kind, Kind::Input) {
            validate_output(node, &output)?;
        }
        Ok(output)
    }

    pub(super) fn commit(&self, run: &mut Run, node: &Node, output: Output) -> Result<Progress> {
        let id = node.id.clone();
        let event = match output {
            Output::Deny {
                reason,
                route,
                data,
                at,
            } => {
                if !matches!(node.kind, Kind::Check(_)) {
                    return Err(Error::Internal(
                        "Only check nodes may deny the entire pipeline".into(),
                    ));
                }
                return self.reject(run, node, reason, route, data, at);
            }
            Output::Pass {
                data,
                routes,
                identity,
                at,
            } if matches!(node.kind, Kind::Input) => {
                if !routes.is_empty() || identity.is_some() {
                    return Err(Error::AuthFailed(
                        "Pipeline input cannot provide routes or identity".into(),
                    ));
                }
                Event::Input { node: id, data, at }
            }
            Output::Pass {
                routes,
                data,
                identity,
                at,
            } => Event::Pass {
                node: id,
                routes,
                data,
                identity,
                at,
            },
            Output::Fail { reason, retry } => Event::Fail {
                node: id,
                reason,
                retry,
            },
        };
        self.apply(run, event)
    }

    /// 执行一个节点。单次副作用在当前 Run 内复用。
    pub async fn execute<R: Runner>(&self, run: &mut Run, runner: &R) -> Result<Progress> {
        if let Some(progress) = self.stopped(run)? {
            return Ok(progress);
        }
        let node = self.current(run)?;
        runner.validate(node)?;
        let payload = project(node, run.payloads.get(&node.id))?;
        if let Some(key) = node.effect_key()
            && let Some(effect) = run.effects.get(key).cloned()
        {
            return self.replay(run, node, effect);
        }
        let output = self.invoke(run, node, runner, payload).await?;
        self.commit(run, node, output)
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
                reason: Reason::Interrupted,
            });
        }
        self.execute(run, runner).await
    }

    // 同步判断是否需要暂停，让两种执行入口直接等待具体的 Send Future。
    fn pause(&self, run: &mut Run) -> Result<Option<Progress>> {
        if let Some(progress) = self.stopped(run)? {
            return Ok(Some(progress));
        }
        if run.current.is_none() {
            return self.advance(run).map(Some);
        }
        let node = self.current(run)?;
        if matches!(node.kind, Kind::Input)
            || (matches!(node.kind, Kind::Verify(_)) && !run.submitted.contains(&node.id))
        {
            return Ok(Some(self.request(run, node)));
        }
        Ok(None)
    }

    /// 自动推进到需要输入、重试、拒绝或完成。
    pub async fn run<R: Runner>(&self, run: &mut Run, runner: &R) -> Result<Progress> {
        loop {
            if let Some(progress) = self.pause(run)? {
                return Ok(progress);
            }
            let progress = self.execute(run, runner).await?;
            if !matches!(progress, Progress::Need { .. }) {
                return Ok(progress);
            }
        }
    }

    /// 通过调用方的 Effects 存储协调单次副作用。
    pub async fn run_with<R: Runner, E: Effects>(
        &self,
        run: &mut Run,
        runner: &R,
        effects: &E,
    ) -> Result<Progress> {
        loop {
            if let Some(progress) = self.pause(run)? {
                return Ok(progress);
            }
            let progress = self.execute_with(run, runner, effects).await?;
            if !matches!(progress, Progress::Need { .. }) {
                return Ok(progress);
            }
        }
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
