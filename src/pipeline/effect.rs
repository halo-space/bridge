use super::run::clean;
use super::*;
use crate::error::{Error, Result};

impl Node {
    pub(super) fn effect_key(&self) -> Option<&str> {
        (matches!(self.kind, Kind::Effect(_)) && (self.once || self.idempotency.is_some()))
            .then(|| self.idempotency.as_deref().unwrap_or(&self.id))
    }
}

impl Pipeline {
    pub(super) fn replay(&self, run: &mut Run, node: &Node, effect: Effect) -> Result<Progress> {
        run.protect(&node.output, &effect.data);
        let data = clean(effect.data, &run.sensitive);
        self.apply(
            run,
            Event::Pass {
                node: node.id.clone(),
                routes: effect.routes,
                data,
                identity: effect.identity,
                at: effect.at,
            },
        )
    }

    /// 仅对配置为单次执行的 Effect 使用外部租约。先在副本上验证全部状态变化，
    /// 再保存与本地缓存完全相同的脱敏结果，最后提交这份副本。
    pub async fn execute_with<R: Runner, E: Effects>(
        &self,
        run: &mut Run,
        runner: &R,
        effects: &E,
    ) -> Result<Progress> {
        if let Some(progress) = self.stopped(run)? {
            return Ok(progress);
        }
        let node = self.current(run)?;
        let Some(local) = node.effect_key() else {
            return self.execute(run, runner).await;
        };
        runner.validate(node)?;
        // 输入缺失时不申请外部租约，也不重放其他执行的结果。
        let payload = super::contract::project(node, run.payloads.get(&node.id))?;
        let key = effects.key(&run.run_id, local);
        if key.trim().is_empty() {
            return Err(Error::Internal("Empty effect key".into()));
        }
        let lease = match effects.begin(&key, node.timeout.unwrap_or(60)).await? {
            Claim::Done(effect) => return self.replay(run, node, effect),
            Claim::Busy => {
                return Ok(Progress::Retry {
                    node: node.id.clone(),
                    reason: Reason::Busy,
                });
            }
            Claim::New { lease } => lease,
        };
        let event = match self.invoke(run, node, runner, payload).await {
            Ok(event @ Output::Pass { .. }) => event,
            result => {
                effects.cancel(&key, &lease).await?;
                return self.commit(run, node, result?);
            }
        };
        let mut next = run.clone();
        let progress = match self.commit(&mut next, node, event) {
            // 拒绝前的审计已完成，仍须提交它自己的幂等结果。
            Ok(progress)
                if !matches!(progress, Progress::Deny { .. })
                    || (run.pending_denial.is_some()
                        && next.completed.contains(&node.id)
                        && next.effects.contains_key(local)) =>
            {
                progress
            }
            result => {
                effects.cancel(&key, &lease).await?;
                let progress = result?;
                *run = next;
                return Ok(progress);
            }
        };
        let Some(effect) = next.effects.get(local) else {
            effects.cancel(&key, &lease).await?;
            return Err(Error::Internal("Missing effect result".into()));
        };
        if let Err(error) = effects.complete(&key, &lease, effect.clone()).await {
            effects.cancel(&key, &lease).await?;
            return Err(error);
        }
        *run = next;
        Ok(progress)
    }
}
