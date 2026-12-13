use crate::error::{Error, Result};
use serde_json::Value;
use std::time::{Duration, Instant};

use super::*;
use crate::types::Identity;

fn pass(node: &str, routes: &[&str]) -> Event {
    Event::Pass {
        node: node.into(),
        routes: routes.iter().map(|route| (*route).into()).collect(),
        data: Value::Null,
        identity: None,
        at: 1,
    }
}

#[test]
fn runs_phone_captcha_sms_totp_chain() {
    let nodes = vec![
        Node::input("phone", vec!["phone".into()]).edge(None::<String>, "captcha"),
        Node::verify("captcha", "slider").edge(None::<String>, "sms"),
        Node::issue("sms", "sms").edge(None::<String>, "code"),
        Node::input("code", vec!["code".into()]).edge(None::<String>, "sms_check"),
        Node::verify("sms_check", "sms").edge(None::<String>, "totp"),
        Node::verify("totp", "totp").edge(None::<String>, "audit"),
        Node::effect("audit", "audit"),
    ];
    let pipeline = Pipeline::new("phone", nodes);
    let (mut run, progress) = pipeline.start(Context::default()).unwrap();
    assert!(matches!(progress, Progress::Need { node, .. } if node == "phone"));
    for node in [
        "phone",
        "captcha",
        "sms",
        "code",
        "sms_check",
        "totp",
        "audit",
    ] {
        let progress = pipeline.apply(&mut run, pass(node, &[])).unwrap();
        if node == "audit" {
            assert_eq!(progress, Progress::Done);
        }
    }
}

#[test]
fn supports_if_else_routes() {
    let pipeline = Pipeline::new(
        "password",
        vec![
            Node::verify("password", "password")
                .edge(Some("normal"), "audit")
                .edge(Some("risk"), "totp"),
            Node::verify("totp", "totp").edge(None::<String>, "audit"),
            Node::effect("audit", "audit").join(Join::Any),
        ],
    );
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    assert!(matches!(
        pipeline.apply(&mut run, pass("password", &["risk"])).unwrap(),
        Progress::Need { ref node, .. } if node == "totp"
    ));
    assert!(matches!(
        pipeline.apply(&mut run, pass("totp", &[])).unwrap(),
        Progress::Need { ref node, .. } if node == "audit"
    ));
}

#[test]
fn supports_all_and_any_joins() {
    let all = Pipeline::new(
        "start",
        vec![
            Node::verify("start", "start")
                .edge(Some("a"), "a")
                .edge(Some("b"), "b"),
            Node::verify("a", "a").edge(None::<String>, "join"),
            Node::verify("b", "b").edge(None::<String>, "join"),
            Node::effect("join", "audit").join(Join::All),
        ],
    );
    let (mut run, _) = all.start(Context::default()).unwrap();
    assert!(matches!(
        all.apply(&mut run, pass("start", &["a", "b"])).unwrap(),
        Progress::Need { ref node, .. } if node == "a"
    ));
    assert!(matches!(
        all.apply(&mut run, pass("a", &[])).unwrap(),
        Progress::Need { ref node, .. } if node == "b"
    ));
    assert!(matches!(
        all.apply(&mut run, pass("b", &[])).unwrap(),
        Progress::Need { ref node, .. } if node == "join"
    ));

    let any = Pipeline::new(
        "start",
        vec![
            Node::verify("start", "start")
                .edge(Some("a"), "a")
                .edge(Some("b"), "b"),
            Node::verify("a", "a").edge(None::<String>, "join"),
            Node::verify("b", "b").edge(None::<String>, "join"),
            Node::effect("join", "audit").join(Join::Any),
        ],
    );
    let (mut run, _) = any.start(Context::default()).unwrap();
    any.apply(&mut run, pass("start", &["a", "b"])).unwrap();
    assert!(matches!(
        any.apply(&mut run, pass("a", &[])).unwrap(),
        Progress::Need { ref node, .. } if node == "join"
    ));
}

#[test]
fn handles_all_and_any_branch_failures() {
    let all = Pipeline::new(
        "start",
        vec![
            Node::verify("start", "start")
                .edge(Some("a"), "a")
                .edge(Some("b"), "b"),
            Node::verify("a", "a").edge(None::<String>, "join"),
            Node::verify("b", "b").edge(None::<String>, "join"),
            Node::effect("join", "audit").join(Join::All),
        ],
    );
    let (mut run, _) = all.start(Context::default()).unwrap();
    all.apply(&mut run, pass("start", &["a", "b"])).unwrap();
    assert!(matches!(
        all.apply(
            &mut run,
            Event::Fail {
                node: "a".into(),
                reason: Reason::Custom("bad".into()),
                retry: false,
            },
        )
        .unwrap(),
        Progress::Deny { ref node, ref reason } if node=="a" && reason==&Reason::Custom("bad".into())
    ));
    assert!(!run.completed.contains("b"));

    let any = Pipeline::new(
        "start",
        vec![
            Node::verify("start", "start")
                .edge(Some("a"), "a")
                .edge(Some("b"), "b"),
            Node::verify("a", "a").edge(None::<String>, "join"),
            Node::verify("b", "b").edge(None::<String>, "join"),
            Node::effect("join", "audit").join(Join::Any),
        ],
    );
    let (mut run, _) = any.start(Context::default()).unwrap();
    any.apply(&mut run, pass("start", &["a", "b"])).unwrap();
    any.apply(
        &mut run,
        Event::Fail {
            node: "a".into(),
            reason: Reason::Custom("bad".into()),
            retry: false,
        },
    )
    .unwrap();
    assert!(matches!(
        any.apply(
            &mut run,
            Event::Fail {
                node: "b".into(),
                reason: Reason::Custom("bad".into()),
                retry: false,
            },
        )
        .unwrap(),
        Progress::Deny { .. }
    ));
}

#[test]
fn restores_run_and_rejects_bad_routes() {
    let pipeline = Pipeline::new(
        "start",
        vec![
            Node::verify("start", "check").edge(Some("ok"), "done"),
            Node::effect("done", "audit"),
        ],
    );
    let (run, _) = pipeline.start(Context::default()).unwrap();
    let encoded = serde_json::to_string(&run).unwrap();
    let mut restored: Run = serde_json::from_str(&encoded).unwrap();
    assert!(
        pipeline
            .apply(&mut restored, pass("start", &["missing"]))
            .is_err()
    );
    assert!(
        pipeline
            .apply(&mut restored, pass("wrong", &["ok"]))
            .is_err()
    );
    assert!(matches!(
        pipeline.apply(&mut restored, pass("start", &["ok"])).unwrap(),
        Progress::Need { ref node, .. } if node == "done"
    ));
}

#[test]
fn restores_only_current_and_unexpired_runs() {
    let pipeline = Pipeline::new(
        "start",
        vec![
            Node::input("start", vec!["account".into()]),
            Node::effect("done", "audit"),
        ],
    );
    let (run, _) = pipeline.start(Context::default()).unwrap();
    let encoded = serde_json::to_vec(&run.expires_at(100)).unwrap();
    assert!(pipeline.restore(&encoded, 99).is_ok());
    assert!(pipeline.restore(&encoded, 100).is_err());

    let mut tampered: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    tampered["pipeline_version"] = serde_json::json!(7);
    let tampered = serde_json::to_vec(&tampered).unwrap();
    assert!(pipeline.restore(&tampered, 99).is_err());
}

#[test]
fn rejects_oversized_pipeline_values() {
    let pipeline = Pipeline::new("start", vec![Node::input("start", Vec::new())]);
    let context = Context {
        request: serde_json::json!({ "blob": "x".repeat(9 * 1024) }),
        ..Context::default()
    };
    assert!(pipeline.start(context).is_err());
}

#[test]
fn enforces_global_limit_and_exposes_custom_kind() {
    let pipeline = Pipeline::new(
        "check",
        vec![
            Node::check("check", "risk_score").edge(None::<String>, "done"),
            Node::effect("done", "audit"),
        ],
    )
    .max_steps(1);
    let (mut run, progress) = pipeline.start(Context::default()).unwrap();
    assert!(matches!(
        progress,
        Progress::Need { ref node, ref kind, .. }
            if node == "check" && kind == "risk_score"
    ));
    assert!(matches!(
        pipeline.apply(&mut run, pass("check", &[])).unwrap(),
        Progress::Need { ref node, .. } if node == "done"
    ));
    assert!(matches!(
        pipeline.apply(&mut run, pass("done", &[])).unwrap(),
        Progress::Deny { .. }
    ));
}

#[test]
fn supports_retry_and_bounded_cycles() {
    let retry = Pipeline::new("captcha", vec![Node::verify("captcha", "slider")]);
    let (mut run, _) = retry.start(Context::default()).unwrap();
    assert!(matches!(
        retry
            .apply(
                &mut run,
                Event::Fail {
                    node: "captcha".into(),
                    reason: Reason::Custom("wrong".into()),
                    retry: true,
                },
            )
            .unwrap(),
        Progress::Retry { .. }
    ));

    let cycle = Pipeline::new(
        "captcha",
        vec![
            Node::verify("captcha", "slider")
                .edge(Some("retry"), "captcha")
                .edge(Some("pass"), "done")
                .limit(2),
            Node::effect("done", "audit"),
        ],
    );
    let (mut run, _) = cycle.start(Context::default()).unwrap();
    let first = cycle.apply(&mut run, pass("captcha", &["retry"])).unwrap();
    assert!(matches!(first, Progress::Need { ref node, .. } if node == "captcha"));
    assert!(matches!(
        cycle.apply(&mut run, pass("captcha", &["retry"])).unwrap(),
        Progress::Deny { .. }
    ));
}

#[test]
fn validates_graph_and_identity() {
    let duplicate = Pipeline::new(
        "one",
        vec![Node::input("one", vec![]), Node::effect("one", "audit")],
    );
    assert!(duplicate.start(Context::default()).is_err());

    let missing = Pipeline::new(
        "one",
        vec![Node::input("one", vec![]).edge(None::<String>, "two")],
    );
    assert!(missing.start(Context::default()).is_err());

    let pipeline = Pipeline::new("one", vec![Node::verify("one", "password")]);
    let (mut run, _) = pipeline
        .start(Context {
            identity: Some(Identity::new("local", "1")),
            ..Context::default()
        })
        .unwrap();
    let progress = pipeline
        .apply(
            &mut run,
            Event::Pass {
                node: "one".into(),
                routes: Vec::new(),
                data: Value::Null,
                identity: Some(Identity::new("local", "2")),
                at: 1,
            },
        )
        .unwrap();
    assert!(matches!(progress, Progress::Deny { .. }));
    assert!(run.current.is_none());
    assert!(matches!(
        pipeline.resume(
            &mut run,
            Event::Input {
                node: "one".into(),
                data: serde_json::json!({ "code": "123456" }),
                at: 2,
            },
        ),
        Ok(Progress::Deny { .. })
    ));
}

#[test]
fn public_resume_accepts_input_only() {
    let pipeline = Pipeline::new("check", vec![Node::verify("check", "password")]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let current = run.current.clone();
    assert!(matches!(
        pipeline.resume(&mut run, pass("check", &[])),
        Err(Error::AuthFailed(message)) if message.contains("must come from a Runner")
    ));
    assert_eq!(run.current, current);
}

#[test]
fn input_fields_are_required() {
    let pipeline = Pipeline::new("input", vec![Node::input("input", vec!["account".into()])]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    assert!(matches!(
        pipeline.resume(
            &mut run,
            Event::Input {
                node: "input".into(),
                data: serde_json::json!({}),
                at: 1,
            },
        ),
        Err(Error::AuthFailed(message)) if message.contains("account")
    ));
}

#[test]
fn evidence_uses_registered_secret_fields() {
    let mut node = Node::input("input", vec!["account".into(), "pin".into()]);
    node.input.insert("pin".into(), Field::new("string", true));
    let pipeline = Pipeline::new("input", vec![node]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "input".into(),
                data: serde_json::json!({"account":"alice", "pin":"1234"}),
                at: 1,
            },
        )
        .unwrap();
    assert_eq!(
        run.context.evidence[0].data,
        serde_json::json!({"account":"alice"})
    );
    // 节点已经完成且没有下游消费者，运行状态应和证据一样只保留公开字段。
    let stored = serde_json::to_vec(&run).unwrap();
    let restored = pipeline.restore(&stored, 1).unwrap();
    assert_eq!(
        restored.context.data["input"],
        serde_json::json!({"account":"alice"})
    );
    assert_eq!(restored.payloads["input"], restored.context.data["input"]);
    run.clear();
    assert_eq!(serde_json::to_vec(&run).unwrap(), stored);
}

#[test]
fn deny_is_terminal_after_a_failed_leaf() {
    let pipeline = Pipeline::new("check", vec![Node::verify("check", "password")]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let denied = pipeline
        .apply(
            &mut run,
            Event::Fail {
                node: "check".into(),
                reason: Reason::Custom("invalid".into()),
                retry: false,
            },
        )
        .unwrap();
    assert!(matches!(denied, Progress::Deny { .. }));
    assert!(matches!(
        pipeline.resume(
            &mut run,
            Event::Input {
                node: "check".into(),
                data: serde_json::json!({ "password": "secret" }),
                at: 1,
            },
        ),
        Ok(Progress::Deny { .. })
    ));
}

#[test]
fn refuses_to_serialize_pending_authentication_material() {
    let pipeline = Pipeline::new("input", vec![Node::verify("input", "password")]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let _ = pipeline
        .apply(
            &mut run,
            Event::Input {
                node: "input".into(),
                data: serde_json::json!({ "password": "secret" }),
                at: 1,
            },
        )
        .unwrap();
    assert!(serde_json::to_string(&run).is_err());

    let mut context = Context {
        request: serde_json::json!({ "password_hash": "hash" }),
        ..Context::default()
    };
    context
        .meta
        .insert("access_token".into(), serde_json::json!("token"));
    let (run, _) = pipeline.start(context).unwrap();
    assert!(serde_json::to_string(&run).is_err());
}

#[test]
fn refuses_to_serialize_protocol_challenge() {
    let pipeline = Pipeline::new("issue", vec![Node::issue("issue", "passkey")]);
    let mut context = Context::default();
    context.data.insert(
        "issue".into(),
        serde_json::json!({"options": {"challenge": "opaque"}}),
    );
    let (run, _) = pipeline.start(context).unwrap();
    assert!(serde_json::to_string(&run).is_err());
}

struct Pass;

impl Runner for Pass {
    async fn run(&self, node: &Node, _context: &Context) -> Result<Output> {
        Ok(Output::Pass {
            routes: Vec::new(),
            data: if matches!(node.kind, Kind::Input) {
                serde_json::json!({"phone":"13800138000"})
            } else {
                Value::Null
            },
            identity: None,
            at: 1,
        })
    }
}

#[tokio::test]
async fn executes_nodes_through_runner() {
    let pipeline = Pipeline::new(
        "input",
        vec![
            Node::input("input", vec!["phone".into()]).edge(None::<String>, "verify"),
            Node::verify("verify", "captcha"),
        ],
    );
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    assert!(matches!(
        pipeline.execute(&mut run, &Pass).await.unwrap(),
        Progress::Need { ref node, .. } if node == "verify"
    ));
    assert_eq!(
        pipeline.execute(&mut run, &Pass).await.unwrap(),
        Progress::Done
    );
    assert!(serde_json::to_string(&run).is_ok());
}

#[test]
fn validates_fields_for_verify_nodes() {
    let mut verify = Node::verify("verify", "captcha");
    verify
        .input
        .insert("code".into(), Field::new("string", true));
    let pipeline = Pipeline::new("verify", vec![verify]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let error = pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "verify".into(),
                data: serde_json::json!({"code": "123456", "extra": true}),
                at: 1,
            },
        )
        .unwrap_err();
    assert!(error.to_string().contains("fields do not match"));
}

#[test]
fn need_exposes_registered_input_for_verify_nodes() {
    let mut verify = Node::verify("verify", "totp");
    verify
        .input
        .insert("code".into(), Field::new("string", true));
    let pipeline = Pipeline::new("verify", vec![verify]);
    let (_, progress) = pipeline.start(Context::default()).unwrap();
    assert_eq!(
        progress,
        Progress::Need {
            node: "verify".into(),
            kind: "totp".into(),
            fields: vec!["code".into()],
        }
    );
}

#[tokio::test]
async fn runner_context_redacts_request_and_meta_secrets() {
    use std::sync::{Arc, Mutex};

    let pipeline = Pipeline::new(
        "input",
        vec![
            Node::input("input", vec!["phone".into()]).edge(None::<String>, "verify"),
            Node::verify("verify", "captcha"),
        ],
    );
    let seen = Arc::new(Mutex::new(None));
    let capture = seen.clone();
    struct Inspect(Arc<Mutex<Option<Context>>>);
    impl Runner for Inspect {
        async fn run(&self, _node: &Node, context: &Context) -> Result<Output> {
            *self.0.lock().unwrap() = Some(context.clone());
            Ok(Output::Pass {
                routes: Vec::new(),
                data: Value::Null,
                identity: None,
                at: 1,
            })
        }
    }
    let mut context = Context {
        request: serde_json::json!({"password": "secret", "return_to": "/home"}),
        ..Context::default()
    };
    context
        .meta
        .insert("access_token".into(), Value::String("secret".into()));
    context
        .meta
        .insert("device".into(), Value::String("browser".into()));
    let (mut run, _) = pipeline.start(context).unwrap();
    pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "input".into(),
                data: serde_json::json!({"phone": "13800138000"}),
                at: 1,
            },
        )
        .unwrap();
    pipeline.run(&mut run, &Inspect(capture)).await.unwrap();
    let seen = seen.lock().unwrap().clone().unwrap();
    assert_eq!(seen.request, serde_json::json!({"return_to": "/home"}));
    assert_eq!(
        seen.meta.get("device"),
        Some(&Value::String("browser".into()))
    );
    assert!(!seen.meta.contains_key("access_token"));
}

#[tokio::test]
async fn keeps_issue_material_until_the_next_input() {
    let pipeline = Pipeline::new(
        "issue",
        vec![
            Node::issue("issue", "passkey").edge(None::<String>, "input"),
            Node::input("input", vec!["value".into()]),
        ],
    );
    let (mut run, progress) = pipeline.start(Context::default()).unwrap();
    assert!(matches!(progress, Progress::Need { ref node, .. } if node == "issue"));
    struct IssuePass;
    impl Runner for IssuePass {
        async fn run(&self, _node: &Node, _context: &Context) -> Result<Output> {
            Ok(Output::Pass {
                routes: Vec::new(),
                data: serde_json::json!({
                    "options": { "challenge": "public" },
                    "state": "secret"
                }),
                identity: None,
                at: 1,
            })
        }
    }
    assert!(matches!(
        pipeline.run(&mut run, &IssuePass).await.unwrap(),
        Progress::Need { ref node, .. } if node == "input"
    ));
    assert_eq!(run.context.data["issue"]["state"], "secret");
    assert!(serde_json::to_string(&run).is_err());
    run.clear();
    assert!(serde_json::to_string(&run).is_ok());
    let progress = pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "input".into(),
                data: serde_json::json!({ "value": "ok" }),
                at: 1,
            },
        )
        .unwrap();
    assert_eq!(run.context.data["issue"].get("state"), None);
    assert_eq!(progress, Progress::Done);
    assert!(serde_json::to_string(&run).is_ok());
}

#[tokio::test]
async fn clears_password_before_waiting_for_a_following_factor() {
    let pipeline = Pipeline::new(
        "password",
        vec![
            Node::input("password", vec!["password".into()]).edge(None::<String>, "check"),
            Node::verify("check", "password").edge(None::<String>, "totp"),
            Node::input("totp", vec!["code".into()]),
        ],
    );
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "password".into(),
                data: serde_json::json!({ "password": "secret" }),
                at: 1,
            },
        )
        .unwrap();
    assert!(matches!(
        pipeline.run(&mut run, &Pass).await.unwrap(),
        Progress::Need { ref node, .. } if node == "totp"
    ));
    assert!(serde_json::to_string(&run).is_ok());
}

struct Unsupported;

impl Runner for Unsupported {
    async fn run(&self, node: &Node, _context: &Context) -> Result<Output> {
        Err(Error::Unsupported(format!(
            "Unsupported pipeline verifier: {}",
            node.id
        )))
    }
}

struct Flaky {
    calls: std::sync::atomic::AtomicU32,
}

impl Runner for Flaky {
    async fn run(&self, _node: &Node, _context: &Context) -> Result<Output> {
        let call = self
            .calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if call == 0 {
            Err(Error::Transient("temporary provider failure".into()))
        } else {
            Ok(Output::Pass {
                routes: Vec::new(),
                data: Value::Null,
                identity: None,
                at: 1,
            })
        }
    }
}

#[tokio::test]
async fn retries_retryable_runner_errors() {
    let pipeline = Pipeline::new("effect", vec![Node::effect("effect", "audit").retries(1)]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let runner = Flaky {
        calls: std::sync::atomic::AtomicU32::new(0),
    };
    assert!(matches!(
        pipeline.run(&mut run, &runner).await.unwrap(),
        Progress::Retry { ref node, .. } if node == "effect"
    ));
    assert_eq!(
        pipeline.run(&mut run, &runner).await.unwrap(),
        Progress::Done
    );
}

struct BusinessError;

impl Runner for BusinessError {
    async fn run(&self, _node: &Node, _context: &Context) -> Result<Output> {
        Err(Error::OAuthError("invalid authorization code".into()))
    }
}

#[tokio::test]
async fn does_not_retry_provider_business_rejections() {
    let pipeline = Pipeline::new("effect", vec![Node::effect("effect", "audit").retries(2)]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    assert!(matches!(
        pipeline.run(&mut run, &BusinessError).await,
        Err(Error::OAuthError(message)) if message == "invalid authorization code"
    ));
}

struct BusyEffects;

impl Effects for BusyEffects {
    async fn begin(&self, _key: &str, _timeout: u64) -> Result<Claim> {
        Ok(Claim::Busy)
    }

    async fn complete(&self, _key: &str, _lease: &str, _effect: Effect) -> Result<()> {
        Ok(())
    }

    async fn cancel(&self, _key: &str, _lease: &str) -> Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn waits_for_a_running_effect() {
    let pipeline = Pipeline::new("audit", vec![Node::effect("audit", "audit").once(true)]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    assert!(matches!(
        pipeline
            .execute_with(&mut run, &Pass, &BusyEffects)
            .await
            .unwrap(),
        Progress::Retry { ref node, .. } if node == "audit"
    ));
}

#[derive(Clone, Default)]
struct LeaseEffects {
    completed: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

impl Effects for LeaseEffects {
    async fn begin(&self, _key: &str, timeout: u64) -> Result<Claim> {
        assert_eq!(timeout, 12);
        Ok(Claim::New {
            lease: "lease-1".into(),
        })
    }

    async fn complete(&self, _key: &str, lease: &str, _effect: Effect) -> Result<()> {
        *self.completed.lock().unwrap() = Some(lease.into());
        Ok(())
    }

    async fn cancel(&self, _key: &str, _lease: &str) -> Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn completes_effect_with_the_store_lease() {
    let pipeline = Pipeline::new(
        "audit",
        vec![Node::effect("audit", "audit").once(true).timeout(12)],
    );
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let effects = LeaseEffects::default();
    assert_eq!(
        pipeline
            .execute_with(&mut run, &Pass, &effects)
            .await
            .unwrap(),
        Progress::Done
    );
    assert_eq!(
        effects.completed.lock().unwrap().as_deref(),
        Some("lease-1")
    );
}

#[derive(Clone, Default)]
struct InvalidRouteEffects {
    completed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Effects for InvalidRouteEffects {
    async fn begin(&self, _key: &str, _timeout: u64) -> Result<Claim> {
        Ok(Claim::New {
            lease: "lease-1".into(),
        })
    }

    async fn complete(&self, _key: &str, _lease: &str, _effect: Effect) -> Result<()> {
        self.completed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    async fn cancel(&self, _key: &str, _lease: &str) -> Result<()> {
        Ok(())
    }
}

struct InvalidRoute;

impl Runner for InvalidRoute {
    async fn run(&self, _node: &Node, _context: &Context) -> Result<Output> {
        Ok(Output::Pass {
            routes: vec!["missing".into()],
            data: Value::Null,
            identity: None,
            at: 1,
        })
    }
}

#[tokio::test]
async fn validates_effect_before_marking_it_complete() {
    let pipeline = Pipeline::new(
        "audit",
        vec![
            Node::effect("audit", "audit")
                .once(true)
                .edge(Some("ok"), "done"),
            Node::effect("done", "done"),
        ],
    );
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let effects = InvalidRouteEffects::default();
    assert!(
        pipeline
            .execute_with(&mut run, &InvalidRoute, &effects)
            .await
            .is_err()
    );
    assert!(!effects.completed.load(std::sync::atomic::Ordering::Relaxed));
}

#[tokio::test]
async fn honors_explicit_execution_boundary() {
    let pipeline = Pipeline::new("audit", vec![Node::effect("audit", "audit")]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let progress = pipeline
        .execute_until(
            &mut run,
            &Pass,
            Instant::now() - Duration::from_secs(1),
            &|| false,
        )
        .await
        .unwrap();
    assert!(matches!(progress, Progress::Retry { node, .. } if node == "audit"));
}

struct Custom;

impl Runner for Custom {
    async fn run(&self, _node: &Node, _context: &Context) -> Result<Output> {
        Ok(Output::Pass {
            routes: Vec::new(),
            data: serde_json::json!({ "custom": true }),
            identity: None,
            at: 1,
        })
    }
}

#[tokio::test]
async fn extends_builtin_runner_with_custom_kind() {
    let pipeline = Pipeline::new("custom", vec![Node::effect("custom", "social.custom")]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let runner = Fallback::new(Custom, Unsupported);
    assert_eq!(
        pipeline.run(&mut run, &runner).await.unwrap(),
        Progress::Done
    );
    assert_eq!(run.context.data["custom"]["custom"], Value::Bool(true));
}

#[tokio::test]
async fn rejects_runner_output_outside_the_contract() {
    let mut node = Node::effect("custom", "social.custom");
    node.output
        .insert("ok".into(), Field::new("boolean", false));
    let pipeline = Pipeline::new("custom", vec![node]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let result = pipeline.run(&mut run, &Custom).await;
    assert!(
        matches!(result, Err(Error::AuthFailed(ref message)) if message.contains("output")),
        "{result:?}"
    );
}

struct BasePass;

impl Runner for BasePass {
    async fn run(&self, _node: &Node, _context: &Context) -> Result<Output> {
        Ok(Output::Pass {
            routes: Vec::new(),
            data: serde_json::json!({ "source": "base" }),
            identity: None,
            at: 1,
        })
    }
}

struct Override;

impl Runner for Override {
    async fn run(&self, _node: &Node, _context: &Context) -> Result<Output> {
        Ok(Output::Pass {
            routes: Vec::new(),
            data: serde_json::json!({ "source": "custom" }),
            identity: None,
            at: 1,
        })
    }
}

#[tokio::test]
async fn custom_runner_overrides_builtin_kind() {
    let pipeline = Pipeline::new("password", vec![Node::effect("password", "password")]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let runner = Fallback::new(Override, BasePass);
    assert_eq!(
        pipeline.run(&mut run, &runner).await.unwrap(),
        Progress::Done
    );
    assert_eq!(
        run.context.data["password"]["source"],
        Value::String("custom".into())
    );
}
