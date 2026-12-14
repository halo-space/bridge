use super::*;
use halo::bridge::{Fallback, Join, Output, Reason, Runner};
use serde_json::json;
use std::collections::VecDeque;

// 由测试调用方决定何时限制、何时解锁。记录每个操作，确保没有误计数或重置。
#[derive(Default)]
struct Policy {
    decisions: Mutex<VecDeque<Decision>>,
    after_failure: Option<Decision>,
    calls: Mutex<Vec<(&'static str, String)>>,
}

impl Limits for Policy {
    async fn allow(&self, key: &str, rule: Rule) -> halo::Result<Decision> {
        assert_eq!(rule, Rule::new(5, 60).lock(900));
        self.calls.lock().unwrap().push(("allow", key.into()));
        Ok(self
            .decisions
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Decision::Allow))
    }

    async fn count(&self, key: &str, rule: Rule) -> halo::Result<Decision> {
        assert_eq!(rule, Rule::new(5, 60).lock(900));
        self.calls.lock().unwrap().push(("count", key.into()));
        Ok(self.after_failure.unwrap_or(Decision::Allow))
    }

    async fn reset(&self, key: &str) -> halo::Result<()> {
        self.calls.lock().unwrap().push(("reset", key.into()));
        Ok(())
    }
}

fn verify(id: &str, code: &str) -> Node {
    Node::verify(id, code)
        .args(json!({"limit":5,"window":60,"lock":900}))
        .retries(1)
}

struct Account {
    locked: bool,
}
impl Runner for Account {
    fn supports(&self, node: &Node) -> bool {
        node.id == "account"
    }
    async fn run(&self, _: &Node, _: &Context) -> halo::Result<Output> {
        if self.locked {
            return Ok(Output::Deny {
                reason: Reason::Locked { retry_after: None },
                route: None,
                data: json!(null),
                at: 1,
            });
        }
        Ok(Output::Pass {
            routes: vec!["password".into(), "sms".into()],
            data: json!(null),
            identity: None,
            at: 1,
        })
    }
}

fn methods(join: Join) -> Pipeline {
    Pipeline::new(
        "account",
        vec![
            Node::check("account", "custom.account")
                .edge(Some("password"), "password")
                .edge(Some("sms"), "sms"),
            verify("password", "password").edge(None::<String>, "success"),
            verify("sms", "sms").edge(None::<String>, "success"),
            Node::effect("success", "audit").join(join),
        ],
    )
}

#[tokio::test]
async fn locked_password_allows_sms_only_with_any() {
    for join in [Join::Any, Join::All] {
        for already_locked in [true, false] {
            let lock = Decision::Locked {
                retry_after: Some(900),
            };
            let policy = Policy {
                decisions: Mutex::new(if already_locked {
                    VecDeque::from([lock])
                } else {
                    VecDeque::new()
                }),
                after_failure: Some(lock),
                ..Default::default()
            };
            let runner = Fallback::new(Account { locked: false }, defaults().limits(policy));
            let p = methods(join);
            let (mut run, _) = p.start(Context::default()).unwrap();
            assert!(
                matches!(p.run(&mut run,&runner).await.unwrap(),Progress::Need{node,..} if node=="password")
            );
            submit(
                &p,
                &mut run,
                json!({"account":"unknown","password":"wrong"}),
            );
            let progress = p.run(&mut run, &runner).await.unwrap();
            let svc = &runner.backup;
            let calls = svc.limits.as_ref().unwrap().calls.lock().unwrap().clone();
            assert_eq!(calls.len(), if already_locked { 1 } else { 2 });
            assert_eq!(calls[0].0, "allow");
            if !already_locked {
                assert_eq!(calls[1], ("count", calls[0].1.clone()));
            }
            let bytes = serde_json::to_vec(&run).unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains("wrong"));
            let mut run = p.restore(&bytes, 1).unwrap();
            if join == Join::All {
                assert_eq!(
                    progress,
                    Progress::Deny {
                        node: "password".into(),
                        reason: Reason::Locked {
                            retry_after: Some(900)
                        }
                    }
                );
                assert_eq!(p.run(&mut run, &runner).await.unwrap(), progress);
                assert!(
                    svc.events
                        .as_ref()
                        .unwrap()
                        .events
                        .lock()
                        .unwrap()
                        .is_empty()
                );
                continue;
            }
            assert!(matches!(progress,Progress::Need{node,..} if node=="sms"));
            let phone = "13800138000";
            let code = Code::issue(
                svc.secrets.as_ref().unwrap(),
                &Code::scene_key(halo::Scene::Login, phone),
                60,
                6,
            )
            .await
            .unwrap();
            submit(&p, &mut run, json!({"phone":phone,"code":code}));
            assert_eq!(p.run(&mut run, &runner).await.unwrap(), Progress::Done);
            assert_eq!(run.context.identity.unwrap().subject, "user:7");
            let actions = svc.limits.as_ref().unwrap().calls.lock().unwrap();
            let last = &actions[calls.len()..];
            assert_eq!(last.len(), 2);
            assert_eq!(last[0].0, "allow");
            assert_ne!(last[0].1, calls[0].1);
            assert_eq!(last[1], ("reset", last[0].1.clone()));
        }
    }
}

#[tokio::test]
async fn caller_can_block_the_account_before_any_method_runs() {
    let runner = Fallback::new(
        Account { locked: true },
        defaults().limits(Policy::default()),
    );
    let p = methods(Join::Any);
    let (mut run, _) = p.start(Context::default()).unwrap();
    let expected = Progress::Deny {
        node: "account".into(),
        reason: Reason::Locked { retry_after: None },
    };
    assert_eq!(p.run(&mut run, &runner).await.unwrap(), expected);
    let mut run = p.restore(&serde_json::to_vec(&run).unwrap(), 1).unwrap();
    assert_eq!(p.run(&mut run, &runner).await.unwrap(), expected);
    assert!(
        runner
            .backup
            .limits
            .as_ref()
            .unwrap()
            .calls
            .lock()
            .unwrap()
            .is_empty()
    );
    assert!(
        runner
            .backup
            .events
            .as_ref()
            .unwrap()
            .events
            .lock()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn throttling_does_not_spend_a_verification_retry_or_count_a_failure() {
    let svc = defaults().limits(Policy {
        decisions: Mutex::new(VecDeque::from([
            Decision::Limited {
                retry_after: Some(60),
            },
            Decision::Limited { retry_after: None },
        ])),
        ..Default::default()
    });
    let p = Pipeline::new("password", vec![verify("password", "password").limit(2)]);
    let (mut run, _) = p.start(Context::default()).unwrap();
    for retry_after in [Some(60), None] {
        submit(
            &p,
            &mut run,
            json!({"account":"unknown","password":"never-save"}),
        );
        let progress = p.run(&mut run, &svc).await.unwrap();
        assert_eq!(
            progress,
            Progress::Retry {
                node: "password".into(),
                reason: Reason::Limited { retry_after }
            }
        );
        assert_eq!(
            serde_json::from_value::<Progress>(serde_json::to_value(&progress).unwrap()).unwrap(),
            progress
        );
        assert_eq!(run.visits["password"], 1);
        assert!(!run.attempts.contains_key("password"));
        let bytes = serde_json::to_vec(&run).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("never-save"));
        run = p.restore(&bytes, 1).unwrap();
        assert!(matches!(
            p.run(&mut run, &svc).await.unwrap(),
            Progress::Need { .. }
        ));
    }
    assert_eq!(svc.limits.as_ref().unwrap().calls.lock().unwrap().len(), 2);
    for expected in [
        Progress::Retry {
            node: "password".into(),
            reason: Reason::InvalidCredentials,
        },
        Progress::Deny {
            node: "password".into(),
            reason: Reason::InvalidCredentials,
        },
    ] {
        submit(&p, &mut run, json!({"account":"unknown","password":"bad"}));
        assert_eq!(p.run(&mut run, &svc).await.unwrap(), expected);
    }
    assert_eq!(
        svc.limits
            .as_ref()
            .unwrap()
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.0)
            .collect::<Vec<_>>(),
        ["allow", "allow", "allow", "count", "allow", "count"]
    );
}

#[tokio::test]
async fn broken_policy_is_not_an_authentication_rejection() {
    struct Broken;
    impl Limits for Broken {
        async fn allow(&self, _: &str, _: Rule) -> halo::Result<Decision> {
            Err(Error::StoreError("unavailable".into()))
        }
    }
    let p = Pipeline::new("v", vec![verify("v", "password").retries(0)]);
    let (mut run, _) = p.start(Context::default()).unwrap();
    submit(
        &p,
        &mut run,
        json!({"account":"alice","password":"invalid"}),
    );
    assert!(matches!(
        p.run(&mut run, &defaults().limits(Broken)).await,
        Err(Error::StoreError(_))
    ));
    assert!(run.denied.is_none());
}

#[tokio::test]
async fn throttled_send_waits_without_delivering_or_issuing_again() {
    #[derive(Clone, Default)]
    struct Outbox(Arc<Mutex<Vec<String>>>);
    impl halo::bridge::Sender for Outbox {
        fn send<'a>(&'a self, phone: &'a str, _: &'a str, _: u64) -> halo::bridge::BoxFuture<'a> {
            Box::pin(async move {
                self.0.lock().unwrap().push(phone.into());
                Ok(())
            })
        }
    }
    let outbox = Outbox::default();
    let mut svc = defaults().limits(Policy {
        decisions: Mutex::new(VecDeque::from([
            Decision::Limited {
                retry_after: Some(15),
            },
            Decision::Allow,
            Decision::Allow,
        ])),
        ..Default::default()
    });
    svc = svc.sms(SmsSender::with(
        SmsConfig {
            enabled: true,
            ..Default::default()
        },
        outbox.clone(),
    ));
    let p = Pipeline::new(
        "form",
        vec![
            Node::input("form", vec!["account".into(), "phone".into()])
                .edge(None::<String>, "issue"),
            Node::issue("issue", "sms").edge(None::<String>, "send"),
            Node::effect("send", "sms.send")
                .once(true)
                .limit(1)
                .args(json!({"limit":5,"window":60,"lock":900})),
        ],
    );
    let first = "13800138000";
    let second = "13800138001";
    let (mut r, _) = p.start(Context::default()).unwrap();
    submit(&p, &mut r, json!({"account":"alice","phone":first}));
    assert_eq!(
        p.run(&mut r, &svc).await.unwrap(),
        Progress::Retry {
            node: "send".into(),
            reason: Reason::Limited {
                retry_after: Some(15)
            }
        }
    );
    assert!(outbox.0.lock().unwrap().is_empty());
    assert!(r.effects.is_empty());
    let key = Code::scene_key(halo::Scene::Login, first);
    let code = svc.secrets.as_ref().unwrap().get_sync(&key).unwrap();
    // 跨请求等待时由调用方另存签发节点返回的敏感引用，不能把它写入 Run。
    let reference = r.context.data["issue"]["code_key"].clone();
    assert_eq!(reference, key);
    assert!(serde_json::to_vec(&r).is_err());
    r.clear();
    let bytes = serde_json::to_vec(&r).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains(&key));
    let mut r = p.restore(&bytes, 1).unwrap();
    r.payloads.get_mut("send").unwrap()["code_key"] = reference;
    assert_eq!(p.run(&mut r, &svc).await.unwrap(), Progress::Done);
    assert_eq!(svc.secrets.as_ref().unwrap().get_sync(&key).unwrap(), code);
    // 同一账号的两个目标分别计数。等待期间不会重新签发验证码。
    let (mut r, _) = p.start(Context::default()).unwrap();
    submit(&p, &mut r, json!({"account":"alice","phone":second}));
    assert_eq!(p.run(&mut r, &svc).await.unwrap(), Progress::Done);
    assert_eq!(*outbox.0.lock().unwrap(), [first, second]);
    let calls = svc.limits.as_ref().unwrap().calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0], calls[1]);
    assert_ne!(calls[1].1, calls[2].1);
    assert!(
        calls.iter().all(|(action, key)| *action == "allow"
            && !key.contains(first)
            && !key.contains(second))
    );
}

#[tokio::test]
async fn missing_issued_code_is_reported_as_expired() {
    let svc = defaults();
    let p = Pipeline::new(
        "form",
        vec![
            Node::input("form", vec!["target".into(), "code_key".into()])
                .edge(None::<String>, "send"),
            Node::effect("send", "email.send"),
        ],
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    submit(
        &p,
        &mut r,
        json!({"target":"alice@example.com","code_key":"expired"}),
    );
    assert_eq!(
        p.run(&mut r, &svc).await.unwrap(),
        Progress::Deny {
            node: "send".into(),
            reason: Reason::ExpiredCode
        }
    );
}

#[tokio::test]
async fn direct_issuer_preserves_the_decision_without_writing_a_code() {
    struct Gate(Decision);
    impl Limits for Gate {
        async fn allow(&self, key: &str, rule: Rule) -> halo::Result<Decision> {
            assert_eq!(key, "window");
            assert_eq!(rule, Rule::new(1, 60));
            Ok(self.0)
        }
    }
    let store = Mem::default();
    let issue = async |decision| {
        Code::issue_with_rate(&store, &Gate(decision), "code", "window", 300, 6, 1, 60).await
    };
    assert!(matches!(
        issue(Decision::Limited {
            retry_after: Some(29)
        })
        .await,
        Err(Error::Limited {
            retry_after: Some(29)
        })
    ));
    assert!(matches!(
        issue(Decision::Locked { retry_after: None }).await,
        Err(Error::Locked { retry_after: None })
    ));
    assert!(store.values.lock().unwrap().is_empty());
    let code = issue(Decision::Allow).await.unwrap();
    assert_eq!(store.get_sync("code").unwrap(), code);
}

#[tokio::test]
async fn locked_code_is_not_consumed_and_the_method_can_be_used_in_a_new_run() {
    let svc = defaults().limits(Policy {
        decisions: Mutex::new(VecDeque::from([Decision::Locked { retry_after: None }])),
        ..Default::default()
    });
    let phone = "13800138000";
    let key = Code::scene_key(halo::Scene::Login, phone);
    let code = Code::issue(svc.secrets.as_ref().unwrap(), &key, 60, 6)
        .await
        .unwrap();
    let p = Pipeline::new("sms", vec![verify("sms", "sms")]);
    let (mut r, _) = p.start(Context::default()).unwrap();
    submit(&p, &mut r, json!({"phone":phone,"code":code}));
    let denied = Progress::Deny {
        node: "sms".into(),
        reason: Reason::Locked { retry_after: None },
    };
    assert_eq!(p.run(&mut r, &svc).await.unwrap(), denied);
    assert_eq!(svc.secrets.as_ref().unwrap().get_sync(&key).unwrap(), code);
    assert_eq!(p.run(&mut r, &svc).await.unwrap(), denied);
    let (mut next, _) = p.start(Context::default()).unwrap();
    submit(&p, &mut next, json!({"phone":phone,"code":code}));
    assert_eq!(p.run(&mut next, &svc).await.unwrap(), Progress::Done);
    assert!(svc.secrets.as_ref().unwrap().get_sync(&key).is_none());
    let calls = svc.limits.as_ref().unwrap().calls.lock().unwrap();
    assert_eq!(
        calls.iter().map(|c| c.0).collect::<Vec<_>>(),
        ["allow", "allow", "reset"]
    );
}

#[tokio::test]
async fn totp_limits_distinguish_confirmed_identity_sources() {
    let svc = defaults().limits(Policy {
        decisions: Mutex::new(VecDeque::from([Decision::Locked { retry_after: None }; 4])),
        ..Default::default()
    });
    let node = verify("otp", "totp");
    for source in [Some("github"), Some("wechat"), Some("github"), None] {
        let mut context = Context {
            identity: source.map(|provider| halo::Identity::new(provider, "user-42")),
            ..Context::default()
        };
        context
            .data
            .insert("otp".into(), json!({"account":"user-42","code":"123456"}));
        assert!(matches!(
            svc.run(&node, &context).await.unwrap(),
            Output::Fail {
                reason: Reason::Locked { .. },
                retry: false
            }
        ));
    }
    let calls = svc.limits.as_ref().unwrap().calls.lock().unwrap();
    assert_eq!(calls.len(), 4);
    assert_ne!(calls[0].1, calls[1].1);
    assert_eq!(calls[0].1, calls[2].1);
    assert_ne!(calls[0].1, calls[3].1);
    assert!(
        calls
            .iter()
            .all(|(_, key)| !key.contains("github") && !key.contains("user-42"))
    );
}

#[tokio::test]
async fn same_node_name_distinguishes_operations_and_methods() {
    let svc = defaults().limits(Policy {
        decisions: Mutex::new(VecDeque::from([Decision::Locked { retry_after: None }; 5])),
        ..Default::default()
    });
    let mut ctx = Context::default();
    ctx.data
        .insert("login".into(), json!({"account":"sam","phone":"sam"}));
    for node in [
        verify("login", "password"),
        verify("login", "account.password"),
        verify("login", "totp"),
        verify("login", "sms"),
        Node::issue("login", "sms").args(json!({"limit":5,"window":60,"lock":900})),
    ] {
        assert!(matches!(
            svc.run(&node, &ctx).await.unwrap(),
            Output::Fail {
                reason: Reason::Locked { .. },
                ..
            }
        ));
    }
    let calls = svc.limits.as_ref().unwrap().calls.lock().unwrap();
    assert_eq!(calls[0].1, calls[1].1);
    assert_eq!(
        calls
            .iter()
            .map(|c| &c.1)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        4
    );
}
