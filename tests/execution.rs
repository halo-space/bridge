use halo::bridge::*;
use serde_json::{Value, json};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Trace(Mutex<Vec<String>>);
impl Runner for Trace {
    async fn run(&self, node: &Node, _: &Context) -> Result<Output> {
        self.0.lock().unwrap().push(node.id.clone());
        if node.args["fail"] == true {
            return Ok(Output::Fail {
                reason: Reason::Custom("denied".into()),
                retry: false,
            });
        }
        Ok(Output::Pass {
            routes: serde_json::from_value(node.args["routes"].clone()).unwrap_or_default(),
            data: node.args["result"].clone(),
            identity: None,
            at: 1,
        })
    }
}
fn fork(join: Join, routes: Value, left_failure: bool) -> Pipeline {
    Pipeline::new(
        "start",
        vec![
            Node::check("start", "fork")
                .args(json!({"routes":routes}))
                .edge(Some("left"), "a")
                .edge(Some("right"), "b"),
            Node::check("a", "check")
                .args(json!({"fail":left_failure}))
                .edge(None::<String>, "end"),
            Node::check("b", "check").edge(None::<String>, "c"),
            Node::check("c", "check").edge(None::<String>, "end"),
            Node::effect("end", "audit").join(join),
        ],
    )
}
#[tokio::test]
async fn unequal_branches_join_once() {
    for (join, routes, fail, expected) in [
        (
            Join::All,
            json!(["left", "right"]),
            false,
            vec!["start", "a", "b", "c", "end"],
        ),
        (
            Join::Any,
            json!(["left", "right"]),
            false,
            vec!["start", "a", "end"],
        ),
        (
            Join::Any,
            json!(["left", "right"]),
            true,
            vec!["start", "a", "b", "c", "end"],
        ),
        (Join::All, json!(["left"]), false, vec!["start", "a", "end"]),
        (
            Join::All,
            json!(["right"]),
            false,
            vec!["start", "b", "c", "end"],
        ),
    ] {
        let p = fork(join, routes, fail);
        let t = Trace::default();
        let (mut r, _) = p.start(Context::default()).unwrap();
        p.execute(&mut r, &t).await.unwrap();
        let mut r = p.restore(&serde_json::to_vec(&r).unwrap(), 1).unwrap();
        assert_eq!(p.run(&mut r, &t).await.unwrap(), Progress::Done);
        assert_eq!(*t.0.lock().unwrap(), expected);
    }
}
#[tokio::test]
async fn every_returned_route_must_resolve() {
    for routes in [
        json!(["left", "missing"]),
        json!([]),
        json!(["left", "left"]),
    ] {
        let p = fork(Join::All, routes, false);
        let (mut r, _) = p.start(Context::default()).unwrap();
        let t = Trace::default();
        assert!(p.run(&mut r, &t).await.is_err());
        assert_eq!(*t.0.lock().unwrap(), ["start"]);
    }
}
fn config(code: &str) -> PipelineConfig {
    serde_json::from_value(json!({"start":"n","nodes":[{"id":"n","type":"effect","code":code}]}))
        .unwrap()
}
#[tokio::test]
async fn contract_and_pipeline_changes_checked_before_dispatch() {
    let c = Cards::new().add(Op::Effect, "a").add(Op::Effect, "b");
    let a = config("a").compile_with(&c).unwrap();
    let (mut r, _) = a.start(Context::default()).unwrap();
    let bytes = serde_json::to_vec(&r).unwrap();
    for cards in [
        c.clone().version(Op::Effect, "a", 2),
        c.clone().field(Op::Effect, "a", "pin", "string", true),
    ] {
        assert!(
            config("a")
                .compile_with(&cards)
                .unwrap()
                .restore(&bytes, 1)
                .is_err()
        );
    }
    assert!(
        config("a")
            .compile_with(&c.clone().version(Op::Effect, "b", 2))
            .unwrap()
            .restore(&bytes, 1)
            .is_ok()
    );
    let t = Trace::default();
    assert!(
        config("b")
            .compile_with(&c)
            .unwrap()
            .run(&mut r, &t)
            .await
            .is_err()
    );
    assert!(t.0.lock().unwrap().is_empty());
}
#[tokio::test]
async fn inherited_input_is_checked_before_verification() {
    let mut verify = Node::verify("v", "custom");
    verify
        .input
        .insert("pin".into(), Field::new("string", true));
    let p = Pipeline::new(
        "in",
        vec![
            Node::input("in", vec!["account".into()]).edge(None::<String>, "v"),
            verify,
        ],
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    p.resume(
        &mut r,
        Event::Input {
            node: "in".into(),
            data: json!({"account":"demo"}),
            at: 1,
        },
    )
    .unwrap();
    let t = Trace::default();
    assert!(matches!(p.run(&mut r,&t).await.unwrap(),Progress::Need{node,..} if node=="v"));
    assert!(t.0.lock().unwrap().is_empty());
    p.resume(
        &mut r,
        Event::Input {
            node: "v".into(),
            data: json!({"pin":"demo"}),
            at: 2,
        },
    )
    .unwrap();
    assert_eq!(p.run(&mut r, &t).await.unwrap(), Progress::Done);
}
#[tokio::test]
async fn cancellation_cannot_report_a_retry_after_commit() {
    let p = Pipeline::new("e", vec![Node::effect("e", "audit")]);
    let (mut r, _) = p.start(Context::default()).unwrap();
    let flag = AtomicBool::new(false);
    let result = p
        .execute_until(
            &mut r,
            &Trace::default(),
            Instant::now() + Duration::from_secs(5),
            &|| flag.swap(true, Ordering::SeqCst),
        )
        .await
        .unwrap();
    assert_eq!(result, Progress::Done);
    assert!(r.completed.contains("e"));
}

#[derive(Default)]
struct Store(Mutex<Option<Effect>>, AtomicUsize, AtomicUsize);
impl Effects for Store {
    async fn begin(&self, _: &str, _: u64) -> Result<Claim> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .0
            .lock()
            .unwrap()
            .clone()
            .map(Claim::Done)
            .unwrap_or(Claim::New {
                lease: "test".into(),
            }))
    }
    async fn complete(&self, _: &str, _: &str, value: Effect) -> Result<()> {
        *self.0.lock().unwrap() = Some(value);
        Ok(())
    }
    async fn cancel(&self, _: &str, _: &str) -> Result<()> {
        self.2.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn effect_store_only_receives_redacted_output() {
    let store = Store::default();
    let mut node = Node::effect("e", "audit")
        .once(true)
        .args(json!({"result":{"private_note":"dummy","status":"ok"}}));
    node.output
        .insert("private_note".into(), Field::new("string", true));
    node.output
        .insert("status".into(), Field::new("string", false));
    let p = Pipeline::new("e", vec![node]);
    let (mut r, _) = p.start(Context::default()).unwrap();
    let mut copy = r.clone();
    let t = Trace::default();
    assert_eq!(
        p.run_with(&mut r, &t, &store).await.unwrap(),
        Progress::Done
    );
    let data = store.0.lock().unwrap().clone().unwrap().data;
    assert_eq!(data, json!({"status":"ok"}));
    assert_eq!(data, r.effects["e"].data);
    assert_eq!(
        p.run_with(&mut copy, &t, &store).await.unwrap(),
        Progress::Done
    );
    assert_eq!(t.0.lock().unwrap().len(), 1);
    assert!(!format!("{:?}", Sensitive::new("dummy")).contains("dummy"));
}

struct Version(u16);
impl Runner for Version {
    fn supports(&self, _: &Node) -> bool {
        self.0 != 0
    }
    fn version(&self, _: &Node) -> u16 {
        self.0
    }
    async fn run(&self, _: &Node, _: &Context) -> Result<Output> {
        unreachable!()
    }
}
#[test]
fn fallback_uses_the_selected_version() {
    let c = Cards::new().version(Op::Effect, "audit", 2);
    let p = config("audit").compile_with(&c).unwrap();
    c.run(&p, &Fallback::new(Version(2), Version(1))).unwrap();
    c.run(&p, &Fallback::new(Version(0), Version(2))).unwrap();
    assert!(c.run(&p, &Fallback::new(Version(1), Version(2))).is_err());
}

#[tokio::test]
async fn inherited_data_is_projected_and_checked_on_both_execution_paths() {
    let mut v = Node::verify("v", "custom");
    v.input.insert("pin".into(), Field::new("string", true));
    let p = Pipeline::new(
        "in",
        vec![
            Node::input("in", vec!["pin".into(), "note".into()]).edge(None::<String>, "v"),
            v,
        ],
    );
    let t = Trace::default();
    let (mut r, _) = p.start(Context::default()).unwrap();
    p.resume(
        &mut r,
        Event::Input {
            node: "in".into(),
            data: json!({"pin":1,"note":"demo"}),
            at: 1,
        },
    )
    .unwrap();
    assert!(p.execute(&mut r, &t).await.is_err());
    assert!(p.execute_with(&mut r, &t, &Store::default()).await.is_err());
    assert!(t.0.lock().unwrap().is_empty());
    p.resume(
        &mut r,
        Event::Input {
            node: "v".into(),
            data: json!({"pin":"valid"}),
            at: 2,
        },
    )
    .unwrap();
    assert_eq!(r.payloads["v"], json!({"pin":"valid"}));
    assert_eq!(p.run(&mut r, &t).await.unwrap(), Progress::Done);
}

#[tokio::test]
async fn selected_bypass_does_not_stall_an_existing_join() {
    let p = Pipeline::new(
        "start",
        vec![
            Node::check("start", "fork")
                .args(json!({"routes":["left","right"]}))
                .edge(Some("left"), "end")
                .edge(Some("right"), "choose"),
            Node::check("choose", "pick")
                .args(json!({"routes":["bypass"]}))
                .edge(Some("join"), "end")
                .edge(Some("bypass"), "other"),
            Node::effect("end", "audit"),
            Node::effect("other", "audit"),
        ],
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    let t = Trace::default();
    assert_eq!(p.run(&mut r, &t).await.unwrap(), Progress::Done);
    assert_eq!(*t.0.lock().unwrap(), ["start", "choose", "other", "end"]);
}

#[test]
fn schema_round_trips_fields_join_and_optional_args() {
    let cards = Cards::new()
        .field(Op::Input, "account", "login", "string", false)
        .optional(Op::Input, "account", "pin", "string", true)
        .arg(Op::Input, "account", "region", "string", false, false);
    let schema = cards.schema();
    let operation = &schema["operations"]["input"][0];
    let card: Card = serde_json::from_value(operation.clone()).unwrap();
    assert_eq!(
        card.fields,
        cards.card(Op::Input, "account").unwrap().fields
    );
    assert!(card.fields["pin"].secret && !card.fields["pin"].required);
    let variant = &schema["properties"]["nodes"]["items"]["oneOf"][0];
    assert!(
        !variant["required"]
            .as_array()
            .unwrap()
            .contains(&json!("args"))
    );
    for join in variant["properties"]["join"]["enum"].as_array().unwrap() {
        let config: PipelineConfig = serde_json::from_value(
            json!({"start":"a","nodes":[{"id":"a","type":"input","code":"account","join":join}]}),
        )
        .unwrap();
        config.compile_with(&cards).unwrap();
        let serialized = serde_json::to_value(config).unwrap();
        let value = &serialized["nodes"][0];
        assert_eq!(&value["join"], join);
        for key in ["input", "fields", "args", "limit", "timeout", "idempotency"] {
            assert!(value.get(key).is_none());
        }
    }
    let required = Cards::new().arg(Op::Effect, "audit", "name", "string", true, false);
    assert!(
        required.schema()["properties"]["nodes"]["items"]["oneOf"][0]["required"]
            .as_array()
            .unwrap()
            .contains(&json!("args"))
    );
    assert!(config("audit").compile_with(&required).is_err());
    assert!(
        config("audit")
            .compile_with(&Cards::new().arg(Op::Effect, "audit", "name", "typo", false, false))
            .is_err()
    );
}

#[tokio::test]
async fn shared_branch_does_not_repeat_any_or_replace_its_input() {
    let pipeline = Pipeline::new(
        "fork",
        vec![
            Node::check("fork", "split")
                .args(json!({"routes":["fast","slow"]}))
                .edge(Some("fast"), "first")
                .edge(Some("slow"), "shared"),
            Node::check("first", "fast")
                .args(json!({"result":{"source":"first"}}))
                .edge(None::<String>, "accept"),
            Node::check("shared", "slow")
                .args(json!({"routes":["join","log"],"result":{"source":"second"}}))
                .edge(Some("join"), "accept")
                .edge(Some("log"), "log"),
            Node::effect("accept", "ok").join(Join::Any),
            Node::effect("log", "audit"),
        ],
    );
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let trace = Trace::default();
    for _ in 0..3 {
        pipeline.execute(&mut run, &trace).await.unwrap();
    }
    assert_eq!(run.payloads["accept"]["source"], "first");
    assert_eq!(
        pipeline.run(&mut run, &trace).await.unwrap(),
        Progress::Done
    );
    assert_eq!(
        *trace.0.lock().unwrap(),
        ["fork", "first", "shared", "accept", "log"]
    );
}

#[tokio::test]
async fn exhausted_budget_stops_before_running_or_claiming_an_effect() {
    let pipeline = Pipeline::new(
        "check",
        vec![
            Node::check("check", "allow").edge(None::<String>, "send"),
            Node::effect("send", "send").once(true),
        ],
    )
    .max_steps(1);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let trace = Trace::default();
    pipeline.execute(&mut run, &trace).await.unwrap();
    let store = Store::default();
    let mut copy = run.clone();
    assert!(matches!(
        pipeline
            .execute_with(&mut run, &trace, &store)
            .await
            .unwrap(),
        Progress::Deny { .. }
    ));
    assert!(matches!(
        pipeline.execute(&mut copy, &trace).await.unwrap(),
        Progress::Deny { .. }
    ));
    assert_eq!(*trace.0.lock().unwrap(), ["check"]);
    assert_eq!(store.1.load(Ordering::SeqCst), 0);
    assert!(
        pipeline
            .restore(&serde_json::to_vec(&run).unwrap(), 1)
            .is_ok()
    );
}

#[tokio::test]
async fn invalid_effect_route_cancels_without_saving() {
    let pipeline = Pipeline::new(
        "audit",
        vec![
            Node::effect("audit", "audit")
                .once(true)
                .args(json!({"routes":["missing"]})),
        ],
    );
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let store = Store::default();
    assert!(
        pipeline
            .execute_with(&mut run, &Trace::default(), &store)
            .await
            .is_err()
    );
    assert!(store.0.lock().unwrap().is_none());
    assert_eq!(store.2.load(Ordering::SeqCst), 1);
    assert_eq!(run.current.as_deref(), Some("audit"));
    assert!(run.effects.is_empty());
}

#[tokio::test]
async fn custom_secret_is_not_forwarded_or_persisted_after_verification() {
    let mut verify = Node::verify("v", "card").edge(None::<String>, "next");
    verify
        .input
        .insert("pin".into(), Field::new("string", true));
    let pipeline = Pipeline::new(
        "in",
        vec![
            Node::input("in", vec!["pin".into()]).edge(None::<String>, "v"),
            verify.args(json!({"result":{"ok":true}})),
            Node::effect("next", "audit"),
        ],
    );
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "in".into(),
                data: json!({"pin":"hidden-value"}),
                at: 1,
            },
        )
        .unwrap();
    assert_eq!(run.payloads["v"]["pin"], "hidden-value");
    assert!(!format!("{run:?}").contains("hidden-value"));
    assert!(serde_json::to_vec(&run).is_err());
    let trace = Trace::default();
    let mut cleared = run.clone();
    cleared.clear();
    let mut cleared = pipeline
        .restore(&serde_json::to_vec(&cleared).unwrap(), 1)
        .unwrap();
    assert!(
        matches!(pipeline.run(&mut cleared, &trace).await.unwrap(), Progress::Need{node,..} if node=="v")
    );
    pipeline.execute(&mut run, &trace).await.unwrap();
    assert_eq!(run.payloads["next"], json!({"ok":true}));
    assert!(
        !serde_json::to_string(&run)
            .unwrap()
            .contains("hidden-value")
    );
}

#[test]
fn clear_redacts_custom_names_in_every_context_section() {
    let pipeline = Pipeline::new("input", vec![Node::input("input", vec!["name".into()])]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    run.sensitive.insert("pin".into());
    let secret = json!([{"pin":"hidden-value","visible":1}]);
    for part in 0..4 {
        match part {
            0 => run.context.request = secret.clone(),
            1 => {
                run.context.meta.insert("extra".into(), secret.clone());
            }
            2 => {
                run.context.meta.insert("pin".into(), json!("hidden-value"));
            }
            _ => run.context.evidence.push(pipeline::Evidence {
                node: "input".into(),
                at: 1,
                data: secret.clone(),
            }),
        }
        assert!(serde_json::to_vec(&run).is_err());
        run.clear();
        assert!(
            !serde_json::to_string(&run)
                .unwrap()
                .contains("hidden-value")
        );
    }
    assert_eq!(run.context.request[0]["visible"], 1);
    run.run_id = " ".into();
    assert!(
        pipeline
            .restore(&serde_json::to_vec(&run).unwrap(), 1)
            .is_err()
    );
}

#[tokio::test]
async fn bounded_any_loop_keeps_its_budget_across_restore() {
    let pipeline = Pipeline::new(
        "start",
        vec![
            Node::check("start", "begin").edge(None::<String>, "attempt"),
            Node::check("attempt", "again")
                .limit(2)
                .join(Join::Any)
                .edge(None::<String>, "back"),
            Node::check("back", "loop")
                .limit(2)
                .edge(None::<String>, "attempt"),
        ],
    );
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let trace = Trace::default();
    for _ in 0..3 {
        pipeline.execute(&mut run, &trace).await.unwrap();
    }
    let mut restored = pipeline
        .restore(&serde_json::to_vec(&run).unwrap(), 1)
        .unwrap();
    assert!(matches!(
        pipeline.run(&mut restored, &trace).await.unwrap(),
        Progress::Deny { .. }
    ));
    assert_eq!(
        *trace.0.lock().unwrap(),
        ["start", "attempt", "back", "attempt", "back"]
    );
}

#[test]
fn overlapping_cycles_require_a_limit_on_every_member() {
    let pipeline = Pipeline::new(
        "a",
        vec![
            Node::check("a", "choice")
                .limit(2)
                .edge(Some("left"), "b")
                .edge(Some("right"), "c"),
            Node::check("b", "loop").limit(2).edge(None::<String>, "a"),
            // c → b → a → c 也构成循环，尽管遍历左支时已经访问过 b。
            Node::check("c", "loop").edge(None::<String>, "b"),
        ],
    );
    assert!(pipeline.validate().is_err());
}

#[test]
fn preflight_and_compilation_apply_the_same_graph_rules() {
    let cards = Cards::new().add(Op::Effect, "audit");
    for value in [
        json!({"start":"missing","nodes":[{"id":"a","type":"effect","code":"audit"}]}),
        json!({"start":"a","nodes":[{"id":"a","type":"effect","code":"audit","edges":[{"to":"missing"}]}]}),
        json!({"start":"a","nodes":[{"id":"a","type":"effect","code":"audit","edges":[{"to":"a"}]}]}),
        json!({"version":2,"start":"a","nodes":[{"id":"a","type":"effect","code":"audit"}]}),
    ] {
        let config: PipelineConfig = serde_json::from_value(value).unwrap();
        assert!(cards.validate(&config).is_err());
        assert!(config.compile_with(&cards).is_err());
    }
    let mut node = Node::verify("v", "card");
    node.input.insert("pin".into(), Field::new("typo", true));
    assert!(Pipeline::new("v", vec![node]).validate().is_err());
}

#[tokio::test]
async fn a_runner_supplying_input_must_follow_the_same_contract_as_resume() {
    let input =
        Node::input("in", vec!["account".into()]).args(json!({"result":{"unexpected":"value"}}));
    let pipeline = Pipeline::new("in", vec![input]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    assert!(pipeline.execute(&mut run, &Trace::default()).await.is_err());
    assert_eq!(run.current.as_deref(), Some("in"));
    assert!(run.completed.is_empty());
}

#[test]
fn restore_rejects_conflicting_queue_entries_and_empty_runs() {
    let pipeline = fork(Join::All, json!(["left", "right"]), false);
    let (run, _) = pipeline.start(Context::default()).unwrap();
    for (key, value) in [
        ("ready", json!(["start"])),
        ("cancelled", json!(["start"])),
        ("activated", json!([])),
        ("submitted", json!(["start"])),
    ] {
        let mut saved = serde_json::to_value(&run).unwrap();
        saved[key] = value;
        assert!(
            pipeline
                .restore(&serde_json::to_vec(&saved).unwrap(), 1)
                .is_err()
        );
    }
    assert!(pipeline.max_steps(0).validate().is_err());
}

#[tokio::test]
async fn required_failure_stops_queued_effects_and_keeps_the_original_error() {
    let p = Pipeline::new(
        "fork",
        vec![
            Node::check("fork", "fork")
                .args(json!({"routes":["a","b"]}))
                .edge(Some("a"), "password")
                .edge(Some("b"), "notify"),
            Node::check("password", "password")
                .args(json!({"fail":true}))
                .edge(None::<String>, "audit"),
            Node::effect("notify", "notify").edge(None::<String>, "audit"),
            Node::effect("audit", "audit"),
        ],
    );
    let trace = Trace::default();
    let (mut run, _) = p.start(Context::default()).unwrap();
    let denied = p.run(&mut run, &trace).await.unwrap();
    assert_eq!(
        denied,
        Progress::Deny {
            node: "password".into(),
            reason: Reason::Custom("denied".into())
        }
    );
    assert_eq!(*trace.0.lock().unwrap(), ["fork", "password"]);
    assert_eq!(p.run(&mut run, &trace).await.unwrap(), denied);
}

#[tokio::test]
async fn all_keeps_distinct_fields_and_rejects_ambiguous_values() {
    for conflict in [false, true] {
        let p = Pipeline::new(
            "split",
            vec![
                Node::check("split", "fork")
                    .args(json!({"routes":["a","b"]}))
                    .edge(Some("a"), "left")
                    .edge(Some("b"), "right"),
                Node::check("left", "left")
                    .args(json!({"result":{"a":1}}))
                    .edge(None::<String>, "join"),
                Node::check("right", "right")
                    .args(json!({"result":if conflict {json!({"a":2})}else{json!({"b":2})}}))
                    .edge(None::<String>, "join"),
                Node::effect("join", "audit"),
            ],
        );
        let (mut r, _) = p.start(Context::default()).unwrap();
        let trace = Trace::default();
        for _ in 0..3 {
            p.execute(&mut r, &trace).await.unwrap();
        }
        if !conflict {
            assert_eq!(r.payloads["join"], json!({"a":1,"b":2}));
        }
        let progress = p.run(&mut r, &trace).await.unwrap();
        if conflict {
            assert!(matches!(progress, Progress::Deny { .. }));
            assert!(!r.completed.contains("join"));
        } else {
            assert_eq!(progress, Progress::Done);
            assert!(!r.payloads.contains_key("join"));
        }
    }
}

#[test]
fn input_has_no_runner_to_choose_a_named_route() {
    let p = Pipeline::new(
        "input",
        vec![
            Node::input("input", vec!["phone".into()]).edge(Some("ok"), "next"),
            Node::issue("next", "sms"),
        ],
    );
    assert!(p.validate().is_err());
}

#[tokio::test]
async fn denial_cannot_be_overridden_by_any_or_effect_replay() {
    #[derive(Default)]
    struct Policy(Trace);
    impl Runner for Policy {
        async fn run(&self, node: &Node, ctx: &Context) -> Result<Output> {
            if node.id == "block" {
                return Ok(Output::Deny {
                    route: Some("audit".into()),
                    reason: Reason::Custom("policy".into()),
                    data: json!({"denied":true}),
                    at: 1,
                });
            }
            self.0.run(node, ctx).await
        }
    }
    let p = Pipeline::new(
        "fork",
        vec![
            Node::check("fork", "both")
                .args(json!({"routes":["deny","other"]}))
                .edge(Some("deny"), "block")
                .edge(Some("other"), "backup"),
            Node::check("block", "policy")
                .edge(Some("audit"), "log")
                .edge(None::<String>, "join"),
            Node::effect("backup", "other").edge(None::<String>, "join"),
            Node::effect("join", "success").join(Join::Any),
            Node::effect("log", "audit").once(true),
        ],
    );
    let store = Store::default();
    let runner = Policy::default();
    let (mut r, _) = p.start(Context::default()).unwrap();
    p.execute(&mut r, &runner).await.unwrap();
    p.execute(&mut r, &runner).await.unwrap();
    assert_eq!(r.current.as_deref(), Some("log"));
    let mut invalid = r.clone();
    invalid.pending_denial = Some(("fork".into(), Reason::Custom("wrong source".into())));
    assert!(
        p.restore(&serde_json::to_vec(&invalid).unwrap(), 1)
            .is_err()
    );
    let bytes = serde_json::to_vec(&r).unwrap();
    for _ in 0..2 {
        let mut copy = p.restore(&bytes, 1).unwrap();
        let denied = p.run_with(&mut copy, &runner, &store).await.unwrap();
        assert_eq!(
            denied,
            Progress::Deny {
                node: "block".into(),
                reason: Reason::Custom("policy".into())
            }
        );
        let mut final_state = p.restore(&serde_json::to_vec(&copy).unwrap(), 1).unwrap();
        assert_eq!(p.run(&mut final_state, &runner).await.unwrap(), denied);
    }
    assert!(store.0.lock().unwrap().is_some());
    assert_eq!(store.2.load(Ordering::SeqCst), 0);
    assert_eq!(*runner.0.0.lock().unwrap(), ["fork", "log"]);
}

#[tokio::test]
async fn any_skips_failed_branch_intermediates_and_preserves_final_failure() {
    for both_fail in [false, true] {
        let p = Pipeline::new(
            "fork",
            vec![
                Node::check("fork", "both")
                    .args(json!({"routes":["a","b"]}))
                    .edge(Some("a"), "first")
                    .edge(Some("b"), "second"),
                Node::check("first", "first")
                    .args(json!({"fail":true}))
                    .edge(None::<String>, "skip"),
                Node::effect("skip", "skip").edge(None::<String>, "join"),
                Node::check("second", "second")
                    .args(json!({"fail":both_fail}))
                    .edge(None::<String>, "join"),
                Node::effect("join", "log").join(Join::Any),
            ],
        );
        let (mut run, _) = p.start(Context::default()).unwrap();
        let trace = Trace::default();
        let result = p.run(&mut run, &trace).await.unwrap();
        if both_fail {
            assert_eq!(
                result,
                Progress::Deny {
                    node: "second".into(),
                    reason: Reason::Custom("denied".into())
                }
            );
        } else {
            assert_eq!(result, Progress::Done);
        }
        assert!(!trace.0.lock().unwrap().iter().any(|node| node == "skip"));
    }
}

#[test]
fn passkey_state_exception_is_scoped_and_bounded() {
    for (kind, key, size, allowed) in [
        ("passkey", "state", 256 * 1024, true),
        ("passkey", "state", 256 * 1024 + 1, false),
        ("passkey", "other", 8193, false),
        ("custom", "state", 8193, false),
    ] {
        for input in [true, false] {
            let mut nodes = vec![Node::verify("verify", kind)];
            if input {
                nodes.push(Node::input("input", vec![key.into()]).edge(None::<String>, "verify"));
            }
            let id = if input { "input" } else { "verify" };
            let p = Pipeline::new(id, nodes);
            let (mut r, _) = p.start(Context::default()).unwrap();
            let result = p.resume(
                &mut r,
                Event::Input {
                    node: id.into(),
                    data: json!({(key):"x".repeat(size)}),
                    at: 1,
                },
            );
            assert_eq!(result.is_ok(), allowed);
            if allowed {
                assert!(serde_json::to_vec(&r).is_err());
                r.clear();
                p.restore(&serde_json::to_vec(&r).unwrap(), 1).unwrap();
            } else {
                assert_eq!(r.steps, 0);
            }
        }
    }
}

#[test]
fn passkey_input_alias_is_cleared_before_persistence() {
    let p = Pipeline::new(
        "entry",
        vec![
            Node::input("entry", vec!["input".into()]).edge(None::<String>, "verify"),
            Node::verify("verify", "passkey"),
        ],
    );
    let (mut run, _) = p.start(Context::default()).unwrap();
    p.resume(
        &mut run,
        Event::Input {
            node: "entry".into(),
            data: json!({"input":"test-response"}),
            at: 1,
        },
    )
    .unwrap();
    assert!(serde_json::to_vec(&run).is_err());
    run.clear();
    let bytes = serde_json::to_vec(&run).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("test-response"));
    p.restore(&bytes, 1).unwrap();
}

#[test]
fn input_schema_permits_only_one_default_edge() {
    let cards = Cards::new().field(Op::Input, "form", "account", "string", false);
    let schema = cards.schema();
    let edges = &schema["properties"]["nodes"]["items"]["oneOf"][0]["properties"]["edges"];
    assert_eq!(edges["maxItems"], 1);
    assert_eq!(edges["items"]["properties"]["route"]["type"], "null");
}

#[tokio::test]
async fn limited_effect_releases_lease_and_still_respects_global_budget() {
    struct Waiting;
    impl Runner for Waiting {
        async fn run(&self, _: &Node, _: &Context) -> Result<Output> {
            Ok(Output::Fail {
                reason: Reason::Limited { retry_after: None },
                retry: false,
            })
        }
    }
    let p = Pipeline::new(
        "send",
        vec![Node::effect("send", "sms.send").once(true).limit(1)],
    )
    .max_steps(2);
    let (mut run, _) = p.start(Context::default()).unwrap();
    let store = Store::default();
    for _ in 0..2 {
        assert_eq!(
            p.run_with(&mut run, &Waiting, &store).await.unwrap(),
            Progress::Retry {
                node: "send".into(),
                reason: Reason::Limited { retry_after: None }
            }
        );
        assert_eq!(run.visits["send"], 1);
        assert!(run.attempts.is_empty());
    }
    assert_eq!(
        p.run_with(&mut run, &Waiting, &store).await.unwrap(),
        Progress::Deny {
            node: "send".into(),
            reason: Reason::StepLimit
        }
    );
    assert_eq!(store.1.load(Ordering::SeqCst), 2);
    assert_eq!(store.2.load(Ordering::SeqCst), 2);
    assert!(store.0.lock().unwrap().is_none());
}

#[test]
fn structured_reasons_keep_their_wire_format() {
    for (reason, expected) in [
        (
            Reason::InvalidCredentials,
            json!({"code":"invalid_credentials"}),
        ),
        (Reason::InvalidCode, json!({"code":"invalid_code"})),
        (Reason::ExpiredCode, json!({"code":"expired_code"})),
        (
            Reason::Limited {
                retry_after: Some(30),
            },
            json!({"code":"limited","details":{"retry_after":30}}),
        ),
        (
            Reason::Locked { retry_after: None },
            json!({"code":"locked","details":{"retry_after":null}}),
        ),
        (
            Reason::Custom("policy".into()),
            json!({"code":"custom","details":"policy"}),
        ),
    ] {
        assert_eq!(serde_json::to_value(&reason).unwrap(), expected);
        assert_eq!(serde_json::from_value::<Reason>(expected).unwrap(), reason);
    }
    assert!(serde_json::from_value::<Reason>(json!("old error string")).is_err());
}

#[tokio::test]
async fn late_success_does_not_repeat_the_effect() {
    struct Slow(AtomicUsize);
    impl Runner for Slow {
        async fn run(&self, _: &Node, _: &Context) -> Result<Output> {
            self.0.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(1050)).await;
            Ok(Output::Pass {
                routes: vec![],
                data: Value::Null,
                identity: None,
                at: 1,
            })
        }
    }
    let p = Pipeline::new(
        "send",
        vec![Node::effect("send", "sms").once(true).timeout(1).retries(1)],
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    let runner = Slow(AtomicUsize::new(0));
    assert_eq!(p.run(&mut r, &runner).await.unwrap(), Progress::Done);
    assert_eq!(p.run(&mut r, &runner).await.unwrap(), Progress::Done);
    assert_eq!(runner.0.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reusable_config_scopes_a_named_effect_to_each_run() {
    #[derive(Default)]
    struct Log(Mutex<std::collections::HashMap<String, Effect>>);
    impl Effects for Log {
        async fn begin(&self, key: &str, _: u64) -> Result<Claim> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .map(Claim::Done)
                .unwrap_or(Claim::New {
                    lease: "one".into(),
                }))
        }
        async fn complete(&self, key: &str, _: &str, e: Effect) -> Result<()> {
            self.0.lock().unwrap().insert(key.into(), e);
            Ok(())
        }
        async fn cancel(&self, _: &str, _: &str) -> Result<()> {
            unreachable!()
        }
    }
    let p = Pipeline::new(
        "send",
        vec![Node::effect("send", "sms").idempotency("notice")],
    );
    let trace = Trace::default();
    let store = Log::default();
    for _ in 0..2 {
        let (mut r, _) = p.start(Context::default()).unwrap();
        let mut copy = r.clone();
        assert_eq!(
            p.run_with(&mut r, &trace, &store).await.unwrap(),
            Progress::Done
        );
        assert_eq!(
            p.run_with(&mut copy, &trace, &store).await.unwrap(),
            Progress::Done
        );
    }
    assert_eq!(trace.0.lock().unwrap().len(), 2);
    assert_eq!(store.0.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn generic_runner_and_effects_can_move_between_threads() {
    fn spawn<R: Runner + 'static, E: Effects + 'static>(
        pipeline: Pipeline,
        mut run: Run,
        runner: R,
        effects: E,
    ) -> tokio::task::JoinHandle<Result<Progress>> {
        tokio::spawn(async move { pipeline.run_with(&mut run, &runner, &effects).await })
    }
    let p = Pipeline::new("log", vec![Node::effect("log", "audit").once(true)]);
    let (r, _) = p.start(Context::default()).unwrap();
    assert_eq!(
        spawn(p, r, Trace::default(), Store::default())
            .await
            .unwrap()
            .unwrap(),
        Progress::Done
    );
}
