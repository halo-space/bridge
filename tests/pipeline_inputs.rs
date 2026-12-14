use halo::bridge::*;
use serde_json::{Value, json};
use std::sync::Mutex;

#[derive(Default)]
struct Trace(Mutex<Vec<(String, Value)>>);

impl Runner for Trace {
    async fn run(&self, n: &Node, c: &Context) -> Result<Output> {
        self.0
            .lock()
            .unwrap()
            .push((n.id.clone(), c.data.get(&n.id).cloned().unwrap_or_default()));
        Ok(Output::Pass {
            routes: vec![],
            data: Value::Null,
            identity: None,
            at: 1,
        })
    }
}

fn enter(data: Value) -> Event {
    Event::Input {
        node: "form".into(),
        data,
        at: 1,
    }
}

#[tokio::test]
async fn required_inputs_are_checked_before_automatic_nodes_run() {
    for mut n in [
        Node::check("task", "custom"),
        Node::issue("task", "custom"),
        Node::effect("task", "custom").once(true),
    ] {
        n.input.insert("value".into(), Field::new("string", false));
        for data in [json!({}), json!({"value":1}), json!({"value":null})] {
            let p = Pipeline::new(
                "form",
                vec![
                    Node::input("form", vec![]).edge(None::<String>, "task"),
                    n.clone(),
                ],
            );
            let (mut r, _) = p.start(Context::default()).unwrap();
            p.resume(&mut r, enter(data)).unwrap();
            let trace = Trace::default();
            assert!(
                matches!(p.run(&mut r,&trace).await,Err(Error::AuthFailed(s)) if s.contains("value"))
            );
            assert!(trace.0.lock().unwrap().is_empty());
            assert!(r.effects.is_empty());
        }
    }
}

#[tokio::test]
async fn intermediate_checks_only_receive_declared_fields_and_forward_to_verifier() {
    let mut first = Node::check("a", "custom").edge(None::<String>, "b");
    first
        .input
        .insert("account".into(), Field::new("string", false));
    let mut second = Node::check("b", "custom").edge(None::<String>, "login");
    second.input = first.input.clone();
    let mut login = Node::verify("login", "password").edge(None::<String>, "end");
    login.input = first.input.clone();
    login
        .input
        .insert("password".into(), Field::new("string", true));
    let p = Pipeline::new(
        "form",
        vec![
            Node::input("form", vec!["account".into(), "password".into()])
                .edge(None::<String>, "a"),
            first,
            second,
            login,
            Node::effect("end", "custom"),
        ],
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    let input = json!({"account":"sam","password":"sample"});
    p.resume(&mut r, enter(input.clone())).unwrap();
    let trace = Trace::default();
    assert_eq!(p.run(&mut r, &trace).await.unwrap(), Progress::Done);
    let data = trace.0.lock().unwrap();
    for i in [0, 1, 3] {
        assert_eq!(data[i].1, json!({"account":"sam"}));
    }
    assert_eq!(data[2].1, input);
    assert!(!serde_json::to_string(&r).unwrap().contains("sample"));
}

#[tokio::test]
async fn long_path_retains_only_active_payloads_and_round_trips() {
    let mut nodes = vec![Node::input("form", vec!["note".into()]).edge(None::<String>, "0")];
    for i in 0..80 {
        nodes.push(Node::check(i.to_string(), "custom").edge(None::<String>, (i + 1).to_string()));
    }
    nodes.push(Node::input("80", vec!["next".into()]));
    let p = Pipeline::new("form", nodes);
    let (mut r, _) = p.start(Context::default()).unwrap();
    p.resume(&mut r, enter(json!({"note":"x".repeat(7200)})))
        .unwrap();
    assert!(
        matches!(p.run(&mut r,&Trace::default()).await.unwrap(),Progress::Need{node,..} if node=="80")
    );
    r.clear();
    let saved = serde_json::to_vec(&r).unwrap();
    let restored = p.restore(&saved, 1).unwrap();
    assert_eq!(restored.payloads.len(), 1);
    assert_eq!(restored.payloads["80"]["note"], "x".repeat(7200));
}

#[test]
fn oversized_snapshots_fail_before_storage() {
    let p = Pipeline::new("start", vec![Node::check("start", "custom")]);
    let (mut r, _) = p.start(Context::default()).unwrap();
    for i in 0..70 {
        let id = i.to_string();
        r.activated.insert(id.clone());
        r.payloads.insert(id, json!("x".repeat(8000)));
    }
    assert!(
        serde_json::to_vec(&r)
            .unwrap_err()
            .to_string()
            .contains("too large")
    );
}

struct NoLease;
impl Effects for NoLease {
    async fn begin(&self, _: &str, _: u64) -> Result<Claim> {
        panic!("invalid input must be rejected before acquiring a lease")
    }
    async fn complete(&self, _: &str, _: &str, _: Effect) -> Result<()> {
        unreachable!()
    }
    async fn cancel(&self, _: &str, _: &str) -> Result<()> {
        unreachable!()
    }
}

#[tokio::test]
async fn invalid_effect_never_acquires_a_lease() {
    let mut task = Node::effect("send", "notice").once(true);
    task.input
        .insert("recipient".into(), Field::new("string", false));
    let p = Pipeline::new("send", vec![task]);
    let (mut r, _) = p.start(Context::default()).unwrap();
    let result = p.run_with(&mut r, &Trace::default(), &NoLease).await;
    assert!(matches!(result,Err(Error::AuthFailed(s)) if s.contains("recipient")));
    assert_eq!(r.steps, 0);
}

#[tokio::test]
async fn clearing_during_checks_requests_only_the_removed_fields() {
    let p = Pipeline::new(
        "form",
        vec![
            Node::input("form", vec!["account".into(), "password".into()])
                .edge(None::<String>, "a"),
            Node::check("a", "guard").edge(None::<String>, "b"),
            Node::check("b", "guard").edge(None::<String>, "v"),
            Node::verify("v", "password"),
        ],
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    p.resume(&mut r, enter(json!({"account":"sam","password":"sample"})))
        .unwrap();
    let runner = Trace::default();
    p.execute(&mut r, &runner).await.unwrap();
    assert!(serde_json::to_vec(&r).is_err());
    r.clear();
    let mut r = p.restore(&serde_json::to_vec(&r).unwrap(), 1).unwrap();
    let result = p.run(&mut r, &runner).await.unwrap();
    assert!(matches!(result,Progress::Need{fields,..} if fields==["password"]));
    p.resume(
        &mut r,
        Event::Input {
            node: "v".into(),
            data: json!({"password":"replacement"}),
            at: 2,
        },
    )
    .unwrap();
    assert_eq!(p.run(&mut r, &runner).await.unwrap(), Progress::Done);
    assert_eq!(
        runner.0.lock().unwrap().last().unwrap().1,
        json!({"account":"sam","password":"replacement"})
    );
}
