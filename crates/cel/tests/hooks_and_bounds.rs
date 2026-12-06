#![cfg(feature = "program-host")]

use mesh_api::cbor::Writer;
use micro_cel::{
    Code, Limits, check, check_policy,
    host::translate::{CallTable, Schema, translate, translate_with_calls},
    program::{
        Event, Program, ProgramLimits, Rule, RuleList, Runner,
        async_runtime::{SendAsyncHost, eval_async_send, run_async_send},
    },
};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
};

fn list(name: &str, context: &[u8], rules: Vec<Rule>) -> RuleList {
    RuleList {
        name: name.into(),
        context: context.to_vec(),
        rules,
    }
}

fn eval_rule(src: &str, schema: &Schema) -> Rule {
    Rule::Eval {
        expr: translate(src, schema).unwrap(),
    }
}

#[derive(Default)]
struct SyncTestHost {
    now_ms: AtomicU64,
    state: Mutex<HostState>,
}

#[derive(Default)]
struct HostState {
    calls: Vec<(usize, i32, i32, Vec<u8>)>,
    wakers: Vec<Waker>,
}

impl SyncTestHost {
    fn advance(&self, ms: u64) {
        self.now_ms.store(ms, Ordering::SeqCst);
        let wakers = std::mem::take(&mut self.state.lock().unwrap().wakers);
        for w in wakers {
            w.wake();
        }
    }
}

impl SendAsyncHost for SyncTestHost {
    fn call(
        &self,
        list: usize,
        component: i32,
        method: i32,
        params: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, i32>> + Send + '_>> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .calls
                .push((list, component, method, params));
            Ok(vec![42u8])
        })
    }

    fn sleep_until(&self, deadline: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::poll_fn(move |cx| {
            if self.now_ms.load(Ordering::SeqCst) >= deadline {
                Poll::Ready(())
            } else {
                self.state.lock().unwrap().wakers.push(cx.waker().clone());
                Poll::Pending
            }
        }))
    }

    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

fn assert_send<T: Send>(value: &T) {
    let _ = value;
}

#[test]
fn send_async_host_and_eval_async_send_work_and_are_send() {
    let host = Arc::new(SyncTestHost::default());
    let mut calls = CallTable::new();
    calls.register_method("mesh-init", "status", 3, 1);
    calls.register_function("log", -1000, 1);
    let schema = Schema::parse("svc=1").unwrap();

    let ast = translate_with_calls(
        "svc.name.startsWith(\"web\") ? call(\"mesh-init\", \"status\", {\"name\": svc.name}) : log({\"msg\": \"skip\"})",
        &schema,
        &calls,
    )
    .unwrap();

    let mut vars_buf = [0u8; 128];
    let mut w = Writer::new(&mut vars_buf);
    w.map(1).uint(1).map(1).text("name").text("web-1");
    let vars = w.finish().unwrap().to_vec();

    let fut = Box::pin(eval_async_send(
        &ast,
        &vars,
        ProgramLimits::default(),
        &*host,
    ));
    assert_send(&fut);

    let mut fut = fut;
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let result = loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(res) => break res.unwrap(),
            Poll::Pending => host.advance(1),
        }
    };
    assert_eq!(result, vec![42u8]);
    drop(fut);
    let recorded = host.state.lock().unwrap().calls.clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].1, 3);
    assert_eq!(recorded[0].2, 1);

    let mut runner = Runner::new(
        Program {
            lists: vec![
                list("a", &vars, vec![Rule::Eval { expr: ast }]),
                list("b", &[0xa0], vec![eval_rule("1 + 1", &schema)]),
            ],
        },
        ProgramLimits::default(),
    )
    .unwrap();
    assert_eq!(runner.pc(0), Some(0));
    assert_eq!(runner.pc(1), Some(0));
    assert_eq!(runner.pc(2), None);

    let run_fut = Box::pin(run_async_send(&mut runner, &*host));
    assert_send(&run_fut);
    let mut run_fut = run_fut;
    let events = loop {
        match run_fut.as_mut().poll(&mut cx) {
            Poll::Ready(res) => break res.unwrap(),
            Poll::Pending => host.advance(2),
        }
    };
    assert_eq!(events.len(), 2);
    drop(run_fut);
    assert_eq!(runner.pc(0), Some(1));
    assert_eq!(runner.pc(1), Some(1));
}

#[test]
fn translator_supports_named_calls_namespace_methods_and_string_methods() {
    let schema = Schema::parse("svc=1").unwrap();
    let mut calls = CallTable::new();
    calls.register_method("mesh-init", "status", 3, 1);
    calls.register_method("mesh-init", "pressure", 3, 11);
    calls.register_function("log", -1000, 1);

    for expr in [
        "call(\"mesh-init\", \"status\", {\"name\": svc.name})",
        "call(\"mesh-init\", \"pressure\")",
        "mesh_init.status({\"name\": svc.name})",
        "mesh_init.pressure()",
        "log({\"msg\": \"hi\"})",
    ] {
        let ast = translate_with_calls(expr, &schema, &calls).unwrap();
        assert!(check(&ast, &Limits::default()).is_ok());
        assert_eq!(
            check_policy(&ast, &Limits::default()),
            Err(Code::Unsupported)
        );
    }

    let pure_ast = translate_with_calls(
        "svc.name.startsWith(\"web\") && svc.name.endsWith(\"1\") && svc.name.contains(\"eb\")",
        &schema,
        &calls,
    )
    .unwrap();
    assert!(check_policy(&pure_ast, &Limits::default()).is_ok());

    let dead_branch_call =
        translate_with_calls("false && log({\"msg\": \"dead\"})", &schema, &calls).unwrap();
    assert_eq!(
        check_policy(&dead_branch_call, &Limits::default()),
        Err(Code::Unsupported)
    );

    // Bare namespace without .method(...) must fail just like an unknown identifier.
    assert!(translate_with_calls("mesh_init", &schema, &calls).is_err());
    assert!(translate_with_calls("mesh_init.unknown", &schema, &calls).is_err());
    assert!(translate_with_calls("call(\"missing\", \"m\", {})", &schema, &calls).is_err());
}

#[test]
fn runner_pc_tracks_rule_progress_including_null_and_break_if() {
    let schema = Schema::parse("x=1").unwrap();
    let mut runner = Runner::new(
        Program {
            lists: vec![list(
                "seq",
                &[0xa0],
                vec![
                    Rule::Set {
                        tag: 10,
                        expr: translate("null", &schema).unwrap(),
                    },
                    Rule::BreakIf {
                        expr: translate("true", &schema).unwrap(),
                    },
                    Rule::Set {
                        tag: 11,
                        expr: translate("42", &schema).unwrap(),
                    },
                ],
            )],
        },
        ProgramLimits::default(),
    )
    .unwrap();

    assert_eq!(runner.pc(0), Some(0));
    loop {
        if matches!(runner.poll(0), Event::Finished) {
            break;
        }
    }
    // Executed rule 0 (Set tag 10 = null, pc: 0->1) and rule 1 (BreakIf = true leaves pc at 1).
    assert_eq!(runner.pc(0), Some(1));
}
