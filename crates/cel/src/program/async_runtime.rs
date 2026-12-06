//! Concurrent async adapters for the cooperative runner.
use super::{Event, Program, ProgramLimits, Rule, RuleList, Runner};
use crate::{Code, Limits};
use alloc::{boxed::Box, string::String, vec, vec::Vec};
use core::{
    future::{Future, poll_fn},
    pin::Pin,
    task::Poll,
};

/// Futures may borrow the host, but own their call parameters. Implementations
/// can use interior mutability to manage several simultaneous operations.
pub trait AsyncHost {
    /// Create a future for a call with owned parameters and a correlated result.
    fn call(
        &self,
        list: usize,
        component: i32,
        method: i32,
        params: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, i32>> + '_>>;
    /// Create a timer for an absolute monotonic millisecond deadline.
    fn sleep_until(&self, deadline: u64) -> Pin<Box<dyn Future<Output = ()> + '_>>;
    /// Read the monotonic clock in milliseconds.
    fn now_ms(&self) -> u64;
}

/// `Send`-safe concurrent async host contract for multi-threaded executors (such as Tokio).
pub trait SendAsyncHost: Sync {
    /// Create a `Send` future for a call with owned parameters and a correlated result.
    fn call(
        &self,
        list: usize,
        component: i32,
        method: i32,
        params: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, i32>> + Send + '_>>;
    /// Create a `Send` timer for an absolute monotonic millisecond deadline.
    fn sleep_until(&self, deadline: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
    /// Read the monotonic clock in milliseconds.
    fn now_ms(&self) -> u64;
}

struct Pending<F: ?Sized> {
    token: u64,
    component: i32,
    method: i32,
    future: Pin<Box<F>>,
}

async fn drive_async<'a, H, FCall, FSleep>(
    runner: &mut Runner,
    host: &'a H,
    now_ms: fn(&'a H) -> u64,
    start_call: fn(&'a H, usize, i32, i32, Vec<u8>) -> Pin<Box<FCall>>,
    start_sleep: fn(&'a H, u64) -> Pin<Box<FSleep>>,
) -> Result<Vec<Event>, Code>
where
    H: ?Sized + 'a,
    FCall: Future<Output = Result<Vec<u8>, i32>> + ?Sized + 'a,
    FSleep: Future<Output = ()> + ?Sized + 'a,
{
    let mut pending: Vec<Pending<FCall>> = Vec::new();
    let mut events = Vec::new();
    let mut timer: Option<(u64, Pin<Box<FSleep>>)> = None;
    loop {
        let deadline = loop {
            match runner.poll(now_ms(host)) {
                Event::Call {
                    token,
                    list,
                    component,
                    method,
                    params,
                } => pending.push(Pending {
                    token,
                    component,
                    method,
                    future: start_call(host, list, component, method, params),
                }),
                event @ (Event::Complete { .. } | Event::Failed { .. }) => events.push(event),
                Event::Sleep { until_ms } => break until_ms,
                Event::Finished => return Ok(events),
            }
        };
        pending.retain(|call| runner.is_pending(call.token));
        if timer.as_ref().map(|t| t.0) != Some(deadline) {
            timer = if deadline == u64::MAX {
                None
            } else {
                Some((deadline, start_sleep(host, deadline)))
            };
        }
        let completed = poll_fn(|cx| {
            for (index, call) in pending.iter_mut().enumerate() {
                if let Poll::Ready(result) = call.future.as_mut().poll(cx) {
                    return Poll::Ready(Some((index, result)));
                }
            }
            if timer
                .as_mut()
                .is_some_and(|(_, future)| future.as_mut().poll(cx).is_ready())
            {
                return Poll::Ready(None);
            }
            Poll::Pending
        })
        .await;
        if let Some((index, result)) = completed {
            let call = pending.swap_remove(index);
            match runner.resume_at(
                now_ms(host),
                call.token,
                call.component,
                call.method,
                result.as_deref().map_err(|e| *e),
            ) {
                Ok(()) | Err(Code::NotFound) => {} // The deadline may have expired.
                Err(error) => return Err(error),
            }
        } else {
            timer = None;
        }
    }
}

/// Run until every list finishes, returning completion and failure events in
/// observation order. Dropping this future cancels outstanding host futures.
pub async fn run_async<'a, H: AsyncHost + ?Sized>(
    runner: &mut Runner,
    host: &'a H,
) -> Result<Vec<Event>, Code> {
    drive_async(
        runner,
        host,
        <H as AsyncHost>::now_ms,
        <H as AsyncHost>::call,
        <H as AsyncHost>::sleep_until,
    )
    .await
}

/// Run until every list finishes using a [`SendAsyncHost`], yielding a `Send` future.
/// Dropping this future cancels outstanding host futures.
pub async fn run_async_send<'a, H: SendAsyncHost + ?Sized>(
    runner: &mut Runner,
    host: &'a H,
) -> Result<Vec<Event>, Code> {
    drive_async(
        runner,
        host,
        <H as SendAsyncHost>::now_ms,
        <H as SendAsyncHost>::call,
        <H as SendAsyncHost>::sleep_until,
    )
    .await
}

/// Validate and asynchronously evaluate a single expression using a [`SendAsyncHost`].
pub async fn eval_async_send<H: SendAsyncHost + ?Sized>(
    ast: &[u8],
    vars: &[u8],
    limits: ProgramLimits,
    host: &H,
) -> Result<Vec<u8>, Code> {
    let ast_limits = Limits {
        max_depth: limits.max_frames.min(128) as u32,
        max_nodes: limits.max_nodes,
    };
    crate::check(ast, &ast_limits)?;
    crate::validate_data(vars, limits.max_frames.min(32) as u32)?;
    let program = Program {
        lists: vec![RuleList {
            name: String::from("eval"),
            context: vars.to_vec(),
            rules: vec![Rule::Eval { expr: ast.to_vec() }],
        }],
    };
    let mut runner = Runner::new(program, limits)?;
    let events = run_async_send(&mut runner, host).await?;
    for event in events {
        match event {
            Event::Complete { result, .. } => {
                crate::validate_data(&result, limits.max_frames.min(32) as u32)?;
                return Ok(result);
            }
            Event::Failed { error, .. } => return Err(error),
            _ => {}
        }
    }
    Err(Code::Malformed)
}
