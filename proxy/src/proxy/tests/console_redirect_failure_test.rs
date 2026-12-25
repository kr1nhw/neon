//! console-redirect 入口的认证失败：记独立的 console 维，不进口令失败的来源 IP 维。
//!
//! 该入口没有口令校验，控制台回执也只有成功结果；用户没走完认证（被拒绝或放弃）在 proxy 侧
//! 表现为确认超时。这类失败与「口令错了」不是一回事：控制台变慢或一轮连接池整点超时会同时
//! 产生十几条确认超时，若写进口令失败的来源 IP 维（阈值 10/min），同一 NAT 出口上口令正确的
//! TCP 连接会在认证前被一起拒掉。因此 console 入口记账写 `lb:authfail:console:ip:<ip>`、
//! 判定读这一维（阈值 30/min），口令失败维只由真实凭证校验失败写入。
//!
//! 入口用例直接驱动生产收尾函数 `report_console_auth_failure`（认证结果由用例给出）与生产
//! 判定函数 `auth_budget_gate`，断言因此落在生产的记账与判定路径上。

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;

use super::{admission_config, test_ip};
use crate::admission::AdmissionEntry;
use crate::admission::runtime::AdmissionRuntime;
use crate::auth::AuthError;
use crate::auth::backend::ConsoleRedirectError;
use crate::context::RequestContext;
use crate::control_plane::messages::AuthGuardPolicy;
use crate::intern::ProjectIdInt;
use crate::pglb::ClientRequestError;
use crate::pqproto::BeMessage;
use crate::proxy::auth_budget_gate;
use crate::proxy::credential_failure::{
    record_credential_failure_and_delay, report_console_auth_failure,
};
use crate::stream::{PqStream, Stream};
use crate::types::ProjectId;
use crate::waiters::{RegisterError, WaitError};

const ROLE: &str = "app_console";
/// console 入口的来源 IP 维阈值（`--admission-auth-console-per-ip-failures-per-min` 默认值）。
const CONSOLE_LIMIT: u32 = 30;

fn confirmation_timeout() -> AuthError {
    AuthError::confirmation_timeout(Duration::from_secs(1).into())
}

fn reply_hangup() -> AuthError {
    AuthError::ConsoleRedirect(ConsoleRedirectError::WaiterWait(WaitError::Hangup))
}

fn fresh_runtime() -> Arc<AdmissionRuntime> {
    Arc::new(AdmissionRuntime::new(admission_config(50, 10 * 1024), None))
}

/// 库实例已知（`scope` 不再是占位 `-`）的请求上下文：role/global 维才参与判定。
fn ctx_with_project(project: &str) -> RequestContext {
    let ctx = RequestContext::test();
    let project: ProjectId = project.into();
    ctx.set_project_id(ProjectIdInt::from(&project));
    ctx
}

/// 策略段：role 维阈值压到 1（进程默认 10），用来把「同一角色的失败水位」打到阈值。
fn role_dim_policy() -> AuthGuardPolicy {
    AuthGuardPolicy {
        per_ip_failures_per_min: 1000,
        per_db_user_failures_per_min: 1,
        per_db_failures_per_min: 1000,
        backoff_base_ms: 100,
        backoff_max_ms: 5000,
        backoff_threshold: 3,
        fail_delay_base_ms: 100,
    }
}

/// 从客户端一侧读一次：读到报文 / 对端关闭 / 超时（无新字节）三态区分。
#[derive(Debug, PartialEq, Eq)]
enum WireRead {
    Bytes(Vec<u8>),
    Closed,
    Timeout,
}

async fn read_once(client: &mut tokio::io::DuplexStream, wait: Duration) -> WireRead {
    let mut buf = vec![0u8; 512];
    match tokio::time::timeout(wait, client.read(&mut buf)).await {
        Ok(Ok(0)) => WireRead::Closed,
        Ok(Ok(n)) => WireRead::Bytes(buf[..n].to_vec()),
        Ok(Err(_)) => WireRead::Closed,
        Err(_) => WireRead::Timeout,
    }
}

/// 走一次生产收尾，把认证结果回报给客户端。
async fn report_failure(rt: &AdmissionRuntime, error: AuthError) -> ClientRequestError {
    let (_client, server) = tokio::io::duplex(8192);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));
    report_console_auth_failure(rt, &RequestContext::test(), &mut stream, error).await
}

/// 按入口跑一次生产判定：`entry` 决定 IP 维读哪一份失败计数。
async fn budget_gate(
    rt: &AdmissionRuntime,
    entry: AdmissionEntry,
) -> Result<(), ClientRequestError> {
    let (_client, server) = tokio::io::duplex(8192);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));
    auth_budget_gate(rt, entry, &RequestContext::test(), &mut stream, ROLE, None).await
}

fn assert_reported(err: &ClientRequestError, what: &str) {
    assert!(
        matches!(err, ClientRequestError::ReportedError(_)),
        "{what} must still be reported to the client: {err:?}"
    );
}

/// 确认超时记 console 独立维：console 计数 +1，口令失败的来源 IP 维仍为 0。
#[tokio::test(start_paused = true)]
async fn confirmation_timeout_is_recorded_in_the_console_dimension_only() {
    let rt = fresh_runtime();
    let err = report_failure(&rt, confirmation_timeout()).await;
    assert_reported(&err, "a confirmation timeout");

    let ip = test_ip().to_string();
    assert_eq!(
        rt.console_failures_for_test(&ip),
        1,
        "a confirmation timeout must be counted in the console dimension"
    );
    assert_eq!(
        rt.password_ip_failures_for_test(&ip),
        0,
        "a confirmation timeout must not enter the password-failure IP dimension"
    );
}

/// 回执通道断开同属「认证未完成」，同样只记 console 维。
#[tokio::test(start_paused = true)]
async fn a_broken_console_reply_is_recorded_in_the_console_dimension() {
    let rt = fresh_runtime();
    let err = report_failure(&rt, reply_hangup()).await;
    assert_reported(&err, "a broken console reply");

    let ip = test_ip().to_string();
    assert_eq!(rt.console_failures_for_test(&ip), 1);
    assert_eq!(rt.password_ip_failures_for_test(&ip), 0);
}

/// console 确认超时 10 次：TCP 入口的口令失败 IP 维计数仍为 0，TCP 连接不被预算拒绝。
///
/// 把 console 记账改回写口令失败维（`record_credential_failure_and_delay`），口令失败维在
/// 第 10 次就达到 10/min，TCP 入口会被拒，下面两条断言同时失败。
#[tokio::test(start_paused = true)]
async fn ten_console_failures_do_not_reject_the_tcp_entry() {
    let rt = fresh_runtime();
    for _ in 0..10 {
        let err = report_failure(&rt, confirmation_timeout()).await;
        assert_reported(&err, "a confirmation timeout");
    }

    let ip = test_ip().to_string();
    assert_eq!(
        rt.password_ip_failures_for_test(&ip),
        0,
        "ten console confirmations must leave the password-failure IP dimension empty"
    );
    assert_eq!(rt.console_failures_for_test(&ip), 10);
    assert!(
        budget_gate(&rt, AdmissionEntry::Tcp).await.is_ok(),
        "a connection that authenticates with a correct password must not be rejected by the \
         console confirmations of the same source IP"
    );
}

/// console 维到阈值（30）才拒 console 入口；不到阈值时放行。
///
/// 把 console 判定改回读口令失败维（10/min），第 11 次就会拒，下面的「第 29 次仍放行」不成立；
/// 把阈值写死成 10 同样如此。
#[tokio::test(start_paused = true)]
async fn console_dimension_reaches_its_own_threshold() {
    let rt = fresh_runtime();
    for _ in 0..CONSOLE_LIMIT - 1 {
        let err = report_failure(&rt, confirmation_timeout()).await;
        assert_reported(&err, "a confirmation timeout");
    }
    assert!(
        budget_gate(&rt, AdmissionEntry::Console).await.is_ok(),
        "just below the console budget the entry must stay open"
    );

    let err = report_failure(&rt, confirmation_timeout()).await;
    assert_reported(&err, "the thirtieth confirmation timeout");

    let err = budget_gate(&rt, AdmissionEntry::Console)
        .await
        .expect_err("the console entry must be rejected once its own budget is reached");
    assert_reported(&err, "a console budget rejection");
    // 对客文案与其它认证失败一致（预算命中不改变文案）。
    assert!(
        budget_gate(&rt, AdmissionEntry::Tcp).await.is_ok(),
        "the console budget must not close the TCP entry"
    );
}

/// 正常口令错误只进口令失败维：console 维保持 0。
#[tokio::test(start_paused = true)]
async fn password_failures_stay_in_the_password_dimension() {
    let rt = fresh_runtime();
    let ctx = RequestContext::test();
    record_credential_failure_and_delay(&rt, &ctx, ROLE).await;

    let ip = test_ip().to_string();
    assert_eq!(rt.password_ip_failures_for_test(&ip), 1);
    assert_eq!(
        rt.console_failures_for_test(&ip),
        0,
        "a real password failure must not enter the console dimension"
    );
}

/// 断连、内部登记失败与授权拒绝不回写任何失败水位：console 维与口令失败维都为 0。
#[tokio::test(start_paused = true)]
async fn disconnects_internal_errors_and_refusals_are_not_recorded() {
    let rt = fresh_runtime();
    let errors = [
        AuthError::ConsoleRedirect(ConsoleRedirectError::Io(std::io::Error::other(
            "client went away",
        ))),
        AuthError::ConsoleRedirect(ConsoleRedirectError::WaiterRegister(
            RegisterError::Occupied("session".into()),
        )),
        AuthError::ip_address_not_allowed(test_ip()),
        AuthError::NetworkNotAllowed,
    ];
    for error in errors {
        let err = report_failure(&rt, error).await;
        assert_reported(&err, "a non-credential failure");
    }

    let ip = test_ip().to_string();
    assert_eq!(rt.console_failures_for_test(&ip), 0);
    assert_eq!(rt.password_ip_failures_for_test(&ip), 0);
}

/// 快照里某条序列的值（按行首前缀匹配，取行尾数值）。
fn metric_value(text: &str, prefix: &str) -> f64 {
    text.lines()
        .find(|line| line.starts_with(prefix))
        .and_then(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .unwrap_or(0.0)
}

/// 指定库实例上 `reason=auth_failed` 的拒绝计数（本文件各用例的 `db_id` 互不相同，避免并行干扰）。
fn auth_failed_rejections(text: &str, db_id: &str) -> f64 {
    let needle = format!("db_id=\"{db_id}\"");
    text.lines()
        .filter(|line| {
            line.starts_with("admission_rejected_total{")
                && line.contains("reason=\"auth_failed\"")
                && line.contains(&needle)
        })
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .sum()
}

/// 控制台回执之后命中第二次预算判定：不终止连接、不落拒绝计数，只落延后计数。
///
/// 生产入口此刻已经 flush 了 `AuthenticationOk`。命中若按口令错误拒绝，客户端会再收到一个
/// 错误帧（`'E'`），且拒绝计数 +1；本用例两条都会失败。
#[tokio::test(start_paused = true)]
async fn console_second_budget_hit_defers_after_authentication_ok() {
    use crate::admission::console_budget::defer_console_auth_budget;

    let rt = fresh_runtime();
    let ctx = ctx_with_project("db-real-id");
    rt.record_auth_failure(&test_ip().to_string(), "db-real-id", "confirmed_role");

    // 服务端已经发出控制台确认帧（生产入口在这之后才做第二次判定）。
    let _serial = deferred_budget_lock().await;
    let (mut client, server) = tokio::io::duplex(8192);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));
    stream.write_message(BeMessage::AuthenticationOk);
    stream
        .flush()
        .await
        .expect("the console confirmation frame must be flushed");
    let first = read_once(&mut client, Duration::from_millis(50)).await;
    assert!(
        matches!(&first, WireRead::Bytes(bytes) if bytes.first() == Some(&b'R')),
        "the fixture must send AuthenticationOk first: {first:?}"
    );

    let text = crate::metrics::snapshot_text();
    let rejected_before = auth_failed_rejections(&text, "db-real-id");
    let deferred_before = metric_value(&text, "admission_auth_budget_deferred_total");
    let rejections_before = rt.rejections_recorded_for_test();

    // 生产第二次判定：命中只记账，不 sleep、不发错误帧、不打断连接。
    defer_console_auth_budget(
        &rt,
        &ctx,
        Some(&role_dim_policy()),
        "confirmed_role",
        "startup_role",
    );

    let after = read_once(&mut client, Duration::from_millis(50)).await;
    assert!(
        matches!(after, WireRead::Timeout),
        "a confirmed console session must not receive an error frame after AuthenticationOk: {after:?}"
    );
    let text = crate::metrics::snapshot_text();
    assert_eq!(
        auth_failed_rejections(&text, "db-real-id"),
        rejected_before,
        "a deferred hit must not add to admission_rejected_total"
    );
    assert_eq!(
        rt.rejections_recorded_for_test(),
        rejections_before,
        "a deferred hit must not be recorded as an admission rejection"
    );
    assert_eq!(
        metric_value(&text, "admission_auth_budget_deferred_total"),
        deferred_before + 1.0,
        "a deferred hit must be counted as deferred"
    );
}

/// `admission_auth_budget_deferred_total` 是进程级计数器：读它的用例先取这把锁，断言的差值
/// 才只可能由被测调用满足，而不是被同时跑的另一个用例的记账顺手满足。
async fn deferred_budget_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: once_cell::sync::Lazy<tokio::sync::Mutex<()>> =
        once_cell::sync::Lazy::new(|| tokio::sync::Mutex::new(()));
    LOCK.lock().await
}

/// 第二次判定的 role 维键取控制台确认角色：启动报文自报值与回执角色不同时，只有确认角色
/// 的水位能让判定命中。
///
/// 另外锁住生产调用点：role 参数必须是 `user_info.user`，启动用户名只作为 `startup_role`
/// 审计字段传入（不得作为预算键）。
#[tokio::test(start_paused = true)]
async fn deferred_console_budget_keys_the_role_dimension_by_the_confirmed_role() {
    use crate::admission::console_budget::defer_console_auth_budget;

    let rt = fresh_runtime();
    let ctx = ctx_with_project("db-real-id");
    // 只有确认角色的 role 维水位达限；启动报文自报角色没有任何失败。
    let _serial = deferred_budget_lock().await;
    rt.record_auth_failure(&test_ip().to_string(), "db-real-id", "confirmed_role");

    let text = crate::metrics::snapshot_text();
    let deferred_before = metric_value(&text, "admission_auth_budget_deferred_total");
    defer_console_auth_budget(
        &rt,
        &ctx,
        Some(&role_dim_policy()),
        "confirmed_role",
        "startup_role",
    );
    assert_eq!(
        metric_value(
            &crate::metrics::snapshot_text(),
            "admission_auth_budget_deferred_total"
        ),
        deferred_before + 1.0,
        "the role dimension must be keyed by the confirmed console role"
    );

    let production = include_str!("../../console_redirect_proxy.rs");
    let call = production
        .split("defer_console_auth_budget(")
        .nth(1)
        .expect("the console entry must call the deferred budget judgement");
    assert!(
        call.contains("&user_info.user") && call.contains("&user,"),
        "the entry must pass the confirmed role as the budget key and the startup user for audit only"
    );
}
