//! 认证失败的统一收尾：记账、响应延迟注入与授权拒绝的对齐。
//!
//! 生产上有两个入口会走到这里——`proxy::handle_client`（TCP 代理）与
//! `console_redirect_proxy::handle_client`（console 重定向），两边记账的**维度不同**：
//!
//! - TCP 入口只有真实凭证校验失败（`PasswordFailed`）才记账，写口令失败的来源 IP 维
//!   `lb:authfail:ip:<ip>`（[`record_credential_failure_and_delay`]）；
//! - console-redirect 入口没有口令校验，确认超时与回执通道断开按认证失败记账，但只写**独立的
//!   console 维** `lb:authfail:console:ip:<ip>`（[`record_console_failure_and_delay`]）：
//!   控制台变慢、用户关页面、连接池整点超时都会批量产生确认超时，混进口令失败维会把同一 NAT
//!   出口上口令正确的 TCP 连接在认证前一起拒掉（自伤）。
//!
//! 两个维度的阈值也分开：口令失败按 `per_ip_failures_per_min`（默认 10/min），console 入口按
//! `auth_console_per_ip_failures_per_min`（默认 30/min）。退避公式与基础延迟共用；
//! 退避参数取**本次请求**生效的 `auth_guard`（端点策略段下发时由认证失败预算的第二次判定写进
//! 请求上下文，缺段/未判定时退回进程配置）。

use std::time::Duration;

use crate::admission::runtime::AdmissionRuntime;
use crate::auth;
use crate::context::RequestContext;

/// 记录一次真实凭证校验失败，并按本次请求生效的 `auth_guard` 注入响应延迟。
///
/// 预算作用域取 [`RequestContext::budget_scope`]（控制面 `project_id`，库未确定时为 `-`），
/// 失败计数记口令失败的来源 IP / 角色 / 库三维；console 入口的确认超时**不**走这里
/// （它写独立的 console 维，见 [`record_console_failure_and_delay`]）。
///
/// 延迟 = `max(统一基础延迟, 渐进退避)`：失败次数低于 `backoff_threshold` 时退避为 0、
/// 只剩基础延迟。只延迟响应，不改闸门判定，也不计认证退避次数/认证节流次数（那两个指标只统计「预算命中」）。
pub(crate) async fn record_credential_failure_and_delay(
    admission: &AdmissionRuntime,
    ctx: &RequestContext,
    role: &str,
) {
    let scope = ctx.budget_scope();
    let src_ip = ctx.peer_addr().to_string();
    let failures = admission.record_auth_failure(&src_ip, &scope, role);
    failure_delay_and_sleep(admission, ctx, failures).await;
}

/// 记录一次 console 入口的认证失败（确认超时 / 回执通道断开），并注入响应延迟。
///
/// 只写 console 独立维（`lb:authfail:console:ip:<ip>` + 本地 console 水位），不写口令失败的
/// 来源 IP 维：该入口没有口令校验，控制台变慢与连接池整点超时会批量产生确认超时，写进口令
/// 失败维会让同 NAT 出口的口令正确连接在认证前被拒。延迟公式与失败判定口径和 TCP 入口一致。
pub(crate) async fn record_console_failure_and_delay(
    admission: &AdmissionRuntime,
    ctx: &RequestContext,
) {
    let src_ip = ctx.peer_addr().to_string();
    let scope = ctx.budget_scope();
    let failures = admission.record_console_auth_failure(&src_ip, &scope);
    failure_delay_and_sleep(admission, ctx, failures).await;
}

/// 按本次请求生效的 `auth_guard` 计算失败响应延迟并注入。
///
/// 同一请求的判定与失败响应共用一份参数：策略段把退避调紧时，失败响应不得退回进程默认值。
async fn failure_delay_and_sleep(
    admission: &AdmissionRuntime,
    ctx: &RequestContext,
    failures: u32,
) {
    let guard = ctx
        .auth_guard_config()
        .unwrap_or_else(|| admission.auth_guard_config());
    let delay = crate::auth::failure_guard::failure_delay_from_guard(&guard, failures);
    sleep_unless_zero(delay).await;
}

/// 授权类拒绝（角色不在端点白名单）也注入同一条基线延迟。
///
/// 该路径既不是凭证失败（不能记账）也不是控制面故障：它按独立文案
/// `role "<name>" is not allowed to connect to this endpoint` 立即返回，此前与
/// 「口令错」之间存在稳定的时延差，可被用来判断某个用户名是否被授权。
/// 这里只补延迟、不改文案——文案是既有对客口径（帮助定位配置错误）。
pub(crate) async fn record_authorization_refusal_delay(
    admission: &AdmissionRuntime,
    ctx: &RequestContext,
) {
    let guard = ctx
        .auth_guard_config()
        .unwrap_or_else(|| admission.auth_guard_config());
    sleep_unless_zero(Duration::from_millis(guard.fail_delay_base_ms)).await;
}

async fn sleep_unless_zero(delay: Duration) {
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}

/// console-redirect 入口的认证失败是否回写失败水位。
///
/// 该入口没有口令校验，控制台回执也只有成功结果：用户没走完认证（被拒绝或放弃）都表现为等不到
/// 回执，即确认超时；回执通道断开（`WaiterWait`）同属「认证未完成」。两者等价于 TCP 入口的
/// 口令错误，按认证失败记账——但记的是 console 独立维（见 [`record_console_failure_and_delay`]）。
/// 断连（`Io`）与内部登记失败（`WaiterRegister`）不是凭证失败。
pub(crate) fn console_auth_failed(error: &auth::AuthError) -> bool {
    use crate::auth::backend::ConsoleRedirectError;

    matches!(
        error,
        auth::AuthError::ConfirmationTimeout(_)
            | auth::AuthError::ConsoleRedirect(ConsoleRedirectError::WaiterWait(_))
    )
}

/// console-redirect 入口的授权拒绝：控制台已认证通过，随后被 proxy 的访问策略拦下。
///
/// 不是凭证失败，不回写失败水位；只补基线延迟，避免与「确认超时」之间形成时延差。
pub(crate) fn console_authorization_refused(error: &auth::AuthError) -> bool {
    matches!(
        error,
        auth::AuthError::IpAddressNotAllowed(_) | auth::AuthError::NetworkNotAllowed
    )
}

/// console-redirect 入口的认证失败收尾：按错误类别记账或只补基线延迟，再把错误回报给客户端。
///
/// 生产调用点是 `console_redirect_proxy::handle_client`；入口用例直接驱动本函数（认证结果由
/// 用例给出），断言因此落在生产的记账路径上。对客文案不变（与 TCP 入口同一份失败文案），
/// 记账维度是本入口独立的 console 维。
pub(crate) async fn report_console_auth_failure<S>(
    admission: &AdmissionRuntime,
    ctx: &RequestContext,
    client: &mut crate::stream::PqStream<crate::stream::Stream<S>>,
    error: auth::AuthError,
) -> crate::pglb::ClientRequestError
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if console_auth_failed(&error) {
        record_console_failure_and_delay(admission, ctx).await;
    } else if console_authorization_refused(&error) {
        record_authorization_refusal_delay(admission, ctx).await;
    }
    crate::pglb::ClientRequestError::ReportedError(client.throw_error(error, Some(ctx)).await)
}
