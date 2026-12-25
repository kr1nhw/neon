//! console-redirect 入口确认后的第二次认证失败预算判定：只记账、不终止当前连接。
//!
//! 该入口在等控制台确认之前就 flush 了 `AuthenticationOk`/`ParameterStatus`/notice，
//! 客户端据此已经认为登录成功；回执后按控制面下发的 `auth_guard` 再判一次预算时，
//! 命中不能按口令错误断开这条会话——否则客户端看到的是「密码被改」而不是「被节流」，
//! 且一条已确认成功的控制台登录被判失败。
//!
//! 因此第二次判定命中只做两件事：落一条 `event=auth_budget_deferred` 结构化事件，
//! 并累加 `admission_auth_budget_deferred_total`。它不 sleep、不写错误帧、不计入
//! `admission_rejected_total`；连接按认证成功收尾，拒绝效果留给同来源的下一条连接。
//!
//! 判定与水位的收口仍在 [`AdmissionRuntime`]（读水位、登记 1s 回读的 IP、停机开关），
//! 本模块只负责「命中后不拒绝」的收尾。

use crate::admission::runtime::AdmissionRuntime;
use crate::admission::{AdmissionEvent, AdmissionStage};
use crate::context::RequestContext;
use crate::control_plane::messages::AuthGuardPolicy;

/// console 入口确认后的第二次预算判定；命中只记账，不终止当前连接。
///
/// `confirmed_role` 取控制台回执确认的角色（`user_info.user`）：role 维预算键与事件的
/// `role` 都用它。启动报文里的用户名为未认证客户端自报值，只作为事件的 `startup_role`
/// 审计字段，**不进入预算键**。
pub(crate) fn defer_console_auth_budget(
    admission: &AdmissionRuntime,
    ctx: &RequestContext,
    policy: Option<&AuthGuardPolicy>,
    confirmed_role: &str,
    startup_role: &str,
) {
    let src_ip = ctx.peer_addr().to_string();
    let scope = ctx.budget_scope();
    let Some(hit) =
        admission.defer_console_auth_budget(ctx, policy, &src_ip, &scope, confirmed_role)
    else {
        return;
    };
    crate::logging::log_admission_event(
        AdmissionStage::AuthFailBudget,
        AdmissionEvent::deferred(
            ctx,
            hit.active(),
            hit.limit(),
            &scope,
            ctx.budget_scope_known(),
            confirmed_role,
            startup_role,
        ),
    );
}
