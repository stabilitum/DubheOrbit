use super::{ResultPage, authorize_change_input, tenant_change_error};
use crate::{
    domain::iam::AuthorizedPrincipal,
    error::AppError,
    response::ApiResponse,
    security::op_token_scope::PLATFORM_SHADOW_PREFIX,
    service::auth::{AuthService, SHADOW_COOKIE, session_id_from_headers},
    state::AppState,
};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, header::SET_COOKIE},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Start {
    username: String,
    reason: String,
    session_epoch: String,
    op_token: String,
}

type Switch = Result<(HeaderMap, Json<ApiResponse<Value>>), AppError>;

fn response(cookie: String, session: String) -> Switch {
    let mut headers = HeaderMap::new();
    headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(AppError::internal_from)?,
    );
    Ok((headers, Json(ApiResponse::ok(json!({"sessionId":session})))))
}

pub(super) async fn enter(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Path(code): Path<String>,
    headers: HeaderMap,
    Json(input): Json<Start>,
) -> Switch {
    if actor.shadow_id.is_some() || !crate::service::auth::valid_tenant_code(&code) {
        return Err(AppError::Forbidden("无法切换到指定租户".into()));
    }
    let target =
        crate::security::input::normalize_required_single_line(&input.username, "用户名", 128)?;
    let (epoch, reason) = authorize_change_input(
        &state,
        &headers,
        &input.session_epoch,
        &input.reason,
        &input.op_token,
        &format!("{PLATFORM_SHADOW_PREFIX}{}", code.to_ascii_lowercase()),
    )
    .await?;
    let mut tx = state.data_access.database().begin().await?;
    let sid: Uuid = sqlx::query_scalar("SELECT api.begin_shadow_login($1,$2,$3,$4,$5,$6,$7)")
        .bind(&actor.session_id)
        .bind(&code)
        .bind(epoch)
        .bind(target)
        .bind(reason)
        .bind(actor.session_expires_at)
        .bind(actor.authz_version)
        .fetch_one(&mut *tx)
        .await
        .map_err(
            |e| match e.as_database_error().and_then(|db| db.code()).as_deref() {
                Some("23505") => AppError::Conflict("请先退出当前影子会话".into()),
                Some("P0002") => AppError::NotFound("目标用户不可用".into()),
                _ => tenant_change_error(e),
            },
        )?;
    let sql = "SELECT tenant_id,subject_id,subject_version FROM api.shadow_binding($1)";
    let (tenant, subject, version): (Uuid, String, i64) =
        sqlx::query_as(sql).bind(sid).fetch_one(&mut *tx).await?;
    AuthService::new(state.clone())
        .identity_executor()
        .manage_shadow_session(&actor.session_id, sid, Some((tenant, &subject, version)))
        .await?;
    tx.commit().await?;
    response(
        format!("{SHADOW_COOKIE}={sid}; Path=/; Secure; HttpOnly; SameSite=Strict"),
        format!("shadow-{sid}"),
    )
}

pub(super) async fn exit(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
) -> Switch {
    let sid = actor.shadow_id.ok_or(AppError::Unauthorized)?;
    let token = session_id_from_headers(&headers, &state.config.backend.session.cookie_name)
        .ok_or(AppError::Unauthorized)?;
    let parent = AuthService::new(state.clone()).main_session_hash(&token)?;
    let mut tx = state.data_access.database().begin().await?;
    let ended: bool = sqlx::query_scalar("SELECT api.end_shadow_login($1,$2)")
        .bind(sid)
        .bind(&parent)
        .fetch_one(&mut *tx)
        .await?;
    if !ended {
        return Err(AppError::Unauthorized);
    }
    tx.commit().await?;
    // 主库撤销已生效。认证库暂不可用时仍需清除浏览器标记，残留绑定随父登录清理。
    if AuthService::new(state)
        .identity_executor()
        .manage_shadow_session(&parent, sid, None)
        .await
        .is_err()
    {
        tracing::warn!("影子会话已关闭，身份库绑定等待父登录清理");
    }
    response(
        format!("{SHADOW_COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict"),
        parent,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Visit {
    page: Option<String>,
    navigation_id: Option<Uuid>,
    device_id: Option<String>,
}

pub(super) async fn event(
    State(state): State<AppState>,
    Extension(actor): Extension<AuthorizedPrincipal>,
    Json(input): Json<Visit>,
) -> ResultPage {
    let sid = actor.shadow_id.ok_or(AppError::Unauthorized)?;
    let mut tx = state.data_access.database().begin().await?;
    let (action, summary, detail) = match (input.page, input.device_id) {
        (Some(page), None)
            if page.len() <= 192
                && page.starts_with('/')
                && page
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/-_".contains(&c)) =>
        {
            if let Some(id) = input.navigation_id {
                let inserted: bool =
                    sqlx::query_scalar("SELECT api.register_shadow_page($1,$2,$3)")
                        .bind(sid)
                        .bind(id)
                        .bind(&page)
                        .fetch_one(&mut *tx)
                        .await?;
                if !inserted {
                    tx.commit().await?;
                    return Ok(Json(ApiResponse::ok(Value::Null)));
                }
            }
            let name = match page.trim_end_matches('/') {
                "/system/user" => "用户管理",
                "/system/role" => "角色管理",
                "/system/dept" => "部门管理",
                "/assets/devices" => "设备管理",
                "/dashboard/workplace" => "工作台",
                "/dashboard/analysis" => "分析页",
                "/system/config" => "系统设置",
                "/dashboard/profile" => "个人中心",
                path => path,
            };
            (
                "shadow.page",
                format!("访问了{name}页面"),
                json!({"page":page,"navigationId":input.navigation_id}),
            )
        }
        (None, Some(device)) => {
            let id = crate::security::input::normalize_identifier(&device, "设备", 64)?;
            let name: String = sqlx::query_scalar("SELECT d.name FROM data.devices d JOIN data.readable_device_ids r ON (r.tenant_id,r.device_id)=(d.tenant_id,d.id) WHERE d.id=$1 AND d.tenant_id=data.session_tenant()")
                .bind(&id).fetch_optional(&mut *tx).await?.ok_or_else(|| AppError::NotFound("设备不可见".into()))?;
            (
                "shadow.device.open",
                format!(
                    "打开了资产「{}」",
                    name.chars().take(120).collect::<String>()
                ),
                json!({"deviceId":id}),
            )
        }
        _ => return Err(AppError::BadRequest("访问事件无效".into())),
    };
    sqlx::query("SELECT api.shadow_event($1,$2,$3,$4)")
        .bind(sid)
        .bind(action)
        .bind(summary)
        .bind(detail)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(ApiResponse::ok(Value::Null)))
}
