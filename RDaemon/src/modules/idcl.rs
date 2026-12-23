use axum::extract::{Extension, Path, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};

use crate::domain::iam::AuthorizedPrincipal;
use crate::domain::idcl::{
    DeleteScriptRequest, IdclAuditView, IdclScriptView, SaveScriptRequest, TestScriptRequest,
    TestScriptResult,
};
use crate::error::AppError;
use crate::response::ApiResponse;
use crate::service::idcl_script_service::IdclScriptService;
use crate::state::AppState;

const MAX_SCRIPT_ID_BYTES: usize = 64;

/// IDCL 脚本 CRUD + 干跑测试 + 审计查询，挂载于 `/idcl/scripts`。脚本是事件驱动的受限
/// 脚本单元：编译期做词法/语法/类型检查，运行期在能力沙箱内消费系统事件并产生受管副作用
/// （日志/通知/单表 db 写）。鉴权由上游 API 授权中间件强制；写处理器额外要求授权主体，
/// 并在服务层消费 op-token 做写再授权。
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/bindings", get(list_bindings))
        .route("/runs", get(list_runs))
        .route("/scripts", get(list_scripts).post(save_script))
        // 静态兄弟 `/scripts/test` 先于 `/{id}` 模板注册：axum 优先静态匹配，故对 `/scripts/test`
        // 的请求绝不会落到 `get_script`。catalog 侧同序，保证授权匹配一致。
        .route("/scripts/test", axum::routing::post(test_script))
        .route("/scripts/{id}", get(get_script).delete(delete_script))
        .route("/scripts/{id}/audits", get(list_script_audits))
}

async fn list_bindings(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<crate::domain::idcl::BindingPageQuery>,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IdclScriptService::new(state).list_bindings(&query).await?,
    )))
}

async fn list_runs(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<crate::domain::idcl::RunPageQuery>,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IdclScriptService::new(state).list_runs(&query).await?,
    )))
}

/// 列出全部脚本（列表视图，不含事件绑定明细）。只读，仅需权限授权。
async fn list_scripts(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<IdclScriptView>>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IdclScriptService::new(state).list_scripts().await?,
    )))
}

/// 读取单个脚本详情（含事件绑定），或 404。只读。
async fn get_script(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<IdclScriptView>>, AppError> {
    let id = crate::security::input::normalize_identifier(&id, "script id", MAX_SCRIPT_ID_BYTES)?;
    Ok(Json(ApiResponse::ok(
        IdclScriptService::new(state).get_script(&id).await?,
    )))
}

/// 列出某脚本最近的受管副作用审计。只读。
async fn list_script_audits(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ApiResponse<Vec<IdclAuditView>>>, AppError> {
    let id = crate::security::input::normalize_identifier(&id, "script id", MAX_SCRIPT_ID_BYTES)?;
    Ok(Json(ApiResponse::ok(
        IdclScriptService::new(state).list_audits(&id).await?,
    )))
}

/// 创建或更新脚本。要求授权主体（上游中间件注入）；服务层消费 op-token（scope
/// `idcl.script.write`）再授权，编译+交叉校验后在单事务内落元数据/绑定/沙箱表。
async fn save_script(
    State(state): State<AppState>,
    Extension(_principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<crate::domain::StatusOrSave<SaveScriptRequest>>,
) -> Result<Json<ApiResponse<IdclScriptView>>, AppError> {
    let service = IdclScriptService::new(state);
    let result = match payload {
        crate::domain::StatusOrSave::Save(full) => service.save_script(&headers, *full).await?,
        crate::domain::StatusOrSave::Status(patch) => service.set_status(&headers, patch).await?,
    };
    Ok(Json(ApiResponse::ok(result)))
}

/// 删除脚本。服务层消费 op-token（scope `idcl.script.delete`）后，事务内删元数据/绑定并
/// drop 沙箱表。脚本不存在返回 404。
async fn delete_script(
    State(state): State<AppState>,
    Extension(_principal): Extension<AuthorizedPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DeleteScriptRequest>,
) -> Result<Json<ApiResponse<bool>>, AppError> {
    let id = crate::security::input::normalize_identifier(&id, "script id", MAX_SCRIPT_ID_BYTES)?;
    let deleted = IdclScriptService::new(state)
        .delete_script(&headers, &payload.op_token, &id)
        .await?;
    if !deleted {
        return Err(AppError::NotFound("脚本不存在".to_string()));
    }
    Ok(Json(ApiResponse::ok(true)))
}

/// 干跑测试脚本。要求授权主体；服务层消费 op-token（scope `idcl.script.test`）后，在
/// `CollectingHost`（纯内存、零真实副作用）上跑一次指定处理器，回传缓冲的日志/通知/db 写请求。
async fn test_script(
    State(state): State<AppState>,
    Extension(_principal): Extension<AuthorizedPrincipal>,
    headers: HeaderMap,
    Json(payload): Json<TestScriptRequest>,
) -> Result<Json<ApiResponse<TestScriptResult>>, AppError> {
    Ok(Json(ApiResponse::ok(
        IdclScriptService::new(state)
            .test_script(&headers, payload)
            .await?,
    )))
}
