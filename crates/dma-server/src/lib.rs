//! Headless OpenAPI 3.1 REST server for `android-dma-rs` and `lilyco-webview`.

pub mod dto;
pub mod routes;

use axum::routing::{get, post};
use axum::{Json, Router};
use dma_scan::FuzzySession;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::ServeDir;
use utoipa::OpenApi;
use utoipa_scalar::{Scalar, Servable};

#[derive(Debug, Clone, Default)]
pub struct AppState {
    pub i18n_path: Option<PathBuf>,
    pub fuzzy_session: Arc<RwLock<Option<FuzzySession>>>,
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Android DMA Workbench API",
        version = "0.1.0",
        description = "Headless loopback OpenAPI 3.1 REST API for DMA-BUF diagnostics, process maps, memory scanning, ELF offsets, and TOML workflows."
    ),
    paths(
        routes::health,
        routes::i18n,
        routes::policy,
        routes::heaps,
        routes::maps,
        routes::elf,
        routes::mem_read,
        routes::read_string_handler,
        routes::dump_module_handler,
        routes::disasm_handler,
        routes::hwdbg_caps_handler,
        routes::scan_exact_handler,
        routes::scan_xor_handler,
        routes::fuzzy_init,
        routes::fuzzy_refine,
        routes::fuzzy_undo,
        routes::scan_pointer_handler,
        routes::script_check,
        routes::script_run,
        routes::time_hook_plan,
    ),
    components(schemas(
        dto::ApiErrorBody,
        dto::HealthResponse,
        dto::MapsRequest,
        dto::ModuleItem,
        dto::RegionItem,
        dto::MapsResponse,
        dto::ElfRequest,
        dto::ElfResponse,
        dto::MemReadRequest,
        dto::MemReadResponse,
        dto::ReadStringRequest,
        dto::ReadStringResponse,
        dto::DumpModuleRequest,
        dto::DumpModuleResponse,
        dto::DisasmRequest,
        dto::DisasmItem,
        dto::DisasmResponse,
        dto::HwdbgCapsRequest,
        dto::HwdbgCapsResponse,
        dto::ExactScanRequest,
        dto::ScanHitItem,
        dto::ScanResponse,
        dto::XorScanRequest,
        dto::FuzzyInitRequest,
        dto::FuzzyRefineRequest,
        dto::FuzzyCandidateItem,
        dto::FuzzySessionResponse,
        dto::PointerScanRequest,
        dto::PointerChainItem,
        dto::PointerScanResponse,
        dto::ScriptCheckRequest,
        dto::ScriptCheckResponse,
        dto::ScriptRunRequest,
        dto::TimeHookPlanRequest,
        dto::TimeHookPlanResponse,
    ))
)]
pub struct ApiDoc;

async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

pub fn build_router(state: AppState, static_dir: Option<PathBuf>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let api = Router::new()
        .merge(Scalar::with_url("/scalar", ApiDoc::openapi()))
        .route("/openapi.json", get(openapi_json))
        .route("/api/health", get(routes::health))
        .route("/api/i18n", get(routes::i18n))
        .route("/api/policy", get(routes::policy))
        .route("/api/heaps", get(routes::heaps))
        .route("/api/maps", post(routes::maps))
        .route("/api/elf", post(routes::elf))
        .route("/api/mem/read", post(routes::mem_read))
        .route("/api/mem/read-string", post(routes::read_string_handler))
        .route("/api/mem/dump-module", post(routes::dump_module_handler))
        .route("/api/disasm", post(routes::disasm_handler))
        .route("/api/hwdbg/caps", post(routes::hwdbg_caps_handler))
        .route("/api/scan/exact", post(routes::scan_exact_handler))
        .route("/api/scan/xor", post(routes::scan_xor_handler))
        .route("/api/scan/fuzzy/init", post(routes::fuzzy_init))
        .route("/api/scan/fuzzy/refine", post(routes::fuzzy_refine))
        .route("/api/scan/fuzzy/undo", post(routes::fuzzy_undo))
        .route("/api/scan/pointer", post(routes::scan_pointer_handler))
        .route("/api/script/check", post(routes::script_check))
        .route("/api/script/run", post(routes::script_run))
        .route("/api/time-hook/plan", post(routes::time_hook_plan))
        .with_state(state)
        .layer(cors);

    if let Some(dir) = static_dir {
        if dir.is_dir() {
            return api.fallback_service(ServeDir::new(dir));
        }
    }
    api
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn serves_openapi_health_i18n_and_self_maps() {
        let app = build_router(AppState::default(), None);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/scalar")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/i18n")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let body = serde_json::json!({ "pid": std::process::id(), "writable_only": true });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/maps")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
}
