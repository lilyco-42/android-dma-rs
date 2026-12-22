//! Headless OpenAPI 3.1 REST server for `android-dma-rs` and `lilyco-webview`.

pub mod dto;
pub mod routes;

use axum::routing::{get, post};
use axum::{Json, Router};
use dma_kernel::{KernelDriver, MmapBackend};
use dma_scan::FuzzySession;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::ServeDir;
use utoipa::OpenApi;
use utoipa_scalar::{Scalar, Servable};

/// Persistent LSDriver shared-memory session owned by the server.
pub struct KernelSession {
    pub driver: KernelDriver<MmapBackend>,
    pub touch_initialized: bool,
    pub gyro_initialized: bool,
    pub gnss_initialized: bool,
}

impl std::fmt::Debug for KernelSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelSession")
            .field("pid", &self.driver.target_pid())
            .field("touch_initialized", &self.touch_initialized)
            .field("gyro_initialized", &self.gyro_initialized)
            .field("gnss_initialized", &self.gnss_initialized)
            .finish()
    }
}

#[derive(Debug, Clone, Default)]
pub struct AppState {
    pub i18n_path: Option<PathBuf>,
    pub fuzzy_session: Arc<RwLock<Option<FuzzySession>>>,
    /// Currently selected global target PID (`target.select` / `target.attach`).
    pub selected_pid: Arc<RwLock<Option<u32>>>,
    /// Persistent kernel driver session; opened lazily by `/api/kernel/*`.
    pub kernel: Arc<tokio::sync::Mutex<Option<KernelSession>>>,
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
        routes::module_resolve,
        routes::target_find,
        routes::target_select,
        routes::target_attach,
        routes::target_get,
        routes::scan_regions,
        routes::signature_create,
        routes::signature_filter,
        routes::signature_scan,
        routes::signature_match,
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
        routes::kernel_open,
        routes::kernel_status,
        routes::kernel_close,
        routes::kernel_info,
        routes::kernel_mem_read,
        routes::kernel_mem_write,
        routes::kernel_read_string,
        routes::kernel_touch_init,
        routes::kernel_touch_event,
        routes::kernel_gyro_init,
        routes::kernel_gyro_report,
        routes::kernel_gnss_init,
        routes::kernel_gnss_report,
        routes::kernel_bp_set,
        routes::kernel_bp_remove,
        routes::kernel_bp_snapshot,
        routes::kernel_syscall_start,
        routes::kernel_syscall_stop,
        routes::kernel_cntvct_start,
        routes::kernel_cntvct_stop,
        routes::kernel_env_get,
        routes::kernel_null,
    ),
    components(schemas(
        dto::ApiErrorBody,
        dto::HealthResponse,
        dto::MapsRequest,
        dto::ModuleSegmentItem,
        dto::ModuleItem,
        dto::RegionItem,
        dto::ModuleResolveRequest,
        dto::ModuleResolveResponse,
        dto::TargetFindRequest,
        dto::TargetSelectRequest,
        dto::TargetPidResponse,
        dto::ScanRegionsRequest,
        dto::ScanRegionsResponse,
        dto::SignatureCreateRequest,
        dto::SignatureCreateResponse,
        dto::SignatureFilterRequest,
        dto::SignatureFilterResponse,
        dto::SignatureScanRequest,
        dto::SignatureMatchRequest,
        dto::SignatureMatchesResponse,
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
        dto::KernelOpenRequest,
        dto::KernelOpenResponse,
        dto::KernelStatusResponse,
        dto::KernelClosedResponse,
        dto::KernelSegmentDto,
        dto::KernelModuleDto,
        dto::KernelRangeDto,
        dto::KernelInfoRequest,
        dto::KernelInfoResponse,
        dto::KernelMemReadRequest,
        dto::KernelMemReadResponse,
        dto::KernelMemWriteRequest,
        dto::KernelMemWriteResponse,
        dto::KernelReadStringRequest,
        dto::KernelReadStringResponse,
        dto::KernelTouchInitRequest,
        dto::KernelTouchInitResponse,
        dto::KernelTouchEventRequest,
        dto::KernelTouchEventResponse,
        dto::KernelGyroReportRequest,
        dto::KernelGnssReportRequest,
        dto::KernelOpStatusResponse,
        dto::KernelBpPointDto,
        dto::KernelBpSetRequest,
        dto::KernelBpRemoveRequest,
        dto::KernelBpStatusResponse,
        dto::KernelMonitorRequest,
        dto::KernelMonitorResponse,
        dto::KernelEnvRequest,
        dto::KernelEnvResponse,
        dto::KernelNullResponse,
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
        .route("/api/module/resolve", post(routes::module_resolve))
        .route("/api/target/find", post(routes::target_find))
        .route("/api/target/select", post(routes::target_select))
        .route("/api/target/attach", post(routes::target_attach))
        .route("/api/target/get", get(routes::target_get))
        .route("/api/scan/regions", post(routes::scan_regions))
        .route("/api/signature/create", post(routes::signature_create))
        .route("/api/signature/filter", post(routes::signature_filter))
        .route("/api/signature/scan", post(routes::signature_scan))
        .route("/api/signature/match", post(routes::signature_match))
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
        .route("/api/kernel/open", post(routes::kernel_open))
        .route("/api/kernel/status", get(routes::kernel_status))
        .route("/api/kernel/close", post(routes::kernel_close))
        .route("/api/kernel/info", post(routes::kernel_info))
        .route("/api/kernel/mem/read", post(routes::kernel_mem_read))
        .route("/api/kernel/mem/write", post(routes::kernel_mem_write))
        .route("/api/kernel/read-string", post(routes::kernel_read_string))
        .route("/api/kernel/touch/init", post(routes::kernel_touch_init))
        .route("/api/kernel/touch/event", post(routes::kernel_touch_event))
        .route("/api/kernel/gyro/init", post(routes::kernel_gyro_init))
        .route("/api/kernel/gyro/report", post(routes::kernel_gyro_report))
        .route("/api/kernel/gnss/init", post(routes::kernel_gnss_init))
        .route("/api/kernel/gnss/report", post(routes::kernel_gnss_report))
        .route("/api/kernel/bp/set", post(routes::kernel_bp_set))
        .route("/api/kernel/bp/remove", post(routes::kernel_bp_remove))
        .route("/api/kernel/bp/snapshot", post(routes::kernel_bp_snapshot))
        .route(
            "/api/kernel/syscall/start",
            post(routes::kernel_syscall_start),
        )
        .route(
            "/api/kernel/syscall/stop",
            post(routes::kernel_syscall_stop),
        )
        .route(
            "/api/kernel/cntvct/start",
            post(routes::kernel_cntvct_start),
        )
        .route("/api/kernel/cntvct/stop", post(routes::kernel_cntvct_stop))
        .route("/api/kernel/env", post(routes::kernel_env_get))
        .route("/api/kernel/null", post(routes::kernel_null))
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

    #[tokio::test]
    async fn exposes_parity_target_regions_and_openapi_paths() {
        let app = build_router(AppState::default(), None);
        let pid = std::process::id();

        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        let end = cmdline
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(cmdline.len());
        let argv0 = String::from_utf8_lossy(&cmdline[..end]).into_owned();

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/target/find")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "package_name": argv0 }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["pid"], pid);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/scan/regions")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::json!({ "pid": pid }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(value["count"].as_u64().unwrap() > 0);

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
        for path in [
            "/api/module/resolve",
            "/api/target/find",
            "/api/target/select",
            "/api/target/attach",
            "/api/target/get",
            "/api/scan/regions",
            "/api/signature/create",
            "/api/signature/filter",
            "/api/signature/scan",
            "/api/signature/match",
        ] {
            assert!(
                doc["paths"].get(path).is_some(),
                "missing OpenAPI path {path}"
            );
        }
    }
    #[tokio::test]
    async fn exposes_kernel_openapi_paths_and_status_without_connecting() {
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
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let spec: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for path in [
            "/api/kernel/open",
            "/api/kernel/status",
            "/api/kernel/close",
            "/api/kernel/info",
            "/api/kernel/mem/read",
            "/api/kernel/mem/write",
            "/api/kernel/read-string",
            "/api/kernel/touch/init",
            "/api/kernel/touch/event",
            "/api/kernel/gyro/init",
            "/api/kernel/gyro/report",
            "/api/kernel/gnss/init",
            "/api/kernel/gnss/report",
            "/api/kernel/bp/set",
            "/api/kernel/bp/remove",
            "/api/kernel/bp/snapshot",
            "/api/kernel/syscall/start",
            "/api/kernel/syscall/stop",
            "/api/kernel/cntvct/start",
            "/api/kernel/cntvct/stop",
            "/api/kernel/env",
            "/api/kernel/null",
        ] {
            assert!(
                spec["paths"].get(path).is_some(),
                "missing OpenAPI path {path}"
            );
        }
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/kernel/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["open"], false);
    }
}
