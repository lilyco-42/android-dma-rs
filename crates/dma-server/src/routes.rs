//! Axum REST route handlers with OpenAPI 3.1 annotations.

use crate::dto::{
    ApiErrorBody, DisasmItem, DisasmRequest, DisasmResponse, DumpModuleRequest, DumpModuleResponse,
    ElfRequest, ElfResponse, ExactScanRequest, FuzzyCandidateItem, FuzzyInitRequest,
    FuzzyRefineRequest, FuzzySessionResponse, HealthResponse, HwdbgCapsRequest, HwdbgCapsResponse,
    MapsRequest, MapsResponse, MemReadRequest, MemReadResponse, ModuleItem, ModuleResolveRequest,
    ModuleResolveResponse, ModuleSegmentItem, PointerChainItem, PointerScanRequest,
    PointerScanResponse, ReadStringRequest, ReadStringResponse, RegionItem, ScanHitItem,
    ScanRegionsRequest, ScanRegionsResponse, ScanResponse, ScriptCheckRequest, ScriptCheckResponse,
    ScriptRunRequest, SignatureCreateRequest, SignatureCreateResponse, SignatureFilterRequest,
    SignatureFilterResponse, SignatureMatchRequest, SignatureMatchesResponse, SignatureScanRequest,
    TargetFindRequest, TargetPidResponse, TargetSelectRequest, TimeHookPlanRequest,
    TimeHookPlanResponse, XorScanRequest,
};
use crate::AppState;
use android_dma_rs::{list_heaps, DEFAULT_HEAP_ROOT};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use dma_inject::{encode_aarch64_abs_jump, query_hw_debug_caps, TimeScaleController};
use dma_proc::elf::{resolve_symbol_in_file, ElfLayout};
use dma_proc::{
    collect_scan_regions, disassemble_aarch64, dump_module_to_file, find_pid_by_package,
    read_process_maps, resolve_module_address, summarize_modules, IoMode, LinuxProcessMemory,
    MemoryRegion, PointerWidth, ProcessMemory, RegionFilter,
};
use dma_scan::{
    append_signature_results, create_signature_from_memory, filter_signature_from_memory,
    format_signature, read_signature_file_with_fallback, resolve_signature_path, scan_exact,
    scan_pointer_chains, scan_signature, scan_signature_file, scan_xor_known_u32,
    write_signature_file_with_fallback, BytePattern, ExactQuery, FuzzyCondition, FuzzySession,
    PointerMap, PointerScanConfig, TypedValue, ValueType, SIG_DEFAULT_FILE,
};
use dma_script::{inspect_capabilities, SecurityPolicy, SecurityTier, WorkflowScript};
use std::collections::BTreeMap;
use std::str::FromStr;

pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn bad_request(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            message: msg.into(),
        }
    }

    fn forbidden(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code,
            message: msg.into(),
        }
    }

    fn internal(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code,
            message: msg.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorBody {
                code: self.code.to_string(),
                message: self.message,
            }),
        )
            .into_response()
    }
}

fn parse_hex_u64(s: &str) -> Result<u64, ApiError> {
    let trimmed = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(trimmed, 16)
        .map_err(|_| ApiError::bad_request("INVALID_HEX", format!("invalid hex address: `{s}`")))
}

#[utoipa::path(get, path = "/api/health", responses((status = 200, body = HealthResponse)))]
pub async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        pid: std::process::id(),
        arch: std::env::consts::ARCH.into(),
    })
}

#[utoipa::path(get, path = "/api/i18n", responses((status = 200)))]
pub async fn i18n(
    State(state): State<AppState>,
) -> Result<Json<BTreeMap<String, BTreeMap<String, String>>>, ApiError> {
    let text = match &state.i18n_path {
        Some(p) if p.exists() => {
            std::fs::read_to_string(p).map_err(|e| ApiError::internal("I18N_IO", e.to_string()))?
        }
        _ => include_str!("../../../config/i18n.toml").to_string(),
    };
    let parsed: BTreeMap<String, BTreeMap<String, String>> =
        toml::from_str(&text).map_err(|e| ApiError::internal("I18N_PARSE", e.to_string()))?;
    Ok(Json(parsed))
}

#[utoipa::path(get, path = "/api/policy", responses((status = 200)))]
pub async fn policy() -> Result<Json<serde_json::Value>, ApiError> {
    let cap = inspect_capabilities().map_err(|e| ApiError::internal("CAP_READ", e.to_string()))?;
    let val =
        serde_json::to_value(cap).map_err(|e| ApiError::internal("SERIALIZE", e.to_string()))?;
    Ok(Json(val))
}

#[utoipa::path(get, path = "/api/heaps", responses((status = 200)))]
pub async fn heaps() -> Result<Json<serde_json::Value>, ApiError> {
    match list_heaps(DEFAULT_HEAP_ROOT) {
        Ok(list) => Ok(Json(serde_json::json!({
            "root": DEFAULT_HEAP_ROOT,
            "available": true,
            "heaps": list,
        }))),
        Err(e) => Ok(Json(serde_json::json!({
            "root": DEFAULT_HEAP_ROOT,
            "available": false,
            "reason": e.to_string(),
            "heaps": [],
        }))),
    }
}

#[utoipa::path(
    post,
    path = "/api/maps",
    request_body = MapsRequest,
    responses((status = 200, body = MapsResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn maps(Json(req): Json<MapsRequest>) -> Result<Json<MapsResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let all = read_process_maps(req.pid)
        .map_err(|e| ApiError::bad_request("MAPS_READ", e.to_string()))?;
    let filter = RegionFilter {
        module_contains: req.module_contains,
        writable_only: req.writable_only,
        ..RegionFilter::default()
    };
    let filtered: Vec<_> = all.into_iter().filter(|r| filter.matches(r)).collect();
    let modules = summarize_modules(&filtered)
        .into_iter()
        .map(|m| ModuleItem {
            name: m.name,
            path: m.path,
            base_hex: format!("{:#x}", m.base),
            end_hex: format!("{:#x}", m.end),
            size: m.size,
            segment_count: m.segment_count,
            bss_size: m.bss_size,
            segments: m
                .segments
                .into_iter()
                .map(|seg| ModuleSegmentItem {
                    index: seg.index,
                    prot: seg.prot,
                    start_hex: format!("{:#x}", seg.start),
                    end_hex: format!("{:#x}", seg.end),
                })
                .collect(),
        })
        .collect();
    let region_count = filtered.len();
    let regions = filtered
        .into_iter()
        .take(256)
        .map(|r| RegionItem {
            start_hex: format!("{:#x}", r.start),
            end_hex: format!("{:#x}", r.end),
            perms: r.perms.as_str(),
            kind: format!("{:?}", r.kind),
            pathname: r.pathname,
        })
        .collect();
    Ok(Json(MapsResponse {
        pid: req.pid,
        region_count,
        modules,
        regions,
    }))
}

#[utoipa::path(
    post,
    path = "/api/elf",
    request_body = ElfRequest,
    responses((status = 200, body = ElfResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn elf(Json(req): Json<ElfRequest>) -> Result<Json<ElfResponse>, ApiError> {
    let base = parse_hex_u64(&req.runtime_base_hex)?;
    let layout = ElfLayout::from_file(&req.path, base)
        .map_err(|e| ApiError::bad_request("ELF_PARSE", e.to_string()))?;
    let sym = match req.symbol {
        Some(ref name) if !name.trim().is_empty() => {
            resolve_symbol_in_file(&req.path, base, name.trim())
                .map_err(|e| ApiError::bad_request("ELF_SYM", e.to_string()))?
        }
        _ => None,
    };
    Ok(Json(ElfResponse {
        is_64bit: layout.is_64bit,
        runtime_base_hex: format!("{:#x}", layout.runtime_base),
        load_bias: format!("{:#x}", layout.load_bias),
        build_id: layout.build_id,
        segment_count: layout.segments.len(),
        symbol_va_hex: sym.as_ref().map(|s| format!("{:#x}", s.runtime_va)),
        symbol_rva_hex: sym.as_ref().map(|s| format!("{:#x}", s.rva)),
    }))
}

#[utoipa::path(
    post,
    path = "/api/mem/read",
    request_body = MemReadRequest,
    responses((status = 200, body = MemReadResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn mem_read(Json(req): Json<MemReadRequest>) -> Result<Json<MemReadResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    if req.len == 0 || req.len > 65536 {
        return Err(ApiError::bad_request(
            "INVALID_LEN",
            "read len must be between 1 and 65536 bytes",
        ));
    }
    let addr = parse_hex_u64(&req.addr_hex)?;
    let mem = LinuxProcessMemory::new(req.pid, IoMode::Auto);
    let bytes = mem
        .read_bytes(addr, req.len)
        .map_err(|e| ApiError::bad_request("MEM_READ", e.to_string()))?;
    Ok(Json(MemReadResponse {
        pid: req.pid,
        addr_hex: format!("{addr:#x}"),
        len: bytes.len(),
        hex: hex::encode(bytes),
    }))
}

#[utoipa::path(
    post,
    path = "/api/scan/exact",
    request_body = ExactScanRequest,
    responses((status = 200, body = ScanResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn scan_exact_handler(
    Json(req): Json<ExactScanRequest>,
) -> Result<Json<ScanResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let query =
        match req.mode.to_ascii_lowercase().as_str() {
            "i32" => {
                let v =
                    req.value.trim().parse::<i32>().map_err(|_| {
                        ApiError::bad_request("INVALID_VALUE", "expected i32 integer")
                    })?;
                ExactQuery::Value {
                    value: TypedValue::I32(v),
                    align: Some(4),
                }
            }
            "u32" => {
                let v =
                    req.value.trim().parse::<u32>().map_err(|_| {
                        ApiError::bad_request("INVALID_VALUE", "expected u32 integer")
                    })?;
                ExactQuery::Value {
                    value: TypedValue::U32(v),
                    align: Some(4),
                }
            }
            "f32" => {
                let v = req
                    .value
                    .trim()
                    .parse::<f64>()
                    .map_err(|_| ApiError::bad_request("INVALID_VALUE", "expected float"))?;
                ExactQuery::FloatApprox {
                    target: v,
                    tolerance: 0.01,
                    is_f64: false,
                    align: Some(4),
                }
            }
            "aob" => ExactQuery::Pattern {
                pattern: req.value.clone(),
            },
            other => {
                return Err(ApiError::bad_request(
                    "INVALID_MODE",
                    format!("unsupported scan mode `{other}` (expected i32|u32|f32|aob)"),
                ));
            }
        };
    let regions = read_process_maps(req.pid)
        .map_err(|e| ApiError::bad_request("MAPS_READ", e.to_string()))?;
    let target = collect_scan_regions(&regions);
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let hits = scan_exact(&mem, &target, &query, req.max_hits.unwrap_or(64).min(512))
        .map_err(|e| ApiError::bad_request("SCAN_FAILED", e.to_string()))?;
    let items: Vec<ScanHitItem> = hits
        .into_iter()
        .map(|h| ScanHitItem {
            addr_hex: format!("{:#x}", h.addr),
            module: h.module,
            raw_hex: hex::encode(h.raw),
        })
        .collect();
    Ok(Json(ScanResponse {
        pid: req.pid,
        count: items.len(),
        hits: items,
    }))
}

#[utoipa::path(
    post,
    path = "/api/scan/xor",
    request_body = XorScanRequest,
    responses((status = 200, body = ScanResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn scan_xor_handler(
    Json(req): Json<XorScanRequest>,
) -> Result<Json<ScanResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let regions = read_process_maps(req.pid)
        .map_err(|e| ApiError::bad_request("MAPS_READ", e.to_string()))?;
    let target = collect_scan_regions(&regions);
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let hits = scan_xor_known_u32(
        &mem,
        &target,
        req.plain,
        req.key,
        req.max_hits.unwrap_or(64).min(512),
    )
    .map_err(|e| ApiError::bad_request("XOR_SCAN_FAILED", e.to_string()))?;
    let items: Vec<ScanHitItem> = hits
        .into_iter()
        .map(|h| ScanHitItem {
            addr_hex: format!("{:#x}", h.addr),
            module: None,
            raw_hex: format!("{:#x}", h.raw_encoded),
        })
        .collect();
    Ok(Json(ScanResponse {
        pid: req.pid,
        count: items.len(),
        hits: items,
    }))
}

#[utoipa::path(
    post,
    path = "/api/script/check",
    request_body = ScriptCheckRequest,
    responses((status = 200, body = ScriptCheckResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn script_check(
    Json(req): Json<ScriptCheckRequest>,
) -> Result<Json<ScriptCheckResponse>, ApiError> {
    let script = WorkflowScript::parse_str(&req.toml_source)
        .map_err(|e| ApiError::bad_request("SCRIPT_INVALID", e.to_string()))?;
    Ok(Json(ScriptCheckResponse {
        valid: true,
        target_pid: script.target_pid,
        steps: script.step.len(),
        required_tier: format!("{:?}", script.required_tier()),
    }))
}

#[utoipa::path(
    post,
    path = "/api/script/run",
    request_body = ScriptRunRequest,
    responses((status = 200), (status = 403, body = ApiErrorBody))
)]
pub async fn script_run(
    Json(req): Json<ScriptRunRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tier = SecurityTier::from_str(&req.allow_tier)
        .map_err(|e| ApiError::bad_request("INVALID_TIER", e.to_string()))?;
    let script = WorkflowScript::parse_str(&req.toml_source)
        .map_err(|e| ApiError::bad_request("SCRIPT_INVALID", e.to_string()))?;
    let policy = SecurityPolicy::with_max_tier(tier);
    let report = script
        .execute(&policy)
        .map_err(|e| ApiError::forbidden("POLICY_OR_EXEC", e.to_string()))?;
    let val =
        serde_json::to_value(report).map_err(|e| ApiError::internal("SERIALIZE", e.to_string()))?;
    Ok(Json(val))
}

#[utoipa::path(
    post,
    path = "/api/time-hook/plan",
    request_body = TimeHookPlanRequest,
    responses((status = 200, body = TimeHookPlanResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn time_hook_plan(
    Json(req): Json<TimeHookPlanRequest>,
) -> Result<Json<TimeHookPlanResponse>, ApiError> {
    TimeScaleController::new(req.scale)
        .map_err(|e| ApiError::bad_request("INVALID_SCALE", e.to_string()))?;
    let va = parse_hex_u64(&req.target_hook_va_hex)?;
    let stub = encode_aarch64_abs_jump(va);
    Ok(Json(TimeHookPlanResponse {
        scale: req.scale,
        target_hook_va_hex: format!("{va:#x}"),
        aarch64_trampoline_hex: hex::encode(stub),
    }))
}

fn parse_value_type(s: &str) -> Result<ValueType, ApiError> {
    match s.to_ascii_lowercase().as_str() {
        "i8" => Ok(ValueType::I8),
        "u8" => Ok(ValueType::U8),
        "i16" => Ok(ValueType::I16),
        "u16" => Ok(ValueType::U16),
        "i32" => Ok(ValueType::I32),
        "u32" => Ok(ValueType::U32),
        "i64" => Ok(ValueType::I64),
        "u64" => Ok(ValueType::U64),
        "f32" => Ok(ValueType::F32),
        "f64" => Ok(ValueType::F64),
        other => Err(ApiError::bad_request(
            "INVALID_TYPE",
            format!("unsupported value_type `{other}`"),
        )),
    }
}

fn summarize_fuzzy(session: &FuzzySession) -> FuzzySessionResponse {
    let sample = session
        .candidates()
        .iter()
        .take(40)
        .map(|e| FuzzyCandidateItem {
            addr_hex: format!("{:#x}", e.addr),
            value: e.value,
        })
        .collect();
    FuzzySessionResponse {
        total_candidates: session.len(),
        sample,
    }
}

#[utoipa::path(
    post,
    path = "/api/scan/fuzzy/init",
    request_body = FuzzyInitRequest,
    responses((status = 200, body = FuzzySessionResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn fuzzy_init(
    State(state): State<AppState>,
    Json(req): Json<FuzzyInitRequest>,
) -> Result<Json<FuzzySessionResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let vtype = parse_value_type(&req.value_type)?;
    let regions = read_process_maps(req.pid)
        .map_err(|e| ApiError::bad_request("MAPS_READ", e.to_string()))?;
    let target = collect_scan_regions(&regions);
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let cap = req.max_candidates.unwrap_or(200_000).min(1_000_000);
    let session = FuzzySession::initial_snapshot(&mem, &target, vtype, None, cap)
        .map_err(|e| ApiError::bad_request("FUZZY_INIT", e.to_string()))?;
    let summary = summarize_fuzzy(&session);
    let mut guard = state
        .fuzzy_session
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = Some(session);
    Ok(Json(summary))
}

#[utoipa::path(
    post,
    path = "/api/scan/fuzzy/refine",
    request_body = FuzzyRefineRequest,
    responses((status = 200, body = FuzzySessionResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn fuzzy_refine(
    State(state): State<AppState>,
    Json(req): Json<FuzzyRefineRequest>,
) -> Result<Json<FuzzySessionResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let cond = match req.op.to_ascii_lowercase().as_str() {
        "increased" => FuzzyCondition::Increased,
        "decreased" => FuzzyCondition::Decreased,
        "changed" => FuzzyCondition::Changed,
        "unchanged" => FuzzyCondition::Unchanged,
        "in_range" => FuzzyCondition::InRange {
            min: req.min.unwrap_or(0.0),
            max: req.max.unwrap_or(f64::MAX),
        },
        other => {
            return Err(ApiError::bad_request(
                "INVALID_OP",
                format!("unsupported fuzzy op `{other}`"),
            ));
        }
    };
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let mut guard = state
        .fuzzy_session
        .write()
        .unwrap_or_else(|e| e.into_inner());
    let Some(session) = guard.as_mut() else {
        return Err(ApiError::bad_request(
            "NO_SESSION",
            "no active fuzzy session; call /api/scan/fuzzy/init first",
        ));
    };
    session
        .refine(&mem, &cond)
        .map_err(|e| ApiError::bad_request("FUZZY_REFINE", e.to_string()))?;
    Ok(Json(summarize_fuzzy(session)))
}

#[utoipa::path(
    post,
    path = "/api/scan/fuzzy/undo",
    responses((status = 200, body = FuzzySessionResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn fuzzy_undo(
    State(state): State<AppState>,
) -> Result<Json<FuzzySessionResponse>, ApiError> {
    let mut guard = state
        .fuzzy_session
        .write()
        .unwrap_or_else(|e| e.into_inner());
    let Some(session) = guard.as_mut() else {
        return Err(ApiError::bad_request(
            "NO_SESSION",
            "no active fuzzy session",
        ));
    };
    session
        .undo()
        .map_err(|e| ApiError::bad_request("FUZZY_UNDO", e.to_string()))?;
    Ok(Json(summarize_fuzzy(session)))
}

#[utoipa::path(
    post,
    path = "/api/scan/pointer",
    request_body = PointerScanRequest,
    responses((status = 200, body = PointerScanResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn scan_pointer_handler(
    Json(req): Json<PointerScanRequest>,
) -> Result<Json<PointerScanResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let target_addr = parse_hex_u64(&req.target_addr_hex)?;
    let max_offset = match req.max_offset_hex {
        Some(ref s) => parse_hex_u64(s)?,
        None => 0x1000,
    };
    let regions = read_process_maps(req.pid)
        .map_err(|e| ApiError::bad_request("MAPS_READ", e.to_string()))?;
    let rw_regions = collect_scan_regions(&regions);
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let pmap = PointerMap::build(&mem, &rw_regions, PointerWidth::Bits64);
    let chains = scan_pointer_chains(
        &pmap,
        &rw_regions,
        target_addr,
        &PointerScanConfig {
            max_depth: req.max_depth.unwrap_or(3).min(5),
            max_offset,
            max_results: req.max_results.unwrap_or(64).min(256),
            ptr_width: PointerWidth::Bits64,
        },
    );
    let items: Vec<PointerChainItem> = chains
        .into_iter()
        .map(|c| PointerChainItem {
            module_name: c.module_name,
            module_offset_hex: format!("{:#x}", c.module_offset),
            offsets_hex: c.offsets.iter().map(|o| format!("{o:#x}")).collect(),
            resolved_addr_hex: format!("{:#x}", c.resolved_addr),
        })
        .collect();
    Ok(Json(PointerScanResponse {
        pid: req.pid,
        count: items.len(),
        chains: items,
    }))
}

#[utoipa::path(
    post,
    path = "/api/disasm",
    request_body = DisasmRequest,
    responses((status = 200, body = DisasmResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn disasm_handler(
    Json(req): Json<DisasmRequest>,
) -> Result<Json<DisasmResponse>, ApiError> {
    let base_va = parse_hex_u64(&req.addr_hex)?;
    let count = req.count.unwrap_or(16).clamp(1, 256);
    let raw_bytes = if let Some(ref hex_in) = req.hex_bytes {
        let cleaned: String = hex_in
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        hex::decode(&cleaned).map_err(|e| ApiError::bad_request("INVALID_HEX", e.to_string()))?
    } else if let Some(pid) = req.pid {
        SecurityPolicy::default()
            .check_pid(pid)
            .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
        let mem = LinuxProcessMemory::open_auto(pid);
        mem.read_fault_tolerant(base_va, count * 4).data
    } else {
        return Err(ApiError::bad_request(
            "MISSING_SOURCE",
            "provide either `pid` or `hex_bytes`",
        ));
    };

    let insns: Vec<DisasmItem> = disassemble_aarch64(base_va, &raw_bytes, count)
        .into_iter()
        .map(|i| DisasmItem {
            addr_hex: i.addr_hex,
            bytes_hex: i.bytes_hex,
            text: i.text,
        })
        .collect();
    Ok(Json(DisasmResponse {
        count: insns.len(),
        instructions: insns,
    }))
}

#[utoipa::path(
    post,
    path = "/api/mem/read-string",
    request_body = ReadStringRequest,
    responses((status = 200, body = ReadStringResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn read_string_handler(
    Json(req): Json<ReadStringRequest>,
) -> Result<Json<ReadStringResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let addr = parse_hex_u64(&req.addr_hex)?;
    let max_len = req.max_len.unwrap_or(256).clamp(1, 4096);
    let encoding = req.encoding.unwrap_or_else(|| "utf8".into());
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let value = match encoding.to_ascii_lowercase().as_str() {
        "utf8" | "ascii" | "cstring" => mem
            .read_cstring(addr, max_len)
            .map_err(|e| ApiError::bad_request("READ_STRING", e.to_string()))?,
        "utf16" | "utf16le" => mem
            .read_utf16le(addr, max_len)
            .map_err(|e| ApiError::bad_request("READ_STRING", e.to_string()))?,
        other => {
            return Err(ApiError::bad_request(
                "INVALID_ENCODING",
                format!("unsupported encoding `{other}` (expected utf8|utf16le)"),
            ));
        }
    };
    Ok(Json(ReadStringResponse {
        pid: req.pid,
        addr_hex: format!("{addr:#x}"),
        encoding,
        value,
    }))
}

#[utoipa::path(
    post,
    path = "/api/mem/dump-module",
    request_body = DumpModuleRequest,
    responses((status = 200, body = DumpModuleResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn dump_module_handler(
    Json(req): Json<DumpModuleRequest>,
) -> Result<Json<DumpModuleResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let regions = read_process_maps(req.pid)
        .map_err(|e| ApiError::bad_request("MAPS_READ", e.to_string()))?;
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let rep = dump_module_to_file(&mem, &regions, &req.module, &req.out_path)
        .map_err(|e| ApiError::bad_request("DUMP_FAILED", e.to_string()))?;
    Ok(Json(DumpModuleResponse {
        pid: rep.pid,
        start_hex: rep.start_hex,
        requested_bytes: rep.requested_bytes,
        ok_bytes: rep.ok_bytes,
        failed_pages: rep.failed_pages,
        sha256: rep.sha256,
        output_path: rep.output_path.display().to_string(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/hwdbg/caps",
    request_body = HwdbgCapsRequest,
    responses((status = 200, body = HwdbgCapsResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn hwdbg_caps_handler(
    Json(req): Json<HwdbgCapsRequest>,
) -> Result<Json<HwdbgCapsResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let caps = query_hw_debug_caps(req.pid)
        .map_err(|e| ApiError::bad_request("HWDBG_CAPS", e.to_string()))?;
    Ok(Json(HwdbgCapsResponse {
        supported: caps.supported,
        arch: caps.arch,
        breakpoint_slots: caps.breakpoint_slots,
        watchpoint_slots: caps.watchpoint_slots,
        debug_arch_version: caps.debug_arch_version,
    }))
}

fn collect_region_items(regions: &[MemoryRegion]) -> Vec<RegionItem> {
    regions
        .iter()
        .map(|r| RegionItem {
            start_hex: format!("{:#x}", r.start),
            end_hex: format!("{:#x}", r.end),
            perms: r.perms.as_str(),
            kind: format!("{:?}", r.kind),
            pathname: r.pathname.clone(),
        })
        .collect()
}

#[utoipa::path(
    post,
    path = "/api/module/resolve",
    request_body = ModuleResolveRequest,
    responses((status = 200, body = ModuleResolveResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn module_resolve(
    Json(req): Json<ModuleResolveRequest>,
) -> Result<Json<ModuleResolveResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let which = req.which.to_ascii_lowercase();
    let is_start = match which.as_str() {
        "start" => true,
        "end" => false,
        _ => {
            return Err(ApiError::bad_request(
                "INVALID_WHICH",
                "which must be `start` or `end`",
            ));
        }
    };
    let regions = read_process_maps(req.pid)
        .map_err(|e| ApiError::bad_request("MAPS_READ", e.to_string()))?;
    let address = resolve_module_address(&regions, &req.module_name, req.segment_index, is_start)
        .map_err(|e| ApiError::bad_request("MODULE_RESOLVE", e.to_string()))?;
    Ok(Json(ModuleResolveResponse {
        pid: req.pid,
        module_name: req.module_name,
        segment_index: req.segment_index,
        which,
        address_hex: format!("{address:#X}"),
    }))
}

#[utoipa::path(
    post,
    path = "/api/target/find",
    request_body = TargetFindRequest,
    responses((status = 200, body = TargetPidResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn target_find(
    Json(req): Json<TargetFindRequest>,
) -> Result<Json<TargetPidResponse>, ApiError> {
    if req.package_name.trim().is_empty() {
        return Err(ApiError::bad_request(
            "INVALID_PACKAGE",
            "package_name cannot be empty",
        ));
    }
    let pid = find_pid_by_package(&req.package_name)
        .map_err(|e| ApiError::bad_request("TARGET_FIND", e.to_string()))?
        .ok_or_else(|| {
            ApiError::bad_request("TARGET_NOT_FOUND", "未找到进程 / target not found")
        })?;
    SecurityPolicy::default()
        .check_pid(pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    Ok(Json(TargetPidResponse { pid }))
}

fn select_pid(state: &AppState, pid: u32) -> Result<TargetPidResponse, ApiError> {
    if pid == 0 {
        return Err(ApiError::bad_request("INVALID_PID", "pid must be > 0"));
    }
    SecurityPolicy::default()
        .check_pid(pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let mut guard = state
        .selected_pid
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = Some(pid);
    Ok(TargetPidResponse { pid })
}

#[utoipa::path(
    post,
    path = "/api/target/select",
    request_body = TargetSelectRequest,
    responses((status = 200, body = TargetPidResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn target_select(
    State(state): State<AppState>,
    Json(req): Json<TargetSelectRequest>,
) -> Result<Json<TargetPidResponse>, ApiError> {
    select_pid(&state, req.pid).map(Json)
}

#[utoipa::path(
    post,
    path = "/api/target/attach",
    request_body = TargetFindRequest,
    responses((status = 200, body = TargetPidResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn target_attach(
    State(state): State<AppState>,
    Json(req): Json<TargetFindRequest>,
) -> Result<Json<TargetPidResponse>, ApiError> {
    let pid = find_pid_by_package(&req.package_name)
        .map_err(|e| ApiError::bad_request("TARGET_FIND", e.to_string()))?
        .ok_or_else(|| {
            ApiError::bad_request("TARGET_NOT_FOUND", "未找到进程 / target not found")
        })?;
    select_pid(&state, pid).map(Json)
}

#[utoipa::path(get, path = "/api/target/get", responses((status = 200, body = TargetPidResponse)))]
pub async fn target_get(State(state): State<AppState>) -> Json<TargetPidResponse> {
    let guard = state.selected_pid.read().unwrap_or_else(|e| e.into_inner());
    Json(TargetPidResponse {
        pid: guard.unwrap_or(0),
    })
}

#[utoipa::path(
    post,
    path = "/api/scan/regions",
    request_body = ScanRegionsRequest,
    responses((status = 200, body = ScanRegionsResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn scan_regions(
    Json(req): Json<ScanRegionsRequest>,
) -> Result<Json<ScanRegionsResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let regions = read_process_maps(req.pid)
        .map_err(|e| ApiError::bad_request("MAPS_READ", e.to_string()))?;
    let selected = collect_scan_regions(&regions);
    let items = collect_region_items(&selected);
    Ok(Json(ScanRegionsResponse {
        pid: req.pid,
        count: items.len(),
        regions: items,
    }))
}

fn normalize_sig_file(file_name: Option<String>) -> String {
    file_name
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| SIG_DEFAULT_FILE.to_string())
}

#[utoipa::path(
    post,
    path = "/api/signature/create",
    request_body = SignatureCreateRequest,
    responses((status = 200, body = SignatureCreateResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn signature_create(
    Json(req): Json<SignatureCreateRequest>,
) -> Result<Json<SignatureCreateResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let addr = parse_hex_u64(&req.address_hex)?;
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let sig = create_signature_from_memory(&mem, addr, req.range)
        .map_err(|e| ApiError::bad_request("SIGNATURE_CREATE", e.to_string()))?;
    let file = normalize_sig_file(req.file_name);
    let resolved_file = write_signature_file_with_fallback(&file, &sig)
        .map_err(|e| ApiError::bad_request("SIGNATURE_WRITE", e.to_string()))?;
    Ok(Json(SignatureCreateResponse {
        saved: true,
        file,
        resolved_file,
        target_addr_hex: format!("{addr:#X}"),
        range: sig.range,
        byte_len: sig.byte_len(),
        signature: format_signature(&sig.signature),
    }))
}

#[utoipa::path(
    post,
    path = "/api/signature/filter",
    request_body = SignatureFilterRequest,
    responses((status = 200, body = SignatureFilterResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn signature_filter(
    Json(req): Json<SignatureFilterRequest>,
) -> Result<Json<SignatureFilterResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let addr = parse_hex_u64(&req.address_hex)?;
    let file = normalize_sig_file(req.file_name);
    let sig = read_signature_file_with_fallback(&file)
        .map_err(|e| ApiError::bad_request("SIGNATURE_READ", e.to_string()))?;
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let result = filter_signature_from_memory(&mem, addr, &sig)
        .map_err(|e| ApiError::bad_request("SIGNATURE_FILTER", e.to_string()))?;
    let resolved_file = write_signature_file_with_fallback(&file, &result.signature_file)
        .map_err(|e| ApiError::bad_request("SIGNATURE_WRITE", e.to_string()))?;
    Ok(Json(SignatureFilterResponse {
        pid: req.pid,
        success: result.success,
        changed_count: result.changed_count,
        total_count: result.total_count,
        old_signature: result.old_signature,
        new_signature: result.new_signature,
        file,
        resolved_file,
    }))
}

#[utoipa::path(
    post,
    path = "/api/signature/scan",
    request_body = SignatureScanRequest,
    responses((status = 200, body = SignatureMatchesResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn signature_scan(
    Json(req): Json<SignatureScanRequest>,
) -> Result<Json<SignatureMatchesResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let file = normalize_sig_file(req.file_name);
    let sig = read_signature_file_with_fallback(&file)
        .map_err(|e| ApiError::bad_request("SIGNATURE_READ", e.to_string()))?;
    let regions = read_process_maps(req.pid)
        .map_err(|e| ApiError::bad_request("MAPS_READ", e.to_string()))?;
    let target = collect_scan_regions(&regions);
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let max_hits = req.max_hits.unwrap_or(256).min(4096);
    let hits = scan_signature_file(&mem, &target, &sig, max_hits)
        .map_err(|e| ApiError::bad_request("SIGNATURE_SCAN", e.to_string()))?;
    let append_path = resolve_signature_path(&file);
    let appended_to = append_signature_results(std::path::Path::new(&append_path), &hits)
        .ok()
        .map(|()| append_path);
    Ok(Json(SignatureMatchesResponse {
        pid: req.pid,
        file: Some(file),
        pattern: Some(format_signature(&sig.signature)),
        range_offset: Some(i64::from(sig.range)),
        count: hits.len(),
        matches: hits.iter().map(|a| format!("0x{a:X}")).collect(),
        appended_to,
    }))
}

#[utoipa::path(
    post,
    path = "/api/signature/match",
    request_body = SignatureMatchRequest,
    responses((status = 200, body = SignatureMatchesResponse), (status = 400, body = ApiErrorBody))
)]
pub async fn signature_match(
    Json(req): Json<SignatureMatchRequest>,
) -> Result<Json<SignatureMatchesResponse>, ApiError> {
    SecurityPolicy::default()
        .check_pid(req.pid)
        .map_err(|e| ApiError::forbidden("PROTECTED_PID", e.to_string()))?;
    let pattern = BytePattern::parse(&req.pattern)
        .map_err(|e| ApiError::bad_request("INVALID_PATTERN", e.to_string()))?;
    let regions = read_process_maps(req.pid)
        .map_err(|e| ApiError::bad_request("MAPS_READ", e.to_string()))?;
    let target = collect_scan_regions(&regions);
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let max_hits = req.max_hits.unwrap_or(256).min(4096);
    let hits = scan_signature(&mem, &target, &pattern, req.range_offset, max_hits)
        .map_err(|e| ApiError::bad_request("SIGNATURE_MATCH", e.to_string()))?;
    Ok(Json(SignatureMatchesResponse {
        pid: req.pid,
        file: None,
        pattern: Some(req.pattern),
        range_offset: Some(req.range_offset),
        count: hits.len(),
        matches: hits.iter().map(|a| format!("0x{a:X}")).collect(),
        appended_to: None,
    }))
}
