//! Strong-typed, zero-trust DTOs for `android-dma-server` OpenAPI 3.1 API.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Serialize, ToSchema)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub pid: u32,
    pub arch: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MapsRequest {
    pub pid: u32,
    #[serde(default)]
    pub module_contains: Option<String>,
    #[serde(default)]
    pub writable_only: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ModuleItem {
    pub name: String,
    pub path: String,
    pub base_hex: String,
    pub end_hex: String,
    pub size: u64,
    pub segment_count: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RegionItem {
    pub start_hex: String,
    pub end_hex: String,
    pub perms: String,
    pub kind: String,
    pub pathname: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MapsResponse {
    pub pid: u32,
    pub region_count: usize,
    pub modules: Vec<ModuleItem>,
    pub regions: Vec<RegionItem>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ElfRequest {
    pub path: String,
    pub runtime_base_hex: String,
    #[serde(default)]
    pub symbol: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ElfResponse {
    pub is_64bit: bool,
    pub runtime_base_hex: String,
    pub load_bias: String,
    pub build_id: Option<String>,
    pub segment_count: usize,
    pub symbol_va_hex: Option<String>,
    pub symbol_rva_hex: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MemReadRequest {
    pub pid: u32,
    pub addr_hex: String,
    pub len: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MemReadResponse {
    pub pid: u32,
    pub addr_hex: String,
    pub len: usize,
    pub hex: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExactScanRequest {
    pub pid: u32,
    /// `"i32"`, `"u32"`, `"f32"`, or `"aob"`.
    pub mode: String,
    pub value: String,
    #[serde(default)]
    pub max_hits: Option<usize>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanHitItem {
    pub addr_hex: String,
    pub module: Option<String>,
    pub raw_hex: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanResponse {
    pub pid: u32,
    pub count: usize,
    pub hits: Vec<ScanHitItem>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct XorScanRequest {
    pub pid: u32,
    pub plain: u32,
    pub key: u32,
    #[serde(default)]
    pub max_hits: Option<usize>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScriptCheckRequest {
    pub toml_source: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScriptCheckResponse {
    pub valid: bool,
    pub target_pid: u32,
    pub steps: usize,
    pub required_tier: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScriptRunRequest {
    pub toml_source: String,
    pub allow_tier: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TimeHookPlanRequest {
    pub scale: f64,
    pub target_hook_va_hex: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TimeHookPlanResponse {
    pub scale: f64,
    pub target_hook_va_hex: String,
    pub aarch64_trampoline_hex: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FuzzyInitRequest {
    pub pid: u32,
    /// `"i32"`, `"u32"`, `"i64"`, `"u64"`, `"f32"`, or `"f64"`.
    pub value_type: String,
    #[serde(default)]
    pub max_candidates: Option<usize>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FuzzyRefineRequest {
    pub pid: u32,
    /// `"increased"`, `"decreased"`, `"changed"`, `"unchanged"`, `"in_range"`.
    pub op: String,
    #[serde(default)]
    pub min: Option<f64>,
    #[serde(default)]
    pub max: Option<f64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FuzzyCandidateItem {
    pub addr_hex: String,
    pub value: f64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FuzzySessionResponse {
    pub total_candidates: usize,
    pub sample: Vec<FuzzyCandidateItem>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PointerScanRequest {
    pub pid: u32,
    pub target_addr_hex: String,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub max_offset_hex: Option<String>,
    #[serde(default)]
    pub max_results: Option<usize>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PointerChainItem {
    pub module_name: String,
    pub module_offset_hex: String,
    pub offsets_hex: Vec<String>,
    pub resolved_addr_hex: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PointerScanResponse {
    pub pid: u32,
    pub count: usize,
    pub chains: Vec<PointerChainItem>,
}
