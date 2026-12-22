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
    pub bss_size: u64,
    pub segments: Vec<ModuleSegmentItem>,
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

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DisasmRequest {
    /// Optional target PID; when omitted, `hex_bytes` is disassembled directly.
    #[serde(default)]
    pub pid: Option<u32>,
    pub addr_hex: String,
    #[serde(default)]
    pub count: Option<usize>,
    #[serde(default)]
    pub hex_bytes: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DisasmItem {
    pub addr_hex: String,
    pub bytes_hex: String,
    pub text: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DisasmResponse {
    pub count: usize,
    pub instructions: Vec<DisasmItem>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadStringRequest {
    pub pid: u32,
    pub addr_hex: String,
    /// `"utf8"` (C-string) or `"utf16le"`.
    #[serde(default)]
    pub encoding: Option<String>,
    #[serde(default)]
    pub max_len: Option<usize>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReadStringResponse {
    pub pid: u32,
    pub addr_hex: String,
    pub encoding: String,
    pub value: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DumpModuleRequest {
    pub pid: u32,
    pub module: String,
    pub out_path: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DumpModuleResponse {
    pub pid: u32,
    pub start_hex: String,
    pub requested_bytes: usize,
    pub ok_bytes: usize,
    pub failed_pages: usize,
    pub sha256: String,
    pub output_path: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HwdbgCapsRequest {
    pub pid: u32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HwdbgCapsResponse {
    pub supported: bool,
    pub arch: String,
    pub breakpoint_slots: u8,
    pub watchpoint_slots: u8,
    pub debug_arch_version: u8,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ModuleSegmentItem {
    pub index: i32,
    pub prot: u8,
    pub start_hex: String,
    pub end_hex: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ModuleResolveRequest {
    pub pid: u32,
    pub module_name: String,
    pub segment_index: i32,
    /// `"start"` or `"end"`.
    pub which: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ModuleResolveResponse {
    pub pid: u32,
    pub module_name: String,
    pub segment_index: i32,
    pub which: String,
    pub address_hex: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TargetFindRequest {
    pub package_name: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TargetSelectRequest {
    pub pid: u32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TargetPidResponse {
    pub pid: u32,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanRegionsRequest {
    pub pid: u32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanRegionsResponse {
    pub pid: u32,
    pub count: usize,
    pub regions: Vec<RegionItem>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignatureCreateRequest {
    pub pid: u32,
    pub address_hex: String,
    /// Half-width in bytes around `address_hex` (1..=1200).
    pub range: i32,
    #[serde(default)]
    pub file_name: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SignatureCreateResponse {
    pub saved: bool,
    pub file: String,
    pub resolved_file: String,
    pub target_addr_hex: String,
    pub range: i32,
    pub byte_len: usize,
    pub signature: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignatureFilterRequest {
    pub pid: u32,
    pub address_hex: String,
    #[serde(default)]
    pub file_name: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SignatureFilterResponse {
    pub pid: u32,
    pub success: bool,
    pub changed_count: usize,
    pub total_count: usize,
    pub old_signature: String,
    pub new_signature: String,
    pub file: String,
    pub resolved_file: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignatureScanRequest {
    pub pid: u32,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub max_hits: Option<usize>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignatureMatchRequest {
    pub pid: u32,
    pub pattern: String,
    #[serde(default)]
    pub range_offset: i64,
    #[serde(default)]
    pub max_hits: Option<usize>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SignatureMatchesResponse {
    pub pid: u32,
    pub file: Option<String>,
    pub pattern: Option<String>,
    pub range_offset: Option<i64>,
    pub count: usize,
    pub matches: Vec<String>,
    pub appended_to: Option<String>,
}

// ---------------------------------------------------------------------------
// LSDriver kernel-mode protocol DTOs (dma-kernel / kernel/lsdriver)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelOpenRequest {
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub touch_slots: Option<i32>,
    #[serde(default)]
    pub init_gyro: Option<bool>,
    #[serde(default)]
    pub init_gnss: Option<bool>,
    #[serde(default)]
    pub connect_timeout_ms: Option<u64>,
    #[serde(default)]
    pub request_timeout_ms: Option<u64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelOpenResponse {
    pub connected: bool,
    pub request_obj_size: usize,
    pub request_address_hex: String,
    pub pid: i32,
    pub touch_initialized: bool,
    pub gyro_initialized: bool,
    pub gnss_initialized: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelStatusResponse {
    pub open: bool,
    pub pid: Option<i32>,
    pub touch_initialized: bool,
    pub gyro_initialized: bool,
    pub gnss_initialized: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelClosedResponse {
    pub closed: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelSegmentDto {
    pub index: i16,
    pub prot: u8,
    pub start_hex: String,
    pub end_hex: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelModuleDto {
    pub name: String,
    pub segments: Vec<KernelSegmentDto>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelRangeDto {
    pub start_hex: String,
    pub end_hex: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelInfoRequest {
    #[serde(default)]
    pub pid: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelInfoResponse {
    pub pid: i32,
    pub module_count: usize,
    pub region_count: usize,
    pub modules: Vec<KernelModuleDto>,
    pub regions: Vec<KernelRangeDto>,
    pub scan_regions: Vec<KernelRangeDto>,
    pub scan_region_count: usize,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelMemReadRequest {
    #[serde(default)]
    pub pid: Option<u32>,
    pub addr_hex: String,
    pub len: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelMemReadResponse {
    pub pid: i32,
    pub addr_hex: String,
    pub len: usize,
    pub bytes_read: usize,
    pub hex: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelMemWriteRequest {
    #[serde(default)]
    pub pid: Option<u32>,
    pub addr_hex: String,
    pub hex_bytes: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelMemWriteResponse {
    pub pid: i32,
    pub addr_hex: String,
    pub written: usize,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelReadStringRequest {
    #[serde(default)]
    pub pid: Option<u32>,
    pub addr_hex: String,
    #[serde(default)]
    pub max_len: Option<usize>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelReadStringResponse {
    pub pid: i32,
    pub addr_hex: String,
    pub value: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelTouchInitRequest {
    pub touch_slots: i32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelTouchInitResponse {
    pub status: i32,
    pub slots: i32,
    pub position_x: i32,
    pub position_y: i32,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelTouchEventRequest {
    /// down, move or up.
    pub action: String,
    pub slot: i32,
    #[serde(default)]
    pub x: Option<i32>,
    #[serde(default)]
    pub y: Option<i32>,
    #[serde(default)]
    pub screen_width: Option<i32>,
    #[serde(default)]
    pub screen_height: Option<i32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelTouchEventResponse {
    pub sent: bool,
    pub slot: i32,
    pub mapped_x: Option<i32>,
    pub mapped_y: Option<i32>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelGyroReportRequest {
    #[serde(default)]
    pub pid: Option<u32>,
    pub x: i32,
    pub y: i32,
    pub z: i32,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelGnssReportRequest {
    #[serde(default)]
    pub pid: Option<u32>,
    pub latitude_e7: i32,
    pub longitude_e7: i32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelOpStatusResponse {
    pub op: String,
    pub status: i32,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelBpPointDto {
    pub hit_addr_hex: String,
    pub bt: i32,
    pub bl: i32,
    pub bs: i32,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelBpSetRequest {
    #[serde(default)]
    pub pid: Option<u32>,
    /// hwbp, ptebp or stepbp.
    pub kind: String,
    pub points: Vec<KernelBpPointDto>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelBpRemoveRequest {
    /// hwbp, ptebp or stepbp.
    pub kind: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelBpStatusResponse {
    pub op: String,
    pub kind: String,
    pub status: i32,
    pub point_count: usize,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelMonitorRequest {
    #[serde(default)]
    pub tgid: Option<i32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelMonitorResponse {
    pub op: String,
    pub tgid: i32,
    pub status: i32,
    pub sent: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelEnvRequest {
    #[serde(default)]
    pub pid: Option<u32>,
    pub thread_name: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelEnvResponse {
    pub status: i32,
    pub thread_name: String,
    pub tpidr_el0_hex: String,
    pub pacga_lo_hex: String,
    pub pacga_hi_hex: String,
    pub tls_status: i32,
    pub pacga_status: i32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KernelNullResponse {
    pub ok: bool,
}
