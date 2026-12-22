export type LangPref = "system" | "zh" | "en";
export type ResolvedLang = "zh" | "en";
export type ThemePref = "system" | "light" | "dark";
export type TabId = "overview" | "maps" | "scan" | "script" | "kernel";

export interface HealthResponse {
  status: string;
  version: string;
  pid: number;
  arch: string;
}

export interface PolicyResponse {
  pid: number;
  uid: number;
  is_root: boolean;
  effective_caps: string[];
  cap_sys_ptrace: boolean;
  cap_sys_admin: boolean;
}

export interface HeapEntry {
  name: string;
  path: string;
  readable: boolean;
  writable: boolean;
  security_sensitive: boolean;
}

export interface HeapsResponse {
  root: string;
  available: boolean;
  reason?: string;
  heaps: HeapEntry[];
}

export interface ModuleSegmentItem {
  index: number;
  prot: number;
  start_hex: string;
  end_hex: string;
}

export interface ModuleItem {
  name: string;
  path: string;
  base_hex: string;
  end_hex: string;
  size: number;
  segment_count: number;
  bss_size: number;
  segments: ModuleSegmentItem[];
}

export interface RegionItem {
  start_hex: string;
  end_hex: string;
  perms: string;
  kind: string;
  pathname: string | null;
}

export interface MapsResponse {
  pid: number;
  region_count: number;
  modules: ModuleItem[];
  regions: RegionItem[];
}

export interface ScanHitItem {
  addr_hex: string;
  module: string | null;
  raw_hex: string;
}

export interface ScanResponse {
  pid: number;
  count: number;
  hits: ScanHitItem[];
}

export interface ScriptCheckResponse {
  valid: boolean;
  target_pid: number;
  steps: number;
  required_tier: string;
}

export interface TimeHookPlanResponse {
  scale: number;
  target_hook_va_hex: string;
  aarch64_trampoline_hex: string;
}

export interface ElfResponse {
  is_64bit: boolean;
  runtime_base_hex: string;
  load_bias: string;
  build_id: string | null;
  segment_count: number;
  symbol_va_hex: string | null;
  symbol_rva_hex: string | null;
}

export interface FuzzySessionResponse {
  total_candidates: number;
  sample: Array<{ addr_hex: string; value: number }>;
}

export interface PointerScanResponse {
  pid: number;
  count: number;
  chains: Array<{
    module_name: string;
    module_offset_hex: string;
    offsets_hex: string[];
    resolved_addr_hex: string;
  }>;
}

export interface DisasmResponse {
  count: number;
  instructions: Array<{
    addr_hex: string;
    bytes_hex: string;
    text: string;
  }>;
}

export interface TargetPidResponse {
  pid: number;
}

export interface ModuleResolveResponse {
  pid: number;
  module_name: string;
  segment_index: number;
  which: string;
  address_hex: string;
}

export interface SignatureCreateResponse {
  saved: boolean;
  file: string;
  resolved_file: string;
  target_addr_hex: string;
  range: number;
  byte_len: number;
  signature: string;
}

export interface SignatureFilterResponse {
  pid: number;
  success: boolean;
  changed_count: number;
  total_count: number;
  old_signature: string;
  new_signature: string;
  file: string;
  resolved_file: string;
}

export interface SignatureMatchesResponse {
  pid: number;
  file: string | null;
  pattern: string | null;
  range_offset: number | null;
  count: number;
  matches: string[];
  appended_to: string | null;
}

export type I18nDict = Record<string, string>;
export type I18nBundle = Record<ResolvedLang, I18nDict>;

export interface KernelRangeItem {
  start_hex: string;
  end_hex: string;
}

export interface KernelSegmentItem {
  index: number;
  prot: number;
  start_hex: string;
  end_hex: string;
}

export interface KernelModuleItem {
  name: string;
  segments: KernelSegmentItem[];
}

export interface KernelInfoResponse {
  pid: number;
  module_count: number;
  region_count: number;
  modules: KernelModuleItem[];
  regions: KernelRangeItem[];
  scan_regions: KernelRangeItem[];
  scan_region_count: number;
}

export interface KernelStatusResponse {
  open: boolean;
  pid: number | null;
  touch_initialized: boolean;
  gyro_initialized: boolean;
  gnss_initialized: boolean;
}
