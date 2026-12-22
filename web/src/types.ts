export type LangPref = "system" | "zh" | "en";
export type ResolvedLang = "zh" | "en";
export type ThemePref = "system" | "light" | "dark";
export type TabId = "overview" | "maps" | "scan" | "script";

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

export interface ModuleItem {
  name: string;
  path: string;
  base_hex: string;
  end_hex: string;
  size: number;
  segment_count: number;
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

export type I18nDict = Record<string, string>;
export type I18nBundle = Record<ResolvedLang, I18nDict>;
