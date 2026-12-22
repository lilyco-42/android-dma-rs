import type { I18nBundle, LangPref, ResolvedLang, ThemePref } from "./types";

export const FALLBACK_I18N: I18nBundle = {
  zh: {
    app_title: "Android DMA 工作台",
    app_subtitle: "DMA-BUF 诊断 · 进程内存映射 · 多模式扫描 · TOML 工作流",
    nav_overview: "概览与权限",
    nav_maps: "映射与 ELF",
    nav_scan: "内存扫描",
    nav_script: "TOML 脚本与 Hook",
    lang_label: "语言",
    lang_system: "跟随系统",
    lang_zh: "中文",
    lang_en: "English",
    theme_label: "主题",
    theme_system: "跟随系统",
    theme_light: "浅色",
    theme_dark: "深色",
    cmd_palette_btn: "命令面板",
    cmd_palette_placeholder: "输入命令或切换面板...",
    cmd_empty: "未找到匹配命令",
    shortcuts_hint:
      "快捷键：Ctrl/⌘+K 命令面板 · Ctrl/⌘+Enter 执行主操作 · Ctrl/⌘+Shift+L 切语言 · Ctrl/⌘+Shift+D 切主题",
    btn_refresh_policy: "刷新权限与堆列表",
    btn_inspect_maps: "解析进程映射",
    btn_run_scan: "执行扫描",
    btn_check_script: "静态校验脚本",
    btn_run_script: "执行脚本",
    btn_plan_hook: "生成时间 Hook 跳板",
    label_pid: "目标 PID",
    label_module_filter: "模块过滤关键词",
    label_scan_mode: "扫描模式",
    label_scan_value: "目标数值 / AOB 特征码",
    label_xor_key: "XOR 密钥 (十进制或 0x 十六进制)",
    label_allow_tier: "授权安全等级",
    label_time_scale: "时间倍率 (scale)",
    label_hook_va: "Hook 目标地址 (Hex)",
    confirm_t1_warning: "高权限操作需要明确确认：确认允许以当前安全等级执行？",
    status_connected: "本机服务已连接",
    status_error: "请求失败",
    openapi_link: "OpenAPI 3.1 JSON",
    scalar_link: "Scalar 交互式 API 文档",
    elf_title: "ELF Load Bias 与符号偏移换算",
    btn_calc_elf: "解析 ELF 偏移",
    fuzzy_title: "有状态模糊扫描 (快照 / 过滤 / 撤销)",
    btn_fuzzy_init: "初次快照",
    btn_fuzzy_refine: "增量过滤",
    btn_fuzzy_undo: "撤销上一步",
    ptr_title: "多级指针链反向扫描",
    btn_ptr_scan: "扫描指针链",
    disasm_title: "AArch64 反汇编器 (yaxpeax-arm)",
    btn_disasm: "反汇编",
    target_title: "目标查找与模块段解析",
    label_package: "包名 / 进程名",
    btn_target_find: "查找并填入 PID",
    label_resolve_module: "模块名",
    label_resolve_segment: "段索引",
    label_resolve_which: "段端点",
    btn_module_resolve: "解析地址",
    signature_title: "特征码工作流 (Signature.txt 兼容)",
    label_sig_addr: "中心地址 (Hex)",
    label_sig_range: "半宽 range",
    label_sig_file: "特征码文件",
    label_sig_pattern: "内联特征码 (XXh / ??)",
    label_sig_offset: "范围偏移 (range_offset)",
    btn_sig_create: "创建特征码",
    btn_sig_filter: "过滤变化字节",
    btn_sig_scan: "按文件扫描",
    btn_sig_match: "按特征码匹配",
  },
  en: {
    app_title: "Android DMA Workbench",
    app_subtitle: "DMA-BUF Diagnostics · Process Maps · Memory Scanner · TOML Workflows",
    nav_overview: "Overview & Policy",
    nav_maps: "Maps & ELF",
    nav_scan: "Memory Scan",
    nav_script: "TOML & Hook",
    lang_label: "Language",
    lang_system: "System",
    lang_zh: "中文",
    lang_en: "English",
    theme_label: "Theme",
    theme_system: "System",
    theme_light: "Light",
    theme_dark: "Dark",
    cmd_palette_btn: "Commands",
    cmd_palette_placeholder: "Type a command or switch panel...",
    cmd_empty: "No matching commands",
    shortcuts_hint:
      "Shortcuts: Ctrl/⌘+K Palette · Ctrl/⌘+Enter Primary Action · Ctrl/⌘+Shift+L Language · Ctrl/⌘+Shift+D Theme",
    btn_refresh_policy: "Refresh Policy & Heaps",
    btn_inspect_maps: "Inspect Process Maps",
    btn_run_scan: "Run Scan",
    btn_check_script: "Validate Script",
    btn_run_script: "Execute Script",
    btn_plan_hook: "Plan Time Hook Stub",
    label_pid: "Target PID",
    label_module_filter: "Module Filter",
    label_scan_mode: "Scan Mode",
    label_scan_value: "Target Value / AOB Pattern",
    label_xor_key: "XOR Key (dec or 0x hex)",
    label_allow_tier: "Allowed Safety Tier",
    label_time_scale: "Time Scale",
    label_hook_va: "Hook Target VA (Hex)",
    confirm_t1_warning: "Elevated tier requires confirmation: proceed with selected safety tier?",
    status_connected: "Local server connected",
    status_error: "Request failed",
    openapi_link: "OpenAPI 3.1 JSON",
    scalar_link: "Scalar API Reference",
    elf_title: "ELF Load Bias & Symbol Offset Resolver",
    btn_calc_elf: "Resolve ELF Offsets",
    fuzzy_title: "Stateful Fuzzy Scanner (Snapshot / Refine / Undo)",
    btn_fuzzy_init: "Initial Snapshot",
    btn_fuzzy_refine: "Refine",
    btn_fuzzy_undo: "Undo",
    ptr_title: "Multi-Level Pointer Chain Scanner",
    btn_ptr_scan: "Scan Pointer Chains",
    disasm_title: "AArch64 Disassembler (yaxpeax-arm)",
    btn_disasm: "Disassemble",
    target_title: "Target Lookup & Module Segment Resolver",
    label_package: "Package / Process Name",
    btn_target_find: "Find & Fill PID",
    label_resolve_module: "Module Name",
    label_resolve_segment: "Segment Index",
    label_resolve_which: "Segment Endpoint",
    btn_module_resolve: "Resolve Address",
    signature_title: "Signature Workflow (Signature.txt compatible)",
    label_sig_addr: "Center Address (Hex)",
    label_sig_range: "Half-width range",
    label_sig_file: "Signature File",
    label_sig_pattern: "Inline Pattern (XXh / ??)",
    label_sig_offset: "Range Offset (range_offset)",
    btn_sig_create: "Create Signature",
    btn_sig_filter: "Filter Changed Bytes",
    btn_sig_scan: "Scan From File",
    btn_sig_match: "Match Pattern",
  },
};

const memStore = new Map<string, string>();

export function safeStorageGet(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return memStore.get(key) ?? null;
  }
}

export function safeStorageSet(key: string, value: string): void {
  memStore.set(key, value);
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Fallback to in-memory store when storage is restricted.
  }
}

export function resolveLang(pref: LangPref): ResolvedLang {
  if (pref === "zh" || pref === "en") return pref;
  const nav = typeof navigator !== "undefined" ? navigator.language.toLowerCase() : "zh";
  return nav.startsWith("zh") ? "zh" : "en";
}

export function resolveDark(pref: ThemePref): boolean {
  if (pref === "dark") return true;
  if (pref === "light") return false;
  return (
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-color-scheme: dark)").matches
  );
}
