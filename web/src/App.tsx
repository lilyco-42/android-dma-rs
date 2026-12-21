import { useCallback, useEffect, useMemo, useState } from "react";
import { Command } from "cmdk";
import { Toaster, toast } from "sonner";
import {
  Activity,
  Command as CommandIcon,
  Cpu,
  FileCode2,
  Globe,
  Layers,
  Moon,
  Search,
  ShieldCheck,
  Sun,
  Monitor,
} from "lucide-react";
import {
  FALLBACK_I18N,
  resolveDark,
  resolveLang,
  safeStorageGet,
  safeStorageSet,
} from "./i18n";
import type {
  HealthResponse,
  HeapsResponse,
  I18nBundle,
  LangPref,
  MapsResponse,
  PolicyResponse,
  ScanResponse,
  ScriptCheckResponse,
  TabId,
  ThemePref,
  TimeHookPlanResponse,
} from "./types";

const DEFAULT_WORKFLOW = `version = 1
target_pid = 1
io_mode = "auto"

[[step]]
action = "maps"
writable_only = true
`;

async function apiJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.message ?? `HTTP ${res.status}`);
  }
  return data as T;
}

export function App() {
  const [i18n, setI18n] = useState<I18nBundle>(FALLBACK_I18N);
  const [langPref, setLangPref] = useState<LangPref>(() => {
    const saved = safeStorageGet("dma.lang");
    return saved === "zh" || saved === "en" || saved === "system" ? saved : "system";
  });
  const [themePref, setThemePref] = useState<ThemePref>(() => {
    const saved = safeStorageGet("dma.theme");
    return saved === "light" || saved === "dark" || saved === "system" ? saved : "system";
  });
  const [tab, setTab] = useState<TabId>("overview");
  const [cmdOpen, setCmdOpen] = useState(false);

  // Overview state
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [policy, setPolicy] = useState<PolicyResponse | null>(null);
  const [heaps, setHeaps] = useState<HeapsResponse | null>(null);
  const [loading, setLoading] = useState(false);

  // Maps state
  const [pidInput, setPidInput] = useState("");
  const [moduleFilter, setModuleFilter] = useState("");
  const [writableOnly, setWritableOnly] = useState(false);
  const [mapsResult, setMapsResult] = useState<MapsResponse | null>(null);

  // Scan state
  const [scanMode, setScanMode] = useState<"i32" | "u32" | "f32" | "aob" | "xor">("i32");
  const [scanValue, setScanValue] = useState("100");
  const [xorKey, setXorKey] = useState("0x5a3c9911");
  const [scanResult, setScanResult] = useState<ScanResponse | null>(null);

  // Script & Hook state
  const [scriptText, setScriptText] = useState(DEFAULT_WORKFLOW);
  const [allowTier, setAllowTier] = useState<"T0" | "T1" | "T2" | "T3">("T0");
  const [tierConfirmed, setTierConfirmed] = useState(false);
  const [scriptCheckResult, setScriptCheckResult] = useState<ScriptCheckResponse | null>(null);
  const [scriptRunJson, setScriptRunJson] = useState<string>("");
  const [timeScale, setTimeScale] = useState("2.0");
  const [hookVa, setHookVa] = useState("0x70a012345678");
  const [hookPlan, setHookPlan] = useState<TimeHookPlanResponse | null>(null);

  const lang = useMemo(() => resolveLang(langPref), [langPref]);
  const t = useCallback((key: string) => i18n[lang]?.[key] ?? FALLBACK_I18N[lang][key] ?? key, [i18n, lang]);

  // Persist & apply language
  useEffect(() => {
    safeStorageSet("dma.lang", langPref);
    document.documentElement.lang = lang === "zh" ? "zh-CN" : "en-US";
  }, [langPref, lang]);

  // Persist & apply theme
  useEffect(() => {
    safeStorageSet("dma.theme", themePref);
    const apply = () => {
      document.documentElement.classList.toggle("dark", resolveDark(themePref));
    };
    apply();
    const mq = window.matchMedia?.("(prefers-color-scheme: dark)");
    if (themePref === "system" && mq) {
      mq.addEventListener("change", apply);
      return () => mq.removeEventListener("change", apply);
    }
    return undefined;
  }, [themePref]);

  const refreshOverview = useCallback(async () => {
    setLoading(true);
    try {
      const [h, p, hp] = await Promise.all([
        apiJson<HealthResponse>("/api/health"),
        apiJson<PolicyResponse>("/api/policy"),
        apiJson<HeapsResponse>("/api/heaps"),
      ]);
      setHealth(h);
      setPolicy(p);
      setHeaps(hp);
      setPidInput((cur) => (cur ? cur : String(h.pid)));
      setScriptText((cur) =>
        cur.includes("target_pid = 1\n") ? cur.replace("target_pid = 1\n", `target_pid = ${h.pid}\n`) : cur,
      );
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    apiJson<I18nBundle>("/api/i18n")
      .then((bundle) => {
        if (bundle.zh && bundle.en) setI18n(bundle);
      })
      .catch(() => {
        // Fallback dictionary already loaded.
      });
    void refreshOverview();
  }, [refreshOverview]);

  const runMaps = useCallback(async () => {
    const pid = Number(pidInput || health?.pid || 0);
    if (!pid) return;
    setLoading(true);
    try {
      const res = await apiJson<MapsResponse>("/api/maps", {
        method: "POST",
        body: JSON.stringify({
          pid,
          module_contains: moduleFilter.trim() ? moduleFilter.trim() : null,
          writable_only: writableOnly,
        }),
      });
      setMapsResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [pidInput, health, moduleFilter, writableOnly]);

  const runScan = useCallback(async () => {
    const pid = Number(pidInput || health?.pid || 0);
    if (!pid) return;
    setLoading(true);
    try {
      if (scanMode === "xor") {
        const plain = Number(scanValue.trim());
        const key = xorKey.trim().startsWith("0x")
          ? Number.parseInt(xorKey.trim().slice(2), 16)
          : Number(xorKey.trim());
        const res = await apiJson<ScanResponse>("/api/scan/xor", {
          method: "POST",
          body: JSON.stringify({ pid, plain, key, max_hits: 64 }),
        });
        setScanResult(res);
      } else {
        const res = await apiJson<ScanResponse>("/api/scan/exact", {
          method: "POST",
          body: JSON.stringify({ pid, mode: scanMode, value: scanValue, max_hits: 64 }),
        });
        setScanResult(res);
      }
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [pidInput, health, scanMode, scanValue, xorKey]);

  const runScriptCheck = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiJson<ScriptCheckResponse>("/api/script/check", {
        method: "POST",
        body: JSON.stringify({ toml_source: scriptText }),
      });
      setScriptCheckResult(res);
      toast.success(`OK (${res.required_tier}, ${res.steps} steps)`);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [scriptText]);

  const runScriptExec = useCallback(async () => {
    if (allowTier !== "T0" && !tierConfirmed) {
      toast.error(t("confirm_t1_warning"));
      return;
    }
    setLoading(true);
    try {
      const res = await apiJson<unknown>("/api/script/run", {
        method: "POST",
        body: JSON.stringify({ toml_source: scriptText, allow_tier: allowTier }),
      });
      setScriptRunJson(JSON.stringify(res, null, 2));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [allowTier, tierConfirmed, scriptText, t]);

  const runHookPlan = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiJson<TimeHookPlanResponse>("/api/time-hook/plan", {
        method: "POST",
        body: JSON.stringify({
          scale: Number(timeScale),
          target_hook_va_hex: hookVa,
        }),
      });
      setHookPlan(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [timeScale, hookVa]);

  const runPrimaryAction = useCallback(() => {
    if (tab === "overview") void refreshOverview();
    else if (tab === "maps") void runMaps();
    else if (tab === "scan") void runScan();
    else void runScriptCheck();
  }, [tab, refreshOverview, runMaps, runScan, runScriptCheck]);

  const cycleLang = useCallback(() => {
    setLangPref((p) => (p === "system" ? "zh" : p === "zh" ? "en" : "system"));
  }, []);

  const cycleTheme = useCallback(() => {
    setThemePref((p) => (p === "system" ? "light" : p === "light" ? "dark" : "system"));
  }, []);

  // Global keyboard shortcuts (IME-safe)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.repeat) return;
      const mod = e.ctrlKey || e.metaKey;
      if (mod && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
      } else if (e.key === "Escape" && cmdOpen) {
        e.preventDefault();
        setCmdOpen(false);
      } else if (mod && e.key === "Enter") {
        e.preventDefault();
        runPrimaryAction();
      } else if (mod && e.shiftKey && e.key.toLowerCase() === "l") {
        e.preventDefault();
        cycleLang();
      } else if (mod && e.shiftKey && e.key.toLowerCase() === "d") {
        e.preventDefault();
        cycleTheme();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [cmdOpen, runPrimaryAction, cycleLang, cycleTheme]);

  return (
    <div className="min-h-screen bg-background text-foreground pb-[max(1.5rem,env(safe-area-inset-bottom))]">
      <Toaster position="top-right" richColors />

      {/* Top Header */}
      <header className="border-b border-border bg-card/80 backdrop-blur sticky top-0 z-20">
        <div className="mx-auto max-w-6xl px-3 sm:px-6 py-3 flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <Cpu className="h-5 w-5 text-primary shrink-0" />
                <h1 className="text-base sm:text-lg font-semibold truncate">{t("app_title")}</h1>
              </div>
              <p className="text-xs text-muted-foreground break-words">{t("app_subtitle")}</p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                data-testid="cmd-palette-trigger"
                onClick={() => setCmdOpen(true)}
                className="min-h-11 px-3 rounded-lg border border-border bg-secondary text-secondary-foreground text-sm font-medium inline-flex items-center gap-1.5 hover:bg-accent transition-colors"
              >
                <CommandIcon className="h-4 w-4" />
                <span>{t("cmd_palette_btn")}</span>
              </button>

              <label className="sr-only" htmlFor="lang-select">
                {t("lang_label")}
              </label>
              <div className="inline-flex items-center rounded-lg border border-border bg-card px-2 min-h-11 gap-1">
                <Globe className="h-4 w-4 text-muted-foreground shrink-0" />
                <select
                  id="lang-select"
                  data-testid="lang-select"
                  value={langPref}
                  onChange={(e) => setLangPref(e.target.value as LangPref)}
                  className="bg-transparent text-base sm:text-sm focus:outline-none py-1"
                >
                  <option value="system">{t("lang_system")}</option>
                  <option value="zh">{t("lang_zh")}</option>
                  <option value="en">{t("lang_en")}</option>
                </select>
              </div>

              <label className="sr-only" htmlFor="theme-select">
                {t("theme_label")}
              </label>
              <div className="inline-flex items-center rounded-lg border border-border bg-card px-2 min-h-11 gap-1">
                {themePref === "dark" ? (
                  <Moon className="h-4 w-4 text-muted-foreground shrink-0" />
                ) : themePref === "light" ? (
                  <Sun className="h-4 w-4 text-muted-foreground shrink-0" />
                ) : (
                  <Monitor className="h-4 w-4 text-muted-foreground shrink-0" />
                )}
                <select
                  id="theme-select"
                  data-testid="theme-select"
                  value={themePref}
                  onChange={(e) => setThemePref(e.target.value as ThemePref)}
                  className="bg-transparent text-base sm:text-sm focus:outline-none py-1"
                >
                  <option value="system">{t("theme_system")}</option>
                  <option value="light">{t("theme_light")}</option>
                  <option value="dark">{t("theme_dark")}</option>
                </select>
              </div>
            </div>
          </div>

          {/* Responsive Grid Navigation — Zero Horizontal Scroll */}
          <nav aria-label="Main" className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            {(
              [
                ["overview", t("nav_overview"), ShieldCheck],
                ["maps", t("nav_maps"), Layers],
                ["scan", t("nav_scan"), Search],
                ["script", t("nav_script"), FileCode2],
              ] as const
            ).map(([id, label, Icon]) => (
              <button
                key={id}
                type="button"
                data-testid={`tab-${id}`}
                onClick={() => setTab(id)}
                className={`min-h-11 px-3 rounded-lg text-sm font-medium inline-flex items-center justify-center gap-2 border transition-colors ${
                  tab === id
                    ? "bg-primary text-primary-foreground border-primary"
                    : "bg-card text-foreground border-border hover:bg-accent"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="truncate">{label}</span>
              </button>
            ))}
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-6xl px-3 sm:px-6 py-4 space-y-4">
        <p className="text-xs text-muted-foreground break-words">{t("shortcuts_hint")}</p>

        {tab === "overview" && (
          <section className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                data-testid="btn-refresh-policy"
                onClick={() => void refreshOverview()}
                disabled={loading}
                className="min-h-11 px-4 rounded-lg bg-primary text-primary-foreground text-sm font-medium inline-flex items-center gap-2 hover:opacity-90 disabled:opacity-50"
              >
                <Activity className="h-4 w-4" />
                <span>{t("btn_refresh_policy")}</span>
              </button>
              <a
                href="/openapi.json"
                target="_blank"
                rel="noreferrer"
                className="min-h-11 px-3 rounded-lg border border-border bg-card text-sm inline-flex items-center hover:bg-accent"
              >
                {t("openapi_link")}
              </a>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="rounded-xl border border-border bg-card p-4 space-y-1">
                <div className="text-xs text-muted-foreground">{t("status_connected")}</div>
                <div className="text-lg font-semibold" data-testid="health-status">
                  {health ? `PID ${health.pid} · ${health.arch}` : "..."}
                </div>
                <div className="text-xs text-muted-foreground">v{health?.version ?? "0.1.0"}</div>
              </div>

              <div className="rounded-xl border border-border bg-card p-4 space-y-1">
                <div className="text-xs text-muted-foreground">UID / Capabilities (caps)</div>
                <div className="text-lg font-semibold" data-testid="policy-uid">
                  {policy ? `UID ${policy.uid} (${policy.is_root ? "root" : "user"})` : "..."}
                </div>
                <div className="text-xs text-muted-foreground break-all">
                  PTRACE: {String(policy?.cap_sys_ptrace ?? false)} · ADMIN:{" "}
                  {String(policy?.cap_sys_admin ?? false)}
                </div>
              </div>

              <div className="rounded-xl border border-border bg-card p-4 space-y-1">
                <div className="text-xs text-muted-foreground">DMA-BUF Heaps</div>
                <div className="text-lg font-semibold">
                  {heaps ? (heaps.available ? `${heaps.heaps.length} heaps` : "N/A on host") : "..."}
                </div>
                <div className="text-xs text-muted-foreground break-words">
                  {heaps?.reason ?? heaps?.root ?? "/dev/dma_heap"}
                </div>
              </div>
            </div>
          </section>
        )}

        {tab === "maps" && (
          <section className="space-y-4">
            <div className="rounded-xl border border-border bg-card p-4 grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="flex flex-col gap-1 text-sm">
                <span>{t("label_pid")}</span>
                <input
                  data-testid="maps-pid-input"
                  type="number"
                  value={pidInput}
                  onChange={(e) => setPidInput(e.target.value)}
                  className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                />
              </label>
              <label className="flex flex-col gap-1 text-sm">
                <span>{t("label_module_filter")}</span>
                <input
                  data-testid="maps-filter-input"
                  type="text"
                  value={moduleFilter}
                  onChange={(e) => setModuleFilter(e.target.value)}
                  placeholder="libc / libil2cpp"
                  className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                />
              </label>
              <div className="flex flex-col justify-end gap-2">
                <label className="inline-flex items-center gap-2 text-sm min-h-11">
                  <input
                    type="checkbox"
                    checked={writableOnly}
                    onChange={(e) => setWritableOnly(e.target.checked)}
                    className="h-4 w-4"
                  />
                  <span>Writable only (rw)</span>
                </label>
                <button
                  type="button"
                  data-testid="btn-inspect-maps"
                  onClick={() => void runMaps()}
                  disabled={loading}
                  className="min-h-11 px-4 rounded-lg bg-primary text-primary-foreground text-sm font-medium"
                >
                  {t("btn_inspect_maps")}
                </button>
              </div>
            </div>

            {mapsResult && (
              <div className="rounded-xl border border-border bg-card p-4 space-y-2">
                <div className="text-sm font-medium" data-testid="maps-summary">
                  PID {mapsResult.pid}: {mapsResult.region_count} regions,{" "}
                  {mapsResult.modules.length} modules
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead>
                      <tr className="border-b border-border text-muted-foreground">
                        <th className="py-2 pr-3">Range</th>
                        <th className="py-2 pr-3">Perms</th>
                        <th className="py-2 pr-3">Kind</th>
                        <th className="py-2">Pathname</th>
                      </tr>
                    </thead>
                    <tbody>
                      {mapsResult.regions.slice(0, 40).map((r, idx) => (
                        <tr key={idx} className="border-b border-border/50">
                          <td className="py-1.5 pr-3 font-mono whitespace-nowrap">
                            {r.start_hex}-{r.end_hex}
                          </td>
                          <td className="py-1.5 pr-3 font-mono">{r.perms}</td>
                          <td className="py-1.5 pr-3">{r.kind}</td>
                          <td className="py-1.5 font-mono break-all">{r.pathname ?? "[anon]"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>
        )}

        {tab === "scan" && (
          <section className="space-y-4">
            <div className="rounded-xl border border-border bg-card p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <label className="flex flex-col gap-1 text-sm">
                <span>{t("label_pid")}</span>
                <input
                  type="number"
                  value={pidInput}
                  onChange={(e) => setPidInput(e.target.value)}
                  className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                />
              </label>
              <label className="flex flex-col gap-1 text-sm">
                <span>{t("label_scan_mode")}</span>
                <select
                  value={scanMode}
                  onChange={(e) =>
                    setScanMode(e.target.value as "i32" | "u32" | "f32" | "aob" | "xor")
                  }
                  className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                >
                  <option value="i32">Exact i32</option>
                  <option value="u32">Exact u32</option>
                  <option value="f32">Float f32 (±0.01)</option>
                  <option value="aob">AOB Pattern (??)</option>
                  <option value="xor">XOR Known u32</option>
                </select>
              </label>
              <label className="flex flex-col gap-1 text-sm">
                <span>{t("label_scan_value")}</span>
                <input
                  type="text"
                  value={scanValue}
                  onChange={(e) => setScanValue(e.target.value)}
                  className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                />
              </label>
              {scanMode === "xor" && (
                <label className="flex flex-col gap-1 text-sm">
                  <span>{t("label_xor_key")}</span>
                  <input
                    type="text"
                    value={xorKey}
                    onChange={(e) => setXorKey(e.target.value)}
                    className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                  />
                </label>
              )}
              <div className="flex items-end">
                <button
                  type="button"
                  onClick={() => void runScan()}
                  disabled={loading}
                  className="w-full min-h-11 px-4 rounded-lg bg-primary text-primary-foreground text-sm font-medium"
                >
                  {t("btn_run_scan")}
                </button>
              </div>
            </div>

            {scanResult && (
              <div className="rounded-xl border border-border bg-card p-4 space-y-2">
                <div className="text-sm font-medium">
                  PID {scanResult.pid}: {scanResult.count} hits
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead>
                      <tr className="border-b border-border text-muted-foreground">
                        <th className="py-2 pr-3">Address</th>
                        <th className="py-2 pr-3">Raw</th>
                        <th className="py-2">Module</th>
                      </tr>
                    </thead>
                    <tbody>
                      {scanResult.hits.map((h, i) => (
                        <tr key={i} className="border-b border-border/50">
                          <td className="py-1.5 pr-3 font-mono">{h.addr_hex}</td>
                          <td className="py-1.5 pr-3 font-mono">{h.raw_hex}</td>
                          <td className="py-1.5 font-mono break-all">{h.module ?? "[anon]"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>
        )}

        {tab === "script" && (
          <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-xl border border-border bg-card p-4 space-y-3">
              <textarea
                rows={9}
                value={scriptText}
                onChange={(e) => setScriptText(e.target.value)}
                className="w-full p-3 rounded-lg border border-input bg-background font-mono text-base sm:text-sm"
              />
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label={t("label_allow_tier")}
                  value={allowTier}
                  onChange={(e) => {
                    setAllowTier(e.target.value as "T0" | "T1" | "T2" | "T3");
                    setTierConfirmed(false);
                  }}
                  className="min-h-11 px-3 rounded-lg border border-input bg-background text-base sm:text-sm"
                >
                  <option value="T0">T0 (ReadOnly)</option>
                  <option value="T1">T1 (Confirm)</option>
                  <option value="T2">T2 (Token)</option>
                  <option value="T3">T3 (NeverAuto)</option>
                </select>
                <button
                  type="button"
                  onClick={() => void runScriptCheck()}
                  className="min-h-11 px-4 rounded-lg border border-border bg-secondary text-secondary-foreground text-sm font-medium"
                >
                  {t("btn_check_script")}
                </button>
                <button
                  type="button"
                  onClick={() => void runScriptExec()}
                  className="min-h-11 px-4 rounded-lg bg-primary text-primary-foreground text-sm font-medium"
                >
                  {t("btn_run_script")}
                </button>
              </div>
              {allowTier !== "T0" && (
                <label className="flex items-center gap-2 text-xs text-destructive min-h-11">
                  <input
                    type="checkbox"
                    checked={tierConfirmed}
                    onChange={(e) => setTierConfirmed(e.target.checked)}
                    className="h-4 w-4"
                  />
                  <span>{t("confirm_t1_warning")}</span>
                </label>
              )}
              {scriptCheckResult && (
                <div className="text-xs font-mono text-muted-foreground">
                  valid={String(scriptCheckResult.valid)} tier={scriptCheckResult.required_tier}{" "}
                  steps={scriptCheckResult.steps}
                </div>
              )}
              {scriptRunJson && (
                <pre className="p-3 rounded-lg bg-muted text-xs overflow-x-auto max-h-60">
                  {scriptRunJson}
                </pre>
              )}
            </div>

            <div className="rounded-xl border border-border bg-card p-4 space-y-3">
              <div className="text-sm font-semibold">AArch64 Time Hook Trampoline Planner</div>
              <label className="flex flex-col gap-1 text-sm">
                <span>{t("label_time_scale")}</span>
                <input
                  type="text"
                  value={timeScale}
                  onChange={(e) => setTimeScale(e.target.value)}
                  className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                />
              </label>
              <label className="flex flex-col gap-1 text-sm">
                <span>{t("label_hook_va")}</span>
                <input
                  type="text"
                  value={hookVa}
                  onChange={(e) => setHookVa(e.target.value)}
                  className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                />
              </label>
              <button
                type="button"
                onClick={() => void runHookPlan()}
                className="min-h-11 px-4 rounded-lg bg-primary text-primary-foreground text-sm font-medium"
              >
                {t("btn_plan_hook")}
              </button>
              {hookPlan && (
                <pre className="p-3 rounded-lg bg-muted text-xs overflow-x-auto">
                  {JSON.stringify(hookPlan, null, 2)}
                </pre>
              )}
            </div>
          </section>
        )}
      </main>

      {/* Command Palette (cmdk) */}
      {cmdOpen && (
        <div
          role="dialog"
          aria-modal="true"
          data-testid="cmd-palette-dialog"
          className="fixed inset-0 z-50 bg-black/50 flex items-start justify-center p-4 pt-20"
          onClick={() => setCmdOpen(false)}
        >
          <div
            className="w-full max-w-lg rounded-xl border border-border bg-popover text-popover-foreground shadow-xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <Command className="w-full">
              <Command.Input
                autoFocus
                placeholder={t("cmd_palette_placeholder")}
                className="w-full px-4 py-3 text-base border-b border-border bg-transparent focus:outline-none"
              />
              <Command.List className="max-h-72 overflow-y-auto p-2 space-y-1">
                <Command.Empty className="py-6 text-center text-sm text-muted-foreground">
                  {t("cmd_empty")}
                </Command.Empty>
                <Command.Item
                  onSelect={() => {
                    setTab("overview");
                    setCmdOpen(false);
                  }}
                  className="px-3 py-2.5 rounded-lg text-sm cursor-pointer aria-selected:bg-accent"
                >
                  {t("nav_overview")}
                </Command.Item>
                <Command.Item
                  onSelect={() => {
                    setTab("maps");
                    setCmdOpen(false);
                  }}
                  className="px-3 py-2.5 rounded-lg text-sm cursor-pointer aria-selected:bg-accent"
                >
                  {t("nav_maps")}
                </Command.Item>
                <Command.Item
                  onSelect={() => {
                    setTab("scan");
                    setCmdOpen(false);
                  }}
                  className="px-3 py-2.5 rounded-lg text-sm cursor-pointer aria-selected:bg-accent"
                >
                  {t("nav_scan")}
                </Command.Item>
                <Command.Item
                  onSelect={() => {
                    setTab("script");
                    setCmdOpen(false);
                  }}
                  className="px-3 py-2.5 rounded-lg text-sm cursor-pointer aria-selected:bg-accent"
                >
                  {t("nav_script")}
                </Command.Item>
                <Command.Item
                  onSelect={() => {
                    cycleLang();
                    setCmdOpen(false);
                  }}
                  className="px-3 py-2.5 rounded-lg text-sm cursor-pointer aria-selected:bg-accent"
                >
                  {t("lang_label")} (Ctrl+Shift+L)
                </Command.Item>
                <Command.Item
                  onSelect={() => {
                    cycleTheme();
                    setCmdOpen(false);
                  }}
                  className="px-3 py-2.5 rounded-lg text-sm cursor-pointer aria-selected:bg-accent"
                >
                  {t("theme_label")} (Ctrl+Shift+D)
                </Command.Item>
              </Command.List>
            </Command>
          </div>
        </div>
      )}
    </div>
  );
}
