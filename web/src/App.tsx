import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Preferences,
  usePreferences,
  type PreferenceLabels,
} from "@lyco-team/lilyco-ui";
import {
  CommandPalette,
  Kbd,
  commandLabels,
  type ClarityCommand,
} from "@lyco-team/lilyco-ui/clarity";
import { Toaster, toast } from "sonner";
import {
  Activity,
  BookOpen,
  Cpu,
  FileCode2,
  Layers,
  Search,
  ShieldCheck,
} from "lucide-react";
import { FALLBACK_I18N } from "./i18n";
import type {
  DisasmResponse,
  ElfResponse,
  FuzzySessionResponse,
  HealthResponse,
  HeapsResponse,
  I18nBundle,
  KernelInfoResponse,
  KernelStatusResponse,
  MapsResponse,
  ModuleResolveResponse,
  PointerScanResponse,
  PolicyResponse,
  ScanResponse,
  ScriptCheckResponse,
  SignatureCreateResponse,
  SignatureFilterResponse,
  SignatureMatchesResponse,
  TabId,
  TargetPidResponse,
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
  const prefs = usePreferences();
  const [i18n, setI18n] = useState<I18nBundle>(FALLBACK_I18N);
  const [tab, setTab] = useState<TabId>("overview");

  // Overview state
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [policy, setPolicy] = useState<PolicyResponse | null>(null);
  const [heaps, setHeaps] = useState<HeapsResponse | null>(null);
  const [loading, setLoading] = useState(false);

  // Maps & ELF state
  const [pidInput, setPidInput] = useState("");
  const [moduleFilter, setModuleFilter] = useState("");
  const [writableOnly, setWritableOnly] = useState(false);
  const [mapsResult, setMapsResult] = useState<MapsResponse | null>(null);
  const [elfPath, setElfPath] = useState("/usr/lib/libc.so.6");
  const [elfBase, setElfBase] = useState("0x7000000000");
  const [elfSymbol, setElfSymbol] = useState("clock_gettime");
  const [elfResult, setElfResult] = useState<ElfResponse | null>(null);
  const [disasmAddr, setDisasmAddr] = useState("0x70000000");
  const [disasmHex, setDisasmHex] = useState("1f2003d5 00021fd6 c0035fd6");
  const [disasmResult, setDisasmResult] = useState<DisasmResponse | null>(null);
  const [targetPackage, setTargetPackage] = useState("");
  const [resolveModule, setResolveModule] = useState("libil2cpp.so");
  const [resolveSegment, setResolveSegment] = useState("0");
  const [resolveWhich, setResolveWhich] = useState<"start" | "end">("start");
  const [resolveResult, setResolveResult] = useState<ModuleResolveResponse | null>(null);

  // Scan state (Exact / XOR / Fuzzy / Pointer)
  const [scanMode, setScanMode] = useState<"i32" | "u32" | "f32" | "aob" | "xor">("i32");
  const [scanValue, setScanValue] = useState("100");
  const [xorKey, setXorKey] = useState("0x5a3c9911");
  const [scanResult, setScanResult] = useState<ScanResponse | null>(null);
  const [fuzzyType, setFuzzyType] = useState<"i32" | "u32" | "f32" | "i64">("i32");
  const [fuzzyOp, setFuzzyOp] = useState<"increased" | "decreased" | "changed" | "unchanged">(
    "changed",
  );
  const [fuzzyResult, setFuzzyResult] = useState<FuzzySessionResponse | null>(null);
  const [ptrTarget, setPtrTarget] = useState("0x7000001000");
  const [ptrDepth, setPtrDepth] = useState("2");
  const [ptrResult, setPtrResult] = useState<PointerScanResponse | null>(null);
  const [sigAddr, setSigAddr] = useState("0x7000001000");
  const [sigRange, setSigRange] = useState("32");
  const [sigFile, setSigFile] = useState("Signature.txt");
  const [sigPattern, setSigPattern] = useState("A0h A1h ?? A3h");
  const [sigOffset, setSigOffset] = useState("0");
  const [sigCreateResult, setSigCreateResult] = useState<SignatureCreateResponse | null>(null);
  const [sigFilterResult, setSigFilterResult] = useState<SignatureFilterResponse | null>(null);
  const [sigMatchResult, setSigMatchResult] = useState<SignatureMatchesResponse | null>(null);

  // Script & Hook state
  const [scriptText, setScriptText] = useState(DEFAULT_WORKFLOW);
  const [allowTier, setAllowTier] = useState<"T0" | "T1" | "T2" | "T3">("T0");
  const [tierConfirmed, setTierConfirmed] = useState(false);
  const [scriptCheckResult, setScriptCheckResult] = useState<ScriptCheckResponse | null>(null);
  const [scriptRunJson, setScriptRunJson] = useState<string>("");
  const [timeScale, setTimeScale] = useState("2.0");
  const [hookVa, setHookVa] = useState("0x70a012345678");
  const [hookPlan, setHookPlan] = useState<TimeHookPlanResponse | null>(null);

  // Kernel (LSDriver) state
  const [kernelStatus, setKernelStatus] = useState<KernelStatusResponse | null>(null);
  const [kernelInfo, setKernelInfo] = useState<KernelInfoResponse | null>(null);
  const [kernelResult, setKernelResult] = useState("");
  const [kernelAddr, setKernelAddr] = useState("0x0");
  const [kernelLen, setKernelLen] = useState("64");
  const [kernelHex, setKernelHex] = useState("00 00 00 00");
  const [kernelThread, setKernelThread] = useState("main");
  const [kernelSlots, setKernelSlots] = useState("2");
  const [kernelTouchSlot, setKernelTouchSlot] = useState("0");
  const [kernelX, setKernelX] = useState("540");
  const [kernelY, setKernelY] = useState("1200");
  const [kernelScreenW, setKernelScreenW] = useState("1080");
  const [kernelScreenH, setKernelScreenH] = useState("2400");
  const [kernelGyroX, setKernelGyroX] = useState("0");
  const [kernelGyroY, setKernelGyroY] = useState("0");
  const [kernelGyroZ, setKernelGyroZ] = useState("1000");
  const [kernelLat, setKernelLat] = useState("399123456");
  const [kernelLon, setKernelLon] = useState("1161234567");
  const [kernelBpJson, setKernelBpJson] = useState(
    '[{"hit_addr_hex":"0x70000000","bt":4,"bl":4,"bs":2}]',
  );

  const lang = prefs.language;
  const mode = prefs.mode;
  const t = useCallback(
    (key: string) => i18n[lang]?.[key] ?? FALLBACK_I18N[lang][key] ?? key,
    [i18n, lang],
  );

  // Sync `.dark` class with lilyco-ui `usePreferences()` mode
  useEffect(() => {
    document.documentElement.classList.toggle("dark", mode === "dark");
    document.documentElement.dataset.mode = mode;
  }, [mode]);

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
        cur.includes("target_pid = 1\n")
          ? cur.replace("target_pid = 1\n", `target_pid = ${h.pid}\n`)
          : cur,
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

  const runElf = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiJson<ElfResponse>("/api/elf", {
        method: "POST",
        body: JSON.stringify({
          path: elfPath.trim(),
          runtime_base_hex: elfBase.trim(),
          symbol: elfSymbol.trim() ? elfSymbol.trim() : null,
        }),
      });
      setElfResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [elfPath, elfBase, elfSymbol]);

  const runDisasm = useCallback(async () => {
    setLoading(true);
    try {
      const payload = disasmHex.trim()
        ? { addr_hex: disasmAddr.trim(), hex_bytes: disasmHex.trim(), count: 16 }
        : { pid: Number(pidInput || health?.pid || 0), addr_hex: disasmAddr.trim(), count: 16 };
      const res = await apiJson<DisasmResponse>("/api/disasm", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      setDisasmResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [disasmAddr, disasmHex, pidInput, health]);

  const runFuzzyInit = useCallback(async () => {
    const pid = Number(pidInput || health?.pid || 0);
    if (!pid) return;
    setLoading(true);
    try {
      const res = await apiJson<FuzzySessionResponse>("/api/scan/fuzzy/init", {
        method: "POST",
        body: JSON.stringify({ pid, value_type: fuzzyType, max_candidates: 50000 }),
      });
      setFuzzyResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [pidInput, health, fuzzyType]);

  const runFuzzyRefine = useCallback(async () => {
    const pid = Number(pidInput || health?.pid || 0);
    if (!pid) return;
    setLoading(true);
    try {
      const res = await apiJson<FuzzySessionResponse>("/api/scan/fuzzy/refine", {
        method: "POST",
        body: JSON.stringify({ pid, op: fuzzyOp }),
      });
      setFuzzyResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [pidInput, health, fuzzyOp]);

  const runFuzzyUndo = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiJson<FuzzySessionResponse>("/api/scan/fuzzy/undo", {
        method: "POST",
      });
      setFuzzyResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  const runPointerScan = useCallback(async () => {
    const pid = Number(pidInput || health?.pid || 0);
    if (!pid) return;
    setLoading(true);
    try {
      const res = await apiJson<PointerScanResponse>("/api/scan/pointer", {
        method: "POST",
        body: JSON.stringify({
          pid,
          target_addr_hex: ptrTarget.trim(),
          max_depth: Number(ptrDepth) || 2,
          max_offset_hex: "0x1000",
          max_results: 32,
        }),
      });
      setPtrResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [pidInput, health, ptrTarget, ptrDepth]);

  const runTargetFind = useCallback(async () => {
    const pkg = targetPackage.trim();
    if (!pkg) return;
    setLoading(true);
    try {
      const res = await apiJson<TargetPidResponse>("/api/target/find", {
        method: "POST",
        body: JSON.stringify({ package_name: pkg }),
      });
      setPidInput(String(res.pid));
      toast.success(`PID ${res.pid}`);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [targetPackage]);

  const runModuleResolve = useCallback(async () => {
    const pid = Number(pidInput || health?.pid || 0);
    if (!pid) return;
    setLoading(true);
    try {
      const res = await apiJson<ModuleResolveResponse>("/api/module/resolve", {
        method: "POST",
        body: JSON.stringify({
          pid,
          module_name: resolveModule.trim(),
          segment_index: Number(resolveSegment) || 0,
          which: resolveWhich,
        }),
      });
      setResolveResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [pidInput, health, resolveModule, resolveSegment, resolveWhich]);

  const runSignatureCreate = useCallback(async () => {
    const pid = Number(pidInput || health?.pid || 0);
    if (!pid) return;
    setLoading(true);
    try {
      const res = await apiJson<SignatureCreateResponse>("/api/signature/create", {
        method: "POST",
        body: JSON.stringify({
          pid,
          address_hex: sigAddr.trim(),
          range: Number(sigRange) || 32,
          file_name: sigFile.trim() || null,
        }),
      });
      setSigCreateResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [pidInput, health, sigAddr, sigRange, sigFile]);

  const runSignatureFilter = useCallback(async () => {
    const pid = Number(pidInput || health?.pid || 0);
    if (!pid) return;
    setLoading(true);
    try {
      const res = await apiJson<SignatureFilterResponse>("/api/signature/filter", {
        method: "POST",
        body: JSON.stringify({
          pid,
          address_hex: sigAddr.trim(),
          file_name: sigFile.trim() || null,
        }),
      });
      setSigFilterResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [pidInput, health, sigAddr, sigFile]);

  const runSignatureScan = useCallback(async () => {
    const pid = Number(pidInput || health?.pid || 0);
    if (!pid) return;
    setLoading(true);
    try {
      const res = await apiJson<SignatureMatchesResponse>("/api/signature/scan", {
        method: "POST",
        body: JSON.stringify({
          pid,
          file_name: sigFile.trim() || null,
          max_hits: 64,
        }),
      });
      setSigMatchResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [pidInput, health, sigFile]);

  const runSignatureMatch = useCallback(async () => {
    const pid = Number(pidInput || health?.pid || 0);
    if (!pid) return;
    setLoading(true);
    try {
      const res = await apiJson<SignatureMatchesResponse>("/api/signature/match", {
        method: "POST",
        body: JSON.stringify({
          pid,
          pattern: sigPattern.trim(),
          range_offset: Number(sigOffset) || 0,
          max_hits: 64,
        }),
      });
      setSigMatchResult(res);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [pidInput, health, sigPattern, sigOffset]);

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

  const getKernelPid = useCallback(
    () => Number(pidInput || health?.pid || 0),
    [pidInput, health],
  );

  const runKernelPost = useCallback(async (url: string, body?: unknown) => {
    setLoading(true);
    try {
      const res = await apiJson<unknown>(url, {
        method: "POST",
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      setKernelResult(JSON.stringify(res, null, 2));
      return res;
    } catch (err) {
      toast.error((err as Error).message);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  const refreshKernelStatus = useCallback(async () => {
    try {
      const res = await apiJson<KernelStatusResponse>("/api/kernel/status");
      setKernelStatus(res);
    } catch {
      // ignored
    }
  }, []);

  const runKernelOpen = useCallback(async () => {
    const res = await runKernelPost("/api/kernel/open", {
      pid: getKernelPid() || undefined,
      touch_slots: Number(kernelSlots) || 0,
      connect_timeout_ms: 8000,
      request_timeout_ms: 10000,
    });
    if (res) await refreshKernelStatus();
  }, [runKernelPost, getKernelPid, kernelSlots, refreshKernelStatus]);

  const runKernelClose = useCallback(async () => {
    await runKernelPost("/api/kernel/close");
    await refreshKernelStatus();
  }, [runKernelPost, refreshKernelStatus]);

  const runKernelInfo = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiJson<KernelInfoResponse>("/api/kernel/info", {
        method: "POST",
        body: JSON.stringify({ pid: getKernelPid() || undefined }),
      });
      setKernelInfo(res);
      setKernelResult(JSON.stringify(res, null, 2));
      await refreshKernelStatus();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [getKernelPid, refreshKernelStatus]);

  const runKernelRead = useCallback(async () => {
    await runKernelPost("/api/kernel/mem/read", {
      pid: getKernelPid() || undefined,
      addr_hex: kernelAddr.trim(),
      len: Number(kernelLen) || 1,
    });
  }, [runKernelPost, getKernelPid, kernelAddr, kernelLen]);

  const runKernelWrite = useCallback(async () => {
    await runKernelPost("/api/kernel/mem/write", {
      pid: getKernelPid() || undefined,
      addr_hex: kernelAddr.trim(),
      hex_bytes: kernelHex.trim(),
    });
  }, [runKernelPost, getKernelPid, kernelAddr, kernelHex]);

  const runKernelTouchInit = useCallback(async () => {
    await runKernelPost("/api/kernel/touch/init", {
      touch_slots: Number(kernelSlots) || 1,
    });
    await refreshKernelStatus();
  }, [runKernelPost, kernelSlots, refreshKernelStatus]);

  const runKernelTouch = useCallback(
    async (action: "down" | "up") => {
      if (action === "up") {
        await runKernelPost("/api/kernel/touch/event", {
          action,
          slot: Number(kernelTouchSlot) || 0,
        });
      } else {
        await runKernelPost("/api/kernel/touch/event", {
          action,
          slot: Number(kernelTouchSlot) || 0,
          x: Number(kernelX) || 0,
          y: Number(kernelY) || 0,
          screen_width: Number(kernelScreenW) || 1,
          screen_height: Number(kernelScreenH) || 1,
        });
      }
    },
    [runKernelPost, kernelTouchSlot, kernelX, kernelY, kernelScreenW, kernelScreenH],
  );

  const runKernelGyro = useCallback(async () => {
    await runKernelPost("/api/kernel/gyro/report", {
      pid: getKernelPid() || undefined,
      x: Number(kernelGyroX) || 0,
      y: Number(kernelGyroY) || 0,
      z: Number(kernelGyroZ) || 0,
    });
  }, [runKernelPost, getKernelPid, kernelGyroX, kernelGyroY, kernelGyroZ]);

  const runKernelGnss = useCallback(async () => {
    await runKernelPost("/api/kernel/gnss/report", {
      pid: getKernelPid() || undefined,
      latitude_e7: Number(kernelLat) || 0,
      longitude_e7: Number(kernelLon) || 0,
    });
  }, [runKernelPost, getKernelPid, kernelLat, kernelLon]);

  const runKernelBp = useCallback(
    async (action: "set" | "remove" | "snapshot") => {
      if (action === "set") {
        let points: unknown;
        try {
          points = JSON.parse(kernelBpJson);
        } catch (err) {
          toast.error(`Invalid breakpoints JSON: ${(err as Error).message}`);
          return;
        }
        await runKernelPost("/api/kernel/bp/set", {
          pid: getKernelPid() || undefined,
          kind: "hwbp",
          points,
        });
      } else {
        await runKernelPost(`/api/kernel/bp/${action}`, action === "remove" ? { kind: "hwbp" } : {});
      }
    },
    [runKernelPost, getKernelPid, kernelBpJson],
  );

  const runKernelMonitor = useCallback(
    async (kind: "syscall" | "cntvct", action: "start" | "stop") => {
      await runKernelPost(`/api/kernel/${kind}/${action}`, {
        tgid: getKernelPid() || undefined,
      });
    },
    [runKernelPost, getKernelPid],
  );

  const runKernelEnv = useCallback(async () => {
    await runKernelPost("/api/kernel/env", {
      pid: getKernelPid() || undefined,
      thread_name: kernelThread.trim(),
    });
  }, [runKernelPost, getKernelPid, kernelThread]);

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
    else if (tab === "kernel") void runKernelInfo();
    else void runScriptCheck();
  }, [tab, refreshOverview, runMaps, runScan, runKernelInfo, runScriptCheck]);

  const cycleLang = useCallback(() => {
    const next = prefs.locale === "auto" ? "zh" : prefs.locale === "zh" ? "en" : "auto";
    prefs.chooseLanguage(next);
  }, [prefs]);

  const cycleTheme = useCallback(() => {
    const next = prefs.theme === "auto" ? "light" : prefs.theme === "light" ? "dark" : "auto";
    prefs.chooseMode(next);
  }, [prefs]);

  // Additional keyboard shortcuts (Clarity CommandPalette owns Ctrl/⌘+K & Esc)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.repeat) return;
      const mod = e.ctrlKey || e.metaKey;
      if (mod && e.key === "Enter") {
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
  }, [runPrimaryAction, cycleLang, cycleTheme]);

  const prefLabels: PreferenceLabels = useMemo(
    () => ({
      language: t("lang_label"),
      theme: t("theme_label"),
      auto: t("lang_system"),
      light: t("theme_light"),
      dark: t("theme_dark"),
      zh: t("lang_zh"),
      en: t("lang_en"),
    }),
    [t],
  );

  const clarityCommands: ClarityCommand[] = useMemo(
    () => [
      {
        id: "nav-overview",
        label: t("nav_overview"),
        group: "Navigation",
        icon: <ShieldCheck size={16} />,
        run: () => setTab("overview"),
      },
      {
        id: "nav-maps",
        label: t("nav_maps"),
        group: "Navigation",
        icon: <Layers size={16} />,
        run: () => setTab("maps"),
      },
      {
        id: "nav-scan",
        label: t("nav_scan"),
        group: "Navigation",
        icon: <Search size={16} />,
        run: () => setTab("scan"),
      },
      {
        id: "nav-script",
        label: t("nav_script"),
        group: "Navigation",
        icon: <FileCode2 size={16} />,
        run: () => setTab("script"),
      },
      {
        id: "nav-kernel",
        label: t("nav_kernel"),
        group: "Navigation",
        icon: <Cpu size={16} />,
        run: () => setTab("kernel"),
      },
      {
        id: "open-scalar",
        label: t("scalar_link"),
        group: "API Docs",
        icon: <BookOpen size={16} />,
        run: () => window.open("/scalar", "_blank", "noopener,noreferrer"),
      },
      {
        id: "cycle-lang",
        label: `${t("lang_label")} (Ctrl+Shift+L)`,
        group: "Preferences",
        run: cycleLang,
      },
      {
        id: "cycle-theme",
        label: `${t("theme_label")} (Ctrl+Shift+D)`,
        group: "Preferences",
        run: cycleTheme,
      },
    ],
    [t, cycleLang, cycleTheme],
  );

  return (
    <div
      data-mode={mode}
      className="min-h-screen bg-background text-foreground pb-[max(1.5rem,env(safe-area-inset-bottom))]"
    >
      <Toaster position="top-right" richColors theme={mode} />

      {/* Top Header using @lyco-team/lilyco-ui Preferences + Clarity CommandPalette */}
      <header className="border-b border-border bg-card/85 backdrop-blur sticky top-0 z-20">
        <div className="mx-auto max-w-6xl px-3 sm:px-6 py-3 flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <Cpu className="h-5 w-5 text-primary shrink-0" />
                <h1 className="text-base sm:text-lg font-semibold truncate">{t("app_title")}</h1>
              </div>
              <p className="text-xs text-muted-foreground break-words">{t("app_subtitle")}</p>
            </div>

            <div className="flex flex-wrap items-center gap-2 max-w-full">
              <CommandPalette
                commands={clarityCommands}
                labels={commandLabels[lang]}
                mode={mode}
                historyKey="dma.clarity.recent"
                triggerLabel={t("cmd_palette_btn")}
              />
              <div className="[&_.lyco-preferences]:flex [&_.lyco-preferences]:flex-wrap [&_.lyco-preferences]:gap-2 [&_select]:min-h-11 [&_select]:rounded-lg [&_select]:border [&_select]:border-border [&_select]:bg-card [&_select]:px-2 [&_select]:text-base sm:[&_select]:text-sm">
                <Preferences state={prefs} labels={prefLabels} />
              </div>
            </div>
          </div>

          {/* Responsive Grid Navigation — Zero Horizontal Scroll */}
          <nav aria-label="Main" className="grid grid-cols-2 sm:grid-cols-5 gap-2">
            {(
              [
                ["overview", t("nav_overview"), ShieldCheck],
                ["maps", t("nav_maps"), Layers],
                ["scan", t("nav_scan"), Search],
                ["script", t("nav_script"), FileCode2],
                ["kernel", t("nav_kernel"), Cpu],
              ] as const
            ).map(([id, label, Icon]) => (
              <button
                key={id}
                type="button"
                data-testid={`tab-${id}`}
                onClick={() => setTab(id)}
                className={`min-h-11 px-3 rounded-lg text-sm font-medium inline-flex items-center justify-center gap-2 border transition-all duration-200 ${
                  tab === id
                    ? "bg-primary text-primary-foreground border-primary shadow-sm"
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

      {/* Main Content with Lilyco ViewfinderReveal transition */}
      <main className="mx-auto max-w-6xl px-3 sm:px-6 py-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
          <span className="break-words">{t("shortcuts_hint")}</span>
          <span className="inline-flex items-center gap-1">
            <Kbd>Ctrl</Kbd>+<Kbd>K</Kbd>
          </span>
        </div>

        <div key={tab} className="animate-in fade-in duration-200">
          {tab === "overview" && (
            <section className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  data-testid="btn-refresh-policy"
                  onClick={() => void refreshOverview()}
                  disabled={loading}
                  className="min-h-11 px-4 rounded-lg bg-primary text-primary-foreground text-sm font-medium inline-flex items-center gap-2 hover:opacity-90 disabled:opacity-50 transition-opacity"
                >
                  <Activity className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
                  <span>{t("btn_refresh_policy")}</span>
                </button>
                <div className="flex flex-wrap items-center gap-2">
                  <a
                    href="/scalar"
                    target="_blank"
                    rel="noreferrer"
                    data-testid="scalar-link"
                    className="min-h-11 px-3 rounded-lg bg-secondary text-secondary-foreground border border-border text-sm font-medium inline-flex items-center gap-1.5 hover:bg-accent transition-colors"
                  >
                    <BookOpen className="h-4 w-4" />
                    <span>{t("scalar_link")}</span>
                  </a>
                  <a
                    href="/openapi.json"
                    target="_blank"
                    rel="noreferrer"
                    className="min-h-11 px-3 rounded-lg border border-border bg-card text-sm inline-flex items-center hover:bg-accent transition-colors"
                  >
                    {t("openapi_link")}
                  </a>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="rounded-xl border border-border bg-card p-4 space-y-1 transition-all">
                  <div className="text-xs text-muted-foreground">{t("status_connected")}</div>
                  {health ? (
                    <>
                      <div className="text-lg font-semibold" data-testid="health-status">
                        PID {health.pid} · {health.arch}
                      </div>
                      <div className="text-xs text-muted-foreground">v{health.version}</div>
                    </>
                  ) : (
                    <div className="h-7 w-32 rounded bg-muted animate-pulse" />
                  )}
                </div>

                <div className="rounded-xl border border-border bg-card p-4 space-y-1 transition-all">
                  <div className="text-xs text-muted-foreground">UID / Capabilities (caps)</div>
                  {policy ? (
                    <>
                      <div className="text-lg font-semibold" data-testid="policy-uid">
                        UID {policy.uid} ({policy.is_root ? "root" : "user"})
                      </div>
                      <div className="text-xs text-muted-foreground break-all">
                        PTRACE: {String(policy.cap_sys_ptrace)} · ADMIN:{" "}
                        {String(policy.cap_sys_admin)}
                      </div>
                    </>
                  ) : (
                    <div className="h-7 w-36 rounded bg-muted animate-pulse" />
                  )}
                </div>

                <div className="rounded-xl border border-border bg-card p-4 space-y-1 transition-all">
                  <div className="text-xs text-muted-foreground">DMA-BUF Heaps</div>
                  {heaps ? (
                    <>
                      <div className="text-lg font-semibold">
                        {heaps.available ? `${heaps.heaps.length} heaps` : "N/A on host"}
                      </div>
                      <div className="text-xs text-muted-foreground break-words">
                        {heaps.reason ?? heaps.root}
                      </div>
                    </>
                  ) : (
                    <div className="h-7 w-28 rounded bg-muted animate-pulse" />
                  )}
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
                            <td className="py-1.5 font-mono break-all">
                              {r.pathname ?? "[anon]"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Target Lookup & Module Segment Resolver */}
              <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                <div className="text-sm font-semibold">{t("target_title")}</div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <label className="flex flex-col gap-1 text-sm">
                    <span>{t("label_package")}</span>
                    <input
                      data-testid="target-package-input"
                      type="text"
                      value={targetPackage}
                      onChange={(e) => setTargetPackage(e.target.value)}
                      placeholder="com.example.game"
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                    />
                  </label>
                  <div className="flex items-end">
                    <button
                      type="button"
                      data-testid="btn-target-find"
                      onClick={() => void runTargetFind()}
                      disabled={loading}
                      className="w-full min-h-11 px-4 rounded-lg bg-secondary text-secondary-foreground border border-border text-sm font-medium hover:bg-accent"
                    >
                      {t("btn_target_find")}
                    </button>
                  </div>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                  <label className="flex flex-col gap-1 text-sm">
                    <span>{t("label_resolve_module")}</span>
                    <input
                      type="text"
                      value={resolveModule}
                      onChange={(e) => setResolveModule(e.target.value)}
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-sm">
                    <span>{t("label_resolve_segment")}</span>
                    <input
                      type="number"
                      value={resolveSegment}
                      onChange={(e) => setResolveSegment(e.target.value)}
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-sm">
                    <span>{t("label_resolve_which")}</span>
                    <select
                      value={resolveWhich}
                      onChange={(e) => setResolveWhich(e.target.value as "start" | "end")}
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                    >
                      <option value="start">start</option>
                      <option value="end">end</option>
                    </select>
                  </label>
                  <div className="flex items-end">
                    <button
                      type="button"
                      data-testid="btn-module-resolve"
                      onClick={() => void runModuleResolve()}
                      disabled={loading}
                      className="w-full min-h-11 px-4 rounded-lg bg-primary text-primary-foreground text-sm font-medium"
                    >
                      {t("btn_module_resolve")}
                    </button>
                  </div>
                </div>
                {resolveResult && (
                  <pre
                    data-testid="module-resolve-result"
                    className="p-3 rounded-lg bg-muted text-xs overflow-x-auto"
                  >
                    {JSON.stringify(resolveResult, null, 2)}
                  </pre>
                )}
              </div>

              {/* ELF Load Bias & Symbol Offset Resolver */}
              <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                <div className="text-sm font-semibold">{t("elf_title")}</div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <input
                    data-testid="elf-path-input"
                    type="text"
                    value={elfPath}
                    onChange={(e) => setElfPath(e.target.value)}
                    placeholder="/system/lib64/libc.so"
                    className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                  />
                  <input
                    type="text"
                    value={elfBase}
                    onChange={(e) => setElfBase(e.target.value)}
                    placeholder="0x7000000000"
                    className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                  />
                  <input
                    type="text"
                    value={elfSymbol}
                    onChange={(e) => setElfSymbol(e.target.value)}
                    placeholder="clock_gettime"
                    className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                  />
                </div>
                <button
                  type="button"
                  data-testid="btn-calc-elf"
                  onClick={() => void runElf()}
                  disabled={loading}
                  className="min-h-11 px-4 rounded-lg bg-secondary text-secondary-foreground border border-border text-sm font-medium hover:bg-accent"
                >
                  {t("btn_calc_elf")}
                </button>
                {elfResult && (
                  <pre
                    data-testid="elf-result"
                    className="p-3 rounded-lg bg-muted text-xs overflow-x-auto"
                  >
                    {JSON.stringify(elfResult, null, 2)}
                  </pre>
                )}
              </div>

              {/* AArch64 Disassembler */}
              <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                <div className="text-sm font-semibold">{t("disasm_title")}</div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <input
                    type="text"
                    value={disasmAddr}
                    onChange={(e) => setDisasmAddr(e.target.value)}
                    placeholder="0x70000000"
                    className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                  />
                  <input
                    data-testid="disasm-hex-input"
                    type="text"
                    value={disasmHex}
                    onChange={(e) => setDisasmHex(e.target.value)}
                    placeholder="hex bytes (leave blank to read PID)"
                    className="sm:col-span-2 min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                  />
                </div>
                <button
                  type="button"
                  data-testid="btn-disasm"
                  onClick={() => void runDisasm()}
                  disabled={loading}
                  className="min-h-11 px-4 rounded-lg bg-secondary text-secondary-foreground border border-border text-sm font-medium hover:bg-accent"
                >
                  {t("btn_disasm")}
                </button>
                {disasmResult && (
                  <pre
                    data-testid="disasm-result"
                    className="p-3 rounded-lg bg-muted text-xs overflow-x-auto font-mono"
                  >
                    {disasmResult.instructions
                      .map((i) => `${i.addr_hex}:  ${i.bytes_hex}  ${i.text}`)
                      .join("\n")}
                  </pre>
                )}
              </div>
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
                            <td className="py-1.5 font-mono break-all">
                              {h.module ?? "[anon]"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Linux-compatible Signature Workflow */}
              <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                <div className="text-sm font-semibold">{t("signature_title")}</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                  <label className="flex flex-col gap-1 text-sm">
                    <span>{t("label_sig_addr")}</span>
                    <input
                      type="text"
                      value={sigAddr}
                      onChange={(e) => setSigAddr(e.target.value)}
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-sm">
                    <span>{t("label_sig_range")}</span>
                    <input
                      type="number"
                      value={sigRange}
                      onChange={(e) => setSigRange(e.target.value)}
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-sm">
                    <span>{t("label_sig_file")}</span>
                    <input
                      type="text"
                      value={sigFile}
                      onChange={(e) => setSigFile(e.target.value)}
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-sm">
                    <span>{t("label_sig_pattern")}</span>
                    <input
                      type="text"
                      value={sigPattern}
                      onChange={(e) => setSigPattern(e.target.value)}
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-sm">
                    <span>{t("label_sig_offset")}</span>
                    <input
                      type="number"
                      value={sigOffset}
                      onChange={(e) => setSigOffset(e.target.value)}
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                    />
                  </label>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => void runSignatureCreate()}
                    disabled={loading}
                    className="min-h-11 px-3 rounded-lg bg-primary text-primary-foreground text-sm font-medium"
                  >
                    {t("btn_sig_create")}
                  </button>
                  <button
                    type="button"
                    onClick={() => void runSignatureFilter()}
                    disabled={loading}
                    className="min-h-11 px-3 rounded-lg border border-border bg-secondary text-secondary-foreground text-sm font-medium"
                  >
                    {t("btn_sig_filter")}
                  </button>
                  <button
                    type="button"
                    onClick={() => void runSignatureScan()}
                    disabled={loading}
                    className="min-h-11 px-3 rounded-lg border border-border bg-card text-sm font-medium"
                  >
                    {t("btn_sig_scan")}
                  </button>
                  <button
                    type="button"
                    onClick={() => void runSignatureMatch()}
                    disabled={loading}
                    className="min-h-11 px-3 rounded-lg border border-border bg-card text-sm font-medium"
                  >
                    {t("btn_sig_match")}
                  </button>
                </div>
                {(sigCreateResult || sigFilterResult || sigMatchResult) && (
                  <pre className="p-3 rounded-lg bg-muted text-xs overflow-x-auto">
                    {JSON.stringify(
                      sigMatchResult ?? sigFilterResult ?? sigCreateResult,
                      null,
                      2,
                    )}
                  </pre>
                )}
              </div>

              {/* Stateful Fuzzy Scanner + Multi-Level Pointer Scanner */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                  <div className="text-sm font-semibold">{t("fuzzy_title")}</div>
                  <div className="flex flex-wrap gap-2">
                    <select
                      value={fuzzyType}
                      onChange={(e) =>
                        setFuzzyType(e.target.value as "i32" | "u32" | "f32" | "i64")
                      }
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base sm:text-sm"
                    >
                      <option value="i32">i32</option>
                      <option value="u32">u32</option>
                      <option value="f32">f32</option>
                      <option value="i64">i64</option>
                    </select>
                    <select
                      value={fuzzyOp}
                      onChange={(e) =>
                        setFuzzyOp(
                          e.target.value as "increased" | "decreased" | "changed" | "unchanged",
                        )
                      }
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base sm:text-sm"
                    >
                      <option value="changed">Changed</option>
                      <option value="unchanged">Unchanged</option>
                      <option value="increased">Increased</option>
                      <option value="decreased">Decreased</option>
                    </select>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      data-testid="btn-fuzzy-init"
                      onClick={() => void runFuzzyInit()}
                      disabled={loading}
                      className="min-h-11 px-3 rounded-lg bg-primary text-primary-foreground text-sm font-medium"
                    >
                      {t("btn_fuzzy_init")}
                    </button>
                    <button
                      type="button"
                      data-testid="btn-fuzzy-refine"
                      onClick={() => void runFuzzyRefine()}
                      disabled={loading}
                      className="min-h-11 px-3 rounded-lg border border-border bg-secondary text-secondary-foreground text-sm font-medium"
                    >
                      {t("btn_fuzzy_refine")}
                    </button>
                    <button
                      type="button"
                      data-testid="btn-fuzzy-undo"
                      onClick={() => void runFuzzyUndo()}
                      disabled={loading}
                      className="min-h-11 px-3 rounded-lg border border-border bg-card text-sm font-medium"
                    >
                      {t("btn_fuzzy_undo")}
                    </button>
                  </div>
                  {fuzzyResult && (
                    <div
                      className="text-xs font-mono text-muted-foreground"
                      data-testid="fuzzy-summary"
                    >
                      candidates={fuzzyResult.total_candidates} (showing {fuzzyResult.sample.length}
                      )
                    </div>
                  )}
                </div>

                <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                  <div className="text-sm font-semibold">{t("ptr_title")}</div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <input
                      type="text"
                      value={ptrTarget}
                      onChange={(e) => setPtrTarget(e.target.value)}
                      placeholder="0x7000001000"
                      className="sm:col-span-2 min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono"
                    />
                    <input
                      type="number"
                      min={1}
                      max={5}
                      value={ptrDepth}
                      onChange={(e) => setPtrDepth(e.target.value)}
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                    />
                  </div>
                  <button
                    type="button"
                    data-testid="btn-ptr-scan"
                    onClick={() => void runPointerScan()}
                    disabled={loading}
                    className="min-h-11 px-4 rounded-lg bg-secondary text-secondary-foreground border border-border text-sm font-medium hover:bg-accent"
                  >
                    {t("btn_ptr_scan")}
                  </button>
                  {ptrResult && (
                    <pre className="p-3 rounded-lg bg-muted text-xs overflow-x-auto max-h-48">
                      {JSON.stringify(ptrResult, null, 2)}
                    </pre>
                  )}
                </div>
              </div>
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

          {tab === "kernel" && (
            <section className="space-y-4">
              <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-sm font-semibold">{t("kernel_title")}</div>
                  <div className="text-xs font-mono text-muted-foreground">
                    {kernelStatus?.open
                      ? `open · pid=${kernelStatus.pid ?? "?"} · touch=${String(kernelStatus.touch_initialized)} · gyro=${String(kernelStatus.gyro_initialized)} · gnss=${String(kernelStatus.gnss_initialized)}`
                      : "closed"}
                  </div>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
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
                    <span>{t("label_kernel_slots")}</span>
                    <input
                      type="number"
                      value={kernelSlots}
                      onChange={(e) => setKernelSlots(e.target.value)}
                      className="min-h-11 px-3 rounded-lg border border-input bg-background text-base"
                    />
                  </label>
                  <div className="flex flex-wrap items-end gap-2">
                    <button type="button" onClick={() => void runKernelOpen()} disabled={loading} className="min-h-11 px-3 rounded-lg bg-primary text-primary-foreground text-sm font-medium">
                      {t("kernel_open")}
                    </button>
                    <button type="button" onClick={() => void runKernelInfo()} disabled={loading} className="min-h-11 px-3 rounded-lg border border-border bg-secondary text-secondary-foreground text-sm font-medium">
                      {t("kernel_info")}
                    </button>
                    <button type="button" onClick={() => void runKernelClose()} disabled={loading} className="min-h-11 px-3 rounded-lg border border-border bg-card text-sm font-medium">
                      {t("kernel_close")}
                    </button>
                  </div>
                </div>
                {kernelInfo && (
                  <div className="text-xs text-muted-foreground">
                    PID {kernelInfo.pid}: {kernelInfo.module_count} modules,{" "}
                    {kernelInfo.region_count} regions, {kernelInfo.scan_region_count} scan regions
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                  <div className="text-sm font-semibold">Kernel Memory R/W</div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <label className="flex flex-col gap-1 text-sm">
                      <span>{t("label_kernel_addr")}</span>
                      <input type="text" value={kernelAddr} onChange={(e) => setKernelAddr(e.target.value)} className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono" />
                    </label>
                    <label className="flex flex-col gap-1 text-sm">
                      <span>{t("label_kernel_len")}</span>
                      <input type="number" value={kernelLen} onChange={(e) => setKernelLen(e.target.value)} className="min-h-11 px-3 rounded-lg border border-input bg-background text-base" />
                    </label>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button type="button" onClick={() => void runKernelRead()} disabled={loading} className="min-h-11 px-3 rounded-lg bg-primary text-primary-foreground text-sm font-medium">{t("kernel_read")}</button>
                    <button type="button" onClick={() => void runKernelWrite()} disabled={loading} className="min-h-11 px-3 rounded-lg bg-primary text-primary-foreground text-sm font-medium">{t("kernel_write")}</button>
                  </div>
                  <label className="flex flex-col gap-1 text-sm">
                    <span>{t("label_kernel_hex")}</span>
                    <input type="text" value={kernelHex} onChange={(e) => setKernelHex(e.target.value)} className="min-h-11 px-3 rounded-lg border border-input bg-background text-base font-mono" />
                  </label>
                </div>

                <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                  <div className="text-sm font-semibold">Virtual Touch</div>
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                    {[
                      [t("label_kernel_touch_slot"), kernelTouchSlot, setKernelTouchSlot],
                      [t("label_kernel_touch_x"), kernelX, setKernelX],
                      [t("label_kernel_touch_y"), kernelY, setKernelY],
                      [t("label_kernel_screen_w"), kernelScreenW, setKernelScreenW],
                      [t("label_kernel_screen_h"), kernelScreenH, setKernelScreenH],
                    ].map(([label, value, setter], idx) => (
                      <label key={idx} className="flex flex-col gap-1 text-xs">
                        <span>{label as string}</span>
                        <input
                          type="number"
                          value={value as string}
                          onChange={(e) => (setter as (v: string) => void)(e.target.value)}
                          className="min-h-11 px-2 rounded-lg border border-input bg-background text-base"
                        />
                      </label>
                    ))}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button type="button" onClick={() => void runKernelTouchInit()} disabled={loading} className="min-h-11 px-3 rounded-lg border border-border bg-secondary text-secondary-foreground text-sm font-medium">{t("kernel_touch_init")}</button>
                    <button type="button" onClick={() => void runKernelTouch("down")} disabled={loading} className="min-h-11 px-3 rounded-lg bg-primary text-primary-foreground text-sm font-medium">{t("kernel_touch_down")}</button>
                    <button type="button" onClick={() => void runKernelTouch("up")} disabled={loading} className="min-h-11 px-3 rounded-lg border border-border bg-card text-sm font-medium">{t("kernel_touch_up")}</button>
                  </div>
                </div>

                <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                  <div className="text-sm font-semibold">Virtual Sensors</div>
                  <div className="grid grid-cols-3 gap-2">
                    <label className="flex flex-col gap-1 text-xs"><span>Gyro X</span><input type="number" value={kernelGyroX} onChange={(e) => setKernelGyroX(e.target.value)} className="min-h-11 px-2 rounded-lg border border-input bg-background text-base" /></label>
                    <label className="flex flex-col gap-1 text-xs"><span>Gyro Y</span><input type="number" value={kernelGyroY} onChange={(e) => setKernelGyroY(e.target.value)} className="min-h-11 px-2 rounded-lg border border-input bg-background text-base" /></label>
                    <label className="flex flex-col gap-1 text-xs"><span>Gyro Z</span><input type="number" value={kernelGyroZ} onChange={(e) => setKernelGyroZ(e.target.value)} className="min-h-11 px-2 rounded-lg border border-input bg-background text-base" /></label>
                  </div>
                  <button type="button" onClick={() => void runKernelGyro()} disabled={loading} className="min-h-11 px-3 rounded-lg bg-primary text-primary-foreground text-sm font-medium">{t("kernel_gyro")}</button>
                  <div className="grid grid-cols-2 gap-2">
                    <label className="flex flex-col gap-1 text-xs"><span>Latitude e7</span><input type="text" value={kernelLat} onChange={(e) => setKernelLat(e.target.value)} className="min-h-11 px-2 rounded-lg border border-input bg-background text-base font-mono" /></label>
                    <label className="flex flex-col gap-1 text-xs"><span>Longitude e7</span><input type="text" value={kernelLon} onChange={(e) => setKernelLon(e.target.value)} className="min-h-11 px-2 rounded-lg border border-input bg-background text-base font-mono" /></label>
                  </div>
                  <button type="button" onClick={() => void runKernelGnss()} disabled={loading} className="min-h-11 px-3 rounded-lg bg-primary text-primary-foreground text-sm font-medium">{t("kernel_gnss")}</button>
                </div>

                <div className="rounded-xl border border-border bg-card p-4 space-y-3">
                  <div className="text-sm font-semibold">Breakpoints / Monitors / Env</div>
                  <label className="flex flex-col gap-1 text-xs">
                    <span>{t("label_kernel_bp_points")}</span>
                    <textarea rows={2} value={kernelBpJson} onChange={(e) => setKernelBpJson(e.target.value)} className="p-2 rounded-lg border border-input bg-background font-mono text-xs" />
                  </label>
                  <div className="flex flex-wrap gap-2">
                    <button type="button" onClick={() => void runKernelBp("set")} disabled={loading} className="min-h-11 px-3 rounded-lg bg-primary text-primary-foreground text-sm font-medium">{t("kernel_bp_set")}</button>
                    <button type="button" onClick={() => void runKernelBp("remove")} disabled={loading} className="min-h-11 px-3 rounded-lg border border-border bg-card text-sm font-medium">{t("kernel_bp_remove")}</button>
                    <button type="button" onClick={() => void runKernelBp("snapshot")} disabled={loading} className="min-h-11 px-3 rounded-lg border border-border bg-secondary text-secondary-foreground text-sm font-medium">{t("kernel_bp_snapshot")}</button>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button type="button" onClick={() => void runKernelMonitor("syscall", "start")} disabled={loading} className="min-h-11 px-2 rounded-lg border border-border bg-card text-xs font-medium">{t("kernel_monitor_start")}</button>
                    <button type="button" onClick={() => void runKernelMonitor("syscall", "stop")} disabled={loading} className="min-h-11 px-2 rounded-lg border border-border bg-card text-xs font-medium">{t("kernel_monitor_stop")}</button>
                    <button type="button" onClick={() => void runKernelMonitor("cntvct", "start")} disabled={loading} className="min-h-11 px-2 rounded-lg border border-border bg-card text-xs font-medium">{t("kernel_cntvct_start")}</button>
                    <button type="button" onClick={() => void runKernelMonitor("cntvct", "stop")} disabled={loading} className="min-h-11 px-2 rounded-lg border border-border bg-card text-xs font-medium">{t("kernel_cntvct_stop")}</button>
                  </div>
                  <div className="flex flex-wrap items-end gap-2">
                    <label className="flex flex-col gap-1 text-xs flex-1 min-w-32">
                      <span>{t("label_kernel_thread")}</span>
                      <input type="text" value={kernelThread} onChange={(e) => setKernelThread(e.target.value)} className="min-h-11 px-2 rounded-lg border border-input bg-background text-base font-mono" />
                    </label>
                    <button type="button" onClick={() => void runKernelEnv()} disabled={loading} className="min-h-11 px-3 rounded-lg bg-primary text-primary-foreground text-sm font-medium">{t("kernel_env")}</button>
                  </div>
                </div>
              </div>

              {kernelResult && (
                <div className="rounded-xl border border-border bg-card p-4 space-y-2">
                  <div className="text-sm font-semibold">{t("kernel_result")}</div>
                  <pre className="p-3 rounded-lg bg-muted text-xs overflow-x-auto max-h-96">
                    {kernelResult}
                  </pre>
                </div>
              )}
            </section>
          )}
        </div>
      </main>
    </div>
  );
}
