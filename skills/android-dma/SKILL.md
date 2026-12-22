---
name: android-dma
description: "Android/Linux DMA-BUF diagnostics, /proc/<pid>/maps parsing, ELF load-bias/symbol offset resolution, exact/fuzzy/XOR/encrypted/pointer memory scanning, AArch64 time-hook planning, and declarative TOML workflows via MCP, OpenAPI 3.1, or CLI."
---

# android-dma — AI Agent Skill

Use `android-dma-rs` to inspect Android/Linux DMA-BUF heaps, parse `/proc/<pid>/maps`, compute ELF `PT_LOAD` load-bias & symbol VAs, scan process memory (exact/AOB, stateful fuzzy, XOR, encrypted correlation, multi-level pointer chains), and validate/run declarative TOML workflows with T0–T3 safety gating.

## 1. Safety Tiers (Mandatory)

Always start with **T0** read-only inspection and require explicit user confirmation before escalating:

| Tier | Actions | Default AI Policy |
|---|---|---|
| **T0 (`ReadOnly`)** | `list`, `policy`, `maps`, `module_resolve`, `scan_regions`, `target_find`, `elf_offset`, `mem_read`, `script-check` | Auto-allowed |
| **T1 (`Confirm`)** | `probe`, `scan-i32`, `scan-aob`, `scan/exact`, `scan/xor`, `scan/fuzzy/*`, `ptr-scan`, `signature-create`, `signature-filter`, `signature-scan`, `signature-match` | Ask user before running |
| **T2 (`Token`)** | `mem_write` / `write` | Explicit user authorization required |
| **T3 (`NeverAuto`)** | `inject_so`, `time_hook_plan`, `LD_PRELOAD libdma_time_shim.so` | Never auto-execute; dry-run or plan only |

## 2. Three Integration Surfaces

### A. MCP stdio Server (Recommended for MCP-capable Agents)
Start `android-dma-lilyco --mcp` (from `cargo build --release --features lilyco --bin android-dma-lilyco`):

```json
{
  "mcpServers": {
    "android-dma": {
      "command": "android-dma-lilyco",
      "args": ["--mcp"]
    }
  }
}
```

Inspect all registered tools & schemas:
```bash
android-dma-lilyco --schema
```

### B. OpenAPI 3.1 HTTP REST + Scalar UI (Local or Phone over Wireless ADB)
Start locally:
```bash
android-dma-server --bind 127.0.0.1:8742 --static-dir web/dist --i18n-path config/i18n.toml
```

Or connect to the standalone Android App (`dev.lilyco.dma.workbench`, **DMA Workbench**) over wireless/USB ADB:
```bash
adb -s <DEVICE_SERIAL> forward tcp:8742 tcp:8742
```

Endpoints (all request bodies enforce `deny_unknown_fields`):
- `GET http://127.0.0.1:8742/openapi.json` — OpenAPI 3.1.0 machine-readable schema
- `GET http://127.0.0.1:8742/scalar` — Interactive Scalar API Reference
- `GET /api/health`, `GET /api/policy`, `GET /api/heaps`, `GET /api/i18n` (T0)
- `POST /api/maps`, `POST /api/module/resolve`, `POST /api/scan/regions`, `POST /api/target/{find,select,attach}`, `GET /api/target/get`, `POST /api/elf`, `POST /api/mem/read` (T0)
- `POST /api/scan/exact`, `POST /api/scan/xor`, `POST /api/scan/fuzzy/{init,refine,undo}`, `POST /api/scan/pointer`, `POST /api/signature/{create,filter,scan,match}` (T1)
- `POST /api/script/check` (T0), `POST /api/script/run` (T0–T3 gated by `allow_tier`)
- `POST /api/time-hook/plan` (T3)

### C. JSON CLI + Declarative TOML Workflows (Coding Agents with Shell)
Every CLI subcommand prints structured JSON:
```bash
android-dma-rs policy
android-dma-rs list
android-dma-rs maps <PID> libil2cpp
android-dma-rs elf /system/lib64/libc.so 0x7000000000 clock_gettime
android-dma-rs scan-i32 <PID> 100 32
android-dma-rs scan-aob <PID> "48 8B ?? 10" 32
android-dma-rs ptr-scan <PID> 0x7000001000 3 0x1000
android-dma-rs target-find com.example.game
android-dma-rs resolve <PID> libil2cpp.so 0 start
android-dma-rs scan-regions <PID>
android-dma-rs signature-create <PID> 0x7000001000 32 --file Signature.txt
android-dma-rs signature-filter <PID> 0x7000001000 --file Signature.txt
android-dma-rs signature-scan <PID> --file Signature.txt
android-dma-rs signature-match <PID> "A0h A1h ?? A3h" 0
android-dma-rs script-check examples/workflow.toml
android-dma-rs script-run examples/workflow.toml --allow-tier T1
```

## 3. Recommended Agent Workflow
1. Run `policy` + `list` / `maps <PID>` (T0) to confirm UID, capabilities (`CAP_SYS_PTRACE`), target modules, and DMA heaps.
2. Use `elf` (T0) to compute `load_bias`, RVA, file offset, and symbol VA before touching memory.
3. For repeatable multi-step tasks, generate a declarative `.toml` workflow (modeled on `examples/workflow.toml`), validate it with `script-check`, report the required `SecurityTier` to the user, and only execute `script-run --allow-tier <TIER>` after approval.
