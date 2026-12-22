# LSDriver kernel module (vendored)

Source: <https://github.com/lilyco-42/Linux-android-arm64> (`lsdriver/`, commit
`b972965965d8d35fe25ebaf14fbc6d8578adbd35`, MIT `LICENSE` copied to
`kernel/LICENSE.lsdriver`). The module itself declares `MODULE_LICENSE("GPL")`.

This directory is the kernel half of the kernel-mode parity work. The matching
Rust userspace protocol client lives in `crates/dma-kernel`.

## Shared-memory protocol

`lsdriver.c` scans `/proc` for a process whose `comm` is `"LS"`, maps the fixed
user address `0x2025827000` (size `sizeof(struct request_obj)`), and polls:

- userspace sets `op`, arguments, `status=0`, then `kernel=true`;
- kernel clears `kernel`, dispatches `op`, sets `status`, then `user=true`;
- userspace clears `user`.

`io_struct.h` defines 24 request opcode values: `request_op_none=0` plus 23
operations (`request_op_vmem_read=1` through `request_op_kernel_exit=23`):

| Opcode | Kernel handler |
|---|---|
| 0 none | no-op |
| 1/2 vmem_read/vmem_write | `virtual_memory_rw()` (PTE/MMU physical page access, 0x1000 shared buffer) |
| 3 vmem_info | `virtual_memory_enum()` normalized modules + scan regions |
| 4-7 touch_init/down/move/up | `virtual_input.h` (input subsystem slot hijack) |
| 8-9 gyro_init/report | `virtual_gyro.h` (BitTube `sendto` hook) |
| 10-11 gnss_init/report | `virtual_gnss.h` (Binder transaction Parcel hook) |
| 12-17 hwbp/ptebp/stepbp set/remove | `break_point.h`, `arm64_hwdbg.h`, `arm64_ptedbg.h`, `arm64_stepdbg.h` |
| 18-19 syscall_monitor set/remove | `arm64_syscall_monitor.h` (`do_el0_svc` hook, log to printk) |
| 20-21 cntvct_monitor set/remove | `arm64_cntvct_monitor.h` (`cntvct_read_handler` + `cpu_switch_to` hooks) |
| 22 env_get_params | `arm64_env.h` (`tpidr_el0` + PACGA key for a named thread) |
| 23 kernel_exit | stop connect/dispatch kernel threads |

The kernel fakes its own thread name as `ext4-rsv-conver`, hides the module and
its kthreads, installs exit/fault hooks (`do_exit`, `arm64_force_sig_fault`),
and uses a kprobe to resolve `kallsyms_lookup_name` + CFI slowpath bypass.

## Linux 5.4 portability changes in this vendored copy

Upstream targets GKI 5.10+. The copy here was adapted so it compiles against
Linux 5.4.295 (Android 13, `RMO-AN00`, `5.4.295-qgki-g572a92298ad8`,
`CONFIG_PGTABLE_LEVELS=3`, 39-bit VA):

- `compat_54.h` adds 5.4 shims when `LINUX_VERSION_CODE < 5.10`:
  - `ARM_SMCCC_OWNER_VENDOR_HYP` alias, `PTE_MAYBE_GP=0`,
    `ESR_ELx_FSC_LEVEL`, `p4d_alloc_one=NULL` (folded p4d);
  - `mmap_read_lock/unlock` and `mmap_write_lock/unlock` -> `mmap_sem`;
  - `pmd_leaf`/`pud_leaf` -> `pmd_sect`/`pud_sect`;
  - `copy_from_user_nofault()` via `pagefault_disable + __copy_from_user_inatomic`;
  - `LSDRIVER_GUP_REMOTE_5_4` for 5.4's 8-argument `get_user_pages_remote`.
- `lsdriver.c` has an `#else` branch for kernel 5.4-5.9 GUP.
- `emulate_insn.h` encodes `LDAPR*` via raw `.inst` words in
  `emu_hw_load_ldapr` because Android Clang 11's integrated assembler rejects
  `.arch_extension rcpc`.
- `compat_54.h` sets `ESR_ELx_FSC_LEVEL=0x03` (bits [1:0] of ESR FSC, giving
  L3 permission fault `0x0f`), which PTEBP's ESR filter requires.
- `export_fun.h::generic_kallsyms_lookup_name()` falls back to
  `kallsyms_on_each_symbol` (resolved via `kallsyms_lookup_name`) when exact
  lookup fails, matching LTO-suffixed local symbols `name$<hash>`. This is
  required on RMO 5.4.295 for `breakpoint_handler`, `watchpoint_handler`,
  `cntvct_read_handler`, `call_step_hook`, and `filldir64`.
- 5.4 hook target adaptation:
  - syscall monitor binds `el0_svc_handler` instead of 5.10's `do_el0_svc`
    (entry.S passes x0 = `pt_regs *` in both cases);
  - PTEBP binds `do_el0_ia_bp_hardening(addr, esr, regs)` and reads the user
    `pt_regs *` from x2/esr from x1 instead of 5.10's
    `el0t_64_sync_handler(regs)`;
  - KGSL hiding uses optional hook installation so missing
    `kgsl_process_init_debugfs` (inlined/absent on this 5.4 build) is skipped
    while `kgsl_process_init_sysfs` and `sysfs_create_group` still install.
- `compat_54.h` is included by `lsdriver.c`, `export_fun.h`,
  `virtual_memory_*.h`, `arm64_ptedbg.h`, and `arm64_cntvct_monitor.h`.
- `ret_work_finish_task_switch` (`arm64_hwdbg.h`) and
  `stepbp_finish_syscall_trace_exit` / `stepbp_finish_call_step_hook`
  (`arm64_stepdbg.h`) are referenced only from inline asm (`bl ...`). They are
  no longer `static`, so ThinLTO keeps definitions and `ld.lld -r` resolves them
  inside the module instead of leaving undefined symbols at load time.

Removed from the vendored copy: `arm64_ptedbg.current-20260731-000342.h` (stale
timestamped backup header not referenced by the build).

## Build (5.4.295 Android clang 11)

Verified build tree: `~/.buildtmp/honor-x40/ksu-rmo/kernel` (Honor holi 5.4
source tree patched to `SUBLEVEL=295` with the RMO `.config`), toolchain
Android Clang 11.0.2 (`clang-r383902b`), `LLVM=1 LLVM_IAS=1`:

```bash
export PATH="$CLANG11_BIN:$PATH"
KDIR=/path/to/rmo-5.4.295-kernel
make -C "$KDIR" ARCH=arm64 \
  CC=clang LD=ld.lld AR=llvm-ar NM=llvm-nm OBJCOPY=llvm-objcopy \
  OBJDUMP=llvm-objdump STRIP=llvm-strip HOSTCC=clang HOSTCXX=clang++ \
  CROSS_COMPILE=aarch64-linux-gnu- LLVM=1 LLVM_IAS=1 \
  M="$PWD/kernel/lsdriver" modules -j8
```

Result on the reference tree: `lsdriver.ko` (~1.9 MiB) with
`vermagic: 5.4.295-qgki-g572a92298ad8 SMP preempt mod_unload modversions aarch64`.
The final module has 83 undefined kernel symbols; all 83 names exist in the
RMO-AN00 RMO symbol table (`fne_syms.txt.gz` from the device guide), with no
remaining module-local undefined asm targets.

### Device-load caveats

The reference source tree does not contain the device's original
`Module.symvers`/`vmlinux`, so the build emits:

```text
WARNING: Symbol version dump ./Module.symvers is missing; modules will have no dependencies and modversions.
```

The device kernel has `CONFIG_MODVERSIONS=y`, `CONFIG_LTO_CLANG=y`,
`CONFIG_CFI_CLANG=y`, and `CONFIG_MODULE_SIG_FORCE=y`. A production load needs:

1. a complete matching 5.4.295 tree with `Module.symvers`/`vmlinux` (or an
   equivalent symbol-CRC source) and the vendor signing key/module signing flow;
2. or the existing KernelSU/late-load `load_ko` chain used on this device with
   signature enforcement disabled for the boot and CFI-compatible patch path.

The module installs inline hooks and mutates page tables; validate on the target
after a known-good boot image and with a serial/console recovery path. Loading
is intentionally not automated by `cargo` or the CLI.

## Kernel-side lifecycle notes

- ConnectThread scans every 2 s for a task named `LS`; it maps the fixed address
  with `get_user_pages_remote` + `vmap` and sends `req->user=true`.
- DispatchThread spins for 5000 iterations then sleeps 50-100 us between work.
- `kernel_exit` hides/removes the two kernel threads; the LS process's
  `do_exit` hook tears down touch/gyro/GNSS/breakpoints/monitors and removes all
  inline hooks once both kernel threads are gone.
- `request_op` touch events and remove ops do not write `req->status`; their
  userspace wrappers treat status as zero.
