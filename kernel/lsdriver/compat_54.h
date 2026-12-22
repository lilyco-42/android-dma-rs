/*
 * Compatibility shims for Linux 5.4–5.9 ARM64 kernels.
 *
 * The upstream lsdriver targets Linux 5.10+ (GKI). This header keeps the
 * original source mostly untouched while providing the handful of helpers
 * that were added or renamed after 5.4. Verified against
 * 5.4.295-qgki-g572a92298ad8 (CONFIG_PGTABLE_LEVELS=3, 39-bit VA).
 */
#ifndef LSDRIVER_COMPAT_54_H
#define LSDRIVER_COMPAT_54_H

#include <linux/version.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/uaccess.h>
#include <asm/esr.h>
#include <asm/pgtable.h>
#include <linux/arm-smccc.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)

/* 5.4 uses ARM_SMCCC_OWNER_VENDOR_HYPERVISOR; newer gcc headers renamed it. */
#ifndef ARM_SMCCC_OWNER_VENDOR_HYP
#define ARM_SMCCC_OWNER_VENDOR_HYP ARM_SMCCC_OWNER_VENDOR_HYPERVISOR
#endif

/* GP (Guarded Page) bit is an ARMv8.5-BTI addition; not present on 5.4. */
#ifndef PTE_MAYBE_GP
#define PTE_MAYBE_GP ((pteval_t)0)
#endif

/* 5.4 still spells mmap locking as mmap_sem read/write. */
#ifndef mmap_read_lock
#define mmap_read_lock(mm) down_read(&(mm)->mmap_sem)
#endif
#ifndef mmap_read_unlock
#define mmap_read_unlock(mm) up_read(&(mm)->mmap_sem)
#endif
#ifndef mmap_write_lock
#define mmap_write_lock(mm) down_write(&(mm)->mmap_sem)
#endif
#ifndef mmap_write_unlock
#define mmap_write_unlock(mm) up_write(&(mm)->mmap_sem)
#endif

/* Leaf predicates were introduced after 5.4; use the arm64 sect helpers. */
#ifndef pmd_leaf
#define pmd_leaf(pmd) pmd_sect(pmd)
#endif
#ifndef pud_leaf
#define pud_leaf(pud) pud_sect(pud)
#endif

/* FSC level field [1:0] for permission faults: L3 => FSC_PERM | 3 = 0x0f. */
#ifndef ESR_ELx_FSC_LEVEL
#define ESR_ELx_FSC_LEVEL 0x03
#endif

/* p4d is always folded on arm64 5.4 (max 4 page-table levels). */
#if defined(__PAGETABLE_P4D_FOLDED) || defined(__ARCH_HAS_5LEVEL_HACK)
#ifndef p4d_alloc_one
#define p4d_alloc_one(mm, address) NULL
#endif
#endif

/* copy_from_user_nofault() arrived in 5.8; emulate with pagefault_disable. */
#ifndef copy_from_user_nofault
static inline long lsdriver_copy_from_user_nofault(void *dst,
                                                   const void __user *src,
                                                   size_t size)
{
    unsigned long ret;

    pagefault_disable();
    ret = __copy_from_user_inatomic(dst, src, size);
    pagefault_enable();
    return ret ? -EFAULT : 0;
}
#define copy_from_user_nofault lsdriver_copy_from_user_nofault
#endif

/* get_user_pages_remote() on 5.4 still takes a task_struct argument. */
#define LSDRIVER_GUP_REMOTE_5_4(mm, addr, nr_pages, pages) \
    get_user_pages_remote(NULL, (mm), (addr), (nr_pages), FOLL_WRITE, (pages), NULL, NULL)

#endif /* LINUX_VERSION_CODE < 5.10 */

#endif /* LSDRIVER_COMPAT_54_H */
