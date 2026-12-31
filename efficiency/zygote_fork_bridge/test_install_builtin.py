"""Host tests for zygote_fork_bridge/install_builtin.py (6.6.89 & 6.6.118, SUSFS compat, idempotency)."""

import tempfile
from pathlib import Path

from install_builtin import KBUILD_LINE, SOURCES, install


MOCK_SYS_C = """// SPDX-License-Identifier: GPL-2.0
#include <linux/prctl.h>
#include <linux/syscalls.h>

SYSCALL_DEFINE5(prctl, int, option, unsigned long, arg2, unsigned long, arg3,
\t\tunsigned long, arg4, unsigned long, arg5)
{
\tlong error;

\terror = security_task_prctl(option, arg2, arg3, arg4, arg5);
\tif (error != -ENOSYS)
\t\treturn error;

\terror = 0;
\tswitch (option) {
\tdefault:
\t\terror = -EINVAL;
\t\tbreak;
\t}
\treturn error;
}
"""


MOCK_PCT_C = """// SPDX-License-Identifier: GPL-2.0
#include <linux/task_work.h>

static struct pid *pid_for_clock(const clockid_t clock, bool gettime)
{
\treturn pid_has_task(pid, PIDTYPE_TGID) ? pid : NULL;
}
"""


MOCK_TASK_MMU_C = """// SPDX-License-Identifier: GPL-2.0
#include <linux/mm.h>
#include "internal.h"

static void show_map_vma(struct seq_file *m, struct vm_area_struct *vma)
{
\tstruct mm_struct *mm = vma->vm_mm;
\tstruct file *file = vma->vm_file;
\tconst char *name = NULL;

\tif (file) {
\t\tdev = inode->i_sb->s_dev;
\t}
\tstart = vma->vm_start;
\tend = VMA_PAD_START(vma);

\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);
\tif (mm)
\t\tanon_name = anon_vma_name(vma);
}

static void smap_gather_stats(struct vm_area_struct *vma,
\t\tstruct mem_size_stats *mss, unsigned long start)
{
\t(void)vma;
\t(void)mss;
\t(void)start;
}

static int show_smap(struct seq_file *m, void *v)
{
\tstruct vm_area_struct *vma = v;
\tstruct mem_size_stats mss;

\tmemset(&mss, 0, sizeof(mss));
\tsmap_gather_stats(vma, &mss, 0);

\tshow_map_vma(m, vma);

\tSEQ_PUT_DEC("Size:           ", VMA_PAD_START(vma) - vma->vm_start);
\treturn 0;
}

static int show_smaps_rollup(struct seq_file *m, void *v)
{
\tdo {
\t\tsmap_gather_stats(vma, &mss, 0);
\t} while (0);
\treturn 0;
}

static ssize_t pagemap_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
\t\tret = walk_page_range(mm, start_vaddr, end, &pagemap_ops, &pm);
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
bypass_orig_flow:
#endif
\t\tmmap_read_unlock(mm);
\treturn ret;
}

static int show_numa_map(struct seq_file *m, void *v)
{
\tif (!mm)
\t\treturn 0;

\t/* Ensure we start with an empty set of numa_maps statistics. */
\treturn 0;
}
"""


MOCK_BASE_C = """// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include "internal.h"

static int map_files_d_revalidate(struct dentry *dentry, unsigned int flags)
{
\t\t\texact_vma_exists = !!find_exact_vma(mm, vm_start,
\t\t\t\t\t\t\t    vm_end);
\treturn exact_vma_exists;
}

static int map_files_get_link(struct dentry *dentry, struct path *path)
{
\tvma = find_exact_vma(mm, vm_start, vm_end);
\tif (vma && vma->vm_file) {
\t\treturn 0;
\t}
\treturn -ENOENT;
}

static struct dentry *proc_map_files_lookup(struct inode *dir,
\t\tstruct dentry *dentry, unsigned int flags)
{
\tvma = find_exact_vma(mm, vm_start, vm_end);
\tif (!vma)
\t\tgoto out_no_vma;
out_no_vma:
\treturn NULL;
}

static int proc_map_files_readdir(struct file *file, struct dir_context *ctx)
{
\tfor_each_vma(vmi, vma) {
\t\tif (!vma->vm_file)
\t\t\tcontinue;
\t\tp->end = VMA_PAD_START(vma);
\t\tpos++;
\t}
\treturn 0;
}
"""


MOCK_MPROTECT_C = """// SPDX-License-Identifier: GPL-2.0
#include <linux/mm.h>

static int do_mprotect_pkey(unsigned long start, size_t len,
\t\tunsigned long prot, int pkey)
{
\treturn 0;
}

SYSCALL_DEFINE3(mprotect, unsigned long, start, size_t, len,
\t\tunsigned long, prot)
{
\treturn do_mprotect_pkey(start, len, prot, -1);
}
"""


def test_tree(sublevel: str, use_vma_pad: bool = True) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "kernel" / "time").mkdir(parents=True)
        (root / "fs" / "proc").mkdir(parents=True)
        (root / "mm").mkdir(parents=True)
        (root / "Makefile").write_text(
            f"VERSION = 6\nPATCHLEVEL = 6\nSUBLEVEL = {sublevel}\n",
            encoding="utf-8",
        )
        (root / "kernel" / "sys.c").write_text(MOCK_SYS_C, encoding="utf-8")
        (root / "kernel" / "Makefile").write_text("obj-y = sys.o\n", encoding="utf-8")
        (root / "kernel" / "time" / "posix-cpu-timers.c").write_text(
            MOCK_PCT_C, encoding="utf-8"
        )
        tm_src = MOCK_TASK_MMU_C if use_vma_pad else MOCK_TASK_MMU_C.replace("VMA_PAD_START(vma)", "vma->vm_end")
        base_src = MOCK_BASE_C if use_vma_pad else MOCK_BASE_C.replace("VMA_PAD_START(vma)", "vma->vm_end")
        (root / "fs" / "proc" / "task_mmu.c").write_text(tm_src, encoding="utf-8")
        (root / "fs" / "proc" / "base.c").write_text(base_src, encoding="utf-8")
        (root / "mm" / "mprotect.c").write_text(MOCK_MPROTECT_C, encoding="utf-8")

        # First install
        install(root)
        for name in SOURCES:
            assert (root / "kernel" / name).is_file(), f"missing {name}"
        assert (root / "include" / "linux" / "zfb_cloak.h").is_file()
        sys_after_1 = (root / "kernel" / "sys.c").read_text(encoding="utf-8")
        mk_after_1 = (root / "kernel" / "Makefile").read_text(encoding="utf-8")
        pct_after_1 = (root / "kernel" / "time" / "posix-cpu-timers.c").read_text(
            encoding="utf-8"
        )
        tm_after_1 = (root / "fs" / "proc" / "task_mmu.c").read_text(encoding="utf-8")
        base_after_1 = (root / "fs" / "proc" / "base.c").read_text(encoding="utf-8")
        mp_after_1 = (root / "mm" / "mprotect.c").read_text(encoding="utf-8")

        assert sys_after_1.count('#include "zfb_core.h"') == 1
        assert sys_after_1.count("zfb_try_prctl(") == 1
        assert sys_after_1.count("ZFB_PRCTL_SELF_FINISH") == 1
        assert sys_after_1.count("ZFB_PRCTL_MAP_CLOAK") == 1
        assert mk_after_1.count(KBUILD_LINE) == 1
        assert tm_after_1.count("#include <linux/zfb_cloak.h>") == 1
        assert tm_after_1.count("zfb_vma_coalesced_end(") == 2
        assert tm_after_1.count("zfb_cloak_mask_pagemap(") == 1
        assert base_after_1.count("#include <linux/zfb_cloak.h>") == 1
        assert base_after_1.count("zfb_resolve_map_files_vma(") == 3
        assert base_after_1.count("zfb_vma_is_cloaked(mm, vma)") == 1
        assert base_after_1.count("zfb_vma_coalesced_end(") == 1
        assert mp_after_1.count("int zfb_do_mprotect(") == 2
        assert tm_after_1.count("mss.anonymous = 0;") == 1
        # Stock posix-cpu-timers.c must remain completely unmodified
        assert pct_after_1 == MOCK_PCT_C

        # Second install must be a clean no-op (idempotent)
        install(root)
        assert (root / "kernel" / "sys.c").read_text(encoding="utf-8") == sys_after_1
        assert (root / "kernel" / "Makefile").read_text(encoding="utf-8") == mk_after_1
        assert (root / "fs" / "proc" / "task_mmu.c").read_text(encoding="utf-8") == tm_after_1
        assert (root / "fs" / "proc" / "base.c").read_text(encoding="utf-8") == base_after_1
        assert (root / "mm" / "mprotect.c").read_text(encoding="utf-8") == mp_after_1
        assert (
            root / "kernel" / "time" / "posix-cpu-timers.c"
        ).read_text(encoding="utf-8") == MOCK_PCT_C


def main() -> None:
    test_tree("89", use_vma_pad=False)
    test_tree("118", use_vma_pad=True)
    print("PASS test_install_builtin (6.6.89 & 6.6.118 + map cloak + idempotent + stock posix-cpu-timers)")


if __name__ == "__main__":
    main()
