"""Insert the built-in Zygote fork bridge + per-mm procfs map cloak into a Linux 6.6 kernel tree."""

import argparse
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent

SOURCES = (
    "zfb_uapi.h",
    "zfb_ring.h",
    "zfb_core.h",
    "zfb_cloak.h",
    "zfb_core.c",
)

SYS_INCLUDE_ANCHOR = "#include <linux/prctl.h>\n"
SYS_INCLUDE_LINE = '#include "zfb_core.h"\n'
SYS_SEAM = "\terror = 0;\n\tswitch (option) {\n"
SYS_HOOK = (
    "\tif (unlikely(option == ZFB_PRCTL_OPEN_FD || option == ZFB_PRCTL_SELF_FINISH ||\n"
    "\t\t     option == ZFB_PRCTL_MAP_CLOAK)) {\n"
    "\t\tlong zfb_rc = zfb_try_prctl(option, arg2, arg3, arg4, arg5);\n"
    "\t\tif (zfb_rc != -ENOSYS)\n"
    "\t\t\treturn zfb_rc;\n"
    "\t}\n"
)
KBUILD_LINE = "obj-y += zfb_core.o"

CLOAK_INCLUDE_ANCHOR = '#include "internal.h"\n'
CLOAK_INCLUDE_LINE = "#include <linux/zfb_cloak.h>\n"

TM_SHOW_MAP_SKIP_SEAM = "\tconst char *name = NULL;\n\n\tif (file) {\n"
TM_SHOW_MAP_SKIP_HOOK = (
    "\tconst char *name = NULL;\n"
    "\tbool zfb_cloaked = mm && zfb_mm_is_cloaked(mm);\n\n"
    "\tif (zfb_cloaked &&\n"
    "\t    (zfb_vma_is_cloaked(mm, vma) || zfb_vma_is_coalesced_tail(mm, vma)))\n"
    "\t\treturn;\n\n"
    "\tif (file) {\n"
)

TM_SHOW_MAP_END_SEAM = (
    "\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);\n"
    "\tif (mm)\n"
    "\t\tanon_name = anon_vma_name(vma);\n"
)
TM_SHOW_MAP_END_HOOK = (
    "\tif (zfb_cloaked)\n"
    "\t\tend = zfb_vma_coalesced_end(mm, vma, end);\n\n"
    "\tshow_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);\n"
    "\tif (mm)\n"
    "\t\tanon_name = anon_vma_name(vma);\n"
)

TM_SHOW_SMAP_TOP_SEAM = (
    "static int show_smap(struct seq_file *m, void *v)\n"
    "{\n"
    "\tstruct vm_area_struct *vma = v;\n"
    "\tstruct mem_size_stats mss;\n"
)
TM_SHOW_SMAP_TOP_HOOK = (
    "static int show_smap(struct seq_file *m, void *v)\n"
    "{\n"
    "\tstruct vm_area_struct *vma = v;\n"
    "\tstruct mem_size_stats mss;\n"
    "\tunsigned long zfb_end;\n"
    "\tbool zfb_cloaked = vma->vm_mm && zfb_mm_is_cloaked(vma->vm_mm);\n\n"
    "\tif (zfb_cloaked && (zfb_vma_is_cloaked(vma->vm_mm, vma) ||\n"
    "\t\t\t    zfb_vma_is_coalesced_tail(vma->vm_mm, vma)))\n"
    "\t\treturn 0;\n"
)

TM_SHOW_SMAP_BODY_PAD_SEAM = (
    "\tsmap_gather_stats(vma, &mss, 0);\n\n"
    "\tshow_map_vma(m, vma);\n\n"
    '\tSEQ_PUT_DEC("Size:           ", VMA_PAD_START(vma) - vma->vm_start);\n'
)
TM_SHOW_SMAP_BODY_PAD_HOOK = (
    "\tsmap_gather_stats(vma, &mss, 0);\n"
    "\tzfb_end = VMA_PAD_START(vma);\n"
    "\tif (zfb_cloaked) {\n"
    "\t\tzfb_end = zfb_vma_coalesced_end(vma->vm_mm, vma, zfb_end);\n"
    "\t\tif (zfb_end > VMA_PAD_START(vma)) {\n"
    "\t\t\tunsigned long zfb_scan = vma->vm_end;\n\n"
    "\t\t\twhile (zfb_scan < zfb_end) {\n"
    "\t\t\t\tstruct vm_area_struct *zfb_next = find_vma(vma->vm_mm, zfb_scan);\n\n"
    "\t\t\t\tif (!zfb_next || zfb_next->vm_start != zfb_scan ||\n"
    "\t\t\t\t    VMA_PAD_START(zfb_next) > zfb_end)\n"
    "\t\t\t\t\tbreak;\n"
    "\t\t\t\tsmap_gather_stats(zfb_next, &mss, 0);\n"
    "\t\t\t\tzfb_scan = zfb_next->vm_end;\n"
    "\t\t\t}\n"
    "\t\t\tif (mss.private_dirty > 0) {\n"
    "\t\t\t\tmss.shared_clean += mss.private_dirty;\n"
    "\t\t\t\tmss.private_dirty = 0;\n"
    "\t\t\t\tmss.pss_dirty = 0;\n"
    "\t\t\t\tmss.anonymous = 0;\n"
    "\t\t\t\tif (mss.pss_anon > 0) {\n"
    "\t\t\t\t\tmss.pss_file += mss.pss_anon;\n"
    "\t\t\t\t\tmss.pss_anon = 0;\n"
    "\t\t\t\t}\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t}\n\n"
    "\tshow_map_vma(m, vma);\n\n"
    '\tSEQ_PUT_DEC("Size:           ", zfb_end - vma->vm_start);\n'
)

TM_SHOW_SMAP_BODY_NOPAD_SEAM = (
    "\tsmap_gather_stats(vma, &mss, 0);\n\n"
    "\tshow_map_vma(m, vma);\n\n"
    '\tSEQ_PUT_DEC("Size:           ", vma->vm_end - vma->vm_start);\n'
)
TM_SHOW_SMAP_BODY_NOPAD_HOOK = (
    "\tsmap_gather_stats(vma, &mss, 0);\n"
    "\tzfb_end = vma->vm_end;\n"
    "\tif (zfb_cloaked) {\n"
    "\t\tzfb_end = zfb_vma_coalesced_end(vma->vm_mm, vma, zfb_end);\n"
    "\t\tif (zfb_end > vma->vm_end) {\n"
    "\t\t\tunsigned long zfb_scan = vma->vm_end;\n\n"
    "\t\t\twhile (zfb_scan < zfb_end) {\n"
    "\t\t\t\tstruct vm_area_struct *zfb_next = find_vma(vma->vm_mm, zfb_scan);\n\n"
    "\t\t\t\tif (!zfb_next || zfb_next->vm_start != zfb_scan ||\n"
    "\t\t\t\t    zfb_next->vm_end > zfb_end)\n"
    "\t\t\t\t\tbreak;\n"
    "\t\t\t\tsmap_gather_stats(zfb_next, &mss, 0);\n"
    "\t\t\t\tzfb_scan = zfb_next->vm_end;\n"
    "\t\t\t}\n"
    "\t\t\tif (mss.private_dirty > 0) {\n"
    "\t\t\t\tmss.shared_clean += mss.private_dirty;\n"
    "\t\t\t\tmss.private_dirty = 0;\n"
    "\t\t\t\tmss.pss_dirty = 0;\n"
    "\t\t\t\tmss.anonymous = 0;\n"
    "\t\t\t\tif (mss.pss_anon > 0) {\n"
    "\t\t\t\t\tmss.pss_file += mss.pss_anon;\n"
    "\t\t\t\t\tmss.pss_anon = 0;\n"
    "\t\t\t\t}\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t}\n\n"
    "\tshow_map_vma(m, vma);\n\n"
    '\tSEQ_PUT_DEC("Size:           ", zfb_end - vma->vm_start);\n'
)

TM_ROLLUP_SEAM = (
    "static void smap_gather_stats(struct vm_area_struct *vma,\n"
    "\t\tstruct mem_size_stats *mss, unsigned long start)\n"
    "{\n"
)
TM_ROLLUP_HOOK = (
    "static void smap_gather_stats(struct vm_area_struct *vma,\n"
    "\t\tstruct mem_size_stats *mss, unsigned long start)\n"
    "{\n"
    "\tif (vma->vm_mm && zfb_vma_is_cloaked(vma->vm_mm, vma))\n"
    "\t\treturn;\n"
)

TM_NUMA_SEAM = (
    "\tif (!mm)\n"
    "\t\treturn 0;\n\n"
    "\t/* Ensure we start with an empty set of numa_maps statistics. */\n"
)
TM_NUMA_HOOK = (
    "\tif (!mm)\n"
    "\t\treturn 0;\n\n"
    "\tif (zfb_vma_is_cloaked(mm, vma) || zfb_vma_is_coalesced_tail(mm, vma))\n"
    "\t\treturn 0;\n\n"
    "\t/* Ensure we start with an empty set of numa_maps statistics. */\n"
)

TM_PAGEMAP_SEAM = "\t\tret = walk_page_range(mm, start_vaddr, end, &pagemap_ops, &pm);\n"
TM_PAGEMAP_HOOK = (
    "\t\tret = walk_page_range(mm, start_vaddr, end, &pagemap_ops, &pm);\n"
    "\t\tzfb_cloak_mask_pagemap(mm, start_vaddr, (u64 *)pm.buffer, pm.pos);\n"
)

BASE_MAP_FILES_SEAM = (
    "\tfor_each_vma(vmi, vma) {\n"
    "\t\tif (!vma->vm_file)\n"
    "\t\t\tcontinue;\n"
)
BASE_MAP_FILES_HOOK = (
    "\tfor_each_vma(vmi, vma) {\n"
    "\t\tif (!vma->vm_file)\n"
    "\t\t\tcontinue;\n"
    "\t\tif (zfb_vma_is_cloaked(mm, vma) || zfb_vma_is_coalesced_tail(mm, vma))\n"
    "\t\t\tcontinue;\n"
)

BASE_MAP_FILES_END_PAD_SEAM = "\t\tp->end = VMA_PAD_START(vma);\n"
BASE_MAP_FILES_END_PAD_HOOK = "\t\tp->end = zfb_vma_coalesced_end(mm, vma, VMA_PAD_START(vma));\n"
BASE_MAP_FILES_END_NOPAD_SEAM = "\t\tp->end = vma->vm_end;\n"
BASE_MAP_FILES_END_NOPAD_HOOK = "\t\tp->end = zfb_vma_coalesced_end(mm, vma, vma->vm_end);\n"

BASE_MAP_FILES_REVAL_SEAM = (
    "\t\t\texact_vma_exists = !!find_exact_vma(mm, vm_start,\n"
    "\t\t\t\t\t\t\t    vm_end);\n"
)
BASE_MAP_FILES_REVAL_HOOK = (
    "\t\t\texact_vma_exists = !!zfb_resolve_map_files_vma(mm,\n"
    "\t\t\t\t\tfind_exact_vma(mm, vm_start, vm_end),\n"
    "\t\t\t\t\tvm_start, vm_end);\n"
)

BASE_MAP_FILES_GETLINK_SEAM = (
    "\tvma = find_exact_vma(mm, vm_start, vm_end);\n"
    "\tif (vma && vma->vm_file) {\n"
)
BASE_MAP_FILES_GETLINK_HOOK = (
    "\tvma = zfb_resolve_map_files_vma(mm, find_exact_vma(mm, vm_start, vm_end),\n"
    "\t\t\t\t\tvm_start, vm_end);\n"
    "\tif (vma && vma->vm_file) {\n"
)

BASE_MAP_FILES_LOOKUP_SEAM = (
    "\tvma = find_exact_vma(mm, vm_start, vm_end);\n"
    "\tif (!vma)\n"
    "\t\tgoto out_no_vma;\n"
)
BASE_MAP_FILES_LOOKUP_HOOK = (
    "\tvma = zfb_resolve_map_files_vma(mm, find_exact_vma(mm, vm_start, vm_end),\n"
    "\t\t\t\t\tvm_start, vm_end);\n"
    "\tif (!vma)\n"
    "\t\tgoto out_no_vma;\n"
)

MPROTECT_SEAM = (
    "SYSCALL_DEFINE3(mprotect, unsigned long, start, size_t, len,\n"
    "\t\tunsigned long, prot)\n"
    "{\n"
    "\treturn do_mprotect_pkey(start, len, prot, -1);\n"
    "}\n"
)
MPROTECT_HELPER = (
    "\nint zfb_do_mprotect(unsigned long start, size_t len, unsigned long prot);\n"
    "int zfb_do_mprotect(unsigned long start, size_t len, unsigned long prot)\n"
    "{\n"
    "\treturn do_mprotect_pkey(start, len, prot, -1);\n"
    "}\n"
)


def verify_kernel_version(kernel: Path) -> None:
    top = set((kernel / "Makefile").read_text(encoding="utf-8").splitlines())
    if not {"VERSION = 6", "PATCHLEVEL = 6"}.issubset(top):
        raise SystemExit("zygote_fork_bridge requires a Linux 6.6 kernel source tree")


def _patch_task_mmu(tm_path: Path) -> None:
    if not tm_path.is_file():
        return
    text = tm_path.read_text(encoding="utf-8")
    markers = {
        CLOAK_INCLUDE_LINE in text,
        "zfb_vma_coalesced_end(" in text,
        "zfb_cloak_mask_pagemap(" in text,
    }
    if len(markers) != 1:
        raise SystemExit("Incomplete prior zfb_cloak integration in fs/proc/task_mmu.c")
    if next(iter(markers)):
        return

    if text.count(CLOAK_INCLUDE_ANCHOR) != 1:
        raise SystemExit("Cannot locate unique #include \"internal.h\" in fs/proc/task_mmu.c")
    text = text.replace(CLOAK_INCLUDE_ANCHOR, CLOAK_INCLUDE_LINE + CLOAK_INCLUDE_ANCHOR, 1)

    if text.count(TM_SHOW_MAP_SKIP_SEAM) != 1:
        raise SystemExit("Cannot locate unique show_map_vma top seam in fs/proc/task_mmu.c")
    text = text.replace(TM_SHOW_MAP_SKIP_SEAM, TM_SHOW_MAP_SKIP_HOOK, 1)

    if text.count(TM_SHOW_MAP_END_SEAM) != 1:
        raise SystemExit("Cannot locate unique show_map_vma header seam in fs/proc/task_mmu.c")
    text = text.replace(TM_SHOW_MAP_END_SEAM, TM_SHOW_MAP_END_HOOK, 1)

    if text.count(TM_SHOW_SMAP_TOP_SEAM) != 1:
        raise SystemExit("Cannot locate unique show_smap top seam in fs/proc/task_mmu.c")
    text = text.replace(TM_SHOW_SMAP_TOP_SEAM, TM_SHOW_SMAP_TOP_HOOK, 1)

    if text.count(TM_SHOW_SMAP_BODY_PAD_SEAM) == 1:
        text = text.replace(TM_SHOW_SMAP_BODY_PAD_SEAM, TM_SHOW_SMAP_BODY_PAD_HOOK, 1)
    elif text.count(TM_SHOW_SMAP_BODY_NOPAD_SEAM) == 1:
        text = text.replace(TM_SHOW_SMAP_BODY_NOPAD_SEAM, TM_SHOW_SMAP_BODY_NOPAD_HOOK, 1)
    else:
        raise SystemExit("Cannot locate unique show_smap body seam in fs/proc/task_mmu.c")

    if text.count(TM_ROLLUP_SEAM) != 1:
        raise SystemExit("Cannot locate unique smap_gather_stats seam in fs/proc/task_mmu.c")
    text = text.replace(TM_ROLLUP_SEAM, TM_ROLLUP_HOOK, 1)

    if text.count(TM_NUMA_SEAM) != 1:
        raise SystemExit("Cannot locate unique show_numa_map seam in fs/proc/task_mmu.c")
    text = text.replace(TM_NUMA_SEAM, TM_NUMA_HOOK, 1)

    if text.count(TM_PAGEMAP_SEAM) != 1:
        raise SystemExit("Cannot locate unique pagemap_read seam in fs/proc/task_mmu.c")
    text = text.replace(TM_PAGEMAP_SEAM, TM_PAGEMAP_HOOK, 1)

    with open(tm_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _patch_proc_base(base_path: Path) -> None:
    if not base_path.is_file():
        return
    text = base_path.read_text(encoding="utf-8")
    markers = {
        CLOAK_INCLUDE_LINE in text,
        BASE_MAP_FILES_HOOK in text,
        BASE_MAP_FILES_REVAL_HOOK in text,
        BASE_MAP_FILES_GETLINK_HOOK in text,
        BASE_MAP_FILES_LOOKUP_HOOK in text,
    }
    if len(markers) != 1:
        raise SystemExit("Incomplete prior zfb_cloak integration in fs/proc/base.c")
    if next(iter(markers)):
        return

    if text.count(CLOAK_INCLUDE_ANCHOR) != 1:
        raise SystemExit("Cannot locate unique #include \"internal.h\" in fs/proc/base.c")
    text = text.replace(CLOAK_INCLUDE_ANCHOR, CLOAK_INCLUDE_LINE + CLOAK_INCLUDE_ANCHOR, 1)

    if text.count(BASE_MAP_FILES_REVAL_SEAM) != 1:
        raise SystemExit("Cannot locate unique map_files_d_revalidate seam in fs/proc/base.c")
    text = text.replace(BASE_MAP_FILES_REVAL_SEAM, BASE_MAP_FILES_REVAL_HOOK, 1)

    if text.count(BASE_MAP_FILES_GETLINK_SEAM) != 1:
        raise SystemExit("Cannot locate unique map_files_get_link seam in fs/proc/base.c")
    text = text.replace(BASE_MAP_FILES_GETLINK_SEAM, BASE_MAP_FILES_GETLINK_HOOK, 1)

    if text.count(BASE_MAP_FILES_LOOKUP_SEAM) != 1:
        raise SystemExit("Cannot locate unique proc_map_files_lookup seam in fs/proc/base.c")
    text = text.replace(BASE_MAP_FILES_LOOKUP_SEAM, BASE_MAP_FILES_LOOKUP_HOOK, 1)

    if text.count(BASE_MAP_FILES_SEAM) != 1:
        raise SystemExit("Cannot locate unique proc_map_files_readdir seam in fs/proc/base.c")
    text = text.replace(BASE_MAP_FILES_SEAM, BASE_MAP_FILES_HOOK, 1)

    if text.count(BASE_MAP_FILES_END_PAD_SEAM) == 1:
        text = text.replace(BASE_MAP_FILES_END_PAD_SEAM, BASE_MAP_FILES_END_PAD_HOOK, 1)
    elif text.count(BASE_MAP_FILES_END_NOPAD_SEAM) == 1:
        text = text.replace(BASE_MAP_FILES_END_NOPAD_SEAM, BASE_MAP_FILES_END_NOPAD_HOOK, 1)
    else:
        raise SystemExit("Cannot locate unique proc_map_files_readdir end seam in fs/proc/base.c")

    with open(base_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _patch_mprotect(mp_path: Path) -> None:
    if not mp_path.is_file():
        return
    text = mp_path.read_text(encoding="utf-8")
    if "int zfb_do_mprotect(" in text:
        return
    if text.count(MPROTECT_SEAM) != 1:
        raise SystemExit("Cannot locate unique SYSCALL_DEFINE3(mprotect) seam in mm/mprotect.c")
    text = text.replace(MPROTECT_SEAM, MPROTECT_SEAM + MPROTECT_HELPER, 1)
    with open(mp_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def install(kernel: Path) -> None:
    verify_kernel_version(kernel)
    kdir = kernel / "kernel"
    inc_linux = kernel / "include" / "linux"
    sys_c = kdir / "sys.c"
    kbuild = kdir / "Makefile"

    sys_text = sys_c.read_text(encoding="utf-8")
    kbuild_text = kbuild.read_text(encoding="utf-8")

    has_inc = SYS_INCLUDE_LINE in sys_text
    has_hook = "zfb_try_prctl(" in sys_text
    has_kbuild = KBUILD_LINE in kbuild_text
    if len({has_inc, has_hook, has_kbuild}) != 1:
        raise SystemExit("Incomplete prior zygote_fork_bridge integration")

    inc_linux.mkdir(parents=True, exist_ok=True)
    for name in SOURCES:
        shutil.copyfile(HERE / name, kdir / name)
    shutil.copyfile(HERE / "zfb_cloak.h", inc_linux / "zfb_cloak.h")

    if not has_inc:
        if sys_text.count(SYS_INCLUDE_ANCHOR) != 1:
            raise SystemExit("Cannot locate unique #include <linux/prctl.h> in kernel/sys.c")
        if sys_text.count(SYS_SEAM) != 1:
            raise SystemExit("Cannot locate unique prctl switch seam in kernel/sys.c")
        sys_text = sys_text.replace(
            SYS_INCLUDE_ANCHOR, SYS_INCLUDE_ANCHOR + SYS_INCLUDE_LINE, 1
        )
        sys_text = sys_text.replace(SYS_SEAM, SYS_HOOK + SYS_SEAM, 1)
        with open(sys_c, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(sys_text)
        with open(kbuild, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(kbuild_text.rstrip("\n") + f"\n{KBUILD_LINE}\n")

    _patch_task_mmu(kernel / "fs" / "proc" / "task_mmu.c")
    _patch_proc_base(kernel / "fs" / "proc" / "base.c")
    _patch_mprotect(kernel / "mm" / "mprotect.c")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    install(parser.parse_args().kernel)


if __name__ == "__main__":
    main()
