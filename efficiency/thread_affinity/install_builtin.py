"""Insert the optional thread affinity backend into a OnePlus 6.6.118 source tree."""

import argparse
import shutil
from pathlib import Path


HERE = Path(__file__).resolve().parent
CORE_SEAM = "\nlong sched_setaffinity(pid_t pid, const struct cpumask *in_mask)\n"
CORE_INCLUDE = '#include "ace6_sched_affinity.inc"'
KBUILD = "obj-y += ace6_thread_affinity.o"
SYS_INCLUDE_ANCHOR = "#include <linux/prctl.h>\n"
SYS_INCLUDE_LINE = (
    '#include "sched/ace6_affinity_uapi.h"\n'
    "extern long ace6_affinity_try_prctl(int option, unsigned long arg2,\n"
    "\t\t\t\t    unsigned long arg3, unsigned long arg4,\n"
    "\t\t\t\t    unsigned long arg5);\n"
)
SYS_SEAM = "\terror = 0;\n\tswitch (option) {\n"
SYS_HOOK = (
    "\tif (unlikely(option == ACE6_AFF_PRCTL_OPEN_FD)) {\n"
    "\t\tlong aff_rc = ace6_affinity_try_prctl(option, arg2, arg3, arg4, arg5);\n"
    "\t\tif (aff_rc != -ENOSYS)\n"
    "\t\t\treturn aff_rc;\n"
    "\t}\n"
)
SOURCES = (
    "ace6_affinity_uapi.h",
    "ace6_thread_affinity.c",
    "affinity_rules.h",
    "adaptive_policy.h",
    "scene_context_wire.h",
    "ace6_sched_affinity.h",
    "ace6_sched_affinity.inc",
)


def install(kernel):
    top = (kernel / "Makefile").read_text(encoding="utf-8").splitlines()
    if not {"VERSION = 6", "PATCHLEVEL = 6", "SUBLEVEL = 118"}.issubset(top):
        raise SystemExit("Thread affinity backend requires the reviewed 6.6.118 tree")
    sched = kernel / "kernel" / "sched"
    core = sched / "core.c"
    kbuild = sched / "Makefile"
    sys_c = kernel / "kernel" / "sys.c"
    core_text = core.read_text(encoding="utf-8")
    kbuild_text = kbuild.read_text(encoding="utf-8")
    sys_text = sys_c.read_text(encoding="utf-8")
    if core_text.count(CORE_SEAM) != 1:
        raise SystemExit("Cannot locate the pinned scheduler affinity seam")
    if (CORE_INCLUDE in core_text) != (KBUILD in kbuild_text):
        raise SystemExit("Incomplete prior thread affinity integration")

    for name in SOURCES:
        shutil.copyfile(HERE / name, sched / name)
    shutil.copyfile(HERE.parent / "frame_policy" / "frame_policy.h", sched / "frame_policy.h")
    if CORE_INCLUDE not in core_text:
        with open(core, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(core_text.replace(CORE_SEAM, f"\n{CORE_INCLUDE}\n" + CORE_SEAM))
        with open(kbuild, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(kbuild_text + f"\n{KBUILD}\n")
    if "ace6_affinity_try_prctl(" not in sys_text:
        if sys_text.count(SYS_INCLUDE_ANCHOR) != 1:
            raise SystemExit("Cannot locate unique #include <linux/prctl.h> in kernel/sys.c")
        if sys_text.count(SYS_SEAM) != 1:
            raise SystemExit("Cannot locate unique prctl switch seam in kernel/sys.c")
        sys_text = sys_text.replace(SYS_INCLUDE_ANCHOR, SYS_INCLUDE_ANCHOR + SYS_INCLUDE_LINE, 1)
        sys_text = sys_text.replace(SYS_SEAM, SYS_HOOK + SYS_SEAM, 1)
        with open(sys_c, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(sys_text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    install(parser.parse_args().kernel)
