"""Insert the built-in Zygote fork bridge into a OnePlus 6.6.x kernel source tree."""

import argparse
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent

SOURCES = (
    "zfb_uapi.h",
    "zfb_ring.h",
    "zfb_core.h",
    "zfb_core.c",
)

SYS_INCLUDE_ANCHOR = "#include <linux/prctl.h>\n"
SYS_INCLUDE_LINE = '#include "zfb_core.h"\n'
SYS_SEAM = "\terror = 0;\n\tswitch (option) {\n"
SYS_HOOK = (
    "\tif (unlikely(option == ZFB_PRCTL_OPEN_FD)) {\n"
    "\t\tlong zfb_rc = zfb_try_prctl(option, arg2, arg3, arg4, arg5);\n"
    "\t\tif (zfb_rc != -ENOSYS)\n"
    "\t\t\treturn zfb_rc;\n"
    "\t}\n"
)
KBUILD_LINE = "obj-y += zfb_core.o"

PCT_INCLUDE_ANCHOR = "#include <linux/task_work.h>\n"
PCT_INCLUDE_LINES = (
    "#include <linux/cred.h>\n"
    "#include <linux/capability.h>\n"
    "#include <linux/user_namespace.h>\n"
)
PCT_SEAM = "\treturn pid_has_task(pid, PIDTYPE_TGID) ? pid : NULL;\n"
PCT_MARKER = "/* zfb: hidepid cross-uid cpuclock guard */"
PCT_REPLACEMENT = (
    f"\t{PCT_MARKER}\n"
    "\t{\n"
    "\t\tstruct task_struct *tsk = pid_task(pid, PIDTYPE_TGID);\n"
    "\n"
    "\t\tif (!tsk)\n"
    "\t\t\treturn NULL;\n"
    "\t\tif (tsk != current && !same_thread_group(tsk, current)) {\n"
    "\t\t\tkuid_t ceuid = current_euid();\n"
    "\n"
    "\t\t\tif (from_kuid_munged(&init_user_ns, ceuid) >= 10000 &&\n"
    "\t\t\t    !uid_eq(ceuid, task_euid(tsk)) &&\n"
    "\t\t\t    !in_group_p(KGIDT_INIT(3009)) &&\n"
    "\t\t\t    !ns_capable_noaudit(&init_user_ns, CAP_SYS_PTRACE))\n"
    "\t\t\t\treturn NULL;\n"
    "\t\t}\n"
    "\t\treturn pid;\n"
    "\t}\n"
)


def verify_kernel_version(kernel: Path) -> None:
    top = set((kernel / "Makefile").read_text(encoding="utf-8").splitlines())
    if not {"VERSION = 6", "PATCHLEVEL = 6"}.issubset(top):
        raise SystemExit("zygote_fork_bridge requires a Linux 6.6 kernel source tree")


def install(kernel: Path) -> None:
    verify_kernel_version(kernel)
    kdir = kernel / "kernel"
    sys_c = kdir / "sys.c"
    kbuild = kdir / "Makefile"

    sys_text = sys_c.read_text(encoding="utf-8")
    kbuild_text = kbuild.read_text(encoding="utf-8")

    has_inc = SYS_INCLUDE_LINE in sys_text
    has_hook = "zfb_try_prctl(" in sys_text
    has_kbuild = KBUILD_LINE in kbuild_text
    if len({has_inc, has_hook, has_kbuild}) != 1:
        raise SystemExit("Incomplete prior zygote_fork_bridge integration")

    for name in SOURCES:
        shutil.copyfile(HERE / name, kdir / name)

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

    pct_c = kdir / "time" / "posix-cpu-timers.c"
    if pct_c.is_file():
        pct_text = pct_c.read_text(encoding="utf-8")
        if PCT_MARKER not in pct_text:
            if pct_text.count(PCT_INCLUDE_ANCHOR) != 1:
                raise SystemExit(
                    "Cannot locate unique #include <linux/task_work.h> in kernel/time/posix-cpu-timers.c"
                )
            if pct_text.count(PCT_SEAM) != 1:
                raise SystemExit(
                    "Cannot locate unique pid_for_clock seam in kernel/time/posix-cpu-timers.c"
                )
            pct_text = pct_text.replace(
                PCT_INCLUDE_ANCHOR, PCT_INCLUDE_ANCHOR + PCT_INCLUDE_LINES, 1
            )
            pct_text = pct_text.replace(PCT_SEAM, PCT_REPLACEMENT, 1)
            with open(pct_c, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(pct_text)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    install(parser.parse_args().kernel)


if __name__ == "__main__":
    main()
