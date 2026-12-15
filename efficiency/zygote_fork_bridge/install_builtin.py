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
    "\tif (unlikely(option == ZFB_PRCTL_OPEN_FD || option == ZFB_PRCTL_SELF_FINISH)) {\n"
    "\t\tlong zfb_rc = zfb_try_prctl(option, arg2, arg3, arg4, arg5);\n"
    "\t\tif (zfb_rc != -ENOSYS)\n"
    "\t\t\treturn zfb_rc;\n"
    "\t}\n"
)
KBUILD_LINE = "obj-y += zfb_core.o"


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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    install(parser.parse_args().kernel)


if __name__ == "__main__":
    main()
