"""Insert the built-in per-caller priority UID scope filter into a Linux 6.6 kernel tree."""

import argparse
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent

SYS_INCLUDE_ANCHOR = "#include <linux/prctl.h>\n"
SYS_INCLUDE_LINE = "#include <linux/uid_scope.h>\n"

PRCTL_SEAM = "\terror = 0;\n\tswitch (option) {\n"
PRCTL_HOOK = (
    "\tif (unlikely(option == UID_SCOPE_PRCTL_OP)) {\n"
    "\t\tlong uid_scope_rc = uid_scope_try_prctl(option, arg2, arg3, arg4, arg5);\n"
    "\t\tif (uid_scope_rc != -ENOSYS)\n"
    "\t\t\treturn uid_scope_rc;\n"
    "\t}\n"
)

SYS_FIND_USER_SEAM = (
    "\t\t\tuser = find_user(uid);\n"
    "\t\t\tif (!user)\n"
    "\t\t\t\tgoto out_unlock;\t/* No processes for this user */\n"
)
SYS_FIND_USER_HOOK = (
    "\t\t\tuser = find_user(uid);\n"
    "\t\t\tif (user && uid_scope_is_hidden(cred->uid, uid)) {\n"
    "\t\t\t\tfree_uid(user);\n"
    "\t\t\t\tuser = NULL;\n"
    "\t\t\t}\n"
    "\t\t\tif (!user)\n"
    "\t\t\t\tgoto out_unlock;\t/* No processes for this user */\n"
)

IOPRIO_INCLUDE_ANCHOR = "#include <linux/cred.h>\n"
IOPRIO_INCLUDE_LINE = "#include <linux/uid_scope.h>\n"

IOPRIO_USER_SEAM = "\t\t\tif (!user)\n\t\t\t\tbreak;\n"
IOPRIO_USER_HOOK = (
    "\t\t\tif (who && user && uid_scope_is_hidden(current_uid(), uid)) {\n"
    "\t\t\t\tfree_uid(user);\n"
    "\t\t\t\tuser = NULL;\n"
    "\t\t\t}\n"
    "\t\t\tif (!user)\n"
    "\t\t\t\tbreak;\n"
)

KBUILD_LINE = "obj-y += uid_scope_core.o"


def verify_kernel_version(kernel: Path) -> None:
    top = set((kernel / "Makefile").read_text(encoding="utf-8").splitlines())
    if not {"VERSION = 6", "PATCHLEVEL = 6"}.issubset(top):
        raise SystemExit("uid_scope requires a Linux 6.6 kernel source tree")


def install(kernel: Path) -> None:
    verify_kernel_version(kernel)
    kdir = kernel / "kernel"
    bdir = kernel / "block"
    inc_linux = kernel / "include" / "linux"
    sys_c = kdir / "sys.c"
    ioprio_c = bdir / "ioprio.c"
    kbuild = kdir / "Makefile"

    sys_text = sys_c.read_text(encoding="utf-8")
    ioprio_text = ioprio_c.read_text(encoding="utf-8")
    kbuild_text = kbuild.read_text(encoding="utf-8")

    markers = {
        SYS_INCLUDE_LINE in sys_text,
        "uid_scope_try_prctl(" in sys_text,
        sys_text.count("uid_scope_is_hidden(cred->uid, uid)") == 2,
        IOPRIO_INCLUDE_LINE in ioprio_text,
        ioprio_text.count("uid_scope_is_hidden(current_uid(), uid)") == 2,
        KBUILD_LINE in kbuild_text,
    }
    if len(markers) != 1:
        raise SystemExit("Incomplete prior uid_scope integration")

    inc_linux.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(HERE / "uid_scope_uapi.h", inc_linux / "uid_scope_uapi.h")
    shutil.copyfile(HERE / "uid_scope.h", inc_linux / "uid_scope.h")
    shutil.copyfile(HERE / "uid_scope_uapi.h", kdir / "uid_scope_uapi.h")
    shutil.copyfile(HERE / "uid_scope_table.h", kdir / "uid_scope_table.h")
    shutil.copyfile(HERE / "uid_scope_core.c", kdir / "uid_scope_core.c")

    already_installed = next(iter(markers))
    if not already_installed:
        if sys_text.count(SYS_INCLUDE_ANCHOR) != 1:
            raise SystemExit("Cannot locate unique #include <linux/prctl.h> in kernel/sys.c")
        if sys_text.count(PRCTL_SEAM) != 1:
            raise SystemExit("Cannot locate unique prctl switch seam in kernel/sys.c")
        if sys_text.count(SYS_FIND_USER_SEAM) != 2:
            raise SystemExit(
                f"Expected 2 find_user seams in kernel/sys.c, found {sys_text.count(SYS_FIND_USER_SEAM)}"
            )
        if ioprio_text.count(IOPRIO_INCLUDE_ANCHOR) != 1:
            raise SystemExit("Cannot locate unique #include <linux/cred.h> in block/ioprio.c")
        if ioprio_text.count(IOPRIO_USER_SEAM) != 2:
            raise SystemExit(
                f"Expected 2 !user seams in block/ioprio.c, found {ioprio_text.count(IOPRIO_USER_SEAM)}"
            )

        sys_text = sys_text.replace(
            SYS_INCLUDE_ANCHOR, SYS_INCLUDE_ANCHOR + SYS_INCLUDE_LINE, 1
        )
        sys_text = sys_text.replace(PRCTL_SEAM, PRCTL_HOOK + PRCTL_SEAM, 1)
        sys_text = sys_text.replace(SYS_FIND_USER_SEAM, SYS_FIND_USER_HOOK)

        ioprio_text = ioprio_text.replace(
            IOPRIO_INCLUDE_ANCHOR, IOPRIO_INCLUDE_ANCHOR + IOPRIO_INCLUDE_LINE, 1
        )
        ioprio_text = ioprio_text.replace(IOPRIO_USER_SEAM, IOPRIO_USER_HOOK)

        with open(sys_c, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(sys_text)
        with open(ioprio_c, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(ioprio_text)
        with open(kbuild, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(kbuild_text.rstrip("\n") + f"\n{KBUILD_LINE}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    install(parser.parse_args().kernel)


if __name__ == "__main__":
    main()
