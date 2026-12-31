"""Insert the built-in per-caller UID and VFS scope filter into a Linux 6.6 kernel tree."""

import argparse
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent

UID_SCOPE_INCLUDE = "#include <linux/uid_scope.h>\n"

# kernel/sys.c
SYS_INCLUDE_ANCHOR = "#include <linux/prctl.h>\n"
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
    "\t\t\tuid = uid_scope_filter_uid(cred->uid, uid);\n"
    "\t\t\tuser = find_user(uid);\n"
    "\t\t\tif (!user)\n"
    "\t\t\t\tgoto out_unlock;\t/* No processes for this user */\n"
)

# block/ioprio.c
IOPRIO_INCLUDE_ANCHOR = "#include <linux/cred.h>\n"
IOPRIO_WHO_SEAM = "\t\t\tif (!who)\n\t\t\t\tuser = current_user();\n"
IOPRIO_WHO_HOOK = (
    "\t\t\tif (who)\n"
    "\t\t\t\tuid = uid_scope_filter_uid(current_uid(), uid);\n"
    "\t\t\tif (!who)\n"
    "\t\t\t\tuser = current_user();\n"
)

# fs/stat.c
STAT_INCLUDE_ANCHOR = "#include <linux/iversion.h>\n"
STAT_GETATTR_SEAM = (
    "\tretval = security_inode_getattr(path);\n"
    "\tif (retval)\n"
    "\t\treturn retval;\n"
    "\treturn vfs_getattr_nosec(path, stat, request_mask, query_flags);\n"
)
STAT_GETATTR_HOOK = (
    "\tretval = security_inode_getattr(path);\n"
    "\tif (retval)\n"
    "\t\treturn retval;\n"
    "\tretval = vfs_getattr_nosec(path, stat, request_mask, query_flags);\n"
    "\tif (!retval)\n"
    "\t\tuid_scope_adjust_getattr(path, stat);\n"
    "\treturn retval;\n"
)

# fs/namei.c
NAMEI_INCLUDE_ANCHOR = "#include <linux/init_task.h>\n"
NAMEI_LOOKUP_ONE_SEAM = (
    "\tif (dentry)\n"
    "\t\treturn dentry;\n\n"
    "\t/* Don't create child dentry for a dead directory. */\n"
)
NAMEI_LOOKUP_ONE_HOOK = (
    "\tif (uid_scope_should_hide_child(base, name)) {\n"
    "\t\tif (dentry && !IS_ERR(dentry))\n"
    "\t\t\tdput(dentry);\n"
    "\t\treturn ERR_PTR((flags & (LOOKUP_CREATE | LOOKUP_RENAME_TARGET)) ? -EACCES : -ENOENT);\n"
    "\t}\n"
    "\tif (dentry)\n"
    "\t\treturn dentry;\n\n"
    "\t/* Don't create child dentry for a dead directory. */\n"
)
NAMEI_LOOKUP_FAST_SEAM = (
    "\tif (nd->flags & LOOKUP_RCU) {\n"
    "\t\tdentry = __d_lookup_rcu(parent, &nd->last, &nd->next_seq);\n"
)
NAMEI_LOOKUP_FAST_HOOK = (
    "\tif (uid_scope_should_hide_child(parent, &nd->last))\n"
    "\t\treturn ERR_PTR(-ENOENT);\n"
    "\tif (nd->flags & LOOKUP_RCU) {\n"
    "\t\tdentry = __d_lookup_rcu(parent, &nd->last, &nd->next_seq);\n"
)
NAMEI_LOOKUP_SLOW_SEAM = (
    "\t/* Don't go there if it's already dead */\n"
    "\tif (unlikely(IS_DEADDIR(inode)))\n"
    "\t\treturn ERR_PTR(-ENOENT);\n"
)
NAMEI_LOOKUP_SLOW_HOOK = (
    "\t/* Don't go there if it's already dead */\n"
    "\tif (unlikely(IS_DEADDIR(inode)))\n"
    "\t\treturn ERR_PTR(-ENOENT);\n"
    "\tif (uid_scope_should_hide_child(dir, name))\n"
    "\t\treturn ERR_PTR(-ENOENT);\n"
)
NAMEI_LOOKUP_OPEN_SEAM = (
    "\tif (unlikely(IS_DEADDIR(dir_inode)))\n"
    "\t\treturn ERR_PTR(-ENOENT);\n"
)
NAMEI_LOOKUP_OPEN_HOOK = (
    "\tif (unlikely(IS_DEADDIR(dir_inode)))\n"
    "\t\treturn ERR_PTR(-ENOENT);\n"
    "\tif (uid_scope_should_hide_child(dir, &nd->last))\n"
    "\t\treturn ERR_PTR((open_flag & O_CREAT) ? -EACCES : -ENOENT);\n"
)

# fs/readdir.c
READDIR_INCLUDE_ANCHOR = "#include <asm/unaligned.h>\n"
READDIR_CTX_SEAM = "\tstruct dir_context ctx;\n"
READDIR_CTX_HOOK = (
    "\tstruct dir_context ctx;\n"
    "\tstruct dentry *uid_scope_dir;\n"
)
READDIR_ITER_SEAM = "\terror = iterate_dir(f.file, &buf.ctx);\n"
READDIR_ITER_HOOK = (
    "\tbuf.uid_scope_dir = uid_scope_is_watched_dir(f.file->f_path.dentry) ? f.file->f_path.dentry : NULL;\n"
    "\terror = iterate_dir(f.file, &buf.ctx);\n"
)
READDIR_FILLDIR_SEAM = "\tdirent = buf->current_dir;\n"
READDIR_FILLDIR_HOOK = (
    "\tif (unlikely(buf->uid_scope_dir) &&\n"
    "\t    uid_scope_should_hide_name(buf->uid_scope_dir, name, namlen))\n"
    "\t\treturn true;\n"
    "\tdirent = buf->current_dir;\n"
)
READDIR_FILLONE_SEAM = "\tbuf->result++;\n"
READDIR_FILLONE_HOOK = (
    "\tif (unlikely(buf->uid_scope_dir) &&\n"
    "\t    uid_scope_should_hide_name(buf->uid_scope_dir, name, namlen))\n"
    "\t\treturn true;\n"
    "\tbuf->result++;\n"
)

KBUILD_LINE = "obj-y += uid_scope_core.o"


def verify_kernel_version(kernel: Path) -> None:
    top = set((kernel / "Makefile").read_text(encoding="utf-8").splitlines())
    if not {"VERSION = 6", "PATCHLEVEL = 6"}.issubset(top):
        raise SystemExit("uid_scope requires a Linux 6.6 kernel source tree")


def _require_count(text: str, needle: str, expected: int, label: str) -> None:
    found = text.count(needle)
    if found != expected:
        raise SystemExit(f"Expected {expected} {label}, found {found}")


def install(kernel: Path) -> None:
    verify_kernel_version(kernel)
    kdir = kernel / "kernel"
    bdir = kernel / "block"
    fdir = kernel / "fs"
    inc_linux = kernel / "include" / "linux"
    sys_c = kdir / "sys.c"
    ioprio_c = bdir / "ioprio.c"
    stat_c = fdir / "stat.c"
    namei_c = fdir / "namei.c"
    readdir_c = fdir / "readdir.c"
    kbuild = kdir / "Makefile"

    sys_text = sys_c.read_text(encoding="utf-8")
    ioprio_text = ioprio_c.read_text(encoding="utf-8")
    stat_text = stat_c.read_text(encoding="utf-8")
    namei_text = namei_c.read_text(encoding="utf-8")
    readdir_text = readdir_c.read_text(encoding="utf-8")
    kbuild_text = kbuild.read_text(encoding="utf-8")

    markers = {
        UID_SCOPE_INCLUDE in sys_text,
        "uid_scope_try_prctl(" in sys_text,
        sys_text.count(SYS_FIND_USER_HOOK) == 2,
        UID_SCOPE_INCLUDE in ioprio_text,
        ioprio_text.count(IOPRIO_WHO_HOOK) == 2,
        UID_SCOPE_INCLUDE in stat_text,
        stat_text.count(STAT_GETATTR_HOOK) == 1,
        UID_SCOPE_INCLUDE in namei_text,
        namei_text.count(NAMEI_LOOKUP_ONE_HOOK) == 1,
        namei_text.count(NAMEI_LOOKUP_FAST_HOOK) == 1,
        namei_text.count(NAMEI_LOOKUP_SLOW_HOOK) == 1,
        namei_text.count(NAMEI_LOOKUP_OPEN_HOOK) == 1,
        UID_SCOPE_INCLUDE in readdir_text,
        readdir_text.count(READDIR_CTX_HOOK) == 5,
        readdir_text.count(READDIR_ITER_HOOK) == 5,
        readdir_text.count(READDIR_FILLDIR_HOOK) == 3,
        readdir_text.count(READDIR_FILLONE_HOOK) == 2,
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
        _require_count(sys_text, SYS_INCLUDE_ANCHOR, 1, "prctl.h include in kernel/sys.c")
        _require_count(sys_text, PRCTL_SEAM, 1, "prctl switch seam in kernel/sys.c")
        _require_count(sys_text, SYS_FIND_USER_SEAM, 2, "find_user seams in kernel/sys.c")

        _require_count(ioprio_text, IOPRIO_INCLUDE_ANCHOR, 1, "cred.h include in block/ioprio.c")
        _require_count(ioprio_text, IOPRIO_WHO_SEAM, 2, "IOPRIO_WHO_USER seams in block/ioprio.c")

        _require_count(stat_text, STAT_INCLUDE_ANCHOR, 1, "iversion.h include in fs/stat.c")
        _require_count(stat_text, STAT_GETATTR_SEAM, 1, "vfs_getattr seam in fs/stat.c")

        _require_count(namei_text, NAMEI_INCLUDE_ANCHOR, 1, "init_task.h include in fs/namei.c")
        _require_count(namei_text, NAMEI_LOOKUP_ONE_SEAM, 1, "lookup_one_qstr_excl seam in fs/namei.c")
        _require_count(namei_text, NAMEI_LOOKUP_FAST_SEAM, 1, "lookup_fast seam in fs/namei.c")
        _require_count(namei_text, NAMEI_LOOKUP_SLOW_SEAM, 1, "__lookup_slow seam in fs/namei.c")
        _require_count(namei_text, NAMEI_LOOKUP_OPEN_SEAM, 1, "lookup_open seam in fs/namei.c")

        _require_count(readdir_text, READDIR_INCLUDE_ANCHOR, 1, "unaligned.h include in fs/readdir.c")
        _require_count(readdir_text, READDIR_CTX_SEAM, 5, "dir_context ctx fields in fs/readdir.c")
        _require_count(readdir_text, READDIR_ITER_SEAM, 5, "iterate_dir seams in fs/readdir.c")
        _require_count(readdir_text, READDIR_FILLDIR_SEAM, 3, "filldir seams in fs/readdir.c")
        _require_count(readdir_text, READDIR_FILLONE_SEAM, 2, "fillonedir seams in fs/readdir.c")

        sys_text = sys_text.replace(
            SYS_INCLUDE_ANCHOR, SYS_INCLUDE_ANCHOR + UID_SCOPE_INCLUDE, 1
        )
        sys_text = sys_text.replace(PRCTL_SEAM, PRCTL_HOOK + PRCTL_SEAM, 1)
        sys_text = sys_text.replace(SYS_FIND_USER_SEAM, SYS_FIND_USER_HOOK)

        ioprio_text = ioprio_text.replace(
            IOPRIO_INCLUDE_ANCHOR, IOPRIO_INCLUDE_ANCHOR + UID_SCOPE_INCLUDE, 1
        )
        ioprio_text = ioprio_text.replace(IOPRIO_WHO_SEAM, IOPRIO_WHO_HOOK)

        stat_text = stat_text.replace(
            STAT_INCLUDE_ANCHOR, STAT_INCLUDE_ANCHOR + UID_SCOPE_INCLUDE, 1
        )
        stat_text = stat_text.replace(STAT_GETATTR_SEAM, STAT_GETATTR_HOOK, 1)

        namei_text = namei_text.replace(
            NAMEI_INCLUDE_ANCHOR, NAMEI_INCLUDE_ANCHOR + UID_SCOPE_INCLUDE, 1
        )
        namei_text = namei_text.replace(NAMEI_LOOKUP_ONE_SEAM, NAMEI_LOOKUP_ONE_HOOK, 1)
        namei_text = namei_text.replace(NAMEI_LOOKUP_FAST_SEAM, NAMEI_LOOKUP_FAST_HOOK, 1)
        namei_text = namei_text.replace(NAMEI_LOOKUP_SLOW_SEAM, NAMEI_LOOKUP_SLOW_HOOK, 1)
        namei_text = namei_text.replace(NAMEI_LOOKUP_OPEN_SEAM, NAMEI_LOOKUP_OPEN_HOOK, 1)

        readdir_text = readdir_text.replace(
            READDIR_INCLUDE_ANCHOR, READDIR_INCLUDE_ANCHOR + UID_SCOPE_INCLUDE, 1
        )
        readdir_text = readdir_text.replace(READDIR_CTX_SEAM, READDIR_CTX_HOOK)
        readdir_text = readdir_text.replace(READDIR_ITER_SEAM, READDIR_ITER_HOOK)
        readdir_text = readdir_text.replace(READDIR_FILLDIR_SEAM, READDIR_FILLDIR_HOOK)
        readdir_text = readdir_text.replace(READDIR_FILLONE_SEAM, READDIR_FILLONE_HOOK)

        for path, content in (
            (sys_c, sys_text),
            (ioprio_c, ioprio_text),
            (stat_c, stat_text),
            (namei_c, namei_text),
            (readdir_c, readdir_text),
        ):
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(content)

        with open(kbuild, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(kbuild_text.rstrip("\n") + f"\n{KBUILD_LINE}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    install(parser.parse_args().kernel)


if __name__ == "__main__":
    main()
