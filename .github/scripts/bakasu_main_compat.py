#!/usr/bin/env python3
"""Retain the accepted SELinux integration while importing other official main updates."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

MAIN = "fa2d5e6d9b12ad1afea5e3c36463aca3ef6b42cd"
SELINUX_BASE = "7b65bde0710b5e7c6f755545cb15a4abd417f3a8"
RESTORE = (
    "kernel/selinux/rules.c", "kernel/selinux/sepolicy.c", "kernel/selinux/sepolicy.h",
    "kernel/selinux/inode.c", "kernel/selinux/selinux.h",
    "kernel/feature/selinux_hide.c", "kernel/feature/selinux_hide.h",
    "kernel/tools/static_export_check.mk",
)
REMOVE = tuple("kernel/feature/selinux_hide/" + n for n in (
    "selinux_hide.c", "selinux_hide.h", "selinux_hide_auto.c", "selinux_hide_susfs.c"))


def git(source, *args):
    return subprocess.check_output(["git", "-C", str(source), *args])


def write_lf(path, text):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def replace_once(path, old, new, message):
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise ValueError(message)
    write_lf(path, text.replace(old, new, 1))


def apply(source):
    source = source.resolve()
    if git(source, "rev-parse", "HEAD").decode().strip() != MAIN:
        raise ValueError("Unexpected official main source revision")
    for rel in RESTORE:
        target = source / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(git(source, "show", SELINUX_BASE + ":" + rel))
    subprocess.run(["git", "-C", str(source), "add", "--intent-to-add", "--",
                    "kernel/feature/selinux_hide.c", "kernel/feature/selinux_hide.h"], check=True)
    for rel in REMOVE:
        target = source / rel
        if target.is_file():
            target.unlink()
    replace_once(
        source / "kernel/Kbuild",
        "feature/selinux_hide/selinux_hide.o",
        "feature/selinux_hide.o",
        "Official SELinux object selection changed",
    )
    replace_once(
        source / "kernel/core/init.c",
        '#include "feature/selinux_hide/selinux_hide.h"',
        '#include "feature/selinux_hide.h"',
        "Core init SELinux include changed",
    )
    replace_once(
        source / "kernel/core/init.c",
        "    ksu_original_symbols_exit();\n",
        "",
        "Core init original_symbols cleanup changed",
    )
    replace_once(
        source / "kernel/hook/lsm_hooks.c",
        '#include "feature/selinux_hide/selinux_hide.h"',
        '#include "feature/selinux_hide.h"',
        "LSM hooks SELinux include changed",
    )
    replace_once(
        source / "kernel/runtime/boot_event.c",
        '#include "feature/selinux_hide/selinux_hide.h"',
        '#include "feature/selinux_hide.h"',
        "Boot event SELinux include changed",
    )
    replace_once(
        source / "kernel/runtime/ksud_integration.c",
        '#include "feature/selinux_hide/selinux_hide.h"',
        '#include "feature/selinux_hide.h"',
        "Runtime SELinux include changed",
    )
    patched = {
        "kernel/Kbuild",
        "kernel/core/init.c",
        "kernel/hook/lsm_hooks.c",
        "kernel/runtime/boot_event.c",
        "kernel/runtime/ksud_integration.c",
    }
    overrides = set(RESTORE) | set(REMOVE) | patched
    changed = set(git(source, "diff", "--name-only", "HEAD").decode().splitlines())
    if not changed <= overrides:
        raise ValueError("Unrelated official sources were modified: " + str(changed - overrides))
    retained = [
        "userspace/ksud/bin/aarch64/waitsys",
        "userspace/ksud/src/anykernel3.rs",
        "userspace/ksud/src/assets.rs",
        "manager/common/src/main/java/org/bakasu/bakasu/ui/webui/file/FileInterface.kt",
        "manager/common/src/main/java/org/bakasu/bakasu/ui/webui/pm/KsuPm.kt",
        "kernel/manager/throne_tracker.c", "kernel/supercall/dispatch.c",
        "kernel/feature/module_blacklist.c", "kernel/feature/sucompat.c",
        "kernel/hook/syscall_event_bridge.c",
        "kernel/policy/uid_policy.c",
        "kernel/include/arch.h", "kernel/compat/kernel_compat.h",
        "kernel/hook/x86_64/syscall_hook.c",
    ]
    retained_hashes = {}
    for rel in retained:
        actual = (source / rel).read_bytes()
        expected = git(source, "show", "HEAD:" + rel)
        if rel.endswith((".c", ".h", ".kt")):
            actual = actual.replace(b"\r\n", b"\n")
            expected = expected.replace(b"\r\n", b"\n")
        if actual != expected:
            raise ValueError("Official update was lost: " + rel)
        retained_hashes[rel] = hashlib.sha256(expected).hexdigest()
    return {
        "official_main_commit": MAIN, "retained_selinux_base": SELINUX_BASE,
        "restored_selinux_files": list(RESTORE), "removed_auto_susfs_files": list(REMOVE),
        "retained_update_hashes": retained_hashes,
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", type=Path, required=True)
    ap.add_argument("--report", type=Path, required=True)
    args = ap.parse_args()
    result = apply(args.source)
    args.report.mkdir(parents=True, exist_ok=True)
    write_lf(args.report / "upstream-main-overlay.json", json.dumps(result, indent=2) + "\n")
    print("Official non-SELinux updates retained:", MAIN)
