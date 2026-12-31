#!/usr/bin/env python3
"""Enforce strict caller authorization and -EINVAL fallthrough in ksu_handle_sys_reboot."""
import argparse
import hashlib
import json
import re
from pathlib import Path

from selinux_seqno import function, function_code, object_code, replace_function, require


def apply(bakasu, report):
    bakasu = bakasu.resolve()
    supercall_path = bakasu / "kernel/supercall/supercall.c"
    source = supercall_path.read_text(encoding="utf-8")

    include_marker = '#include "supercall/internal.h"\n'
    require(source.count(include_marker) == 1, "supercall.c include anchor changed")
    extra_includes = (
        '#include "manager/manager_identity.h"\n'
        '#include "policy/allowlist.h"\n'
    )
    if '#include "manager/manager_identity.h"' not in source:
        source = source.replace(include_marker, include_marker + extra_includes, 1)

    body = function(source, "ksu_handle_sys_reboot")
    old_install = """    // Check if this is a request to install KSU fd
    if (magic2 == KSU_INSTALL_MAGIC2) {
        int fd = ksu_install_fd();
        pr_info("[%d] install ksu fd: %d\\n", current->pid, fd);

        if (copy_to_user((int __user *)*arg, &fd, sizeof(fd))) {
            pr_err("install ksu fd reply err\\n");
            ksu_close_fd(fd);
        }
        return 0;
    }"""
    new_install = """    // Check if this is a request to install KSU fd
    if (magic2 == KSU_INSTALL_MAGIC2) {
        uid_t uid = ksu_get_uid_t(current_uid());
        int fd;

        if (uid != 0 && !is_manager() && !ksu_is_allow_uid_for_current(uid))
            return -EINVAL;

        fd = ksu_install_fd();
        pr_info("[%d] install ksu fd: %d\\n", current->pid, fd);

        if (copy_to_user((int __user *)*arg, &fd, sizeof(fd))) {
            pr_err("install ksu fd reply err\\n");
            ksu_close_fd(fd);
        }
        return 0;
    }"""
    require(body.count(old_install) == 1, "ksu_handle_sys_reboot KSU_INSTALL_MAGIC2 block changed")
    body = body.replace(old_install, new_install, 1)

    old_tail = "\n    return 0;\n}"
    new_tail = "\n    return -EINVAL;\n}"
    require(body.endswith(old_tail), "ksu_handle_sys_reboot tail return changed")
    body = body[: -len(old_tail)] + new_tail

    source = replace_function(source, "ksu_handle_sys_reboot", body)
    supercall_path.write_text(source, encoding="utf-8", newline="\n")

    report.mkdir(parents=True, exist_ok=True)
    (report / "supercall-guard-source.json").write_text(
        json.dumps(
            {
                "file": str(supercall_path),
                "sha256": hashlib.sha256(supercall_path.read_bytes()).hexdigest(),
                "policy": "Require root/manager/allowlist for KSU_INSTALL_MAGIC2; return -EINVAL on unhandled or unauthorized magic2 so sys_reboot falls through to CAP_SYS_BOOT",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print("Applied ksu_handle_sys_reboot authorization and -EINVAL fallthrough guard")


def verify(kernel, report, objdump):
    recorded = json.loads((report / "supercall-guard-source.json").read_text(encoding="utf-8"))
    supercall_src = kernel / "drivers/kernelsu/supercall/supercall.c"
    require(
        hashlib.sha256(supercall_src.read_bytes()).hexdigest() == recorded["sha256"],
        "supercall.c drifted after apply",
    )
    preprocessed = (kernel / "out/drivers/kernelsu/supercall/supercall.i").read_text(encoding="utf-8")
    body = function(preprocessed, "ksu_handle_sys_reboot")
    require("is_manager()" in body and "__ksu_is_allow_uid_for_current(" in body,
            "ksu_handle_sys_reboot lost caller authorization checks")
    require(re.search(r"return\s+-\s*22\s*;\s*\}\s*$", body),
            "ksu_handle_sys_reboot lost -EINVAL fallthrough on unhandled magic2")

    obj = object_code(objdump, kernel / "out/drivers/kernelsu/supercall/supercall.o")
    disasm = function_code(obj, "ksu_handle_sys_reboot")
    require("is_manager" in disasm and "__ksu_is_allow_uid_for_current" in disasm,
            "Compiled ksu_handle_sys_reboot lost authorization calls")
    (report / "ksu_handle_sys_reboot.disasm").write_text(disasm, encoding="utf-8")
    print("Verified ksu_handle_sys_reboot authorization and -EINVAL fallthrough in object code")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("apply", "verify"))
    parser.add_argument("--bakasu", type=Path)
    parser.add_argument("--kernel", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--objdump", default="llvm-objdump")
    args = parser.parse_args()
    try:
        if args.mode == "apply":
            require(args.bakasu is not None, "--bakasu is required for apply")
            apply(args.bakasu, args.report)
        else:
            require(args.kernel is not None, "--kernel is required for verify")
            verify(args.kernel, args.report, args.objdump)
    except (ValueError, OSError) as error:
        parser.exit(1, f"Supercall guard gate failed: {error}\n")


if __name__ == "__main__":
    main()
