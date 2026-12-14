"""Attach the reviewed XiaoCaiYe sources to an unpacked Ace 6 kernel tree."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


HERE = Path(__file__).resolve().parent


def insert_once(path, text):
    current = path.read_text(encoding="utf-8")
    if text not in current.splitlines():
        path.write_text(current.rstrip("\n") + "\n" + text + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    kernel = args.kernel.resolve()
    version = subprocess.check_output(["make", "-s", "-C", str(kernel), "kernelversion"], text=True).strip()
    if version != "6.6.118":
        raise SystemExit(f"Expected the pinned 6.6.118 kernel, got {version}")
    mm = kernel / "mm"
    target = mm / "xcy-reclaim"
    target.mkdir(exist_ok=True)
    inputs = [HERE / "Kconfig", HERE / "Makefile", *sorted(HERE.glob("xcy_reclaim*.[ch]"))]
    for path in inputs:
        shutil.copyfile(path, target / path.name)
    insert_once(mm / "Kconfig", 'source "mm/xcy-reclaim/Kconfig"')
    insert_once(mm / "Makefile", "obj-$(CONFIG_XCY_RECLAIM) += xcy-reclaim/")
    inc_linux = kernel / "include" / "linux"
    inc_linux.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(HERE / "xcy_reclaim_uapi.h", inc_linux / "xcy_reclaim_uapi.h")
    sys_c = kernel / "kernel" / "sys.c"
    sys_text = sys_c.read_text(encoding="utf-8")
    if "xcy_reclaim_try_prctl(" not in sys_text:
        inc_anchor = "#include <linux/prctl.h>\n"
        inc_line = (
            "#ifdef CONFIG_XCY_RECLAIM\n"
            "#include <linux/xcy_reclaim_uapi.h>\n"
            "extern long xcy_reclaim_try_prctl(int option, unsigned long arg2,\n"
            "\t\t\t\t  unsigned long arg3, unsigned long arg4,\n"
            "\t\t\t\t  unsigned long arg5);\n"
            "#endif\n"
        )
        seam = "\terror = 0;\n\tswitch (option) {\n"
        hook = (
            "#ifdef CONFIG_XCY_RECLAIM\n"
            "\tif (unlikely(option == XCY_RECLAIM_PRCTL_OPEN_FD)) {\n"
            "\t\tlong xcy_rc = xcy_reclaim_try_prctl(option, arg2, arg3, arg4, arg5);\n"
            "\t\tif (xcy_rc != -ENOSYS)\n"
            "\t\t\treturn xcy_rc;\n"
            "\t}\n"
            "#endif\n"
        )
        if sys_text.count(inc_anchor) != 1 or sys_text.count(seam) != 1:
            raise SystemExit("Cannot locate unique prctl seam in kernel/sys.c")
        sys_text = sys_text.replace(inc_anchor, inc_anchor + inc_line, 1)
        sys_text = sys_text.replace(seam, hook + seam, 1)
        with open(sys_c, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(sys_text)
    subprocess.run([str(kernel / "scripts/config"), "--file",
                    "arch/arm64/configs/gki_defconfig", "--enable", "XCY_RECLAIM"],
                   cwd=kernel, check=True)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps({
            "kernelversion": version,
            "sources": {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs},
        }, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
