"""Host tests for zygote_fork_bridge/install_builtin.py (6.6.89 & 6.6.118, idempotency)."""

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


def test_tree(sublevel: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "kernel" / "time").mkdir(parents=True)
        (root / "Makefile").write_text(
            f"VERSION = 6\nPATCHLEVEL = 6\nSUBLEVEL = {sublevel}\n",
            encoding="utf-8",
        )
        (root / "kernel" / "sys.c").write_text(MOCK_SYS_C, encoding="utf-8")
        (root / "kernel" / "Makefile").write_text("obj-y = sys.o\n", encoding="utf-8")
        (root / "kernel" / "time" / "posix-cpu-timers.c").write_text(
            MOCK_PCT_C, encoding="utf-8"
        )

        # First install
        install(root)
        for name in SOURCES:
            assert (root / "kernel" / name).is_file(), f"missing {name}"
        sys_after_1 = (root / "kernel" / "sys.c").read_text(encoding="utf-8")
        mk_after_1 = (root / "kernel" / "Makefile").read_text(encoding="utf-8")
        pct_after_1 = (root / "kernel" / "time" / "posix-cpu-timers.c").read_text(
            encoding="utf-8"
        )
        assert sys_after_1.count('#include "zfb_core.h"') == 1
        assert sys_after_1.count("zfb_try_prctl(") == 1
        assert sys_after_1.count("ZFB_PRCTL_SELF_FINISH") == 1
        assert mk_after_1.count(KBUILD_LINE) == 1
        # Stock posix-cpu-timers.c must remain completely unmodified
        assert pct_after_1 == MOCK_PCT_C

        # Second install must be a clean no-op (idempotent)
        install(root)
        assert (root / "kernel" / "sys.c").read_text(encoding="utf-8") == sys_after_1
        assert (root / "kernel" / "Makefile").read_text(encoding="utf-8") == mk_after_1
        assert (
            root / "kernel" / "time" / "posix-cpu-timers.c"
        ).read_text(encoding="utf-8") == MOCK_PCT_C


def main() -> None:
    test_tree("89")
    test_tree("118")
    print("PASS test_install_builtin (6.6.89 & 6.6.118 + idempotent + stock posix-cpu-timers)")


if __name__ == "__main__":
    main()
