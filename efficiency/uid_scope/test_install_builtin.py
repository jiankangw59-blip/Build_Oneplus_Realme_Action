"""Host tests for uid_scope built-in kernel installer."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


uid_scope_installer = _load_module("uid_scope_installer", HERE / "install_builtin.py")
zfb_installer = _load_module(
    "zfb_installer", HERE.parent / "zygote_fork_bridge" / "install_builtin.py"
)


SAMPLE_SYS_C = """\
#include <linux/kernel.h>
#include <linux/prctl.h>

SYSCALL_DEFINE3(setpriority, int, which, int, who, int, niceval)
{
\tswitch (which) {
\tcase PRIO_USER:
\t\tif (!who)
\t\t\tuid = cred->uid;
\t\telse if (!uid_eq(uid, cred->uid)) {
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
\t\t\tif (cred->uid.val >= 10000 && susfs_is_priority_uid_filtered(uid.val))
\t\t\t\tgoto out_unlock;
#endif
\t\t\tuser = find_user(uid);
\t\t\tif (!user)
\t\t\t\tgoto out_unlock;\t/* No processes for this user */
\t\t}
\t}
}

SYSCALL_DEFINE2(getpriority, int, which, int, who)
{
\tswitch (which) {
\tcase PRIO_USER:
\t\tif (!who)
\t\t\tuid = cred->uid;
\t\telse if (!uid_eq(uid, cred->uid)) {
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
\t\t\tif (cred->uid.val >= 10000 && susfs_is_priority_uid_filtered(uid.val))
\t\t\t\tgoto out_unlock;
#endif
\t\t\tuser = find_user(uid);
\t\t\tif (!user)
\t\t\t\tgoto out_unlock;\t/* No processes for this user */
\t\t}
\t}
}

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

SAMPLE_IOPRIO_C = """\
#include <linux/gfp.h>
#include <linux/cred.h>

SYSCALL_DEFINE3(ioprio_set, int, which, int, who, int, ioprio)
{
\tswitch (which) {
\t\tcase IOPRIO_WHO_USER:
\t\t\tif (!who)
\t\t\t\tuser = current_user();
\t\t\telse
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
\t\t\t{
\t\t\t\tif (current_uid().val >= 10000 && susfs_is_priority_uid_filtered(uid.val))
\t\t\t\t\tbreak;
\t\t\t\tuser = find_user(uid);
\t\t\t}
#else
\t\t\t\tuser = find_user(uid);
#endif

\t\t\tif (!user)
\t\t\t\tbreak;
\t}
}

SYSCALL_DEFINE2(ioprio_get, int, which, int, who)
{
\tswitch (which) {
\t\tcase IOPRIO_WHO_USER:
\t\t\tif (!who)
\t\t\t\tuser = current_user();
\t\t\telse
\t\t\t\tuser = find_user(uid);

\t\t\tif (!user)
\t\t\t\tbreak;
\t}
}
"""


def make_fake_kernel(root: Path) -> None:
    (root / "Makefile").write_text("VERSION = 6\nPATCHLEVEL = 6\n", encoding="utf-8")
    (root / "kernel").mkdir(parents=True)
    (root / "block").mkdir(parents=True)
    (root / "include" / "linux").mkdir(parents=True)
    (root / "kernel" / "Makefile").write_text("obj-y += sys.o\n", encoding="utf-8")
    (root / "kernel" / "sys.c").write_text(SAMPLE_SYS_C, encoding="utf-8")
    (root / "block" / "ioprio.c").write_text(SAMPLE_IOPRIO_C, encoding="utf-8")


class UidScopeInstallTest(unittest.TestCase):
    def test_install_idempotent_and_coexists_with_zfb(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kernel = Path(tmp)
            make_fake_kernel(kernel)

            # Install zfb first, then uid_scope, then idempotently re-run both.
            zfb_installer.install(kernel)
            uid_scope_installer.install(kernel)
            uid_scope_installer.install(kernel)
            zfb_installer.install(kernel)

            sys_text = (kernel / "kernel" / "sys.c").read_text(encoding="utf-8")
            ioprio_text = (kernel / "block" / "ioprio.c").read_text(encoding="utf-8")
            kbuild_text = (kernel / "kernel" / "Makefile").read_text(encoding="utf-8")

            self.assertEqual(sys_text.count("uid_scope_try_prctl("), 1)
            self.assertEqual(sys_text.count("zfb_try_prctl("), 1)
            self.assertEqual(sys_text.count("uid = uid_scope_filter_uid(cred->uid, uid);"), 2)
            self.assertEqual(sys_text.count(uid_scope_installer.SYS_FIND_USER_HOOK), 2)
            self.assertEqual(ioprio_text.count("uid_scope_is_hidden(current_uid(), uid)"), 2)
            self.assertEqual(ioprio_text.count(uid_scope_installer.IOPRIO_USER_HOOK), 2)
            self.assertLess(
                sys_text.index("uid = uid_scope_filter_uid(cred->uid, uid);"),
                sys_text.index("user = find_user(uid);"),
            )
            self.assertLess(
                ioprio_text.index("if (!user)\n\t\t\t\tbreak;\n"),
                ioprio_text.index("uid_scope_is_hidden(current_uid(), uid)"),
            )
            self.assertIn("obj-y += uid_scope_core.o", kbuild_text)
            self.assertIn("obj-y += zfb_core.o", kbuild_text)
            self.assertTrue((kernel / "include" / "linux" / "uid_scope.h").is_file())
            self.assertTrue((kernel / "include" / "linux" / "uid_scope_uapi.h").is_file())
            self.assertTrue((kernel / "kernel" / "uid_scope_core.c").is_file())

    def test_install_before_zfb(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kernel = Path(tmp)
            make_fake_kernel(kernel)

            uid_scope_installer.install(kernel)
            zfb_installer.install(kernel)

            sys_text = (kernel / "kernel" / "sys.c").read_text(encoding="utf-8")
            self.assertEqual(sys_text.count("uid_scope_try_prctl("), 1)
            self.assertEqual(sys_text.count("zfb_try_prctl("), 1)


if __name__ == "__main__":
    unittest.main()
