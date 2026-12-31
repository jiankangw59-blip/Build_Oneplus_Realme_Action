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
\t\t\tuid = make_kuid(current_user_ns(), who);
\t\t\tif (!uid_valid(uid))
\t\t\t\tbreak;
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
\t\t\tuid = make_kuid(current_user_ns(), who);
\t\t\tif (!who)
\t\t\t\tuser = current_user();
\t\t\telse
\t\t\t\tuser = find_user(uid);
\t\t\tif (!user)
\t\t\t\tbreak;
\t}
}
"""

SAMPLE_STAT_C = """\
#include <linux/compat.h>
#include <linux/iversion.h>

int vfs_getattr(const struct path *path, struct kstat *stat,
\t\tu32 request_mask, unsigned int query_flags)
{
\tint retval;

\tif (WARN_ON_ONCE(query_flags & AT_GETATTR_NOSEC))
\t\treturn -EPERM;

\tretval = security_inode_getattr(path);
\tif (retval)
\t\treturn retval;
\treturn vfs_getattr_nosec(path, stat, request_mask, query_flags);
}
"""

SAMPLE_NAMEI_C = """\
#include <linux/bitops.h>
#include <linux/init_task.h>
#include <linux/uaccess.h>

struct dentry *lookup_one_qstr_excl(const struct qstr *name,
\t\t\t\t    struct dentry *base,
\t\t\t\t    unsigned int flags)
{
\tstruct dentry *dentry = lookup_dcache(name, base, flags);
\tstruct dentry *old;
\tstruct inode *dir = base->d_inode;
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
\tbool found_sus_path = false;
#endif

\tif (dentry)
\t\treturn dentry;

\t/* Don't create child dentry for a dead directory. */
\tif (unlikely(IS_DEADDIR(dir)))
\t\treturn ERR_PTR(-ENOENT);
\treturn dentry;
}

static struct dentry *lookup_fast(struct nameidata *nd)
{
\tstruct dentry *dentry, *parent = nd->path.dentry;
\tint status = 1;
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
\tbool is_nd_state_lookup_last_and_open_last = 0;
#endif

\tif (nd->flags & LOOKUP_RCU) {
\t\tdentry = __d_lookup_rcu(parent, &nd->last, &nd->next_seq);
\t}
\treturn dentry;
}

static struct dentry *__lookup_slow(const struct qstr *name,
\t\t\t\t    struct dentry *dir,
\t\t\t\t    unsigned int flags)
{
\tstruct dentry *dentry;
\tstruct inode *inode = dir->d_inode;

\t/* Don't go there if it's already dead */
\tif (unlikely(IS_DEADDIR(inode)))
\t\treturn ERR_PTR(-ENOENT);
\treturn dentry;
}

static struct dentry *lookup_open(struct nameidata *nd, struct file *file,
\t\t\t\t  const struct open_flags *op,
\t\t\t\t  bool got_write)
{
\tstruct dentry *dir = nd->path.dentry;
\tstruct inode *dir_inode = dir->d_inode;
\tint open_flag = op->open_flag;

\tif (unlikely(IS_DEADDIR(dir_inode)))
\t\treturn ERR_PTR(-ENOENT);
\treturn NULL;
}
"""

SAMPLE_READDIR_C = """\
#include <linux/uaccess.h>
#include <asm/unaligned.h>

struct readdir_callback {
\tstruct dir_context ctx;
\tint result;
};
static bool fillonedir(struct dir_context *ctx, const char *name, int namlen, loff_t offset, u64 ino, unsigned int d_type)
{
\tbuf->result++;
\treturn true;
}
SYSCALL_DEFINE3(old_readdir, unsigned int, fd, void __user *, dirent, unsigned int, count)
{
\terror = iterate_dir(f.file, &buf.ctx);
\treturn error;
}

struct getdents_callback {
\tstruct dir_context ctx;
};
static bool filldir(struct dir_context *ctx, const char *name, int namlen, loff_t offset, u64 ino, unsigned int d_type)
{
\tdirent = buf->current_dir;
\treturn true;
}
SYSCALL_DEFINE3(getdents, unsigned int, fd, void __user *, dirent, unsigned int, count)
{
\terror = iterate_dir(f.file, &buf.ctx);
\treturn error;
}

struct getdents_callback64 {
\tstruct dir_context ctx;
};
static bool filldir64(struct dir_context *ctx, const char *name, int namlen, loff_t offset, u64 ino, unsigned int d_type)
{
\tdirent = buf->current_dir;
\treturn true;
}
SYSCALL_DEFINE3(getdents64, unsigned int, fd, void __user *, dirent, unsigned int, count)
{
\terror = iterate_dir(f.file, &buf.ctx);
\treturn error;
}

struct compat_readdir_callback {
\tstruct dir_context ctx;
\tint result;
};
static bool compat_fillonedir(struct dir_context *ctx, const char *name, int namlen, loff_t offset, u64 ino, unsigned int d_type)
{
\tbuf->result++;
\treturn true;
}
COMPAT_SYSCALL_DEFINE3(old_readdir, unsigned int, fd, void __user *, dirent, unsigned int, count)
{
\terror = iterate_dir(f.file, &buf.ctx);
\treturn error;
}

struct compat_getdents_callback {
\tstruct dir_context ctx;
};
static bool compat_filldir(struct dir_context *ctx, const char *name, int namlen, loff_t offset, u64 ino, unsigned int d_type)
{
\tdirent = buf->current_dir;
\treturn true;
}
COMPAT_SYSCALL_DEFINE3(getdents, unsigned int, fd, void __user *, dirent, unsigned int, count)
{
\terror = iterate_dir(f.file, &buf.ctx);
\treturn error;
}
"""


def make_fake_kernel(root: Path) -> None:
    (root / "Makefile").write_text("VERSION = 6\nPATCHLEVEL = 6\n", encoding="utf-8")
    (root / "kernel").mkdir(parents=True)
    (root / "block").mkdir(parents=True)
    (root / "fs").mkdir(parents=True)
    (root / "include" / "linux").mkdir(parents=True)
    (root / "kernel" / "Makefile").write_text("obj-y += sys.o\n", encoding="utf-8")
    (root / "kernel" / "sys.c").write_text(SAMPLE_SYS_C, encoding="utf-8")
    (root / "block" / "ioprio.c").write_text(SAMPLE_IOPRIO_C, encoding="utf-8")
    (root / "fs" / "stat.c").write_text(SAMPLE_STAT_C, encoding="utf-8")
    (root / "fs" / "namei.c").write_text(SAMPLE_NAMEI_C, encoding="utf-8")
    (root / "fs" / "readdir.c").write_text(SAMPLE_READDIR_C, encoding="utf-8")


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
            stat_text = (kernel / "fs" / "stat.c").read_text(encoding="utf-8")
            namei_text = (kernel / "fs" / "namei.c").read_text(encoding="utf-8")
            readdir_text = (kernel / "fs" / "readdir.c").read_text(encoding="utf-8")
            kbuild_text = (kernel / "kernel" / "Makefile").read_text(encoding="utf-8")

            self.assertEqual(sys_text.count("uid_scope_try_prctl("), 1)
            self.assertEqual(sys_text.count("zfb_try_prctl("), 1)
            self.assertEqual(sys_text.count("uid = uid_scope_filter_uid(cred->uid, uid);"), 2)
            self.assertEqual(ioprio_text.count("uid = uid_scope_filter_uid(current_uid(), uid);"), 2)
            self.assertLess(
                ioprio_text.index("uid = uid_scope_filter_uid(current_uid(), uid);"),
                ioprio_text.index("user = find_user(uid);"),
            )
            self.assertEqual(stat_text.count("uid_scope_adjust_getattr(path, stat);"), 1)
            self.assertEqual(namei_text.count("uid_scope_should_hide_child("), 4)
            self.assertEqual(readdir_text.count("struct dentry *uid_scope_dir;"), 5)
            self.assertEqual(readdir_text.count("uid_scope_is_watched_dir("), 5)
            self.assertEqual(readdir_text.count("uid_scope_should_hide_name("), 5)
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
