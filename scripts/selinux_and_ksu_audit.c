#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

/*
 * Comprehensive post-flash self-test for:
 *  1. sys_reboot supercall authorization & native -EPERM fallthrough
 *  2. SELinux /user, /create, /relabel, /member, /validatetrans snapshot projection
 *  3. SELinux /status, /context, /access, /proc/self/attr, fsetxattr, single-sidtab
 *  4. Non-privileged /proc/self/mountinfo & OEM bind-mount st_dev consistency
 */

struct selinux_status_t {
    uint32_t version;
    uint32_t sequence;
    uint32_t enforcing;
    uint32_t policyload;
    uint32_t deny_unknown;
};

static int g_pass = 0;
static int g_fail = 0;
static off_t g_root_policy_size = 0;

static void record(int ok, const char *name, const char *detail) {
    if (ok) {
        g_pass++;
        printf("[PASS] %s (%s)\n", name, detail);
    } else {
        g_fail++;
        printf("[FAIL] %s (%s)\n", name, detail);
    }
    fflush(stdout);
}

static int drop_to(unsigned uid, const char *ctx) {
    if (setgroups(0, NULL) || setgid(uid) || setuid(uid))
        return -1;
    if (ctx) {
        int fd = open("/proc/self/attr/current", O_WRONLY);
        if (fd < 0) return -1;
        ssize_t w = write(fd, ctx, strlen(ctx));
        close(fd);
        if (w != (ssize_t)strlen(ctx)) return -1;
    }
    return 0;
}

static int read_sidtab_entries(void) {
    char buf[512] = {0};
    int fd = open("/sys/fs/selinux/ss/sidtab_hash_stats", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    char *at = n > 0 ? strstr(buf, "entries:") : NULL;
    return at ? (int)strtol(at + 8, NULL, 10) : -1;
}

static int run_in_child(unsigned uid, const char *ctx, int (*fn)(void)) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (uid != 0 && drop_to(uid, ctx) != 0) _exit(99);
        int rc = fn();
        fflush(stdout);
        _exit(rc == 0 ? 0 : 1);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 1;
}

/* 1. Verify root still gets a valid KSU driver fd on KSU_INSTALL_MAGIC2,
 *    and gets -EINVAL on unknown magic2 (falling through to stock sys_reboot). */
static int test_reboot_root(void) {
    int fd = -1;
    errno = 0;
    long r1 = syscall(SYS_reboot, 0xdeadbeef, 0xcafebabe, 0, &fd);
    char msg[128];
    snprintf(msg, sizeof(msg), "rc=%ld errno=%d fd=%d", r1, errno, fd);
    int ok1 = (r1 == 0 && fd >= 0);
    if (fd >= 0) close(fd);
    record(ok1, "reboot_root_install_fd", msg);

    errno = 0;
    long r2 = syscall(SYS_reboot, 0xdeadbeef, 0x6770616e, 0, NULL);
    snprintf(msg, sizeof(msg), "rc=%ld errno=%d", r2, errno);
    record(r2 == -1 && errno == EINVAL, "reboot_root_unknown_magic2_einval", msg);
    return (ok1 && r2 == -1 && errno == EINVAL) ? 0 : 1;
}

/* 1b. Verify root reading /sys/fs/selinux/policy keeps full native fstat/read size */
static int test_policy_size_root(void) {
    int fd = open("/sys/fs/selinux/policy", O_RDONLY);
    struct stat st = {0};
    ssize_t total = 0;
    char buf[4096];
    if (fd >= 0) {
        if (fstat(fd, &st) == 0) {
            ssize_t n;
            while ((n = read(fd, buf, sizeof(buf))) > 0)
                total += n;
        }
        close(fd);
    }
    g_root_policy_size = st.st_size;
    int ok = (fd >= 0 && st.st_size > 0 && (off_t)total == st.st_size);
    char msg[96];
    snprintf(msg, sizeof(msg), "fstat=%lld read=%zd", (long long)st.st_size, total);
    record(ok, "root_policy_open_fstat_read_parity", msg);
    return ok ? 0 : 1;
}

/* 2. Verify unprivileged app/app_zygote/isolated_app NEVER gets a fd or rc==0. */
static int test_reboot_unpriv(void) {
    int ok = 1;
    const struct { const char *label; int m1; int m2; } cases[] = {
        {"ksu_magic2_cafebabe", (int)0xdeadbeef, (int)0xcafebabe},
        {"ksu_magic2_6770616e", (int)0xdeadbeef, 0x6770616e},
        {"susfs_magic",         (int)0xdeadbeef, 0x55555555},
        {"zero_magic2",         (int)0xdeadbeef, 0},
        {"control_magic",       0x12345678,      0x12345678},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int fd = -1;
        errno = 0;
        long rc = syscall(SYS_reboot, cases[i].m1, cases[i].m2, 0, &fd);
        int e = errno;
        int pass = (rc == -1 && e == EPERM && fd == -1);
        if (fd >= 0) close(fd);
        char name[96], msg[128];
        snprintf(name, sizeof(name), "reboot_unpriv_uid%u_%s", getuid(), cases[i].label);
        snprintf(msg, sizeof(msg), "rc=%ld errno=%d fd=%d", rc, e, fd);
        record(pass, name, msg);
        ok &= pass;
    }

    int ver = 0;
    errno = 0;
    long pr = prctl(0xdeadbeef, 2, &ver, 0, 0);
    int pe = errno;
    int ppass = (pr == -1 && pe == EINVAL && ver == 0);
    char pname[96], pmsg[128];
    snprintf(pname, sizeof(pname), "prctl_unpriv_uid%u_0xdeadbeef", getuid());
    snprintf(pmsg, sizeof(pmsg), "rc=%ld errno=%d ver=%d", pr, pe, ver);
    record(ppass, pname, pmsg);
    ok &= ppass;
    return ok ? 0 : 1;
}

/* 3. Verify /sys/fs/selinux/user projection directly using uid=10442 while keeping
 *    u:r:ksu:s0 domain (has compute_user perm) so we actually execute security_get_user_sids_projected! */
static int test_selinux_user_projection(void) {
    int fd = open("/sys/fs/selinux/user", O_RDWR);
    if (fd < 0) {
        record(0, "selinux_user_projected_open", strerror(errno));
        return 1;
    }
    const char *req = "u:r:untrusted_app:s0 u";
    ssize_t w = write(fd, req, strlen(req) + 1);
    char buf[4096] = {0};
    ssize_t r = (w > 0) ? read(fd, buf, sizeof(buf) - 1) : -1;
    close(fd);
    if (w <= 0 || r <= 0) {
        record(0, "selinux_user_projected_io", strerror(errno));
        return 1;
    }
    int leaked = 0;
    for (ssize_t i = 0; i < r; ) {
        const char *item = buf + i;
        if (strstr(item, "ksu")) leaked = 1;
        i += (ssize_t)strlen(item) + 1;
    }
    record(!leaked, "selinux_user_no_ksu_leak_for_app_uid",
           leaked ? "LEAKED ksu/ksu_file!" : "clean snapshot projection");
    return leaked ? 1 : 0;
}

/* 4. Verify /sys/fs/selinux/create, /relabel, /member, /validatetrans projection directly
 *    as uid=10442 in permissive ksu domain (reaches SS) + /context and /access. */
static int test_selinux_ss_projection(void) {
    int ok = 1;
    const char *nodes[] = {"create", "relabel", "member"};
    for (size_t i = 0; i < 3; i++) {
        char path[64], resp[256] = {0};
        snprintf(path, sizeof(path), "/sys/fs/selinux/%s", nodes[i]);
        int fd = open(path, O_RDWR);
        if (fd < 0) { ok = 0; record(0, path, strerror(errno)); continue; }
        const char *q = "u:r:untrusted_app:s0 u:object_r:tmpfs:s0 6";
        ssize_t w = write(fd, q, strlen(q) + 1);
        ssize_t r = (w > 0) ? read(fd, resp, sizeof(resp) - 1) : -1;
        close(fd);
        int pass = (w > 0 && r > 0 && !strstr(resp, "ksu"));
        char name[96];
        snprintf(name, sizeof(name), "selinux_%s_projected_valid", nodes[i]);
        record(pass, name, pass ? resp : "failed/leaked");
        ok &= pass;

        /* Rejected live-only type must return -EINVAL */
        fd = open(path, O_RDWR);
        errno = 0;
        const char *bad = "u:r:ksu:s0 u:object_r:tmpfs:s0 6";
        w = write(fd, bad, strlen(bad) + 1);
        int e = errno;
        close(fd);
        pass = (w < 0 && e == EINVAL);
        snprintf(name, sizeof(name), "selinux_%s_rejects_ksu", nodes[i]);
        record(pass, name, pass ? "EINVAL" : "unexpected accept");
        ok &= pass;
    }

    /* validatetrans: valid stock labels succeed/EPERM cleanly; live-only ksu rejected with EINVAL */
    int fd = open("/sys/fs/selinux/validatetrans", O_WRONLY);
    if (fd >= 0) {
        errno = 0;
        const char *bad = "u:r:ksu:s0 u:r:untrusted_app:s0 2 u:r:untrusted_app:s0";
        ssize_t w = write(fd, bad, strlen(bad) + 1);
        int e = errno;
        close(fd);
        int pass = (w < 0 && e == EINVAL);
        record(pass, "selinux_validatetrans_rejects_ksu", pass ? "EINVAL" : "unexpected");
        ok &= pass;
    } else {
        ok = 0;
        record(0, "selinux_validatetrans_open", strerror(errno));
    }
    return ok ? 0 : 1;
}

/* 5. Verify app_zygote SELinux oracle, status ABI, setprocattr parity, and zero SID leak. */
static int test_app_zygote_selinux(void) {
    int ok = 1;
    int fd = open("/sys/fs/selinux/status", O_RDONLY);
    struct selinux_status_t st = {0};
    if (fd >= 0) {
        ssize_t n = pread(fd, &st, sizeof(st), 0);
        int pass = (n == (ssize_t)sizeof(st) && st.version == 1 && st.sequence == 0 &&
                    st.enforcing == 1 && st.policyload == 0 && st.deny_unknown == 1);
        char msg[128];
        snprintf(msg, sizeof(msg), "ver=%u seq=%u enf=%u pload=%u deny=%u",
                 st.version, st.sequence, st.enforcing, st.policyload, st.deny_unknown);
        record(pass, "app_zygote_status_sentinel", msg);
        ok &= pass;

        /* Verify mmap() on /sys/fs/selinux/status returns the exact same sentinel
         * and enforces upstream Linux 6.6 ABI guards (writable -> EPERM, pgoff/size -> EIO). */
        long psz = sysconf(_SC_PAGESIZE);
        void *mp = mmap(NULL, (size_t)psz, PROT_READ, MAP_SHARED, fd, 0);
        int mpass = 0;
        if (mp != MAP_FAILED) {
            const struct selinux_status_t *mst = (const struct selinux_status_t *)mp;
            mpass = (mst->version == 1 && mst->sequence == 0 &&
                     mst->enforcing == 1 && mst->policyload == 0 && mst->deny_unknown == 1);
            munmap(mp, (size_t)psz);
        }
        record(mpass, "app_zygote_status_mmap_sentinel", mpass ? "ok" : "mismatch/failed");
        ok &= mpass;

        errno = 0;
        void *mw = mmap(NULL, (size_t)psz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        int we = errno;
        if (mw != MAP_FAILED) munmap(mw, (size_t)psz);
        int wpass = (mw == MAP_FAILED && (we == EPERM || we == EACCES));
        snprintf(msg, sizeof(msg), "errno=%d", we);
        record(wpass, "app_zygote_status_mmap_ro_guard", msg);
        ok &= wpass;

        errno = 0;
        void *mo = mmap(NULL, (size_t)psz, PROT_READ, MAP_SHARED, fd, psz);
        int oe = errno;
        if (mo != MAP_FAILED) munmap(mo, (size_t)psz);
        int opass = (mo == MAP_FAILED && oe == EIO);
        snprintf(msg, sizeof(msg), "errno=%d", oe);
        record(opass, "app_zygote_status_mmap_pgoff_guard", msg);
        ok &= opass;

        close(fd);
    } else {
        ok = 0;
        record(0, "app_zygote_status_open", strerror(errno));
    }

    /* /sys/fs/selinux/context & /proc/self/attr/current must reject ksu/ksu_file identically to nonexistent */
    const char *bad_ctxs[] = {"u:r:ksu:s0", "u:object_r:ksu_file:s0", "u:r:nonexistent_sentinel_xyz:s0"};
    int before_sids = read_sidtab_entries();
    for (size_t i = 0; i < 3; i++) {
        fd = open("/sys/fs/selinux/context", O_RDWR);
        errno = 0;
        ssize_t w = (fd >= 0) ? write(fd, bad_ctxs[i], strlen(bad_ctxs[i]) + 1) : -1;
        int e1 = errno;
        if (fd >= 0) close(fd);

        fd = open("/proc/self/attr/current", O_WRONLY);
        errno = 0;
        ssize_t w2 = (fd >= 0) ? write(fd, bad_ctxs[i], strlen(bad_ctxs[i]) + 1) : -1;
        int e2 = errno;
        if (fd >= 0) close(fd);

        int pass = (w < 0 && e1 == EINVAL && w2 < 0 && e2 == EINVAL);
        char name[96], msg[96];
        snprintf(name, sizeof(name), "app_zygote_reject_%zu", i);
        snprintf(msg, sizeof(msg), "ctx=%s /context=%d /current=%d", bad_ctxs[i], e1, e2);
        record(pass, name, msg);
        ok &= pass;
    }
    int after_sids = read_sidtab_entries();
    {
        int pass = (before_sids >= 0 && after_sids == before_sids);
        char msg[64];
        snprintf(msg, sizeof(msg), "before=%d after=%d", before_sids, after_sids);
        record(pass, "app_zygote_rejected_zero_sid_growth", msg);
        ok &= pass;
    }

    /* /sys/fs/selinux/policy stat() must not leak KSU-inflated live policy size */
    {
        struct stat pst = {0};
        int sr = stat("/sys/fs/selinux/policy", &pst);
        int pass = (sr == 0 && (pst.st_size == 0 ||
                    (g_root_policy_size > 0 && pst.st_size < g_root_policy_size)));
        char msg[96];
        snprintf(msg, sizeof(msg), "stat_rc=%d user_size=%lld root_live=%lld",
                 sr, (long long)pst.st_size, (long long)g_root_policy_size);
        record(pass, "app_zygote_policy_stat_size_clean", msg);
        ok &= pass;
    }

    /* /sys/fs/selinux/access seqno=1 and system_server execmem hidden */
    fd = open("/sys/fs/selinux/access", O_RDWR);
    if (fd >= 0) {
        const char *q = "u:r:system_server:s0 u:r:system_server:s0 2";
        char resp[256] = {0};
        ssize_t w = write(fd, q, strlen(q));
        ssize_t r = (w > 0) ? read(fd, resp, sizeof(resp) - 1) : -1;
        close(fd);
        unsigned al = 0, de = 0, aa = 0, ad = 0, seq = 0, fl = 0;
        int parsed = (r > 0) ? sscanf(resp, "%x %x %x %x %u %x", &al, &de, &aa, &ad, &seq, &fl) : 0;
        int pass = (parsed == 6 && seq == 1 && (al & 0x02000000U) == 0);
        record(pass, "app_zygote_access_projected_seqno1", resp);
        ok &= pass;
    }
    return ok ? 0 : 1;
}

/* 6. Verify untrusted_app mountinfo & OEM bind-mount st_dev parity */
static int test_untrusted_fs_and_mounts(void) {
    int ok = 1;
    FILE *mf = fopen("/proc/self/mountinfo", "r");
    int sus = 0;
    if (mf) {
        char line[1024];
        while (fgets(line, sizeof(line), mf)) {
            if (strstr(line, "/adb/") || strstr(line, "IMS_VAROS") ||
                strstr(line, "2000000") || strstr(line, "ksu") || strstr(line, "magisk"))
                sus++;
        }
        fclose(mf);
    }
    char msg[64];
    snprintf(msg, sizeof(msg), "sus_mounts=%d", sus);
    record(mf != NULL && sus == 0, "untrusted_mountinfo_clean", msg);
    ok &= (mf != NULL && sus == 0);

    const struct { const char *dir; const char *file; } oem[] = {
        {"/odm/etc/uah", "/odm/etc/uah/uahconfig.pb"},
        {"/vendor/etc/perf", "/vendor/etc/perf/perfboostsconfig.xml"},
        {"/vendor/etc/perf", "/vendor/etc/perf/qapeboostsconfig.xml"},
        {"/vendor/etc/perf", "/vendor/etc/perf/qapeconfigstore.xml"},
        {"/vendor/etc/perf", "/vendor/etc/perf/factorsconfig.xml"},
        {"/vendor/etc/perf", "/vendor/etc/perf/qapegameconfig.txt"},
        {"/vendor/etc/lm", "/vendor/etc/lm/QAPE.xml"},
        {"/vendor/etc/lm", "/vendor/etc/lm/QGPE.xml"},
        {"/vendor/etc/lm", "/vendor/etc/lm/QGPEActionMap.xml"},
        {"/vendor/etc/pwr", "/vendor/etc/pwr/GamePowerOptFeature.xml"},
        {"/vendor/etc/pwr", "/vendor/etc/pwr/CameraPowerOptFeature.xml"},
        {"/vendor/etc/pwr", "/vendor/etc/pwr/OffScreenPowerOptFeature.xml"},
        {"/vendor/etc/pwr", "/vendor/etc/pwr/PSMPowerOptFeature.xml"},
        {"/vendor/etc/pwr", "/vendor/etc/pwr/VideoPowerOptFeature.xml"},
        {"/vendor/etc/pwr", "/vendor/etc/pwr/PowerFeatureConfig.xml"},
    };
    int mismatches = 0;
    for (size_t i = 0; i < sizeof(oem) / sizeof(oem[0]); i++) {
        struct stat sd, sf;
        if (stat(oem[i].dir, &sd) == 0 && stat(oem[i].file, &sf) == 0) {
            if (sd.st_dev != sf.st_dev) {
                mismatches++;
                printf("  [DEV_MISMATCH] %s dir=%lu:%lu file=%lu:%lu\n",
                       oem[i].file,
                       (unsigned long)major(sd.st_dev), (unsigned long)minor(sd.st_dev),
                       (unsigned long)major(sf.st_dev), (unsigned long)minor(sf.st_dev));
            }
        }
    }
    snprintf(msg, sizeof(msg), "mismatches=%d/%zu", mismatches, sizeof(oem) / sizeof(oem[0]));
    record(mismatches == 0, "untrusted_oem_bind_st_dev_parity", msg);
    ok &= (mismatches == 0);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    unsigned app_uid = (argc > 1) ? (unsigned)strtoul(argv[1], NULL, 10) : 10442U;
    printf("=== Unified KernelSU & SELinux Self-Test (app_uid=%u) ===\n", app_uid);

    int rc = 0;
    rc |= test_reboot_root();
    rc |= test_policy_size_root();
    rc |= run_in_child(app_uid, "u:r:app_zygote:s0:c512,c768", test_reboot_unpriv);
    rc |= run_in_child(app_uid, "u:r:untrusted_app:s0:c186,c257,c512,c768", test_reboot_unpriv);
    rc |= run_in_child(99000, "u:r:isolated_app:s0:c512,c768", test_reboot_unpriv);
    /* Direct SS projection check: uid=app_uid while keeping ksu domain so compute_user/create/relabel/member/validatetrans are reachable */
    rc |= run_in_child(app_uid, NULL, test_selinux_user_projection);
    rc |= run_in_child(app_uid, NULL, test_selinux_ss_projection);
    rc |= run_in_child(app_uid, "u:r:app_zygote:s0:c512,c768", test_app_zygote_selinux);
    rc |= run_in_child(app_uid, "u:r:untrusted_app:s0:c186,c257,c512,c768", test_untrusted_fs_and_mounts);

    printf("=== Summary: rc=%d (parent pass=%d fail=%d) ===\n", rc, g_pass, g_fail);
    return rc ? 1 : 0;
}
