/* Execute the actual patched LSM functions with observable permission/credential stand-ins. */
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned long size_t;
typedef _Bool bool;
#define true 1
#define false 0
#define NULL ((void *)0)
#define EPERM 1
#define EINVAL 22
#define EACCES 13
#define ENOMEM 12
#define EOPNOTSUPP 95
#define GFP_KERNEL 0
#define GFP_ATOMIC 0
#define AUDIT_SELINUX_ERR 0
#define XATTR_NAME_SELINUX "security.selinux"
#define SBLABEL_MNT 1
#define LSM_AUDIT_DATA_DENTRY 2
#define SECCLASS_PROCESS 1
#define SECCLASS_KEY 2
#define SECCLASS_FILESYSTEM 3
#define PROCESS__SETEXEC 1
#define PROCESS__SETFSCREATE 2
#define PROCESS__SETKEYCREATE 4
#define PROCESS__SETSOCKCREATE 8
#define PROCESS__SETCURRENT 16
#define PROCESS__DYNTRANSITION 32
#define PROCESS__PTRACE 64
#define KEY__CREATE 128
#define FILE__SETATTR 256
#define FILE__RELABELFROM 512
#define FILE__RELABELTO 1024
#define FILESYSTEM__ASSOCIATE 2048
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
struct mnt_idmap { int unused; };
struct super_block { int unused; };
struct inode { struct super_block *i_sb; };
struct dentry { struct inode *d_inode; };
struct inode_security_struct { u32 sid; u16 sclass; };
struct superblock_security_struct { u32 sid; unsigned int flags; };
struct common_audit_data { char type; union { struct dentry *dentry; } u; };
struct task_security_struct { u32 sid, exec_sid, create_sid, keycreate_sid, sockcreate_sid; };
struct cred { struct task_security_struct security; };
struct audit_buffer { int unused; };
static struct cred next;
static struct super_block mock_sb;
static struct inode mock_inode;
static struct dentry mock_dentry;
static struct inode_security_struct mock_isec;
static struct superblock_security_struct mock_sbsec;
static unsigned checks, parses, prepares, commits, aborts;
static unsigned setattr_checks, relabelfrom_checks, relabelto_checks, validate_checks, associate_checks;
static int permission_error, relabelfrom_error, relabelto_error, validate_error, associate_error;
static bool oom, owner_ok;
static int strcmp(const char *a,const char *b) { while (*a && *a == *b) { a++; b++; } return (unsigned char)*a-(unsigned char)*b; }
static bool eq_bytes(const char *a,const char *b,size_t n) { for (size_t i=0;i<n;i++) if (a[i]!=b[i]) return false; return true; }
static size_t length(const char *s) { size_t n=0; while(s[n])n++; return n; }
static void copy(char *d,const char *s) { while((*d++=*s++)){} }
static u32 current_sid(void) { return 1; }
static struct cred *current_cred(void) { return &next; }
static struct inode *d_backing_inode(struct dentry *d) { return d->d_inode; }
static bool selinux_initialized(void) { return true; }
static struct superblock_security_struct *selinux_superblock(struct super_block *sb) { (void)sb; return &mock_sbsec; }
static bool inode_owner_or_capable(struct mnt_idmap *m,struct inode *i) { (void)m;(void)i; return owner_ok; }
static struct inode_security_struct *backing_inode_security(struct dentry *d) { (void)d; return &mock_isec; }
static int cap_inode_setxattr(struct dentry *d,const char *n,const void *v,size_t s,int f) { (void)d;(void)n;(void)v;(void)s;(void)f; return 0; }
static int dentry_has_perm(struct cred *c,struct dentry *d,u32 p) { (void)c;(void)d;(void)p; setattr_checks++; return permission_error; }
static int security_validate_transition(u32 o,u32 n,u32 t,u16 c) { (void)o;(void)n;(void)t;(void)c; validate_checks++; return validate_error; }
static int avc_has_perm(u32 a,u32 b,u32 c,u32 d,void *e) {
    (void)a;(void)b;(void)c;(void)e;
    checks++;
    if (d == FILE__RELABELFROM) { relabelfrom_checks++; return relabelfrom_error; }
    if (d == FILE__RELABELTO) { relabelto_checks++; return relabelto_error; }
    if (d == FILESYSTEM__ASSOCIATE) { associate_checks++; return associate_error; }
    return permission_error;
}
static int security_context_to_sid_user(const void *v,size_t n,u32 *sid,int gfp) {
    const char *s = v;
    size_t len = length("u:r:app:s0");
    (void)gfp;parses++;
    if (s && n && s[n - 1] == '\0') n--;
    if(s && n==len && eq_bytes(s,"u:r:app:s0",len)){*sid=2;return 0;}
    return -EINVAL;
}
static int security_context_to_sid_force(const void *v,size_t n,u32 *sid) {return security_context_to_sid_user(v,n,sid,0);}
static bool has_cap_mac_admin(bool audit) {(void)audit;return false;}
static void *audit_context(void) {return NULL;}
static struct audit_buffer *audit_log_start(void *c,int g,int t) {(void)c;(void)g;(void)t;return NULL;}
static void audit_log_format(struct audit_buffer *a,const char *f,...) {(void)a;(void)f;}
static void audit_log_n_untrustedstring(struct audit_buffer *a,const char *s,size_t n) {(void)a;(void)s;(void)n;}
static void audit_log_end(struct audit_buffer *a) {(void)a;}
static struct cred *prepare_creds(void) {prepares++;return oom?NULL:&next;}
static struct task_security_struct *selinux_cred(struct cred *c) {return &c->security;}
static bool current_is_single_threaded(void) {return true;}
static int security_bounded_transition(u32 a,u32 b) {(void)a;(void)b;return 0;}
static u32 ptrace_parent_sid(void) {return 0;}
static int commit_creds(struct cred *c) {(void)c;commits++;return 0;}
static void abort_creds(struct cred *c) {(void)c;aborts++;}
static void reset(void) {
    checks=parses=prepares=commits=aborts=0;
    setattr_checks=relabelfrom_checks=relabelto_checks=validate_checks=associate_checks=0;
    permission_error=relabelfrom_error=relabelto_error=validate_error=associate_error=0;
    oom=false;owner_ok=true;
    next.security.sid=1;
    mock_inode.i_sb=&mock_sb;mock_dentry.d_inode=&mock_inode;
    mock_isec.sid=1;mock_isec.sclass=1;
    mock_sbsec.sid=1;mock_sbsec.flags=SBLABEL_MNT;
}

/* ACTUAL_SELINUX_SETPROCATTR */

/* ACTUAL_SELINUX_INODE_SETXATTR */

int test_native_invalid_type_returns_before_credentials(void) {
    char text[80];copy(text,"u:r:missing:s0");reset();
    CHECK(selinux_setprocattr("current",text,length(text))==-EINVAL);
    CHECK(checks==1 && parses==1 && prepares==0 && commits==0 && aborts==0);return 0;
}
int test_native_newline_current_prepares_and_aborts(void) {
    char text[80];copy(text,"\n:r:missing:s0");reset();
    CHECK(selinux_setprocattr("current",text,length(text))==-EINVAL);
    CHECK(checks==1 && parses==0 && prepares==1 && commits==0 && aborts==1);return 0;
}
int test_permission_check_precedes_native_current_fork(void) {
    char text[80];const char *values[]={"u:r:missing:s0","\n:r:missing:s0"};
    for(unsigned i=0;i<2;i++){reset();permission_error=-EACCES;copy(text,values[i]);
      CHECK(selinux_setprocattr("current",text,length(text))==-EACCES);
      CHECK(checks==1 && parses==0 && prepares==0);}return 0;
}
int test_native_empty_single_newline_and_nul_current(void) {
    const char *values[]={"","\n",""};const size_t lengths[]={0,1,1};
    for(unsigned i=0;i<3;i++){char text[2];copy(text,values[i]);reset();
      CHECK(selinux_setprocattr("current",text,lengths[i])==-EINVAL);
      CHECK(checks==1 && parses==0 && prepares==1 && aborts==1 && commits==0);}return 0;
}
int test_native_invalid_current_retains_credential_oom_priority(void) {
    char text[2]={'\n',0};reset();oom=true;
    CHECK(selinux_setprocattr("current",text,1)==-ENOMEM);
    CHECK(checks==1 && parses==0 && prepares==1 && aborts==0);return 0;
}
int test_other_attributes_retain_newline_and_empty_clear(void) {
    const char *names[]={"exec","fscreate","keycreate","sockcreate"};
    for(unsigned i=0;i<4;i++){for(unsigned j=0;j<2;j++){char text[2]={'\n',0};if(!j)text[0]=0;reset();
      CHECK(selinux_setprocattr(names[i],text,j)==(int)j);
      CHECK(checks==1 && parses==0 && prepares==1 && commits==1 && aborts==0);}}return 0;
}
int test_valid_current_retains_transition_and_commit(void) {
    char text[80];copy(text,"u:r:app:s0");reset();
    CHECK(selinux_setprocattr("current",text,length(text))==(int)length(text));
    CHECK(checks==2 && parses==1 && prepares==1 && commits==1 && aborts==0 && next.security.sid==2);return 0;
}
int test_valid_current_retains_credential_oom_error(void) {
    char text[80];copy(text,"u:r:app:s0");reset();oom=true;
    CHECK(selinux_setprocattr("current",text,length(text))==-ENOMEM);
    CHECK(checks==1 && parses==1 && prepares==1 && commits==0);return 0;
}
int test_setxattr_non_selinux_skips_relabel_and_parser(void) {
    char text[16];copy(text,"value");reset();
    CHECK(selinux_inode_setxattr(NULL,&mock_dentry,"user.test",text,length(text),0)==0);
    CHECK(setattr_checks==1 && relabelfrom_checks==0 && parses==0 && relabelto_checks==0);return 0;
}
int test_setxattr_relabelfrom_denied_before_parser(void) {
    char text[32];copy(text,"u:r:ksu:s0");reset();relabelfrom_error=-EACCES;
    CHECK(selinux_inode_setxattr(NULL,&mock_dentry,XATTR_NAME_SELINUX,text,length(text)+1,0)==-EACCES);
    CHECK(relabelfrom_checks==1 && parses==0 && relabelto_checks==0);return 0;
}
int test_setxattr_hidden_or_invalid_context_returns_einval_before_relabelto(void) {
    const char *values[]={"u:r:ksu:s0","u:r:__duck_socket_absent__:s0","duck-invalid-context"};
    for(unsigned i=0;i<3;i++){char text[64];copy(text,values[i]);reset();relabelto_error=-EACCES;
      CHECK(selinux_inode_setxattr(NULL,&mock_dentry,XATTR_NAME_SELINUX,text,length(text)+1,0)==-EINVAL);
      CHECK(relabelfrom_checks==1 && parses==1 && relabelto_checks==0 && validate_checks==0 && associate_checks==0);}return 0;
}
int test_setxattr_stock_context_reaches_relabelto_eacces(void) {
    char text[32];copy(text,"u:r:app:s0");reset();relabelto_error=-EACCES;
    CHECK(selinux_inode_setxattr(NULL,&mock_dentry,XATTR_NAME_SELINUX,text,length(text)+1,0)==-EACCES);
    CHECK(relabelfrom_checks==1 && parses==1 && relabelto_checks==1 && validate_checks==0 && associate_checks==0);return 0;
}
int test_setxattr_allowed_stock_context_runs_validate_and_associate(void) {
    char text[32];copy(text,"u:r:app:s0");reset();
    CHECK(selinux_inode_setxattr(NULL,&mock_dentry,XATTR_NAME_SELINUX,text,length(text)+1,0)==0);
    CHECK(relabelfrom_checks==1 && parses==1 && relabelto_checks==1 && validate_checks==1 && associate_checks==1);return 0;
}
