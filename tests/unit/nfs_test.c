#include <test.h>

#include <cf3.defs.h>
#include <cf3.extern.h>
#include <eval_context.h>
#include <item_lib.h>
#include <nfs.h>
#include <pipes.h>
#include <policy.h>
#include <rlist.h>
#include <timeout.h>

#include <errno.h>
#include <unistd.h>

/* Test-TU interposition for SetTimeOut() and cf_popen() inside cf-agent/nfs.c
 * to verify ReconcileMountOptions() retires B18 TIMEOUT_ARMED/TIMEOUT_PENDING
 * via ClearTimeOut() before LiveMountConverged(), with zero production seams. */
static bool reconcile_timeout_test_active = false;
static bool reconcile_popen_start_clock = false;
static int reconcile_settimeout_calls = 0;
static int reconcile_popen_calls = 0;
static bool observed_armed_before_live_check = true;
static unsigned int observed_alarm_before_live_check = 99;

static void test_SetTimeOut(int timeout)
{
    if (reconcile_timeout_test_active)
    {
        reconcile_settimeout_calls++;
        if (reconcile_settimeout_calls == 2)
        {
            /* LiveMountConverged() -> LoadMountInfo() immediately follows
             * ReconcileMountOptions()'s ClearTimeOut(). Both TIMEOUT_ARMED
             * and TIMEOUT_PENDING must already be cleared. */
            observed_armed_before_live_check = TimeOutIsArmed();
            StartTimeOutClock();
            observed_alarm_before_live_check = alarm(0);
        }
    }
    SetTimeOut(timeout);
}

static FILE *test_cf_popen(const char *command, const char *type,
                           bool capture_stderr)
{
    if (reconcile_timeout_test_active)
    {
        reconcile_popen_calls++;
        if ((reconcile_popen_calls == 1) && reconcile_popen_start_clock)
        {
            StartTimeOutClock();
        }
        errno = ENOMEM;
        return NULL;
    }
    return cf_popen(command, type, capture_stderr);
}

#define SetTimeOut test_SetTimeOut
#define cf_popen test_cf_popen
#include <nfs.c>
#undef SetTimeOut
#undef cf_popen

static void test_MatchFSInFstab(void)
{
    AppendItem(&FSTABLIST, "fileserver1:/vol/vol10      /mnt/fileserver1/vol10     nfs     rw,intr,tcp,fg,rdirplus,noatime,_netdev", NULL);
    AppendItem(&FSTABLIST, "fileserver1:/vol/vol11      /mnt/fileserver1/vol11     nfs     rw,intr,tcp,fg,rdirplus,noatime,_netdev", NULL);
    AppendItem(&FSTABLIST, "#fileserver1:/vol/vol12     /mnt/fileserver1/vol12     nfs     rw,intr,tcp,fg,rdirplus,noatime,_netdev", NULL);
    AppendItem(&FSTABLIST, "UUID=4a147232-42f7-4e56-aa9e-744b09bce719 /               ext4    errors=remount-ro 0       1", NULL);
    AppendItem(&FSTABLIST, "UUID=b2cf5462-a10f-4d7d-b356-ecec5aea2103 none            swap    sw              0       0", NULL);
    AppendItem(&FSTABLIST, "none                     /proc/sys/fs/binfmt_misc             binfmt_misc defaults 0 0", NULL);
    AppendItem(&FSTABLIST, "fileserver2:/vol/vol10 	 /mnt/fileserver2/vol10 	 nfs 	 rw,intr,tcp,fg,noatime", NULL);
    AppendItem(&FSTABLIST, "fileserver2:/vol/vol11 	 /mnt/fileserver2/vol11 	 nfs 	 rw,intr,tcp,fg,noatime", NULL);
    AppendItem(&FSTABLIST, "#fileserver2:/vol/vol12 	 /mnt/fileserver2/vol12 	 nfs 	 rw,intr,tcp,fg,noatime", NULL);
    AppendItem(&FSTABLIST, "fileserver3:/vol/vol10 	 /mnt/fileserver3/vol10 	 nfs 	 rw,intr,tcp,fg #,noatime", NULL);
    AppendItem(&FSTABLIST, "fileserver3:/vol/vol11 	 /mnt/fileserver3/vol11 	 nfs 	 rw,intr,tcp,fg ,noatime # do we want noatime?", NULL);

    assert_true(MatchFSInFstab("/mnt/fileserver1/vol10"));
    assert_true(MatchFSInFstab("/mnt/fileserver1/vol11"));
    assert_false(MatchFSInFstab("/mnt/fileserver1/vol1"));

    assert_true(MatchFSInFstab("/mnt/fileserver2/vol10"));
    assert_true(MatchFSInFstab("/mnt/fileserver2/vol11"));
    assert_false(MatchFSInFstab("/mnt/fileserver2/vol1"));

    assert_false(MatchFSInFstab("/mnt/fileserver1/vol12"));
    assert_false(MatchFSInFstab("/mnt/fileserver2/vol12"));

    assert_true(MatchFSInFstab("/mnt/fileserver3/vol10"));
    assert_true(MatchFSInFstab("/mnt/fileserver3/vol11"));
    assert_false(MatchFSInFstab("/mnt/fileserver3/vol1"));
}

static void test_OptionsSubsetMatches(void)
{
    /* Empty/NULL promise is always satisfied. */
    assert_true(OptionsSubsetMatches(NULL, "rw,noatime"));
    assert_true(OptionsSubsetMatches("", "rw,noatime"));

    /* Subset: all promised present, kernel-added options ignored. */
    assert_true(OptionsSubsetMatches("rw,noatime",
        "rw,noatime,vers=4.2,rsize=524288,wsize=524288,hard,proto=tcp,addr=10.0.0.1"));

    /* Order-insensitive. */
    assert_true(OptionsSubsetMatches("noatime,rw", "rw,noatime,vers=4.2"));

    /* A promised option that is simply absent -> mismatch. */
    assert_false(OptionsSubsetMatches("rw,noatime,acl", "rw,noatime,vers=4.2"));

    /* Inverse pairs contradict. */
    assert_false(OptionsSubsetMatches("noatime", "rw,relatime,vers=4.2"));
    assert_false(OptionsSubsetMatches("ro", "rw,relatime"));
    assert_false(OptionsSubsetMatches("rw", "ro,relatime"));
    assert_false(OptionsSubsetMatches("hard", "rw,soft"));
    assert_false(OptionsSubsetMatches("sync", "rw,async"));

    /* Generic "no<opt>" vs "<opt>" contradiction. */
    assert_false(OptionsSubsetMatches("nodev", "rw,dev"));
    assert_false(OptionsSubsetMatches("atime", "rw,noatime"));

    /* Protocol aliases, both directions. */
    assert_true(OptionsSubsetMatches("tcp", "rw,proto=tcp,vers=4.2"));
    assert_true(OptionsSubsetMatches("proto=tcp", "rw,tcp"));
    assert_true(OptionsSubsetMatches("udp", "rw,proto=udp"));

    /* "defaults" is never echoed by the kernel; it holds iff none of the
     * negatives that would violate it (ro/nosuid/nodev/noexec/sync) are
     * present.  atime/relatime and kernel-added options are irrelevant to it. */
    assert_true(OptionsSubsetMatches("defaults", "rw,relatime,vers=4.2,hard"));
    assert_true(OptionsSubsetMatches("defaults,noatime", "rw,noatime,vers=4.2"));
    assert_true(OptionsSubsetMatches("defaults", "rw,noatime,relatime,vers=4.2"));
    assert_false(OptionsSubsetMatches("defaults", "ro,relatime,vers=4.2"));
    assert_false(OptionsSubsetMatches("defaults", "rw,nosuid,vers=4.2"));
    assert_false(OptionsSubsetMatches("defaults", "rw,noexec"));
    assert_false(OptionsSubsetMatches("defaults", "rw,sync"));

    /* Last wins: a later option overrides an earlier conflicting one, exactly
     * as `mount -o` applies the list (defaults,ro is read-only; ro,rw is rw). */
    assert_true(OptionsSubsetMatches("defaults,ro", "ro,relatime,vers=4.2"));    /* ro overrides defaults' rw */
    assert_false(OptionsSubsetMatches("defaults,ro", "rw,relatime,vers=4.2"));   /* wants ro, mount is rw */
    assert_true(OptionsSubsetMatches("ro,rw", "rw,relatime"));                   /* rw wins */
    assert_false(OptionsSubsetMatches("ro,rw", "ro,relatime"));                  /* wants rw, mount is ro */
    assert_true(OptionsSubsetMatches("rw,ro", "ro,relatime"));                   /* ro wins */
    assert_true(OptionsSubsetMatches("defaults,nosuid", "rw,nosuid,vers=4.2"));  /* nosuid overrides defaults' suid */
}

static void test_OptionStringExpandDefaults(void)
{
    char *s;

    /* "defaults" expands to its checkable positives so an in-place remount
     * restores a mount that drifted to ro/nosuid/etc (util-linux does not honor
     * the options implied by "defaults" on a remount). */
    s = OptionStringExpandDefaults("defaults");
    assert_true(StringEqual(s, "rw,suid,dev,exec,async"));
    free(s);
    s = OptionStringExpandDefaults("defaults,noatime");
    assert_true(StringEqual(s, "rw,suid,dev,exec,async,noatime"));
    free(s);
    /* Everything else is passed through unchanged and order-preserved. */
    s = OptionStringExpandDefaults("rw,noatime");
    assert_true(StringEqual(s, "rw,noatime"));
    free(s);
    s = OptionStringExpandDefaults("ro");
    assert_true(StringEqual(s, "ro"));
    free(s);
    assert_true(OptionStringExpandDefaults("") == NULL);
    assert_true(OptionStringExpandDefaults(NULL) == NULL);
}

static void test_MountOptionsFromLine(void)
{
    char *s;

    /* The closing parenthesis must not survive on the last option: it would
     * never compare equal to the promised one, so a correctly mounted
     * filesystem would be reported as drifted (and, with remount enabled,
     * remounted on every run without ever converging). */
    s = MountOptionsFromLine("srv:/vol on /mnt/x type nfs (rw,noatime)");
    assert_true(StringEqual(s, "rw,noatime"));
    free(s);
    s = MountOptionsFromLine("/dev/sda1 on /boot type ext4 (ro,nosuid)");
    assert_true(StringEqual(s, "ro,nosuid"));
    free(s);

    /* A long NFS line keeps its last (kernel-negotiated) option intact. */
    s = MountOptionsFromLine(
        "10.0.0.1:/export on /mnt/data type nfs4 (rw,relatime,vers=4.2,hard,addr=10.0.0.1)");
    assert_true(StringEqual(s, "rw,relatime,vers=4.2,hard,addr=10.0.0.1"));
    free(s);

    /* Whitespace in the parentheses is not part of an option. The leading case
     * also catches an interior pointer being returned: the free() then aborts. */
    s = MountOptionsFromLine("srv:/vol on /mnt/x type nfs (rw,noatime \t)");
    assert_true(StringEqual(s, "rw,noatime"));
    free(s);
    s = MountOptionsFromLine("srv:/vol on /mnt/x type nfs ( \trw,noatime )");
    assert_true(StringEqual(s, "rw,noatime"));
    free(s);

    /* Only whitespace between the parentheses: empty, not NULL. */
    s = MountOptionsFromLine("srv:/vol on /mnt/x type nfs (  )");
    assert_true(StringEqual(s, ""));
    free(s);

    /* Nothing to extract: no parentheses, and an unterminated one. */
    assert_true(MountOptionsFromLine("srv:/vol on /mnt/x type nfs") == NULL);
    assert_true(MountOptionsFromLine("srv:/vol on /mnt/x type nfs (rw") == NULL);
}

static void test_GetFstabEntryOptions(void)
{
    /* Own entries, so this does not depend on another test having run. */
    AppendItem(&FSTABLIST, "srv:/vol/a\t/mnt/opts/tabs\tnfs\trw,intr,noatime\t0 0", NULL);
    AppendItem(&FSTABLIST, "UUID=1234 /mnt/opts/spaces   ext4    errors=remount-ro 0 1", NULL);
    AppendItem(&FSTABLIST, "#srv:/vol/c /mnt/opts/commented nfs rw,noatime 0 0", NULL);
    AppendItem(&FSTABLIST, "srv:/vol/d /mnt/opts/short", NULL);

    /* Field 4 is the options — not the fstype in field 3. Tabs and runs of
     * spaces both separate fields. */
    char *opts = GetFstabEntryOptions("/mnt/opts/tabs");
    assert_true(StringEqual(opts, "rw,intr,noatime"));
    free(opts);
    opts = GetFstabEntryOptions("/mnt/opts/spaces");
    assert_true(StringEqual(opts, "errors=remount-ro"));
    free(opts);

    /* A commented-out entry is not an entry; nor is a truncated one or an
     * unknown mount point. */
    assert_true(GetFstabEntryOptions("/mnt/opts/commented") == NULL);
    assert_true(GetFstabEntryOptions("/mnt/opts/short") == NULL);
    assert_true(GetFstabEntryOptions("/mnt/opts/nosuchmount") == NULL);
}

static void RunReconcileTimeoutCase(const char *method,
                                    bool simulate_postfork_clock,
                                    int expected_popen_calls)
{
    const PlatformContext saved_class = VSYSTEMHARDCLASS;
    const EvalMode saved_eval_mode = EVAL_MODE;

    ClearTimeOut();
    ALARM_PID = -1;
    VSYSTEMHARDCLASS = PLATFORM_CONTEXT_LINUX;
    EVAL_MODE = EVAL_MODE_NORMAL;

    reconcile_timeout_test_active = true;
    reconcile_popen_start_clock = simulate_postfork_clock;
    reconcile_settimeout_calls = 0;
    reconcile_popen_calls = 0;
    observed_armed_before_live_check = true;
    observed_alarm_before_live_check = 99;

    EvalContext *ctx = EvalContextNew();
    Policy *policy = PolicyNew();
    Bundle *bundle = PolicyAppendBundle(policy, "default", "test_nfs",
                                        "agent", NULL, "test.cf",
                                        EVAL_ORDER_UNDEFINED);
    BundleSection *section = BundleAppendSection(bundle, "storage");
    Promise *pp = BundleSectionAppendPromise(
        section, "/mnt/test",
        (Rval) { NULL, RVAL_TYPE_NOPROMISEE }, NULL, NULL);

    Rlist *methods = NULL;
    RlistAppendScalar(&methods, method);
    Rlist *opts = NULL;
    RlistAppendScalar(&opts, "rw");

    Attributes a;
    memset(&a, 0, sizeof(a));
    a.transaction.action = cfa_fix;
    a.mount.mount_type = "nfs";
    a.mount.mount_server = "srv";
    a.mount.mount_source = "/export";
    a.mount.mount_options = opts;
    a.mount.remount_methods = methods;
    a.mount.remount_timeout = 5;

    PromiseResult res = ReconcileMountOptions(ctx, "/mnt/test", &a, pp);

    /* Clean up the timer armed by LoadMountInfo() before its stubbed
     * cf_popen() early-return (known limit outside B15). */
    reconcile_timeout_test_active = false;
    ClearTimeOut();
    VSYSTEMHARDCLASS = saved_class;
    EVAL_MODE = saved_eval_mode;

    assert_int_equal(res, PROMISE_RESULT_FAIL);
    assert_int_equal(reconcile_settimeout_calls, 2);
    assert_int_equal(reconcile_popen_calls, expected_popen_calls);
    assert_false(observed_armed_before_live_check);
    assert_int_equal((int) observed_alarm_before_live_check, 0);

    RlistDestroy(methods);
    RlistDestroy(opts);
    PolicyDestroy(policy);
    EvalContextDestroy(ctx);
}

static void test_ReconcileMountOptions_clears_timeout_remount_prefork_fail(void)
{
    RunReconcileTimeoutCase("remount", false, 2);
}

static void test_ReconcileMountOptions_clears_timeout_remount_postfork_fail(void)
{
    RunReconcileTimeoutCase("remount", true, 2);
}

static void test_ReconcileMountOptions_clears_timeout_unmount_mount_fail(void)
{
    RunReconcileTimeoutCase("unmount_mount", false, 3);
}

static void test_GetHostAndSource(void)
{
    char host[256], source[1024];

    GetHostAndSource("//server/share/dir", host, sizeof(host),
                     source, sizeof(source));
    assert_true(StringEqual(host, "//server"));
    assert_true(StringEqual(source, "/share/dir"));

    GetHostAndSource("panfs://server/volume", host, sizeof(host),
                     source, sizeof(source));
    assert_true(StringEqual(host, "panfs://server"));
    assert_true(StringEqual(source, "/volume"));

    GetHostAndSource("server:/export", host, sizeof(host),
                     source, sizeof(source));
    assert_true(StringEqual(host, "server"));
    assert_true(StringEqual(source, "/export"));

    /* The first field of a mount(8) line is whatever the filesystem was
     * mounted from (e.g. a FUSE fsname), so it may lack the separators... */
    GetHostAndSource("//server", host, sizeof(host), source, sizeof(source));
    assert_true(StringEqual(host, "//server"));
    assert_true(StringEqual(source, ""));

    GetHostAndSource("tmpfs", host, sizeof(host), source, sizeof(source));
    assert_true(StringEqual(host, "tmpfs"));
    assert_true(StringEqual(source, ""));

    /* ...or be longer than host and source. */
    char buf[CF_BUFSIZE];

    memset(buf, 'h', sizeof(buf));
    memcpy(buf, "//", 2);
    memcpy(buf + 2 + sizeof(host), "/share", sizeof("/share"));
    GetHostAndSource(buf, host, sizeof(host), source, sizeof(source));
    assert_true(StringEqual(host, ""));
    assert_true(StringEqual(source, ""));

    memset(buf, 'd', sizeof(buf));
    memcpy(buf, "//server/share/", 15);
    buf[sizeof(buf) - 1] = '\0';
    GetHostAndSource(buf, host, sizeof(host), source, sizeof(source));
    assert_true(StringEqual(host, ""));
    assert_true(StringEqual(source, ""));
}

int main()
{
    PRINT_TEST_BANNER();
    const UnitTest tests[] = {
        unit_test(test_MatchFSInFstab),
        unit_test(test_OptionsSubsetMatches),
        unit_test(test_OptionStringExpandDefaults),
        unit_test(test_MountOptionsFromLine),
        unit_test(test_GetFstabEntryOptions),
        unit_test(test_ReconcileMountOptions_clears_timeout_remount_prefork_fail),
        unit_test(test_ReconcileMountOptions_clears_timeout_remount_postfork_fail),
        unit_test(test_ReconcileMountOptions_clears_timeout_unmount_mount_fail),
        unit_test(test_GetHostAndSource),
    };

    return run_tests(tests);
}


