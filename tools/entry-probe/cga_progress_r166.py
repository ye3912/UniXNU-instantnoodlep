"""Observe stock CGA initialization and configd thread CPU time on 20H392."""
from functools import partial
import sys
import tempfile
from pathlib import Path

from compile_r119 import compile_replacement
from compile_r134 import once
import configd_flight_r165 as previous
import installer_library_r164 as installer
import migration_r157 as migration
from nonce_r155 import build as build_restore
from package_r132 import package as build_image

STAGE = 'r166-cga-progress'
DATE = previous.DATE
NET = 'bsd/netinet6/nd6_send.c'
VFS = 'bsd/vfs/vfs_syscalls.c'
EXPECTED = {NET: '714a5cf80ab65160ae0c6c4c83ddeacc77dfb597aa72aabe07bf493f444d02dd',
            VFS: '3bc52382f2356b3d8b32778334b0e03beb73a188efa6d72344044dd5b7dd0b10'}
MARKERS = tuple(m.replace(b'SMUI165', b'SMUI166').replace(b'r165\0', b'r166\0')
                for m in previous.MARKERS) + (b'SMCGA166 %s', b'PARAM_BEGIN', b'PARAM_END',
                                               b'OPEN_KEYS', b'OPEN_PARAMS', b'OPMODE')
DECL = 'extern void in2020_cga_event(const char *, int, int);'


def net_source(source):
    anchor = 'static int nd6_send_opmode = ND6_SEND_OPMODE_CGA_QUIET;'
    source = once(source, anchor, r'''#include <kern/clock.h>
#include <kern/thread.h>
void in2020_cga_event(const char *, int, int);
void __attribute__((noinline))
in2020_cga_event(const char *stage, int status, int writing)
{
    char name[16];
    proc_selfname(name, sizeof(name));
    if (strcmp(name, "configd")) return;
    static unsigned count;
    unsigned event = __atomic_fetch_add(&count, 1, __ATOMIC_RELAXED);
    if (event >= 128) {
        if (event == 128) printf("SMCGA166 LIMIT\n");
        return;
    }
    uint64_t wall_ns, cpu_ns;
    absolutetime_to_nanoseconds(mach_absolute_time(), &wall_ns);
    absolutetime_to_nanoseconds(thread_get_runtime_self(), &cpu_ns);
    printf("SMCGA166 %s pid=%d tid=%llu status=%d write=%d wall_ms=%llu cpu_ms=%llu\n",
        stage, proc_selfpid(), thread_tid(current_thread()), status, writing,
        wall_ns / 1000000ULL, cpu_ns / 1000000ULL);
}

static int
in2020_cga_opmode SYSCTL_HANDLER_ARGS
{
    int status = sysctl_handle_int(oidp, arg1, arg2, req);
    in2020_cga_event("OPMODE", status, req->newptr != USER_ADDR_NULL);
    return status;
}
''' + anchor + '\n#define sysctl_handle_int in2020_cga_opmode')
    source = once(source, '0, "configured SEND operating mode");',
                  '0, "configured SEND operating mode");\n#undef sysctl_handle_int')
    source = once(source, '\nstatic int\nsysctl_cga_parameters SYSCTL_HANDLER_ARGS\n{',
                  '\nstatic int __attribute__((noinline))\nin2020_original_parameters SYSCTL_HANDLER_ARGS\n{')
    return once(source, '/* End of file */', '''static int
sysctl_cga_parameters SYSCTL_HANDLER_ARGS
{
    int writing = req->newptr != USER_ADDR_NULL;
    in2020_cga_event("PARAM_BEGIN", 0, writing);
    int status = in2020_original_parameters(oidp, arg1, arg2, req);
    in2020_cga_event("PARAM_END", status, writing);
    return status;
}

/* End of file */''')


def vfs_source(source):
    anchor = 'static int\nopenat_dprotected_internal('
    code = DECL + '''
static void __attribute__((noinline))
in2020_cga_open(vfs_context_t ctx, user_addr_t path, enum uio_seg seg, int flags, int status)
{
    if (seg != UIO_USERSPACE && seg != UIO_USERSPACE64) return;
    if (strcmp(vfs_context_proc(ctx)->p_comm, "configd")) return;
    char buf[80];
    if (copyinstr(path, buf, sizeof(buf), NULL)) return;
    const char *name = buf;
    if (!strncmp(name, "/private/var/", 13)) name += 8;
    const char *stage = NULL;
    if (!strcmp(name, "/var/db/dhcpclient/CGA.plist")) stage = "OPEN_PARAMS";
    if (!strcmp(name, "/var/db/dhcpclient/CGAKeys.plist")) stage = "OPEN_KEYS";
    if (stage) in2020_cga_event(stage, status, (flags & O_ACCMODE) != O_RDONLY);
}

'''
    source = once(source, anchor, code + anchor)
    for arg in ('class', '-1'):
        hook = '#if defined(KEBAB)\n\tkebab_locationd_open_result(ctx, path, segflg, flags, ' + arg + ','
        source = once(source, hook, '\tin2020_cga_open(ctx, path, segflg, flags, error);\n' + hook)
    return source


def exit_source(source):
    source = previous.exit_source(source)
    anchor = '    if (strcmp(p->p_comm, "configd") == 0) in2020_configd_exit(proc_pid(p));'
    source = once(source, anchor, '    ' + DECL + '''
    if (!strcmp(p->p_comm, "configd")) {
        if (p == current_proc()) in2020_cga_event("EXIT", WTERMSIG(rv), 0);
        in2020_configd_exit(proc_pid(p));
    }''')
    begin = source.index('in2020_runtime_exit_evidence(proc_t')
    before, diagnostic = source[:begin], source[begin:]
    limit = 'if(__atomic_fetch_or(&reported,bit,__ATOMIC_RELAXED)&bit)return;'
    diagnostic = once(diagnostic, limit, '''if (!strcmp(p->p_comm, "configd")) {
      static unsigned configd_exits;
      if (__atomic_fetch_add(&configd_exits, 1, __ATOMIC_RELAXED) >= 3) return;
    } else ''' + limit)
    diagnostic = once(diagnostic, 'if(own){uintptr_t frames[12]', 'if(own){uintptr_t frames[24]')
    diagnostic = once(diagnostic, 'backtrace_user(frames,12,NULL,&info)',
                      'backtrace_user(frames,!strcmp(p->p_comm,"configd")?24:12,NULL,&info)')
    return before + diagnostic


def configure(scope, *, stage=STAGE, vfs_transform=vfs_source, net_transform=net_source):
    previous.configure(scope, stage=stage)
    report = {}
    for path, transform in ((NET, net_transform), (VFS, vfs_transform)):
        raw = (scope['source'] / path).read_bytes()
        assert scope['sha'](raw) == EXPECTED[path]
        output = scope['w'] / Path(path).name
        output.write_text(transform(raw.decode()))
        report[path] = compile_replacement(scope, path, output, [], stage.split('-', 1)[0] + '-' + output.stem)
    scope['new'](scope['E'] / 'cga-progress.json', report)


def verify(*, stage=STAGE, parent=previous.STAGE, markers=MARKERS, additional_verify=None, **image_options):
    from verify_r133 import BASE, V, P
    from verify_r152 import E, read, verify as verify_image
    active = E.parent / stage
    revision = stage.split('-', 1)[0]
    receipt = read(active / f'{revision}-delivery.json')
    with tempfile.TemporaryDirectory(prefix='r166-readback-') as tmp:
        work = Path(tmp)
        native = work / 'native'
        V['native_file'](receipt, native)
        n = native.read_bytes()
        k = BASE['image_files'](receipt, work, 'r166.fat')[1][P['KERNEL']]
        for caller, targets in {
            '_in2020_cga_opmode': ('_sysctl_handle_int', '_in2020_cga_event'),
            '_sysctl_cga_parameters': ('_in2020_cga_event', '_in2020_original_parameters'),
            '_proc_prepareexit': ('_in2020_cga_event', '_in2020_configd_exit'),
        }.items():
            sites = V['branch_sites'](native, caller)
            for target in targets:
                assert sites.get(target), (caller, target, sites)
                assert all(BASE['at'](k, a, 4) == BASE['at'](n, a, 4) for a in sites[target])
            if caller == '_sysctl_cga_parameters':
                first, last = sites['_in2020_cga_event']
                assert first < sites['_in2020_original_parameters'][0] < last
        if additional_verify:
            additional_verify(active, work, native, k)
    verify_image(stage, parent, markers=markers, verify_aes_binding=previous.verify_aes, **image_options)


def finish():
    from finalize_r152 import finalize
    finalize(STAGE, 'r163-dynamic-store-ipc', (installer.STAGE, previous.STAGE, STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=partial(build_restore, STAGE, configure, installer.launch_source, exit_source),
                 package=partial(build_image, STAGE, previous.STAGE, previous.STAGE, MARKERS,
                                 __file__, expected_executables=17, output_date=DATE),
                 efi=partial(migration.efi, STAGE), verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
