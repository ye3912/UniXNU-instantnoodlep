"""Expose GF's normal fastboot reset over the existing IN2020 CDC endpoint."""
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
import sys

from compile_r134 import once
import configd_checkin_r177 as parent


HERE = Path(__file__).resolve().parent
REFERENCE = HERE.parents[2] / 'desktop-r39/reference/gf'
STAMP = REFERENCE / 'scripts/standardization-run-20261029'
STAGE = 'r178-fastboot-cdc'
MARKERS = tuple(marker.replace(b'r177\0', b'r178\0').replace(b'SMUI177', b'SMUI178')
                for marker in parent.MARKERS) + (
    b'IN2020 REBOOT: resetting target=fastboot disks=sync-complete', b'reboot.fastboot\0',
)
SOURCES = {
    'kebab_reboot.c': 'e71ef8f807f0548d5f187f9ff46c9463a48e51c2f23b1871e06cafd4e6172233',
    'kebab_reboot.h': '6978944baa91d19a929981185358e25cb2b776fda4b3deb15e8738111e0ecf79',
    'kebab_spmi_bus.c': '894e369abb971ff9205ac17fb054c0a82c5f4eec465e52ab1917d94da91b5c8a',
    'kebab_spmi_pon.c': '31e2cd676043c8c1fff2debb457c165dbc924b2cab5fcba19f336a7b977f47a6',
    'kebab_spmi_bus.h': '20d6757407d72aa99dd8c5493a559f28eee14a0a1b750f79e47f8151a907ec27',
    'kebab_spmi_bus_private.h': '7505e9b2d3439b9980a204b1d6c43b4b6da91564ab083d86fea9eb810b1edf2d',
    'kebab_spmi_clients.h': '6fccabb9fde9c7a114e2f88726b6e0706f6eb854a84485be1f09f723da84065f',
    'kebab_pmic_regs.h': 'ab625d41e6d8930ba5a3d8a2b80b495247b9c08e65ad4c1b26cb7059a0ef4395',
}


def smc_source():
    patch = (REFERENCE / 'patches/xnu-8796-kebab/0106-kebab-fastboot-diagnosis.patch').read_text()
    start = patch.index('+extern "C" uint64_t\n+kebab_psci_call(')
    stop = patch.index('\n+/* PSCI_VERSION:', start)
    code = '\n'.join(line.removeprefix('+') for line in patch[start:stop].splitlines())
    return once(code, 'extern "C" uint64_t', 'static uint64_t') + '''
static uint32_t kebab_psci_version(void) { return (uint32_t)kebab_psci_call(0x84000000u, 0, 0); }
static uint32_t kebab_psci_features(uint32_t feature) { return (uint32_t)kebab_psci_call(0x8400000au, feature, 0); }
static uint64_t kebab_psci_system_reset2(uint32_t type, uint32_t cookie)
{
    return kebab_psci_call(0xc4000012u, type, cookie);
}
'''


def reset_source(source, adapter_transform=None):
    first = 'extern uint64_t kebab_psci_call(uint64_t function, uint64_t arg1, uint64_t arg2);'
    last = 'extern uint64_t kebab_psci_system_reset2(uint32_t reset_type, uint32_t cookie);'
    source = once(source, source[source.index(first):source.index(last) + len(last)], smc_source())
    begin = source.index('\tkr.restart_armed = true;')
    end = source.index('\n}', begin)
    source = once(source, source[begin:end], '''    if (panic_active()) return -1;
    printf("IN2020 REBOOT: resetting target=fastboot disks=sync-complete\\n");
    if (!qcom_usb_debug_wait_drained(2000)) return -1;
    __asm__ volatile("dsb sy" ::: "memory");
    rc = (int32_t)kebab_psci_call(KEBAB_PSCI_SYSTEM_RESET, 0, 0);
    printf("IN2020 REBOOT: reset returned %d\\n", rc);
    return rc;''')
    source = once(source, 'extern void kebab_usb_log_flush(void);',
                  'extern int qcom_usb_debug_wait_drained(unsigned int);')
    source = once(source, '\tkebab_usb_log_flush();', '\tif (!qcom_usb_debug_wait_drained(2000)) return -1;')
    adapter = (HERE / 'IN2020FastbootCdc.inc').read_text()
    if adapter_transform is not None:
        adapter = adapter_transform(adapter)
    return source + '\n' + adapter


def pon_source(source, revision):
    source = once(source, '\tuint32_t enabled = 0, verbose = 0;',
                  '\tchar build_tag[16] = {};\n\tuint32_t verbose = 0;')
    source = once(source, '''\t\tpon.write_gate = PE_parse_boot_argn("kebab_pon_write", &enabled,
\t\t    sizeof(enabled)) && enabled != 0;''', '''\t\tpon.write_gate = PE_parse_boot_arg_str("build-tag", build_tag, sizeof(build_tag)) &&
\t\t    !strcmp(build_tag, "r178");'''.replace('"r178"', f'"{revision}"'))
    return once(source, 'enabled, pon.write_gate ?', 'pon.write_gate, pon.write_gate ?')


def late_spmi_locks(source):
    source = once(source, '''static LCK_GRP_DECLARE(kebab_spmi_normal_group, "kebab_spmi_normal");
static LCK_MTX_DECLARE(kebab_spmi_normal_lock, &kebab_spmi_normal_group);''',
                  'static lck_mtx_t kebab_spmi_normal_lock;')
    return once(source, '\tspmi.mapped = true;', '''    lck_grp_t *group = lck_grp_alloc_init("kebab_spmi_normal", LCK_GRP_ATTR_NULL);
    if (!group) return false;
    lck_mtx_init(&kebab_spmi_normal_lock, group, LCK_ATTR_NULL);
    spmi.mapped = true;''')


def compile_fastboot(scope, *, revision, defer_locks, adapter_transform=None):
    directory = scope['w'] / 'fastboot-cdc'
    directory.mkdir()
    generated = []
    for name, expected in SOURCES.items():
        origin = 'reboot-layer' if name.startswith('kebab_reboot') else 'a1c'
        raw = (STAMP / origin / 'after/bsd/dev' / name).read_bytes().replace(b'\r\n', b'\n')
        assert sha256(raw).hexdigest() == expected, name
        code = raw.decode()
        if name.endswith('.c'):
            code = once(code, '#if defined(KEBAB)', '#if defined(IN2020_BOARD)')
        if name == 'kebab_reboot.c':
            code = reset_source(code, adapter_transform)
        if name == 'kebab_spmi_pon.c':
            code = pon_source(code, revision)
        if name == 'kebab_spmi_bus.c' and defer_locks:
            code = late_spmi_locks(code)
        candidate = directory / name
        candidate.write_text(code)
        if name.endswith('.c'):
            generated.append(candidate)
    record = scope['OBJ'] / 'bsd/DEVELOPMENT/kern_exec.o.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    for candidate in generated:
        obj = candidate.with_suffix('.o')
        scope['run']('compile-r178-' + candidate.stem, flags + ['-c', candidate, '-o', obj], cwd)
        scope['inputs'].append(obj)
    scope['new'](scope['E'] / 'fastboot-source.json', dict(gf_sources=SOURCES,
        generated_sources={p.name: sha256(p.read_bytes()).hexdigest() for p in generated},
        readonly_preflight=True, sync_writable_mounts=True, panic_recovery=False,
        spmi_locks_initialized_at_preflight=defer_locks))


def configure(scope, *, stage=STAGE, defer_locks=False, bsd_transform=parent.bsd_source,
              mach_transform=None, adapter_transform=None):
    parent.parent.parent.configure(scope, stage=stage, bsd_transform=bsd_transform,
                                   mach_transform=mach_transform, net_transform=parent.net_source,
                                   ipc_transform=parent.ipc_source)
    build_aes = scope['build_20h392_aes']

    def build_additions(config):
        build_aes(config)
        compile_fastboot(config, revision=stage.split('-', 1)[0], defer_locks=defer_locks,
                         adapter_transform=adapter_transform)

    scope['build_20h392_aes'] = build_additions


def launch_source(source):
    source = parent.repair.launch_source(source)
    anchor = '    if (nonce_status) in2020_first_exec_stop(nonce_status);'
    return once(source, anchor, anchor + '\n    extern void in2020_fastboot_start(void);\n    in2020_fastboot_start();')


def verify(active, work, native, kernel, *, late_calls=1):
    from verify_r133 import BASE, V, P

    parent.verify(active, work, native, kernel, late_calls=late_calls)
    source = native.read_bytes()
    paths = {
        '_in2020_launch_after_restore': ('_in2020_nonce_restore', '_in2020_fastboot_start'),
        '_in2020_fastboot_start': ('_kernel_thread_start',),
        '_fastboot_cdc_worker': ('_in2020_nonce_cdc_read', '_vfs_iterate', '_kebab_reboot_fastboot'),
        '_kebab_reboot_fastboot': ('_kebab_spmi_pon_reason_write_normal', '_kebab_reboot_plain'),
        '_kebab_reboot_plain': ('_qcom_usb_debug_wait_drained',),
    }
    for caller, callees in paths.items():
        sites = V['branch_sites'](native, caller, include_tail=True)
        for callee in callees:
            assert all(BASE['at'](source, addr, 4) == BASE['at'](kernel, addr, 4) for addr in sites[callee])
    P['write_json'](active / 'fastboot-callsite.json', dict(
        verified=list(paths), sha256=sha256(kernel).hexdigest(), runtime_qualified=False))


if __name__ == '__main__':
    from finalize_r152 import finalize

    fairplay = parent.parent.parent.fairplay
    steps = dict(
        build=partial(parent.build_restore, STAGE, configure, launch_source, parent.cga.exit_source,
                      restore_transform=parent.repair.restore_source, provider_transform=parent.quiet.provider_source),
        package=partial(parent.build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS, __file__,
                        additional_executables=fairplay.EXECUTABLES, expected_executables=17,
                        output_date=fairplay.DATE),
        efi=partial(fairplay.parent.migration.efi, STAGE),
        verify=partial(parent.watchdog.verify, stage=STAGE, parent_stage=parent.STAGE, markers=MARKERS,
                       additional_verify=verify),
        finish=partial(finalize, STAGE, parent.parent.parent.STAGE, (parent.parent.STAGE, parent.STAGE, STAGE),
                       output_date=fairplay.DATE),
    )
    step, = sys.argv[1:]
    steps[step]()
