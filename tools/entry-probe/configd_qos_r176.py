"""Test a bounded scheduler change for stock configd's CGA startup."""
from functools import partial
from hashlib import sha256
from pathlib import Path
import sys

from compile_r134 import once
import fairplay_abi_r175 as parent
from configd_sched_r172 import build_restore, build_image, cga, quiet, repair, watchdog


STAGE = 'r176-configd-qos'
SOURCE = Path(__file__).with_name('IN2020CgaStartupQos.inc')
MARKERS = tuple(marker.replace(b'SMUI175', b'SMUI176').replace(b'r175\0', b'r176\0')
                for marker in parent.MARKERS) + (b'SMQOS176 BEGIN', b'SMQOS176 RELEASE', b'SMQOS176 SKIP')


def net_source(original):
    source = cga.net_source(original)
    anchor = 'void in2020_cga_event(const char *, int, int);'
    source = once(source, anchor, SOURCE.read_text() + '\n' + anchor)
    source = once(source, '    in2020_cga_event("OPMODE", status, req->newptr != USER_ADDR_NULL);',
                  '''    in2020_cga_event("OPMODE", status, req->newptr != USER_ADDR_NULL);
    if (!status && req->newptr == USER_ADDR_NULL) in2020_cga_qos_begin();''')
    return once(source, '    in2020_cga_event("PARAM_END", status, writing);',
                '''    in2020_cga_event("PARAM_END", status, writing);
    if (!status && writing) in2020_cga_qos_complete();''')


def bsd_source(source):
    anchor = 'void\nin2020_migration_arm(void)\n{'
    return once(source, anchor, 'extern void in2020_cga_qos_arm(void);\n' + anchor +
                '\n    in2020_cga_qos_arm();')


def configure(scope):
    parent.configure(scope, stage=STAGE, bsd_transform=bsd_source, net_transform=net_source)


def verify(active, work, native, kernel):
    from verify_r133 import BASE, P, V

    parent.verify(active, work, native, kernel)
    data = native.read_bytes()
    calls = {
        '_in2020_migration_arm': ('_in2020_cga_qos_arm',),
        '_in2020_cga_opmode': ('_sysctl_handle_int', '_in2020_cga_qos_begin'),
        '_in2020_cga_qos_begin': ('_proc_getexecutableuuid', '_proc_thread_qos_add_override',
                                '_thread_reference', '_thread_call_enter_delayed'),
        '_sysctl_cga_parameters': ('_in2020_original_parameters', '_in2020_cga_qos_complete'),
        '_in2020_cga_qos_complete': ('_thread_call_enter',),
        '_in2020_cga_qos_release': ('_proc_thread_qos_remove_override', '_thread_deallocate'),
    }

    for entry, ordered in calls.items():
        sites = V['branch_sites'](native, entry, include_tail=True)
        locations = [min(sites[target]) for target in ordered]
        assert locations == sorted(locations), (entry, sites)
        for location in locations:
            assert BASE['at'](kernel, location, 4) == BASE['at'](data, location, 4)
    P['write_json'](active / 'configd-qos.json', dict(
        kernel_sha256=sha256(kernel).hexdigest(), source_sha256=sha256(SOURCE.read_bytes()).hexdigest(),
        callsites_verified=list(calls), initial_instances=3, timeout_seconds=45,
        configd_uuid='93cbff7fbf73347f9509d10187706d97', runtime_qualified=False,
    ))


if __name__ == '__main__':
    from finalize_r152 import finalize

    fairplay = parent.fairplay
    steps = dict(
        build=partial(build_restore, STAGE, configure, repair.launch_source, cga.exit_source,
                      restore_transform=repair.restore_source, provider_transform=quiet.provider_source),
        package=partial(build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS, __file__,
                        additional_executables=fairplay.EXECUTABLES, expected_executables=17,
                        output_date=fairplay.DATE),
        efi=partial(fairplay.parent.migration.efi, STAGE),
        verify=partial(watchdog.verify, stage=STAGE, parent_stage=parent.STAGE, markers=MARKERS,
                       additional_verify=verify),
        finish=partial(finalize, STAGE, fairplay.R172, (fairplay.parent.STAGE, parent.STAGE, STAGE),
                       output_date=fairplay.DATE),
    )
    step, = sys.argv[1:]
    steps[step]()
