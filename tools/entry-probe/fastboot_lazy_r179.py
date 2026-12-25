"""Keep the reboot receiver out of the early kernel startup registry."""
from collections import Counter
from functools import partial
from hashlib import sha256
from pathlib import Path
import runpy
import struct
import subprocess
import sys

import fastboot_cdc_r178 as previous


STAGE = 'r179-fastboot-late-locks'
MARKERS = tuple(marker.replace(b'r178\0', b'r179\0').replace(b'SMUI178', b'SMUI179')
                for marker in previous.MARKERS)
parent = previous.parent
fairplay = parent.parent.parent.fairplay


def startup_records(path):
    parse = runpy.run_path(str(Path(__file__).with_name('prepare_r31.py')))['startup_section']
    _, data = parse(path.read_bytes())
    symbols = {}
    for line in subprocess.check_output(['/usr/bin/llvm-nm', path], text=True).splitlines():
        fields = line.split()
        if len(fields) == 3:
            symbols[int(fields[0], 16)] = fields[-1]
    return Counter((phase, rank, symbols.get(call), symbols.get(arg))
                   for phase, rank, call, arg in struct.iter_unpack('<IIQQ', data))


def verify(active, work, native, kernel):
    from verify_r133 import V, P, read

    previous.verify(active, work, native, kernel)
    baseline = work / 'r177-startup-native'
    variant = work / 'r178-startup-native'
    for stage, target in ((parent.STAGE, baseline), (previous.STAGE, variant)):
        V['native_file'](read(active.parent / stage / (stage[:4] + '-delivery.json')), target)
    before, added, current = map(startup_records, (baseline, variant, native))
    assert added - before == Counter({
        (3, 1, '_lck_grp_startup_init', '___startup_lck_grp_spec_kebab_spmi_normal_group'): 1,
        (3, 3, '_lck_mtx_startup_init', '___startup_lck_mtx_spec_kebab_spmi_normal_lock'): 1,
    }) and not before - added
    assert current == before
    sites = V['branch_sites'](native, '_kebab_spmi_bus_init', include_tail=True)
    assert min(sites['_lck_grp_alloc_init']) < min(sites['_lck_mtx_init'])
    P['write_json'](active / 'startup-locks.json', dict(
        kernel_sha256=sha256(kernel).hexdigest(), baseline=sum(before.values()),
        r178=sum(added.values()), r179=sum(current.values()), normalized_registry_matches_r177=True,
        init_after_cdc_preflight=True, r178_negative_control=True))


if __name__ == '__main__':
    from finalize_r152 import finalize

    steps = dict(
        build=partial(parent.build_restore, STAGE,
                      partial(previous.configure, stage=STAGE, defer_locks=True),
                      previous.launch_source, parent.cga.exit_source,
                      restore_transform=parent.repair.restore_source, provider_transform=parent.quiet.provider_source),
        package=partial(parent.build_image, STAGE, previous.STAGE, previous.STAGE, MARKERS, __file__,
                        additional_executables=fairplay.EXECUTABLES, expected_executables=17,
                        output_date=fairplay.DATE),
        efi=partial(fairplay.parent.migration.efi, STAGE),
        verify=partial(parent.watchdog.verify, stage=STAGE, parent_stage=previous.STAGE, markers=MARKERS,
                       additional_verify=verify),
        finish=partial(finalize, STAGE, parent.parent.STAGE, (parent.STAGE, previous.STAGE, STAGE),
                       output_date=fairplay.DATE),
    )
    step, = sys.argv[1:]
    steps[step]()
