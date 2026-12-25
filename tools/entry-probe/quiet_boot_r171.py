"""Reduce repeated AKS success logging while retaining original watchdog checks."""
from functools import partial
import sys

from compile_r134 import once
import configd_watchdog_r170 as parent
import installer_ipc_r169 as ipc
import installer_late_r168 as repair
import cga_progress_r166 as cga
import migration_r157 as migration
from nonce_r155 import build as build_restore
from package_r132 import package as build_image

STAGE = 'r171-quiet-boot'
DATE = parent.DATE
MARKERS = tuple(marker.replace(b'SMUI170', b'SMUI171').replace(b'r170\0', b'r171\0')
                for marker in parent.MARKERS) + (b'SMAKS171 status queries',)


def provider_source(source):
    original = migration.between(source, ' IOLog("KEBAB AKS STATE:',
                                 '\n return kIOReturnSuccess;')
    source = once(source, original, ''' static unsigned state_logged;
 if (!__atomic_exchange_n(&state_logged, 1u, __ATOMIC_RELAXED))
  ''' + original.lstrip())
    start = ' /* Status observations only; no secret, key, blob, or verification input. */'
    source = once(source, start, start + '''
 const bool status_only = selector == 0 || selector == 7 || selector == 17;
 static unsigned status_log_mask;
 const unsigned bit = status_only && result == kIOReturnSuccess ? (1u << selector) : 0;
 const unsigned old_mask = bit ? __atomic_fetch_or(&status_log_mask, bit, __ATOMIC_RELAXED) : 0;
 const bool log_call = !bit || !(old_mask & bit);
 if (bit && old_mask == 0) IOLog("SMAKS171 status queries log first success per selector\\n");
'''.rstrip())
    source = once(source, ' if(selector==7 && result==kIOReturnSuccess',
                  ' if(log_call && selector==7 && result==kIOReturnSuccess')
    source = once(source, ' if(selector==17||selector==35)IOLog',
                  ' if(log_call && (selector==17||selector==35))IOLog')
    for label in ('KEBAB AKS UC: selector=%u', 'SMAKS134 CALL', 'KEBAB AKS ACCESS:'):
        source = once(source, f' IOLog("{label}', f' if(log_call) IOLog("{label}')
    opens = migration.between(source, '  IOLog("KEBAB AKS UC: %s client opened', '\n  *out=client;')
    return once(source, opens, '''  static unsigned observed_roles;
  const unsigned role = administrative ? 1u : 2u;
  if (!(__atomic_fetch_or(&observed_roles, role, __ATOMIC_RELAXED) & role))
   ''' + opens.lstrip())


def verify():
    from verify_r152 import E, read

    active = E.parent / STAGE
    previous = E.parent / parent.STAGE
    provider = 'build/protected-data-source.json'
    old = read(previous / provider)['units']['provider']
    new = read(active / provider)['units']['provider']
    assert old['input_sha256'] == new['input_sha256']
    assert old['object_sha256'] != new['object_sha256']
    parent.verify(stage=STAGE, parent_stage=parent.STAGE, markers=MARKERS)


def finish():
    from finalize_r152 import finalize
    finalize(STAGE, repair.STAGE, (ipc.STAGE, parent.STAGE, STAGE), output_date=DATE)


if __name__ == '__main__':
    configure = partial(parent.configure, stage=STAGE)
    steps = dict(build=partial(build_restore, STAGE, configure, repair.launch_source,
                               cga.exit_source, restore_transform=repair.restore_source,
                               provider_transform=provider_source),
                 package=partial(build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS,
                                 __file__, expected_executables=17, output_date=DATE),
                 efi=partial(migration.efi, STAGE), verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
