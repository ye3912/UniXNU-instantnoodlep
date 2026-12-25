"""Capture installer and migration milestones before the lengthy caller stacks."""
from functools import partial
from hashlib import sha256
import re
import subprocess
import sys

from compile_r134 import once
import configd_sched_r172 as parent
import migration_r157 as migration


STAGE = 'r173-migration-priority'
DATE = parent.DATE
LATE_DELAY_SECONDS = 45
MARKERS = tuple(marker.replace(b'SMUI172', b'SMUI173').replace(b'r172\0', b'r173\0')
                for marker in parent.MARKERS if marker != b'SMIX169 NEXT') + (
    b'SMUI173 CORE_BEGIN', b'SMUI173 CORE_END', b'SMUI173 WAIT_BEGIN', b'SMUI173 WAIT_END',
    b'SMUI173 NEXT delay=45',
)


def bsd_observer(source, *, stage=STAGE):
    source = parent.bsd_observer(source, stage=stage)
    first = '        {"lsd", "LSD-MOBILE", 501},\n'
    last = '\n    };'
    targets = migration.between(source, first, last)
    order = ('INSTALLCOORD', 'INSTALLD', 'LSD-MOBILE', 'MG-HELPER')
    lines = targets.splitlines()
    assert len(lines) == len(order)
    prioritized = [next(line for line in lines if f'"{label}"' in line) for label in order]
    source = once(source, targets, '\n'.join(prioritized))

    old = '''    extern void in2020_installer_library_after_services(void);
    in2020_installer_library_after_services();'''
    core = '''    kebab_installer_directories_report();
    kebab_migration_status_report();'''
    source = once(source, core, '')
    source = once(source, old, '    in2020_migration_core_report(round);')
    anchor = 'static void\nin2020_migration_sample('
    source = once(source, anchor, '''static void __attribute__((noinline))
in2020_migration_core_report(unsigned round)
{
    printf("SMUI173 CORE_BEGIN round=%u\\n", round);
    if (round == 2) {
        extern void in2020_installer_library_after_services(void);
        in2020_installer_library_after_services();
    }
''' + core + '''
    printf("SMUI173 CORE_END round=%u\\n", round);
}

''' + anchor)
    anchor = '''            in2020_launchservices_task_report(snapshot.task, label);
            task_deallocate(snapshot.task);'''
    source = once(source, anchor, '''            printf("SMUI173 WAIT_BEGIN round=%u name=%s\\n", round, label);
''' + anchor + '''
            printf("SMUI173 WAIT_END round=%u name=%s\\n", round, label);''')
    source = once(source, 'clock_interval_to_deadline(20, NSEC_PER_SEC, &next);',
                  f'clock_interval_to_deadline({LATE_DELAY_SECONDS}, NSEC_PER_SEC, &next);')
    source = once(source, 'SMIX169 NEXT delay=20', f'SMUI173 NEXT delay={LATE_DELAY_SECONDS}')
    return source.replace('SMUI173', 'SMUI' + stage.split('-', 1)[0][1:])


def mach_observer(source):
    return parent.mach_observer(source).replace('SMUI172', 'SMUI173')


def configure(scope):
    scope['postprocess_migration_bsd'] = bsd_observer
    scope['postprocess_migration_mach'] = mach_observer
    scope['postprocess_dynamic_store_ipc'] = parent.watchdog.ipc_source
    parent.cga.configure(scope, stage=STAGE, vfs_transform=parent.copyinstr.vfs_source)


def verify_sample_flow(native, core, iterator, report, late):
    disassembly = subprocess.check_output(
        ['llvm-objdump', '--disassemble-symbols=_in2020_migration_sample', str(native)], text=True)
    instructions = {int(address, 16): (mnemonic, operands)
                    for address, mnemonic, operands in re.findall(
                        r'^([0-9a-f]+):[ \t]+[0-9a-f]{8}[ \t]+(\S+)[ \t]*([^\n]*)', disassembly, re.M)}
    start = min(instructions)

    def reachable(blocked=None):
        seen = set()
        pending = [start]
        while pending:
            address = pending.pop()
            if address == blocked or address in seen or address not in instructions:
                continue
            seen.add(address)
            mnemonic, operands = instructions[address]
            if mnemonic == 'b' or mnemonic.startswith(('b.', 'cb', 'tb')):
                target = re.search(r'0x([0-9a-f]+)\s+<', operands)
                assert target, (mnemonic, operands)
                pending.append(int(target[1], 16))
            if mnemonic not in ('b', 'br', 'ret', 'retab'):
                pending.append(address + 4)
        return seen

    assert {core, iterator, report, *late} <= reachable()
    assert not ({iterator, report, *late} & reachable(core))
    assert not ({report, *late} & reachable(iterator))


def verify_order(native, packaged, *, late_calls=1):
    from verify_r133 import BASE, V

    sequence = ('_in2020_migration_core_report', '_proc_iterate',
                '_in2020_launchservices_task_report', '_thread_call_enter_delayed')
    raw = native.read_bytes()
    sites = V['branch_sites'](native, '_in2020_migration_sample', include_tail=True)
    addresses = []
    for target in sequence:
        calls = sites.get(target, ())
        assert len(calls) == (late_calls if target == sequence[-1] else 1), (target, calls)
        for address in calls:
            assert BASE['at'](packaged, address, 4) == BASE['at'](raw, address, 4), target
        addresses.append(min(calls))
    if late_calls == 1:
        assert addresses == sorted(addresses), dict(zip(sequence, map(hex, addresses)))
    else:
        verify_sample_flow(native, *addresses[:3], sites[sequence[-1]])
    core = V['branch_sites'](native, sequence[0], include_tail=True)
    (repair,) = core['_in2020_installer_library_after_services']
    assert BASE['at'](packaged, repair, 4) == BASE['at'](raw, repair, 4)
    return dict(zip(sequence, map(hex, addresses)))


def verify():
    from verify_r133 import BASE, P, V
    from verify_r152 import E, read

    def verify_priority(active, work, native, packaged):
        prior = read(E.parent / parent.STAGE / 'r172-delivery.json')
        prior_native = work / 'r172-native'
        V['native_file'](prior, prior_native)
        prior_packaged = BASE['image_files'](prior, work, 'previous.fat')[1][P['KERNEL']]
        try:
            verify_order(prior_native, prior_packaged)
        except AssertionError as error:
            assert error.args[0] == ('_in2020_migration_core_report', None), error
        else:
            raise AssertionError('r172 accepted by new capture-order check')
        sequence = verify_order(native, packaged)
        P['write_json'](active / 'capture-order.json', dict(
            image_kernel_sha256=sha256(packaged).hexdigest(), callsites=sequence,
            late_repair_round=2, late_delay_seconds=LATE_DELAY_SECONDS, r172_rejected=True,
        ))

    parent.watchdog.verify(stage=STAGE, parent_stage=parent.STAGE, markers=MARKERS,
                           additional_verify=verify_priority)


if __name__ == '__main__':
    from finalize_r152 import finalize

    steps = dict(
        build=partial(parent.build_restore, STAGE, configure, parent.repair.launch_source,
                      parent.cga.exit_source, restore_transform=parent.repair.restore_source,
                      provider_transform=parent.quiet.provider_source),
        package=partial(parent.build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS,
                        __file__, expected_executables=17, output_date=DATE),
        efi=partial(migration.efi, STAGE), verify=verify,
        finish=partial(finalize, STAGE, parent.watchdog.STAGE,
                       (parent.quiet.STAGE, parent.STAGE, STAGE), output_date=DATE),
    )
    step, = sys.argv[1:]
    steps[step]()
