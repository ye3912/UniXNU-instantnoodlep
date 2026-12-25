"""Order 3 (Display & Backlight): Port IN2020 Samsung DSI0 command-mode backlight onto 4-core SMP iOS 16.7.16."""
import difflib
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from build_r183_data import DATA_BYTES, qualify
from compile_r134 import once
import fast_desktop_home_r190 as r190
import fast_desktop_r189 as r189
from finalize_r152 import finalize
from identity_r160 import verify_aes
import migration_r157 as migration
import qsee_dma_r185 as parent
import sm8250_smp_r191 as r191


HERE = Path(__file__).resolve().parent
STAGE = 'r192-in2020-backlight'
PARENT = parent.STAGE
DATE = '2026-11-29'
SCREEN = parent.SCREEN
DATA = parent.data

BACKLIGHT_DIR = Path('/home/ye3912/unixnu-work/UniXNU-instantnoodlep-beta/package')
BACKLIGHT_TRANSPORT = BACKLIGHT_DIR / 'In2020BacklightTransport.h'
BACKLIGHT_SERVICE = BACKLIGHT_DIR / 'In2020BacklightService.h'

SMP_BOOT_ARGS = r191.SMP_BOOT_ARGS

MARKERS = tuple(
    marker.replace(b'r191\0', b'r192\0')
          .replace(b'SMUI191', b'SMUI192')
          .replace(b'SMFB191', b'SMFB192')
          .replace(b'SMSKIP191', b'SMSKIP192')
          .replace(b'SMSMP191', b'SMSMP192')
    for marker in r191.MARKERS
) + (
    b'BACKLIGHT published class=%s level=%u max=%u\n',
    b'BACKLIGHT applied target=%u observed=%u verified=%u requests=%u\n',
    b'NativeSandboxGrantProcess\0',
    b'IODisplayParameters\0',
)


def restore_source(source):
    return r190.restore_source(source).replace('SMSKIP190 PREFS', 'SMSKIP192 PREFS')


def bsd_for_stage(source):
    return (r191.bsd_for_stage(source.replace('SMUI192', 'SMUI191'))
            .replace('SMUI191', 'SMUI192')
            .replace('SMSMP191 STATE', 'SMSMP192 STATE'))


def backlight_framebuffer_source(source):
    source = (r190.fast_framebuffer_source(source)
              .replace('SMFB190 SHADOW', 'SMFB192 SHADOW')
              .replace('SMFB190 PRESENT', 'SMFB192 PRESENT'))
    transport = BACKLIGHT_TRANSPORT.read_text()
    service = BACKLIGHT_SERVICE.read_text()
    assert 'kIrisReady = 0x0f970000' in transport and '0x0ae94000' in transport
    assert 'kBacklightMaximum = 2047' in service and 'AppleARMBacklight' in service
    # Forward-declare startIn2020Backlight right before kebab_fb_start and invoke it after display starts.
    anchor = (
        '\tIOLog("KEBAB FB: started %ux%u, presenting %ux%u\\n",\n'
        '\t    (uint32_t)fb->fWidth, (uint32_t)fb->fHeight, fb->fLogicalW, fb->fLogicalH);\n'
        '\treturn 0;'
    )
    source = once(
        source,
        anchor,
        '\tIOLog("KEBAB FB: started %ux%u, presenting %ux%u\\n",\n'
        '\t    (uint32_t)fb->fWidth, (uint32_t)fb->fHeight, fb->fLogicalW, fb->fLogicalH);\n'
        '\tstartIn2020Backlight();\n'
        '\treturn 0;',
    )
    start_anchor = '#include <IOKit/IOBufferMemoryDescriptor.h>\n'
    source = once(
        source,
        start_anchor,
        start_anchor + 'namespace { void startIn2020Backlight(); }\n',
    )
    backlight_block = (
        '\n/* Order 3: OnePlus 8 Pro (IN2020) Samsung DSI0 command-mode backlight (0..2047) */\n'
        '#include <IOKit/IODeviceMemory.h>\n'
        '#include <kern/thread_call.h>\n'
        '#include <kern/clock.h>\n'
        '#include <mach/mach_time.h>\n'
        + transport + '\n' + service + '\n'
    )
    return source + backlight_block


def sandbox_grant_source(source, evidence=None):
    """Add UniXNU native_sandbox_grant (NativeSandboxGrantProcess) to iokit/Kernel/IOUserClient.cpp."""
    uc_before = source
    helper = '''extern "C" void proc_selfname(char * buf, int size);
static bool
native_sandbox_grant(IOService * service)
{
\tOSString * list = service ? OSDynamicCast(OSString, service->getProperty("NativeSandboxGrantProcess")) : NULL;
\tchar name[17] = {};
\tif (!list) {
\t\treturn false;
\t}
\tproc_selfname(name, sizeof(name));
\tfor (const char * at = list->getCStringNoCopy(); *at;) {
\t\tsize_t length = 0;
\t\twhile (at[length] && at[length] != ',') {
\t\t\t++length;
\t\t}
\t\tif (length && 0 == strncmp(name, at, length < sizeof(name) - 1 ? length : sizeof(name) - 1)
\t\t    && (length >= sizeof(name) - 1 || name[length] == 0)) {
\t\t\treturn true;
\t\t}
\t\tat += length + (at[length] == ',' ? 1 : 0);
\t}
\treturn false;
}
'''

    uc_after = once(
        uc_before,
        '#if CONFIG_MACF\n'
        '\t\telse if (0 != mac_iokit_check_set_properties(kauth_cred_get(),\n'
        '\t\t    registry_entry, obj)) {\n'
        '\t\t\tres = kIOReturnNotPermitted;\n'
        '\t\t}\n'
        '#endif',
        '#if CONFIG_MACF\n'
        '\t\telse if (!(OSDynamicCast(IOService, entry) && native_sandbox_grant(OSDynamicCast(IOService, entry)))\n'
        '\t\t    && 0 != mac_iokit_check_set_properties(kauth_cred_get(),\n'
        '\t\t    registry_entry, obj)) {\n'
        '\t\t\tres = kIOReturnNotPermitted;\n'
        '\t\t}\n'
        '#endif',
    )
    uc_after = once(
        uc_after,
        '/* Routine io_registry_entry_set_properties */',
        'static bool native_sandbox_grant(IOService * service);\n\n/* Routine io_registry_entry_set_properties */',
    )
    uc_after = once(
        uc_after,
        '/* Routine io_service_open_ndr */',
        helper + '\n/* Routine io_service_open_ndr */',
    )
    uc_after = once(
        uc_after,
        '#if CONFIG_MACF\n'
        '\tint open_service_policy = mac_iokit_check_open_service(kauth_cred_get(), service, connect_type);\n'
        '\tif (open_service_policy != 0) {',
        '#if CONFIG_MACF\n'
        '\tint open_service_policy = native_sandbox_grant(service) ? 0 : mac_iokit_check_open_service(kauth_cred_get(), service, connect_type);\n'
        '\tif (open_service_policy != 0) {',
    )
    uc_after = once(
        uc_after,
        '#if CONFIG_MACF\n'
        '\t\t\telse if (0 != mac_iokit_check_open(kauth_cred_get(), client, connect_type)) {',
        '#if CONFIG_MACF\n'
        '\t\t\telse if (!native_sandbox_grant(service) && 0 != mac_iokit_check_open(kauth_cred_get(), client, connect_type)) {',
    )
    uc_after = once(
        uc_after,
        '\t\t\tif ((kIOReturnSuccess == res)\n'
        '\t\t\t    && gIOUCFilterCallbacks\n'
        '\t\t\t    && gIOUCFilterCallbacks->io_filter_resolver) {',
        '\t\t\tif ((kIOReturnSuccess == res)\n'
        '\t\t\t    && !native_sandbox_grant(service)\n'
        '\t\t\t    && gIOUCFilterCallbacks\n'
        '\t\t\t    && gIOUCFilterCallbacks->io_filter_resolver) {',
    )

    if evidence is not None:
        patch_text = ''.join(difflib.unified_diff(
            uc_before.splitlines(True), uc_after.splitlines(True),
            'a/iokit/Kernel/IOUserClient.cpp', 'b/iokit/Kernel/IOUserClient.cpp',
        ))
        (evidence / 'in2020-backlight-sandbox.patch').write_text(patch_text)
    return uc_after


def install_sandbox_grant_hook(scope):
    import compile_r147

    orig_traced = compile_r147.traced_source
    evidence = scope['E']

    def wrapped_traced(source):
        return sandbox_grant_source(orig_traced(source), evidence=evidence)

    compile_r147.traced_source = wrapped_traced
    scope['new'](evidence / 'in2020-backlight.json', dict(
        transport_sha256=scope['sha'](BACKLIGHT_TRANSPORT.read_bytes()),
        service_sha256=scope['sha'](BACKLIGHT_SERVICE.read_bytes()),
        max_level=2047,
        dsi0_base='0x0ae94000',
        dispcc_base='0x0af02000',
        iris_gpio112_base='0x0f970000',
    ))


def configure(scope, *, stage=STAGE):
    original = (scope['source'] / migration.MACH).read_bytes()
    assert sha256(original).hexdigest() == migration.REFERENCE[migration.MACH]
    shell = SCREEN.parent.shell_source(original.decode())

    def mach_for_stage(source):
        source = once(
            source,
            '    if (!runnable && (thread->state & (TH_WAIT | TH_RUN)) != TH_WAIT) return false;',
            '    if (!runnable && (thread->state & (TH_WAIT | TH_RUN | TH_TERMINATE | TH_TERMINATE2)) != TH_WAIT) return false;',
        )
        return source + '\n' + shell

    SCREEN.parent.reboot.configure(
        scope, stage=stage, defer_locks=True,
        bsd_transform=bsd_for_stage,
        mach_transform=mach_for_stage,
        adapter_transform=SCREEN.cdc_source,
    )
    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: backlight_framebuffer_source(gop(source)) + '\n' + panel
    r189.compile_ufs_fast(scope)
    r191.compile_smp_objects(scope)
    install_sandbox_grant_hook(scope)


def package_stage():
    from package_r127 import once as p_once
    from package_r132 import read_plan

    revision = STAGE.split('-', 1)[0]
    previous_revision = PARENT.split('-', 1)[0]
    path = HERE / 'package_r118.py'
    recipe = path.read_text().replace('r118-systemos', STAGE)
    recipe = recipe.replace('/2026-11-19/' + STAGE, '/' + DATE + '/' + STAGE)
    recipe = recipe.replace('r118-', revision + '-').replace('r118base', revision + 'base')
    recipe = p_once(recipe, "PARENT = ROOT / 'evidence/r117-static-trust-cache'",
                    f"PARENT = ROOT / 'evidence/{PARENT}'")
    recipe = recipe.replace("read(PARENT / 'r117-", f"read(PARENT / '{previous_revision}-")
    recipe = recipe.replace("'build-tag=r117'", repr('build-tag=' + previous_revision))
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {SMP_BOOT_ARGS}'))
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = p_once(recipe, "b'SMEXEC116 RESULT'", ', '.join(map(repr, MARKERS)))
    recipe = p_once(recipe, "read(ROOT / 'evidence/r116-trust-cache/build/prelink.json')",
                    f"READ_PLAN(ROOT / 'evidence/{PARENT}/build/prelink.json')")
    recipe = p_once(recipe, "assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']",
                    "assert B['sha'](files[OWNER]) == parent['data_transport']['encoded_sha256']")
    recipe = p_once(recipe, "        nodes = READ(actual[ADT])",
                    """        nodes = READ(actual[ADT])
        assert {key: nodes['/defaults'][key]['hex'] for key in parent['adt_defaults']} == parent['adt_defaults']""")
    recipe = p_once(recipe, "changed_fat_files=list(updated),",
                    "changed_fat_files=list(updated), data_transport=parent['data_transport'],"
                    " adt_defaults=parent['adt_defaults'],")
    recipe = p_once(recipe, '        assert count == 14', '        assert count == 17')
    recipe = p_once(recipe, '        OUT.mkdir()', '        OUT.mkdir(parents=True)')
    recipe = p_once(recipe, '        tree = files[ADT]', '        tree = TREE_TRANSFORM(files[ADT])')
    recipe = p_once(recipe, '        count = 0\n', '        count = 0\n        added = {}\n')
    recipe = p_once(recipe, "            old_entry, = [row for row in old_plan['extents']",
                    """            name = entry['module']
            if name in ADDITIONAL:
                assert name not in added
                added[name] = B['sha'](BASE['at'](new_files[KERNEL], entry['va'], entry['size']))
                continue
            old_entry, = [row for row in old_plan['extents']""")
    recipe = p_once(recipe, '        assert count == 17', '        assert count == 17 and added == ADDITIONAL')
    recipe = p_once(recipe, '                       source_sha256=',
                    '                       additional_apple_executables=added,\n                       source_sha256=')
    exec(compile(recipe, str(path), 'exec'), {
        '__file__': __file__, '__name__': '__main__',
        'ADDITIONAL': SCREEN.fairplay.EXECUTABLES,
        'TREE_TRANSFORM': r190.chosen_adt,
        'READ_PLAN': read_plan,
    })


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls
    from package_r151 import PROPERTY as CHOSEN_PROP, VALUE as CHOSEN_VAL

    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r192-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r192-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r192 {SMP_BOOT_ARGS}')
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
    assert after['data_transport'] == before['data_transport']
    assert efi['ramdisk_data_sha256'] == after['data_transport']['data_sha256']
    assert efi['trust_cache_sha256'] == before['static_trust_cache_sha256']
    assert after['adt_defaults'] == efi['adt_defaults'] == before['adt_defaults']
    assert efi['adt_chosen'] == {CHOSEN_PROP: CHOSEN_VAL}
    assert initializer['cdc_init_archive_sha256'] == native_meta['module']['sha256']
    assert (active / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')

    adt, config, kernel = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml', P['KERNEL']
    changed = {adt, config, kernel}
    assert set(after['changed_fat_files']) == changed

    with tempfile.TemporaryDirectory(prefix='r192-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r192.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert new.keys() == old.keys()
        assert all(new[key] == old[key] for key in old.keys() - changed)
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        expected_adt = r190.chosen_adt(old[adt])
        chosen = BASE['PORT']['READ_NODES'](new[adt])['/chosen']
        expected_chosen = BASE['PORT']['READ_NODES'](expected_adt)['/chosen']
        offset = expected_chosen['boot-manifest-hash']['value_offset']
        manifest = sha384(P['PORT']['canonical'](binding['inputs'])).digest()
        expected_adt = expected_adt[:offset] + manifest + expected_adt[offset + len(manifest):]
        assert new[adt] == expected_adt
        assert chosen[CHOSEN_PROP]['hex'] == CHOSEN_VAL
        for key, value in r190.CHOSEN_PROPERTIES:
            assert chosen[key]['hex'] == value.hex()
        assert B['sha'](new[adt]) == after['adt_sha256'] == binding['final_adt_sha256']
        assert all(item in new[kernel] for item in MARKERS)
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r192')

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        rv_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_reset_vector', str(native)],
            text=True,
        )
        assert 'and\tx0, x15, #0xffff' in rv_disasm, rv_disasm
        assert 'and\tx0, x15, #0xff\n' not in rv_disasm, rv_disasm

        for caller, targets in {
            '_in2020_cga_opmode': ('_sysctl_handle_int', '_in2020_cga_event'),
            '_sysctl_cga_parameters': ('_in2020_cga_event', '_in2020_original_parameters'),
            '_proc_prepareexit': ('_in2020_cga_event', '_in2020_configd_exit'),
            '_mach_msg_trap_send': ('_in2020_watchdog_wire', '_ipc_kmsg_send', '_in2020_configd_watchdog_sample'),
            '_in2020_watchdog_wire': ('_proc_selfname', '_ikm_udata'),
            '_in2020_configd_watchdog_sample': ('_thread_call_enter1',),
            '_in2020_configd_watchdog_report': ('_proc_find', '_proc_rele', '_in2020_launchservices_task_report'),
            '_in2020_restore_data': ('_in2020_write_skip_prefs',),
            '_in2020_write_skip_prefs': ('_vn_rdwr', '_vnode_setattr', '_VFS_SYNC'),
            '__ZN9AppleCLCD5startEP9IOService': ('__ZN24IOBufferMemoryDescriptor17inTaskWithOptionsEP4taskjmm',),
        }.items():
            sites = V['branch_sites'](native, caller, include_tail=True)
            for target in targets:
                assert sites.get(target), (caller, target, sorted(sites))
                assert all(BASE['at'](kbytes, a, 4) == BASE['at'](raw_native, a, 4) for a in sites[target])

        parent.verify(active, work, native, kbytes)

        nm_out = subprocess.check_output(['/usr/bin/llvm-nm', native], text=True)
        assert 'In2020Backlight' in nm_out, 'In2020Backlight symbol missing from native kernel'
        assert 'native_sandbox_grant' in nm_out or 'is_io_registry_entry_set_properties' in nm_out
        assert '_armcpu_core_timer' in nm_out and '_armcpu_core_sgi' in nm_out

        P['write_json'](active / 'backlight-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            smp_boot_args=SMP_BOOT_ARGS,
            backlight_max_level=2047,
            dsi0_base='0x0ae94000',
            dispcc_base='0x0af02000',
            iris_gpio112_base='0x0f970000',
            native_sandbox_grant_enabled=True,
            watchdog_intact=True,
            migration_retained=True,
            runtime_qualified=False,
        ))

    P['write_json'](active / 'host-result.json', dict(
        passed=True,
        image_sha256=after['sha256'],
        kernel_sha256=after['kernel_sha256'],
        changed_fat_files=after['changed_fat_files'],
        private_cdc_controls=controls,
        aes_boot_tag_check=aes_result,
        efi_handoff_verified=True,
        hardware_tested=False,
    ))
    print('r192 host verification passed:', after['sha256'])


if __name__ == '__main__':
    actions = {
        'build': partial(
            SCREEN.base.build_restore, STAGE, partial(configure, stage=STAGE),
            SCREEN.parent.launch_source, SCREEN.base.cga.exit_source,
            restore_transform=restore_source,
            provider_transform=SCREEN.base.quiet.provider_source,
            nonce_transform=parent.qsee_source,
            data_bytes=DATA_BYTES, qualify_data=qualify,
        ),
        'package': package_stage,
        'efi': partial(DATA.efi, STAGE),
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r190-fast-desktop-home',
            ('r185-qsee-dma', 'r191-sm8250-smp4', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
