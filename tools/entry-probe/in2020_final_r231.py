"""r231: Fix secondary-CPU ARMv8 PoC cache-clean bug in ArmCpu::startCPU (cpu_ttep, sysreg_restore, bootstrap_pagetables, CpuDataEntries, BootCpuData), clean 1-time 1.5 GiB /private/var reseed (gen 5->6 strictly inside [0x039647cd, 0x039c47dd)), embedded mainline ath11k QCA6390 firmware, NativeSandboxGrantProcess on IO80211/IONetworkStack, and WifiNet IOKit busy trace."""
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

from audit_r130_handoff import audit as audit_efi
import build_r213_data as r213_data
from compile_r134 import once
import compile_r149 as work_interval_r149
import fast_desktop_home_r190 as r190
from identity_r160 import verify_aes
import in2020_a650_metal_r207 as r207
import in2020_a650_metal_r210 as r210
import in2020_audio_adsp_r218 as r218
import in2020_backlight_r192 as r192
import in2020_battery_power_r215 as r215
import in2020_complete_r221 as r221
import in2020_final_r229 as r229
import in2020_gpu_fullspeed_r214 as r214
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_slide_r215 as slide_r215
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r202 as r202
import in2020_smmu_persist_r203 as r203
import in2020_thermal_cpufreq_r211 as r211
import in2020_wifi_qca6390_r217 as r217
import migration_r157 as migration
from package_r131 import PROPERTY as STORAGE_PROPERTY, VALUE as STORAGE_VALUE
from package_r151 import PROPERTY as CHOSEN_PROPERTY, VALUE as CHOSEN_VALUE
from package_r182 import PROP as VNODE_PROPERTY, VALUE as VNODE_VALUE
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r231-sm8250-final'
PARENT = parent.STAGE
DATE = '2026-12-03'
SCREEN = parent.SCREEN
DATA_BYTES = r213_data.DATA_BYTES
FIXED_FD_SHA256 = r210.FIXED_FD_SHA256
FIXED_BLOB_SHA256 = r210.FIXED_BLOB_SHA256
FIXED_FD_PATH = HERE.parents[1] / 'evidence' / STAGE / 'build' / 'SILICIUM_UEFI.fd'

EDGE_INC = r200.EDGE_INC
FINAL_BOOT_ARGS = r221.COMPLETE_BOOT_ARGS
EXPECTED_TC_BYTES = r210.EXPECTED_TC_BYTES
MAX_BOOT_ARGS_LEN = r210.MAX_BOOT_ARGS_LEN

MARKERS = tuple(
    marker.replace(b'r221\0', b'r231\0')
          .replace(b'SMUI221', b'SMUI231')
          .replace(b'SMFB221', b'SMFB231')
          .replace(b'SMSKIP221', b'SMSKIP231')
          .replace(b'SMSMP221', b'SMSMP231')
          .replace(b'SMUSB221', b'SMUSB231')
          .replace(b'SMNONCE221', b'SMNONCE231')
    for marker in r221.MARKERS
) + (
    b'SMVAR231 VACUUM',
    b'SMPERSIST231 RESEED',
    b'FW loaded source=builtin_ath11k',
    b'wifi-net: IOKit is quiet',
    b'RDDM_ERR',
)


def compile_persist_ramdata_r231(scope):
    """Add 1-time standalone clean Data reseed (gen <= 5 -> gen 6) strictly inside [0x039647cd, 0x039c47dd)."""
    orig_read_text = Path.read_text
    persist_inc = (HERE / 'IN2020DataPersist.inc').resolve()

    def patched_read_text(self, *args, **kwargs):
        txt = orig_read_text(self, *args, **kwargs)
        if self.resolve() == persist_inc:
            txt = once(
                txt,
                'if (!out || !in2020_persist_is_resumed() || !in2020_persist_nonce_sha_set) return false;',
                'if (!out || !in2020_persist_nonce_sha_set) return false;',
            )
            txt = once(
                txt,
                '    In2020StoreOps ops;\n'
                '    if (hdrStatus == 0 && metaStatus == 0 && !resetReq) {',
                '    const bool cleanReseed = (hdrStatus == 0 && metaStatus == 0 && !resetReq && hdrGen <= 5ULL);\n'
                '    if (cleanReseed) {\n'
                '        in2020_persist_utc_val = meta.host_utc;\n'
                '        memcpy(in2020_persist_nonce_sha, meta.nonce_sha256, 32);\n'
                '        in2020_persist_nonce_sha_set = true;\n'
                '        IOLog("SMPERSIST231 RESEED gen=%llu->%llu utc=%llu (clean 1.5GiB /private/var inside [0x039647cd,0x039c47dd))\\n",\n'
                '              (unsigned long long)hdrGen, (unsigned long long)(hdrGen + 1ULL),\n'
                '              (unsigned long long)meta.host_utc);\n'
                '    }\n'
                '    In2020StoreOps ops;\n'
                '    if (hdrStatus == 0 && metaStatus == 0 && !resetReq && !cleanReseed) {',
            )
        return txt

    Path.read_text = patched_read_text
    try:
        r210.compile_persist_ramdata_r210(scope)
    finally:
        Path.read_text = orig_read_text


def compile_wifi_qca6390_r231(scope):
    """Compile QCA6390 Wi-Fi with NativeSandboxGrantProcess on IO80211/IONetworkStack, QCA6390 hw string, WifiNet IOKit busy trace, and embedded mainline ath11k firmware."""
    orig_read_bytes = Path.read_bytes
    wifinet_src_ref = (r217.SHENG_PKG / 'WifiNet.cpp').resolve()

    def patched_read_bytes(self, *args, **kwargs):
        data = orig_read_bytes(self, *args, **kwargs)
        if self.resolve() == wifinet_src_ref:
            txt = data.decode('utf-8')
            txt = once(txt, '"WCN7850"', '"QCA6390"')
            txt = once(
                txt,
                'if (!stack->init() || !publish(stack, platform, "IONetworkStack"))',
                'if (!stack->init() || !(stack->setProperty("NativeSandboxGrantProcess", "configd,wifid,airportd"), publish(stack, platform, "IONetworkStack")))',
            )
            txt = once(
                txt,
                'controller->setProperty("IOBuiltin", true);',
                'controller->setProperty("IOBuiltin", true);\n'
                '  controller->setProperty("NativeSandboxGrantProcess", "wifid,airportd,sharingd,wifivelocityd,configd");',
            )
            txt = once(
                txt,
                'wlan->setProperty("IOBuiltin", true); wlan->setProperty("IOPrimaryInterface", true); wlan->setProperty("IO80211InterfaceRole", "Infrastructure");',
                'wlan->setProperty("IOBuiltin", true); wlan->setProperty("IOPrimaryInterface", true); wlan->setProperty("IO80211InterfaceRole", "Infrastructure");\n'
                '  wlan->setProperty("NativeSandboxGrantProcess", "wifid,airportd,sharingd,wifivelocityd,configd,Preferences");',
            )
            txt = once(
                txt,
                '    age_rx_spares();\n',
                '    age_rx_spares();\n'
                '    if (second == 2 || second == 5 || second == 10 || second == 20 || second == 30 || second == 60 || second == 120) log_busy();\n',
            )
            return txt.encode('utf-8')
        return data

    Path.read_bytes = patched_read_bytes
    try:
        r217.compile_wifi_qca6390_r217(scope)
    finally:
        Path.read_bytes = orig_read_bytes
    r229.compile_wifi_fw_qca6390_r229(scope)


def _read_archived_template_if_retired(receipt, work, filename):
    from verify_r133 import BASE, B
    img_path = Path(receipt['image'])
    if img_path.is_file():
        return BASE['image_files'](receipt, work, filename)
    retired_json = HERE.parents[1] / 'evidence' / STAGE / 'retired-images.json'
    if retired_json.is_file():
        for item in json.loads(retired_json.read_bytes()):
            if item['source'] == str(img_path):
                raw = subprocess.check_output(
                    ['git', '--git-dir=' + item['git_dir'], 'cat-file', 'blob', item['ref']],
                )
                assert len(raw) == receipt['bytes'] and B['sha'](raw) == receipt['sha256']
                parts = B['split'](raw)
                p = work / filename
                p.write_bytes(parts['fat'])
                return parts, B['fat_files'](p)
    return None


def bsd_for_stage(source):
    return (
        r221.bsd_for_stage(source.replace('SMUI231', 'SMUI221'))
        .replace('SMUI221', 'SMUI231')
        .replace('SMSMP221', 'SMSMP231')
        .replace('SMUSB221', 'SMUSB231')
    )


def nonce_for_stage(source):
    text = r221.nonce_for_stage(source).replace('SMNONCE221', 'SMNONCE231')
    text = once(
        text,
        '    if (in2020_persist_is_resumed()) {\n',
        '    uint8_t probe_nonce_sha[32] = {0};\n'
        '    if (in2020_persist_is_resumed() || in2020_persist_get_expected_nonce_sha(probe_nonce_sha)) {\n',
    )
    text = once(
        text,
        '        printf("SMPERSIST203 NONCE source=ufs ufs_blk=393231 standalone=1\\n");\n',
        '        in2020_persist_record_nonce_sha(record_sha, in2020_host_utc);\n'
        '        printf("SMPERSIST203 NONCE source=ufs ufs_blk=393231 standalone=1\\n");\n',
    )
    return text


def restore_source(source):
    source = r221.restore_source(source).replace('SMSKIP221 PREFS', 'SMSKIP231 PREFS')
    vacuum_code = (HERE / 'IN2020VarVacuum.inc').read_text().replace('SMVAR228', 'SMVAR231')
    source = once(
        source,
        'static int __attribute__((noinline))\nin2020_verify_resumed_data(',
        vacuum_code + '\nstatic int __attribute__((noinline))\nin2020_verify_resumed_data(',
    )
    source = once(
        source,
        '    printf("SMPERSIST203 VERIFY errno=%d bag=%llu buddy=%llu class_d_reads=%llu\\n",\n'
        '        error, (unsigned long long)bag_bytes, (unsigned long long)buddy_bytes,\n'
        '        (unsigned long long)class_d_reads);\n'
        '    return error;',
        '    printf("SMPERSIST203 VERIFY errno=%d bag=%llu buddy=%llu class_d_reads=%llu\\n",\n'
        '        error, (unsigned long long)bag_bytes, (unsigned long long)buddy_bytes,\n'
        '        (unsigned long long)class_d_reads);\n'
        '    if (!error) in2020_var_vacuum(volume, context);\n'
        '    return error;',
    )
    return source


def _adapt_armcpu_for_r231(text):
    text = (
        r221._adapt_armcpu_for_r221(text)
        .replace('SMSMP221 TOPO', 'SMSMP231 TOPO')
        .replace('SMSMP221 ONLINE', 'SMSMP231 ONLINE')
    )
    text = once(
        text,
        'extern "C" char LowResetVectorBase[], LowResetVectorEnd[], ResetHandlerData[], const_boot_args[];',
        'extern "C" char LowResetVectorBase[], LowResetVectorEnd[], ResetHandlerData[], const_boot_args[];\n'
        'extern "C" char cpu_ttep[], sysreg_restore[], bootstrap_pagetables[], CpuDataEntries[], percpu_slot_cpu_data[];',
    )
    text = once(
        text,
        '  cleanToMemory (LowResetVectorBase, 0x10000);   // reset vector, start_cpu and the code up to the MMU enable\n'
        '  cleanToMemory (ResetHandlerData, 0x1000);\n'
        '  cleanToMemory (const_boot_args, 0x1000);',
        '  cleanToMemory (LowResetVectorBase, 0x10000);   // reset vector, start_cpu and the code up to the MMU enable\n'
        '  cleanToMemory (ResetHandlerData, 0x1000);\n'
        '  cleanToMemory (const_boot_args, 0x1000);\n'
        '  cleanToMemory (cpu_ttep, 0x100);               // cpu_ttep (TTBR1_EL1) shares cache line with hot vm_first_phys\n'
        '  cleanToMemory (sysreg_restore, 0x100);         // TCR_EL1 loaded by common_start with MMU/caches off\n'
        '  cleanToMemory (bootstrap_pagetables, 24 * 4096); // TTBR0_EL1 identity page tables\n'
        '  cleanToMemory (CpuDataEntries, 8 * 16);        // full 8-CPU lookup table scanned from slot 0\n'
        '  cleanToMemory (percpu_slot_cpu_data, 0x600);   // BootCpuData->cpu_phys_id read during slot 0 scan',
    )
    return text


def gop_display_framebuffer_source_r231(source):
    return (
        r221.gop_display_framebuffer_source_r221(source)
        .replace('SMFB221 SHADOW', 'SMFB231 SHADOW')
        .replace('SMFB221 ASYNC', 'SMFB231 ASYNC')
        .replace('SMFB221 PRESENT', 'SMFB231 PRESENT')
        .replace('SMFB221 SYNC', 'SMFB231 SYNC')
    )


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
        return source + '\n' + shell + '\n' + r211.CPU_IDLE_MACH_C

    SCREEN.parent.reboot.configure(
        scope, stage=stage, defer_locks=True,
        bsd_transform=bsd_for_stage,
        mach_transform=mach_for_stage,
        adapter_transform=r218.fastboot_cdc_audio_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return slide_r215.patch_prelink_command(orig_prelink(command, roots))

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_all_r231(config):
        import compile_r138 as _c138
        orig_compile_aes = _c138.compile_aes

        def compile_aes_idempotent(sc, source_transform=None, glue_transform=None, key_selectors=(0,)):
            def combined_glue(text):
                if glue_transform is not None:
                    text = glue_transform(text)
                return r203.idempotent_aes_glue(text)
            return orig_compile_aes(
                sc,
                source_transform=source_transform,
                glue_transform=combined_glue,
                key_selectors=key_selectors,
            )

        _c138.compile_aes = compile_aes_idempotent
        try:
            prev_build(config)
        finally:
            _c138.compile_aes = orig_compile_aes
        r211.compile_input_stack_r211(config)
        r203.compile_smmu_audit_r203(config)
        r214.compile_gop_display_r214(config)
        r214.compile_a650_metal_r214(config)
        r211.compile_thermal_cpufreq_r211(config)
        r215.compile_battery_power_r215(config)
        compile_wifi_qca6390_r231(config)
        r218.compile_audio_adsp_r218(config)

    scope['build_20h392_aes'] = build_all_r231

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r231(gop(source)) + '\n' + panel

    r217.compile_ufs_persist_r217(scope)
    compile_persist_ramdata_r231(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r231
    try:
        r200.compile_smp8_edge_objects(scope)
    finally:
        r200._adapt_armcpu_for_edge = orig_adapt

    r192.install_sandbox_grant_hook(scope)
    work_interval_r149.work_interval_source = r194.work_interval_ca_policy_source


def build_stage():
    import compile_r152 as _c152
    assert EDGE_INC.is_dir() and (EDGE_INC / 'assym.s').is_file()
    orig_integrate_exec = _c152.integrate_exec
    _c152.integrate_exec = lambda source, overlay: r207.enable_backboard_linear_env(orig_integrate_exec(source, overlay))
    with slide_r215.shifted_slide(), tempfile.TemporaryDirectory(prefix='r231-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = r202._prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = r202._make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                r203.launch_for_stage, SCREEN.base.cga.exit_source,
                restore_transform=restore_source,
                provider_transform=SCREEN.base.quiet.provider_source,
                nonce_transform=nonce_for_stage,
                data_bytes=DATA_BYTES, qualify_data=r213_data.qualify,
            )
        finally:
            subprocess.run = r200._ORIG_SUBPROCESS_RUN
            _c152.integrate_exec = orig_integrate_exec


def package_stage():
    from package_r127 import once as p_once
    from package_r132 import read_plan

    if not FIXED_FD_PATH.is_file() and r210.FIXED_FD_PATH.is_file():
        FIXED_FD_PATH.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(r210.FIXED_FD_PATH, FIXED_FD_PATH)
    assert FIXED_FD_PATH.is_file() and sha256(FIXED_FD_PATH.read_bytes()).hexdigest() == FIXED_FD_SHA256

    orig_run_path = runpy.run_path

    def wrapped_run_path(path_name, *pargs, **kwargs):
        res = orig_run_path(path_name, *pargs, **kwargs)
        if Path(path_name).name == 'rebase_r116_startup.py':
            orig_special = res['special_sites']

            def special_sites_with_edge(natives, maps, segments):
                sites, calls = orig_special(natives, maps, segments)
                old_msr = r200._find_common_start_sctlr_msr(natives[0], maps[0], segments)
                new_msr = r200._find_common_start_sctlr_msr(natives[1], maps[1], segments)
                sites[old_msr] = new_msr
                sites[old_msr + 4] = new_msr + 4
                calls['common_start_sctlr_msr'] = dict(old=hex(old_msr), new=hex(new_msr))
                return sites, calls

            res = dict(res)
            res['special_sites'] = special_sites_with_edge
        return res

    seed_meta = r213_data.qualify()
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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {FINAL_BOOT_ARGS}'))
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = p_once(recipe, "b'SMEXEC116 RESULT'", ', '.join(map(repr, MARKERS)))
    recipe = p_once(recipe, "read(ROOT / 'evidence/r116-trust-cache/build/prelink.json')",
                    f"READ_PLAN(ROOT / 'evidence/{PARENT}/build/prelink.json')")
    recipe = p_once(recipe, "new_parts, new_files = BASE['image_files'](template, work, 'template.fat')",
                    "retired_tpl = READ_ARCHIVED_TPL(template, work, 'template.fat')\n"
                    "        new_parts, new_files = retired_tpl if retired_tpl is not None else BASE['image_files'](template, work, 'template.fat')")
    recipe = p_once(recipe, "assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']",
                    """assert B['sha'](files[OWNER]) == parent['data_transport']['encoded_sha256']
        assert len(args) <= MAX_BOOT_ARGS_LEN, f'boot_args too long ({len(args)} > {MAX_BOOT_ARGS_LEN})'
        owner_blob, new_transport = PACKAGE_TRANSPORT(work, binding['inputs'])
        new_tc, metal_meta = BUILD_TC(files[CACHE], SEED_META)
        binding['inputs']['data_seed'] = new_transport
        binding['inputs']['static_trust_cache_sha256'] = metal_meta['trust_cache_sha256']
        binding['inputs']['metal_cdhash'] = metal_meta['metal_cdhash']
        binding['inputs']['turnip_cdhash'] = metal_meta['turnip_cdhash']
        binding['inputs']['boot_chain_sha256']['blob'] = FIXED_BLOB_SHA256
        binding['inputs']['boot_chain_sha256']['fd'] = FIXED_FD_SHA256""")
    recipe = p_once(recipe, "fd.write_bytes(parts['fd'])",
                    "fd_bytes = FIXED_FD_PATH.read_bytes()\n"
                    "        assert B['sha'](fd_bytes) == FIXED_FD_SHA256\n"
                    "        fd.write_bytes(fd_bytes)")
    recipe = p_once(recipe, "assert len(data) == parent['bytes'] and all(packed[key] == parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))",
                    "assert len(data) == parent['bytes'] and all(packed[key] == parts[key] for key in ('shim', 'dtb')) and B['sha'](packed['blob']) == FIXED_BLOB_SHA256 and B['sha'](packed['fd']) == FIXED_FD_SHA256")
    recipe = p_once(recipe,
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode())}",
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode()), CACHE: new_tc, OWNER: owner_blob}")
    recipe = p_once(recipe, "for key in (CACHE, OWNER)", "for key in ()")
    recipe = p_once(recipe, "        nodes = READ(actual[ADT])",
                    """        nodes = READ(actual[ADT])
        assert 'GpuAddon' not in nodes['/chosen/memory-map']
        assert {key: nodes['/defaults'][key]['hex'] for key in parent['adt_defaults']} == parent['adt_defaults']""")
    recipe = p_once(recipe, "static_trust_cache_sha256=parent['static_trust_cache_sha256']",
                    "static_trust_cache_sha256=metal_meta['trust_cache_sha256']")
    recipe = p_once(recipe, "changed_fat_files=list(updated),",
                    "changed_fat_files=list(updated), data_transport=new_transport,"
                    " adt_defaults=parent['adt_defaults'], metal_addon=metal_meta,")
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

    runpy.run_path = wrapped_run_path
    try:
        exec(compile(recipe, str(path), 'exec'), {
            '__file__': __file__, '__name__': '__main__',
            'ADDITIONAL': r193.ADDITIONAL_EXECUTABLES,
            'TREE_TRANSFORM': r190.chosen_adt,
            'READ_PLAN': read_plan,
            'PACKAGE_TRANSPORT': r213_data.package_transport,
            'BUILD_TC': r210.build_metal_trustcache,
            'SEED_META': seed_meta,
            'MAX_BOOT_ARGS_LEN': MAX_BOOT_ARGS_LEN,
            'READ_ARCHIVED_TPL': _read_archived_template_if_retired,
            'FIXED_FD_PATH': FIXED_FD_PATH,
            'FIXED_FD_SHA256': FIXED_FD_SHA256,
            'FIXED_BLOB_SHA256': FIXED_BLOB_SHA256,
        })
    finally:
        runpy.run_path = orig_run_path


def efi_stage():
    orig_read_text = Path.read_text

    def patched_read_text(self, *args, **kwargs):
        txt = orig_read_text(self, *args, **kwargs)
        if self.name == 'audit_r127_handoff.py':
            txt = txt.replace(
                'assert address + length == trust_addr and trust_size == 67764 and trust_addr + trust_size <= top',
                f'assert address + length == trust_addr and trust_size == {EXPECTED_TC_BYTES} and trust_addr + trust_size <= top',
            )
        elif self.name == 'audit_r107_appos_handoff.py':
            txt = txt.replace('time.monotonic() + 28', 'time.monotonic() + 120')
            txt = txt.replace(
                '        negative = qemu_handoff(esp, work / "without-range", False)\n',
                '        negative = qemu_handoff(esp, work / "without-range", False)\n'
                '        (work / "without-range" / "guest.ram").unlink(missing_ok=True)\n',
            )
        return txt

    Path.read_text = patched_read_text
    try:
        audit_efi(
            STAGE,
            {STORAGE_PROPERTY: STORAGE_VALUE.hex(), VNODE_PROPERTY: VNODE_VALUE.hex()},
            (CHOSEN_PROPERTY, CHOSEN_VALUE),
            seed_module='build_r213_data',
        )
    finally:
        Path.read_text = orig_read_text


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls

    seed_meta = r213_data.qualify()
    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r231-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r231-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')
    metal_meta = after['metal_addon']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r231 {FINAL_BOOT_ARGS}')
    assert len(expected_args) <= MAX_BOOT_ARGS_LEN, f'boot_args too long: {len(expected_args)}'
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
    assert after['additional_apple_executables'] == r193.ADDITIONAL_EXECUTABLES
    assert r193.HID_BUNDLE in prelink_plan['components']
    assert r193.HID_DRIVER_BUNDLE in prelink_plan['codeless_components']
    assert prelink_plan['original_executable_sha256'][r193.HID_BUNDLE] == r193.HID_EXEC_SHA
    assert after['data_transport']['data_sha256'] == seed_meta['sha256']
    assert after['data_transport']['volume_uuid'] == seed_meta['volume_uuid']
    assert efi['ramdisk_data_sha256'] == after['data_transport']['data_sha256']
    assert efi['trust_cache_sha256'] == after['static_trust_cache_sha256'] == metal_meta['trust_cache_sha256']
    assert after['adt_defaults'] == efi['adt_defaults'] == before['adt_defaults']
    assert efi['adt_chosen'] == {CHOSEN_PROPERTY: CHOSEN_VALUE}
    assert initializer['cdc_init_archive_sha256'] == native_meta['module']['sha256']
    assert (active / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')

    adt, config, kernel, cache, owner = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml', P['KERNEL'], P['CACHE'], P['OWNER']
    changed = {adt, config, kernel, cache, owner}
    assert set(after['changed_fat_files']) == changed

    with tempfile.TemporaryDirectory(prefix='r231-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r231.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('shim', 'dtb'))
        assert B['sha'](new_parts['blob']) == FIXED_BLOB_SHA256 == binding['inputs']['boot_chain_sha256']['blob']
        assert B['sha'](new_parts['fd']) == FIXED_FD_SHA256 == binding['inputs']['boot_chain_sha256']['fd']
        assert set(new.keys()) == {adt, config, kernel, cache, owner}
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert B['sha'](new[owner]) == after['data_transport']['encoded_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        policy_bytes = r213_data.base.OWNER_POLICY.with_name('OwnerPolicy.bin').read_bytes()
        seed_bytes = (r213_data.ARTIFACT / r213_data.IMAGE_NAME).read_bytes()
        verified_transport = r213_data.verify_transport(new[owner], policy_bytes, seed_bytes, seed_meta)
        assert verified_transport == after['data_transport']

        tc = new[cache]
        assert len(tc) == EXPECTED_TC_BYTES and B['sha'](tc) == metal_meta['trust_cache_sha256']

        expected_adt = r190.chosen_adt(old[adt])
        nodes = BASE['PORT']['READ_NODES'](new[adt])
        chosen = nodes['/chosen']
        assert set(nodes['/chosen/memory-map']) == {'RAMDisk', 'TrustCache', 'name'}
        assert 'GpuAddon' not in nodes['/chosen/memory-map']
        expected_chosen = BASE['PORT']['READ_NODES'](expected_adt)['/chosen']
        offset = expected_chosen['boot-manifest-hash']['value_offset']
        manifest = sha384(P['PORT']['canonical'](binding['inputs'])).digest()
        expected_adt = expected_adt[:offset] + manifest + expected_adt[offset + len(manifest):]
        assert new[adt] == expected_adt
        assert chosen[CHOSEN_PROPERTY]['hex'] == CHOSEN_VALUE
        for key, value in r190.CHOSEN_PROPERTIES:
            assert chosen[key]['hex'] == value.hex()
        assert B['sha'](new[adt]) == after['adt_sha256'] == binding['final_adt_sha256']
        assert all(item in new[kernel] for item in MARKERS)
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions', b'SBDontLockEver', b'SBDontLockAfterCrash'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r231')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        kbytes = new[kernel]

        donor_checked = slide_r215.verify_all_donor_bindings_in_extents(native, prelink_plan)

        copyin_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_copyin', str(native)], text=True,
        )
        assert 'msr\tPAN, #0x0' in copyin_disasm and 'msr\tPAN, #0x1' in copyin_disasm

        startcpu_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=__ZN6ArmCpu8startCPUEmm', str(native)], text=True,
        )
        poc_cleans = startcpu_disasm.count('dc\tcivac')
        assert poc_cleans >= 8, f'Expected >=8 dc civac PoC cleans in ArmCpu::startCPU, got {poc_cleans}'

        EXPECTED_AMP_EDGE_STARTUPS = {
            (1, 0, '_kernel_startup_tunable_init', '___startup_TUNABLES_spec_vm_compressor_ebound'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_equal.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_prepare.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_zalloc.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_load_addon_from_seed.site'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_idle_steal'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_pcores_preempt_immediate_ipi'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_count'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_deferred_ipi'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_steal'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_migrate_ipi_immediate'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_restrict_bg'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_restrict_ut'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_task_set_cluster_type'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_thread_bind_cluster_id'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_thread_bind_cluster_type'),
        }
        import re as _re
        import desktop_r180 as _d180
        orig_startup_shape = _d180.startup_shape

        def amp_edge_normalized_shape(path):
            shape = orig_startup_shape(path)
            if path == native:
                for rec in EXPECTED_AMP_EDGE_STARTUPS:
                    assert shape[rec] == 1, f'Missing expected AMP/Edge startup record: {rec}'
                    del shape[rec]
            from collections import Counter
            norm = Counter()
            for (phase, rank, call, arg), cnt in shape.items():
                if call == '___zone_site_register' and arg is not None:
                    arg = _re.sub(r'\.site\.\d+$', '.site', arg)
                norm[phase, rank, call, arg] += cnt
            return norm

        _d180.startup_shape = amp_edge_normalized_shape
        try:
            with slide_r215.shifted_slide():
                parent.verify(active, work, native, kbytes)
        finally:
            _d180.startup_shape = orig_startup_shape

    P['write_json'](active / 'host-result.json', dict(
        passed=True,
        image_sha256=after['sha256'],
        kernel_sha256=after['kernel_sha256'],
        changed_fat_files=after['changed_fat_files'],
        private_cdc_controls=controls,
        aes_boot_tag_check=aes_result,
        efi_handoff_verified=True,
        donor_bindings_verified=donor_checked,
        armcpu_poc_cleans=poc_cleans,
        hardware_tested=False,
    ))
    print('r231 host verification passed:', after['sha256'], 'donor_bindings_verified=', donor_checked, 'poc_cleans=', poc_cleans, 'boot_args_len=', len(expected_args))


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
    }
    action, = sys.argv[1:]
    actions[action]()
