"""Order 4 (input.md): OnePlus 8 Pro 3-position Alert Slider (IST8801 Hall on GENI I2C 0x984000 + ldoc10 + HID Report 4 0x0b/0x2e) + chord telemetry."""
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from build_r183_data import DATA_BYTES, qualify
from compile_r134 import once
import compile_r149 as work_interval_r149
import fast_desktop_home_r190 as r190
from finalize_r152 import finalize
from identity_r160 import verify_aes
import in2020_backlight_r192 as r192
import in2020_gop_display_r204 as r204
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r202 as r202
import in2020_smmu_persist_r203 as r203
import migration_r157 as migration
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r205-in2020-alert-slider'
PARENT = parent.STAGE
DATE = '2026-11-30'
SCREEN = parent.SCREEN
DATA = parent.data

EDGE_INC = r200.EDGE_INC
SLIDER_BOOT_ARGS = r204.DISPLAY_BOOT_ARGS + ' sm8250-slider-probe=4'

ALERT_SLIDER_PATCHES = (
    'sm8250-alert-slider-id.patch',
    'sm8250-alert-slider-power-id.patch',
    'sm8250-alert-slider-poll-id.patch',
    'sm8250-alert-slider-enable-id.patch',
    'sm8250-alert-slider-range-id.patch',
    'sm8250-alert-slider-samples.patch',
    'sm8250-alert-slider-position.patch',
    'sm8250-alert-slider-ringer.patch',
)

INPUT_C_SOURCES_R205 = r193.INPUT_C_SOURCES + ('Sm8250AlertSlider.c',)

MARKERS = tuple(
    marker.replace(b'r204\0', b'r205\0')
          .replace(b'SMUI204', b'SMUI205')
          .replace(b'SMFB204', b'SMFB205')
          .replace(b'SMSKIP204', b'SMSKIP205')
          .replace(b'SMSMP204', b'SMSMP205')
          .replace(b'SMUSB204', b'SMUSB205')
          .replace(b'SMNONCE204', b'SMNONCE205')
    for marker in r204.MARKERS
) + (
    b'SLIDER probe begin mode=%s\n',
    b'SLIDER sampling armed hz=20',
    b'SLIDER position=%s from=%s',
    b'RINGER205 REPORT pos=%u state=%d status=0x%x\n',
    b'KEY46 CHORD mask=%x\n',
)


def bsd_for_stage(source):
    return (
        r204.bsd_for_stage(source.replace('SMUI205', 'SMUI204'))
        .replace('SMUI204', 'SMUI205')
        .replace('SMSMP204', 'SMSMP205')
        .replace('SMUSB204', 'SMUSB205')
    )


def nonce_for_stage(source):
    return r204.nonce_for_stage(source).replace('SMNONCE204', 'SMNONCE205')


def restore_source(source):
    return r204.restore_source(source).replace('SMSKIP204 PREFS', 'SMSKIP205 PREFS')


def _adapt_armcpu_for_r205(text):
    return (
        r204._adapt_armcpu_for_r204(text)
        .replace('SMSMP204 TOPO', 'SMSMP205 TOPO')
        .replace('SMSMP204 ONLINE', 'SMSMP205 ONLINE')
    )


def gop_display_framebuffer_source_r205(source):
    return (
        r204.gop_display_framebuffer_source(source)
        .replace('SMFB204 SHADOW', 'SMFB205 SHADOW')
        .replace('SMFB204 PRESENT', 'SMFB205 PRESENT')
    )


_ORIG_EXTRACT_DEV = r193._extract_dev_files
_ORIG_INPUT_C_SOURCES = r193.INPUT_C_SOURCES
_ORIG_ADAPT_KEYS = r193._adapt_keys_for_r178_spmi
_ORIG_ADAPT_NHI = r194._adapt_native_hid_input_r194
_ORIG_ADAPT_TH = r194._adapt_touch_hid_cpp_r194


def _extract_dev_files_r205(dest_root):
    """Apply IN2020 touch + physical keys + all 8 ordered Alert Slider patches and adapt Sm8250AlertSlider.c."""
    _ORIG_EXTRACT_DEV(dest_root)
    for pname in ALERT_SLIDER_PATCHES:
        raw = (r193.BETA_PATCHES / pname).read_text()
        parts, cur = [], []
        for line in raw.splitlines(True):
            if line.startswith('diff --git ') or (
                line.startswith('--- ') and (not cur or not cur[-1].startswith('diff --git '))
            ):
                if cur:
                    parts.append(''.join(cur))
                cur = [line]
            else:
                cur.append(line)
        if cur:
            parts.append(''.join(cur))
        selected = [
            p for p in parts
            if '+++ b/bsd/dev/' in p and '+++ b/bsd/dev/kebab_spmi_bus.' not in p
        ]
        if selected:
            res = subprocess.run(
                ['patch', '-p1', '--batch', '--fuzz=0', '-d', str(dest_root)],
                input=''.join(selected), text=True, capture_output=True,
            )
            assert res.returncode == 0, f'{pname} failed:\n{res.stdout}\n{res.stderr}'
    slider_path = dest_root / 'bsd/dev/Sm8250AlertSlider.c'
    slider_path.write_text(_adapt_alert_slider_for_r205(slider_path.read_text()))


def _adapt_keys_for_r205(source):
    """Route Sm8250Keys.c through r178 shared locked SPMI bus while preserving Alert Slider probe/poll/stop & chord log."""
    source = _ORIG_ADAPT_KEYS(source)
    source = once(
        source,
        '    if (!ids_ok || !key_read(keys.pon, KEBAB_SPMI_PON_SUBTYPE, &subtype) || subtype != 4) {\n'
        '        printf("KEY46 failed stage=identity pon=%x up=%x down=%x subtype=%x\\n",\n'
        '            keys.pon, keys.up, keys.down, subtype);\n'
        '    } else {\n'
        '        keys.up_enabled = gpio_ready(keys.up, KEBAB_KEYS_GPIO_UP_RT_STS & ~0xffu);\n'
        '        keys.down_enabled = gpio_ready(keys.down, KEBAB_KEYS_GPIO_DOWN_RT_STS & ~0xffu);\n'
        '        sample_keys(&keys);\n'
        '    }',
        '    sm8250_alert_slider_probe();\n'
        '    if (!ids_ok || !key_read(keys.pon, KEBAB_SPMI_PON_SUBTYPE, &subtype) || subtype != 4) {\n'
        '        printf("KEY46 failed stage=identity pon=%x up=%x down=%x subtype=%x\\n",\n'
        '            keys.pon, keys.up, keys.down, subtype);\n'
        '    } else {\n'
        '        keys.up_enabled = gpio_ready(keys.up, KEBAB_KEYS_GPIO_UP_RT_STS & ~0xffu);\n'
        '        keys.down_enabled = gpio_ready(keys.down, KEBAB_KEYS_GPIO_DOWN_RT_STS & ~0xffu);\n'
        '        sample_keys(&keys);\n'
        '    }\n'
        '    sm8250_alert_slider_stop();',
    )
    source = once(
        source,
        '        if (mask != reported_mask && sm8250_buttons_publish(mask)) {\n'
        '            const unsigned changed = mask ^ reported_mask;\n'
        '            reported_mask = mask;',
        '        if (mask != reported_mask && sm8250_buttons_publish(mask)) {\n'
        '            const unsigned changed = mask ^ reported_mask;\n'
        '            reported_mask = mask;\n'
        '            if ((mask & (mask - 1u)) != 0u) {\n'
        '                printf("KEY46 CHORD mask=%x\\n", mask);\n'
        '            }',
    )
    return source


def _adapt_alert_slider_for_r205(source):
    """Route Sm8250AlertSlider.c ldoc10 check through r178 shared locked SPMI bus and push position updates to HID Report 4."""
    source = once(
        source,
        'unsigned sm8250_alert_slider_position(void);',
        'unsigned sm8250_alert_slider_position(void);\n'
        'extern void sm8250_ringer_publish(unsigned position);',
    )
    # Route slider_power_ready() through r178 shared locked kebab_spmi_bus.c (identical to Sm8250TouchPower.c).
    source = once(
        source,
        'static bool\n'
        'slider_power_ready(void)\n'
        '{\n'
        '    if (spmi.core || spmi.cnfg || spmi.obsrvr || spmi.chnl_mapped) {\n'
        '        printf("SLIDER probe skipped=spmi-in-use\\n");\n'
        '        return false;\n'
        '    }\n'
        '    spmi.core = ml_io_map_unmappable(KEBAB_SPMI_CORE_PA, SpmiCoreSpan, VM_WIMG_IO);\n'
        '    spmi.cnfg = ml_io_map_unmappable(KEBAB_SPMI_CNFG_PA, KEBAB_SPMI_CNFG_SIZE, VM_WIMG_IO);\n'
        '    spmi.obsrvr = ml_io_map_unmappable(KEBAB_SPMI_OBSRV_PA, KEBAB_SPMI_OBSRV_SIZE, VM_WIMG_IO);\n'
        '    vm_offset_t db = ml_io_map_unmappable(CommandDbPa, CommandDbSize, VM_WIMG_IO);\n'
        '    vm_offset_t rsc = ml_io_map_unmappable(RscPa, Window, VM_WIMG_IO);\n'
        '    struct kebab_spmi_match match = {0};\n'
        '    uint32_t matches = 0;\n'
        '    uint8_t type = 0, subtype = 0, lo = 0, hi = 0, en = 0;\n'
        '    bool read = false;\n'
        '    if (spmi.core && spmi.cnfg && spmi.obsrvr &&\n'
        '        kebab_spmi_version_known(kebab_spmi_rd(spmi.core, KEBAB_SPMI_VERSION))) {',
        'static bool\n'
        'slider_power_ready(void)\n'
        '{\n'
        '    if (!kebab_spmi_bus_ready() && !kebab_spmi_bus_init()) {\n'
        '        printf("SLIDER probe skipped=spmi-init\\n");\n'
        '        return false;\n'
        '    }\n'
        '    kebab_spmi_bus_lock();\n'
        '    vm_offset_t db = ml_io_map_unmappable(CommandDbPa, CommandDbSize, VM_WIMG_IO);\n'
        '    vm_offset_t rsc = ml_io_map_unmappable(RscPa, Window, VM_WIMG_IO);\n'
        '    struct kebab_spmi_match match = {0};\n'
        '    uint32_t matches = 0;\n'
        '    uint8_t type = 0, subtype = 0, lo = 0, hi = 0, en = 0;\n'
        '    bool read = false;\n'
        '    if (kebab_spmi_bus_ready() &&\n'
        '        kebab_spmi_version_known(kebab_spmi_bus_version())) {',
    )
    source = once(
        source,
        '    if (spmi.obsrvr) ml_io_unmap(spmi.obsrvr, KEBAB_SPMI_OBSRV_SIZE);\n'
        '    if (spmi.cnfg) ml_io_unmap(spmi.cnfg, KEBAB_SPMI_CNFG_SIZE);\n'
        '    if (spmi.core) ml_io_unmap(spmi.core, SpmiCoreSpan);\n'
        '    spmi.core = spmi.cnfg = spmi.obsrvr = 0;',
        '    kebab_spmi_bus_unlock();',
    )
    # Push committed position directly to HID Report ID 4 (0x0b/0x2e Ringer Switch) when continuous mode commits!
    source = once(
        source,
        '        if (pos) {\n'
        '            if(stream.continuous)__atomic_store_n(&slider_published_position,pos,__ATOMIC_RELEASE);',
        '        if (pos) {\n'
        '            if(stream.continuous) {\n'
        '                __atomic_store_n(&slider_published_position,pos,__ATOMIC_RELEASE);\n'
        '                sm8250_ringer_publish(pos);\n'
        '            }',
    )
    return source


def _adapt_native_hid_input_r205(text):
    """Extend r194 NativeHidInput with Report ID 4 (0x0b/0x2e Ringer Switch) sink + initial sync + higher diag cap."""
    text = _ORIG_ADAPT_NHI(text)

    # Bump KEY46 DISPATCH diag cap from 32 to 256 so extended chord & alert-slider testing stays logged.
    text = once(text, 'if(event && *reinterpret_cast<uintptr_t *>(event)==eventVptr && logged<32)',
                'if(event && *reinterpret_cast<uintptr_t *>(event)==eventVptr && logged<256)')

    # Declare native_ringer_set_sink & sm8250_alert_slider_position.
    text = once(
        text,
        'extern "C" void native_buttons_set_sink(void (*)(void *, uint32_t), void *) __attribute__((weak_import));',
        'extern "C" void native_buttons_set_sink(void (*)(void *, uint32_t), void *) __attribute__((weak_import));\n'
        'extern "C" void native_ringer_set_sink(void (*)(void *, unsigned), void *) __attribute__((weak_import));\n'
        'extern "C" unsigned sm8250_alert_slider_position(void) __attribute__((weak_import));',
    )

    # Add ringer state fields + ringerNotify / ringerAction (sends HID Report ID 4: {4, state}) on buttonsOnly device.
    text = once(
        text,
        '    bool buttonsOnly=false;',
        '    bool buttonsOnly=false;\n'
        '    int lastRingerState=-1;\n'
        '    unsigned pendingRingerPos=0;',
    )
    text = once(
        text,
        '    static void buttonsNotify(void *context,uint32_t mask) {',
        '    static int ringerStateForPos(unsigned pos) {\n'
        '        /* Upper(1)/Middle(2) -> 0 (Silent/Muted); Lower(3) -> 1 (Ring enabled). */\n'
        '        return (pos>=1u && pos<=3u) ? (pos==3u ? 1 : 0) : -1;\n'
        '    }\n'
        '    void sendRingerLocked(unsigned pos) {\n'
        '        const int state=ringerStateForPos(pos);\n'
        '        if(state<0)return;\n'
        '        pendingRingerPos=pos;\n'
        '        if(!hasEventDriverCached())return;\n'
        '        if(state==lastRingerState)return;\n'
        '        unsigned char report[]={4,static_cast<unsigned char>(state?1:0)};\n'
        '        IOBufferMemoryDescriptor *buffer=IOBufferMemoryDescriptor::withBytes(report,sizeof(report),kIODirectionNone);\n'
        '        IOReturn result=buffer?handleReport(buffer,0,0):kIOReturnNoMemory;\n'
        '        OSSafeReleaseNULL(buffer);\n'
        '        if(result==kIOReturnSuccess)lastRingerState=state;\n'
        '        printf("RINGER205 REPORT pos=%u state=%d status=0x%x\\n",pos,state,(unsigned)result);\n'
        '    }\n'
        '    static void ringerNotify(void *context,unsigned pos) {\n'
        '        NativeHidInput *self=static_cast<NativeHidInput *>(context);\n'
        '        if(self && self->inputLoop)self->inputLoop->runAction(&NativeHidInput::ringerAction,self,reinterpret_cast<void *>(uintptr_t(pos)));\n'
        '    }\n'
        '    static IOReturn ringerAction(OSObject *owner,void *posArg,void *,void *,void *) {\n'
        '        NativeHidInput *self=OSDynamicCast(NativeHidInput,owner);if(!self)return kIOReturnSuccess;\n'
        '        if(self->buttonsOnly && !self->eventDriverFound)native_hid_buttons_checkpoint(self);\n'
        '        self->sendRingerLocked(static_cast<unsigned>(uintptr_t(posArg)));\n'
        '        return kIOReturnSuccess;\n'
        '    }\n'
        '    static void buttonsNotify(void *context,uint32_t mask) {',
    )
    text = once(
        text,
        '        if(self->buttonsOnly){native_hid_buttons_checkpoint(self);self->hasEventDriverCached();source->setTimeoutMS(1000);return;}',
        '        if(self->buttonsOnly){\n'
        '            native_hid_buttons_checkpoint(self);\n'
        '            if(self->hasEventDriverCached()){\n'
        '                unsigned pos=self->pendingRingerPos;\n'
        '                if(!pos && &sm8250_alert_slider_position)pos=sm8250_alert_slider_position();\n'
        '                if(pos)self->sendRingerLocked(pos);\n'
        '            }\n'
        '            source->setTimeoutMS(200);return;\n'
        '        }',
    )
    text = once(
        text,
        '        if(buttonsOnly && &native_buttons_set_sink)native_buttons_set_sink(&NativeHidInput::buttonsNotify,this);',
        '        if(buttonsOnly && &native_buttons_set_sink)native_buttons_set_sink(&NativeHidInput::buttonsNotify,this);\n'
        '        if(buttonsOnly && &native_ringer_set_sink)native_ringer_set_sink(&NativeHidInput::ringerNotify,this);',
    )
    text = once(
        text,
        '        if(buttonsOnly && &native_buttons_set_sink)native_buttons_set_sink(nullptr,nullptr);',
        '        if(buttonsOnly && &native_buttons_set_sink)native_buttons_set_sink(nullptr,nullptr);\n'
        '        if(buttonsOnly && &native_ringer_set_sink)native_ringer_set_sink(nullptr,nullptr);',
    )
    return text


def _adapt_touch_hid_cpp_r205(text):
    """Add native_ringer_set_sink / sm8250_ringer_publish alongside buttons sink in Sm8250TouchHid.cpp."""
    text = _ORIG_ADAPT_TH(text)
    text = once(
        text,
        'ButtonSink buttonSink;\n'
        'IOService *buttonDevice;',
        'ButtonSink buttonSink;\n'
        'IOService *buttonDevice;\n'
        'using RingerSink = void (*)(void *, unsigned);\n'
        'RingerSink ringerSink;\n'
        'IOService *ringerDevice;',
    )
    text = once(
        text,
        'extern "C" void native_buttons_set_sink(ButtonSink callback, void *context)',
        'extern "C" void native_ringer_set_sink(RingerSink callback, void *context)\n'
        '{\n'
        '    if (!sinkLock) return;\n'
        '    IOLockLock(sinkLock);\n'
        '    ringerSink = callback;\n'
        '    ringerDevice = static_cast<IOService *>(context);\n'
        '    IOLockUnlock(sinkLock);\n'
        '}\n\n'
        'extern "C" void sm8250_ringer_publish(unsigned position)\n'
        '{\n'
        '    if (!sinkLock) return;\n'
        '    IOLockLock(sinkLock);\n'
        '    RingerSink callback = ringerSink;\n'
        '    IOService *device = ringerDevice;\n'
        '    if (device) device->retain();\n'
        '    IOLockUnlock(sinkLock);\n'
        '    if (callback && device) callback(device, position);\n'
        '    if (device) device->release();\n'
        '}\n\n'
        'extern "C" void native_buttons_set_sink(ButtonSink callback, void *context)',
    )
    return text


def compile_input_stack_r205(scope):
    """Compile r205 IN2020 input stack (Touch + Physical Keys + 3-position IST8801 Alert Slider -> HID Report 4)."""
    r193._extract_dev_files = _extract_dev_files_r205
    r193.INPUT_C_SOURCES = INPUT_C_SOURCES_R205
    r193._adapt_keys_for_r178_spmi = _adapt_keys_for_r205
    r194._adapt_native_hid_input_r194 = _adapt_native_hid_input_r205
    r194._adapt_touch_hid_cpp_r194 = _adapt_touch_hid_cpp_r205
    try:
        r194.compile_input_stack_r194(scope)
    finally:
        r193._extract_dev_files = _ORIG_EXTRACT_DEV
        r193.INPUT_C_SOURCES = _ORIG_INPUT_C_SOURCES
        r193._adapt_keys_for_r178_spmi = _ORIG_ADAPT_KEYS
        r194._adapt_native_hid_input_r194 = _ORIG_ADAPT_NHI
        r194._adapt_touch_hid_cpp_r194 = _ORIG_ADAPT_TH

    scope['new'](scope['E'] / 'alert-slider-r205.json', dict(
        slider_patches=list(ALERT_SLIDER_PATCHES),
        c_sources=list(INPUT_C_SOURCES_R205),
        report_id=4,
        usage_page='0x0b',
        usage='0x2e',
        policy='up(1)/middle(2)=0(silent), down(3)=1(ring)',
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
        adapter_transform=r203.fastboot_cdc_persist_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return orig_prelink(command, roots)

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_aes_slider_smmu_and_gop(config):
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
        compile_input_stack_r205(config)
        r203.compile_smmu_audit_r203(config)
        r204.compile_gop_display_r204(config)

    scope['build_20h392_aes'] = build_aes_slider_smmu_and_gop

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r205(gop(source)) + '\n' + panel

    r203.compile_ufs_persist_r203(scope)
    r203.compile_persist_ramdata_r203(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r205
    try:
        r200.compile_smp8_edge_objects(scope)
    finally:
        r200._adapt_armcpu_for_edge = orig_adapt

    r192.install_sandbox_grant_hook(scope)
    work_interval_r149.work_interval_source = r194.work_interval_ca_policy_source


def build_stage():
    assert EDGE_INC.is_dir() and (EDGE_INC / 'assym.s').is_file()
    with tempfile.TemporaryDirectory(prefix='r205-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = r202._prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = r202._make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                r203.launch_for_stage, SCREEN.base.cga.exit_source,
                restore_transform=restore_source,
                provider_transform=SCREEN.base.quiet.provider_source,
                nonce_transform=nonce_for_stage,
                data_bytes=DATA_BYTES, qualify_data=qualify,
            )
        finally:
            subprocess.run = r200._ORIG_SUBPROCESS_RUN


def package_stage():
    import runpy as _runpy
    from package_r127 import once as p_once
    from package_r132 import read_plan

    orig_run_path = _runpy.run_path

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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {SLIDER_BOOT_ARGS}'))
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
    _runpy.run_path = wrapped_run_path
    try:
        exec(compile(recipe, str(path), 'exec'), {
            '__file__': __file__, '__name__': '__main__',
            'ADDITIONAL': r193.ADDITIONAL_EXECUTABLES,
            'TREE_TRANSFORM': r190.chosen_adt,
            'READ_PLAN': read_plan,
        })
    finally:
        _runpy.run_path = orig_run_path


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls
    from package_r151 import PROPERTY as CHOSEN_PROP, VALUE as CHOSEN_VAL

    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r205-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r205-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r205 {SLIDER_BOOT_ARGS}')
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
    assert after['additional_apple_executables'] == r193.ADDITIONAL_EXECUTABLES
    assert r193.HID_BUNDLE in prelink_plan['components']
    assert r193.HID_DRIVER_BUNDLE in prelink_plan['codeless_components']
    assert prelink_plan['original_executable_sha256'][r193.HID_BUNDLE] == r193.HID_EXEC_SHA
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

    with tempfile.TemporaryDirectory(prefix='r205-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r205.fat')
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
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions', b'SBDontLockEver', b'SBDontLockAfterCrash'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r205')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        for caller, targets in {
            '_sm8250_alert_slider_poll': ('_sm8250_ringer_publish',),
            '_sm8250_alert_slider_probe': ('_slider_power_ready', '_slider_identify', '_slider_stream_prepare'),
            '_slider_power_ready': ('_kebab_spmi_bus_lock', '_kebab_spmi_scan', '_kebab_spmi_bus_unlock'),
            '_in2020_gop_presenter_start': ('_native_gop_presenter_create', '_native_gop_presenter_set_source'),
            '__ZN6ArmCpu11startThreadEPvi': ('_cpu_to_processor', '_thread_bind', '_lck_mtx_lock', '_processor_start', '_lck_mtx_unlock'),
            '_in2020_smmu_audit_boot': ('_ArmSmmu4KBuild', '_ArmSmmu4KAuditDeclaredContext', '_ArmSmmu4KBindMmio'),
        }.items():
            sites = V['branch_sites'](native, caller, include_tail=True)
            for target in targets:
                assert sites.get(target), (caller, target, sorted(sites))
                assert all(BASE['at'](kbytes, a, 4) == BASE['at'](raw_native, a, 4) for a in sites[target])

        EXPECTED_AMP_EDGE_STARTUPS = {
            (1, 0, '_kernel_startup_tunable_init', '___startup_TUNABLES_spec_vm_compressor_ebound'),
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
            parent.verify(active, work, native, kbytes)
        finally:
            _d180.startup_shape = orig_startup_shape

        nm_out = subprocess.check_output(['/usr/bin/llvm-nm', native], text=True)
        for sym in (
            '_sm8250_alert_slider_probe',
            '_sm8250_alert_slider_poll',
            '_sm8250_alert_slider_stop',
            '_sm8250_alert_slider_position',
            '_sm8250_ringer_publish',
            '_native_ringer_set_sink',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'alert-slider-r205-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=SLIDER_BOOT_ARGS,
            slider_mode=4,
            hid_report_id=4,
            usage_page='0x0b',
            usage='0x2e',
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
    print('r205 host verification passed:', after['sha256'])


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': partial(DATA.efi, STAGE),
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r203-sm8250-smmu-persist',
            ('r185-qsee-dma', 'r204-sm8250-gop-display', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
