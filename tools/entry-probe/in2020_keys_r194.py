"""Order 4b (Input): Dedicated built-in HID Buttons device (AppleM68Buttons 0x0b/0x01 + 0x0c/0x01) + Touch 0xb0019 + SMP fastboot + CA_CLIENT work-interval."""
import difflib
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from build_r183_data import DATA_BYTES, qualify
from compile_r119 import compile_replacement
from compile_r134 import once
from compile_r136 import SLIDE
import compile_r149 as work_interval_r149
import fast_desktop_home_r190 as r190
import fast_desktop_r189 as r189
from finalize_r152 import finalize
from identity_r160 import verify_aes
import in2020_backlight_r192 as r192
import in2020_input_r193 as r193
import migration_r157 as migration
import qsee_dma_r185 as parent
import sm8250_smp_r191 as r191


HERE = Path(__file__).resolve().parent
STAGE = 'r194-in2020-keys'
PARENT = parent.STAGE
DATE = '2026-11-29'
SCREEN = parent.SCREEN
DATA = parent.data

INPUT_BOOT_ARGS = r193.INPUT_BOOT_ARGS

MARKERS = tuple(
    marker.replace(b'r193\0', b'r194\0')
          .replace(b'SMUI193', b'SMUI194')
          .replace(b'SMFB193', b'SMFB194')
          .replace(b'SMSKIP193', b'SMSKIP194')
          .replace(b'SMSMP193', b'SMSMP194')
    for marker in r193.MARKERS
) + (
    b'KEY46 HID device started=%u\n',
    b'KEY46 HID driver ready pp=%u pu=%u bi=%u\n',
    b'KEY46-DIAG 20H392 installed\n',
    b'KEY46 DISPATCH type=%u page=%x usage=%x down=%d\n',
)


def restore_source(source):
    return r190.restore_source(source).replace('SMSKIP190 PREFS', 'SMSKIP194 PREFS')


def bsd_for_stage(source):
    return (r191.bsd_for_stage(source.replace('SMUI194', 'SMUI191'))
            .replace('SMUI191', 'SMUI194')
            .replace('SMSMP191 STATE', 'SMSMP194 STATE'))


def input_framebuffer_source(source):
    return (r193.input_framebuffer_source(source)
            .replace('SMFB193 SHADOW', 'SMFB194 SHADOW')
            .replace('SMFB193 PRESENT', 'SMFB194 PRESENT'))


def smp_fastboot_cdc_source(adapter):
    """Bind fastboot_cdc_worker to master_cpu so qcom_usb_debug_wait_drained succeeds on 4-core SMP."""
    adapter = SCREEN.cdc_source(adapter)
    adapter = once(
        adapter,
        '#include <kern/thread.h>',
        '#include <kern/thread.h>\n'
        '#include <kern/cpu_number.h>\n'
        '#include <kern/processor.h>\n'
        '#include <kern/sched_prim.h>',
    )
    adapter = once(
        adapter,
        'extern int qcom_usb_debug_wait_drained(unsigned int);',
        'extern int qcom_usb_debug_wait_drained(unsigned int);\n'
        'extern processor_t thread_bind(processor_t);',
    )
    adapter = once(
        adapter,
        '    while (!panic_active()) {',
        '    processor_t master = cpu_to_processor(master_cpu);\n'
        '    if (master != PROCESSOR_NULL) {\n'
        '        thread_bind(master);\n'
        '        thread_block(THREAD_CONTINUE_NULL);\n'
        '    }\n'
        '    while (!panic_active()) {',
    )
    return adapter


_ORIG_WI_SOURCE = work_interval_r149.work_interval_source


def work_interval_ca_policy_source(original):
    """Enable 20H392 CREATE2 CA_CLIENT policy (GF 0415) on IN2020_BOARD to prevent SpringBoard abort."""
    source = _ORIG_WI_SOURCE(original)
    guard = '#if defined(KEBAB)'
    both = '#if defined(KEBAB) || defined(IN2020_BOARD)'
    source = once(
        source,
        guard + '\n\t\t/* Match fixed20H392 CREATE2 type policy',
        both + '\n\t\t/* Match fixed20H392 CREATE2 type policy',
    )
    source = once(
        source,
        guard + '\n\t\tif (type == WORK_INTERVAL_TYPE_CA_CLIENT)',
        both + '\n\t\tif (type == WORK_INTERVAL_TYPE_CA_CLIENT)',
    )
    return source


def _adapt_native_hid_input_r194(text):
    """Adapt NativeHidInput.cpp: separate dedicated Built-In Buttons HID device + Touch 0xb0019 + keys dispatch log."""
    text = r193._adapt_native_hid_input(text)

    off_slot7 = r193.DONOR_HID_DRIVER_VPTR - r193.DONOR_HID_DRIVER_SLOT7
    off_dispatch = r193.DONOR_HID_DRIVER_VPTR - r193.DONOR_HID_DRIVER_DISPATCH
    ev_delta = r193.DONOR_HID_EVENT_VPTR - r193.DONOR_HID_DRIVER_VPTR

    # 1. Declare buttons checkpoint callback
    text = once(
        text,
        'extern "C" void native_hid_live_checkpoint(IOService *);',
        'extern "C" void native_hid_live_checkpoint(IOService *);\n'
        'extern "C" void native_hid_buttons_checkpoint(IOService *);',
    )

    # 2. Add AppleM68Buttons-matched buttonsDescriptor (Telephony 0x0b/0x01 + Consumer 0x0c/0x01)
    #    Collection 1 (0x0b/0x01): PrimaryUsagePage=0x0b, PrimaryUsage=0x01 -> matches unmodified 20H392
    #    IOHIDEventDriver "HID Buttons" personality AND AppleM68Buttons (0x0b/0x01 + 0x0c/0x01).
    #    Collection 2 (0x0c/0x01): Report ID 2 Consumer buttons (Menu 0x40, Power 0x30, VolUp 0xe9, VolDown 0xea).
    text = once(
        text,
        'static const unsigned char descriptor[]={',
        'static const unsigned char buttonsDescriptor[]={\n'
        '    0x05,0x0b,0x09,0x01,0xa1,0x01,\n'
        '    0x85,0x04,0x09,0x2e,0x15,0x00,0x25,0x01,\n'
        '    0x75,0x01,0x95,0x01,0x81,0x02,\n'
        '    0x75,0x07,0x95,0x01,0x81,0x03,0xc0,\n'
        '    0x05,0x0c,0x09,0x01,0xa1,0x01,\n'
        '    0x85,0x02,0x09,0x40,0x09,0x30,0x09,0xe9,0x09,0xea,0x15,0x00,0x25,0x01,\n'
        '    0x75,0x01,0x95,0x04,0x81,0x02,\n'
        '    0x75,0x04,0x95,0x01,0x81,0x03,0xc0\n'
        '};\n'
        'static const unsigned char descriptor[]={',
    )

    # 3. Upgrade edge::dispatch to also set 0xb0019 (DisplayIntegrated, 20H392 EDGE-GESTURES-0543) on parent & children,
    #    and 0xb0018 (child event mask, EDGE-GESTURES-0544) on parent when any child starts at an edge.
    text = once(
        text,
        'kTouch=0xB0009,kMaskTouch=2,kFromEdgeTip=0x800};',
        'kTouch=0xB0009,kChildMask=0xB0018,kDisplayInt=0xB0019,kMaskTouch=2,kFromEdgeTip=0x800};',
    )
    text = once(
        text,
        '    const bool edged=fromEdge[index];\n'
        '    if(edged)call<void,uint32_t,int32_t,IOOptionBits>(child,kSetInteger,kMask,(int32_t)(mask|kFromEdgeTip),0);',
        '    call<void,uint32_t,int32_t,IOOptionBits>(child,kSetInteger,kDisplayInt,1,0);\n'
        '    const bool edged=fromEdge[index];\n'
        '    if(edged)call<void,uint32_t,int32_t,IOOptionBits>(child,kSetInteger,kMask,(int32_t)(mask|kFromEdgeTip),0);',
    )
    text = once(
        text,
        '    if(event && *reinterpret_cast<uintptr_t *>(event)==eventVptr && call<uint32_t,IOOptionBits>(event,kGetType,0)==kDigitizer) {\n'
        '        OSArray *children=*reinterpret_cast<OSArray **>(reinterpret_cast<uint8_t *>(event)+24);',
        '    if(event && *reinterpret_cast<uintptr_t *>(event)==eventVptr && call<uint32_t,IOOptionBits>(event,kGetType,0)==kDigitizer) {\n'
        '        call<void,uint32_t,int32_t,IOOptionBits>(event,kSetInteger,kDisplayInt,1,0);\n'
        '        OSArray *children=*reinterpret_cast<OSArray **>(reinterpret_cast<uint8_t *>(event)+24);',
    )
    text = once(
        text,
        '            if(any) {\n'
        '                const uint32_t mask=(uint32_t)call<int32_t,uint32_t,IOOptionBits>(event,kGetInteger,kMask,0);\n'
        '                call<void,uint32_t,int32_t,IOOptionBits>(event,kSetInteger,kMask,(int32_t)(mask|kFromEdgeTip),0);\n'
        '            }',
        '            if(any) {\n'
        '                const uint32_t mask=(uint32_t)call<int32_t,uint32_t,IOOptionBits>(event,kGetInteger,kMask,0);\n'
        '                call<void,uint32_t,int32_t,IOOptionBits>(event,kSetInteger,kMask,(int32_t)(mask|kFromEdgeTip),0);\n'
        '                const uint32_t cmask=(uint32_t)call<int32_t,uint32_t,IOOptionBits>(event,kGetInteger,kChildMask,0);\n'
        '                call<void,uint32_t,int32_t,IOOptionBits>(event,kSetInteger,kChildMask,(int32_t)(cmask|kFromEdgeTip),0);\n'
        '            }',
    )

    # 4. Add keys_diag namespace to observe dispatched type=3 button events from activeButtons' IOHIDEventDriver!
    keys_diag_code = (
        '}  // namespace edge\n'
        'namespace keys_diag {\n'
        f'enum {{kSlots={r193.DONOR_HID_DRIVER_SLOTS},kDispatch=198,kGetType=18,kGetInteger=23}};\n'
        'static uintptr_t originalDispatch;\n'
        'static uintptr_t eventVptr;\n'
        'static unsigned logged;\n'
        'template <typename R,typename... A> static R call(void *object,unsigned slot,A... args) {\n'
        '    return reinterpret_cast<R (*)(void *,A...)>((*reinterpret_cast<uintptr_t **>(object))[slot])(object,args...);\n'
        '}\n'
        'static void dispatch(IOService *self,OSObject *event,IOOptionBits options) {\n'
        '    if(event && *reinterpret_cast<uintptr_t *>(event)==eventVptr && logged<32) {\n'
        '        const uint32_t type=call<uint32_t,IOOptionBits>(event,kGetType,0);\n'
        '        if(type==3) {\n'
        '            const uint32_t page=(uint32_t)call<int32_t,uint32_t,IOOptionBits>(event,kGetInteger,0x30000,0);\n'
        '            const uint32_t usage=(uint32_t)call<int32_t,uint32_t,IOOptionBits>(event,kGetInteger,0x30001,0);\n'
        '            const int32_t down=call<int32_t,uint32_t,IOOptionBits>(event,kGetInteger,0x30002,0);\n'
        '            ++logged;\n'
        '            printf("KEY46 DISPATCH type=%u page=%x usage=%x down=%d\\n",type,page,usage,down);\n'
        '        }\n'
        '    }\n'
        '    reinterpret_cast<void (*)(IOService *,OSObject *,IOOptionBits)>(originalDispatch)(self,event,options);\n'
        '}\n'
        'static void install(IORegistryEntry *driver) {\n'
        '    if(originalDispatch || !driver)return;\n'
        '    uintptr_t *table=*reinterpret_cast<uintptr_t **>(driver);\n'
        '    const uintptr_t address=reinterpret_cast<uintptr_t>(table);\n'
        f'    if(table[7]!=address-{off_slot7:#x} || table[kDispatch]!=address-{off_dispatch:#x}) {{\n'
        '        printf("KEY46-DIAG 20H392 driver ABI refused\\n");return;\n'
        '    }\n'
        '    uintptr_t *storage=static_cast<uintptr_t *>(IOMalloc((kSlots+2)*sizeof(uintptr_t)));\n'
        '    if(!storage)return;\n'
        '    memcpy(storage,table-2,(kSlots+2)*sizeof(uintptr_t));\n'
        '    uintptr_t *copy=storage+2;\n'
        f'    eventVptr=address+{ev_delta:#x};\n'
        '    originalDispatch=copy[kDispatch];copy[kDispatch]=(uintptr_t)&dispatch;\n'
        '    __asm__ volatile("dmb ish":::"memory");\n'
        '    *reinterpret_cast<uintptr_t **>(driver)=copy;\n'
        '    printf("KEY46-DIAG 20H392 installed\\n");\n'
        '}\n'
        '}  // namespace keys_diag\n'
    )
    text = once(text, '}  // namespace edge\n', keys_diag_code)

    # 5. Add buttonsOnly mode to NativeHidInput: clean separation between Touch and Physical Buttons!
    text = once(
        text,
        '    bool touchOnly=false;',
        '    bool touchOnly=false;\n'
        '    bool buttonsOnly=false;',
    )
    text = once(
        text,
        '    static IOReturn buttonsAction(OSObject *owner,void *mask,void *,void *,void *) {\n'
        '        NativeHidInput *self=OSDynamicCast(NativeHidInput,owner);if(!self)return kIOReturnSuccess;\n'
        '        self->buttons=static_cast<uint8_t>(uintptr_t(mask)&0xe);\n'
        '        if(!self->hasEventDriverCached())return kIOReturnSuccess;',
        '    static IOReturn buttonsAction(OSObject *owner,void *mask,void *,void *,void *) {\n'
        '        NativeHidInput *self=OSDynamicCast(NativeHidInput,owner);if(!self)return kIOReturnSuccess;\n'
        '        self->buttons=static_cast<uint8_t>(uintptr_t(mask)&0xe);\n'
        '        if(self->buttonsOnly && !self->eventDriverFound)native_hid_buttons_checkpoint(self);\n'
        '        if(!self->hasEventDriverCached())return kIOReturnSuccess;',
    )
    text = once(
        text,
        '            if(driver && (touchEnabled || touchOnly))edge::install(driver);',
        '            if(driver && buttonsOnly)keys_diag::install(driver);\n'
        '            else if(driver && (touchEnabled || touchOnly))edge::install(driver);',
    )
    text = once(
        text,
        '        native_hid_live_checkpoint(self);\n'
        '        if(self->touchOnly||self->touchEnabled)self->touchSend();\n'
        '        if(self->touchOnly){source->setTimeoutMS(1000);return;}',
        '        if(self->buttonsOnly){native_hid_buttons_checkpoint(self);self->hasEventDriverCached();source->setTimeoutMS(1000);return;}\n'
        '        native_hid_live_checkpoint(self);\n'
        '        if(self->touchOnly||self->touchEnabled)self->touchSend();\n'
        '        if(self->touchOnly){source->setTimeoutMS(1000);return;}',
    )
    text = once(
        text,
        '    void setTouchOnly() {touchOnly=true;}',
        '    void setTouchOnly() {touchOnly=true;}\n'
        '    void setButtonsOnly() {buttonsOnly=true;}',
    )
    text = once(
        text,
        '    OSString *newTransportString() const override {return OSString::withCString((touchOnly||touchEnabled)?"I2C":"Virtual");}',
        '    OSString *newTransportString() const override {return OSString::withCString(buttonsOnly?"SPMI":((touchOnly||touchEnabled)?"I2C":"Virtual"));}',
    )
    text = once(
        text,
        '    OSString *newProductString() const override {return OSString::withCString(touchOnly?"Offline touch digitizer":"Offline HID input probe");}',
        '    OSString *newProductString() const override {return OSString::withCString(buttonsOnly?"IN2020 physical buttons":(touchOnly?"Offline touch digitizer":"Offline HID input probe"));}',
    )
    text = once(
        text,
        '        if(touchOnly){size=sizeof(touchDescriptor);memcpy(combined,touchDescriptor,size);}',
        '        if(buttonsOnly){size=sizeof(buttonsDescriptor);memcpy(combined,buttonsDescriptor,size);}\n'
        '        else if(touchOnly){size=sizeof(touchDescriptor);memcpy(combined,touchDescriptor,size);}',
    )
    text = once(
        text,
        '        unsigned touch=0;\n'
        '        touchEnabled=PE_parse_boot_argn("sheng-touch-hid",&touch,sizeof(touch)) && touch==1;\n'
        '        // DigitizerCollectionDispatch: IOHIDEventDriver (setDigitizerProperties) reads it up the service plane and then sends each\n'
        '        // report\'s fingers as one digitizer collection with a child per finger. Without it a touch screen gets one event per finger,\n'
        '        // and backboardd takes each as the whole touch set, so no two fingers are ever down together for UIKit (no pinch, no\n'
        '        // multi-finger or system gestures).\n'
        '        if(touchOnly||touchEnabled){setProperty("Built-In",true);setProperty("DisplayIntegrated",true);setProperty("DigitizerCollectionDispatch",true);}',
        '        unsigned touch=0;\n'
        '        touchEnabled=!buttonsOnly && PE_parse_boot_argn("sheng-touch-hid",&touch,sizeof(touch)) && touch==1;\n'
        '        if(buttonsOnly){setProperty("Built-In",true);}\n'
        '        else if(touchOnly||touchEnabled){setProperty("Built-In",true);setProperty("DisplayIntegrated",true);setProperty("DigitizerCollectionDispatch",true);}',
    )
    # Only the dedicated buttonsOnly device owns the physical button sink!
    text = once(
        text,
        '        if(!touchOnly && &native_buttons_set_sink)native_buttons_set_sink(&NativeHidInput::buttonsNotify,this);',
        '        if(buttonsOnly && &native_buttons_set_sink)native_buttons_set_sink(&NativeHidInput::buttonsNotify,this);',
    )
    text = once(
        text,
        '        if(!touchOnly && &native_buttons_set_sink)native_buttons_set_sink(nullptr,nullptr);',
        '        if(buttonsOnly && &native_buttons_set_sink)native_buttons_set_sink(nullptr,nullptr);',
    )
    text = once(
        text,
        'extern "C" IOService *native_hid_touch_allocate(void) {NativeHidInput *device=new NativeHidInput;if(device)device->setTouchOnly();return device;}',
        'extern "C" IOService *native_hid_touch_allocate(void) {NativeHidInput *device=new NativeHidInput;if(device)device->setTouchOnly();return device;}\n'
        'extern "C" IOService *native_hid_buttons_allocate(void) {NativeHidInput *device=new NativeHidInput;if(device)device->setButtonsOnly();return device;}',
    )
    return text


def _adapt_touch_hid_cpp_r194(text):
    """Start both activeDigitizer (Touch) and activeButtons (Dedicated 0x0b/0x01+0x0c/0x01 Buttons)."""
    text = r193._adapt_touch_hid_cpp(text)
    text = once(
        text,
        'extern "C" IOService *native_hid_input_allocate(void);',
        'extern "C" IOService *native_hid_input_allocate(void);\n'
        'extern "C" IOService *native_hid_buttons_allocate(void);',
    )
    text = once(
        text,
        'IOService *activeDigitizer;',
        'IOService *activeDigitizer;\n'
        'IOService *activeButtons;',
    )
    # Do NOT start sm8250_keys_start() from Touch's checkpoint; add dedicated native_hid_buttons_checkpoint!
    text = once(
        text,
        '    printf("TOUCH44 HID ready\\n");\n'
        '    sm8250_keys_start();\n'
        '}',
        '    printf("TOUCH44 HID ready\\n");\n'
        '}\n\n'
        'extern "C" void native_hid_buttons_checkpoint(IOService *device)\n'
        '{\n'
        '    static IORegistryEntry *published;\n'
        '    IORegistryEntry *driver = eventDriver(device, 4);\n'
        '    if (!driver || driver == published) return;\n'
        '    driver->setProperty("Built-In", kOSBooleanTrue);\n'
        '    if (IORegistryEntry *interface = driver->getParentEntry(gIOServicePlane)) {\n'
        '        interface->setProperty("Built-In", kOSBooleanTrue);\n'
        '    }\n'
        '    OSNumber *pp = OSDynamicCast(OSNumber, driver->getProperty("PrimaryUsagePage"));\n'
        '    OSNumber *pu = OSDynamicCast(OSNumber, driver->getProperty("PrimaryUsage"));\n'
        '    OSBoolean *bi = OSDynamicCast(OSBoolean, driver->getProperty("Built-In"));\n'
        '    published = driver;\n'
        '    printf("KEY46 HID driver ready pp=%u pu=%u bi=%u\\n",\n'
        '           pp ? (unsigned)pp->unsigned32BitValue() : 0u,\n'
        '           pu ? (unsigned)pu->unsigned32BitValue() : 0u,\n'
        '           bi ? (unsigned)bi->isTrue() : 0u);\n'
        '    sm8250_keys_start();\n'
        '}',
    )
    # Start dedicated activeButtons right alongside activeDigitizer on IOHIDResource!
    text = once(
        text,
        '            if (attached && device->start(resource)) {\n'
        '                activeDigitizer = device;\n'
        '            } else {\n'
        '                if (attached) device->detach(resource);\n'
        '                OSSafeReleaseNULL(device);\n'
        '            }\n'
        '        }\n'
        '    }\n'
        '    resource->release();\n'
        '    printf("TOUCH44 HID device started=%u\\n", activeDigitizer != nullptr);',
        '            if (attached && device->start(resource)) {\n'
        '                activeDigitizer = device;\n'
        '            } else {\n'
        '                if (attached) device->detach(resource);\n'
        '                OSSafeReleaseNULL(device);\n'
        '            }\n'
        '            unsigned buttons = 0;\n'
        '            if (PE_parse_boot_argn("sheng-buttons", &buttons, sizeof(buttons)) && buttons == 1) {\n'
        '                IOService *btns = native_hid_buttons_allocate();\n'
        '                const bool bInit = btns && btns->metaCast("IOHIDDevice") && btns->init();\n'
        '                const bool bAttach = bInit && btns->attach(resource);\n'
        '                if (bAttach && btns->start(resource)) {\n'
        '                    activeButtons = btns;\n'
        '                } else {\n'
        '                    if (bAttach) btns->detach(resource);\n'
        '                    OSSafeReleaseNULL(btns);\n'
        '                }\n'
        '            }\n'
        '        }\n'
        '    }\n'
        '    resource->release();\n'
        '    printf("TOUCH44 HID device started=%u\\n", activeDigitizer != nullptr);\n'
        '    printf("KEY46 HID device started=%u\\n", activeButtons != nullptr);',
    )
    return text


def compile_input_stack_r194(scope):
    """Compile r194 IN2020 input stack (Touch + dedicated Built-In Buttons) + 20H392 CA_CLIENT work-interval policy."""
    methods = r193._qualify_donor_20h392_hid()
    work = scope['w'] / 'in2020-input'
    r193._extract_dev_files(work)
    dev_dir = work / 'bsd/dev'
    spmi_headers = scope['w'] / 'fastboot-cdc'

    tp_path = dev_dir / 'Sm8250TouchPower.c'
    tp_before = tp_path.read_text()
    tp_after = r193._adapt_touch_power_for_r178_spmi(tp_before)
    tp_path.write_text(tp_after)

    keys_path = dev_dir / 'Sm8250Keys.c'
    keys_before = keys_path.read_text()
    keys_after = r193._adapt_keys_for_r178_spmi(keys_before)
    keys_path.write_text(keys_after)

    # Compile C drivers
    c_record = scope['OBJ'] / 'bsd/DEVELOPMENT/kern_exec.o.json'
    c_flags, c_cwd = scope['mb'].compile_flags(json.loads(c_record.read_text().strip().rstrip(',')))
    c_base = [f for f in c_flags if not f.startswith('-W')]
    c_objs = {}
    replacements = {
        'KebabRpmhVrm.c': scope['OBJ'] / 'bsd/DEVELOPMENT/kebab_rpmh_vrm.o',
        'KebabKeys.c': scope['OBJ'] / 'bsd/DEVELOPMENT/kebab_keys_core.o',
    }
    for name in r193.INPUT_C_SOURCES:
        src = dev_dir / name
        obj = src.with_suffix('.o')
        scope['run'](
            'compile-r194-' + src.stem,
            c_base + ['-I', dev_dir, '-I', spmi_headers, '-Wno-everything', '-mgeneral-regs-only',
                      '-c', src, '-o', obj],
            c_cwd,
        )
        if name in replacements:
            orig_obj = replacements[name]
            assert orig_obj in scope['inputs'] and orig_obj not in scope['compiled'], orig_obj
            scope['compiled'][orig_obj] = obj
        else:
            scope['inputs'].append(obj)
        c_objs[name] = scope['sha'](obj.read_bytes())

    # Record 20H392 CA_CLIENT work-interval diff (compiled cleanly via compile_r149 hook)
    wi_raw = (scope['source'] / work_interval_r149.WORK_INTERVAL).read_text()
    wi_before = _ORIG_WI_SOURCE(wi_raw)
    wi_after = work_interval_ca_policy_source(wi_raw)

    # Compile C++ HID drivers (Touch + dedicated Built-In Buttons) + exact 20H392 bindings
    hid_dir = work / 'hid'
    hid_dir.mkdir()
    (hid_dir / 'OriginalHidDeviceABI.h').write_text(r193._generate_hid_abi_header())
    (hid_dir / 'Sm8250TouchFrame.h').write_bytes((r193.BETA_PACKAGE / 'Sm8250TouchFrame.h').read_bytes())

    raw_native_hid = (r193.BETA_PACKAGE / 'NativeHidInput.cpp').read_text()
    adapted_hid = _adapt_native_hid_input_r194(raw_native_hid)
    native_hid_src = hid_dir / 'NativeHidInput.cpp'
    native_hid_src.write_text(adapted_hid)

    raw_touch_hid = (r193.BETA_PACKAGE / 'Sm8250TouchHid.cpp').read_text()
    adapted_touch_hid = _adapt_touch_hid_cpp_r194(raw_touch_hid)
    touch_hid_src = hid_dir / 'Sm8250TouchHid.cpp'
    touch_hid_src.write_text(adapted_touch_hid)

    (scope['E'] / 'in2020-keys-r194.patch').write_text(
        ''.join(difflib.unified_diff(
            r193._adapt_native_hid_input(raw_native_hid).splitlines(True), adapted_hid.splitlines(True),
            'a/NativeHidInput.r193.cpp', 'b/NativeHidInput.r194.cpp',
        )) + ''.join(difflib.unified_diff(
            r193._adapt_touch_hid_cpp(raw_touch_hid).splitlines(True), adapted_touch_hid.splitlines(True),
            'a/Sm8250TouchHid.r193.cpp', 'b/Sm8250TouchHid.r194.cpp',
        )) + ''.join(difflib.unified_diff(
            wi_before.splitlines(True), wi_after.splitlines(True),
            'a/bsd/kern/sys_work_interval.r149.c', 'b/bsd/kern/sys_work_interval.r194.c',
        ))
    )

    cxx_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cxx_flags, cxx_cwd = scope['mb'].compile_flags(json.loads(cxx_record.read_text().strip().rstrip(',')))
    cxx_base = [f for f in cxx_flags if not f.startswith('-W')]

    native_hid_obj = hid_dir / 'NativeHidInput.o'
    scope['run'](
        'compile-r194-NativeHidInput',
        cxx_base + ['-I', hid_dir, '-mgeneral-regs-only', '-Wno-everything', '-c', native_hid_src, '-o', native_hid_obj],
        cxx_cwd,
    )

    from native_prelink import macho
    obj_bytes = native_hid_obj.read_bytes()
    om = macho(obj_bytes)
    st = next(p for c, p, _ in om['commands'] if c == 2)
    sy, count, strings, _ = struct.unpack_from('<4I', obj_bytes, st + 8)
    symbols = []
    for i in range(count):
        ix, kind, section, _, va = struct.unpack_from('<IBBHQ', obj_bytes, sy + i * 16)
        symbols.append((obj_bytes[strings + ix:obj_bytes.index(b'\0', strings + ix)].decode(), va, kind))
    vt = next(va for name, va, _ in symbols if name == '__ZTV14NativeHidInput')
    relocations = {}
    for seg in om['segments']:
        for sec in seg['sections']:
            if sec['va'] <= vt < sec['va'] + sec['size']:
                ro, rc = struct.unpack_from('<2I', obj_bytes, sec['command_offset'] + 56)
                for i in range(rc):
                    offset, bits = struct.unpack_from('<2I', obj_bytes, ro + i * 8)
                    if (bits >> 27) & 1 and (bits >> 28) == 0 and ((bits >> 25) & 3) == 3:
                        relocations[sec['va'] + offset] = symbols[bits & 0xffffff][0]
    compiled = [relocations.get(vt + 16 + i * 8) for i in range(r193.DONOR_HID_DEVICE_SLOTS)]
    assert all(compiled) and (vt + 16 + r193.DONOR_HID_DEVICE_SLOTS * 8) not in relocations, 'Compiled vtable must be 207 slots'

    donor_bindings = {
        '__ZN11IOHIDDeviceC2EPK11OSMetaClass': r193.DONOR_HID_DEVICE_C2,
        '__ZN11IOHIDDeviceD2Ev': r193.DONOR_HID_DEVICE_D2,
        '__ZN11IOHIDDevice10gMetaClassE': r193.DONOR_HID_DEVICE_META,
        '__ZTV11IOHIDDevice': r193.DONOR_HID_DEVICE_VPTR - 16,
    }
    owned = []
    for i, name in enumerate(compiled):
        if name.startswith(('__ZN14NativeHidInput', '__ZNK14NativeHidInput')):
            owned.append(i)
        elif '11IOHIDDevice' in name:
            donor_bindings[name] = methods[i]
    assert owned == [0, 1, 7, 14, 86, 87, 111, 171, 173, 180], owned
    undefined = {n for n, _, k in symbols if k == 1 and '11IOHIDDevice' in n}
    assert undefined == set(donor_bindings), (sorted(undefined - set(donor_bindings)), sorted(set(donor_bindings) - undefined))

    slid_bindings = {name: va + SLIDE for name, va in donor_bindings.items()}
    bindings_asm = hid_dir / 'hid-bindings.S'
    bindings_asm.write_text(''.join(f'.globl {n}\n.set {n}, {a:#x}\n' for n, a in sorted(slid_bindings.items())))
    bindings_obj = hid_dir / 'hid-bindings.o'
    scope['run'](
        'compile-r194-hid-bindings',
        [cxx_flags[0], '-target', 'arm64-apple-ios16.0', '-c', bindings_asm, '-o', bindings_obj],
        cxx_cwd,
    )

    native_hid_late = hid_dir / 'NativeHidInput.late.o'
    scope['run'](
        'late-r194-NativeHidInput',
        ['llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_NativeHidInput.cpp', native_hid_obj, native_hid_late],
        cxx_cwd,
    )
    sections = subprocess.check_output(['llvm-objdump', '--section-headers', native_hid_late], env=scope['ENV'], text=True)
    assert '__mod_init_func' not in sections

    touch_hid_obj = hid_dir / 'Sm8250TouchHid.o'
    scope['run'](
        'compile-r194-Sm8250TouchHid',
        cxx_base + ['-I', hid_dir, '-mgeneral-regs-only', '-Wno-everything', '-c', touch_hid_src, '-o', touch_hid_obj],
        cxx_cwd,
    )

    scope['inputs'].extend((native_hid_late, bindings_obj, touch_hid_obj))
    scope['new'](scope['E'] / 'in2020-keys-abi.json', dict(
        hid_bundle=r193.HID_BUNDLE,
        hid_driver_bundle=r193.HID_DRIVER_BUNDLE,
        hid_exec_sha256=r193.HID_EXEC_SHA,
        buttons_descriptor_collections=['0x0b/0x01 Telephony/Phone (HID Buttons)', '0x0c/0x01 Consumer/Consumer Control (Power/VolUp/VolDown)'],
        buttons_transport='SPMI',
        touch_display_integrated_event_field='0xb0019',
        smp_fastboot_bound_master_cpu=True,
        work_interval_ca_client_policy=True,
        owned_slots=owned,
        c_objects=c_objs,
        native_hid_late_sha256=scope['sha'](native_hid_late.read_bytes()),
        touch_hid_sha256=scope['sha'](touch_hid_obj.read_bytes()),
        bindings_obj_sha256=scope['sha'](bindings_obj.read_bytes()),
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
        adapter_transform=smp_fastboot_cdc_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return orig_prelink(command, roots)

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_with_keys(config):
        prev_build(config)
        compile_input_stack_r194(config)

    scope['build_20h392_aes'] = build_with_keys

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: input_framebuffer_source(gop(source)) + '\n' + panel
    r189.compile_ufs_fast(scope)
    r191.compile_smp_objects(scope)
    r192.install_sandbox_grant_hook(scope)
    work_interval_r149.work_interval_source = work_interval_ca_policy_source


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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {INPUT_BOOT_ARGS}'))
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
        'ADDITIONAL': r193.ADDITIONAL_EXECUTABLES,
        'TREE_TRANSFORM': r190.chosen_adt,
        'READ_PLAN': read_plan,
    })


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls
    from package_r151 import PROPERTY as CHOSEN_PROP, VALUE as CHOSEN_VAL

    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r194-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r194-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r194 {INPUT_BOOT_ARGS}')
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

    with tempfile.TemporaryDirectory(prefix='r194-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r194.fat')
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
        aes_result = verify_aes(new[kernel], new[config], 'r194')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        for caller, targets in {
            '_fastboot_cdc_worker': ('_cpu_to_processor', '_thread_bind', '_thread_block', '_kebab_reboot_fastboot'),
            '_sm8250_touch_probe_start': ('_kernel_thread_start',),
            '_sm8250_keys_start': ('_kernel_thread_start',),
        }.items():
            sites = V['branch_sites'](native, caller, include_tail=True)
            for target in targets:
                assert sites.get(target), (caller, target, sorted(sites))
                assert all(BASE['at'](kbytes, a, 4) == BASE['at'](raw_native, a, 4) for a in sites[target])

        parent.verify(active, work, native, kbytes)

        nm_out = subprocess.check_output(['/usr/bin/llvm-nm', native], text=True)
        for sym in (
            '_native_hid_buttons_allocate',
            '_native_hid_buttons_checkpoint',
            '_sm8250_touch_hid_start',
            '_sm8250_keys_start',
            '__ZTV14NativeHidInput',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'keys-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=INPUT_BOOT_ARGS,
            buttons_device='dedicated NativeHidInput(buttonsOnly) 0x0b/0x01 + 0x0c/0x01 Transport=SPMI Built-In=true',
            touch_device='NativeHidInput(touch) 0x0d/0x04 Built-In=true DisplayIntegrated=true 0xb0019+0xb0018',
            smp_fastboot_fix='thread_bind(cpu_to_processor(master_cpu))',
            work_interval_ca_client='GF 0415 20H392 CREATE2 policy enabled',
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
    print('r194 host verification passed:', after['sha256'])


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
            finalize, STAGE, 'r192-in2020-backlight',
            ('r185-qsee-dma', 'r193-in2020-input', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
