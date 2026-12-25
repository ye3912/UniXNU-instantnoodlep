"""Compile IN2020 boot status and the native 20H392 software watchdog."""
import json
from pathlib import Path
import subprocess

from compile_r133 import build_restore, sha
from compile_r134 import finish_stage, live_provider, once
from compile_r135 import launch_with_clean_stdio

HERE = Path(__file__).resolve().parent
STAGE = 'r136-watchdog'
WATCHDOG = 'com.apple.driver.AppleARMWatchdogTimer'
BOARD = Path('/home/ye3912/unixnu-work/UniXNU-instantnoodlep-ios16/package')
SOURCE_DIGESTS = {
    'SmUfsWatchdog.cpp': 'b846dd854f0ee579f19ce6b9aa8ba360948ceb467e01284d612fff0a980a80f9',
    'SmUfsBootStatus.cpp': '911cbcb85b94bd8d68f77f3157dc102660566744231416c8cbdc2c10d8f76d3d',
}
SLIDE = 0x3438000
ORIGINAL_BINDINGS = {
    '__ZN10IOWatchdogC2EPK11OSMetaClass': 0xfffffff006bd5128,
    '__ZN10IOWatchdogD2Ev': 0xfffffff006bd5148,
    '__ZN10IOWatchdog10gMetaClassE': 0xfffffff007bb9928,
    '__ZTV10IOWatchdog': 0xfffffff006fe5f58,
    '_smufs_original_watchdog_start': 0xfffffff006bd51c0,
}


def with_watchdog(source):
    launch = launch_with_clean_stdio(source).replace('SMLAUNCH135', 'SMLAUNCH136')
    launch = '''extern int native_smufs_boot_status_prepare(void);
extern int native_smufs_watchdog_prepare(void);
extern const char *native_smufs_watchdog_step;
extern int native_smufs_watchdog_detail;

''' + launch
    return once(launch, '    in2020_dyld_user_armed = true;', r'''    const int boot_status = native_smufs_boot_status_prepare();
    printf("SMWATCH136 BOOT_STATUS errno=%d\n", boot_status);
    if (boot_status) in2020_first_exec_stop(boot_status);
    const int watchdog_status = native_smufs_watchdog_prepare();
    printf("SMWATCH136 PREPARE errno=%d step=%s detail=%d\n",
        watchdog_status, native_smufs_watchdog_step, native_smufs_watchdog_detail);
    if (watchdog_status) in2020_first_exec_stop(watchdog_status);

    in2020_dyld_user_armed = true;''')


def compile_services(scope):
    work = scope['w'] / 'watchdog'
    work.mkdir()
    arm = scope['source'] / 'iokit/Kernel/arm'
    header = (arm / 'KebabOriginalWatchdogABI.h').read_bytes()
    (work / 'OriginalWatchdogABI.h').write_bytes(header)
    record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    objects = {}
    for name, digest in SOURCE_DIGESTS.items():
        original = (BOARD / name).read_bytes()
        assert sha(original) == digest
        source = work / name
        code = original.decode()
        if name == 'SmUfsWatchdog.cpp':
            code = once(code, '#include <IOKit/IOLib.h>',
                        '#include <IOKit/IOLib.h>\n#include <libkern/c++/OSKext.h>')
            code = once(code, 'OSKextLoadKextWithIdentifier("com.apple.driver.AppleARMWatchdogTimer")',
                        'OSKext::loadKextWithIdentifier("com.apple.driver.AppleARMWatchdogTimer",'
                        ' false, false, kOSKextExcludeNone, kOSKextExcludeAll, nullptr)')
        source.write_text(code)
        obj = source.with_suffix('.o')
        scope['run'](f'compile-{source.stem}', [flag for flag in flags if not flag.startswith('-W')] +
                     ['-I', work, '-mgeneral-regs-only', '-Wno-everything', '-c', source, '-o', obj], cwd)
        late = work / (source.stem + '.late.o')
        scope['run'](f'late-{source.stem}', ['llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
                     f'--globalize-symbol=__GLOBAL__sub_I_{name}', obj, late], cwd)
        sections = subprocess.check_output(['llvm-objdump', '--section-headers', late], env=scope['ENV'], text=True)
        assert '__mod_init_func' not in sections
        undef = subprocess.check_output(['llvm-nm', '-uj', late], env=scope['ENV'], text=True).splitlines()
        if name == 'SmUfsWatchdog.cpp':
            assert set(n for n in undef if 'IOWatchdog' in n or n == '_smufs_original_watchdog_start') == set(ORIGINAL_BINDINGS)
        scope['inputs'].append(late)
        objects[name] = dict(source_sha256=sha(code.encode()), object_sha256=sha(late.read_bytes()))
    bindings = {name: address + SLIDE for name, address in ORIGINAL_BINDINGS.items()}
    assembly = work / 'watchdog-bindings.S'
    assembly.write_text(''.join(f'.globl {name}\n.set {name}, {value:#x}\n' for name, value in bindings.items()))
    obj = assembly.with_suffix('.o')
    compiler = flags[0]
    scope['run']('compile-watchdog-bindings',
                 [compiler, '-target', 'arm64-apple-ios16.0', '-c', assembly, '-o', obj], cwd)
    scope['inputs'].append(obj)
    scope['extra_prelink_roots'] = (WATCHDOG,)
    scope['new'](scope['E'] / 'watchdog-source.json', dict(
        board_sources=SOURCE_DIGESTS, abi_header_sha256=sha(header), objects=objects,
        donor_bindings=ORIGINAL_BINDINGS, bindings=bindings, slide=SLIDE,
        sandbox_policy_changed=False, apple_watchdog_personalities_published=False,
        boot_status_persistent=False, hardware_watchdog_implemented=False))


if __name__ == '__main__':
    build_restore(STAGE, lambda source: finish_stage(source, with_watchdog), live_provider, compile_services)
