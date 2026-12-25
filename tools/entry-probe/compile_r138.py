"""Attach the existing SoftwareAES driver to the original 20H392 crypto ABI."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once
from compile_r136 import SLIDE
from compile_r137 import compile_stage, exec_source, exit_source, launch_source

HERE = Path(__file__).resolve().parent
STAGE = 'r138-software-aes'
FAMILY = 'com.apple.iokit.IOCryptoAcceleratorFamily'
GF_SLIDE = -0x1effcdc8000
REF = HERE.parents[2] / 'source-publish/metal-r1/support/UniXNU/drivers/SoftwareAES'
INPUTS = {
    'NativeAES.cpp': 'e05761b7c7a5077f695a108b522cc5b4b77ffc65be7c1ddf731fa37168499f22',
    'OriginalAESABI.h': '14eda5b77c81054673198cb028bd0008cc39210b4fd47b5f609e177d1d090a19',
}


def launch(source):
    source = launch_source(source).replace('SMLAUNCH137', 'SMLAUNCH138')
    anchor = '    os_atomic_store(&in2020_service_trace_armed, true, release);'
    return once(source, anchor, '''    extern int in2020_software_aes_prepare(void);
    const int aes_status = in2020_software_aes_prepare();
    printf("SMAES138 PREPARE errno=%d\\n", aes_status);

''' + anchor)


def compile_aes(scope, source_transform=None, glue_transform=None, key_selectors=(0,)):
    work = scope['w'] / 'software-aes'
    work.mkdir()
    for filename, sha in INPUTS.items():
        content = (REF / filename).read_bytes()
        assert hashlib.sha256(content).hexdigest() == sha
        (work / filename).write_bytes(content)

    source = work / 'NativeAES.cpp'
    glue = (HERE / 'IN2020SoftwareAES.inc').read_bytes()
    if glue_transform is not None:
        glue = glue_transform(glue.decode()).encode()
    content = source.read_bytes()
    if source_transform is not None:
        content = source_transform(content.decode()).encode()
    source.write_bytes(content + b'\n' + glue)
    record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    original, late = work / 'NativeAES.o', work / 'NativeAES.late.o'
    scope['run']('compile-software-aes', flags + ['-mgeneral-regs-only', '-c', source, '-o', original], cwd)
    scope['run']('late-software-aes', ['llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
                 '--globalize-symbol=__GLOBAL__sub_I_NativeAES.cpp', original, late], cwd)
    assert '__mod_init_func' not in subprocess.check_output(
        ['llvm-objdump', '--section-headers', late], env=scope['ENV'], text=True)

    reference = (scope['source'] / 'iokit/Kernel/arm/OriginalAESBindings.cpp').read_text()
    imports = subprocess.check_output(['llvm-nm', '-uj', late], env=scope['ENV'], text=True).splitlines()
    names = {name for name in imports if '16IOAESAccelerator' in name}
    bindings = {name: int(va, 16) - GF_SLIDE + SLIDE
                for name, va in re.findall(r'\.set (\w+), (0x[0-9a-f]+)', reference)
                if name in names}
    required = {'__ZN16IOAESAccelerator10gMetaClassE', '__ZN16IOAESAcceleratorC2EPK11OSMetaClass',
                '__ZN16IOAESAcceleratorD2Ev'}
    assert bindings.keys() == names and required <= names, sorted(names)
    assembly, obj = work / 'software-aes-bindings.S', work / 'software-aes-bindings.o'
    assembly.write_text(''.join(f'.globl {name}\n.set {name}, {va:#x}\n' for name, va in bindings.items()))
    scope['run']('compile-software-aes-bindings',
                 [flags[0], '-target', 'arm64-apple-ios16.0', '-c', assembly, '-o', obj], cwd)
    scope['inputs'].extend((late, obj))
    scope['new'](scope['E'] / 'software-aes-source.json', dict(
        inputs=INPUTS, glue_sha256=scope['sha'](glue),
        bindings_reference_sha256=scope['sha'](reference.encode()), bindings=bindings,
        object_sha256=scope['sha'](late.read_bytes()), family=FAMILY, slide=SLIDE,
        supported_key_selectors=list(key_selectors)))


def compile_candidate(scope):
    compile_stage(scope)
    compile_aes(scope)


if __name__ == '__main__':
    build_restore(STAGE, lambda source: finish_stage(source, launch), live_provider,
                  compile_candidate, exit_source, exec_source)
