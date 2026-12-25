"""Build the IN2020 RAM backing for the original IODTNVRAM service."""
from compile_r119 import compile_replacement
from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once
from compile_r137 import exec_source, exit_source
from compile_r143 import HERE, compile_metadata, launch_with_metadata

STAGE = 'r144-native-nvram'
NATIVE = 'iokit/Kernel/IONVRAM.cpp'
OVERLAY = HERE / 'IN2020RamNvram.inc'


def launch_with_nvram(source):
    source = launch_with_metadata(source).replace('SMLAUNCH143', 'SMLAUNCH144')
    marker = '    extern void in2020_image4_metadata(void);'
    return once(source, marker, '''    extern void in2020_start_ram_nvram(void);
    in2020_start_ram_nvram();

''' + marker)


def native_source(original, overlay):
    marker = 'IODTNVRAM::registerNVRAMController(IONVRAMController *controller)\n{'
    return once(original, marker, marker + '\n\tif (!_format) {\n\t\treturn;\n\t}\n') + '\n' + overlay


def compile_nvram(scope):
    compile_metadata(scope)
    candidate = scope['w'] / 'IONVRAM.cpp'
    candidate.write_text(native_source((scope['source'] / NATIVE).read_text(), OVERLAY.read_text()))
    binding = compile_replacement(scope, NATIVE, candidate, [], 'r144-nvram', record_suffix='.cpo.json')
    binding['ram_bank_bytes'] = 8192
    binding['persistent'] = False
    scope['new'](scope['E'] / 'native-nvram-source.json', binding)


if __name__ == '__main__':
    build_restore(STAGE, lambda source: finish_stage(source, launch_with_nvram), live_provider,
                  compile_nvram, exit_source, exec_source)
