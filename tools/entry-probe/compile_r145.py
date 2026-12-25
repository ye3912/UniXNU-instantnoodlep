"""Bind the RAM bank to the platform's already initialized NVRAM service."""
from compile_r119 import compile_replacement
from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once
from compile_r137 import exec_source, exit_source
from compile_r143 import compile_metadata
from compile_r144 import HERE, NATIVE, OVERLAY, launch_with_nvram, native_source

STAGE = 'r145-nvram-platform'
PLATFORM = 'iokit/Kernel/IOPlatformExpert.cpp'
PLATFORM_OVERLAY = HERE / 'IN2020PlatformNvram.inc'


def launch_with_platform_nvram(source):
    return launch_with_nvram(source).replace('SMLAUNCH144', 'SMLAUNCH145')


def ram_overlay():
    source = OVERLAY.read_text().replace('SMNVRAM144', 'SMNVRAM145')
    source = once(source, 'extern "C" void\nin2020_start_ram_nvram(void)',
        'extern "C" IODTNVRAM *in2020_platform_nvram(IOPlatformExpert *platform);\n\n'
        'extern "C" void\nin2020_start_ram_nvram(void)')
    source = once(source, 'if (!chosen || !options || !platform || !resources ||',
                  'if (!chosen || !platform || !resources ||')
    source = once(source, 'if (OSDynamicCast(IODTNVRAM, options.get()) || resources->getProperty("IONVRAM")) {',
                  'if (resources->getProperty("IONVRAM")) {')
    anchor = '    OSSharedPtr<OSObject> property = chosen->copyProperty("nvram-proxy-data");'
    source = once(source, anchor, r'''    IODTNVRAM *native = in2020_platform_nvram(platform);
    IOLog("SMNVRAM145 PLATFORM retained=%u dt_matches=%u\n", native != nullptr,
        native && native == options.get());
    if (!native) {
        IOLog("SMNVRAM145 STOP stage=platform_native\n");
        return;
    }
''' + anchor)
    source = once(source, '''    platform->publishNVRAM();
    options = IORegistryEntry::fromPath("/options", gIODTPlane);
    IODTNVRAM *native = OSDynamicCast(IODTNVRAM, options.get());
    if (!native || !controller->attach(native)) {''', '''    if (!controller->attach(native)) {''')
    anchor = '    platform->IOPlatformExpert::registerNVRAMController(controller.get());'
    return once(source, anchor, '    platform->publishNVRAM();\n' + anchor)


def platform_source(original):
    return original + '\n' + PLATFORM_OVERLAY.read_text()


def compile_nvram(scope):
    compile_metadata(scope)
    for relative, transform, receipt in (
        (PLATFORM, platform_source, 'platform-nvram-source'),
        (NATIVE, lambda original: native_source(original, ram_overlay()), 'native-nvram-source'),
    ):
        candidate = scope['w'] / relative.split('/')[-1]
        candidate.write_text(transform((scope['source'] / relative).read_text()))
        binding = compile_replacement(scope, relative, candidate, [], f'r145-{receipt.removesuffix("-source")}',
                                      record_suffix='.cpo.json')
        if relative == NATIVE:
            binding.update(ram_bank_bytes=8192, persistent=False)
        scope['new'](scope['E'] / f'{receipt}.json', binding)


if __name__ == '__main__':
    build_restore(STAGE, lambda source: finish_stage(source, launch_with_platform_nvram), live_provider,
                  compile_nvram, exit_source, exec_source)
