"""Qualify raw-key CBC on the native IN2020 static-UPL path."""
from compile_r119 import compile_replacement
from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once
from compile_r137 import compile_stage, exec_source, exit_source
from compile_r138 import compile_aes, launch

STAGE = 'r139-aes-static-upl'


def iomemory_source(code):
    guard = '#if defined(KEBAB)\n/* This source kernel precedes its prelink ranges.'
    return once(code, guard, '#if defined(KEBAB) || defined(IN2020_BOARD)\n'
                '/* This source kernel precedes its prelink ranges.')


def aes_source(code):
    code = once(code, '  IOBufferMemoryDescriptor *source = IOBufferMemoryDescriptor::withCapacity(128, kIODirectionInOut);',
                '  IOLog("SMAES139 KAT primitive=%u\\n", result);\n'
                '  IOBufferMemoryDescriptor *source = IOBufferMemoryDescriptor::withCapacity(128, kIODirectionInOut);')
    code = once(code, '  key.selector = 2001; // Original hardware-key selector, deliberately unsupported.',
                '  IOLog("SMAES139 KAT descriptor=%u completed=%u\\n", interface, native_aes_completed);\n'
                '  key.selector = 2001; // Original hardware-key selector, deliberately unsupported.')
    code = once(code, '  key.selector = 0;',
                '  IOLog("SMAES139 KAT unsupported=%u\\n", interface);\n  key.selector = 0;')
    anchor = '  interface = interface && !provider->performAES(const_cast<unsigned char *>(input), output, kernel_task,'
    end = '  native_aes_interface_status = interface ? 1 : 2;'
    first = code.index(anchor)
    last = code.index(end, first)
    code = code[:first] + r'''  IOLog("SMAES139 KAT bounds=%u\n", interface);
  IOReturn rawStatus = kIOReturnNotReady;
  if (interface) rawStatus = provider->performAES(const_cast<unsigned char *>(input), output, kernel_task,
    64, &publicIV, IOAESEncrypt, &key, nullptr, nullptr);
  interface = interface && !rawStatus && !memcmp(output, expected, 64);
  IOLog("SMAES139 KAT raw_encrypt=%u ret=0x%x\n", interface, rawStatus);
  for (unsigned i = 0; i < 16; ++i) publicIV.bytes[i] = static_cast<unsigned char>(i);
  rawStatus = kIOReturnNotReady;
  if (interface) rawStatus = provider->performAES(output, output, kernel_task,
    64, &publicIV, IOAESDecrypt, &key, nullptr, nullptr);
  interface = interface && !rawStatus && !memcmp(output, input, 64) && !memcmp(publicIV.bytes, expected + 48, 16);
  IOLog("SMAES139 KAT raw_decrypt=%u ret=0x%x\n", interface, rawStatus);
''' + code[last:]
    code = once(code, '      !IOService::start(provider)) return false;',
        '      !IOService::start(provider)) {\n'
        '    IOLog("SMAES139 KAT backend_unavailable\\n");\n'
        '    return false;\n  }')
    return once(code, '''  if (native_aes_kat_status != 1) return false;
  setProperty("NativeAESSoftwareKeysOnly", true);
  native_aes_registered = 1;
  registerService();
  return true;''', '''  return native_aes_kat_status == 1;''')


def aes_glue(code):
    code = code.replace('SMAES138', 'SMAES139')
    code = once(code, '''        service->release();
        return EIO;''', '''        service->release();
        IOLog("SMAES139 CBC KAT=%u interface=%u unsupported=%u registered=%u\\n",
            native_aes_kat_status, native_aes_interface_status, native_aes_unsupported_key, native_aes_registered);
        return EIO;''')
    return once(code, '''    // The provider and service plane hold their own references after attachment.
    service->release();''', '''    service->stop(provider);
    service->detach(provider);
    service->release();''')


def launch_source(code):
    code = launch(code).replace('SMLAUNCH138', 'SMLAUNCH139').replace('SMAES138', 'SMAES139')
    anchor = '    const int aes_status = in2020_software_aes_prepare();'
    preflight = r'''    vnode_t nonce = NULLVP;
    vfs_context_t context = vfs_context_current();
    int nonce_status = vnode_lookup("/private/preboot/.hios-nonce-root-v1",
        VNODE_LOOKUP_NOFOLLOW, &nonce, context);
    if (!nonce_status) {
        mount_t volume = vnode_mount(nonce);
        vnode_t disk = vfs_devvp(volume);
        struct vnode_attr attr;
        VATTR_INIT(&attr);
        VATTR_WANTED(&attr, va_data_size);
        if (!disk || vnode_specrdev(disk) != in2020_systemos_carrier_device ||
            !(vfs_flags(volume) & MNT_RDONLY) || !vnode_isreg(nonce)) {
            nonce_status = EAUTH;
        } else {
            nonce_status = vnode_getattr(nonce, &attr, context);
            if (!nonce_status && attr.va_data_size != 4096) {
                nonce_status = EINVAL;
            }
        }
        if (disk) vnode_put(disk);
        vnode_put(nonce);
    }
    printf("SMAES139 NONCE_RECORD errno=%d metadata_only=1 authenticated=0\n", nonce_status);
'''
    return once(code, anchor, preflight + anchor)


def compile_candidate(scope):
    compile_stage(scope)
    aes_builder = scope.get('build_20h392_aes')
    if aes_builder is None:
        compile_aes(scope, aes_source, aes_glue)
    else:
        aes_builder(scope)
    relative = 'iokit/Kernel/IOMemoryDescriptor.cpp'
    original = (scope['source'] / relative).read_text()
    candidate = scope['w'] / 'IOMemoryDescriptor.cpp'
    candidate.write_text(iomemory_source(original))
    receipt = compile_replacement(scope, relative, candidate, [], 'r139-static-upl',
                                  record_suffix='.cpo.json')
    scope['new'](scope['E'] / 'static-upl-source.json', receipt)


if __name__ == '__main__':
    build_restore(STAGE, lambda source: finish_stage(source, launch_source), live_provider,
                  compile_candidate, exit_source, exec_source)
