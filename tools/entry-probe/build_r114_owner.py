"""Adapt the existing IN2020 owner reader and immutable policy to 20H392."""
from pathlib import Path
import hashlib
import json
import re
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OLD = Path('/home/ye3912/unixnu-work/UniXNU-instantnoodlep-beta/drivers/Sm8250Ufs')
POLICY = Path('/mnt/d/ChatGPT/ios-builds/2026-11-19/r114-owner-policy')
BASE = runpy.run_path(str(HERE / 'compile_r112.py'))
BASE_ROOT = runpy.run_path(str(HERE / 'compile_r113.py'))


def once(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


def prepare_headers(local):
    meta = json.loads((POLICY / 'policy.json').read_bytes())
    for name in ['OwnerVerifiedRoot.h', 'OwnerVerifiedRoot.c', 'OwnerCrypto.c', 'RootOwnerAudit.h']:
        (local / name).write_bytes((OLD / name).read_bytes())
    reader = (OLD / 'RootOwnerRead.h').read_text()
    import uuid
    encode = lambda value: '{' + ','.join('0x%02x' % x for x in value) + '}'
    reader = re.sub(r'static const uint8_t expectedUuid\[16\] = \{[^}]+\};',
        'static const uint8_t expectedUuid[16] = ' + encode(uuid.UUID(meta['volume_uuid']).bytes) + ';', reader)
    reader = re.sub(r'static const uint8_t expectedImage\[32\] = \{[^}]+\};',
        'static const uint8_t expectedImage[32] = ' + encode(bytes.fromhex(meta['image_sha256'])) + ';', reader)
    reader = reader.replace('6077580800ULL', str(meta['image_bytes']) + 'ULL')
    reader = reader.replace('v.block_count!=370947', 'v.block_count!=' + str(meta['block_count']))
    reader = reader.replace('v.generation!=1', 'v.generation!=2')
    (local / 'RootOwnerRead.h').write_text(reader)
    (local / 'RootWindowIo.h').write_bytes((OLD / 'RootWindowIo.h').read_bytes())
    policy = (OLD / 'RootOwnerPolicy.h').read_text()
    policy = policy.replace('11870848', str(meta['policy_bytes'])).replace('anchor,1,', 'anchor,2,')
    includes = '''#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSData.h>
#include <machine/machine_routines.h>
#include <pexpert/arm64/boot.h>
'''
    policy = once(policy, '#include "RootOwnerRead.h"', includes + '#include "RootOwnerRead.h"')
    helper = '''static const uint8_t *carrier() {
 OSSharedPtr<IORegistryEntry> map(IORegistryEntry::fromPath("/chosen/memory-map",gIODTPlane),OSNoRetain);
 auto input=map?OSDynamicCast(OSData,map->getProperty("RAMDisk")):nullptr;
 if(!input||input->getLength()!=16||map->getProperty("PackedRAMDisk"))return nullptr;
 uint64_t range[2];memcpy(range,input->getBytesNoCopy(),16);
 const auto args=static_cast<const boot_args *>(PE_state.bootArgs);
 const uint64_t transportBytes=(smufs_owner_manifest_bytes+4095)&~uint64_t(4095);
 if(!args||range[1]!=transportBytes||range[0]%4096||range[0]<args->physBase||
    range[0]>=args->topOfKernelData||range[1]>args->topOfKernelData-range[0]||
    args->topOfKernelData-args->physBase>args->memSize)return nullptr;
 const auto data=reinterpret_cast<const uint8_t *>(ml_static_ptovirt(range[0]));
 if(!data)return nullptr;
 for(uint64_t i=smufs_owner_manifest_bytes;i<transportBytes;++i)if(data[i])return nullptr;
 return data;
}
'''
    policy = once(policy, 'static bool initialize() {', helper + 'static bool initialize() {')
    policy = once(policy, ' const vm_size_t bytes=round_page',
                  ' const uint8_t *encoded=carrier();if(!encoded)return false;\n const vm_size_t bytes=round_page')
    policy = once(policy, 'memcpy(policy,smufs_owner_manifest,smufs_owner_manifest_bytes);',
                  'memcpy(policy,encoded,smufs_owner_manifest_bytes);')
    (local / 'RootOwnerPolicy.h').write_text(policy)
    driver = (HERE / 'IN2020UserdataWindows.h').read_text()
    driver = once(driver, '#include "RootWindowIo.h"', '#include "RootOwnerPolicy.h"\n#include "RootWindowIo.h"')
    driver = once(driver, '    IOReturn reportBlockSize', '''    bool ownerAuditEligible() {
        if(!owner||strcmp(window.name,"OS")||!SmUfsOwnerPolicy::ready()||isInactive()||
           window.size!=SmUfsOwnerPolicy::view.image_bytes)return false;
        owner->lock();const bool live=owner->ready();owner->unlock();return live;
    }
    IOReturn reportBlockSize''')
    old = '        return probe65Return(SmUfsRootWindowIo::execute(*owner, buffer, layout, window, request, callback));'
    driver = once(driver, old, '''        if (!strcmp(window.name,"OS")) {
            auto reader=SmUfsOwnerPolicy::reader();
            return probe65Return(SmUfsRootWindowIo::executeChecked(*owner,buffer,layout,window,request,callback,reader));
        }
''' + old)
    driver = once(driver, '    static IN2020UserdataBlock *devices[2];', '''    const bool policy_ok=SmUfsOwnerPolicy::requested()&&SmUfsOwnerPolicy::initialize()&&SmUfsOwnerPolicy::ready();
    kprintf("SMOWNER114 POLICY ok=%u sig=%u imm=%u self=%u bytes=%llu\\n",policy_ok,
      SmUfsOwnerPolicy::signatureStatus,SmUfsOwnerPolicy::immutable,SmUfsOwnerPolicy::counts.selftests,
      (unsigned long long)smufs_owner_manifest_bytes);
    if(!policy_ok)return false;
    static IN2020UserdataBlock *devices[2];''')
    binding = (OLD / 'RootOwnerBinding.h').read_text().split('// Read-only diagnostic identity lookup.')[0]
    binding = binding.replace('04769D26-2CA0-4825-B443-E2E5F88300F2', meta['volume_uuid'])
    binding = once(binding, '   if(OSDynamicCast(RootWholeMedia,entry))whole=1;',
        '   IOMedia *wholeMedia=static_cast<IOMedia *>(entry->metaCast("IOMedia"));\n'
        '   if(wholeMedia&&wholeMedia->isWhole()&&!wholeMedia->isWritable()&&wholeMedia->getSize()==SmUfsOwnerPolicy::view.image_bytes)whole=1;')
    binding = binding.replace('RootWindowDriver', 'IN2020UserdataDriver').replace('RootWindowBlock', 'IN2020UserdataBlock')
    driver += '\n' + binding
    (local / 'IN2020UserdataWindows.h').write_text(driver)


def compile_windows(scope):
    old_run = scope['run']
    def run(name, command, cwd=None):
        if name == 'compile-ufs-partitions':
            prepare_headers(scope['w'] / 'userdata-headers')
        return old_run(name, command, cwd) if cwd is not None else old_run(name, command)
    modified = dict(scope); modified['run'] = run
    objects = BASE['compile_windows'](modified)
    local = scope['w'] / 'userdata-headers'
    recpath = scope['OBJ'] / 'pexpert/DEVELOPMENT/pe_kprintf.o.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(recpath.read_text().strip().rstrip(',')))
    for name in ['OwnerVerifiedRoot.c', 'OwnerCrypto.c']:
        obj = scope['w'] / (Path(name).stem + '.o')
        old_run('compile-' + Path(name).stem, flags + ['-I',str(local),'-mgeneral-regs-only','-Wno-everything','-c',local/name,'-o',obj], cwd)
        objects.append(obj)
    meta = json.loads((POLICY / 'policy.json').read_bytes())
    assembly = scope['w'] / 'owner-inputs.S'
    assembly.write_text('.section __DATA_CONST,__const\n.balign 8\n'
        '.globl _smufs_owner_manifest_bytes, _smufs_owner_key, _smufs_owner_negative_header, _smufs_owner_negative_header_bytes\n'
        '_smufs_owner_manifest_bytes:\n.quad %d\n_smufs_owner_key:\n.incbin "%s"\n.balign 8\n'
        '_smufs_owner_negative_header:\n.incbin "%s"\n_smufs_owner_negative_header_bytes:\n.quad 544\n'
        % (meta['policy_bytes'], POLICY/'OwnerKey.bin', POLICY/'OwnerWrongUuidHeader.bin'))
    obj = scope['w'] / 'owner-inputs.o'
    old_run('compile-owner-inputs', [flags[0],'-target','arm64-apple-ios16.0','-c',assembly,'-o',obj], cwd)
    objects.append(obj)
    scope['new'](scope['E'] / 'owner-objects.json', dict(
        policy=meta, objects={p.name:scope['sha'](p.read_bytes()) for p in objects[-3:]},
        sources={p.name:scope['sha'](p.read_bytes()) for p in local.iterdir()},
        original_sources={name:scope['sha']((OLD/name).read_bytes()) for name in
                         ['OwnerVerifiedRoot.h','OwnerVerifiedRoot.c','OwnerCrypto.c','RootOwnerRead.h','RootOwnerPolicy.h','RootOwnerAudit.h','RootOwnerBinding.h']},
        policy_carrier='DarwinBoot RAMDisk, independent public key in native DATA_CONST',
        kernel_page_bytes=4096, verification_unit_bytes=16384))
    return objects


def root_consumer(code, folder, evidence):
    stage = evidence / 'r113-intermediate'
    stage.mkdir()
    code = BASE_ROOT['root_consumer'](code, folder, stage)
    before = code
    header = (HERE / 'IN2020OwnerRootStage.h').read_bytes()
    base_header = (HERE / 'IN2020NativeRootStage.h').read_text().replace('SMROOT113','SMROOT114').encode()
    (folder / 'IN2020NativeRootStageBase.h').write_bytes(base_header)
    (folder / 'IN2020NativeRootStage.h').write_bytes(header)
    (folder / 'RootOwnerAudit.h').write_bytes((OLD / 'RootOwnerAudit.h').read_bytes())
    code = code.replace('SMROOT113 BEGIN', 'SMROOT114 BEGIN')
    old = '\t\t\tif (in2020_native_root_requested()) in2020_native_root_auth_result(autherr);'
    code = once(code, old, '\t\t\tuint32_t in2020_owner_accepted=0;\n'
        '\t\t\tif (in2020_native_root_requested()) in2020_owner_accepted=in2020_native_root_auth_result(autherr);')
    old = '\t\t\tif (autherr) {\n\t\t\t\tpanic("rootvp not authenticated after mounting");'
    code = once(code, old, '\t\t\tif (autherr && !in2020_owner_accepted) {\n\t\t\t\tpanic("rootvp not authenticated after mounting");')
    code = once(code, '\tif (in2020_native_root_requested()) in2020_native_root_stop("AUTH_NOT_CALLED", ENOTSUP);',
        '\tif (in2020_native_root_requested() && in2020_native_root_stage!=4) in2020_native_root_stop("AUTH_NOT_CALLED", ENOTSUP);')
    code = once(code, '\t\tdevfs_kernel_mount(mounthere);',
        '\t\tint in2020_devfs_error=devfs_kernel_mount(mounthere);\n'
        '\t\tif (in2020_native_root_requested()) in2020_owner_devfs_stop(in2020_devfs_error);')
    # Even a configuration without DEVFS must stop before user processes.
    marker = '\n#if CONFIG_BASESYSTEMROOT\n#if CONFIG_IMAGEBOOT\n\tif (bsdmgroot_bootable()) {'
    code = once(code, marker, '\n\tif (in2020_native_root_requested()) in2020_native_root_stop("DEVFS_NOT_CALLED", ENOTSUP);\n' + marker)
    scope = dict(before_sha256=hashlib.sha256(before.encode()).hexdigest(), after_sha256=hashlib.sha256(code.encode()).hexdigest(),
                 header_sha256=hashlib.sha256(header).hexdigest(), base_header_sha256=hashlib.sha256(base_header).hexdigest(), original_auth_error_retained=True,
                 owner_acceptance_independent=True, terminal_after_devfs=True, user_processes_enabled=False)
    with (evidence / 'owner-consumer.json').open('x') as out: json.dump(scope,out,indent=2); out.write('\n')
    return code
