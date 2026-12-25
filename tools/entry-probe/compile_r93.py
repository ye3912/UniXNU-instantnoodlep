"""Rebuild BSD candidate with a parsed prelink bound and one pthread provider."""
from pathlib import Path
import difflib
import copy
import json
import runpy
import sys
import tomllib
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
APPOS_PROBE = '--appos-mount-probe' in sys.argv
if APPOS_PROBE:
    sys.argv.remove('--appos-mount-probe')
APFS_PROBE = APPOS_PROBE or '--apfs-probe' in sys.argv
if '--apfs-probe' in sys.argv:
    sys.argv.remove('--apfs-probe')
PMGR_PROBE = APFS_PROBE or '--pmgr-probe' in sys.argv
if '--pmgr-probe' in sys.argv:
    sys.argv.remove('--pmgr-probe')
UFS_PARTITIONS = PMGR_PROBE or '--ufs-partitions' in sys.argv
if '--ufs-partitions' in sys.argv:
    sys.argv.remove('--ufs-partitions')
UFS_INVENTORY = UFS_PARTITIONS or '--ufs-inventory' in sys.argv
if '--ufs-inventory' in sys.argv:
    sys.argv.remove('--ufs-inventory')
ARM_DT_PLATFORM = UFS_INVENTORY or '--armdt-platform' in sys.argv
if '--armdt-platform' in sys.argv:
    sys.argv.remove('--armdt-platform')


def compile_slide_bound(scope):
    src = scope['source']
    w = scope['w']
    E, sha = scope['E'], scope['sha']
    root = w / 'slide-source'
    rel = 'osfmk/arm64/arm_vm_init.c'
    local = root / rel
    local.parent.mkdir(parents=True)
    local.write_bytes((src / rel).read_bytes())
    r36 = json.loads((scope['R'] / 'evidence/r36-guard-fix/device-patch.json').read_text())
    patch = Path(r36['patch'])
    assert sha(patch.read_bytes()) == r36['patch_sha256']
    scope['run']('apply-9009', ['git','apply',patch], root)
    old = local.read_text()
    anchor = '\t\tvm_kernel_slid_top = vm_prelink_einfo;'
    assert old.count(anchor) == 1
    change = '''
        /* Sparse prelink metadata can precede the mapped component segments. */
        const vm_offset_t ends[] = {
            segPRELINKTEXTB + segSizePRELINKTEXT,
            segPLKTEXTEXECB + segSizePLKTEXTEXEC,
            segPLKDATACONSTB + segSizePLKDATACONST,
            vm_prelink_edata,
        };
        for (unsigned int i = 0; i < sizeof(ends) / sizeof(ends[0]); i++) {
            if (ends[i] > vm_kernel_slid_top) {
                vm_kernel_slid_top = ends[i];
            }
        }
'''
    revised = old.replace(anchor, anchor + change)
    local.write_text(revised)
    delta = ''.join(difflib.unified_diff(old.splitlines(True), revised.splitlines(True), 'a/'+rel, 'b/'+rel))
    (E/'static-slide-bound.patch').write_text(delta)
    rp = scope['OBJ']/'osfmk/DEVELOPMENT/arm_vm_init.o.json'
    record = json.loads(rp.read_text().strip().rstrip(','))
    flags, cwd = scope['mb'].compile_flags(record)
    output = w/'arm_vm_init.o'
    scope['run']('compile-slide-bound', flags+['-iquote',str((src/rel).parent),'-c',local,'-o',output], cwd)
    return output


def prelink_single_provider(scope, native, output):
    H, B, E = scope['H'], scope['B'], scope['E']
    profile = tomllib.loads((H['CORE']/'profiles/os/ios-16.7.16-20H392/profile.toml').read_text())['kernel']['prelink']
    donor = Path('/home/ye3912/unixnu-out-ios16/ipsw/20H392/kernelcache.decompressed')
    assert scope['sha'](donor.read_bytes())==profile['kernelcache_sha256']
    roots = list(profile['roots'])
    roots.remove('com.apple.kec.pthread')
    if APFS_PROBE:
        roots.append('com.apple.filesystems.apfs')
    if APPOS_PROBE:
        roots.append('com.apple.AppleFSCompression.AppleFSCompressionTypeZlib')
    roots.extend(scope.get('extra_prelink_roots', ()))
    tree = B['TREE']
    command = ['python3',tree/profile['tool'],'--kernel',native,'--prelinked',donor,'--slide='+profile['slide'],'--output',output,'--early-security-init',profile['early_security_init']]
    transform = scope.get('prelink_command_transform')
    if transform is not None:
        command = transform(command, roots)
    for root in roots:
        command.extend(['--root',root])
    scope['run']('prelink-single-provider',command,tree)
    if UFS_INVENTORY:
        sys.path.insert(0, str((tree/profile['tool']).parent))
        from native_prelink import unserialize_xml
        from emit_prelink import to_xml
        data = output.read_bytes()
        segment, = [row for row in scope['H']['segments'](data)
                    if row[0].rstrip(b'\0') == b'__PRELINK_INFO' and row[4]]
        offset, size = segment[3:5]
        metadata = unserialize_xml(data[offset:offset+size])
        expected = copy.deepcopy(metadata)
        module, = [row for row in metadata['_PrelinkInfoDictionary']
                   if row['CFBundleIdentifier'] == 'com.apple.driver.AppleARMPlatform']
        removed = module['IOKitPersonalities'].pop('AppleARMCPU')
        xml = ET.tostring(to_xml(metadata), encoding='utf-8').replace(b' />', b'/>') + b'\0'
        assert len(xml) <= size and removed['IOClass'] == 'AppleARMCPU'
        data = data[:offset] + xml + bytes(size-len(xml)) + data[offset+size:]
        assert unserialize_xml(data[offset:offset+size]) == metadata
        expected_module, = [row for row in expected['_PrelinkInfoDictionary']
                            if row['CFBundleIdentifier'] == 'com.apple.driver.AppleARMPlatform']
        expected_module['IOKitPersonalities'].pop('AppleARMCPU')
        assert expected == metadata
        output.write_bytes(data)
        report_path = output.with_suffix('.json')
        report = json.loads(report_path.read_bytes())
        report['candidate_sha256'] = scope['sha'](data)
        report['excluded_personalities'] = ['com.apple.driver.AppleARMPlatform:AppleARMCPU']
        report_path.write_text(json.dumps(report, indent=2)+'\n')
        scope['new'](E/'cpu-personality-selection.json', dict(removed=removed, native_provider='ArmCpu',
                     component_executables_changed=False, all_other_metadata_preserved=True))
    report=json.loads(output.with_suffix('.json').read_text())
    if UFS_PARTITIONS:
        source = json.loads((E / 'ufs-source.json').read_bytes())
        actual = [row for row in report['extents'] if row['module'] == 'com.apple.iokit.IOStorageFamily']
        assert actual == source['storage_extents'], 'Storage addresses changed after relink'
        symbols = scope['A']['symbols'](output)
        assert all(symbols.get(name) == address for name, address in source['bindings'].items())
        scope['new'](E / 'ufs-linked-bindings.json', dict(candidate_sha256=report['candidate_sha256'],
                     native_bindings_verified=len(source['bindings']), storage_extents=actual))
    if APFS_PROBE:
        component = 'com.apple.filesystems.apfs'
        extent, = [row for row in report['extents'] if row['module'] == component and row['segment'] == '__TEXT_EXEC']
        scope['new'](E / 'apfs-probe-contract.json', dict(
            entry=report['module_entrypoints'][component]['start_va'],
            executable_extent=extent, executable_sha256=report['original_executable_sha256'][component],
            probe_header_sha256=scope['sha']((HERE / 'IN2020ApfsProbe.h').read_bytes())))
    assert 'com.apple.kec.pthread' not in report['components']
    assert 'com.apple.kec.corecrypto' in report['components']
    scope['new'](E/'provider-roots.json', {'roots':roots,'components':report['components'],'donor_pthread_excluded':True})


def compile_armdt_personality(scope):
    rel = Path('iokit/KernelConfigTables.cpp')
    source = scope['source'] / rel
    root = scope['w'] / 'platform-source'
    local = root / rel
    local.parent.mkdir(parents=True)
    local.write_bytes(source.read_bytes())
    evidence = scope['R'] / 'evidence/r93-prelink'
    receipt = json.loads((evidence / 'r95-platform-object.json').read_bytes())
    patch = evidence / 'r95-armdt-personality.patch'
    record_path = Path(receipt['compile_record'])
    original = record_path.with_suffix('')
    sha = scope['sha']
    for path, field in (
        (source, 'source_sha256'), (patch, 'patch_sha256'),
        (record_path, 'compile_record_sha256'), (original, 'old_object_sha256'),
    ):
        assert sha(path.read_bytes()) == receipt[field], path
    assert original in scope['inputs']
    scope['run']('apply-armdt-personality', ['git', 'apply', patch], root)
    if UFS_INVENTORY:
        previous = local.read_text()
        anchor = '    "     \'IOClass\'         = IOPanicPlatform;"\n'
        pos = previous.rfind('    "   {"\n', 0, previous.index(anchor))
        personality = '''    "   {"
    "     'IOClass'         = ArmCpu;"
    "     'IOProviderClass' = IOPlatformDevice;"
    "     'IOProbeScore'    = 2000:32;"
    "   },"
    "   {"
    "     'IOClass'         = NativeUfs;"
    "     'IOMatchCategory' = NativeUfsRoot;"
    "     'IOProviderClass' = IOPlatformExpertDevice;"
    "     'IOProbeScore'    = 500:32;"
    "   },"
'''
        if APPOS_PROBE:
            personality += '''    "   {"
    "     'IOClass'         = IN2020AppOSRamBlock;"
    "     'IOMatchCategory' = IN2020AppOSRamBlock;"
    "     'IOProviderClass' = IOResources;"
    "     'IOResourceMatch' = IOBSD;"
    "     'IOProbeScore'    = 1000:32;"
    "   },"
'''
        revised = previous[:pos] + personality + previous[pos:]
        local.write_text(revised)
        (scope['E'] / 'ufs-personality.patch').write_text(''.join(difflib.unified_diff(
            previous.splitlines(True), revised.splitlines(True), 'a/'+str(rel), 'b/'+str(rel))))
    record = json.loads(record_path.read_text().strip().rstrip(','))
    flags, cwd = scope['mb'].compile_flags(record)
    output = scope['w'] / 'KernelConfigTables.cpo'
    scope['run']('compile-armdt-personality', flags + ['-iquote', str(source.parent), '-c', local, '-o', output], cwd)
    data = output.read_bytes()
    for token in (
        b"'IOClass'         = ArmDTPlatform;",
        b"'IONameMatch'     = 'device-tree';",
        b"'IOClass'         = IOPanicPlatform;",
    ):
        assert data.count(token) == 1, token
    scope['new'](scope['E'] / 'platform-object.json', dict(
        source_sha256=receipt['source_sha256'], patch_sha256=receipt['patch_sha256'],
        compile_record_sha256=receipt['compile_record_sha256'],
        old_object_sha256=receipt['old_object_sha256'], object_sha256=sha(data),
    ))
    return original, output


def adapt_apfs_consumer(adapt):
    def consumer(fixture, source, units, evidence, new, sha, **kwargs):
        adapt(fixture, source, units, evidence, new, sha, **kwargs)
        path = fixture / 'bsd/kern/bsd_init.c'
        code = path.read_text()
        include = '#include <sys/mount_internal.h>\n'
        hook = '\tsmcdc92_pre_root_hold();'
        assert code.count(include) == code.count(hook) == 1
        (path.parent / 'IN2020ApfsProbe.h').write_bytes((HERE / 'IN2020ApfsProbe.h').read_bytes())
        code = code.replace(include, include + '#include "IN2020ApfsProbe.h"\n').replace(
            hook, '\tin2020_run_apfs_probe();\n' + hook)
        if APPOS_PROBE:
            appos = runpy.run_path(str(HERE / 'build_r107_appos.py'))
            appos['write_identity'](path.parent / 'IN2020AppOSIdentity.h')
            (path.parent / 'IN2020AppOSMount.h').write_bytes((HERE / 'IN2020AppOSMount.h').read_bytes())
            # rootdevice and its BSD siblings are defined before bsd_init().
            open_bsd = '\nvoid\nbsd_init(void)'
            assert code.count(open_bsd) == 1
            code = code.replace(open_bsd, '\n#include "IN2020AppOSMount.h"\n' + open_bsd)
            code = code.replace(hook, '\tin2020_run_appos_probe();\n' + hook)
        path.write_text(code)
    return consumer


recipe = (HERE/'compile_r92.py').read_text()
insert = '''assert "E=R/'evidence/r92-bsd'" in recipe
recipe = recipe.replace("E=R/'evidence/r92-bsd'", f"E=R/'{EVIDENCE}'")
recipe = recipe.replace('refs/builds/r92-bsd-', f'refs/builds/{REF}-')
if UFS_INVENTORY:
    assert recipe.count('SmCdcStage92.c') == 1
    recipe = recipe.replace('SmCdcStage92.c', 'SmCdcStage97.c')
anchor = "paths=[compiled.get(p,replacements.get(p,p)) for p in inputs]+[obj]"
assert recipe.count(anchor)==1
armdt = "platform_original,platform_object=COMPILE_ARM_DT(globals());compiled[platform_original]=platform_object;" if ARM_DT_PLATFORM else ""
extra = "inputs.extend(COMPILE_UFS(globals()));" if UFS_PARTITIONS else "inputs.append(COMPILE_UFS(globals()));" if UFS_INVENTORY else ""
if APPOS_PROBE:
    extra += ("inputs.extend(COMPILE_APPOS(globals()));"
              "vfs_original,vfs_probe=COMPILE_DETACHED_MOUNT(globals());"
              "assert vfs_original in inputs;compiled[vfs_original]=vfs_probe;")
recipe = recipe.replace(anchor, "compiled[OBJ/'osfmk/DEVELOPMENT/arm_vm_init.o']=COMPILE_BOUND(globals());"+armdt+extra+anchor)
anchor = "A['prelink'](native,candidate)"
assert recipe.count(anchor)==1
recipe = recipe.replace(anchor, "PRELINK(globals(),native,candidate)")
if PMGR_PROBE:
    anchor = "B['link_command'](fl,native)+[module,'-Wl,-S']"
    assert recipe.count(anchor) == 1
    recipe = recipe.replace(anchor, "PMGR_LINK(globals(),B['link_command'],fl,native)+[module,'-Wl,-S']")
if APFS_PROBE:
    adapt['consumer'] = APFS_CONSUMER(adapt['consumer'])
'''
anchor = "exec(compile(recipe, __file__, 'exec'),"
assert recipe.count(anchor) == 1
recipe = recipe.replace(anchor, insert+anchor)
recipe = recipe.replace("'ADAPT': adapt}", "'ADAPT': adapt,'COMPILE_BOUND':COMPILE_BOUND,'COMPILE_ARM_DT':COMPILE_ARM_DT,'COMPILE_UFS':COMPILE_UFS,'COMPILE_APPOS':COMPILE_APPOS,'COMPILE_DETACHED_MOUNT':COMPILE_DETACHED_MOUNT,'PRELINK':PRELINK,'PMGR_LINK':PMGR_LINK,'APFS_PROBE':APFS_PROBE,'APPOS_PROBE':APPOS_PROBE}")
exec(compile(recipe, __file__, 'exec'), {
    '__file__': __file__, 'COMPILE_BOUND': compile_slide_bound,
    'COMPILE_ARM_DT': compile_armdt_personality, 'PRELINK': prelink_single_provider,
    'COMPILE_UFS': (runpy.run_path(str(HERE/'build_r101_ufs.py'))['compile_partitions'] if UFS_PARTITIONS
                    else runpy.run_path(str(HERE/'build_r97_ufs.py'))['compile_inventory']),
    'UFS_PARTITIONS': UFS_PARTITIONS,
    'APFS_PROBE': APFS_PROBE,
    'APPOS_PROBE': APPOS_PROBE,
    'COMPILE_APPOS': runpy.run_path(str(HERE / 'build_r107_appos.py'))['compile_appos'] if APPOS_PROBE else None,
    'COMPILE_DETACHED_MOUNT': runpy.run_path(str(HERE / 'build_r107_appos.py'))['compile_detached_mount'] if APPOS_PROBE else None,
    'APFS_CONSUMER': adapt_apfs_consumer,
    'PMGR_PROBE': PMGR_PROBE,
    'PMGR_LINK': runpy.run_path(str(HERE/'build_r102_pmgr.py'))['link_with_platform'] if PMGR_PROBE else None,
    'UFS_INVENTORY': UFS_INVENTORY,
    'ARM_DT_PLATFORM': ARM_DT_PLATFORM,
    'EVIDENCE': 'evidence/r111-appos-mount/build' if APPOS_PROBE else 'evidence/r106-apfs-registration/build' if APFS_PROBE else 'evidence/r102-pmgr/build' if PMGR_PROBE else 'evidence/r101-ufs-partitions/build' if UFS_PARTITIONS else 'evidence/r99-root-discovery/build' if UFS_INVENTORY else 'evidence/r95-armdt/build' if ARM_DT_PLATFORM else 'evidence/r93-prelink/build',
    'REF': 'r111-native-appos-mount' if APPOS_PROBE else 'r106-native-apfs-registration' if APFS_PROBE else 'r102-native-pmgr' if PMGR_PROBE else 'r101-native-ufs-partitions' if UFS_PARTITIONS else 'r99-native-cpu-ufs' if UFS_INVENTORY else 'r95-armdt' if ARM_DT_PLATFORM else 'r93-prelink',
})
