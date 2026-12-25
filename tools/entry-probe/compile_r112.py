"""Reuse r111's kernel recipe for flashed 20H392 read-only window qualification."""
from pathlib import Path
import hashlib
import json
import runpy
import shutil
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
E = ROOT / 'evidence/r112-userdata-mount'
BASE = runpy.run_path(str(HERE / 'build_r101_ufs.py'))
APPOS = runpy.run_path(str(HERE / 'build_r107_appos.py'))


def identity(path):
    report = json.loads((ROOT / 'evidence/userdata-20H392/readback-verification.json').read_bytes())
    require = lambda value: value or (_ for _ in ()).throw(ValueError('Unqualified userdata'))
    require(report['passed'] and report['image_bytes'] == 8380219392)
    source = json.loads((ROOT / 'evidence/apfs-20H392-host/volume-identities.json').read_bytes())
    encode = lambda value: '{' + ','.join('0x' + value[i:i + 2] for i in range(0, len(value), 2)) + '}'
    metadata = json.loads((ROOT / 'evidence/userdata-20H392/userdata-root.json').read_bytes())
    lines = ['#pragma once', '#define IN2020_USER_FIRST 0x003f13a8ULL',
             '#define IN2020_USER_LAST 0x03ae47faULL',
             '#define IN2020_USER_IMAGE_BYTES 8380219392ULL',
             '#define IN2020_OS_UUID "DADD93F8-DBBF-4B17-A1DF-0F11E64172F7"',
             '#define IN2020_SYSTEM_UUID "96096B28-B6DC-4BC7-9D3A-2632A0FE53F1"',
             'static const uint8_t in2020_userdata_manifest_sha256[32] = ' + encode(metadata['manifest_sha256']) + ';',
             'struct in2020_userdata_window { const char *name; uint64_t offset, size; uint8_t digest[32]; };',
             'static const struct in2020_userdata_window in2020_userdata_windows[] = {']
    for row in report['windows']:
        lines.append('{"%s",%dULL,%dULL,%s},' % (row['name'], row['offset'], row['size'], encode(row['sha256'])))
    lines += ['};', 'struct in2020_userdata_sample { const char *path; uint64_t size; uint8_t digest[32]; };',
              'static const struct in2020_userdata_sample in2020_userdata_samples[] = {']
    for row in source['inputs']['OS']['checked_files']:
        lines.append('{"%s",%dULL,%s},' % (row['path'].lstrip('/'), row['output_size'], encode(row['sha256'])))
    lines.append('};')
    path.write_text('\n'.join(lines) + '\n')


BASE_RUNNER = BASE['runner_source']


def runner(source):
    source = BASE_RUNNER(source)
    anchor = '// Keep the 4-KiB range inventory'
    assert source.count(anchor) == 1
    source = source.replace(anchor, '#include "IN2020UserdataWindows.h"\n\n' + anchor)
    anchor = '\tif (partitionMode) {\n\t\tconst bool finalized'
    assert source.count(anchor) == 1
    added = '''
    if (partitionMode && stage == 64 && gProbe67Report.all && probe67Finalize(*context)) {
        context->lock();
        context->budget = SmUfsReadBudget::State{};
        const bool live = context->ready();
        context->unlock();
        const bool published = live && in2020_userdata_publish(this, *context,
            gProbe61Gpt.userFirst, gProbe61Gpt.userLast);
        kprintf("SMROOT112 PUBLISH %s stage=%u readonly=1\\n", published ? "PASS" : "STOP",
                in2020_userdata_publish_stage);
        for (;;) IOSleep(1000);
    }
'''
    return source.replace(anchor, added + anchor)


def compile_windows(scope):
    local = scope['w'] / 'userdata-headers'
    local.mkdir()
    identity(local / 'IN2020UserdataIdentity.h')
    (local / 'IN2020UserdataWindows.h').write_bytes((HERE / 'IN2020UserdataWindows.h').read_bytes())
    original = BASE['SOURCE']
    reader = (original / 'RootOwnerRead.h').read_text()
    plain = reader[reader.index('struct PlainReader {'):reader.index('} // namespace SmUfsOwnerRead')]
    (local / 'IN2020PlainWindowRead.h').write_text('#pragma once\n#include "RootWindowRead.h"\nnamespace SmUfsOwnerRead {\n' + plain + '}\n')
    text = (original / 'RootWindowIo.h').read_text()
    assert text.count('#include "RootOwnerRead.h"') == 1
    (local / 'RootWindowIo.h').write_text(text.replace('#include "RootOwnerRead.h"', '#include "IN2020PlainWindowRead.h"'))
    # The existing compiler searches its local directory before the old tree.
    fn = BASE['compile_partitions']
    globals_ = fn.__globals__
    old_runner, old_source = globals_['runner_source'], globals_['SOURCE']
    globals_['runner_source'] = runner
    # Make only a header overlay. The original beta sources remain read-only.
    wrapper = dict(scope)
    old_run = scope['run']
    def with_headers(name, command, cwd=None):
        if name == 'compile-ufs-partitions':
            command = command[:1] + ['-I', str(local)] + command[1:]
        return old_run(name, command, cwd) if cwd is not None else old_run(name, command)
    wrapper['run'] = with_headers
    try:
        result = fn(wrapper)
    finally:
        globals_['runner_source'] = old_runner
    scope['new'](scope['E'] / 'userdata-source.json', dict(
        headers={p.name: scope['sha'](p.read_bytes()) for p in local.iterdir()},
        reused={n: scope['sha']((original / n).read_bytes()) for n in ('RootContainer.h', 'RootWindowRead.h', 'RootWindowIo.h', 'RootOwnerRead.h')},
        signed_root_policy_linked=False, read_only=True, source_device_untouched=True))
    return result


def compile_mount(scope):
    local = scope['w'] / 'userdata-vfs'
    local.mkdir()
    header = (HERE / 'IN2020AppOSDetachedVfs.h').read_text()
    old = '\t\treturn EBUSY;\n'
    assert header.count(old) == 1
    header = header.replace(old, '\t\treturn strncmp(vfs_statfs(vnode_mount(rootvnode))->f_fstypename, "devfs", MFSNAMELEN) == 0 ? 0 : EBUSY;\n')
    (local / 'IN2020AppOSDetachedVfs.h').write_text(header)
    fn = APPOS['compile_detached_mount']
    old_here = fn.__globals__['HERE']
    fn.__globals__['HERE'] = local
    try:
        return fn(scope)
    finally:
        fn.__globals__['HERE'] = old_here


if __name__ == '__main__':
    build = E / 'build'
    if build.exists() and any(build.iterdir()):
        raise SystemExit('Refuse to overwrite a previous build attempt')
    build.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / 'evidence/r111-appos-mount/build/reuse-bindings.json', build / 'reuse-bindings.json')
    sys.argv.append('--appos-mount-probe')
    recipe = (HERE / 'compile_r93.py').read_text()
    recipe = recipe.replace('evidence/r111-appos-mount/build', 'evidence/r112-userdata-mount/build')
    recipe = recipe.replace('r111-native-appos-mount', 'r112-native-userdata-mount')
    old = "'COMPILE_UFS': (runpy.run_path(str(HERE/'build_r101_ufs.py'))['compile_partitions'] if UFS_PARTITIONS\n                    else runpy.run_path(str(HERE/'build_r97_ufs.py'))['compile_inventory']),"
    assert recipe.count(old) == 1
    recipe = recipe.replace(old, "'COMPILE_UFS': COMPILE_WINDOWS,")
    old = "'COMPILE_DETACHED_MOUNT': runpy.run_path(str(HERE / 'build_r107_appos.py'))['compile_detached_mount'] if APPOS_PROBE else None,"
    assert recipe.count(old) == 1
    recipe = recipe.replace(old, "'COMPILE_DETACHED_MOUNT': COMPILE_MOUNT,")
    old = '        path.write_text(code)'
    assert recipe.count(old) == 1
    new = '''        USERDATA_IDENTITY(path.parent / 'IN2020UserdataIdentity.h')
        (path.parent / 'IN2020UserdataMount.h').write_bytes((HERE / 'IN2020UserdataMount.h').read_bytes())
        code = code.replace('#include "IN2020AppOSMount.h"', '#include "IN2020AppOSMount.h"\\n#include "IN2020UserdataMount.h"')
        code = code.replace('\\tin2020_run_appos_probe();', '\\tin2020_run_userdata_probe();')
        path.write_text(code)'''
    recipe = recipe.replace(old, new)
    exec(compile(recipe, str(HERE / 'compile_r93.py'), 'exec'),
         {'__file__': str(HERE / 'compile_r93.py'), 'COMPILE_WINDOWS': compile_windows,
          'COMPILE_MOUNT': compile_mount, 'USERDATA_IDENTITY': identity})
