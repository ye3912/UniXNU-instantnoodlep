"""Advance the qualified readonly windows through the original BSD root path."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent


def replace_once(code, old, new):
    assert code.count(old) == 1, old
    return code.replace(old, new)


def root_consumer(code, folder, evidence):
    header = HERE / 'IN2020NativeRootStage.h'
    (folder / header.name).write_bytes(header.read_bytes())
    before = code
    code = replace_once(code, '#include "IN2020UserdataMount.h"',
                        '#include "IN2020UserdataMount.h"\n#include "IN2020NativeRootStage.h"')
    code = replace_once(code, '\tin2020_run_userdata_probe();',
        '\tif (in2020_native_root_requested()) {\n'
        '\t\tprintf("SMROOT113 BEGIN original BSD root path\\n");\n'
        '\t} else {\n\t\tin2020_run_userdata_probe();\n\t}')
    code = replace_once(code, '\tsmcdc92_pre_root_hold();',
                        '\tif (!in2020_native_root_requested()) smcdc92_pre_root_hold();')
    code = replace_once(code, '\t\tsetconf();',
                        '\t\tsetconf();\n\t\tif (in2020_native_root_requested()) in2020_native_root_selected_check();')
    code = replace_once(code, '\t\tif (0 == (err = vfs_mountroot())) {',
                        '\t\terr = vfs_mountroot();\n'
                        '\t\tif (in2020_native_root_requested()) in2020_native_root_after_mount(err);\n'
                        '\t\tif (0 == err) {')
    old = '\tif (VFS_ROOT(mountlist.tqh_first, &init_rootvnode, vfs_context_kernel())) {'
    code = replace_once(code, old,
        '\tint in2020_root_vfs_error = VFS_ROOT(mountlist.tqh_first, &init_rootvnode, vfs_context_kernel());\n'
        '\tif (in2020_native_root_requested() && in2020_root_vfs_error)\n'
        '\t\tin2020_native_root_stop("VFS_ROOT", in2020_root_vfs_error);\n'
        '\tif (in2020_root_vfs_error) {')
    old = '\tinit_rootvnode = NULLVP;  /* use rootvnode after this point */'
    code = replace_once(code, old, old + '\n\tif (in2020_native_root_requested()) in2020_native_root_vnode_published();')
    old = '\t\t\tint autherr = VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH, NULL, 0, vfs_context_kernel());'
    code = replace_once(code, old, old + '\n\t\t\tif (in2020_native_root_requested()) in2020_native_root_auth_result(autherr);')
    old = '\n\n#if CONFIG_NETBOOT\n\tif (netboot) {'
    code = replace_once(code, old,
        '\n\n\tif (in2020_native_root_requested()) in2020_native_root_stop("AUTH_NOT_CALLED", ENOTSUP);' + old)
    assert code.count('VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH, NULL, 0, vfs_context_kernel())') == 1
    assert 'autherr = 0;' not in code and code.index('in2020_native_root_auth_result(autherr)') < code.index('KEBAB: root volume is not sealed')
    import hashlib
    with (evidence / 'native-root-consumer.json').open('x') as f:
        json.dump(dict(before_sha256=hashlib.sha256(before.encode()).hexdigest(),
                       after_sha256=hashlib.sha256(code.encode()).hexdigest(),
                       header_sha256=hashlib.sha256(header.read_bytes()).hexdigest(),
                       native_auth_ioctl_retained=True, original_auth_result_unchanged=True,
                       stop_before_legacy_unsealed_fallback=True, user_processes_enabled=False), f, indent=2)
        f.write('\n')
    return code


if __name__ == '__main__':
    recipe = (HERE / 'compile_r112.py').read_text()
    recipe = recipe.replace('r112-userdata-mount', 'r113-native-root-stage')
    recipe = recipe.replace('r112-native-userdata-mount', 'r113-native-root-stage')
    anchor = '        path.write_text(code)\'\'\''
    assert recipe.count(anchor) == 1
    recipe = recipe.replace(anchor, '        code = ROOT_CONSUMER(code, path.parent, evidence)\n' + anchor)
    anchor = "'COMPILE_MOUNT': compile_mount, 'USERDATA_IDENTITY': identity}"
    assert recipe.count(anchor) == 1
    recipe = recipe.replace(anchor, "'COMPILE_MOUNT': compile_mount, 'USERDATA_IDENTITY': identity, 'ROOT_CONSUMER': ROOT_CONSUMER}")
    exec(compile(recipe, str(HERE / 'compile_r112.py'), 'exec'),
         {'__file__': str(HERE / 'compile_r112.py'), '__name__': '__main__', 'ROOT_CONSUMER': root_consumer})
