"""Apply the GF installer Library repair to authenticated IN2020 RAM Data."""
from functools import partial
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile

from compile_r133 import INPUTS, XNU
from compile_r134 import once
import dynamic_store_r163 as previous
from identity_r160 import verify_aes
import migration_r157 as migration
from nonce_r155 import build as build_restore
from package_r132 import package as build_image


STAGE = 'r164-installer-library'
PARENT = previous.STAGE
DATE = previous.DATE
TEMPLATE = 'kebab_data_template_impl.h'
GF_FIXTURE = (migration.HERE.parents[2] / 'desktop-r39/reference/gf/docs/qualification/0453/'
              'installer-library-production-test.cpp')
GF_FIXTURE_SHA256 = '2595cdf700cc9d7dbcd9e8547d6ea8bfa4fb53811eb0ebf8d1dd99350acc9058'
GF_FUNCTION_SHA256 = '4984ca0162ab3ce28437ddadd75eae2be394155f0476215f71f99c76bd1a9a9c'
MARKERS = tuple(marker.replace(b'r163\0', b'r164\0').replace(b'SMUI163', b'SMUI164')
                for marker in previous.MARKERS) + (b'SMINSTALL164 LIBRARY', b'SMINSTALL164 RESULT')


def gf_function():
    raw = (XNU / TEMPLATE).read_bytes()
    assert sha256(raw).hexdigest() == INPUTS[TEMPLATE]
    source = raw.decode()
    start = source.index('static int\nkdi_installer_library_prepare(')
    end = source.index('\n}\n', start) + 3
    function = source[start:end]
    assert sha256(function.encode()).hexdigest() == GF_FUNCTION_SHA256
    return function


def ram_repair(function):
    code = once(function, 'static int\n', 'static int __attribute__((noinline))\n')
    return once(code, 'if(!error)error=kebab_ufs_sync();', '').replace(
        'KEBAB INSTALLER LIBRARY:', 'SMINSTALL164 LIBRARY')


def launch_source(source):
    source = migration.launch_source(source)
    wrapper = '''
static int __attribute__((noinline))
in2020_installer_library_after_restore(proc_t p)
{
    const char path[] = "/private/var";
    struct nameidata nd;
    NDINIT(&nd, LOOKUP, OP_LOOKUP, NOFOLLOW, UIO_SYSSPACE,
        CAST_USER_ADDR_T(path), vfs_context_current());
    nd.ni_flag |= NAMEI_NOFOLLOW_ANY;
    int error = namei(&nd);
    if (error) return error;
    vnode_t root = nd.ni_vp;
    nameidone(&nd);

    mount_t data = vnode_mount(root);
    vnode_t block = vfs_devvp(data);
    const dev_t mounted = block ? vnode_specrdev(block) : NODEV;
    if (block) vnode_put(block);
    error = vnode_isdir(root) ? in2020_restore_identity(p, data, mounted) : EAUTH;
    if (!error) error = kdi_installer_library_prepare(data);
    vnode_put(root);
    return error;
}

'''
    start = 'static void __attribute__((noreturn))\nin2020_launch_after_restore('
    source = once(source, start, ram_repair(gf_function()) + '\n' + wrapper + start)
    gate = '    if (nonce_status) in2020_first_exec_stop(nonce_status);'
    return once(source, gate, gate + '''

    const int installer_status = in2020_installer_library_after_restore(p);
    printf("SMINSTALL164 RESULT errno=%d ram_data_only=1\\n", installer_status);
    if (installer_status) in2020_first_exec_stop(installer_status);''')


def fixture_controls():
    raw = GF_FIXTURE.read_bytes().replace(b'\r\n', b'\n')
    assert sha256(raw).hexdigest() == GF_FIXTURE_SHA256
    original = gf_function()
    fixture = once(raw.decode(), original, ram_repair(original))
    fixture = once(fixture, 'static int kebab_ufs_sync(){assert(!refs&&syncs==1);flushes++;return flushError;}\n', '')
    fixture = once(fixture, 'syncs==1&&flushes==1&&gets==2', 'syncs==1&&!flushes&&gets==2')
    fixture = once(fixture, 'kdi_installer_library_prepare(18)==5&&!refs&&sets==1&&syncs==1&&flushes==1',
                   '!kdi_installer_library_prepare(18)&&!refs&&sets==1&&syncs==1&&!flushes')
    wrong_owner = once(fixture, 'a.va_uid==(uid_t)-2&&', 'true&&')
    with tempfile.TemporaryDirectory(prefix='r164-library-') as directory:
        root = Path(directory)
        program = root / 'installer.cpp'
        binary = root / 'installer'
        for source, passes in ((wrong_owner, False), (fixture, True)):
            program.write_text(source)
            subprocess.run(['/usr/bin/clang++', '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror',
                            program, '-o', binary], check=True, cwd=root)
            result = subprocess.run([binary], capture_output=True, text=True, timeout=20, cwd=root)
            if passes:
                assert result.returncode == 0 and 'PASS 27' in result.stdout, result.stderr
            else:
                assert result.returncode != 0 and 'Assertion' in result.stderr, result.stdout
    return dict(gf_fixture_sha256=GF_FIXTURE_SHA256, gf_function_sha256=GF_FUNCTION_SHA256,
                model_cases=27, wrong_owner_gate_rejected=True, ufs_flush_used=False)


def configure(scope):
    previous.configure(scope, stage=STAGE)
    scope['new'](scope['E'] / 'installer-library-controls.json', fixture_controls())


def build():
    build_restore(STAGE, configure, launch_source)


def package():
    build_image(STAGE, PARENT, PARENT, MARKERS, __file__, expected_executables=17, output_date=DATE)


def verify():
    from verify_r133 import V, BASE, P
    from verify_r152 import E, read, verify as verify_image

    active = E.parent / STAGE
    final = read(active / 'r164-delivery.json')
    with tempfile.TemporaryDirectory(prefix='r164-host-') as directory:
        root = Path(directory)
        native = root / 'native'
        V['native_file'](final, native)
        _, files = BASE['image_files'](final, root, 'r164.fat')
        kernel = files[P['KERNEL']]
        native_bytes = native.read_bytes()
        expected = {
            '_in2020_launch_after_restore': ('_in2020_nonce_restore', '_in2020_installer_library_after_restore',
                                             '_load_init_program_at_path'),
            '_in2020_installer_library_after_restore': ('_in2020_restore_identity', '_kdi_installer_library_prepare'),
            # XNU inlines kdi_lookup into its namei and vnode_mount operations.
            '_kdi_installer_library_prepare': ('_namei', '_vnode_mount', '_vnode_setattr', '_vnode_getattr', '_VFS_SYNC'),
        }
        for caller, targets in expected.items():
            sites = V['branch_sites'](native, caller)
            assert '_kebab_ufs_sync' not in sites
            for target in targets:
                addresses = sites[target]
                assert addresses and all(BASE['at'](kernel, va, 4) == BASE['at'](native_bytes, va, 4)
                                         for va in addresses)
            if caller != '_kdi_installer_library_prepare':
                ordered = [sites[target][0] for target in targets]
                assert ordered == sorted(ordered)
            else:
                assert sites['_vnode_setattr'][0] < sites['_vnode_getattr'][-1] < sites['_VFS_SYNC'][0]
    verify_image(STAGE, PARENT, markers=MARKERS, verify_aes_binding=verify_aes)


def finish():
    from finalize_r152 import finalize

    finalize(STAGE, 'r161-reseed-dependencies', (previous.PARENT, PARENT, STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=build, package=package, efi=partial(migration.efi, STAGE),
                 verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
