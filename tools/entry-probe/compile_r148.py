"""Reuse GF's original Cryptex library union on the verified IN2020 volumes."""
import hashlib
import re

from compile_r119 import compile_replacement
from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once
from compile_r137 import exit_source
from compile_r147 import HERE, compile_trace, exec_source, launch

STAGE = 'r148-systemos-libraries'
MEDIA = 'bsd/dev/kebab_cryptex_media.c'
BINDFS = 'bsd/miscfs/bindfs/bind_vfsops.c'
MEDIA_SHA = 'ff63edfc07f4e82ef5c58060420395dd0dad3a53ccfeb29ffedeaa768c8c5a79'
BINDFS_SHA = '033df49ce2138caf00db1144375265c9bb251315ccb297768d28474654079529'


def bindfs_source(source):
    assert hashlib.sha256(source.encode()).hexdigest() == BINDFS_SHA
    guard = '#if defined(KEBAB)'
    assert source.count(guard) == 2
    return source.replace(guard, guard + ' || defined(IN2020_BOARD)')


def union_source(source):
    start = source.index('int\nkebab_cryptex_libraries_prepare(void)')
    end = source.index('\n}\n', start) + len('\n}\n')
    code = source[start:end]
    code = once(code, 'int\nkebab_cryptex_libraries_prepare(void)',
                'static int\nin2020_systemos_libraries(vnode_t os_root, mount_t kcm_system, mount_t kcm_owned_mount)')
    code = once(code, 'KEBAB_CRYPTEX_MOUNT_PATH', 'IN2020_SYSTEMOS_MOUNT')
    original_gate = ''' unsigned mode=0;PE_parse_boot_argn("kebab_apfs_tool",&mode,sizeof(mode));
 if(mode!=12 || kdf_policy())return EPERM;
 int error=kebab_cryptex_mount_recheck();'''
    code = once(code, original_gate, ''' if (!in2020_native_owner_accepted || rootvnode != os_root ||
     (kcm_system == kcm_owned_mount) || !in2020_library_mount_readonly(kcm_system) ||
     !in2020_library_mount_readonly(kcm_owned_mount)) return EAUTH;
 int error = 0;''')
    code = once(code, 'kebab_cryptex_vnode_recheck(upper)', 'vnode_mount(upper) != kcm_owned_mount')
    code = once(code, 'kcm_mount_readonly(kcm_system)', 'in2020_library_mount_readonly(kcm_system)')
    code = once(code, 'kcm_verify_file_on_mount(path,files[i].bytes,files[i].hash,kcm_owned_mount);',
                'in2020_library_verify(path,files[i].bytes,files[i].hash,kcm_owned_mount);')
    code = once(code, ' if(!error)error=kernel_mount("bindfs",', '''
 printf("SMLIB148 VERIFY required=3 errno=%d\\n", error);
 if (error) goto out;
 error=kernel_mount("bindfs",''')
    code = once(code, ' if(!error)error=vnode_lookup(target,VNODE_LOOKUP_NOFOLLOW,&visible,ctx);',
                ' printf("SMLIB148 MOUNT errno=%d\\n", error);\n'
                ' if(!error)error=vnode_lookup(target,VNODE_LOOKUP_NOFOLLOW,&visible,ctx);')
    code = once(code, '  if(!error)error=kebab_cryptex_vnode_recheck(backing);',
                '  if(!error && (!vnode_isreg(backing) || vnode_mount(backing)!=kcm_owned_mount)) error=EAUTH;')
    # Keep the GF byte pin and adapt only the owner-mount binding.
    start = code.index(' /* Missing upper dyld')
    code = code[:start] + code[start:].replace(
        ' if(!error)error=kcm_verify_boot_file("/usr/lib/dyld",922912,dyld);\n'
        ' if(!error)error=kebab_cryptex_mount_recheck();',
        ' if(!error)error=in2020_library_verify("/usr/lib/dyld",922912,dyld,kcm_system);\n'
        ' if(!error && (rootvnode!=os_root || !in2020_library_mount_readonly(kcm_owned_mount))) error=EAUTH;')
    # All postmount failures stop before launchd through the existing exec gate.
    code = once(code, ' if(visible)vnode_put(visible);', 'out:\n if(visible)vnode_put(visible);')
    # Keep dyld in scope when the early error goes directly to cleanup.
    dyld = re.search(r'^ static const uint8_t dyld\[32\].*$', code, re.M)[0]
    code = once(code, dyld + '\n', '')
    code = once(code, ' static const char target[] = "/usr/lib";',
                ' static const char target[] = "/usr/lib";\n' + dyld)
    return once(code, ' printf("KEBAB CRYPTEX LIBRARIES: original3 SHA/RO union + original lower dyld/root identity %s (%d)\\n",error?"FAIL":"PASS",error);',
                ' printf("SMLIB148 RESULT errno=%d\\n", error);')


def overlay_source(media):
    assert hashlib.sha256(media.encode()).hexdigest() == MEDIA_SHA
    start = media.index('static int\nkcm_verify_file_on_mount(')
    end = media.index('\nstatic int\nkcm_verify_boot_file(', start)
    verifier = media[start:end].replace('kcm_verify_file_on_mount', 'in2020_library_verify')
    verifier = once(verifier, 'vfs_context_current()', 'vfs_context_kernel()')
    verifier = once(verifier, 'kcm_mount_readonly(expected_mount)', 'in2020_library_mount_readonly(expected_mount)')
    verifier = verifier.replace('KCM_CHUNK', 'IN2020_LIBRARY_CHUNK')
    return '''/* GF 0287 original Cryptex library union with IN2020's native owner mount. */
#define IN2020_LIBRARY_CHUNK (64u * 1024u)
static bool
in2020_library_mount_readonly(mount_t volume)
{
    return (vfs_flags(volume) & MNT_RDONLY) != 0;
}

extern int bindfs_getbackingvnode(vnode_t, vnode_t *);
''' + verifier + '\n' + union_source(media) + '\n#undef IN2020_LIBRARY_CHUNK\n'


def integrate_exec(source, overlay):
    source = exec_source(source)
    anchor = 'static int\nin2020_systemos_prepare(proc_t p,'
    source = once(source, anchor, overlay + '\n' + anchor)
    anchor = '    kfree_data(header, IN2020_CACHE_PREFIX);\n    if (!error) {'
    return once(source, anchor, '''    kfree_data(header, IN2020_CACHE_PREFIX);
    if (!error) {
        error = in2020_systemos_libraries(os_root, os_volume, volume);
    }
    if (!error) {''')


def compile_libraries(scope):
    compile_trace(scope)
    candidate = scope['w'] / 'bind_vfsops.c'
    candidate.write_text(bindfs_source((scope['source'] / BINDFS).read_text()))
    receipt = compile_replacement(scope, BINDFS, candidate, [], 'r148-bindfs')
    receipt['cryptex_source_sha256'] = MEDIA_SHA
    scope['new'](scope['E'] / 'library-bindfs-source.json', receipt)


if __name__ == '__main__':
    from verify_r143 import XNU

    media = (XNU.parents[1] / MEDIA).read_text()
    overlay = overlay_source(media)
    build_restore(STAGE,
                  lambda source: finish_stage(source, lambda code: launch(code).replace('SMLAUNCH146', 'SMLAUNCH148')),
                  live_provider, compile_libraries, exit_source,
                  lambda source: integrate_exec(source, overlay))
