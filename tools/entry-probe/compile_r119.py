"""Build dyld EL0 and the original cache-signature compatibility path."""
import difflib
import hashlib
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
E = HERE.parents[1] / 'evidence/r119-dyld-start'
STAGE = runpy.run_path(str(HERE / 'compile_r118.py'))
once = STAGE['once']


def exec_source(code):
    code = STAGE['instrument_exec'](code)
    code = once(code, 'extern bool in2020_first_exec_armed;',
                'extern bool in2020_first_exec_armed;\nbool in2020_dyld_user_armed;')
    code = once(code, '        in2020_first_exec_stop(result);', '''        if (result) {
            in2020_first_exec_stop(result);
        }
        in2020_dyld_user_armed = true;
        printf("SMEL0119 RELEASE pid=1\\n");''')
    start = code.index('load_init_program_at_path(proc_t p, user_addr_t scratch_addr, const char* path)')
    end = code.index('\nstatic const char * init_programs[]', start)
    function = code[start:end]
    function = once(function, '\tstruct execve_args init_exec_args;',
        '\tstruct execve_args init_exec_args;\n    const user_addr_t env_storage = scratch_addr + 0x800;')
    function = once(function, '\tinit_exec_args.envp = USER_ADDR_NULL;', '''\tinit_exec_args.envp = USER_ADDR_NULL;
    if (in2020_first_exec_armed && proc_getpid(p) == 1 && strcmp(path, "/sbin/launchd") == 0) {
        static const char cache_path[] = "DYLD_SHARED_CACHE_DIR=/private/preboot/System/Library/Caches/com.apple.dyld";
        const user64_addr_t envp[] = {env_storage + 0x40, USER_ADDR_NULL};
        error = copyout(cache_path, envp[0], sizeof(cache_path));
        if (!error) {
            error = copyout(envp, env_storage, sizeof(envp));
        }
        printf("SMEL0119 ENV errno=%d path=%s\\n", error, cache_path);
        if (error) {
            in2020_first_exec_stop(error);
        }
        init_exec_args.envp = env_storage;
    }''')
    return code[:start] + function + code[end:]


def compile_replacement(scope, relative, candidate, defines, name, includes=(), record_suffix='.o.json'):
    original = scope['source'] / relative
    record, = scope['OBJ'].rglob(original.stem + record_suffix)
    spec = json.loads(record.read_text().strip().rstrip(','))
    flags, cwd = scope['mb'].compile_flags(spec)
    output = candidate.with_suffix('.o')
    scope['run']('compile-' + name,
                 flags[:1] + [f'-I{path}' for path in includes] + flags[1:] + defines +
                 ['-iquote', str(original.parent), '-c', candidate, '-o', output], cwd)
    baseline = (Path(spec['directory']) / spec['output']).resolve() if 'output' in spec else record.with_suffix('')
    assert baseline in scope['inputs'] and baseline not in scope['compiled']
    scope['compiled'][baseline] = output
    return dict(original_sha256=scope['sha'](original.read_bytes()),
                compiled_sha256=scope['sha'](candidate.read_bytes()),
                compile_record_sha256=scope['sha'](record.read_bytes()), object_sha256=scope['sha'](output.read_bytes()))


def compile_dyld(scope):
    src = scope['source']
    tmp = scope['w'] / 'dyld-cache'
    tmp.mkdir()
    ubc, header = 'bsd/kern/ubc_subr.c', 'bsd/sys/ubc_internal.h'
    for relative in (ubc, header):
        copy = tmp / relative
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes((src / relative).read_bytes())
    reference = scope['H']['CORE'] / 'patches/xnu/native-4k-signature-hash-cache.patch'
    scope['run']('apply-native-4k-signature', ['git', 'apply', reference], tmp)
    facts = dict(ubc=compile_replacement(scope, ubc, tmp / ubc,
                 ['-UXNU_NATIVE_CS_HASH_CACHE', '-DXNU_NATIVE_CS_HASH_CACHE=1'], 'r119-ubc', (tmp / 'bsd',)),
                 upstream_patch_sha256=scope['sha'](reference.read_bytes()),
                 overlay_header_sha256=scope['sha']((tmp / header).read_bytes()))
    # Only the native runtime's existing configuration changes for the second Apple module.
    trust = 'bsd/kern/kern_trustcache.c'
    copy = tmp / Path(trust).name
    copy.write_bytes((src / trust).read_bytes())
    facts['trust'] = compile_replacement(scope, trust, copy,
        ['-UCONFIG_SECOND_STATIC_TRUST_CACHE', '-DCONFIG_SECOND_STATIC_TRUST_CACHE=1'], 'r119-trust')
    syscalls = 'bsd/dev/arm/systemcalls.c'
    old = (src / syscalls).read_text()
    trace = (HERE / 'IN2020DyldTrace.h').read_text()
    new = once(old, '\nvoid\nunix_syscall(', '\n' + trace + '\nvoid\nunix_syscall(')
    marker = '\tarm_prepare_syscall_return(callp, state, uthread, error);\n\n\tuthread->uu_flag &= ~UT_NOTCANCELPT;\n\tuthread->syscall_code = 0;'
    new = once(new, marker, marker + '''
    if (pid == 1 && in2020_dyld_user_armed && callp == &sysent[syscode]) {
        in2020_dyld_syscall(syscode, error, uthread);
    }''')
    copy = tmp / Path(syscalls).name
    copy.write_text(new)
    facts['syscalls'] = compile_replacement(scope, syscalls, copy, [], 'r119-syscall')
    facts['trace_header_sha256'] = hashlib.sha256(trace.encode()).hexdigest()
    delta = ''
    for relative, patched in ((ubc, tmp / ubc), (header, tmp / header), (syscalls, copy)):
        delta += ''.join(difflib.unified_diff((src / relative).read_text().splitlines(True),
                    patched.read_text().splitlines(True), 'a/' + relative, 'b/' + relative))
    (scope['E'] / 'dyld-cache-source.patch').write_text(delta)
    scope['new'](scope['E'] / 'dyld-cache-source.json', facts)


if __name__ == '__main__':
    signatures = json.loads((E / 'cache-signatures.json').read_bytes())
    assert signatures['page_shift_counts'] == {'14': 43} and signatures['files_matching_system_trust_cache'] == 43
    recipe = (HERE / 'compile_r116.py').read_text().replace('r116-trust-cache', 'r119-dyld-start')
    recipe = once(recipe, "['instrument_exec'] = instrument_exec", "['instrument_exec'] = DYLD_EXEC")
    recipe = once(recipe, '        compile_startup(scope)\n', '        compile_startup(scope)\n        COMPILE_DYLD(scope)\n')
    exec(compile(recipe, __file__, 'exec'), {'__file__': __file__, '__name__': '__main__',
         'DYLD_EXEC': exec_source, 'COMPILE_DYLD': compile_dyld})
