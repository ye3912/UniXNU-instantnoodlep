"""Verify the TrustCache startup calls and inherited diagnostics in the final image."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BASE = runpy.run_path(str(HERE / 'verify_r112.py'))
B, ROOT, read = BASE['B'], BASE['R'], BASE['read_json']
E = ROOT / 'evidence/r116-trust-cache'
OLD = ROOT / 'evidence/r115-first-exec'


def native_file(receipt, path):
    archive = receipt['native_archive']
    data = subprocess.check_output(['git', '--git-dir=' + archive['git_dir'], 'cat-file', 'blob', archive['blob']])
    assert B['sha'](data) == archive['sha256']
    path.write_bytes(data)


def branch_sites(path, function, *, include_tail=False):
    report = subprocess.check_output(['llvm-objdump', '-d', '--disassemble-symbols=' + function, str(path)],
                                     text=True, env=B['ENV'])
    opcode = 'bl?' if include_tail else 'bl'
    pattern = rf'^([0-9a-f]+):\s+[0-9a-f]+\s+{opcode}\s+0x[0-9a-f]+ <([^>]+)>$'
    result = {}
    for address, name in re.findall(pattern, report, flags=re.MULTILINE):
        result.setdefault(name, []).append(int(address, 16))
    return result


def main():
    before, after = read(OLD / 'r115-delivery.json'), read(E / 'r116-delivery.json')
    report = read(E / 'build/probe-transfer.json')
    bindings = read(E / 'r116-software-binding.json')
    assert after['software_binding_sha256'] == B['sha'](BASE['PORT']['canonical'](bindings))
    assert after['r116_compile_recipe_sha256'] == B['sha']((HERE / 'compile_r116.py').read_bytes())
    assert after['r116_package_recipe_sha256'] == B['sha']((HERE / 'package_r116.py').read_bytes())
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    assert read(E / 'build/ufs-source.json')['bindings'] == read(OLD / 'build/ufs-source.json')['bindings']
    assert read(E / 'build/owner-objects.json')['sources'] == read(OLD / 'build/owner-objects.json')['sources']
    k = '::/EFI/UniXNU/Payloads/kernel.macho'
    a = k + '.adt'
    p = '::/EFI/UniXNU/Payloads/OwnerRoot.bin'
    config = '::/EFI/UniXNU/unixnu.toml'
    with tempfile.TemporaryDirectory(prefix='r116-trust-') as temp:
        work = Path(temp)
        oldparts, oldfiles = BASE['image_files'](before, work, 'old.fat')
        parts, files = BASE['image_files'](after, work, 'new.fat')
        assert all(oldparts[key] == parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert set(oldfiles) == set(files) == {k, a, p, config} and oldfiles[p] == files[p]
        assert B['sha'](files[p]) == bindings['inputs']['owner_policy_sha256']
        assert B['sha'](files[k]) == after['kernel_sha256'] == report['kernel_sha256']
        assert B['sha'](files[a]) == after['adt_sha256'] == bindings['final_adt_sha256']
        nodes = BASE['PORT']['READ_NODES'](files[a])
        BASE['root_identity'](nodes)
        memory = nodes['/chosen/memory-map']
        assert memory['RAMDisk']['hex'] == '00' * 16 and 'TrustCache' not in memory
        assert after['boot_args'] == before['boot_args'].replace('build-tag=r115', 'build-tag=r116')
        assert after['boot_args'].encode() in files[config] and b'SMEXEC116 TRUST bootstrap=' in files[k]
        oldplan, plan = read(OLD / 'build/prelink.json'), read(E / 'build/prelink.json')
        apple = []
        for entry in plan['extents']:
            if entry['segment'] == '__TEXT_EXEC':
                oldentry, = [row for row in oldplan['extents'] if row['module'] == entry['module'] and row['segment'] == '__TEXT_EXEC']
                assert BASE['at'](files[k], entry['va'], entry['size']) == BASE['at'](oldfiles[k], oldentry['va'], oldentry['size'])
                apple.append(entry['module'])
        oldnative, native = work / 'old-native', work / 'native'
        native_file(before, oldnative)
        native_file(after, native)
        oldcalls = branch_sites(oldnative, '_kernel_bootstrap_thread')
        calls = branch_sites(native, '_kernel_bootstrap_thread')
        names = ('_mac_policy_initmach', '_trust_cache_runtime_init', '_load_static_trust_cache', '_machine_lockdown', '_bsd_init')
        assert all(name not in oldcalls for name in names[1:3])
        ordered = [calls[name][0] for name in names]
        assert ordered == sorted(ordered) and len(set(ordered)) == len(ordered)
        startup_data = native.read_bytes()
        for name in names[1:3]:
            site, = calls[name]
            assert BASE['at'](files[k], site, 4) == BASE['at'](startup_data, site, 4)
        assert '_lck_rw_lock_shared' in branch_sites(oldnative, '_query_trust_cache')
        assert '_lck_rw_lock_shared' in branch_sites(native, '_query_trust_cache')
        callmap = read(E / 'build/startup-callsites.json')
        for name, addresses in callmap.items():
            site = int(addresses['new'], 16)
            assert site in calls[name]
            edit, = [row for row in report['edits'] if row['old_va'] == addresses['old']]
            assert int(edit['new_va'], 16) == site
            final_word, = struct.unpack('<I', BASE['at'](files[k], site, 4))
            expected = report['entry_branch'] if name == '_bsd_init' else edit['inherited_word']
            assert final_word == int(expected, 16)
    results = dict(passed=True, image_sha256=after['sha256'], kernel_sha256=after['kernel_sha256'],
                   original_missing_startup_calls=True, native_call_sites={k: hex(v) for k, v in zip(names, ordered)},
                   inherited_callsites=callmap, external_trust_cache_payload=False, apple_exec_segments=len(apple),
                   hardware_tested=False, verifier_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    with (E / 'host-result.json').open('x') as stream:
        json.dump(results, stream, indent=2)
        stream.write('\n')
    print(json.dumps(results))


if __name__ == '__main__':
    main()
