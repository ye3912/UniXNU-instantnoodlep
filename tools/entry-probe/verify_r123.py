"""Read the repaired PAN instructions and their negative control from boot images."""
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
OLD = runpy.run_path(str(HERE / 'verify_r122.py'))
P, B, BASE, ROOT, V, read = (OLD[name] for name in ('P', 'B', 'BASE', 'ROOT', 'V', 'read'))
E = ROOT / 'evidence/r123-native-pan'
PARENT = ROOT / 'evidence/r122-mach-allocate'


def device_evidence():
    file = PARENT / 'device/unixnu-serial-20261120-120343-133460.log'
    data = file.read_bytes()
    digest = B['sha'](data)
    assert digest == 'e1a70b90ef96932b6a9743b2bc87d230cacf7dabc728470c0324ea3bc2501b58'
    log = data.decode()
    stages = re.findall(r'^SMALLOC122 (\w+) seq=(\d+) result=(-?\d+) value=(0x[0-9a-f]+)', log, re.MULTILINE)
    assert stages == [('ENTER', '1', '0', '0x0'), ('ARGS', '2', '0', '0x41000'),
                      ('DISPATCH', '3', '1006632961', '0x203'), ('PORT', '4', '0', '0x203'),
                      ('PORT_RESULT', '5', '1', '0x0')]
    assert 'SMEL0120 CDC polls=7501 entered=3 last_enter=294 returned=3 last_return=294' in log
    assert 'SMEL0120 CACHE_SIG_BEGIN' not in log and 'SMEL0120 MAP' not in log
    return dict(source=str(file.relative_to(ROOT)), sha256=digest, bytes=len(data),
                task_port_resolved=True, request_bytes=0x41000, last_allocation_phase='PORT_RESULT',
                copyin_return_seen=False, allocator_entry_seen=False)


def disassemble(native, symbol):
    assembly = subprocess.check_output(
        ['llvm-objdump', '-d', '--disassemble-symbols=' + symbol, native], text=True, env=B['ENV'])
    rows = [(int(address, 16), int(word, 16), code.strip()) for address, word, code in
            re.findall(r'^([a-f0-9]+):\s+([a-f0-9]{8})\s+([^\n]+)', assembly, re.MULTILINE)]
    assert rows, symbol
    return rows


def writes_pan(rows):
    pattern = re.compile(r'msr\s+PAN, #(?:0x)?([01])\b', re.IGNORECASE)
    return [(address, word, int(match[1])) for address, word, code in rows
            if (match := pattern.match(code))]


def check_machine_code(path, final, old_path, old_final):
    result = {}
    for name in ('copyin', 'copyout'):
        rows = disassemble(path, '_' + name)
        old_rows = disassemble(old_path, '_' + name)
        assert not writes_pan(old_rows)
        assert all(BASE['at'](old_final, address, 4) == struct.pack('<I', word) for address, word, _ in old_rows)
        assert all(BASE['at'](final, address, 4) == struct.pack('<I', word) for address, word, _ in rows)
        operations = writes_pan(rows)
        assert [level for _, _, level in operations] == [0, 1], operations
        call, = [address for address, _, instruction in rows if instruction.endswith(f'<__b{name}>') and instruction.startswith('bl')]
        assert operations[0][0] < call < operations[1][0]
        result[name] = dict(clear=hex(operations[0][0]), inner=hex(call), restore=hex(operations[1][0]))
    for name in ('_arm_init', '_arm_init_cpu', '_arm_init_idle_cpu'):
        rows = disassemble(path, name)
        arm_init, = writes_pan(rows)
        address, word, level = arm_init
        assert level == 1 and BASE['at'](final, address, 4) == struct.pack('<I', word)
        result[name] = hex(address)
    for name in ('_machine_switch_context', '_machine_stack_handoff'):
        rows = disassemble(path, name)
        address, word = next((address, word) for address, word, instruction in rows
                             if re.match(r'mrs\s+\w+, PAN\b', instruction, re.IGNORECASE))
        assert BASE['at'](final, address, 4) == struct.pack('<I', word)
        assert not any(re.match(r'mrs\s+\w+, PAN\b', code, re.IGNORECASE)
                       for _, _, code in disassemble(old_path, name))
        result[name] = hex(address)
    return result


def main():
    previous = read(PARENT / 'r122-delivery.json')
    receipt = read(E / 'r123-delivery.json')
    binding = read(E / 'r123-software-binding.json')
    assert receipt['software_binding_sha256'] == B['sha'](P['P96']['canonical'](binding))
    assert receipt['source_sha256'] == B['sha']((HERE / 'package_r123.py').read_bytes())
    assert receipt['boot_args'] == previous['boot_args'].replace('build-tag=r122', 'build-tag=r123')
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    approval = read(E / 'build/native-pan-source.json')
    assert approval['parent_macro_undefined'] and len(approval['consumers']) == 8
    assert approval['patch_sha256'] == B['sha']((E / 'build/native-arm-pan.patch').read_bytes())
    with tempfile.TemporaryDirectory(prefix='r123-verify-') as temp:
        work = Path(temp)
        parts, files = BASE['image_files'](receipt, work, 'r123.fat')
        old_parts, old_files = BASE['image_files'](previous, work, 'r122.fat')
        assert all(parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert set(files) == set(old_files)
        assert all(files[P[key]] == old_files[P[key]] for key in ('CACHE', 'OWNER'))
        kernel, old_kernel = files[P['KERNEL']], old_files[P['KERNEL']]
        assert b'SMPAN123 PRE_EXEC' in kernel and b'SMPAN123 PRE_EXEC' not in old_kernel
        assert all(marker in kernel for marker in (b'SMALLOC122 %s seq=', b'SMEL0120 CACHE_SIG', b'SMEL0120 MAP'))
        assert B['sha'](kernel) == receipt['kernel_sha256'] and receipt['apple_executables_unchanged'] == 14
        native, old_native = work / 'native', work / 'old-native'
        V['native_file'](receipt, native)
        V['native_file'](previous, old_native)
        pan = check_machine_code(native, kernel, old_native, old_kernel)
    result = dict(passed=True, image_sha256=receipt['sha256'], kernel_sha256=receipt['kernel_sha256'],
                  r122_device=device_evidence(), pan_instructions=pan, r122_negative_control=True,
                  original_boot_and_policy_assets_match=True, hardware_tested=False)
    P['P']['write_json'](E / 'host-result.json', result)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
