"""Check the panic's instruction, old null argument and repaired stack argument."""
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
R123 = runpy.run_path(str(HERE / 'verify_r123.py'))
P, B, BASE, ROOT, V, read, disassemble = (
    R123[name] for name in ('P', 'B', 'BASE', 'ROOT', 'V', 'read', 'disassemble')
)
E = ROOT / 'evidence/r124-dyld-path'
OLD = ROOT / 'evidence/r123-native-pan'


def parent_evidence():
    log = OLD / 'device/unixnu-serial-20261120-125017-133460.log'
    raw = log.read_bytes()
    digest = B['sha'](raw)
    assert digest == '6809ad92e0e06795a1335fc5358b97fe85af90468f14df4f8c8990e83d8f8560'
    data = raw.decode()
    assert 'SMPAN123 PRE_EXEC feature=2 span=0' in data
    assert 'SMEL0120 RETURN seq=9 call=5 errno=0' in data
    assert 'Kernel data abort. at pc 0xfffffff0073fa954, lr 0xfffffff00786c268' in data
    assert 'x3:  0x0000000000000000' in data
    assert 'esr: 0x96000045' in data and 'far: 0x0000000000000000' in data
    assert 'SMEL0120 CACHE_SIG_BEGIN' not in data
    return dict(source=str(log.relative_to(ROOT)), sha256=digest, bytes=len(raw), pan=2, span=0,
                completed_bsd_calls=9, panic_pc=0xfffffff0073fa954, panic_lr=0xfffffff00786c268,
                esr='0x96000045', far='0x0', copyinstr_out_argument='0x0')


def verify_call(kernel, native, old_kernel, old_native, parent):
    def at(image, address):
        return struct.unpack('<I', BASE['at'](image, address, 4))[0]

    panic_pc, panic_lr = (parent[field] for field in ('panic_pc', 'panic_lr'))
    old_call, = V['branch_sites'](old_native, '_unix_syscall')['_copyinstr']
    assert old_call == panic_lr - 4
    assert at(old_kernel, panic_pc) == 0xf900007f      # str xzr, [x3]
    assert at(old_kernel, old_call - 4) == 0xd2800003  # mov x3, #0

    call, = V['branch_sites'](native, '_unix_syscall')['_copyinstr']
    rows = disassemble(native, '_unix_syscall')
    idx, = [i for i, (address, _, _) in enumerate(rows) if address == call]
    address, instruction, _ = rows[idx - 2]
    assert instruction & 0xffc003ff == 0x910003e3       # add x3, sp, #size_slot
    slot = (instruction >> 10) & 0xfff
    _, frame_instr, _ = rows[0]
    assert frame_instr & 0xffc003ff == 0xd10003ff     # sub sp, sp, #frame_size
    frame_bytes = (frame_instr >> 10) & 0xfff
    assert slot % 8 == 0 and slot + 8 <= frame_bytes
    _, path_instr, _ = rows[idx - 3]
    assert path_instr & 0xffc003ff == 0x910003e1       # add x1, sp, #path_buffer
    assert slot + 8 <= ((path_instr >> 10) & 0xfff)
    assert rows[idx - 1][1] == 0x52802002             # mov w2, #256
    assert at(kernel, address) == instruction and at(kernel, call) == rows[idx][1]
    assert rows[idx + 1][2].startswith('cbnz\tw0,')

    for name in ('_copyin', '_copyout', '_copyinstr'):
        control = R123['writes_pan'](disassemble(native, name))
        old_control = R123['writes_pan'](disassemble(old_native, name))
        assert [level for _, _, level in control] == [0, 1]
        assert [level for _, _, level in old_control] == [0, 1]
        assert all(word == at(kernel, pc) for pc, word, _ in control)
    return dict(old_call=hex(old_call), old_out_arg_pc=hex(old_call - 4),
                new_call=hex(call), new_out_arg_pc=hex(address), new_out_arg_sp_offset=slot)


def main():
    before = read(OLD / 'r123-delivery.json')
    receipt = read(E / 'r124-delivery.json')
    binding = read(E / 'r124-software-binding.json')
    assert receipt['software_binding_sha256'] == B['sha'](P['P96']['canonical'](binding))
    assert receipt['source_sha256'] == B['sha']((HERE / 'package_r124.py').read_bytes())
    assert receipt['boot_args'] == before['boot_args'].replace('build-tag=r123', 'build-tag=r124')
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    old_source = read(OLD / 'build/dyld-cache-source.json')
    source = read(E / 'build/dyld-cache-source.json')
    for component in ('ubc', 'trust'):
        for field in ('original_sha256', 'compiled_sha256', 'compile_record_sha256'):
            assert source[component][field] == old_source[component][field]
    assert source['trace_header_sha256'] != old_source['trace_header_sha256']
    parent = parent_evidence()
    with tempfile.TemporaryDirectory(prefix='r124-verify-') as temp:
        work = Path(temp)
        parts, files = BASE['image_files'](receipt, work, 'r124.fat')
        old_parts, old_files = BASE['image_files'](before, work, 'r123.fat')
        assert all(parts[name] == old_parts[name] for name in ('blob', 'shim', 'fd', 'dtb'))
        assert set(files) == set(old_files)
        assert all(files[P[key]] == old_files[P[key]] for key in ('CACHE', 'OWNER'))
        kernel, old_kernel = files[P['KERNEL']], old_files[P['KERNEL']]
        assert B['sha'](kernel) == receipt['kernel_sha256'] and receipt['apple_executables_unchanged'] == 14
        marker = b'SMEL0120 OPEN code=%u errno=%d fd=%d dirfd=%d path=%s'
        assert marker in kernel and marker not in old_kernel
        for inherited in (b'SMPAN123 PRE_EXEC', b'SMEL0120 CACHE_SIG_BEGIN', b'SMEL0120 MAP'):
            assert inherited in kernel and inherited in old_kernel
        native, old_native = work / 'native', work / 'old-native'
        V['native_file'](receipt, native)
        V['native_file'](before, old_native)
        sites = verify_call(kernel, native, old_kernel, old_native, parent)
    parent = {**parent, 'panic_pc': hex(parent['panic_pc']), 'panic_lr': hex(parent['panic_lr'])}
    result = dict(passed=True, image_sha256=receipt['sha256'], kernel_sha256=receipt['kernel_sha256'],
                  r123_device=parent, copyinstr_sites=sites, r123_null_negative_control=True,
                  pan_and_original_policy_retained=True, hardware_tested=False)
    P['P']['write_json'](E / 'host-result.json', result)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
