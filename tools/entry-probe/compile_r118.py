"""Run the original SystemOS mount and cache preflight before native exec."""
import hashlib
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE.parents[1] / 'evidence/r118-systemos'
TRUST = runpy.run_path(str(HERE / 'compile_r116.py'))
once = TRUST['once']


def identity():
    data = (EVIDENCE / 'host-systemos.json').read_bytes()
    facts = json.loads(data)
    assert facts['mountpoint'] == '/private/preboot' and len(facts['members']) == 43
    output = [f'#define IN2020_CACHE_PREFIX {facts["prefix_bytes"]}',
              '#define IN2020_SYSTEMOS_MOUNT ' + json.dumps(facts['mountpoint']),
              '#define IN2020_SYSTEMOS_UUID ' + json.dumps(facts['volume_uuid']),
              'struct in2020_cache_member { const char *path; off_t size; unsigned compression; uint8_t sha256[32]; };',
              'static const struct in2020_cache_member in2020_cache_members[] = {']
    for member in facts['members']:
        path = json.dumps(facts['mountpoint'] + member['path'])
        digest = ', '.join(f'{byte:#04x}' for byte in bytes.fromhex(member['sha256']))
        output.append(f'    {{ {path}, {member["bytes"]}, {member["compression"] or 0}, {{ {digest} }} }},')
    output.append('};\n')
    return '\n'.join(output)


def instrument_exec(code):
    revised = TRUST['instrument_exec'](code)
    header = (HERE / 'IN2020SystemOSStage.h').read_text()
    anchor = '\nvoid\nload_init_program(proc_t p)'
    revised = once(revised, anchor, '\n' + identity() + header + '\n' + anchor)
    line = '\t(void) mach_vm_allocate_kernel(map, &scratch_addr, map_page_size, VM_FLAGS_ANYWHERE, VM_KERN_MEMORY_NONE);'
    revised = once(revised, line, line + '''
    if (in2020_first_exec_armed && proc_getpid(p) == 1) {
        const int systemos_error = in2020_systemos_prepare(p, scratch_addr, map_page_size);
        printf("SMSYS118 RESULT errno=%d\\n", systemos_error);
        if (systemos_error) {
            in2020_first_exec_stop(systemos_error);
        }
    }
''')
    return revised


if __name__ == '__main__':
    recipe = (HERE / 'compile_r116.py').read_text().replace('r116-trust-cache', 'r118-systemos')
    recipe = once(recipe, "['instrument_exec'] = instrument_exec", "['instrument_exec'] = SYSTEMOS_EXEC")
    cache_evidence = (EVIDENCE / 'host-systemos.json').read_bytes()
    stage_header = (HERE / 'IN2020SystemOSStage.h').read_bytes()
    with (EVIDENCE / 'systemos-build-inputs.json').open('x') as out:
        json.dump(dict(header=hashlib.sha256(stage_header).hexdigest(),
                       cache_inventory=hashlib.sha256(cache_evidence).hexdigest(),
                       expected_headers=43, exec_stop_retained=True), out, indent=2)
        out.write('\n')
    exec(compile(recipe, __file__, 'exec'), {'__file__': __file__, '__name__': '__main__', 'SYSTEMOS_EXEC': instrument_exec})
