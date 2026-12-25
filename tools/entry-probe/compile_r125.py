"""Bind the 20H392 SystemOS cache to the native shared-region origin check."""
import difflib
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PREVIOUS = runpy.run_path(str(HERE / 'compile_r123.py'))
once = PREVIOUS['once']
MOUNT_PATH = '/private/preboot'
DIRECTORY = '/System/Library/Caches/com.apple.dyld'
SYSTEMOS = ROOT / 'evidence/r118-systemos/host-systemos.json'
SIGNATURES = ROOT / 'evidence/r119-dyld-start/cache-signatures.json'
GUARD = '#if defined(IN2020_BOARD) && IN2020_BOARD && !CONFIG_CSR'


def pinned_members():
    systemos = json.loads(SYSTEMOS.read_bytes())
    signatures = json.loads(SIGNATURES.read_bytes())
    assert systemos['volume_uuid'] == '96096B28-B6DC-4BC7-9D3A-2632A0FE53F1'
    assert systemos['mountpoint'] == MOUNT_PATH
    members = []
    for member, signature in zip(systemos['members'], signatures['files'], strict=True):
        original, = signature['code_directories']
        assert member['path'] == signature['path'] and member['path'].startswith(DIRECTORY + '/')
        assert original['system_trust_cache_match'] and original['slot'] == 0
        assert original['hash_type'] == 2 and original['page_shift'] == 14
        assert len(bytes.fromhex(original['cdhash'])) == 20
        assert member['signature_offset'] % 16384 == 0
        assert member['signature_offset'] + member['signature_bytes'] == member['bytes']
        members.append(dict(name=Path(member['path']).name, bytes=member['bytes'],
                            signed_bytes=member['signature_offset'], cdhash=original['cdhash']))
    assert len(members) == len({item['name'] for item in members}) == len({item['cdhash'] for item in members}) == 43
    assert sum(item['signed_bytes'] // 16384 for item in members) == 166777
    return members


def generated_members(members):
    lines = [
        '#define IN2020_CARRIER_DIRECTORY_PATH ' + json.dumps(MOUNT_PATH + DIRECTORY),
        'struct in2020_carrier_member {',
        '    const char *name;',
        '    off_t bytes;',
        '    vm_size_t signed_bytes;',
        '    uint8_t cdhash[20];',
        '};',
        'static const struct in2020_carrier_member in2020_carrier_members[] = {',
    ]
    for item in members:
        hash_bytes = ', '.join(f'{value:#04x}' for value in bytes.fromhex(item['cdhash']))
        lines.append(f'    {{ {json.dumps(item["name"])}, {item["bytes"]}, {item["signed_bytes"]}, {{ {hash_bytes} }} }},')
    lines.extend(('};', ''))
    return '\n'.join(lines)


def vm_source(original):
    header = GUARD + '''
#include <miscfs/devfs/devfsdefs.h>
#include <os/atomic_private.h>
#include "IN2020CacheCarrierMembers.h"
#include "IN2020CacheCarrier.h"
#endif
'''
    marker = '/*\n * Setup part of _shared_region_map_and_slide().'
    updated = once(original, marker, header + '\n' + marker)
    marker = '\t\tassert(rdir_vp != NULL);\n\t\tif (srfmp->vp->v_mount != rdir_vp->v_mount) {'
    updated = once(updated, marker, GUARD + '''
        bool systemos_carrier = false;
#endif
''' + marker)
    marker = '\t\t\tif (error || srfmp->vp->v_mount != preboot_vp->v_mount) {'
    updated = once(updated, marker, GUARD + '''
            if (error || srfmp->vp->v_mount != preboot_vp->v_mount) {
                enum in2020_cache_carrier_result decision = in2020_carrier_check(rdir_vp, srfmp->vp, is_driverkit);
                systemos_carrier = decision == IN2020_CARRIER_OK;
                printf("SMCARRIER125 FILE fd=%d status=%u\\n", srfmp->fd, decision);
            }
#endif
            if ((error || srfmp->vp->v_mount != preboot_vp->v_mount)
''' + GUARD + '''
                && !systemos_carrier
#endif
                ) {''')
    return once(updated, '\t\tif (scdir_enforce) {', '''        if (scdir_enforce
''' + GUARD + '''
            && !systemos_carrier
#endif
            ) {''')


def compile_dyld(scope):
    PREVIOUS['compile_dyld'](scope)
    member_list = pinned_members()
    relative = 'bsd/vm/vm_unix.c'
    original = (scope['source'] / relative).read_text()
    revised = vm_source(original)
    work = scope['w'] / 'systemos-carrier'
    work.mkdir()
    header = (HERE / 'IN2020CacheCarrier.h').read_bytes()
    (work / 'IN2020CacheCarrier.h').write_bytes(header)
    (work / 'IN2020CacheCarrierMembers.h').write_text(generated_members(member_list))
    candidate = work / 'vm_unix.c'
    candidate.write_text(revised)
    dyld = PREVIOUS['PREVIOUS']['PREVIOUS']['PREVIOUS']['PREVIOUS']
    binding = dyld['compile_replacement'](scope, relative, candidate, [], 'r125-vm-unix',
                                         (scope['w'] / 'dyld-cache/bsd',))
    binding.update(systemos_manifest_sha256=scope['sha'](SYSTEMOS.read_bytes()),
                   cache_signature_manifest_sha256=scope['sha'](SIGNATURES.read_bytes()),
                   header_sha256=scope['sha'](header),
                   pins_sha256=scope['sha'](generated_members(member_list).encode()),
                   ubc_header_sha256=scope['sha']((scope['w'] / 'dyld-cache/bsd/sys/ubc_internal.h').read_bytes()),
                   members=member_list)
    scope['new'](scope['E'] / 'carrier-source.json', binding)
    (scope['E'] / 'carrier-source.patch').write_text(''.join(difflib.unified_diff(
        original.splitlines(True), revised.splitlines(True), 'a/' + relative, 'b/' + relative)))


if __name__ == '__main__':
    path = HERE / 'compile_r116.py'
    recipe = path.read_text().replace('r116-trust-cache', 'r125-cache-carrier')
    recipe = once(recipe, "['instrument_exec'] = instrument_exec", "['instrument_exec'] = DYLD_EXEC")
    recipe = once(recipe, '        compile_startup(scope)\n', '        compile_startup(scope)\n        COMPILE_DYLD(scope)\n')
    exec(compile(recipe, path, 'exec'), {'__file__': str(path), '__name__': '__main__',
         'DYLD_EXEC': PREVIOUS['exec_source'], 'COMPILE_DYLD': compile_dyld})
