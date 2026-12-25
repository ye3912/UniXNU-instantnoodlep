"""Bind the unmodified 20H392 StaticTrustCache and the two original exec files."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys
import uuid

HERE = Path(__file__).resolve().parent
DONOR = Path('/home/ye3912/unixnu-out-ios16/ipsw/20H392')
CORE = Path('/home/ye3912/unixnu-work/UniXNU-ios16')
MEMBER = '087-86698-044.dmg.trustcache'
WRAPPER_SHA256 = '63e01c03b31e1532a5581a24865490673f0b5c297b0199fe0095637c6100ef4b'


def donor_bundle():
    sys.path.insert(0, str(CORE / 'scripts'))
    from unixnu.ipsw import im4p_payload

    path = DONOR / MEMBER
    wrapped = path.read_bytes()
    metadata = json.loads(path.with_suffix('.trustcache.json').read_bytes())
    assert metadata['component'] == 'StaticTrustCache' and metadata['member'] == 'Firmware/' + MEMBER
    assert len(wrapped) == metadata['size']
    assert hashlib.sha256(wrapped).hexdigest() == WRAPPER_SHA256 == metadata['sha256']
    module = im4p_payload(wrapped)
    version, identity, count = struct.unpack_from('<I16sI', module)
    assert version == 2 and count == 2760 and len(module) == 24 + count * 24
    entries = list(struct.iter_unpack('20sBBBB', module[24:]))
    assert all(1 <= entry[1] <= 4 for entry in entries)
    assert all(a[0] < b[0] for a, b in zip(entries, entries[1:]))
    by_hash = {entry[0].hex(): (index, entry) for index, entry in enumerate(entries)}
    audit = runpy.run_path(str(HERE / 'audit_r115_files.py'))
    matches = []
    for file, data in audit['read_executables']():
        parsed = audit['code_slots'](data, include_cdhash=True)
        cd, = parsed['code_directories']
        index, entry = by_hash[cd['cdhash']]
        assert entry[1] == 2
        matches.append(dict(file=file, cdhash=cd['cdhash'], entry_index=index, hash_type=entry[1], flags=entry[2]))
    assert {match['file'] for match in matches} == {'/usr/lib/dyld', '/sbin/launchd'}
    bundle = struct.pack('<II', 1, 8) + module
    return bundle, dict(component=metadata['component'], ipsw_member=metadata['member'],
                        wrapper_sha256=WRAPPER_SHA256, cache_uuid=str(uuid.UUID(bytes=identity)),
                        version=version, entries=count, module_bytes=len(module),
                        module_sha256=hashlib.sha256(module).hexdigest(), bundle_bytes=len(bundle),
                        bundle_sha256=hashlib.sha256(bundle).hexdigest(), matches=matches)


if __name__ == '__main__':
    _, facts = donor_bundle()
    print(json.dumps(facts, indent=2))
