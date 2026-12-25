"""Reuse the pinned GF template and systembag writers for volatile IN2020 Data."""
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from build_r130_data import DATA_BYTES, qualify
from compile_r129 import build, once
from compile_r132 import extend_stage as with_factory_classes

HERE = Path(__file__).resolve().parent
XNU = (Path('/home/ye3912/unixnu-out-ios16-r5-native4k') /
       'instantnoodlep/ios-16.7.16-20H392/instantnoodlep_ios16/tree/.cache/xnu-work/bsd/dev')
INPUTS = {
    'kebab_data_template_contract.h': '7cf8d052b20eda4511887de15bba395a46839022107fcca1ac623ee828138643',
    'kebab_data_template_impl.h': 'eba00900deabc8d1d4dd88622374e86f5a14f583124ccd8905ec8b6572739e54',
    'kebab_owner_os_impl.h': 'de8c2e5d1d8d75eac4649b973d2450e273733fdf2c12f52db4f5a7255b5463e1',
    'kebab_owner_os_contract.h': 'd11a409ebc44f3083ba26d86316660013e7dbc89889df3bda61dd06078371046',
    'kebab_systembag_init_impl.h': 'dcfab990e014476859500d181dea315c81d0e3cbbb95243d5c1d020e725116f7',
    'kebab_systembag_plist_contract.h': '8c9a6d547ea9ff9b1d7d02ba9171671bda6d6b787ac47bbec7e1c41626fb6088',
}
ROW = re.compile(r'^ \{"([^"]+)","([^"]+)",("(?:[^"\\]|\\.)*"|NULL),'
                 r'(\d+),\d+,\d+,[0-7]+,([123]),\d+,')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inspect_contract(header):
    entries = {}
    counts = Counter()
    logical = allocated = 0
    for line in header.splitlines():
        if not line.startswith(' {'):
            continue
        match = ROW.match(line)
        if match is None:
            raise ValueError('Invalid GF template row')
        destination, origin, _, size, kind = match.groups()
        target = PurePosixPath(destination)
        source_path = PurePosixPath(origin)
        if (not (destination == '/private/var' or destination.startswith('/private/var/')) or
                '..' in target.parts or '..' in source_path.parts or not source_path.is_absolute() or
                str(target) != destination or str(source_path) != origin or
                destination in entries or (destination != '/private/var' and
                    entries.get(str(target.parent)) != '1')):
            raise ValueError(f'Unexpected restore path: {destination}')
        entries[destination] = kind
        counts[kind] += 1
        if kind == '2':
            logical += int(size)
            allocated += ((int(size) + 4095) // 4096) * 4096
    if len(entries) != 9624 or logical != 511467595 or entries['/private/var'] != '1':
        raise ValueError('Unexpected 20H392 template counts')
    # Reserve two pages per entry for filesystem records and 32 MiB of headroom.
    required = allocated + len(entries) * 8192 + 32 * 1024**2
    if required >= DATA_BYTES:
        raise ValueError('The template does not fit within the RAM disk budget')
    return dict(entries=len(entries), directories=counts['1'], regular=counts['2'],
                symlinks=counts['3'], logical_bytes=logical, rounded_bytes=allocated,
                required_free_bytes=required)


def slice_text(source, start, end):
    return source[source.index(start):source.index(end, source.index(start) + len(start))]


def compose_restore(inputs, facts):
    owner = inputs['kebab_owner_os_impl.h']
    contract = inputs['kebab_owner_os_contract.h']
    hashes = slice_text(contract, 'static inline void\nkoos_u32', 'static inline void\nkoos_node')
    lookup = slice_text(owner, 'static int\nkoos_lookup', 'static int\nkoos_child_compare')
    attrs = slice_text(owner, 'static int\nkoos_attributes', 'static int\nkoos_visit')
    template = slice_text(inputs['kebab_data_template_impl.h'],
                          'static int\nkdi_lookup', 'static void\nkdi_marker_bytes')
    template = slice_text(template, 'static int\nkdi_lookup', 'static int\nkdi_unlink') + \
        template[template.index('static int\nkdi_copy'):]
    template = once(template, 'error=kdi_new(KDI_TEMP,&target);if(error)goto done;',
                    'error=kdi_new(KDI_TEMP,&target);if(error)goto done;\n'
                    '  if(vnode_mount(target)!=data){error=EAUTH;goto done;}')
    bag = inputs['kebab_systembag_init_impl.h']
    bag = slice_text(bag, '#define KSI_PATH', 'int kebab_systembag_prepare') + \
        slice_text(bag, 'static int\nksi_metadata', 'int\nkebab_systembag_prepare') + \
        '''static int
in2020_make_systembag(proc_t p, user_addr_t scratch, mount_t data)
{
 vnode_t point=NULLVP;
 int error=0;
''' + bag[bag.index(' struct Work{'):]
    start = bag.index(' if(wrote){')
    end = bag.index(' if(!error)error=ksi_read(KSI_PATH', start)
    bag = bag[:start] + ' if(wrote&&!error)error=VFS_SYNC(data,MNT_WAIT,vfs_context_current());\n' + bag[end:]
    bag = once(bag, 'KEBAB SYSTEM BAG: %s original plist/real sealed bank %s (%d), bytes=%u classD; no keygen/no SEP claim',
               'SMDATA133 BANK_READBACK operation=%s status=%s errno=%d bytes=%u')
    prelude = f'''#include <sys/stat.h>
#include <sys/xattr.h>
#define KCM_CHUNK (64u * 1024u)
#define KOOS_NAMES_BYTES (64u * 1024u)
#define KDI_TEMP "/private/var/.in2020-data-stage"
#define IN2020_RESTORE_BYTES {facts["required_free_bytes"]}ULL
struct koos_scan {{ uint8_t *buffer; uio_t uio; uint64_t xattr_bytes; }};
struct kdi_work {{ struct koos_scan scan; }};
extern int kebab_device_classbag_export(void *, size_t);

static int
koos_identity(void)
{{
    if (!rootvnode || !in2020_native_owner_accepted ||
        in2020_systemos_carrier_device == NODEV) return EAUTH;
    mount_t os = vnode_mount(rootvnode);
    if (!os || !(vfs_flags(os) & MNT_RDONLY)) return EAUTH;
    vnode_t block = vfs_devvp(os);
    const dev_t device = block ? vnode_specrdev(block) : NODEV;
    if (block) vnode_put(block);
    return device != NODEV && device == in2020_native_root_mounted ? 0 : EAUTH;
}}
'''
    return '\n'.join((prelude, hashes, lookup.replace('kcm_system','vnode_mount(rootvnode)'),
                      attrs, inputs['kebab_data_template_contract.h'],
                      template.replace('kcm_system','vnode_mount(rootvnode)'),
                      inputs['kebab_systembag_plist_contract.h'], bag,
                      (HERE / 'IN2020RestoreData.h').read_text()))


def build_restore(stage='r133-data-restore', stage_transform=None, provider_transform=None,
                  stage_compile=None, exit_transform=None, exec_transform=None, *,
                  data_bytes=DATA_BYTES, qualify_data=qualify):
    inputs = {}
    for name, digest in INPUTS.items():
        raw = (XNU / name).read_bytes()
        if sha(raw) != digest:
            raise ValueError(f'Unexpected GF input for r133: {name}')
        inputs[name] = raw.decode()
    header = inputs['kebab_data_template_contract.h']
    invalid = once(header, '{"/private/var","/private/var",', '{"/private/escape","/private/var",')
    try:
        inspect_contract(invalid)
    except ValueError:
        pass
    else:
        raise ValueError('An out-of-volume destination passed the contract check')
    facts = inspect_contract(header)
    overlay = compose_restore(inputs, facts)
    assert 'kebab_ufs_sync' not in overlay

    def extend_stage(source):
        extended = with_factory_classes(source)
        start = extended.index('static int\nin2020_format_test_file')
        end = extended.index('static int\nin2020_format_mount_result', start)
        extended = extended[:start] + overlay + '\n' + extended[end:]
        extended = once(extended, 'return error ? error : in2020_format_test_file(volume, context);',
                        'return error ? error : in2020_restore_data(p, volume, actual, context);')
        return stage_transform(extended) if stage_transform is not None else extended

    build(stage, data_bytes, qualify_data, extend_stage, ('-DIN2020_FACTORY_DATA_CLASSES=1',),
          provider_transform, stage_compile, exit_transform, exec_transform)
    facts.update(gf_sources=INPUTS, restore_overlay_sha256=sha(overlay.encode()),
                 out_of_volume_negative_rejected=True, persistent=False)
    evidence = HERE.parents[1] / 'evidence' / stage / 'build'
    with (evidence / 'restore-contract.json').open('x') as output:
        output.write(json.dumps(facts, indent=2) + '\n')


if __name__ == '__main__':
    build_restore()
