"""Verify r125's hardware stop and the r126 continuation in the final image."""
import json
from pathlib import Path
import re
import runpy
import tempfile

HERE = Path(__file__).resolve().parent
R125 = runpy.run_path(str(HERE / 'verify_r125.py'))
P, B, BASE, ROOT, V, read = (R125[key] for key in ('P', 'B', 'BASE', 'ROOT', 'V', 'read'))
E = ROOT / 'evidence/r126-launchd'
OLD = ROOT / 'evidence/r125-cache-carrier'


def previous_device(members):
    path = OLD / 'device/unixnu-serial-20261120-175322-133460.log'
    raw = path.read_bytes()
    digest = B['sha'](raw)
    assert digest == '7c248e6042aba934a27c4af804ed79d6aa8b4a504ffcd4bcf44e5cfbcd6a03f1'
    log = raw.decode()
    assert 'SMCARRIER125 BIND dev=0x1000002 files=43' in log
    assert re.findall(r'^SMCARRIER125 FILE fd=(\d+) status=(\d+)', log, re.M) == [
        (str(i), '0') for i in range(1, 44)]
    signatures = [tuple(map(int, row)) for row in re.findall(
        r'^SMEL0120 CACHE_SIG fd=(\d+) errno=(\d+) full16k=(\d+) ready=(\d+)', log, re.M)]
    assert len(signatures) == len(members) == 43
    pages = 0
    for i, (signed, member) in enumerate(zip(signatures, members, strict=True), 1):
        pages += member['signed_bytes'] // 16384
        assert signed == (i, 0, pages, i)
    assert pages == 166777
    assert 'SMEL0120 MAP syscall=536 errno=0 full16k=166777 ready=43\nSMEL0120 STOP reason=shared-region-mapped' in log
    assert 'SMEL0120 CDC polls=29501 entered=312 last_enter=536 returned=312 last_return=536' in log
    assert 'panic(cpu' not in log
    return dict(path=str(path.relative_to(ROOT)), bytes=len(raw), sha256=digest, mapped=True,
                verified_files=len(signatures), blocks_16k=pages, planned_stop=True)


def main():
    before = read(OLD / 'r125-delivery.json')
    receipt = read(E / 'r126-delivery.json')
    binding = read(E / 'r126-software-binding.json')
    assert receipt['software_binding_sha256'] == B['sha'](P['P96']['canonical'](binding))
    assert receipt['source_sha256'] == B['sha']((HERE / 'package_r126.py').read_bytes())
    assert receipt['boot_args'] == before['boot_args'].replace('build-tag=r125', 'build-tag=r126')
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    old_carrier = read(OLD / 'build/carrier-source.json')
    carrier = read(E / 'build/carrier-source.json')
    for key in ('header_sha256', 'pins_sha256', 'ubc_header_sha256', 'members'):
        assert carrier[key] == old_carrier[key]
    assert (E / 'build/carrier-source.patch').read_text().count('in2020_boot_cache_ranges(') == 2
    old_dyld = read(OLD / 'build/dyld-cache-source.json')
    dyld = read(E / 'build/dyld-cache-source.json')
    for key in ('trust', 'ubc'):
        for field in ('original_sha256', 'compiled_sha256', 'compile_record_sha256'):
            assert old_dyld[key][field] == dyld[key][field]
    device = previous_device(carrier['members'])
    with tempfile.TemporaryDirectory(prefix='r126-readback-') as tmp:
        work = Path(tmp)
        parts, files = BASE['image_files'](receipt, work, 'r126.fat')
        before_parts, before_files = BASE['image_files'](before, work, 'r125.fat')
        assert all(parts[name] == before_parts[name] for name in ('blob', 'shim', 'fd', 'dtb'))
        assert set(files) == set(before_files)
        assert all(files[P[key]] == before_files[P[key]] for key in ('CACHE', 'OWNER'))
        kernel, prior_kernel = files[P['KERNEL']], before_files[P['KERNEL']]
        assert B['sha'](kernel) == receipt['kernel_sha256'] and receipt['apple_executables_unchanged'] == 14
        for marker in (b'SMCARRIER125 FILE', b'SMEL0120 CACHE_SIG', b'SMEL0120 MAP'):
            assert marker in kernel and marker in prior_kernel
        for marker in (b'SMBOOT126 RESUME', b'SMBOOT126 USER', b'SMBOOT126 CHILD',
                       b'SMBOOT126 CACHE_RANGES', b'SMBOOT126 CACHE_EXEC'):
            assert marker in kernel and marker not in prior_kernel
        assert b'SMEL0120 STOP reason=shared-region-mapped' not in kernel
        assert b'SMEL0120 STOP reason=shared-region-mapped' in prior_kernel
        native, prior = work / 'native', work / 'prior'
        V['native_file'](receipt, native)
        V['native_file'](before, prior)
        table = R125['verify_pins'](native, kernel, carrier['members'])
        assert '_smcdc92_pre_root_hold' in V['branch_sites'](prior, '_unix_syscall')
        assert '_smcdc92_pre_root_hold' not in V['branch_sites'](native, '_unix_syscall')
        native_data = native.read_bytes()
        links = {}
        for caller, target in (
            ('_shared_region_map_and_slide_2_np', '__shared_region_map_and_slide'),
            ('_shared_region_map_and_slide_2_np', '_in2020_boot_cache_ranges'),
            ('_sleh_synchronous', '_in2020_boot_cache_svc'),
            ('_in2020_dyld_cdc_worker', '_in2020_boot_cache_report'),
            ('_shared_region_map_and_slide_setup', '_mac_file_check_mmap'),
            ('_shared_region_map_and_slide_setup', '_ubc_cs_is_range_codesigned'),
        ):
            site, = V['branch_sites'](native, caller)[target]
            assert BASE['at'](kernel, site, 4) == BASE['at'](native_data, site, 4)
            links[target] = hex(site)
        assert int(links['__shared_region_map_and_slide'], 16) < int(links['_in2020_boot_cache_ranges'], 16)
        spawn = V['branch_sites'](native, '_posix_spawn')['_proc_getpid']
        old_spawn = V['branch_sites'](prior, '_posix_spawn')['_proc_getpid']
        assert len(spawn) == len(old_spawn) + 2
        assert all(BASE['at'](kernel, site, 4) == BASE['at'](native_data, site, 4) for site in spawn)
    result = dict(passed=True, image_sha256=receipt['sha256'], kernel_sha256=receipt['kernel_sha256'],
                  r125_device=device, linked_sites=links, pin_table=table,
                  previous_stop_absent_from_syscall_return=True, hardware_tested=False)
    P['P']['write_json'](E / 'host-result.json', result)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
