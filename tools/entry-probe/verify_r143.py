"""Verify r143 metadata observations and Keymaster date-result handling."""
from pathlib import Path
import subprocess
import tempfile

from compile_r133 import XNU
from compile_r142 import RELATIVE, qsee_source
from compile_r143 import DATE_QUERY, HERE, STAGE, date_source
from verify_r133 import B, BASE, P, ROOT, V, read

E = ROOT / 'evidence' / STAGE
PREVIOUS = ROOT / 'evidence/r142-qsee-lookup'


def date_controls(work):
    fixture = r'''#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uintptr_t vm_offset_t;
enum { IN2020_QSEE_BYTES = 16384 };
enum in2020_qsee_version_result {
    IN2020_QSEE_VERSION_INCOMPLETE,
    IN2020_QSEE_VERSION_REJECTED,
    IN2020_QSEE_VERSION_VALID,
};
struct qsee_result { int32_t status; uint64_t value, type, data; unsigned attempts; };
static _Alignas(16) unsigned char buffer[IN2020_QSEE_BYTES];
static const uint64_t phys = 0x10000000;
static unsigned mode, submits, invalidates;
static void bzero(void *p, size_t n) { memset(p, 0, n); }
static void qsee_cache(vm_offset_t address, bool submit) {
    assert(address == (uintptr_t)buffer);
    if (submit) ++submits; else ++invalidates;
}
static bool in2020_qsee_complete(struct qsee_result response) {
    return response.status == 0 && (response.value == 0 || response.value == UINT32_MAX);
}
static struct qsee_result qsee_call(uint32_t selector, uint32_t info,
    uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    assert(selector == 0x70000001 && info == 0x885 &&
           a == 42 && b == phys + 0x100 && c == 12 && d == phys + 0x80);
    assert(submits == 1 && !invalidates);
    const uint32_t *req = (const uint32_t *)(buffer + 0x100);
    assert(req[0] == 0x215 && !req[1] && !req[2]);
    const uint64_t *ext = (const uint64_t *)(buffer + 0x80);
    assert(ext[0] == phys + 0x2000 && ext[1] == 0x1800);
    const int32_t status = mode == 1 ? -40 : mode == 2 ? -7 : 0;
    if (mode <= 2) memcpy(buffer + 0x2000, &status, sizeof(status));
    return (struct qsee_result){.status=(mode == 3 ? 1 : 0),
        .value=(mode == 4 ? UINT32_MAX : 0), .attempts=1};
}
'''
    driver = r'''
int main(void) {
    static const enum in2020_qsee_version_result expected[] = {
        IN2020_QSEE_VERSION_VALID, IN2020_QSEE_VERSION_VALID, IN2020_QSEE_VERSION_REJECTED,
        IN2020_QSEE_VERSION_INCOMPLETE, IN2020_QSEE_VERSION_REJECTED, IN2020_QSEE_VERSION_REJECTED,
    };
    for (mode = 0; mode < sizeof(expected)/sizeof(*expected); ++mode) {
        submits = invalidates = 0;
        assert(in2020_qsee_date_support((uintptr_t)buffer, phys, 42) == expected[mode]);
        assert(submits == 1 && invalidates == (mode == 3 ? 0 : 1));
    }
    return 0;
}
'''
    source = work / 'date-controls.c'
    source.write_text(fixture + DATE_QUERY + driver)
    binary = work / 'date-controls'
    subprocess.run(['/usr/bin/clang', '-std=c11', '-Werror', '-Wno-format', source, '-o', binary],
                   check=True, env=B['ENV'])
    report = subprocess.check_output([binary], text=True, env=B['ENV'])
    assert 'reply=0 vendor_patch_digits=8' in report and 'reply=-40 vendor_patch_digits=6' in report
    return ['8 digits', '6 digits', 'rejected reply', 'incomplete transport', 'firmware rejection', 'untouched reply']


def main():
    final = read(E / 'r143-delivery.json')
    parent = read(PREVIOUS / 'r142-delivery.json')
    handoff = read(E / 'efi-handoff.json')
    binding = read(E / 'r143-software-binding.json')
    assert final['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert final['sha256'] == handoff['source_image_sha256'] == binding['final_image_sha256']
    assert final['data_transport'] == parent['data_transport']
    assert final['adt_defaults'] == parent['adt_defaults'] == handoff['adt_defaults']
    assert handoff['ramdisk_data_sha256'] == parent['data_transport']['data_sha256']
    assert handoff['trust_cache_sha256'] == parent['static_trust_cache_sha256']
    assert final['boot_args'] == parent['boot_args'].replace('build-tag=r142', 'build-tag=r143')
    assert final['fat_readback_verified'] and final['apple_executables_unchanged'] == 15
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    source = (HERE / 'IN2020QseeLookup.inc').read_text()
    original = (XNU.parents[1] / RELATIVE).read_text()
    receipt = read(E / 'build/qsee-source.json')
    assert B['sha'](qsee_source(original, date_source(source)).encode()) == receipt['compiled_source_sha256']
    assert receipt['requests'] == ['APP_LOOKUP', 'KEYMASTER_GET_VERSION', 'KEYMASTER_GET_DATE_SUPPORT']
    metadata = read(E / 'build/image4-metadata-source.json')
    assert B['sha']((HERE / 'IN2020Image4Metadata.cpp').read_bytes()) == metadata['source_sha256']
    assert metadata['reads_nvram_metadata_only'] and not metadata['key_operations']

    with tempfile.TemporaryDirectory(prefix='r143-host-') as directory:
        work = Path(directory)
        controls = date_controls(work)
        old, new = work / 'r142-native', work / 'r143-native'
        V['native_file'](parent, old)
        V['native_file'](final, new)
        _, files = BASE['image_files'](final, work, 'r143.fat')
        kernel = files[P['KERNEL']]
        assert B['sha'](kernel) == final['kernel_sha256']
        assert all(marker in kernel and marker not in old.read_bytes() for marker in (
            b'SMQSEE143 DATE_SUPPORT', b'SMIMG4_143 NVRAM'))
        calls = V['branch_sites'](new, '_in2020_launch_after_restore')
        targets = ('_in2020_image4_metadata', '_in2020_qsee_lookup', '_load_init_program_at_path')
        sites = [calls[name][0] for name in targets]
        assert sites == sorted(sites)
        assert all(BASE['at'](new.read_bytes(), site, 4) == BASE['at'](kernel, site, 4) for site in sites)
    P['write_json'](E / 'host-result.json', dict(passed=True, image_sha256=final['sha256'],
        kernel_sha256=final['kernel_sha256'], launch_sites=dict(zip(targets, map(hex, sites))),
        date_controls=controls, efi_handoff_verified=True, hardware_tested=False))
    print(f'r143 host verification passed: {final["sha256"]}')


if __name__ == '__main__':
    main()
