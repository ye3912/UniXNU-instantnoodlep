"""Keep QSEE DMA32 pages in XNU's image when RAM Data crosses 4 GiB."""
from functools import partial
import sys

from compile_r134 import once
import desktop_data_r183 as data
from build_r183_data import DATA_BYTES, qualify
from finalize_r152 import finalize


STAGE = 'r185-qsee-dma'
SCREEN = data.screen
SCRATCH = '_in2020_qsee_dma_area'
TIME_BYTES = 32768
COMMAND_BYTES = 16384
SCRATCH_BYTES = 2 * TIME_BYTES + COMMAND_BYTES - 1
MARKERS = tuple(marker.replace(b'r183\0', b'r185\0').replace(b'SMUI183', b'SMUI185')
                for marker in data.MARKERS) + (b'SMDMA185 QSEE', b'SMDMA185 TIME', b'scratch_wiped=1')


def qsee_source(source):
    anchor = 'static vm_offset_t qsee_time_page;'
    source = once(source, anchor, '''/* Scratch spans are used only by the one-shot nonce restore. */
static unsigned char in2020_qsee_dma_area[2 * IN2020_TIME_BYTES + IN2020_QSEE_BYTES - 1];

static vm_offset_t
in2020_qsee_dma_aligned(void)
{
    return ((vm_offset_t)in2020_qsee_dma_area + IN2020_TIME_BYTES - 1) &
        ~((vm_offset_t)IN2020_TIME_BYTES - 1);
}

''' + anchor)
    start = source.index('    vm_offset_t address = 0;', source.index('in2020_qsee_time_begin('))
    end = source.index('    ppnum_t first = 0, second = 0;', start)
    source = source[:start] + '    const vm_offset_t address = in2020_qsee_dma_aligned();\n' + \
        '    const unsigned pages = IN2020_TIME_BYTES / PAGE_SIZE;\n' + source[end:]
    source = once(source, '        kmem_free(kernel_map, address, IN2020_TIME_BYTES);\n', '')
    source = once(source, '    in2020_qsee_time_cache(address, true);\n    struct qsee_result r',
                  '''    bzero((void *)address, IN2020_TIME_BYTES);
    in2020_qsee_time_cache(address, true);
    printf("SMDMA185 TIME wired=1 contiguous=1 dma32=1\\n");
    struct qsee_result r''')
    source = once(source, '    kmem_free(kernel_map, qsee_time_page, IN2020_TIME_BYTES);\n', '')
    source = once(source, 'listener_removed=1 bridge_deleted=1 buffer_freed=1',
                  'listener_removed=1 bridge_deleted=1 scratch_wiped=1')

    start = source.index('    vm_offset_t address = 0;', source.index('in2020_qsee_nonce_roundtrip('))
    end = source.index('    ppnum_t first = 0;', start)
    source = (source[:start] +
              '    const vm_offset_t address = in2020_qsee_dma_aligned() + IN2020_TIME_BYTES;\n' +
              source[end:])
    source = once(source, '''        kmem_free(kernel_map, address, IN2020_QSEE_BYTES);
        printf("SMQSEE143 RELEASE bridge_created=0 buffer_freed=1\\n");
        return false;
    }
    const uint64_t pa = ptoa_64(first);''', '''        return false;
    }
    bzero((void *)address, IN2020_QSEE_BYTES);
    const uint64_t pa = ptoa_64(first);
    printf("SMDMA185 QSEE wired=1 contiguous=1 dma32=1\\n");''')
    source = once(source, '        kmem_free(kernel_map, address, IN2020_QSEE_BYTES);\n', '')
    source = once(source, 'bridge_created=0 buffer_freed=1', 'bridge_created=0 scratch_wiped=1')
    source = once(source, '''    kmem_free(kernel_map, address, IN2020_QSEE_BYTES);
    printf("SMQSEE143 RELEASE bridge_deleted=1 buffer_freed=1\\n");''', '''    bzero((void *)address, IN2020_QSEE_BYTES);
    qsee_cache(address, true);
    printf("SMQSEE143 RELEASE bridge_deleted=1 scratch_wiped=1\\n");''')
    assert 'kmem_alloc_contig(' not in source and 'kmem_free(' not in source
    return source


def check_span(segments, address, size, virtual_base, physical_base):
    physical = physical_base + address - virtual_base
    if (address % size or physical % size or physical < physical_base
            or physical + size > 1 << 32):
        raise ValueError('QSEE scratch span is not aligned inside DMA32')
    for name, base, length, _, _, _, protection, _, _ in segments:
        if (name.rstrip(b'\0') == b'__DATA' and protection & 2
                and base <= address and address + size <= base + length):
            return physical
    raise ValueError('QSEE scratch span is outside writable kernel data')


def verify(active, work, native, kernel):
    from verify_r133 import B, P, read
    from verify_r136 import native_symbols

    SCREEN.verify(active, work, native, kernel)
    symbols = native_symbols(native)
    segments = B['segments'](kernel)
    virtual = next(row[1] for row in segments if row[0].rstrip(b'\0') == b'__TEXT')
    parent = read(active.parent / data.STAGE / 'r183-delivery.json')
    assert parent['kernel_sha256'] != B['sha'](kernel)
    # Actual IN2020 loader base from r183, with physical layout rechecked by the driver.
    physical = 0xc0004000
    scratch = symbols[SCRATCH]
    time = (scratch + TIME_BYTES - 1) & ~(TIME_BYTES - 1)
    command = time + TIME_BYTES
    assert scratch <= time < command and command + COMMAND_BYTES <= scratch + SCRATCH_BYTES
    assert any(name.rstrip(b'\0') == b'__DATA' and protection & 2
               and base <= scratch and scratch + SCRATCH_BYTES <= base + length
               for name, base, length, _, _, _, protection, _, _ in segments)
    spans = {'time': (time, TIME_BYTES), 'command': (command, COMMAND_BYTES)}
    result = {}
    for label, (address, size) in spans.items():
        pa = check_span(segments, address, size, virtual, physical)
        result[label] = {'va': hex(address), 'in2020_pa': hex(pa), 'bytes': size}
        for invalid, base in ((address + 4096, physical), (address, physical + (1 << 32))):
            try:
                check_span(segments, invalid, size, virtual, base)
            except ValueError:
                continue
            raise AssertionError('Invalid QSEE DMA scratch span passed')
    P['write_json'](active / 'qsee-dma32.json', dict(
        kernel_sha256=B['sha'](kernel), scratch_bytes=SCRATCH_BYTES, spans=result, disjoint=True,
        misaligned_and_above_dma32_rejected=True, runtime_qualified=False))


if __name__ == '__main__':
    actions = {
        'build': partial(
            SCREEN.base.build_restore, STAGE, partial(SCREEN.configure, stage=STAGE),
            SCREEN.parent.launch_source, SCREEN.base.cga.exit_source,
            restore_transform=SCREEN.base.repair.restore_source,
            provider_transform=SCREEN.base.quiet.provider_source,
            nonce_transform=qsee_source, data_bytes=DATA_BYTES, qualify_data=qualify),
        'package': partial(
            SCREEN.base.build_image, STAGE, data.STAGE, data.STAGE, MARKERS, __file__,
            additional_executables=SCREEN.fairplay.EXECUTABLES, expected_executables=17,
            output_date=data.DATE),
        'efi': partial(data.efi, STAGE),
        'verify': partial(SCREEN.base.watchdog.verify, stage=STAGE, parent_stage=data.STAGE,
                          markers=MARKERS, additional_verify=verify),
        'finish': partial(finalize, STAGE, SCREEN.STAGE, (data.PARENT, data.STAGE, STAGE),
                          output_date=data.DATE),
    }
    action, = sys.argv[1:]
    actions[action]()
