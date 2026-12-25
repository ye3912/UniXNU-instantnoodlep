"""Reuse iPadOS's owned-DMA/GPT inventory stage without root-volume policy."""
from pathlib import Path
import difflib
import json

SOURCE = Path('/home/ye3912/unixnu-work/UniXNU-instantnoodlep-beta/drivers/Sm8250Ufs')


def compile_inventory(scope):
    work, evidence = scope['w'], scope['E']
    local = work / 'ufs-inventory'
    local.mkdir()
    hashes = {}
    for name in ('NativeUfs.cpp', 'Probe59Runner.h'):
        path = SOURCE / (name + '.bak-pre-v18')
        data = path.read_bytes()
        hashes[path.name] = scope['sha'](data)
        (local / name).write_bytes(data)
    path = local / 'NativeUfs.cpp'
    old = path.read_text()
    code = old.replace('if (level == 0) {', 'if (level != 64) {')
    assert code != old and old.count('if (level == 0) {') == 1
    # The fallback must preserve stream-match slots already owned by USB or display.
    anchor = '\t\tfor (unsigned retry = 0; retry < 4; retry++) {\n'
    assert code.count(anchor) == 1
    code = code.replace(anchor, anchor + '\t\t\tif (readReg(s, 0x800 + 4 * retry) & 0x80000000U) continue;\n')
    code = 'extern "C" void smcdc91_draw(unsigned int, const char *);\n' + code
    path.write_text(code)
    delta = ''.join(difflib.unified_diff(old.splitlines(True), code.splitlines(True), 'a/NativeUfs.cpp', 'b/NativeUfs.cpp'))
    runner = local / 'Probe59Runner.h'
    old = runner.read_text()
    start = old.index('\tif (ownedMode) {', old.index('\trun();'))
    end = old.index('\tif (inventoryMode) {', start)
    block = old[start:end]
    assert block.count('\t\tpanic("%s", text.bytes);') == 1
    block = block.replace('\t\tpanic("%s", text.bytes);', '''
        kprintf("SMUFS99 owned-DMA inventory complete\\n%s\\n", text.bytes);
        smcdc91_draw(0, success ? "R99 UFS INVENTORY PASS" : "R99 UFS INVENTORY STOP");
        /* Retain controller-referenced mappings and DMA storage at this stop. */
        for (;;) IOSleep(1000);
''')
    code = old[:start] + block + old[end:]
    runner.write_text(code)
    delta += ''.join(difflib.unified_diff(old.splitlines(True), code.splitlines(True), 'a/Probe59Runner.h', 'b/Probe59Runner.h'))
    (evidence / 'ufs-inventory.patch').write_text(delta)
    record_path = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    record = json.loads(record_path.read_text().strip().rstrip(','))
    flags, cwd = scope['mb'].compile_flags(record)
    flags = [flag for flag in flags if not flag.startswith('-W')]
    output = work / 'UfsInventory.o'
    command = flags + ['-I', str(local), '-I', str(SOURCE), '-mgeneral-regs-only', '-Wno-everything',
                       '-c', path, '-o', output]
    scope['run']('compile-ufs-inventory', command, cwd)
    hashes.update({p.name: scope['sha'](p.read_bytes()) for p in SOURCE.glob('*.h')})
    scope['new'](evidence / 'ufs-source.json', dict(
        source=str(SOURCE), inputs=hashes, record_sha256=scope['sha'](record_path.read_bytes()),
        command=[str(value) for value in command], object_sha256=scope['sha'](output.read_bytes()),
        enabled_mode=64, storage_media_publication=False, root_policy_linked=False,
        retains_dma_at_stop=True, valid_smmu_slots_preserved=True,
    ))
    return output
