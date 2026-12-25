"""Compile an isolated ArmDTPlatform probe from the recorded native input."""
from pathlib import Path
import difflib
import json

HERE = Path(__file__).resolve().parent


def platform_object(scope):
    tree = scope['B']['TREE']
    cwd = scope['OBJ'] / 'iokit/DEVELOPMENT'
    build = tree / 'build/armdt-platform'
    record = build / 'compile-command.json'
    args = json.loads(record.read_bytes())
    source = tree / 'drivers/ArmDTPlatform/ArmDTPlatform.cpp'
    original = build / 'ArmDTPlatform.o'
    assert args[2] == str(source) and args[3:5] == ['-o', str(original)]
    inputs = scope['w'] / 'pmgr-probe'
    inputs.mkdir()
    control = inputs / 'control.o'
    scope['run']('pmgr-platform-control', args[:4] + [control] + args[5:], cwd)
    assert control.read_bytes() == original.read_bytes(), 'Original platform build is not reproducible'
    text = source.read_text()
    include = '#include <pexpert/pexpert.h>\n'
    anchor = '  registerService ();\n  if (platformStage == 5) {'
    assert text.count(include) == text.count(anchor) == 1
    revised = text.replace(include, include + '#include "IN2020PmgrProbe.h"\n').replace(
        anchor, '  in2020PublishPmgrProbe (this);\n' + anchor)
    if scope.get('APFS_PROBE'):
        apfs_header = HERE / 'IN2020ApfsResources.h'
        (inputs / apfs_header.name).write_bytes(apfs_header.read_bytes())
        revised = revised.replace(include, include + '#include "IN2020ApfsResources.h"\n').replace(
            anchor, '  registerService ();\n  in2020_apfs_match_resources ();\n  if (platformStage == 5) {')
    copy = inputs / source.name
    copy.write_text(revised)
    header = HERE / 'IN2020PmgrProbe.h'
    (inputs / header.name).write_bytes(header.read_bytes())
    output = inputs / original.name
    scope['run']('compile-pmgr-platform', args[:2] + [copy, '-o', output] + args[5:], cwd)
    (scope['E'] / 'pmgr-platform.patch').write_text(''.join(difflib.unified_diff(
        text.splitlines(True), revised.splitlines(True), 'a/ArmDTPlatform.cpp', 'b/ArmDTPlatform.cpp')))
    scope['new'](scope['E'] / 'pmgr-platform-object.json', dict(
        source_sha256=scope['sha'](source.read_bytes()), header_sha256=scope['sha'](header.read_bytes()),
        record_sha256=scope['sha'](record.read_bytes()), original_object_sha256=scope['sha'](original.read_bytes()),
        probe_object_sha256=scope['sha'](output.read_bytes()), original_control_identical=True))
    return build / 'libArmDTPlatform.a', output


def link_with_platform(scope, baseline_link, filelist, output):
    archive, obj = platform_object(scope)
    command = baseline_link(filelist, output)
    arg = '-Wl,-force_load,' + str(archive)
    assert command.count(arg) == 1
    command[command.index(arg)] = str(obj)
    return command
