"""Reusable +4 MiB prelink VA slide (0x3438000 -> 0x3838000) for r215+ IN2020 stages.

By r214, the native kernel's __LINKEDIT ended exactly at 0xfffffff0085d8000, leaving
0 bytes before __PRELINK_TEXT (donor 0xfffffff0051a0000 + 0x3438000 = 0xfffffff0085d8000).
Shifting the prelink slide by +0x400000 (+4 MiB) to 0x3838000 gives ample VA headroom
for Battery (r216), QCA6390 Wi-Fi / ath11k (r217), and ADSP Audio (r218) while
keeping every historical r93-r214 file on disk untouched.
"""
from contextlib import contextmanager
from pathlib import Path
import runpy
import subprocess
import sys


ORIG_SLIDE = 0x3438000
NEW_SLIDE = 0x3838000
DELTA = NEW_SLIDE - ORIG_SLIDE


def patch_prelink_command(command, slide=NEW_SLIDE):
    """Replace --slide=0x3438000 with the expanded slide in emit_prelink.py arguments."""
    out = []
    replaced = False
    for arg in command:
        if isinstance(arg, str) and arg.startswith('--slide='):
            out.append(f'--slide={slide:#x}')
            replaced = True
        else:
            out.append(arg)
    assert replaced, f'--slide= not found in prelink command: {command!r}'
    return out


@contextmanager
def shifted_slide(slide=NEW_SLIDE):
    """Temporarily shift prelink SLIDE and IOStorageFamily bindings across ALL loaded modules."""
    delta = slide - ORIG_SLIDE
    import compile_r136 as _c136
    import compile_r138 as _c138
    import in2020_input_r193 as _r193
    import in2020_keys_r194 as _r194
    import in2020_thermal_cpufreq_r211 as _r211

    explicit_mods = [_c136, _c138, _r193, _r194, _r211]
    for mod_name in ('verify_r136', 'verify_r138'):
        try:
            explicit_mods.append(__import__(mod_name))
        except Exception:
            pass

    saved = {}
    for mod in list(explicit_mods) + list(sys.modules.values()):
        if mod is None:
            continue
        val = getattr(mod, 'SLIDE', None)
        if val == ORIG_SLIDE and (mod, 'SLIDE') not in saved:
            saved[(mod, 'SLIDE')] = val

    orig_run_path = runpy.run_path

    def wrapped_run_path(path_name, *args, **kwargs):
        p = Path(path_name)
        if p.name == 'build_r101_ufs.py':
            src = p.read_text()
            old_ext = "def storage_extents(report):\n    return [row for row in report['extents'] if row['module'] == FAMILY]"
            new_ext = (
                "def storage_extents(report):\n"
                f"    return [{{**row, 'va': row['va'] + {delta:#x}}} for row in report['extents'] if row['module'] == FAMILY]"
            )
            assert src.count(old_ext) == 1
            src = src.replace(old_ext, new_ext, 1)
            old_bind = "bindings = {name: int(audit['import_records'][name]['target'], 16) for name in imports}"
            new_bind = f"bindings = {{name: int(audit['import_records'][name]['target'], 16) + {delta:#x} for name in imports}}"
            assert src.count(old_bind) == 1
            src = src.replace(old_bind, new_bind, 1)
            ns = {'__file__': str(p), '__name__': p.stem}
            exec(compile(src, str(p), 'exec'), ns)
            return ns
        if p.name == 'build_r107_appos.py':
            src = p.read_text()
            old_bind = "bindings = {name: int(audit['import_records'][name]['target'], 16) for name in imports"
            new_bind = f"bindings = {{name: int(audit['import_records'][name]['target'], 16) + {delta:#x} for name in imports"
            assert src.count(old_bind) == 1
            src = src.replace(old_bind, new_bind, 1)
            ns = {'__file__': str(p), '__name__': p.stem}
            exec(compile(src, str(p), 'exec'), ns)
            return ns
        return orig_run_path(path_name, *args, **kwargs)

    c112 = sys.modules.get('compile_r112')
    saved_c112_base = getattr(c112, 'BASE', None) if c112 is not None else None

    for (mod, attr) in saved:
        setattr(mod, attr, slide)
    runpy.run_path = wrapped_run_path
    if c112 is not None:
        c112.BASE = wrapped_run_path(str(Path(c112.__file__).with_name('build_r101_ufs.py')))

    try:
        yield slide
    finally:
        runpy.run_path = orig_run_path
        if c112 is not None and saved_c112_base is not None:
            c112.BASE = saved_c112_base
        for (mod, attr), val in saved.items():
            setattr(mod, attr, val)


def verify_all_donor_bindings_in_extents(native_path, prelink_plan, expected_slide=NEW_SLIDE):
    """Hard host gate: EVERY absolute ('A') donor kext binding in native MUST land inside its prelink extent."""
    assert prelink_plan['slide'] == expected_slide, (
        f"prelink slide mismatch: {prelink_plan['slide']:#x} != {expected_slide:#x}"
    )
    by_mod = {}
    for ext in prelink_plan['extents']:
        by_mod.setdefault(ext['module'], []).append((ext['va'], ext['va'] + ext['size'], ext['segment']))

    patterns = {
        'com.apple.driver.AppleARMWatchdogTimer': ('10IOWatchdog', '_smufs_original_watchdog_start'),
        'com.apple.iokit.IOCryptoAcceleratorFamily': ('16IOAESAccelerator',),
        'com.apple.iokit.IOHIDFamily': ('11IOHIDDevice', '17IOHIDEventService', '_in2020_hid_'),
        'com.apple.iokit.IOStorageFamily': (
            '20IOBlockStorageDevice', '20IOBlockStorageDriver', '7IOMedia', '9IOStorage',
            '17IOPartitionScheme', '21IOGUIDPartitionScheme',
        ),
    }

    nm_out = subprocess.check_output(['/usr/bin/llvm-nm', str(native_path)], text=True)
    checked = 0
    seen_mods = set()
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) != 3 or parts[1] != 'A':
            continue
        va = int(parts[0], 16)
        sym = parts[2]
        for mod, toks in patterns.items():
            if any(tok in sym for tok in toks):
                extents = by_mod.get(mod, [])
                # Note: __ZTV* points 16 bytes before vtable[0], still inside __DATA_CONST (or boundary).
                ok = any(lo - 16 <= va < hi for lo, hi, _ in extents)
                assert ok, (
                    f"DONOR BINDING SLIDE MISMATCH: {sym} @ {va:#x} NOT in {mod} extents "
                    f"{[(hex(a), hex(b), s) for a, b, s in extents]}"
                )
                checked += 1
                seen_mods.add(mod)
                break
    assert seen_mods == set(patterns), f"Missing expected donor binding modules: {set(patterns) - seen_mods}"
    assert checked >= 20, f"Unexpectedly few donor bindings checked: {checked}"
    return checked
