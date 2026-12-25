"""Use the pinned r90 compiler recipe with the r91 and BSD adaptations."""
from pathlib import Path
import runpy
import sys

here = Path(__file__).parent
recipe = (here / 'compile_r90.py').read_text()
adapt = runpy.run_path(str(here / 'adapt_r92_sources.py'))
changes = {
    "E=R/'evidence/r90-cdc'": "E=R/'evidence/r92-bsd'",
    'SmCdcHold90.c': 'SmCdcStage92.c',
    'refs/builds/r90-cdc-': 'refs/builds/r92-bsd-',
    "'osfmk/console/serial_general.c'];fixture": "'osfmk/console/serial_general.c','pexpert/arm/pe_serial.c','bsd/kern/bsd_init.c'];fixture",
    "rp=w/'module-record.json'": "ADAPT['module'](mc,E,new,sha);rp=w/'module-record.json'",
    "delta=''\n  for rel in units:": "ADAPT['consumer'](fixture,source,units,E,new,sha);delta=''\n  for rel in units:",
    'new_console_units=4': 'new_console_units=5,bsd_units=1',
    'backend_source_unchanged=True': 'backend_algorithms_retained=True,late_map_context_fixed=True',
    'init_deferred_to_r89_boundary=True': 'init_at_bsd_entry=True',
    "'--include='+x for x in units": "'--include='+x for x in units if not x.startswith('bsd/')",
    "flags,cwd=mb.compile_flags(json.loads((OBJ/'pexpert/DEVELOPMENT/pe_kprintf.o.json').read_text().strip().rstrip(',')))":
        "flags,cwd=mb.compile_flags(json.loads((OBJ/'osfmk/DEVELOPMENT/startup.o.json').read_text().strip().rstrip(',')))",
}
for old, new in changes.items():
    assert recipe.count(old) == 1, old
    recipe = recipe.replace(old, new)
if '--before-vfs' in sys.argv:
    recipe = recipe.replace("E=R/'evidence/r92-bsd'", "E=R/'evidence/r92-bsd/pre-vfs-build'")
    recipe = recipe.replace('refs/builds/r92-bsd-', 'refs/builds/r92-pre-vfs-')
    recipe = recipe.replace("ADAPT['consumer'](fixture,source,units,E,new,sha)", "ADAPT['consumer'](fixture,source,units,E,new,sha,before_vfs=True)")
    recipe = recipe.replace("'-c',helper,'-o',obj", "'-DSMCDC92_STOP_BEFORE_VFS','-c',helper,'-o',obj")
exec(compile(recipe, __file__, 'exec'), {'__file__': __file__, 'ADAPT': adapt})
