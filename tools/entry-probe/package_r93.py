"""Package the source-fixed pre-root candidate with the r91 boot chain."""
from pathlib import Path
import sys

appos_probe = '--appos-mount-probe' in sys.argv
if appos_probe:
    sys.argv.remove('--appos-mount-probe')
apfs_probe = appos_probe or '--apfs-probe' in sys.argv
if '--apfs-probe' in sys.argv:
    sys.argv.remove('--apfs-probe')
pmgr_probe = apfs_probe or '--pmgr-probe' in sys.argv
if '--pmgr-probe' in sys.argv:
    sys.argv.remove('--pmgr-probe')
partitions = pmgr_probe or '--ufs-partitions' in sys.argv
if '--ufs-partitions' in sys.argv:
    sys.argv.remove('--ufs-partitions')
inventory = partitions or '--ufs-inventory' in sys.argv
if '--ufs-inventory' in sys.argv:
    sys.argv.remove('--ufs-inventory')
armdt = inventory or '--armdt-platform' in sys.argv
if '--armdt-platform' in sys.argv:
    sys.argv.remove('--armdt-platform')
evidence = 'evidence/r101-ufs-partitions/build' if partitions else 'evidence/r99-root-discovery/build' if inventory else 'evidence/r95-armdt/build' if armdt else 'evidence/r93-prelink/build'
image_dir = 'r101-ufs-template' if partitions else 'r99-ufs-template' if inventory else 'r95-armdt-bsd-hold' if armdt else 'r93-bsd-hold'
tag = 'r101base' if partitions else 'r99base' if inventory else 'r95' if armdt else 'r93'
if pmgr_probe:
    evidence, image_dir, tag = 'evidence/r102-pmgr/build', 'r102-pmgr-template', 'r102base'
if apfs_probe:
    evidence, image_dir, tag = 'evidence/r106-apfs-registration/build', 'r106-apfs-template', 'r106base'
if appos_probe:
    evidence, image_dir, tag = 'evidence/r111-appos-mount/build', 'r111-appos-template', 'r111base'
recipe = Path(__file__).with_name('package_r92.py').read_text()
anchor = "exec(compile(recipe, __file__, 'exec'), {'__file__': __file__})"
assert recipe.count(anchor)==1
recipe = recipe.replace(anchor, f"""
recipe = recipe.replace("E=R/'evidence/r92-bsd'", "E=R/'{evidence}'")
recipe = recipe.replace('r92-bsd-hold', '{image_dir}')
if {apfs_probe!r}:
    recipe = recipe.replace('/2026-11-18/{image_dir}', '/2026-11-19/{image_dir}')
recipe = recipe.replace('build-tag=r92', 'build-tag={tag}')
parent_read = "pdata=Path(parent['image']).read_bytes()"
assert recipe.count(parent_read) == 1
recipe = recipe.replace(parent_read, "pdata=runpy.run_path(str(Path(__file__).with_name('package_r94.py')))['read_image'](Path(parent['image']))")
""" + anchor)
exec(compile(recipe, __file__, 'exec'), {'__file__': __file__})
