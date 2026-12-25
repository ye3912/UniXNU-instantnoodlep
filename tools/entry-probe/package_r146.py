"""Apply GF's display ADT transformation before binding the r146 image."""
import ast
import copy
import hashlib
import runpy
from types import SimpleNamespace

from compile_r146 import HERE, STAGE
from package_r132 import package

REFERENCE = HERE.parents[2] / 'desktop-r39/reference/gf/scripts/driver-standardization'
SOURCE_SHA = '92906edc6877e1869c1de3f4f380ed4b38bf1637dbcc1cc3f37adffc6bb6e20d'
CODEC_SHA = 'e2f72d4230727dd9e2632f3aafefbc060f577053a0d6e23532b026d7dae54ada'


def load_gf_transform():
    src, codec = (REFERENCE / name for name in ('adt-gop-display.py', 'adt-codec.py'))
    assert hashlib.sha256(src.read_bytes()).hexdigest() == SOURCE_SHA
    assert hashlib.sha256(codec.read_bytes()).hexdigest() == CODEC_SHA
    # Reuse the actual GF transform and codec. This build has its own FAT
    # packer, so it does not need the GF script's separate FAT CLI.
    tree = ast.parse(src.read_text())
    selected = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in ('change', 'remove_node'):
            selected.append(node)
        elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id == 'NODE':
            selected.append(node)
    assert len(selected) == 3
    api = SimpleNamespace(**runpy.run_path(str(codec)))
    scope = {'copy': copy, 'r': src.parent, 'load': lambda name, path: api}
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(src), 'exec'), scope)
    return SimpleNamespace(**scope)


def display_adt(data):
    return load_gf_transform().change(data)


if __name__ == '__main__':
    package(STAGE, 'r145-nvram-platform', 'r145-nvram-platform',
            (b'SMDISPLAY146 DONE', b'KEBAB SURF: IOCoreSurfaceRoot registered',
             b'SMNVRAM145 DONE', b'SMQSEE143 RELEASE'),
            __file__, expected_executables=15, tree_transform=display_adt, output_date='2026-11-22')
