"""Package the independent owner policy as the existing loader's RAMDisk input."""
from pathlib import Path

HERE = Path(__file__).resolve().parent

if __name__ == '__main__':
    recipe = (HERE / 'package_r112.py').read_text()
    recipe = recipe.replace('r112-userdata-mount', 'r114-owner-root')
    recipe = recipe.replace('r112-userdata-template', 'r114-owner-template').replace('r112','r114')
    recipe = recipe.replace('in2020-userdata-probe=1',
        'in2020-userdata-probe=0 in2020-native-root-probe=1 native-ufs-owner-audit=1 native-ufs-owner-trust=1')
    marker = "    recipe = (HERE / 'package_r96.py').read_text()\n"
    assert recipe.count(marker)==1
    change = '''    recipe = (HERE / 'package_r96.py').read_text()
    recipe = recipe.replace('AppOS.apfs','OwnerRoot.bin').replace('appos_sha256','owner_policy_sha256')
    start=recipe.index("            source = ROOT / 'evidence/r106-apfs-registration/next-appos-fixture.json'")
    end=recipe.index("            data = PORT['add_property']",start)
    recipe=recipe[:start]+"""            source=Path('/mnt/d/ChatGPT/ios-builds/2026-11-19/r114-owner-policy')
            meta=json.loads((source/'policy.json').read_bytes())
            expected={'member_bytes':meta['policy_bytes'],'member_sha256':meta['policy_sha256']}
            appos=(source/'OwnerPolicy.bin').read_bytes()
            assert len(appos)==expected['member_bytes'] and B['sha'](appos)==expected['member_sha256']
            binding['inputs']['owner_trusted_key_sha256']=meta['trusted_key_sha256']
            binding['inputs']['owner_generation']=meta['generation']
"""+recipe[end:]
'''
    recipe = recipe.replace(marker,change)
    exec(compile(recipe,str(HERE/'package_r114.py'),'exec'),
         {'__file__':str(HERE/'package_r114.py'),'__name__':'__main__'})
