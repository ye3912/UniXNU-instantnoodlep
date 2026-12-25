"""Read the real compilation record and parent ADT; write a topology contract."""
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

B=runpy.run_path(str(Path(__file__).with_name('build_r28.py')))
ROOT,ENV,sha,split,fat_files=(B[n] for n in ('ROOT','ENV','sha','split','fat_files'))
EVIDENCE=ROOT/'evidence/r29-topology-hold'
TREE=Path('/home/ye3912/unixnu-out-ios16-r5-native4k/instantnoodlep/ios-16.7.16-20H392/instantnoodlep_ios16/tree')


def adt_nodes(data):
    nodes={}
    def node(off,parent,depth):
        assert depth<32 and off+8<=len(data)
        count,children=struct.unpack_from('<II',data,off);off+=8;props={}
        assert count<4096 and children<4096
        for _ in range(count):
            assert off+36<=len(data)
            name=data[off:off+32].split(b'\0')[0].decode();size=struct.unpack_from('<I',data,off+32)[0]&0x7fffffff
            assert name not in props and off+36+size<=len(data)
            props[name]={'name_offset':off,'value_offset':off+36,'bytes':size,'hex':data[off+36:off+36+size].hex()}
            off+=36+((size+3)&~3)
        name=bytes.fromhex(props['name']['hex']).split(b'\0')[0].decode()
        path='/' if depth==0 else parent.rstrip('/')+'/'+name
        assert path not in nodes;nodes[path]=props
        for _ in range(children):off=node(off,path,depth+1)
        return off
    assert node(0,'',0)==len(data)
    return nodes


def main():
    assert not EVIDENCE.exists();EVIDENCE.mkdir(parents=True)
    record=TREE/'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT/machine_routines.o.json'
    rec=json.loads(record.read_text().strip().rstrip(','));command=[];skip=False
    for arg in rec['arguments']:
        if skip:skip=False;continue
        if arg in ('-o','-MF','-MT','-MQ','-MJ'):skip=True;continue
        if arg in ('-c','-MD','-MMD','-MP'):continue
        command.append(arg)
    macros=subprocess.run(command+['-E','-dM'],cwd=rec['directory'],env=ENV,capture_output=True,text=True)
    assert macros.returncode==0,macros.stderr[-1000:]
    wanted=['MAX_CPUS','MAX_CPU_CLUSTERS','MAX_CPU_CLUSTER_PHY_ID','MAX_CPU_TYPES','KEBAB','KEBAB_SMP_MAX_CPUS','HAS_CLUSTER','IN2020_BOARD','ARM_PGSHIFT']
    definitions={m[1]:m[2] for line in macros.stdout.splitlines() if (m:=re.match(r'#define (\w+)(?: (.*))?$',line)) and m[1] in wanted}
    layout_cmd=command+['-fsyntax-only','-Xclang','-fdump-record-layouts-complete']
    result=subprocess.run(layout_cmd,cwd=rec['directory'],env=ENV,capture_output=True,text=True)
    assert result.returncode==0,result.stderr[-1000:]
    layouts={};sections=[]
    for name in ['ml_topology_cpu','ml_topology_cluster','ml_topology_info']:
        matches=[part for part in result.stdout.split('*** Dumping AST Record Layout') if re.search(r'^\s*0 \| struct '+name+r'\s*$',part,re.M)]
        assert len(matches)==1,name
        part=matches[0];size,align=map(int,re.search(r'\[sizeof=(\d+), align=(\d+)\]',part).groups())
        fields={m[2]:int(m[1]) for line in part.splitlines() if (m:=re.match(r'^\s*(\d+) \|   \S.*?\b(\w+)(?:\[\d+\])?$',line))}
        assert fields and 'version' in fields if name=='ml_topology_info' else fields
        layouts[name]={'bytes':size,'align':align,'offsets':fields};sections.append(part)
    parent=Path('/mnt/d/ChatGPT/ios-builds/2026-11-14/r28-wfe-init-hold/boot-instantnoodlep-ios16-p2-r28-wfe-init-hold.img')
    image=parent.read_bytes();assert sha(image)=='f06ba225ec450080177555ee4be5b3ebc9e40a5b066936b44f35a5fdb1c24e67'
    with tempfile.TemporaryDirectory(prefix='r29-contract-',dir='/dev/shm') as tmp:
        fat=Path(tmp)/'parent.fat';fat.write_bytes(split(image)['fat']);adt=fat_files(fat)['::/EFI/UniXNU/Payloads/kernel.macho.adt']
    assert sha(adt)=='a2125bd09fb2502da2856aebc2915f342ebf88076c5ec369a32816dea94a0e88'
    nodes=adt_nodes(adt);cpus=[]
    for path,props in nodes.items():
        if not re.fullmatch('/cpus/cpu[0-9]+',path):continue
        cpus.append({'path':path,'phys_id':int.from_bytes(bytes.fromhex(props['reg']['hex']),'little'),
            'state':bytes.fromhex(props['state']['hex']).rstrip(b'\0').decode(),'reg_name_offset':props['reg']['name_offset']})
    running=[c for c in cpus if c['state']=='running'];assert len(running)==1
    android=Path('/mnt/c/Users/29664/Downloads/coloros16_sm8250_kernel-android16/arch/arm64/boot/dts/vendor/qcom/kona.dtsi')
    physical={int(i):int(v,16) for i,v in re.findall(r'CPU(\d+): cpu@[0-9a-f]+\s*\{.*?reg\s*=\s*<0x0 0x([0-9a-f]+)>;',android.read_text(),re.S)}
    assert len(cpus)==len(physical)==8 and [c['phys_id'] for c in cpus]==[physical[i] for i in range(8)]
    contract={'compile_record':str(record),'record_sha256':sha(record.read_bytes()),'commands':[command+['-E','-dM'],layout_cmd],
        'macros':definitions,'layouts':layouts,'adt_sha256':sha(adt),'adt_bytes':len(adt),'cpus':cpus,
        'boot_cpu_reg_name_offset':running[0]['reg_name_offset'],'android_reference':str(android),'android_sha256':sha(android.read_bytes()),
        'cpu_ids_match_android_dts':True,'device_access':False}
    (EVIDENCE/'topology-layout.txt').write_text('\n'.join(sections))
    (EVIDENCE/'topology-contract.json').write_text(json.dumps(contract,indent=2)+'\n')
    print(json.dumps({'macros':definitions,'layouts':layouts,'cpus':cpus},indent=2))


if __name__=='__main__':main()
