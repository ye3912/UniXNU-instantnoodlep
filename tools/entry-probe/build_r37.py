"""Move the corrected r36 hold past allocation and zeroing of two 4K pages."""
import copy
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import types

B=runpy.run_path(str(Path(__file__).with_name('build_r6.py')))
ROOT,CORE,DEVICE,UEFI,ENV,sha,split,fat_files,segments,byte_ranges,write_new,json_new=(B[n] for n in ('ROOT','CORE','DEVICE','UEFI','ENV','sha','split','fat_files','segments','byte_ranges','write_new','json_new'))
E=ROOT/'evidence/r37-table-pages-hold'
D=Path('/mnt/d/ChatGPT/ios-builds/2026-11-14/r37-table-pages-hold')
PARENT=D.parent/'r36-guard-fix/boot-instantnoodlep-ios16-p2-r36-guard-fix.img'
OLD,HOLD,GUARD=0xfffffff0073f3c0c,0xfffffff0073f3cc4,0xfffffff0073f3bfc

def run(name,command):
    p=subprocess.run([str(v) for v in command],cwd=CORE,env=ENV,capture_output=True,text=True)
    write_new(E/(name+'.txt'),p.stdout+p.stderr+'\nrc='+str(p.returncode)+'\n')
    assert p.returncode==0,(name,p.returncode,p.stderr[-1000:])

def main(work):
    assert not E.exists() and not D.exists();E.mkdir()
    parent=PARENT.read_bytes();assert sha(parent)=='63261a4ba85a0d4b9ecee7483f6cebe765ddc261cb12460105273cd925d7077b'
    pm=json.loads((PARENT.parent/'diagnostic-manifest.json').read_text());assert pm['source_guard_fixed']
    parts=split(parent);fat=work/'payload.fat';write_new(fat,parts['fat']);before=fat_files(fat)
    key='::/EFI/UniXNU/Payloads/kernel.macho';original=before[key];assert sha(original)==pm['kernel_sha256']
    source=CORE/'scripts/patch-xnu-entry-probe.py';probe=types.ModuleType('r37');probe.__file__=str(source)
    exec(compile(source.read_text(),str(source),'exec'),probe.__dict__);probe.load_segments(original)
    sites=[(OLD,0x14000000),(HOLD,0xf9408388),(GUARD,0xb26107e9),(HOLD-4,0x94172988)]
    def check(data):
        for va,word in sites:assert struct.unpack_from('<I',data,probe.file_offset(va))[0]==word,hex(va)
    bad=bytearray(original);struct.pack_into('<I',bad,probe.file_offset(GUARD),0xb26137e9)
    try:check(bad)
    except AssertionError:pass
    else:raise AssertionError('Old broken guard accepted')
    check(original);modified=bytearray(original)
    struct.pack_into('<I',modified,probe.file_offset(OLD),0xf94012e0)
    struct.pack_into('<I',modified,probe.file_offset(HOLD),0x14000000);modified=bytes(modified)
    delta=byte_ranges(original,modified);allowed={probe.file_offset(v)+i for v in (OLD,HOLD) for i in range(4)}
    assert delta and all(i in allowed for a,b in delta for i in range(a,b));assert segments(original)==segments(modified)
    candidate=work/'candidate.macho';write_new(candidate,modified)
    run('boundary-disassembly',['llvm-objdump','-d',f'--start-address={OLD:#x}',f'--stop-address={HOLD+8:#x}',candidate])
    run('fat-replace',['mcopy','-o','-i',fat,candidate,key]);after=fat_files(fat)
    assert [k for k in before if before[k]!=after[k]]==[key]
    fd,dtb=work/'parent.fd',work/'parent.dtb';write_new(fd,parts['fd']);write_new(dtb,parts['dtb']);D.mkdir()
    image=D/'boot-instantnoodlep-ios16-p2-r37-table-pages-hold.img'
    run('bootimg',[CORE/'unixnu','bootimg','-D',DEVICE,'--uefi',UEFI,'--out',work/'driver-out','--fd',fd,'--dtb',dtb,'--ramdisk',fat,'--unique-chip-id','0000000000000001','-o',image])
    final=image.read_bytes();assert len(final)==len(parent)==93888512
    checkparts=split(final);assert all(checkparts[k]==parts[k] for k in ('blob','shim','fd','dtb'))
    ff=work/'final.fat';write_new(ff,checkparts['fat']);extracted=fat_files(ff);assert extracted==after
    finalkernel=work/'final.macho';write_new(finalkernel,extracted[key])
    record=pm['native_archive'];native=work/'native.unstripped'
    data=subprocess.check_output(['git','--git-dir='+record['git_dir'],'cat-file','blob',record['blob']])
    assert len(data)==record['bytes'] and sha(data)==record['sha256'];write_new(native,data)
    run('parsekernel-final',['python3',ROOT/'review-p2-loader.py','--source',CORE/'drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c','--candidate',finalkernel,'--expect-candidate','accept','--native',native])
    contract=copy.deepcopy(json.loads((ROOT/'evidence/r36-guard-fix/vm-window-contract.json').read_text()))
    contract.update(hold_va=hex(HOLD),stage='after two allocations and bzero, before avail_end and init_ptpages',allocated_pages=2)
    json_new(E/'vm-window-contract.json',contract)
    report={k:v for k,v in pm.items() if k.endswith('_contract_sha256')}
    report.update(image=str(image),bytes=len(final),sha256=sha(final),kernel_sha256=sha(modified),parent_image_sha256=sha(parent),parent_kernel_sha256=sha(original),
        hold_va=hex(HOLD),previous_hold_va=hex(OLD),guard_va=hex(GUARD),guard_word='0xb26107e9',source_guard_fixed=True,
        native_sha256=record['sha256'],native_archive=record,changed_byte_ranges=delta,only_two_instruction_sites_changed=True,
        geometry_unchanged=True,only_changed_fat_file=key,kernel_blob_shim_fd_dtb_identical=True,
        unchanged_fat_hashes={k:sha(v) for k,v in before.items() if k!=key},old_guard_negative_rejected=True,
        vm_window_contract_sha256=sha((E/'vm-window-contract.json').read_bytes()),new_page_table_allocation_unreachable=False,
        page_table_mapping_population_unreachable=True,loadable=False,runtime_qualified=False,hardware_tested=False,
        source_sha256=sha(Path(__file__).read_bytes()),all_packaging_intermediates_in_ram=True)
    assert sha(PARENT.read_bytes())==sha(parent)
    json_new(E/'delivery.json',report);json_new(D/'diagnostic-manifest.json',report)
    print(json.dumps({'image':str(image),'sha256':report['sha256'],'kernel_sha256':report['kernel_sha256']}))

if __name__=='__main__':
    with tempfile.TemporaryDirectory(prefix='r37-pack-',dir='/dev/shm') as tmp:main(Path(tmp))
