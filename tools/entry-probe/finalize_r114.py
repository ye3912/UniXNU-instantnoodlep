"""Archive verified r114 intermediates and retire only explicitly named images."""
from pathlib import Path
import gzip
import hashlib
import json
import subprocess
import zipfile

ROOT=Path(__file__).resolve().parents[2]
E=ROOT/'evidence/r114-owner-root'
DISK=Path('D:/ChatGPT/ios-builds').resolve()
GIT=['git','-c','maintenance.auto=false','-c','gc.auto=0','--git-dir='+str(DISK/'image-archive.git')]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path,value):
    with path.open('x',encoding='utf-8',newline='\n') as output:
        json.dump(value,output,indent=2);output.write('\n')


def archive(path,ref):
    path=path.resolve()
    assert path.is_relative_to(DISK) and path.suffix=='.img'
    original=path.read_bytes()
    check=subprocess.run(GIT+['show-ref','--verify','--quiet',ref])
    assert check.returncode in (0,1)
    if check.returncode:
        blob=subprocess.check_output(GIT+['hash-object','-w',str(path)],text=True).strip()
        subprocess.run(GIT+['update-ref',ref,blob],check=True)
    blob=subprocess.check_output(GIT+['rev-parse',ref],text=True).strip()
    returned=subprocess.check_output(GIT+['cat-file','blob',blob])
    assert returned==original
    return dict(source='/mnt/d/'+path.relative_to(Path('D:/')).as_posix(),
                git_dir='/mnt/d/ChatGPT/ios-builds/image-archive.git',ref=ref,blob=blob,
                bytes=len(original),sha256=sha(original),readback_verified=True)


def main():
    assert json.loads((E/'host-result.json').read_text())['passed']
    assert not (E/'cleanup.json').exists()
    retired=[]
    targets=[(DISK/'2026-11-19/r111-appos-mount/boot-instantnoodlep-ios16-p2-r111-appos-mount.img','refs/builds/r114-retired-r111-final'),
             (DISK/'2026-11-19/r114-owner-template/boot-instantnoodlep-ios16-p2-r114-owner-template.img','refs/builds/r114-retired-template')]
    for path,ref in targets:
        retired.append(archive(path,ref))
    write(E/'retired-images.json',retired)
    template=targets[1][0].parent
    for name in ['boot.json','diagnostic-manifest.json']:
        data=(template/name).read_bytes()
        dest=E/('template-'+name)
        with dest.open('xb') as out:out.write(data)
        assert dest.read_bytes()==data
    assert (E/'template-diagnostic-manifest.json').read_bytes()==(E/'build/delivery.json').read_bytes()
    final=DISK/'2026-11-19/r114-owner-root/boot-instantnoodlep-ios16-p2-r114-owner-root.img'
    write(E/'final-image-archive.json',archive(final,'refs/builds/r114-owner-root-final'))
    removed=[]
    for path,ref in targets:
        assert path.resolve().is_relative_to(DISK)
        path.unlink();removed.append(str(path))
    for name in ['boot.json','diagnostic-manifest.json']:
        path=template/name
        assert path.resolve().is_relative_to(DISK)
        path.unlink();removed.append(str(path))
    assert not list(template.iterdir());template.rmdir()
    attempts=[]
    for number in [1,2,3]:
        folder=E/('build-attempt'+str(number));archive_path=E/(folder.name+'.zip')
        files=sorted(folder.rglob('*'))
        assert folder.resolve().is_relative_to(E.resolve())
        with zipfile.ZipFile(archive_path,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as output:
            for path in files:
                if path.is_file():output.write(path,path.relative_to(folder).as_posix())
        with zipfile.ZipFile(archive_path) as returned:
            for path in files:
                if path.is_file():assert returned.read(path.relative_to(folder).as_posix())==path.read_bytes()
        attempts.append(dict(path=archive_path.name,bytes=archive_path.stat().st_size,
                             sha256=sha(archive_path.read_bytes()),full_readback_verified=True))
        for path in reversed(files):
            assert path.resolve().is_relative_to(folder.resolve())
            if path.is_file():path.unlink()
            elif path.is_dir():path.rmdir()
        folder.rmdir()
    compressed=[]
    for path in sorted((E/'build').iterdir()):
        if not path.is_file():continue
        if not ((path.suffix=='.json' and path.stat().st_size>200000) or
                (path.suffix=='.txt' and path.stat().st_size>10000)):continue
        data=path.read_bytes();dest=path.with_name(path.name+'.gz')
        with dest.open('xb') as raw:
            with gzip.GzipFile(fileobj=raw,mode='wb',mtime=0) as output:output.write(data)
        assert gzip.decompress(dest.read_bytes())==data
        compressed.append(dict(source=path.name,archive=dest.name,bytes=len(data),sha256=sha(data),
                               archive_bytes=dest.stat().st_size,full_readback_verified=True))
        path.unlink()
    kept=sorted(p for p in (DISK/'2026-11-19').rglob('boot-instantnoodlep-ios16-*.img'))
    assert {p.parent.name for p in kept}=={'r112-userdata-mount','r113-native-root-stage','r114-owner-root'}
    write(E/'cleanup.json',dict(retired_images=retired,removed_exact_paths=removed,
        compressed_attempts=attempts,compressed_evidence=compressed,
        kept_boot_images=[str(p) for p in kept],userdata_image_preserved=True,
        owner_policy_inputs_preserved=True))
    print(json.dumps(dict(kept=[str(p) for p in kept],compressed_attempts=len(attempts),
                          compressed_evidence=len(compressed),retired_images=len(retired)),indent=2))


if __name__=='__main__':main()
