"""Replay the actual IN2020 EFI modules to the kernel RAMDisk handoff."""
from pathlib import Path
from contextlib import contextmanager
import argparse
import hashlib
import json
import os
import re
import runpy
import struct
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE / "build_r37.py"))
EVIDENCE = B["ROOT"] / "evidence/r106-apfs-registration"
FMMT = Path("/home/ye3912/unixnu-out-ios16-p1/feeds/mu_basecore-8f10084c/BaseTools/Source/Python")
GUIDS = {
    "UniXNU": "9B665204-A133-47A2-9396-9E2B370A4E25",
    "DarwinBoot": "1B64AF87-8415-4B57-9B16-680D70913B9F",
}
KERNEL = "::/EFI/UniXNU/Payloads/kernel.macho"
ADT = KERNEL + ".adt"
CONFIG = "::/EFI/UniXNU/unixnu.toml"
HANDOFF = re.compile(rb"DARWINBOOT: ARM64 va=0x(\w+) pa=0x(\w+) args=0x(\w+) entry=0x(\w+) owned=0x(\w+)")


def extract_driver(firmware, name, work):
    output = work / (name + ".ffs")
    env = dict(os.environ, PYTHONPATH=str(FMMT),
               PATH=str(FMMT.parent / "C/bin") + ":" + os.environ["PATH"])
    subprocess.run(["python3", FMMT / "FMMT/FMMT.py", "-e", firmware, GUIDS[name], output],
                   cwd=work, env=env, check=True, capture_output=True)
    ffs = output.read_bytes()
    assert len(ffs) == int.from_bytes(ffs[20:23], "little")
    sections = []
    offset = 24
    while offset < len(ffs):
        size = int.from_bytes(ffs[offset:offset + 3], "little")
        assert 4 <= size <= len(ffs) - offset
        if ffs[offset + 3] == 0x10:
            sections.append(ffs[offset + 4:offset + size])
        offset += (size + 3) & ~3
    pe, = sections
    pe_offset, = struct.unpack_from("<I", pe, 0x3c)
    assert pe[:2] == b"MZ" and pe[pe_offset:pe_offset + 6] == b"PE\0\0\x64\xaa"
    return pe


def halt_at_entry(kernel):
    view = bytearray(kernel)
    commands, = struct.unpack_from("<I", view, 16)
    offset = 32
    entries = []
    for _ in range(commands):
        command, size = struct.unpack_from("<II", view, offset)
        if command == 5:  # LC_UNIXTHREAD, ARM_THREAD_STATE64
            assert size == 288 and struct.unpack_from("<II", view, offset + 8) == (6, 68)
            entries.append(struct.unpack_from("<Q", view, offset + 272)[0])
        offset += size
    entry, = entries
    slot, = [fileoff + entry - va for name, va, _, fileoff, size, *_ in B["segments"](view)
             if name.rstrip(b"\0") == b"__TEXT_EXEC" and va <= entry < va + size]
    original, = struct.unpack_from("<I", view, slot)
    assert original != 0x14000000
    struct.pack_into("<I", view, slot, 0x14000000)  # B . on the host-only copy
    return bytes(view), entry, original


@contextmanager
def _temporary_guest_memory(path):
    # Only remove the backing file created by this invocation, including launch failures.
    backing = path.open("xb")
    try:
        yield backing
    finally:
        try:
            backing.close()
        finally:
            path.unlink(missing_ok=True)


def qemu_handoff(esp, work, expect_handoff):
    work.mkdir()
    serial = work / "serial.txt"
    gdb = work / "gdb.sock"
    # The packaged IN2020 ADT asks for a contiguous 4 GiB window.
    memory = work / "guest.ram"
    with _temporary_guest_memory(memory) as backing:
        backing.truncate(6 * 1024**3)
        command = ["qemu-system-aarch64", "-machine", "virt,memory-backend=ram", "-cpu", "cortex-a57", "-m", "6144",
                   "-object", f"memory-backend-file,id=ram,size=6144M,mem-path={memory},share=on",
                   "-bios", "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd", "-device", "ramfb",
                   "-display", "none", "-monitor", "none", "-net", "none", "-no-reboot",
                   "-serial", "file:" + str(serial), "-gdb", f"unix:{gdb},server=on,wait=off",
                   "-drive", f"format=raw,readonly=on,file=fat:{esp}"]
        with (work / "qemu.txt").open("wb") as diagnostics, subprocess.Popen(
                command, stdout=diagnostics, stderr=diagnostics) as guest:
            try:
                log = b""
                deadline = time.monotonic() + 28
                while time.monotonic() < deadline and guest.poll() is None:
                    log = serial.read_bytes() if serial.is_file() else b""
                    handoff = HANDOFF.search(log)
                    if handoff and b"exiting boot services" in log:
                        assert expect_handoff, "Missing ADT RAMDisk property was accepted"
                        break
                    if b"DARWINBOOT: boot refused:" in log:
                        assert not expect_handoff, log[-2200:]
                        assert b"DARWINBOOT: boot refused: Compromised Data" in log
                        return {"missing_adt_range_rejected": True}
                    time.sleep(0.2)
                else:
                    raise RuntimeError((log[-2200:], (work / "qemu.txt").read_bytes()[-1200:]))
                # The fixture's first instruction holds PC without touching registers.
                time.sleep(0.5)
                va, pa, args, entry, owned = (int(item, 16) for item in handoff.groups())
                out = subprocess.check_output(
                    ["gdb-multiarch", "-nx", "-batch", "-ex", f"target remote {gdb}",
                     "-ex", 'printf "KENTRY=%lx ARGS=%lx\\n",$pc,$x0',
                     "-ex", f"dump binary memory {work / 'args.bin'} {args:#x} {args + 0x480:#x}"],
                    text=True, stderr=subprocess.STDOUT, timeout=15)
                pc, x0 = (int(item, 16) for item in re.search(r"KENTRY=(\w+) ARGS=(\w+)", out).groups())
                assert (pc, x0) == (entry, args), out
                data = (work / "args.bin").read_bytes()
                actual_va, actual_pa, actual_window, top = struct.unpack_from("<QQQQ", data, 8)
                assert (actual_va, actual_pa, actual_window) == (va, pa, owned)
                adt_va, adt_size = struct.unpack_from("<QI", data, 0x60)
                adt_pa = pa + adt_va - va
                assert pa < args < adt_pa < top <= pa + owned and 0 < adt_size < 65536
                subprocess.run(
                    ["gdb-multiarch", "-nx", "-batch", "-ex", f"target remote {gdb}", "-ex",
                     f"dump binary memory {work / 'adt.bin'} {adt_pa:#x} {adt_pa + adt_size:#x}"],
                    capture_output=True, timeout=15, check=True)
                read = runpy.run_path(str(HERE / "prepare_r29.py"))["adt_nodes"]
                nodes = read((work / "adt.bin").read_bytes())
                address, length = struct.unpack("<QQ", bytes.fromhex(nodes["/chosen/memory-map"]["RAMDisk"]["hex"]))
                assert address % 4096 == 0 and adt_pa + adt_size <= address < address + length <= top
                assert length == 10 * 1024 * 1024
                subprocess.run(
                    ["gdb-multiarch", "-nx", "-batch", "-ex", f"target remote {gdb}", "-ex",
                     f"dump binary memory {work / 'ramdisk.bin'} {address:#x} {address + length:#x}"],
                    capture_output=True, timeout=15, check=True)
                return {"entry_pa": hex(entry), "args_pa": hex(args), "adt_pa": hex(adt_pa),
                        "ramdisk_pa": hex(address), "ramdisk_bytes": length,
                        "top_of_kernel_data": hex(top), "ramdisk_sha256": B["sha"]((work / "ramdisk.bin").read_bytes())}
            finally:
                if guest.poll() is None:
                    guest.terminate()
                    guest.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--delivery", type=Path, default=EVIDENCE / "r106-delivery.json")
    options = parser.parse_args()
    assert not options.output.exists()
    manifest = json.loads(options.delivery.read_bytes())
    fixture = json.loads((EVIDENCE / "next-appos-fixture.json").read_bytes())["input"]
    seed = Path("/home/ye3912/unixnu-out-ios16/ipsw/20H392") / fixture["member"]
    seed_data = seed.read_bytes()
    assert B["sha"](seed_data) == fixture["member_sha256"]
    image = Path(manifest["image"]).read_bytes()
    assert B["sha"](image) == manifest["sha256"]
    parts = B["split"](image)
    with tempfile.TemporaryDirectory(prefix="appos-handoff-", dir="/tmp") as directory:
        work = Path(directory)
        fd = work / "r106.fd"
        fd.write_bytes(parts["fd"])
        efi = {name: extract_driver(fd, name, work) for name in GUIDS}
        fat = work / "original.fat"
        fat.write_bytes(parts["fat"])
        files = B["fat_files"](fat)
        assert B["sha"](files[KERNEL]) == manifest["kernel_sha256"]
        assert B["sha"](files[ADT]) == manifest["adt_sha256"]
        kernel, entry, original = halt_at_entry(files[KERNEL])
        esp = work / "esp"
        boot = esp / "EFI/BOOT"
        payload = esp / "EFI/UniXNU/Payloads"
        boot.mkdir(parents=True)
        payload.mkdir(parents=True)
        (boot / "BOOTAA64.EFI").write_bytes(efi["UniXNU"])
        (payload / "DarwinBoot.efi").write_bytes(efi["DarwinBoot"])
        (payload / "AppOS.apfs").write_bytes(seed_data)
        (payload / "kernel.macho").write_bytes(kernel)
        adt_path = payload / "kernel.macho.adt"
        config = files[CONFIG].decode()
        config = config.replace("timeout = 3", "timeout = 1", 1)
        config = config.replace("[[entry]]", '[[driver]]\npath = "Payloads/DarwinBoot.efi"\n[[entry]]', 1)
        if 'initrd = ' not in config:
            config = config.replace('args = "', 'initrd = "Payloads/AppOS.apfs"\nargs = "', 1)
        (payload.parent / "unixnu.toml").write_text(config)
        read = runpy.run_path(str(HERE / "prepare_r29.py"))["adt_nodes"]
        nodes = read(files[ADT])
        existing = nodes["/chosen/memory-map"].get("RAMDisk")
        negative_adt = files[ADT]
        if existing:
            offset = existing["name_offset"]
            assert negative_adt[offset:offset + 7] == b"RAMDisk"
            negative_adt = negative_adt[:offset] + b"NoDisks" + negative_adt[offset + 7:]
        adt_path.write_bytes(negative_adt)
        negative = qemu_handoff(esp, work / "without-range", False)
        port = runpy.run_path(str(HERE / "package_r94.py"))
        positive_adt = files[ADT] if existing else port["add_property"](
            files[ADT], bytes(16), read, "RAMDisk", "/chosen/memory-map")
        adt_path.write_bytes(positive_adt)
        positive = qemu_handoff(esp, work / "with-range", True)
        assert positive["ramdisk_sha256"] == hashlib.sha256(seed_data).hexdigest()
    result = dict(source_image_sha256=manifest["sha256"], original_fd_sha256=B["sha"](parts["fd"]),
                  drivers={name: B["sha"](data) for name, data in efi.items()},
                  fixture_entry_va=hex(entry), original_entry_word=hex(original),
                  qemu_kernel_entry_word="0x14000000", **negative, **positive)
    with options.output.open("x") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
