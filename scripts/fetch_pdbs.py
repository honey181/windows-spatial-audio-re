import hashlib
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pefile

BASE_DIR = Path(__file__).resolve().parent.parent
BIN_DIR = BASE_DIR / "binaries"
SYM_DIR = BIN_DIR / "symbols"

TARGETS = [
    "Windows.Media.Devices.dll",
    "AudioEng.dll",
    "audiosrv.dll",
    "AudioSes.dll",
    "HrtfApo.dll",
    "HrtfDspCpu_orig.dll",
    "DefaultHrtfs.bin",
]

SPATIAL_FILTER = re.compile(
    r"spatial|hrtf|asar|sonic|dolby|atmos|dts|mainplugin|storeplugin|mediaextension|"
    r"mediacodec|encoder|audioobject|policyconfig|license|acoustics|bin|datahelper|dsp",
    re.IGNORECASE,
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_rsds(pe: pefile.PE):
    if not hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        return None
    for entry in pe.DIRECTORY_ENTRY_DEBUG:
        if entry.struct.Type == pefile.DEBUG_TYPE["IMAGE_DEBUG_TYPE_CODEVIEW"]:
            raw = pe.get_data(entry.struct.AddressOfRawData, entry.struct.SizeOfData)
            if raw[:4] == b"RSDS":
                d1 = int.from_bytes(raw[4:8], "little")
                d2 = int.from_bytes(raw[8:10], "little")
                d3 = int.from_bytes(raw[10:12], "little")
                d4 = raw[12:20]
                age = int.from_bytes(raw[20:24], "little")
                pdb_name = raw[24:].split(b"\x00", 1)[0].decode("utf-8", "replace")
                guid_hex = f"{d1:08X}{d2:04X}{d3:04X}{d4.hex().upper()}"
                return pdb_name, guid_hex, age
    return None


def download_pdb(pdb_name: str, guid_hex: str, age: int, out_path: Path) -> bool:
    if out_path.exists() and out_path.stat().st_size > 0:
        return True
    url = f"https://msdl.microsoft.com/download/symbols/{pdb_name}/{guid_hex}{age:X}/{pdb_name}"
    req = urllib.request.Request(url, headers={"User-Agent": "Microsoft-Symbol-Server/10.0.0.0"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = resp.read()
        out_path.write_bytes(data)
        return True
    except urllib.error.HTTPError as e:
        print(f"  [HTTP {e.code}] {url}")
        return False
    except Exception as e:
        print(f"  [ERR] {url}: {e}")
        return False


def dump_spatial_symbols(dll_path: Path, pe: pefile.PE, pdb_path: Path, out_txt: Path):
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        sections.append(s.VirtualAddress)

    proc = subprocess.run(
        ["llvm-pdbutil", "dump", "-publics", str(pdb_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        print(f"  llvm-pdbutil failed for {pdb_path.name}: {proc.stderr[:200]}")
        return 0

    lines = proc.stdout.splitlines()
    entries = []
    # llvm-pdbutil dump -publics format:
    # <idx> | S_PUB32 [size = ...] `name`
    #       flags = ..., addr = 0001:00012340
    cur_name = None
    pat_name = re.compile(r"S_PUB32\s+\[size\s*=\s*\d+\]\s+`([^`]+)`")
    pat_addr = re.compile(r"addr\s*=\s*(\d+):(\d+)")

    for line in lines:
        m1 = pat_name.search(line)
        if m1:
            cur_name = m1.group(1)
            continue
        if cur_name is not None:
            m2 = pat_addr.search(line)
            if m2:
                sec_idx = int(m2.group(1), 10)
                off = int(m2.group(2), 10)
                if 1 <= sec_idx <= len(sections):
                    rva = sections[sec_idx - 1] + off
                    va = image_base + rva
                    if SPATIAL_FILTER.search(cur_name):
                        entries.append((rva, va, sec_idx, off, cur_name))
                cur_name = None

    entries.sort(key=lambda x: x[0])
    with out_txt.open("w", encoding="utf-8") as f:
        f.write(f"# {dll_path.name} ImageBase=0x{image_base:X} FilteredSymbols={len(entries)}\n")
        for rva, va, sec_idx, off, name in entries:
            f.write(f"0x{va:016X}  RVA=0x{rva:08X}  ({sec_idx:04X}:{off:08X})  {name}\n")
    return len(entries)


def main():
    SYM_DIR.mkdir(parents=True, exist_ok=True)
    manifest_lines = []
    for name in TARGETS:
        path = BIN_DIR / name
        digest = sha256_file(path)
        size = path.stat().st_size
        print(f"{name}: size={size} sha256={digest}")
        manifest_lines.append(f"{name}\t{size}\t{digest}")
        if not name.lower().endswith(".dll"):
            continue
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]])
        rsds = parse_rsds(pe)
        if not rsds:
            print("  No RSDS CodeView debug info.")
            continue
        pdb_name, guid_hex, age = rsds
        print(f"  RSDS: {pdb_name} {guid_hex}{age:X} (ImageBase=0x{pe.OPTIONAL_HEADER.ImageBase:X})")
        pdb_base = os.path.basename(pdb_name)
        pdb_out = SYM_DIR / f"{name}.{pdb_base}"
        ok = download_pdb(pdb_base, guid_hex, age, pdb_out)
        if ok:
            print(f"  PDB saved: {pdb_out.name} ({pdb_out.stat().st_size} bytes)")
            out_txt = SYM_DIR / f"{name}.spatial_symbols.txt"
            cnt = dump_spatial_symbols(path, pe, pdb_out, out_txt)
            print(f"  Dumped {cnt} spatial symbols -> {out_txt.name}")

    (BIN_DIR / "manifest.tsv").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
