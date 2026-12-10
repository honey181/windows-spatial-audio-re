# Windows 11 Spatial Audio Reverse Engineering

Read-only static reverse engineering notes, verified C++20 interface/binary definitions, and tooling for the Windows 11 (`10.0.26100`) Spatial Audio subsystem (`ISpatialAudioClient`, `AudioEng`/ASAR, `HrtfApo`, `HrtfDspCpu`, and `DefaultHrtfs.bin`).

## Repository Layout

- [REPORT.md](REPORT.md) — End-to-end static RE report, Mermaid architecture diagram, 8-GUID allowlist findings, `IAsarEncoder` / `HrtfDspCpu` COM contracts, and non-bypassing custom SOFA integration options.
- [include/windows_spatial_audio_internals.h](include/windows_spatial_audio_internals.h) — Self-contained C++20 header with observed GUIDs, CLSIDs, IIDs, PKEYs, registry paths, COM vtable layouts, and packed `DefaultHrtfs.bin` structs.
- [scripts/check_header.cpp](scripts/check_header.cpp) — Compile-time `static_assert` syntax check for the C++20 header.
- [scripts/parse_default_hrtfs.py](scripts/parse_default_hrtfs.py) — Parser and validator for Windows `DefaultHrtfs.bin` (`4,227,116` bytes).
- [scripts/fetch_pdbs.py](scripts/fetch_pdbs.py) — Fetches matching public Microsoft PDBs from `msdl.microsoft.com` for local DLL snapshots in `binaries/` and dumps RVA-filtered symbol tables.
- [binaries/manifest.tsv](binaries/manifest.tsv) & `binaries/symbols/*.spatial_symbols.txt` — File size/SHA-256 manifest and filtered public symbol RVAs (shipped Microsoft DLLs, `.pdb` files, and `DefaultHrtfs.bin` are excluded via `.gitignore`).

## Verification

Validate the C++20 header:

```bash
clang++ -fsyntax-only -std=c++20 -Wall -Wextra -I include scripts/check_header.cpp
```

Parse a local `DefaultHrtfs.bin` copy (defaults to `binaries/DefaultHrtfs.bin`):

```bash
python scripts/parse_default_hrtfs.py
```
