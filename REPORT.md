# Windows 11 Spatial Audio Subsystem — Static Reverse Engineering Report

**Target OS Build:** Windows 11 (`10.0.26100`) x64  
**Scope:** Read-only static inspection of local binary snapshots (`binaries/`), public Microsoft PDBs (`binaries/symbols/`), and `DefaultHrtfs.bin` validation. No OS binaries, registry keys, services, or third-party codec DSP internals were modified or bypassed.

---

## 1. Artifact & Public PDB Inventory

All snapshots were cataloged in [binaries/manifest.tsv](binaries/manifest.tsv) via [scripts/fetch_pdbs.py](scripts/fetch_pdbs.py) (raw Microsoft DLLs, PDBs, and `DefaultHrtfs.bin` are excluded from version control via `.gitignore`).

| Artifact | Size (bytes) | SHA-256 | Public Microsoft PDB (`msdl.microsoft.com`) | Filtered Symbols |
| --- | ---: | --- | --- | ---: |
| `Windows.Media.Devices.dll` | 1,002,152 | `5d5b5620af2f799b98c388762f903eedcc0bcfbc2305059776d6373156198151` | Downloaded (`Windows.Media.Devices.pdb`) | [1,311](binaries/symbols/Windows.Media.Devices.dll.spatial_symbols.txt) |
| `AudioEng.dll` | 2,026,896 | `f71ccc2522a887a64014b60b9c1afed9288c982ca3f708f39a55018e8d262e36` | Downloaded (`AUDIOENG.pdb`) | [2,203](binaries/symbols/AudioEng.dll.spatial_symbols.txt) |
| `audiosrv.dll` | 2,105,344 | `e62493b1fcccb642ee624eb63c5578de023923230067d355511b250564ff7f0b` | Downloaded (`AudioSrv.pdb`) | [985](binaries/symbols/audiosrv.dll.spatial_symbols.txt) |
| `AudioSes.dll` | 1,803,768 | `640645702fd63fa8e3fc9e3b8b12824d4fa648f65bb254acf838aa49ec8ddf07` | Downloaded (`audioses.pdb`) | [4,125](binaries/symbols/AudioSes.dll.spatial_symbols.txt) |
| `HrtfApo.dll` | 159,744 | `0d908c4dc58862bc53a17673c4c017b55afa7a2c644a383f1d37486ba9004fe8` | **Unavailable (HTTP 404)** | 0 |
| `HrtfDspCpu_orig.dll` | 2,222,552 | `2d9867e848d9d02e3c423675c4a033bc7c3ee2e77b95e60c075eeea433fcd944` | Downloaded (`HrtfDspCpu.pdb`) | [279](binaries/symbols/HrtfDspCpu_orig.dll.spatial_symbols.txt) |
| `DefaultHrtfs.bin` | 4,227,116 | `0573c7c914baa9689a6ef9461f8d4e34608905a676d1783c31cc09e9dff8e4ec` | N/A (binary HRIR table) | N/A |

---

## 2. End-to-End Architecture

```mermaid
flowchart TD
    App["Client App (WASAPI / ISpatialAudioClient)"] --> AudioSes["AudioSes.dll (CSpatialAudioClient & DevicePropertyReader)"]
    AudioSes -->|"Activation: PROPVARIANT VT_BLOB + 3 Stream IIDs"| AudioSrv["audiosrv.dll (CSpatialProperties & CSpatialAudioTechnologies)"]
    AudioSrv -->|"Policy Gate: AtmosCheck + SpatialAudioLicenseSrv"| WMD["Windows.Media.Devices.dll (AudioEncoderIdToRenderingMode)"]
    WMD -->|"PKEY Endpoint Blob + Registry Overrides"| AudioEng["AudioEng.dll (CAdaptiveSpatialAudioRenderer / ASAR)"]
    AudioEng -->|"Mode 0"| MultiCh["MultiChannelRenderer (Bed-only)"]
    AudioEng -->|"Mode 1 (Sonic)"| Sonic["MultiSourceHrtfRenderer"]
    AudioEng -->|"Modes 2..7 (Dolby / DTS)"| Plugin["MainPluginRenderer (IAsarEncoder / IAsarEncoder2)"]
    Plugin -->|"1. Offload -> 2. StorePluginLoader -> 3. CoCreateInstance"| StoreEnc["Store / In-Proc Encoder DLL"]
    Sonic -->|"CreateHrtfEngineFactory"| HrtfApo["HrtfApo.dll (ALPC SpatialSoundDataManagerRpc -> MapViewOfFile)"]
    HrtfApo -->|"LOAD_LIBRARY_SEARCH_SYSTEM32"| HrtfDsp["HrtfDspCpu.dll (CreateHrtfDataHelper + CreateHrtfDspFactory)"]
    HrtfApo -->|"4,227,116-byte raw HRIR payload"| DefaultHrtfs["DefaultHrtfs.bin (48 kHz, 2048 pts, 256 taps/ear)"]
```

---

## 3. Core Reverse Engineering Findings

### Q1. Format Discovery, Policy & Why Custom Formats Cannot Join the Native Spatial Sound Dropdown

Every stage of the Windows Spatial Audio stack enforces a **closed, hardcoded 8-GUID allowlist** rather than open COM category or driver discovery:

1. **Configuration & Settings (`Windows.Media.Devices.dll`)**:
   - `AudioEncoderIdToRenderingMode` (`0x1800534e8`, `ev_3d2e19d3`) maps exactly 8 subtype GUIDs to integer rendering modes `0..7`.
   - `ConfigureForSpatialAudioEncoder` (`0x1800508c0`, `ev_36d8bb9a`) and `ConfigureForSpatialAudioEncoderSettings` (`0x1800115e0`, `ev_7c0672dd`) dispatch over that allowlist and explicitly return `0x8000FFFF` (`E_UNEXPECTED`) for any unknown non-zero GUID.
   - `SpatialAudioDevicePropertyReader` reads endpoint property keys (`908dba32-...` pid 2, `913bc9a7-...` pid 2, `a45429a4-...` pid `2..11` for up to 10 `0x342`-byte `SpatialAudioEncoderDescriptor` entries, and `1e94c58f-...` pid 2 `SignalChange`), with settings blobs (`0x4c` bytes, magic `0x5a000001` / `0x5a000002`) and registry override lookups under:
     - `HKLM\Software\Microsoft\Multimedia\Audio\Spatial\Encoder\{GUID}` (`MaxDynamicObjectCount`, `NativeStaticObjectMask`, `ProjectionData` `0x74` bytes)
     - `HKLM\Software\Microsoft\Windows\CurrentVersion\Audio\Spatial\{GUID}` (`MaxDynamicObjectCount`, Sonic path)

2. **Service Policy & Licensing (`audiosrv.dll`)**:
   - `CSpatialAudioTechnologies::GetTechnologyByID` (`0x180071da4`, `ev_fa0e7553`) searches a static technology table (`DAT_1801d75a8`, size `DAT_1801d75a0`).
   - `CSpatialProperties::GetSpatialFormatForAudioFormat` (`0x1801288ac`, `ev_7bd725c4`) rejects formats absent from `CSpatialAudioTechnologies` or failing `AtmosCheck::s_spatialSubtypes` (`0x1801d6780`, `ev_f37e3353`: `{8f3bbd02-6bbe-4b60-9f8b-406837ce466f}` + Modes `2..7`), emitting `"Encoder not supported"` / `"Encoder Not licensed"`.
   - License checks activate `SpatialAudioLicenseSrv.exe` via `CreateSpatialAudioLicenseServer` (`0x180071af0`, `ev_89957525`).

**Hardcoded 8-GUID Allowlist Summary:**

| Mode | Subtype GUID | Name | Mask | Max Dyn Objects |
| --- | --- | --- | --- | ---: |
| `0` | `{1304d643-cafb-4ad4-bf84-ad19d8805ce3}` | Multi-Channel / Bed-only | `0xffffe` | 0 |
| `1` | `{b53d940c-b846-4831-9f76-d102b9b725a0}` | Windows Sonic / MS HRTF | `0xffffe` | 128 (or limit override) |
| `2` | `{a289735d-fa3e-4e35-9d7d-b6f896acb2e7}` | Dolby Atmos for Home Theater (MAT) | `0xc1ffe` | 20 |
| `3` | `{1459ac38-3875-49bf-bb59-0fe80f4d395d}` | Dolby Atmos for Headphones | `0xffffe` | 128 |
| `4` | `{4c81e564-c8ef-4ad9-9f2c-9ef995533790}` | Dolby Atmos for Built-in Speakers | `0xffffe` | 128 |
| `5` | `{4444acb0-8dc0-4c2c-a0d8-2c76db470f86}` | DTS Headphone:X | `0xffffe` | 128 |
| `6` | `{adafd3c6-ac4c-404a-836a-9615e9060564}` | DTS:X Ultra / Speakers | `0xffffe` | 128 |
| `7` | `{10201b4a-3322-4967-bf40-2caa9bafca44}` | DTS:X for Home Theater (HDMI) | `0xffffe` | 32 |

---

### Q2. `AudioEng.dll` ASAR Dispatch, Store Plugin Loading & `IAsarEncoder` Contract

`CAdaptiveSpatialAudioRenderer::Initialize` (`0x18000b500`, `ev_0b0e3c4d`) and `APOProcess` (`0x1800f7740`, `ev_7b77e7b2`) dispatch audio rendering to one of three `IAsarRenderEngine` implementations:
- `MultiChannelRenderer` (Mode 0)
- `MultiSourceHrtfRenderer` (Mode 1 — Windows Sonic)
- `MainPluginRenderer` (Modes 2–7 — third-party spatial encoders)

Inside `MainPluginRenderer::Initialize` (`0x1800719c4`, `ev_1ad481d0`), a hardcoded 6-case switch maps Modes `2..7` to six plugin CLSIDs (plus `CLSID_DolbyAudioProcessingEngine` and `CLSID_DolbyMatEngine`), returning `0x887c0077` for any unlisted subtype:

1. **Offload probe** (e.g., `TryGetDolbyHRTFOffload`).
2. **Store AppX lookup** (`ASAR::LoadStorePlugin` @ `0x180077164`): calls `GetMediaComponentPackageInfo("windows.mediaPlayback")` and `GetMediaComponentPackageInfo("windows.spatialAudioCodec")`, matching package `Name="{GUID}"` / `MF_MT_AUDIO` (`0x73647561-...`) declarations (as seen in `DolbyAccess`'s `AppxManifest.xml`) and activating the in-process Store DLL.
3. **COM fallback**: `CoCreateInstance(CLSID_..., NULL, CLSCTX_INPROC_SERVER (1), IID_IUnknown)`.

`AsarEncoderWrapper<IAsarEncoder>` (`0x180100998`) / `AsarEncoderWrapper<IAsarEncoder2>` (`0x180100ad0`) wrap the plugin using IIDs `{aabbaa61-7fc9-4cca-8470-50854517641d}` (`IAsarEncoder`) and `{deff1192-f581-4d77-9c1b-3e596b0ca989}` (`IAsarEncoder2`), plus `IAsarEncoderEngineConfiguration` / `2` / `3`, with verified vtable slots (`+0x18` `Initialize`, `+0x20` `SetAudioObject`, `+0x28` `SetAudioObjectWithMetadataReader`, `+0x30` `MixChannelBed`, `+0x38` `Process`, `+0x40` `Reset`, `+0x48` `GetSpatialUtilization`, `+0x50` `GetSpatialResourcePoolSize`). Exact definitions are in [include/windows_spatial_audio_internals.h](include/windows_spatial_audio_internals.h).

---

### Q3. `HrtfApo.dll`, `HrtfDspCpu_orig.dll`, and the Verified `DefaultHrtfs.bin` Schema

`MultiSourceHrtfRenderer::InitializeHrtfResources` (`0x180053978`, `ev_3fffc454`) reads `AsarDisableNonImuVssHrtf` and `AsarHrtfEnableLateReflections` under `HKLM\Software\Microsoft\Windows\CurrentVersion\Audio`, masks static channels (`(mask & 0xfffe) >> 1 & 0x7ff9fff7`), and invokes `HrtfApo.dll!CreateHrtfEngineFactory()` (`IID_IHrtfEngineFactory = {d64ad19d-8b20-4e02-895c-d3894d6b29d4}`).

Inside `HrtfApo.dll` (`0x180009ed4`, `ev_b76fca1f`):
- Connects over ALPC `"ncalrpc"` endpoint `"SpatialSoundDataManagerRpc"`, receives section handles, and maps `DefaultHrtfs.bin` via `MapViewOfFile`.
- Loads `HrtfDspCpu.dll` strictly with `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x800`) and calls two exported factories:
  - `CreateHrtfDataHelper` (`0x180003150`, `ev_ed8876e5`) -> `IHrtfDataHelper` (`{82e34892-4f34-418a-a947-ae4edf483d57}`): `Personalize()` (`0x1800057c0`) parses the raw HRIR binary via `Audio3D::CreateHrirsFromBinary` (`0x18000a260`, `ev_77f6a3de`) and serializes runtime `HrtfData` via `HrtfData_impl::Serialize` (`0x18000d6e0`).
  - `CreateHrtfDspFactory` (`0x1800030f0`, `ev_d702e959`) -> `IHrtfDspFactory` (`{b91f3db7-302c-4ae3-83de-7735f24ef462}`) -> `HrtfDspCpuFlex2Factory::CreateHrtfDsp` (`0x180004c10`, `ev_285fad80`) -> `IHrtfDsp` (`{bfcc6112-1575-41da-943e-19af4204857a}`, implemented by `HrtfDspEngine`).
- **Important Flex2 Detail:** In shipped `HrtfDspCpu_orig.dll` (v2024.0.80 Project Acoustics Flex2), `HrtfDspEngine::RuntimeClassInitialize` (`0x180003d34`, `ev_7c2b7678`) strictly requires `frameSize == 1024` (`0x400`) and `mode == 0`, while `IHrtfDsp::SetHrtfs` and `SetEnvironmentModels` point to stub `0x180004bf0`. `HrtfDspEngine::Render` (`0x180004030`, `ev_0fdfad56`) delegates directly to `AudioDsp::FlexSpatializerHrtfEngineInterface`.

**100%-Verified `DefaultHrtfs.bin` Binary Layout** (`Audio3D::CreateHrirsFromBinary` @ `0x18000a260` + `Audio3D::ExtractHrirPersParams` @ `0x18000a080`, `ev_e7b3bc35`, validated on all `4,227,116` bytes by [scripts/parse_default_hrtfs.py](scripts/parse_default_hrtfs.py)):

1. **44-byte Header (`DefaultHrtfHeader`, packed):**
   - `magicGuid` (16 B): `{a00d3305-5f2b-4158-9dee-edb90d9e2208}` (alternate container GUID `{1daa3a98-d374-4da3-a5dd-310c4d291d58}` also accepted by `CreateHrirsFromBinary`).
   - `sampleRate` (`uint32`): `48000` Hz
   - `numPoints` (`uint32`): `2048` spatial grid directions
   - `hrirLength` (`uint32`): `256` taps per ear
   - `auxParam` (`uint32`): `512`
   - `persFloat0`, `persFloat1`, `persFloat2` (`float[3]`): `(3.489075, 0.795390, 0.002915)`
2. **Directions (`2048 * 12 = 24,576` B):** Unit-norm (`1.000000`) Cartesian arrival vectors `(x, y, z)` covering azimuth `(-179.84 deg, +179.80 deg)` and elevation `(-87.39 deg, +88.78 deg)`.
3. **Per-Point ITDs (`2048 * 4 = 8,192` B):** Signed float array in `[-0.000753, +0.000754]` seconds (`~ +-0.75 ms`).
4. **Left HRIR Matrix (`2048 * 256 * 4 = 2,097,152` B):** `float32` taps in `[-0.235437, 1.018395]`.
5. **Right HRIR Matrix (`2048 * 256 * 4 = 2,097,152` B):** `float32` taps in `[-0.395485, 1.134409]`.
- Exact accounting: `44 + 24,576 + 8,192 + 2,097,152 + 2,097,152 = 4,227,116` bytes, all finite IEEE-754 floats.

---

### Q4. Client-Side Limits & Activation (`AudioSes.dll`)

Inspected via `llvm-objdump` using `audioses.pdb` symbol RVAs:
- `CSpatialAudioClient::GetMaxDynamicObjectCount` (`0x180100B00`) and `GetNativeStaticObjectTypeMask` (`0x180100E60`) delegate to `ISpatialAudioDevicePropertyReader` (`{dfe7590f-ea77-4947-ace8-25b8f512a67d}`): slot `+0x50` (`0x1800DDFC0`) reads `uint16_t` at `[rbp+0x84]` and slot `+0x30` (`0x1800DE080`) reads `uint32_t` at `[rbp+0x7c]`.
- `SpatialAudio::GetMaxDynamicObjectCountPC` (`0x1800DC5D4`) also embeds an 8-GUID client lookup table: `20` (Atmos MAT), `32` (DTS:X HDMI), `128` (Sonic, Atmos Headphones, Atmos Speakers, DTS Headphone:X, DTS:X Ultra), and `0` (Multi-Channel / unknown GUID).
- `CSpatialAudioClient::IsSpatialAudioStreamAvailable` (`0x18006F430`) forwards to property-reader vtable `+0x20`.
- `CSpatialAudioClient::ActivateSpatialAudioStreamInternal` (`0x1800FFC48`) requires `PROPVARIANT.vt == VT_BLOB` (`0x41`), checks capabilities via `CheckSpatialCapabilities` (`0x1801004F0`, requiring `caps >= 2`), and accepts only 3 hardcoded stream IIDs:
  - `ISpatialAudioObjectRenderStream` (`{bab5f473-b423-477b-85f5-b5a332a04153}`)
  - `ISpatialAudioObjectRenderStreamForMetadata` (`{bbc9c907-48d5-4a2e-a0c7-f7f0d67c1fb1}`)
  - `ISpatialAudioObjectRenderStreamForHrtf` (`{e08deef9-5363-406e-9fdc-080ee247bbe0}`, `0x4c`-byte blob)

---

## 4. Observed vs. Inferred vs. Unknowns

- **Observed directly:** Every binary hash/size, all 8 hardcoded format GUIDs, `E_UNEXPECTED` / `0x887c0077` / `CSpatialAudioTechnologies` rejection paths, `StorePluginLoader` package category names, `MainPluginRenderer` 6 plugin CLSIDs + `CLSCTX_INPROC_SERVER` fallback, `IAsarEncoder`/`IAsarEncoder2` vtable slots `+0x18..+0x50`, `HrtfApo` ALPC `"SpatialSoundDataManagerRpc"` + `LOAD_LIBRARY_SEARCH_SYSTEM32`, `HrtfDspCpuFlex2` exports/IIDs/vtables/stub `0x180004bf0`, `DefaultHrtfs.bin` 4,227,116-byte layout, and `AudioSes.dll` delegation/caps.
- **Inferred:** Exact semantic units of `DefaultHrtfHeader::auxParam` (`512`, likely `2 * hrirLength` FFT size) and `persFloat0..2` (`ExtractHrirPersParams` personalization scalars), and the physical interpretation of the `[-0.000753, +0.000754]` array as signed ITD in seconds based on human head acoustics.
- **Unknowns:** `HrtfApo.dll` private symbols (`HrtfApo.pdb` returned HTTP 404); exact vtable methods of `IHrtfEngineFactory` and `IAsarEncoderEngineConfiguration{,2,3}`; the exact runtime serializer layout consumed by `SpatialAudio::CreateHrirsFromBinary` alternate GUID `{1daa3a98-...}` sub-parser (`FUN_18000da0c`); and third-party Dolby/DTS DSP internals (intentionally excluded).

---

## 5. Non-Bypassing Open-Standards & Custom SOFA Integration Options Matrix

Because Windows enforces a closed 8-GUID allowlist across `Windows.Media.Devices.dll`, `audiosrv.dll`, and `AudioEng.dll`, plus `LOAD_LIBRARY_SEARCH_SYSTEM32` + PPL/Code Integrity (`audiodg.exe`) and Windows Servicing (`sfc`), replacing `System32\HrtfDspCpu.dll` or `DefaultHrtfs.bin` is brittle and unsupported (and in Flex2, `SetHrtfs` is stubbed while `AudioEng` expects Microsoft's `HrtfDspCpu` contract). Below are the clean, officially compatible architectural paths:

| Approach | Channels & Objects Supported | Custom SOFA HRTF Support | Official Compatibility & Security Posture | Tradeoffs |
| --- | --- | --- | --- | --- |
| **1. Virtual Multi-Channel Endpoint + Signed SFX/MFX APO (`libmysofa`)** | Up to **7.1.4 (12ch)** or **16ch** static bed natively across *all* Windows apps | **Yes** — APO loads any user `.sofa` via `libmysofa` in-process or user-mode companion service | **High** — Standard Windows Audio Driver + signed APO model; no PPL bypass, no OS binary patching | Games output fixed speaker bed (`7.1.4`), not arbitrary dynamic `ISpatialAudioObject` coordinates (Windows treats dynamic objects as exclusive to the 8 Microsoft/Partner modes) |
| **2. App-Level / Open-Standards Spatial Engine (`OpenAL Soft` / `Steam Audio` / `libmysofa` / WebAudio)** | **128+ dynamic 3D objects + Ambisonics + multi-channel beds** | **Yes** — Full runtime `.sofa` loading, interpolation, and head tracking | **Full** — Pure user-mode WASAPI stereo output; zero driver/system modification | Applies only to apps integrating the SDK/engine (or VST/Equalizer/routing host), not arbitrary UWP/DX games using `ISpatialAudioClient` |
| **3. Official Microsoft Spatial Audio Partner Path (`IAsarEncoder2` + Store `windows.spatialAudioCodec` AppX)** | **Full 128 dynamic objects + static bed** + Windows Spatial Sound dropdown entry | **Yes** — Encoder inside Store package loads custom SOFA data | **Highest** (official architecture), **requires Microsoft partnership** because Mode GUIDs are hardcoded in `Windows.Media.Devices.dll`, `audiosrv.dll`, and `AudioEng.dll` | Not self-service for independent developers without Microsoft updating the OS allowlist |

---

## 6. Verification Ledger

1. `python scripts\fetch_pdbs.py` -> exit `0` (`manifest.tsv` + 5 PDBs + 5 symbol dumps; `HrtfApo.pdb` HTTP 404 recorded).
2. `python scripts\parse_default_hrtfs.py` -> exit `0` (`parsed_bytes=4227116 == total_bytes=4227116`, all floats finite).
3. `clang++ -fsyntax-only -std=c++20 -Wall -Wextra -I include scripts\check_header.cpp` -> exit `0`, zero warnings, zero errors.
4. `rea:binary_session {}` -> `open: false` confirmed after closing all Ghidra sessions.
