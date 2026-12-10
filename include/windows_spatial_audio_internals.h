#pragma once
/**
 * windows_spatial_audio_internals.h
 *
 * Read-only static reverse engineering definitions recovered from Windows 11 (10.0.26100)
 * spatial audio binaries:
 *   - Windows.Media.Devices.dll  (SHA-256: 5d5b5620af2f799b98c388762f903eedcc0bcfbc2305059776d6373156198151)
 *   - AudioEng.dll               (SHA-256: f71ccc2522a887a64014b60b9c1afed9288c982ca3f708f39a55018e8d262e36)
 *   - audiosrv.dll               (SHA-256: e62493b1fcccb642ee624eb63c5578de023923230067d355511b250564ff7f0b)
 *   - AudioSes.dll               (SHA-256: 640645702fd63fa8e3fc9e3b8b12824d4fa648f65bb254acf838aa49ec8ddf07)
 *   - HrtfApo.dll                (SHA-256: 0d908c4dc58862bc53a17673c4c017b55afa7a2c644a383f1d37486ba9004fe8)
 *   - HrtfDspCpu_orig.dll        (SHA-256: 2d9867e848d9d02e3c423675c4a033bc7c3ee2e77b95e60c075eeea433fcd944)
 *   - DefaultHrtfs.bin           (SHA-256: 0573c7c914baa9689a6ef9461f8d4e34608905a676d1783c31cc09e9dff8e4ec)
 *
 * Every GUID, CLSID, IID, PKEY, registry path, and struct layout below is directly
 * observed in shipped binaries and public Microsoft PDBs (with HrtfApo.pdb unavailable: HTTP 404).
 * No security/licensing/code-signing bypass definitions are included.
 */

#include <cstdint>
#include <guiddef.h>
#include <unknwn.h>

#ifndef DEFINE_WSA_GUID
#define DEFINE_WSA_GUID(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
    inline constexpr GUID name = { l, w1, w2, { b1, b2, b3, b4, b5, b6, b7, b8 } }
#endif

#ifdef _MSC_VER
#define WSA_NOVTABLE __declspec(novtable)
#else
#define WSA_NOVTABLE
#endif

namespace wsa_internals {

// ============================================================================
// 1. Hardcoded 8-GUID Spatial Format Allowlist + Mode Mapping
//    Verified in:
//      - Windows.Media.Devices.dll!AudioEncoderIdToRenderingMode @ 0x1800534e8 (ev_3d2e19d3)
//      - Windows.Media.Devices.dll!ConfigureForSpatialAudioEncoder @ 0x1800508c0 (ev_36d8bb9a)
//      - Windows.Media.Devices.dll!ConfigureForSpatialAudioEncoderSettings @ 0x1800115e0 (ev_7c0672dd)
//      - AudioSes.dll!SpatialAudio::GetMaxDynamicObjectCountPC @ 0x1800DC5D4 (llvm-objdump)
// ============================================================================

enum class SpatialRenderingMode : std::uint32_t {
    MultiChannelBedOnly = 0,
    WindowsSonicHrtf = 1,
    DolbyAtmosHomeTheaterMat = 2,
    DolbyAtmosHeadphones = 3,
    DolbyAtmosSpeakers = 4,
    DtsHeadphoneX = 5,
    DtsXUltra = 6,
    DtsXHomeTheaterHdmi = 7,
};

// Mode 0: {1304d643-cafb-4ad4-bf84-ad19d8805ce3} (mask 0xffffe, 0 dyn objects)
DEFINE_WSA_GUID(SUBTYPE_SPATIAL_MULTICHANNEL,
    0x1304d643, 0xcafb, 0x4ad4, 0xbf, 0x84, 0xad, 0x19, 0xd8, 0x80, 0x5c, 0xe3);

// Mode 1: {b53d940c-b846-4831-9f76-d102b9b725a0} (Windows Sonic / MS HRTF, mask 0xffffe, default 128 dyn objects)
DEFINE_WSA_GUID(SUBTYPE_SPATIAL_WINDOWS_SONIC,
    0xb53d940c, 0xb846, 0x4831, 0x9f, 0x76, 0xd1, 0x02, 0xb9, 0xb7, 0x25, 0xa0);

// Mode 2: {a289735d-fa3e-4e35-9d7d-b6f896acb2e7} (Dolby Atmos for Home Theater / MAT, mask 0xc1ffe, 20 dyn objects)
DEFINE_WSA_GUID(SUBTYPE_SPATIAL_DOLBY_ATMOS_HOME_THEATER,
    0xa289735d, 0xfa3e, 0x4e35, 0x9d, 0x7d, 0xb6, 0xf8, 0x96, 0xac, 0xb2, 0xe7);

// Mode 3: {1459ac38-3875-49bf-bb59-0fe80f4d395d} (Dolby Atmos for Headphones, mask 0xffffe, 128 dyn objects)
DEFINE_WSA_GUID(SUBTYPE_SPATIAL_DOLBY_ATMOS_HEADPHONES,
    0x1459ac38, 0x3875, 0x49bf, 0xbb, 0x59, 0x0f, 0xe8, 0x0f, 0x4d, 0x39, 0x5d);

// Mode 4: {4c81e564-c8ef-4ad9-9f2c-9ef995533790} (Dolby Atmos for built-in speakers, mask 0xffffe, 128 dyn objects)
DEFINE_WSA_GUID(SUBTYPE_SPATIAL_DOLBY_ATMOS_SPEAKERS,
    0x4c81e564, 0xc8ef, 0x4ad9, 0x9f, 0x2c, 0x9e, 0xf9, 0x95, 0x53, 0x37, 0x90);

// Mode 5: {4444acb0-8dc0-4c2c-a0d8-2c76db470f86} (DTS Headphone:X, mask 0xffffe, 128 dyn objects)
DEFINE_WSA_GUID(SUBTYPE_SPATIAL_DTS_HEADPHONE_X,
    0x4444acb0, 0x8dc0, 0x4c2c, 0xa0, 0xd8, 0x2c, 0x76, 0xdb, 0x47, 0x0f, 0x86);

// Mode 6: {adafd3c6-ac4c-404a-836a-9615e9060564} (DTS:X Ultra / Speakers, mask 0xffffe, 128 dyn objects)
DEFINE_WSA_GUID(SUBTYPE_SPATIAL_DTS_X_ULTRA,
    0xadafd3c6, 0xac4c, 0x404a, 0x83, 0x6a, 0x96, 0x15, 0xe9, 0x06, 0x05, 0x64);

// Mode 7: {10201b4a-3322-4967-bf40-2caa9bafca44} (DTS:X for Home Theater / HDMI, mask 0xffffe, 32 dyn objects)
DEFINE_WSA_GUID(SUBTYPE_SPATIAL_DTS_X_HOME_THEATER,
    0x10201b4a, 0x3322, 0x4967, 0xbf, 0x40, 0x2c, 0xaa, 0x9b, 0xaf, 0xca, 0x44);

// Extra subtype entry present in audiosrv.dll!AtmosCheck::s_spatialSubtypes @ 0x1801d6780 (ev_f37e3353)
DEFINE_WSA_GUID(SUBTYPE_SPATIAL_ATMOS_CHECK_EXTRA,
    0x8f3bbd02, 0x6bbe, 0x4b60, 0x9f, 0x8b, 0x40, 0x68, 0x37, 0xce, 0x46, 0x6f);

// ============================================================================
// 2. Registry Keys, Value Names, and Property Keys (PKEYs)
//    Verified in Windows.Media.Devices.dll, audiosrv.dll, and AudioEng.dll
// ============================================================================

inline constexpr wchar_t REG_SPATIAL_ENCODER_BASE[] =
    L"Software\\Microsoft\\Multimedia\\Audio\\Spatial\\Encoder"; // + "\\{GUID}" -> MaxDynamicObjectCount, NativeStaticObjectMask, ProjectionData (0x74 bytes)

inline constexpr wchar_t REG_WINDOWS_SPATIAL_BASE[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Audio\\Spatial"; // + "\\{GUID}" -> MaxDynamicObjectCount (Sonic path)

inline constexpr wchar_t REG_WINDOWS_AUDIO_BASE[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Audio"; // AsarDisableNonImuVssHrtf, AsarHrtfEnableLateReflections (AudioEng.dll @ 0x180053978, ev_3fffc454)

// SpatialAudioDevicePropertyReader PKEY fmtids (Windows.Media.Devices.dll)
DEFINE_WSA_GUID(FMTID_SPATIAL_PROP_READER_A,
    0x908dba32, 0xedff, 0x4c28, 0x8e, 0x45, 0xc9, 0x18, 0x56, 0x1f, 0x67, 0x48); // pid 2
DEFINE_WSA_GUID(FMTID_SPATIAL_PROP_READER_B,
    0x913bc9a7, 0x624b, 0x4a30, 0x96, 0xac, 0x50, 0x64, 0xa9, 0xfc, 0x65, 0x89); // pid 2
DEFINE_WSA_GUID(FMTID_SPATIAL_ENCODER_DESCRIPTOR,
    0xa45429a4, 0xaa63, 0x4480, 0xb7, 0xf8, 0x3f, 0x25, 0x52, 0xda, 0xee, 0x93); // pid 2..11 (up to 10 descriptors, 0x342 B each)
DEFINE_WSA_GUID(FMTID_SPATIAL_SIGNAL_CHANGE,
    0x1e94c58f, 0x3e40, 0x4ddb, 0xb1, 0x0c, 0xa8, 0x6d, 0x8b, 0x87, 0x0a, 0x31); // pid 2

inline constexpr std::uint32_t SPATIAL_SETTINGS_MAGIC_V1 = 0x5a000001u;
inline constexpr std::uint32_t SPATIAL_SETTINGS_MAGIC_V2 = 0x5a000002u;
inline constexpr std::uint32_t SPATIAL_SETTINGS_BLOB_BYTES = 0x4cu;
inline constexpr std::uint32_t SPATIAL_PROJECTION_DATA_BYTES = 0x74u;
inline constexpr std::uint32_t SPATIAL_ENCODER_DESCRIPTOR_BYTES = 0x342u;

// ============================================================================
// 3. AudioSes.dll Client Activation IIDs & Property Reader Interface
//    Verified in AudioSes.dll @ 0x18006f4d4, 0x1800FFC48 (llvm-objdump)
// ============================================================================

// ISpatialAudioDevicePropertyReader: {dfe7590f-ea77-4947-ace8-25b8f512a67d}
DEFINE_WSA_GUID(IID_ISpatialAudioDevicePropertyReader,
    0xdfe7590f, 0xea77, 0x4947, 0xac, 0xe8, 0x25, 0xb8, 0xf5, 0x12, 0xa6, 0x7d);

// Hardcoded stream IIDs accepted by CSpatialAudioClient::ActivateSpatialAudioStreamInternal (@ 0x1800FFC48)
DEFINE_WSA_GUID(IID_ISpatialAudioObjectRenderStream,
    0xbab5f473, 0xb423, 0x477b, 0x85, 0xf5, 0xb5, 0xa3, 0x32, 0xa0, 0x41, 0x53);
DEFINE_WSA_GUID(IID_ISpatialAudioObjectRenderStreamForMetadata,
    0xbbc9c907, 0x48d5, 0x4a2e, 0xa0, 0xc7, 0xf7, 0xf0, 0xd6, 0x7c, 0x1f, 0xb1);
DEFINE_WSA_GUID(IID_ISpatialAudioObjectRenderStreamForHrtf,
    0xe08deef9, 0x5363, 0x406e, 0x9f, 0xdc, 0x08, 0x0e, 0xe2, 0x47, 0xbb, 0xe0);

// ============================================================================
// 4. AudioEng.dll ASAR Plugin Contract (MainPluginRenderer & StorePluginLoader)
//    Verified in AudioEng.dll @ 0x1800719c4 (ev_1ad481d0), 0x1800714a0..0x1800724b0,
//    0x180100998, 0x180100ad0, 0x180114118..0x180114270, 0x1801e74b0..0x1801e74c0
// ============================================================================

// Hardcoded plugin CLSIDs activated via LoadStorePlugin or CoCreateInstance(..., CLSCTX_INPROC_SERVER, IID_IUnknown)
DEFINE_WSA_GUID(CLSID_DolbyMatEncoder,
    0xaaca92be, 0x029d, 0x4006, 0xad, 0xa0, 0x72, 0x5b, 0x50, 0x6c, 0xf9, 0xb2);
DEFINE_WSA_GUID(CLSID_DolbyHrtfEncoder,
    0x3fe444e2, 0xbda1, 0x4581, 0xa5, 0xd4, 0x5f, 0x62, 0xe8, 0xf2, 0xec, 0x56);
DEFINE_WSA_GUID(CLSID_DolbySpeakersEncoder,
    0x658c9a86, 0x2e6b, 0x4989, 0x8c, 0x11, 0x80, 0x24, 0x99, 0x07, 0xed, 0xa5);
DEFINE_WSA_GUID(CLSID_DtsHeadphonesEncoder,
    0xdad4c204, 0x2ea9, 0x4795, 0x89, 0x18, 0xdf, 0x85, 0x36, 0xa3, 0x1a, 0x6c);
DEFINE_WSA_GUID(CLSID_DtsSpeakersEncoder,
    0xbbba2e14, 0x4720, 0x4f1b, 0x8a, 0x70, 0xf5, 0x06, 0xa6, 0x90, 0x10, 0xa3);
DEFINE_WSA_GUID(CLSID_DtsHdmiEncoder,
    0xa26cd299, 0x0c8c, 0x4ea4, 0xa1, 0xa8, 0x61, 0xe1, 0x25, 0xb7, 0xd9, 0x98);
DEFINE_WSA_GUID(CLSID_DolbyAudioProcessingEngine,
    0x45602ec1, 0x8477, 0x4758, 0xae, 0x13, 0xbf, 0x93, 0x1f, 0xe9, 0xaf, 0x8d);
DEFINE_WSA_GUID(CLSID_DolbyMatEngine,
    0x5b3c2c7f, 0x5957, 0x4892, 0xbc, 0xc5, 0x02, 0x2d, 0xee, 0x55, 0x4a, 0xe1);
DEFINE_WSA_GUID(CLSID_SpatialAudioLicenseServer,
    0x354ff91b, 0x5e49, 0x4bdc, 0xa8, 0xe6, 0x1c, 0xb6, 0xc6, 0x87, 0x71, 0x82);

// ASAR Encoder & Configuration IIDs
DEFINE_WSA_GUID(IID_IAsarEncoder,
    0xaabbaa61, 0x7fc9, 0x4cca, 0x84, 0x70, 0x50, 0x85, 0x45, 0x17, 0x64, 0x1d);
DEFINE_WSA_GUID(IID_IAsarEncoder2,
    0xdeff1192, 0xf581, 0x4d77, 0x9c, 0x1b, 0x3e, 0x59, 0x6b, 0x0c, 0xa9, 0x89);
DEFINE_WSA_GUID(IID_IAsarEncoderEngineConfiguration,
    0xdc57ddb4, 0xe086, 0x49ec, 0xb1, 0x3d, 0xec, 0xcd, 0xd5, 0x12, 0x99, 0x0c);
DEFINE_WSA_GUID(IID_IAsarEncoderEngineConfiguration2,
    0x54151d15, 0x066e, 0x441c, 0x81, 0xe7, 0xd8, 0x94, 0xd8, 0xa0, 0xab, 0xc7);
DEFINE_WSA_GUID(IID_IAsarEncoderEngineConfiguration3,
    0xfa1d346f, 0xc678, 0x4005, 0xa7, 0x19, 0x4c, 0xa9, 0x18, 0xcc, 0x4c, 0x45);
DEFINE_WSA_GUID(IID_IAsarEncoderRuntimeParams,
    0x98f37dac, 0xd0b6, 0x49f5, 0x89, 0x6a, 0xaa, 0x4d, 0x16, 0x9a, 0x4c, 0x48);
DEFINE_WSA_GUID(IID_IAsarEncoderAux,
    0x56b0c76f, 0x02fd, 0x4b21, 0xa5, 0x2e, 0x9f, 0x82, 0x19, 0xfc, 0x86, 0xe4);

// Forward declarations for ASAR opaque parameter structs referenced in AudioEng.dll PDB signatures
struct SpatialAudioStreamSourceData;
struct SpatialObjectProperties;
struct SpatialAudioMetadataObjectProperties;
struct ISpatialAudioMetadataBlockReader;
struct ISpatialAudioPositionMapper;
struct APOInitSystemEffects3;

// Vtable layout verified via AudioEng.dll!AsarEncoderWrapper<IAsarEncoder/2> @ 0x1800714a0..0x1800724b0
struct WSA_NOVTABLE IAsarEncoder : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Initialize(
        IUnknown* pUnknown0,
        IUnknown* pUnknown1,
        IUnknown* pUnknown2,
        const APOInitSystemEffects3* pInit,
        std::uint32_t sampleRate,
        std::uint32_t maxFrames,
        std::uint32_t staticBedMask,
        const GUID& encoderId,
        std::uint32_t arg9,
        std::uint32_t arg10,
        ISpatialAudioPositionMapper* pPositionMapper,
        std::uint32_t arg12,
        IUnknown* pUnknown13) = 0; // +0x18

    virtual HRESULT STDMETHODCALLTYPE SetAudioObject(
        const SpatialAudioStreamSourceData* pSourceData,
        SpatialObjectProperties* pProps,
        std::uint8_t* pPcmData,
        std::uint32_t frameCount,
        float gain) = 0; // +0x20

    virtual HRESULT STDMETHODCALLTYPE SetAudioObjectWithMetadataReader(
        const SpatialAudioStreamSourceData* pSourceData,
        SpatialAudioMetadataObjectProperties* pProps,
        ISpatialAudioMetadataBlockReader* pMetadataReader,
        std::uint8_t* pPcmData,
        std::uint32_t frameCount,
        float gain) = 0; // +0x28

    virtual HRESULT STDMETHODCALLTYPE MixChannelBed(
        std::uint32_t bedMask,
        float* pSamples,
        std::uint32_t numChannels,
        std::uint32_t frameCount,
        float gain,
        std::int32_t flags) = 0; // +0x30

    virtual HRESULT STDMETHODCALLTYPE Process(
        std::uint32_t inputFlags,
        std::uint32_t outputFrames,
        std::uint8_t* pOutputBuffer,
        std::uint32_t* pBytesWritten) = 0; // +0x38

    virtual HRESULT STDMETHODCALLTYPE Reset() = 0; // +0x40
    virtual HRESULT STDMETHODCALLTYPE GetSpatialUtilization(std::uint32_t* pUsed, std::uint32_t* pTotal) = 0; // +0x48
    virtual HRESULT STDMETHODCALLTYPE GetSpatialResourcePoolSize(std::uint32_t* pPoolA, std::uint32_t* pPoolB) = 0; // +0x50
};

// Note: IAsarEncoder2 shares slots +0x18..+0x50 and forwards bedMask directly in Initialize/MixChannelBed (0x18002fc90)
struct WSA_NOVTABLE IAsarEncoder2 : public IAsarEncoder {};

// Opaque configuration interfaces (exact slot layouts not inspected; IIDs verified in AudioEng.dll)
struct WSA_NOVTABLE IAsarEncoderEngineConfiguration : public IUnknown {};
struct WSA_NOVTABLE IAsarEncoderEngineConfiguration2 : public IUnknown {};
struct WSA_NOVTABLE IAsarEncoderEngineConfiguration3 : public IUnknown {};

// ============================================================================
// 5. HrtfApo.dll & HrtfDspCpu_orig.dll (Project Acoustics Flex2) Interfaces
//    Verified in HrtfApo.dll (ev_4bc980e1, ev_b76fca1f) &
//    HrtfDspCpu_orig.dll (ev_ed8876e5, ev_d702e959, ev_285fad80, ev_2c3daf3b, ev_50bb7d59)
// ============================================================================

// HrtfApo.dll export: HRESULT CreateHrtfEngineFactory(REFIID riid, void** ppFactory) (ev_4bc980e1)
DEFINE_WSA_GUID(IID_IHrtfEngineFactory,
    0xd64ad19d, 0x8b20, 0x4e02, 0x89, 0x5c, 0xd3, 0x89, 0x4d, 0x6b, 0x29, 0xd4);
struct WSA_NOVTABLE IHrtfEngineFactory : public IUnknown {}; // Exact vtable slots in HrtfApo.dll uninspected

// HrtfDspCpu.dll export #1: HRESULT CreateHrtfDataHelper(IHrtfDataHelper** ppHelper) @ 0x180003150 (ev_ed8876e5)
// CLSID {42b6f738-6a3e-4b20-9d67-5027340a7e6a}, IID {82e34892-4f34-418a-a947-ae4edf483d57} (ev_3092baea, ev_00621e79)
DEFINE_WSA_GUID(CLSID_HrtfDataHelper,
    0x42b6f738, 0x6a3e, 0x4b20, 0x9d, 0x67, 0x50, 0x27, 0x34, 0x0a, 0x7e, 0x6a);
DEFINE_WSA_GUID(IID_IHrtfDataHelper,
    0x82e34892, 0x4f34, 0x418a, 0xa9, 0x47, 0xae, 0x4e, 0xdf, 0x48, 0x3d, 0x57);

// HrtfDspCpu.dll export #2: HRESULT CreateHrtfDspFactory(int mode, IHrtfDspFactory** ppFactory) @ 0x1800030f0 (ev_d702e959)
// CLSID {dbdda2b8-7369-11ee-b962-0242ac120002}, IID {b91f3db7-302c-4ae3-83de-7735f24ef462} (ev_3092baea, ev_71ce8115)
DEFINE_WSA_GUID(CLSID_HrtfDspCpuFlex2Factory,
    0xdbdda2b8, 0x7369, 0x11ee, 0xb9, 0x62, 0x02, 0x42, 0xac, 0x12, 0x00, 0x02);
DEFINE_WSA_GUID(IID_IHrtfDspFactory,
    0xb91f3db7, 0x302c, 0x4ae3, 0x83, 0xde, 0x77, 0x35, 0xf2, 0x4e, 0xf4, 0x62);

// IHrtfDsp IID {bfcc6112-1575-41da-943e-19af4204857a} (ev_18434b16)
DEFINE_WSA_GUID(IID_IHrtfDsp,
    0xbfcc6112, 0x1575, 0x41da, 0x94, 0x3e, 0x19, 0xaf, 0x42, 0x04, 0x85, 0x7a);

struct HrtfDspSourceParams;
struct AmplitudeDecay;
struct IHrtfDspDirectionalFilter;
struct IHrtfDspFilterBank;

// HrtfDataHelper vtable @ 0x180144418 (ev_67c3ffcc): slots 0..2 IUnknown, slot 3 Personalize, slot 4 GetEnvironmentAmplitudeDecay
struct WSA_NOVTABLE IHrtfDataHelper : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Personalize(
        float headRadiusOrScale,
        std::uint32_t sampleRate,
        std::uint8_t* pHrirBinary,
        std::uint32_t hrirBinaryBytes,
        std::uint8_t** ppOutHrtfData,
        std::uint32_t* pOutHrtfDataBytes,
        std::uint32_t envCount,
        std::uint8_t* pEnv0,
        std::uint8_t* pEnv1,
        std::uint8_t* pEnv2,
        std::uint8_t* pEnv3) = 0; // +0x18 (@ 0x1800057c0)

    virtual HRESULT STDMETHODCALLTYPE GetEnvironmentAmplitudeDecay(
        std::uint8_t* pEnvBinary,
        std::uint32_t envBytes,
        AmplitudeDecay* pOutDecay) = 0; // +0x20 (@ 0x180005c10)
};

// HrtfDspEngine vtable @ 0x180144388 (ev_2c3daf3b):
// Note: In HrtfDspCpu_orig.dll (v2024.0.80 Flex2), SetHrtfs/SetEnvironmentModels/AcquireSourceResources
// point to stub 0x180004bf0 and RuntimeClassInitialize (0x180003d34) enforces frameSize == 1024 (0x400).
struct WSA_NOVTABLE IHrtfDsp : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE SetHrtfs(IHrtfDspDirectionalFilter* pFilter) = 0;            // +0x18 (stub @ 0x180004bf0)
    virtual HRESULT STDMETHODCALLTYPE SetEnvironmentModels(IHrtfDspFilterBank* pBank) = 0;         // +0x20 (stub @ 0x180004bf0)
    virtual HRESULT STDMETHODCALLTYPE Render(
        HrtfDspSourceParams* pSources,
        float* pStereoInterleavedOut,
        std::uint32_t numSamples,
        std::uint32_t numSources) = 0;                                                             // +0x28 (@ 0x180004030)
    virtual HRESULT STDMETHODCALLTYPE AcquireSourceResources(std::uint32_t sourceId) = 0;          // +0x30 (stub @ 0x180004bf0)
    virtual void    STDMETHODCALLTYPE ReleaseSourceResources(std::uint32_t sourceId) = 0;          // +0x38 (stub @ 0x180004c00)
    virtual HRESULT STDMETHODCALLTYPE ResetSource(std::uint32_t sourceId) = 0;                   // +0x40 (@ 0x180004310)
    virtual std::uint32_t STDMETHODCALLTYPE GetLatency() = 0;                                      // +0x48 (@ 0x180004360)
};

// HrtfDspCpuFlex2Factory vtable @ 0x1801443e8 (ev_50bb7d59)
struct WSA_NOVTABLE IHrtfDspFactory : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE CreateHrtfDsp(
        IHrtfDspDirectionalFilter* pFilter,
        IHrtfDspFilterBank* pEnvBank,
        std::uint32_t maxSources,
        IHrtfDsp** ppOutDsp) = 0; // +0x18 (@ 0x180004c10)
};

// ============================================================================
// 6. DefaultHrtfs.bin / HrirData Binary Format Schema
//    Verified in:
//      - HrtfDspCpu_orig.dll!Audio3D::CreateHrirsFromBinary @ 0x18000a260 (ev_77f6a3de)
//      - HrtfDspCpu_orig.dll!Audio3D::ExtractHrirPersParams @ 0x18000a080 (ev_e7b3bc35)
//      - scripts/parse_default_hrtfs.py (4,227,116 / 4,227,116 bytes verified)
// ============================================================================

// Primary DefaultHrtfs.bin GUID: {a00d3305-5f2b-4158-9dee-edb90d9e2208}
DEFINE_WSA_GUID(GUID_HRIR_BINARY_V1,
    0xa00d3305, 0x5f2b, 0x4158, 0x9d, 0xee, 0xed, 0xb9, 0x0d, 0x9e, 0x22, 0x08);

// Alternate HrirData container GUID accepted by CreateHrirsFromBinary @ 0x18000a260
DEFINE_WSA_GUID(GUID_HRIR_BINARY_ALT,
    0x1daa3a98, 0xd374, 0x4da3, 0xa5, 0xdd, 0x31, 0x0c, 0x4d, 0x29, 0x1d, 0x58);

#pragma pack(push, 1)
struct DefaultHrtfDirection {
    float x;
    float y;
    float z;
};

struct DefaultHrtfHeader {
    GUID          magicGuid;      // Must equal GUID_HRIR_BINARY_V1 for the raw HRIR layout
    std::uint32_t sampleRate;     // 48000 in shipped DefaultHrtfs.bin
    std::uint32_t numPoints;      // 2048 spatial grid points in DefaultHrtfs.bin
    std::uint32_t hrirLength;     // 256 taps per ear in DefaultHrtfs.bin
    std::uint32_t auxParam;       // 512 in DefaultHrtfs.bin
    float         persFloat0;     // 3.489075f in DefaultHrtfs.bin (passed as param_5 to ExtractHrirPersParams)
    float         persFloat1;     // 0.795390f in DefaultHrtfs.bin (passed as param_6 to ExtractHrirPersParams)
    float         persFloat2;     // 0.002915f in DefaultHrtfs.bin (stored at param_3[8])
};
#pragma pack(pop)

// Immediately following DefaultHrtfHeader (byte offset 44) in DefaultHrtfs.bin:
//   1. DefaultHrtfDirection directions[numPoints];              // numPoints * 12 bytes (unit vectors)
//   2. float                itdSeconds[numPoints];              // numPoints * 4 bytes ([-0.000753, +0.000754])
//   3. float                leftHrirs[numPoints * hrirLength];  // numPoints * hrirLength * 4 bytes
//   4. float                rightHrirs[numPoints * hrirLength]; // numPoints * hrirLength * 4 bytes
// Total file size = 44 + numPoints * (16 + 8 * hrirLength) = 4,227,116 bytes.

} // namespace wsa_internals
