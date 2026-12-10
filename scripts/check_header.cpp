#include "windows_spatial_audio_internals.h"

#include <cstddef>

using namespace wsa_internals;

static_assert(sizeof(DefaultHrtfDirection) == 12, "DefaultHrtfDirection must be 12 bytes");
static_assert(sizeof(DefaultHrtfHeader) == 44, "DefaultHrtfHeader must be 44 bytes");
static_assert(
    sizeof(DefaultHrtfHeader) + 2048u * (16u + 8u * 256u) == 4227116u,
    "DefaultHrtfs.bin total byte formula must match shipped 4,227,116-byte asset");

static_assert(sizeof(SUBTYPE_SPATIAL_WINDOWS_SONIC) == 16);
static_assert(sizeof(IID_IAsarEncoder) == 16);
static_assert(sizeof(IID_IHrtfDsp) == 16);

void touch_interfaces(
    IAsarEncoder* enc,
    IAsarEncoder2* enc2,
    IHrtfDataHelper* helper,
    IHrtfDsp* dsp,
    IHrtfDspFactory* factory) {
    (void)enc;
    (void)enc2;
    (void)helper;
    (void)dsp;
    (void)factory;
}

int main() {
    return 0;
}
