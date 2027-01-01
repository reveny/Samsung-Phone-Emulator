#pragma once

#include "Types.hpp"

namespace Surface
{
    static constexpr Types::U32 FMT6_8_UNORM = 0x03u;
    static constexpr Types::U32 FMT6_8_8_8_8_UNORM = 0x30u;
    static constexpr Types::U32 FMT6_8_8_8_X8_UNORM = 0x31u;
    static constexpr Types::U32 FMT6_10_10_10_2_UNORM = 0x36u;
    static constexpr Types::U32 FMT6_10_10_10_2_UNORM_DEST = 0x37u;
    static constexpr Types::U32 FMT6_A8_UNORM = 0x02u;
    static constexpr Types::U32 FMT6_4_4_4_4_UNORM = 0x08u;
    static constexpr Types::U32 FMT6_5_5_5_1_UNORM = 0x0Au;
    static constexpr Types::U32 FMT6_5_6_5_UNORM = 0x0Eu;
    static constexpr Types::U32 FMT6_8_8_UNORM = 0x0Fu;
    static constexpr Types::U32 FMT6_16_UNORM = 0x15u;
    static constexpr Types::U32 FMT6_16_FLOAT = 0x17u;
    static constexpr Types::U32 FMT6_8_8_8_8_SNORM = 0x32u;
    static constexpr Types::U32 FMT6_11_11_10_FLOAT = 0x42u;
    static constexpr Types::U32 FMT6_16_16_UNORM = 0x43u;
    static constexpr Types::U32 FMT6_16_16_FLOAT = 0x45u;
    static constexpr Types::U32 FMT6_32_FLOAT = 0x4Au;
    static constexpr Types::U32 FMT6_16_16_16_16_UNORM = 0x60u;
    static constexpr Types::U32 FMT6_16_16_16_16_FLOAT = 0x62u;
    static constexpr Types::U32 FMT6_32_32_FLOAT = 0x67u;
    static constexpr Types::U32 FMT6_32_32_32_32_FLOAT = 0x82u;
    static constexpr Types::U32 FMT6_32_32_32_32_UINT = 0x83u;
    static constexpr Types::U32 FMT6_8_UINT = 0x05u;
    static constexpr Types::U32 FMT6_8_SINT = 0x06u;
    static constexpr Types::U32 FMT6_8_8_UINT = 0x11u;
    static constexpr Types::U32 FMT6_8_8_SINT = 0x12u;
    static constexpr Types::U32 FMT6_16_UINT = 0x18u;
    static constexpr Types::U32 FMT6_16_SINT = 0x19u;
    static constexpr Types::U32 FMT6_8_8_8_8_UINT = 0x33u;
    static constexpr Types::U32 FMT6_8_8_8_8_SINT = 0x34u;
    static constexpr Types::U32 FMT6_16_16_UINT = 0x46u;
    static constexpr Types::U32 FMT6_16_16_SINT = 0x47u;
    static constexpr Types::U32 FMT6_32_UINT = 0x4Bu;
    static constexpr Types::U32 FMT6_32_SINT = 0x4Cu;
    static constexpr Types::U32 FMT6_16_16_16_16_UINT = 0x63u;
    static constexpr Types::U32 FMT6_16_16_16_16_SINT = 0x64u;
    static constexpr Types::U32 FMT6_32_32_UINT = 0x68u;
    static constexpr Types::U32 FMT6_32_32_SINT = 0x69u;
    static constexpr Types::U32 FMT6_32_32_32_UINT = 0x72u;
    static constexpr Types::U32 FMT6_32_32_32_SINT = 0x73u;
    static constexpr Types::U32 FMT6_32_32_32_FLOAT = 0x74u;
    static constexpr Types::U32 FMT6_32_32_32_32_SINT = 0x84u;
    static constexpr Types::U32 FMT6_R8_G8B8_2PLANE_420_UNORM = 0x8Eu;
    static constexpr Types::U32 FMT6_NV12_Y = 0x94u;
    static constexpr Types::U32 FMT6_NV12_UV = 0x95u;
    static constexpr Types::U32 FMT6_Z24_UNORM_S8_UINT = 0xA0u;
    static constexpr Types::U32 FMT6_Z24_UINT_S8_UINT = 0xEAu;

    static constexpr Types::U32 TILE6_LINEAR = 0u;
    static constexpr Types::U32 TILE6_3 = 3u;

    static constexpr Types::U32 SWAP_WZYX = 0u;
    static constexpr Types::U32 SWAP_WXYZ = 1u;

    static constexpr Types::U32 NUMERIC_UNORM = 0u;
    static constexpr Types::U32 NUMERIC_SNORM = 1u;
    static constexpr Types::U32 NUMERIC_FLOAT = 2u;
    static constexpr Types::U32 NUMERIC_SMALL_FLOAT = 3u;
    static constexpr Types::U32 NUMERIC_UINT = 4u;
    static constexpr Types::U32 NUMERIC_SINT = 5u;

    static constexpr Types::U32 MAX_DIMENSION = 16384u;

    static constexpr Types::U32 TILED_BASE_ALIGNMENT = 4096u;
    static constexpr Types::U32 TILE_BLOCK_BYTES = 256u;
    static constexpr Types::U32 MACROTILE_ROW_UNIT = 4096u;

    static constexpr Types::U32 UBWC_BLOCK_WIDTH = 16u;
    static constexpr Types::U32 UBWC_BLOCK_HEIGHT = 4u;
    static constexpr Types::U32 UBWC_META_PITCH_ALIGNMENT = 64u;
    static constexpr Types::U32 UBWC_META_HEIGHT_ALIGNMENT = 16u;
    static constexpr Types::U32 UBWC_META_PLANE_ALIGNMENT = 4096u;
    static constexpr Types::U32 YUV_LUMA_META_BLOCK_WIDTH = 32u;
    static constexpr Types::U32 YUV_CHROMA_META_BLOCK_WIDTH = 16u;
    static constexpr Types::U32 YUV_META_BLOCK_HEIGHT = 8u;

    static constexpr Types::U8 UBWC_FLAG_UNCOMPRESSED = 0x1Fu;
    static constexpr Types::U8 UBWC_FLAG_ZERO = 0x00u;
    static constexpr Types::U8 UBWC_FLAG_CLEARED = 0x04u;

    struct BankConfig
    {
        Types::U32 highestBankBit;
        Types::U32 swizzleLevels;
        bool macrotile8Channel;
    };

    static constexpr BankConfig A740_BANK_CONFIG = { 16u, 0x6u, true };

    struct Desc
    {
        Types::U64 address;
        Types::U32 format;
        Types::U32 tileMode;
        bool ubwc;
        Types::U64 flagAddress;
        Types::U32 flagPitch;
        Types::U32 pitch;
        Types::U32 width;
        Types::U32 height;
        Types::U32 samples;
        Types::U32 swap;
        BankConfig bank;
    };

    struct Access
    {
        Types::Status (*read)(void* context, Types::U64 address, void* destination, Types::U64 length) = nullptr;
        Types::Status (*write)(void* context, Types::U64 address, const void* source, Types::U64 length) = nullptr;
        void* context = nullptr;
        const Types::U8* (*map)(void* context, Types::U64 address, Types::U64 length) = nullptr;
    };

    struct HostWindow
    {
        Types::U64 address;
        Types::U8* bytes;
        Types::U64 length;
    };

    Access PhysicalAccess();
    Access HostWindowAccess(HostWindow* window);

    struct FlagPlane
    {
        Types::U64 address;
        Types::U32 pitch;
        Types::U32 rows;
        Types::U64 bytes;
        Types::U64 allocationBytes;
    };

    enum class FlagState : Types::U8
    {
        NotUbwc = 0,
        Uncompressed,
        Foreign,
        ZeroFlagsZeroData,
        ZeroFlagsOverData
    };

    struct View
    {
        Desc desc;
        Access access;
        Types::U32 bytesPerPixel;
        Types::U32 blockWidth;
        Types::U32 blockHeight;
        Types::U32 macrotileStride;
        Types::U32 bankMask;
        Types::U32 bankShift;
        bool splitChannels;
        FlagState flags;
        Types::U64 foreignFlagOffset;
        Types::U8 foreignFlagValue;
        Types::U64 nonZeroDataOffset;
        bool open;
    };

    struct Texel
    {
        float rgba[4];
        Types::U32 raw[4];
    };

    const char* LastError();

    Types::U32 BytesPerPixel(Types::U32 format);
    bool IsSupportedFormat(Types::U32 format);
    bool IsFloatFormat(Types::U32 format);
    bool IsIntegerFormat(Types::U32 format);
    bool IsSignedIntegerFormat(Types::U32 format);
    bool UniformComponentBits(Types::U32 format, Types::U32& bits);
    bool ComponentLayout(Types::U32 format, Types::U32 bits[4], Types::U32& numeric);
    Types::U32 ComponentCount(Types::U32 format);

    Types::Status Validate(const Desc& desc);
    Types::Status MinimumTiledPitchAlignment(Types::U32 format, Types::U32& alignment);
    Types::Status ExpectedFlagPlane(const Desc& desc, FlagPlane& plane);
    void YuvPlanes(Types::U64 lumaBase, Types::U64 chromaBase, Types::U32 width, Types::U32 height, Types::U32 pitch, Types::U32 tileMode, bool ubwc,
                   Desc& luma, Desc& chroma);

    Types::Status PixelOffset(const Desc& desc, Types::U32 x, Types::U32 y, Types::U64& offset);

    Types::Status Open(const Desc& desc, const Access& access, View& view);
    Types::Status RefreshFlags(View& view);
    Types::Status BeginRead(const View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height);
    Types::Status BeginWrite(View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height);

    Types::Status ReadPixels(View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height,
                             void* destination, Types::U64 destinationPitch);
    Types::Status WritePixels(View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height,
                              const void* source, Types::U64 sourcePitch);

    Types::Status FetchTexel(View& view, Types::U32 x, Types::U32 y, Texel& texel);
    Types::Status StoreTexel(View& view, Types::U32 x, Types::U32 y, const float rgba[4]);
    Types::Status StoreRaw(View& view, Types::U32 x, Types::U32 y, const Types::U8* bytes);

    Types::Status Fill(View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height, const float rgba[4]);
    Types::Status CopyRect(View& source, Types::U32 sourceX, Types::U32 sourceY, View& destination,
                           Types::U32 destinationX, Types::U32 destinationY, Types::U32 width, Types::U32 height);

    void PackColor(Types::U32 format, const float rgba[4], Types::U8* bytes);
    void UnpackColor(Types::U32 format, const Types::U8* bytes, Texel& texel);
    void PackColor(Types::U32 format, Types::U32 swap, const float rgba[4], Types::U8* bytes);
    void UnpackColor(Types::U32 format, Types::U32 swap, const Types::U8* bytes, Texel& texel);
    void PackInteger(Types::U32 format, const Types::U32 values[4], Types::U8* bytes);
    Types::U32 SwapSource(Types::U32 swap, Types::U32 component);
}
