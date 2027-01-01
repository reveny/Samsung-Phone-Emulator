#include "Surface.hpp"

#include "Log.hpp"
#include "Memory.hpp"

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static constexpr Types::U32 ERROR_CAPACITY = 320u;
static constexpr Types::U32 FLAG_CHUNK_BYTES = 4096u;
static constexpr Types::U32 MAX_PIXEL_BYTES = 16u;
static constexpr Types::U32 MACROTILE_COLUMN_BLOCKS = 4u;
static constexpr Types::U32 HALF_MANTISSA_BITS = 10u;
static constexpr Types::U32 SMALL_FLOAT_EXPONENT_BITS = 5u;

static thread_local char gLastError[ERROR_CAPACITY] = {};
static Types::U8 gFillRow[Surface::MAX_DIMENSION * MAX_PIXEL_BYTES];

static Types::Status Refuse(Types::Status status, const char* format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    std::vsnprintf(gLastError, ERROR_CAPACITY, format, arguments);
    va_end(arguments);

    LOG_ERROR(Log::Category::Device, "surface: %s", gLastError);

    return status;
}

static Types::U64 AlignUp(Types::U64 value, Types::U64 alignment)
{
    return (value + alignment - 1u) / alignment * alignment;
}

static Types::U64 DivideRoundUp(Types::U64 value, Types::U64 divisor)
{
    return (value + divisor - 1u) / divisor;
}

static Types::Status PhysicalRead(void* context, Types::U64 address, void* destination, Types::U64 length)
{
    return Memory::ReadBlock(address, destination, length);
}

static Types::Status PhysicalWrite(void* context, Types::U64 address, const void* source, Types::U64 length)
{
    return Memory::WriteBlock(address, source, length);
}

static bool WindowContains(const Surface::HostWindow* window, Types::U64 address, Types::U64 length)
{
    if (!window || !window->bytes) return false;
    if (address < window->address) return false;

    const Types::U64 offset = address - window->address;

    if (offset > window->length) return false;

    return length <= window->length - offset;
}

static Types::Status WindowRead(void* context, Types::U64 address, void* destination, Types::U64 length)
{
    const Surface::HostWindow* window = static_cast<const Surface::HostWindow*>(context);

    if (!WindowContains(window, address, length)) return Types::Status::Unmapped;

    std::memcpy(destination, window->bytes + (address - window->address), length);

    return Types::Status::Ok;
}

static Types::Status WindowWrite(void* context, Types::U64 address, const void* source, Types::U64 length)
{
    const Surface::HostWindow* window = static_cast<const Surface::HostWindow*>(context);

    if (!WindowContains(window, address, length)) return Types::Status::Unmapped;

    std::memcpy(window->bytes + (address - window->address), source, length);

    return Types::Status::Ok;
}

Surface::Access Surface::PhysicalAccess()
{
    Surface::Access access = {};
    access.read = PhysicalRead;
    access.write = PhysicalWrite;
    access.context = nullptr;

    return access;
}

Surface::Access Surface::HostWindowAccess(Surface::HostWindow* window)
{
    Surface::Access access = {};
    access.read = WindowRead;
    access.write = WindowWrite;
    access.context = window;

    return access;
}

const char* Surface::LastError()
{
    return gLastError;
}

enum class Numeric : Types::U8
{
    Unorm,
    Snorm,
    Float,
    SmallFloat,
    Uint,
    Sint
};

struct FormatInfo
{
    Types::U32 format;
    Types::U32 bytes;
    Types::U32 components;
    Types::U32 bits[4];
    Numeric numeric;
};

static constexpr FormatInfo FORMATS[] = {
    { Surface::FMT6_8_UNORM, 1u, 1u, { 8u, 0u, 0u, 0u }, Numeric::Unorm },
    { Surface::FMT6_A8_UNORM, 1u, 1u, { 8u, 0u, 0u, 0u }, Numeric::Unorm },
    { Surface::FMT6_4_4_4_4_UNORM, 2u, 4u, { 4u, 4u, 4u, 4u }, Numeric::Unorm },
    { Surface::FMT6_5_5_5_1_UNORM, 2u, 4u, { 5u, 5u, 5u, 1u }, Numeric::Unorm },
    { Surface::FMT6_5_6_5_UNORM, 2u, 3u, { 5u, 6u, 5u, 0u }, Numeric::Unorm },
    { Surface::FMT6_8_8_UNORM, 2u, 2u, { 8u, 8u, 0u, 0u }, Numeric::Unorm },
    { Surface::FMT6_NV12_Y, 1u, 1u, { 8u, 0u, 0u, 0u }, Numeric::Unorm },
    { Surface::FMT6_NV12_UV, 2u, 2u, { 8u, 8u, 0u, 0u }, Numeric::Unorm },
    { Surface::FMT6_16_UNORM, 2u, 1u, { 16u, 0u, 0u, 0u }, Numeric::Unorm },
    { Surface::FMT6_16_FLOAT, 2u, 1u, { 16u, 0u, 0u, 0u }, Numeric::Float },
    { Surface::FMT6_8_8_8_8_UNORM, 4u, 4u, { 8u, 8u, 8u, 8u }, Numeric::Unorm },
    { Surface::FMT6_8_8_8_X8_UNORM, 4u, 4u, { 8u, 8u, 8u, 8u }, Numeric::Unorm },
    { Surface::FMT6_8_8_8_8_SNORM, 4u, 4u, { 8u, 8u, 8u, 8u }, Numeric::Snorm },
    { Surface::FMT6_10_10_10_2_UNORM, 4u, 4u, { 10u, 10u, 10u, 2u }, Numeric::Unorm },
    { Surface::FMT6_10_10_10_2_UNORM_DEST, 4u, 4u, { 10u, 10u, 10u, 2u }, Numeric::Unorm },
    { Surface::FMT6_11_11_10_FLOAT, 4u, 3u, { 11u, 11u, 10u, 0u }, Numeric::SmallFloat },
    { Surface::FMT6_16_16_UNORM, 4u, 2u, { 16u, 16u, 0u, 0u }, Numeric::Unorm },
    { Surface::FMT6_16_16_FLOAT, 4u, 2u, { 16u, 16u, 0u, 0u }, Numeric::Float },
    { Surface::FMT6_32_FLOAT, 4u, 1u, { 32u, 0u, 0u, 0u }, Numeric::Float },
    { Surface::FMT6_16_16_16_16_UNORM, 8u, 4u, { 16u, 16u, 16u, 16u }, Numeric::Unorm },
    { Surface::FMT6_16_16_16_16_FLOAT, 8u, 4u, { 16u, 16u, 16u, 16u }, Numeric::Float },
    { Surface::FMT6_32_32_FLOAT, 8u, 2u, { 32u, 32u, 0u, 0u }, Numeric::Float },
    { Surface::FMT6_32_32_32_32_FLOAT, 16u, 4u, { 32u, 32u, 32u, 32u }, Numeric::Float },
    { Surface::FMT6_32_32_32_32_UINT, 16u, 4u, { 32u, 32u, 32u, 32u }, Numeric::Uint },
    { Surface::FMT6_8_UINT, 1u, 1u, { 8u, 0u, 0u, 0u }, Numeric::Uint },
    { Surface::FMT6_8_SINT, 1u, 1u, { 8u, 0u, 0u, 0u }, Numeric::Sint },
    { Surface::FMT6_8_8_UINT, 2u, 2u, { 8u, 8u, 0u, 0u }, Numeric::Uint },
    { Surface::FMT6_8_8_SINT, 2u, 2u, { 8u, 8u, 0u, 0u }, Numeric::Sint },
    { Surface::FMT6_16_UINT, 2u, 1u, { 16u, 0u, 0u, 0u }, Numeric::Uint },
    { Surface::FMT6_16_SINT, 2u, 1u, { 16u, 0u, 0u, 0u }, Numeric::Sint },
    { Surface::FMT6_8_8_8_8_UINT, 4u, 4u, { 8u, 8u, 8u, 8u }, Numeric::Uint },
    { Surface::FMT6_8_8_8_8_SINT, 4u, 4u, { 8u, 8u, 8u, 8u }, Numeric::Sint },
    { Surface::FMT6_16_16_UINT, 4u, 2u, { 16u, 16u, 0u, 0u }, Numeric::Uint },
    { Surface::FMT6_16_16_SINT, 4u, 2u, { 16u, 16u, 0u, 0u }, Numeric::Sint },
    { Surface::FMT6_32_UINT, 4u, 1u, { 32u, 0u, 0u, 0u }, Numeric::Uint },
    { Surface::FMT6_32_SINT, 4u, 1u, { 32u, 0u, 0u, 0u }, Numeric::Sint },
    { Surface::FMT6_16_16_16_16_UINT, 8u, 4u, { 16u, 16u, 16u, 16u }, Numeric::Uint },
    { Surface::FMT6_16_16_16_16_SINT, 8u, 4u, { 16u, 16u, 16u, 16u }, Numeric::Sint },
    { Surface::FMT6_32_32_UINT, 8u, 2u, { 32u, 32u, 0u, 0u }, Numeric::Uint },
    { Surface::FMT6_32_32_SINT, 8u, 2u, { 32u, 32u, 0u, 0u }, Numeric::Sint },
    { Surface::FMT6_32_32_32_UINT, 12u, 3u, { 32u, 32u, 32u, 0u }, Numeric::Uint },
    { Surface::FMT6_32_32_32_SINT, 12u, 3u, { 32u, 32u, 32u, 0u }, Numeric::Sint },
    { Surface::FMT6_32_32_32_FLOAT, 12u, 3u, { 32u, 32u, 32u, 0u }, Numeric::Float },
    { Surface::FMT6_32_32_32_32_SINT, 16u, 4u, { 32u, 32u, 32u, 32u }, Numeric::Sint },
    { Surface::FMT6_Z24_UNORM_S8_UINT, 4u, 2u, { 24u, 8u, 0u, 0u }, Numeric::Unorm },
    { Surface::FMT6_Z24_UINT_S8_UINT, 4u, 2u, { 24u, 8u, 0u, 0u }, Numeric::Uint },
};

static const FormatInfo* FindFormat(Types::U32 format)
{
    for (const FormatInfo& entry : FORMATS)
    {
        if (entry.format == format) return &entry;
    }

    return nullptr;
}

Types::U32 Surface::BytesPerPixel(Types::U32 format)
{
    const FormatInfo* info = FindFormat(format);

    return info != nullptr ? info->bytes : 0u;
}

bool Surface::IsSupportedFormat(Types::U32 format)
{
    return Surface::BytesPerPixel(format) != 0u;
}

static bool SplitsChannels(Types::U32 format)
{
    return Surface::BytesPerPixel(format) == 2u && Surface::ComponentCount(format) == 2u;
}

static void TileBlockSize(Types::U32 format, Types::U32& width, Types::U32& height)
{
    const Types::U32 bytesPerPixel = Surface::BytesPerPixel(format);

    width = 16u;
    height = 4u;

    if (SplitsChannels(format))
    {
        height = 8u;
    }
    else if (bytesPerPixel == 1u)
    {
        width = 32u;
        height = 8u;
    }
    else if (bytesPerPixel == 2u)
    {
        width = 32u;
    }
    else if (bytesPerPixel == 8u)
    {
        width = 8u;
    }
    else if (bytesPerPixel == 16u)
    {
        width = 4u;
    }
}

Types::Status Surface::MinimumTiledPitchAlignment(Types::U32 format, Types::U32& alignment)
{
    const Types::U32 bytesPerPixel = Surface::BytesPerPixel(format);

    alignment = 0u;

    if (bytesPerPixel == 0u || (bytesPerPixel & (bytesPerPixel - 1u)) != 0u)
    {
        return Refuse(Types::Status::Unsupported, "unsupported surface: format 0x%02x tile %u", format, Surface::TILE6_3);
    }

    Types::U32 blockWidth = 0u;
    Types::U32 blockHeight = 0u;

    TileBlockSize(format, blockWidth, blockHeight);
    alignment = MACROTILE_COLUMN_BLOCKS * blockWidth * bytesPerPixel;

    return Types::Status::Ok;
}

static Types::U32 UbwcBlockWidth(Types::U32 format)
{
    const Types::U32 bytesPerPixel = Surface::BytesPerPixel(format);

    if (format == Surface::FMT6_NV12_Y) return Surface::YUV_LUMA_META_BLOCK_WIDTH;
    if (format == Surface::FMT6_NV12_UV) return Surface::YUV_CHROMA_META_BLOCK_WIDTH;
    if (bytesPerPixel == 8u) return Surface::UBWC_BLOCK_WIDTH / 2u;
    if (bytesPerPixel == 16u) return Surface::UBWC_BLOCK_WIDTH / 4u;

    return Surface::UBWC_BLOCK_WIDTH;
}

static Types::U32 UbwcBlockHeight(Types::U32 format)
{
    const bool twoChannelBytes = format == Surface::FMT6_8_8_UNORM || format == Surface::FMT6_8_8_UINT || format == Surface::FMT6_8_8_SINT;

    if (format == Surface::FMT6_NV12_Y || format == Surface::FMT6_NV12_UV) return Surface::YUV_META_BLOCK_HEIGHT;

    return twoChannelBytes ? Surface::UBWC_BLOCK_HEIGHT * 2u : Surface::UBWC_BLOCK_HEIGHT;
}

static Types::U32 MinimumFlagPitch(Types::U32 width, Types::U32 format)
{
    return static_cast<Types::U32>(AlignUp(DivideRoundUp(width, UbwcBlockWidth(format)), Surface::UBWC_META_PITCH_ALIGNMENT));
}

static Types::U32 FlagRows(Types::U32 height, Types::U32 format)
{
    return static_cast<Types::U32>(AlignUp(DivideRoundUp(height, UbwcBlockHeight(format)), Surface::UBWC_META_HEIGHT_ALIGNMENT));
}

Types::Status Surface::Validate(const Surface::Desc& desc)
{
    const Types::U32 bytesPerPixel = Surface::BytesPerPixel(desc.format);

    if (bytesPerPixel == 0u || (desc.tileMode != Surface::TILE6_LINEAR && desc.tileMode != Surface::TILE6_3))
    {
        return Refuse(Types::Status::Unsupported, "unsupported surface: format 0x%02x tile %u", desc.format, desc.tileMode);
    }

    if (desc.samples != 1u)
    {
        return Refuse(Types::Status::Unsupported, "unsupported surface: format 0x%02x tile %u with %u samples", desc.format, desc.tileMode,
                      desc.samples);
    }

    if (desc.swap != Surface::SWAP_WZYX && Surface::ComponentCount(desc.format) < 3u)
    {
        return Refuse(Types::Status::Unsupported, "unsupported surface: format 0x%02x tile %u with color swap %u", desc.format, desc.tileMode,
                      desc.swap);
    }

    if (desc.width == 0u || desc.height == 0u || desc.width > Surface::MAX_DIMENSION || desc.height > Surface::MAX_DIMENSION)
    {
        return Refuse(Types::Status::InvalidArgument, "surface %ux%u is outside 1..%u", desc.width, desc.height, Surface::MAX_DIMENSION);
    }

    if (static_cast<Types::U64>(desc.pitch) < static_cast<Types::U64>(desc.width) * bytesPerPixel)
    {
        return Refuse(Types::Status::InvalidArgument, "surface pitch %u is narrower than %u pixels of %u bytes", desc.pitch, desc.width,
                      bytesPerPixel);
    }

    if (desc.ubwc && desc.tileMode != Surface::TILE6_3)
    {
        return Refuse(Types::Status::Unsupported, "unsupported surface: format 0x%02x tile %u with UBWC", desc.format, desc.tileMode);
    }

    if (desc.tileMode == Surface::TILE6_LINEAR) return Types::Status::Ok;

    Types::U32 alignment = 0u;
    Types::Status status = Surface::MinimumTiledPitchAlignment(desc.format, alignment);

    if (!Types::IsOk(status)) return status;

    if (desc.pitch % alignment != 0u)
    {
        return Refuse(Types::Status::Unsupported, "unsupported surface: format 0x%02x tile %u pitch %u is not a multiple of %u", desc.format,
                      desc.tileMode, desc.pitch, alignment);
    }

    if (desc.address % Surface::TILED_BASE_ALIGNMENT != 0u)
    {
        return Refuse(Types::Status::Unsupported, "unsupported surface: format 0x%02x tile %u base 0x%llx is not 4 KiB aligned", desc.format,
                      desc.tileMode, static_cast<unsigned long long>(desc.address));
    }

    if (desc.bank.highestBankBit < 13u || desc.bank.highestBankBit > 17u || desc.bank.swizzleLevels > 7u)
    {
        return Refuse(Types::Status::InvalidArgument, "surface bank config hbb %u swizzle 0x%x is outside the fdl6 range",
                      desc.bank.highestBankBit, desc.bank.swizzleLevels);
    }

    if (!desc.ubwc) return Types::Status::Ok;

    if ((bytesPerPixel & (bytesPerPixel - 1u)) != 0u)
    {
        return Refuse(Types::Status::Unsupported, "unsupported surface: format 0x%02x tile %u with UBWC", desc.format, desc.tileMode);
    }

    if (desc.flagAddress == 0u)
    {
        return Refuse(Types::Status::InvalidArgument, "UBWC surface at 0x%llx has no flag buffer", static_cast<unsigned long long>(desc.address));
    }

    const Types::U32 minimumFlagPitch = MinimumFlagPitch(desc.width, desc.format);

    if (desc.flagPitch < minimumFlagPitch || desc.flagPitch % Surface::UBWC_META_PITCH_ALIGNMENT != 0u)
    {
        return Refuse(Types::Status::Unsupported, "unsupported surface: UBWC flag pitch %u for width %u (fdl6 wants a multiple of %u, at least %u)",
                      desc.flagPitch, desc.width, Surface::UBWC_META_PITCH_ALIGNMENT, minimumFlagPitch);
    }

    return Types::Status::Ok;
}

Types::Status Surface::ExpectedFlagPlane(const Surface::Desc& desc, Surface::FlagPlane& plane)
{
    plane = {};

    Types::Status status = Surface::Validate(desc);

    if (!Types::IsOk(status)) return status;
    if (!desc.ubwc) return Refuse(Types::Status::InvalidArgument, "surface at 0x%llx is not UBWC", static_cast<unsigned long long>(desc.address));

    plane.address = desc.flagAddress;
    plane.pitch = desc.flagPitch;
    plane.rows = FlagRows(desc.height, desc.format);
    plane.bytes = static_cast<Types::U64>(plane.pitch) * plane.rows;
    plane.allocationBytes = AlignUp(plane.bytes, Surface::UBWC_META_PLANE_ALIGNMENT);

    return Types::Status::Ok;
}

static void YuvPlane(Types::U64 base, Types::U32 format, Types::U32 width, Types::U32 height, Types::U32 pitch, Types::U32 tileMode, bool ubwc,
                     Types::U32 metaBlockWidth, Surface::Desc& plane)
{
    plane = {};
    plane.format = format;
    plane.width = width;
    plane.height = height;
    plane.pitch = pitch;
    plane.tileMode = tileMode;
    plane.samples = 1u;
    plane.swap = Surface::SWAP_WZYX;
    plane.bank = Surface::A740_BANK_CONFIG;
    plane.ubwc = ubwc;
    plane.address = base;

    if (!ubwc) return;

    const Types::U64 rows = AlignUp(DivideRoundUp(height, Surface::YUV_META_BLOCK_HEIGHT), Surface::UBWC_META_HEIGHT_ALIGNMENT);

    plane.flagAddress = base;
    plane.flagPitch = static_cast<Types::U32>(AlignUp(DivideRoundUp(width, metaBlockWidth), Surface::UBWC_META_PITCH_ALIGNMENT));
    plane.address = base + AlignUp(plane.flagPitch * rows, Surface::UBWC_META_PLANE_ALIGNMENT);
}

void Surface::YuvPlanes(Types::U64 lumaBase, Types::U64 chromaBase, Types::U32 width, Types::U32 height, Types::U32 pitch, Types::U32 tileMode, bool ubwc,
                        Surface::Desc& luma, Surface::Desc& chroma)
{
    YuvPlane(lumaBase, Surface::FMT6_NV12_Y, width, height, pitch, tileMode, ubwc, Surface::YUV_LUMA_META_BLOCK_WIDTH, luma);
    YuvPlane(chromaBase, Surface::FMT6_NV12_UV, (width + 1u) / 2u, (height + 1u) / 2u, pitch, tileMode, ubwc, Surface::YUV_CHROMA_META_BLOCK_WIDTH,
             chroma);
}

static Types::U32 BankMask(Types::U32 bytesPerPixel, bool splitChannels, Types::U32 macrotileStride, const Surface::BankConfig& bank)
{
    const Types::U32 offset = (bytesPerPixel == 1u || splitChannels) ? 1u : 0u;
    Types::U32 mask = 0u;

    if ((bank.swizzleLevels & 0x2u) != 0u && (macrotileStride & ((1u << (bank.highestBankBit - 12u + offset)) - 1u)) == 0u) mask |= 0x1u;
    if ((bank.swizzleLevels & 0x4u) != 0u && (macrotileStride & ((1u << (bank.highestBankBit - 11u + offset)) - 1u)) == 0u) mask |= 0x2u;
    if ((bank.swizzleLevels & 0x1u) != 0u && (macrotileStride & ((1u << (bank.highestBankBit - 10u + offset)) - 1u)) == 0u) mask |= 0x4u;

    return mask;
}

static void Derive(const Surface::Desc& desc, Surface::View& view)
{
    view.bytesPerPixel = Surface::BytesPerPixel(desc.format);
    TileBlockSize(desc.format, view.blockWidth, view.blockHeight);
    view.macrotileStride = 0u;
    view.bankMask = 0u;
    view.bankShift = 0u;
    view.splitChannels = false;

    if (desc.tileMode == Surface::TILE6_LINEAR) return;

    view.splitChannels = SplitsChannels(desc.format);
    view.macrotileStride = desc.pitch / (4u * view.blockWidth * view.bytesPerPixel);
    view.bankMask = BankMask(view.bytesPerPixel, view.splitChannels, view.macrotileStride, desc.bank) << 2;
    view.bankShift = desc.bank.highestBankBit - 3u;
}

static Types::U32 PixelInBlock(Types::U32 x, Types::U32 y)
{
    return (x & 1u) | ((y & 1u) << 1) | (((x & 2u) >> 1) << 2) | (((y & 2u) >> 1) << 3) | (((x & 0x1Cu) >> 2) << 4) | (((y & 4u) >> 2) << 7);
}

static Types::U32 BlockXorX(Types::U32 blockX, Types::U32 bytesPerPixel, bool eightChannel)
{
    const Types::U32 channelBits = bytesPerPixel < 16u ? (blockX & (eightChannel ? 0x6u : 0x2u)) : 0u;

    return (((blockX & 1u) * 0x7u) ^ channelBits ^ ((blockX >> 1) << 3)) << 8;
}

static Types::U32 BlockXorY(Types::U32 blockY, Types::U32 bytesPerPixel, bool eightChannel, Types::U32 bankMask, Types::U32 bankShift)
{
    const Types::U32 channelBits = (eightChannel && bytesPerPixel < 16u) ? (blockY & 0x4u) : 0u;

    return ((((blockY & 1u) * 0x6u) ^ (((blockY >> 1) & 1u) * 0x3u) ^ channelBits) << 8) | ((blockY & bankMask) << bankShift);
}

static Types::U64 BlockOffset(const Surface::View& view, Types::U32 blockX, Types::U32 blockY)
{
    const bool eightChannel = view.desc.bank.macrotile8Channel;
    const Types::U32 xorMask = BlockXorX(blockX, view.bytesPerPixel, eightChannel) ^
                               BlockXorY(blockY, view.bytesPerPixel, eightChannel, view.bankMask, view.bankShift);
    const Types::U64 macrotileRow = static_cast<Types::U64>(blockY >> 2) * view.macrotileStride * Surface::MACROTILE_ROW_UNIT;

    return macrotileRow + xorMask;
}

static Types::U64 OffsetOf(const Surface::View& view, Types::U32 x, Types::U32 y)
{
    if (view.desc.tileMode == Surface::TILE6_LINEAR)
    {
        return static_cast<Types::U64>(y) * view.desc.pitch + static_cast<Types::U64>(x) * view.bytesPerPixel;
    }

    const Types::U32 blockX = x / view.blockWidth;
    const Types::U32 blockY = y / view.blockHeight;
    const Types::U32 inBlock = PixelInBlock(x % view.blockWidth, y % view.blockHeight);

    return BlockOffset(view, blockX, blockY) + static_cast<Types::U64>(inBlock) * view.bytesPerPixel;
}

static Types::U32 SplitByteInBlock(const Surface::View& view, Types::U32 column, Types::U32 row, Types::U32 byte)
{
    return PixelInBlock(column + byte * view.blockWidth, row);
}

static Types::U64 SplitByteOffset(const Surface::View& view, Types::U32 x, Types::U32 y, Types::U32 byte)
{
    return BlockOffset(view, x / view.blockWidth, y / view.blockHeight) + SplitByteInBlock(view, x % view.blockWidth, y % view.blockHeight, byte);
}

static Types::Status AccessPixel(const Surface::View& view, bool write, Types::U32 x, Types::U32 y, Types::U8* bytes, Types::U64& address)
{
    address = view.desc.address + OffsetOf(view, x, y);

    if (!view.splitChannels)
    {
        return write ? view.access.write(view.access.context, address, bytes, view.bytesPerPixel)
                     : view.access.read(view.access.context, address, bytes, view.bytesPerPixel);
    }

    for (Types::U32 byte = 0; byte < view.bytesPerPixel; ++byte)
    {
        address = view.desc.address + SplitByteOffset(view, x, y, byte);

        const Types::Status status = write ? view.access.write(view.access.context, address, bytes + byte, 1u)
                                           : view.access.read(view.access.context, address, bytes + byte, 1u);

        if (!Types::IsOk(status)) return status;
    }

    return Types::Status::Ok;
}

Types::Status Surface::PixelOffset(const Surface::Desc& desc, Types::U32 x, Types::U32 y, Types::U64& offset)
{
    offset = 0u;

    Types::Status status = Surface::Validate(desc);

    if (!Types::IsOk(status)) return status;

    if (x >= desc.width || y >= desc.height)
    {
        return Refuse(Types::Status::InvalidArgument, "pixel (%u,%u) is outside the %ux%u surface", x, y, desc.width, desc.height);
    }

    Surface::View view = {};
    view.desc = desc;
    Derive(desc, view);

    if (view.splitChannels)
    {
        return Refuse(Types::Status::Unsupported, "format 0x%02x tile %u stores its channels apart, so a pixel has no single offset", desc.format,
                      desc.tileMode);
    }

    offset = OffsetOf(view, x, y);

    return Types::Status::Ok;
}

static Types::Status ScanZeroFlagData(Surface::View& view)
{
    const Types::U32 blocksX = (view.desc.width + view.blockWidth - 1u) / view.blockWidth;
    const Types::U32 blocksY = (view.desc.height + view.blockHeight - 1u) / view.blockHeight;
    Types::U8 block[Surface::TILE_BLOCK_BYTES];

    for (Types::U32 blockY = 0u; blockY < blocksY; ++blockY)
    {
        for (Types::U32 blockX = 0u; blockX < blocksX; ++blockX)
        {
            const Types::U64 offset = BlockOffset(view, blockX, blockY);
            const Types::Status status = view.access.read(view.access.context, view.desc.address + offset, block, Surface::TILE_BLOCK_BYTES);

            if (!Types::IsOk(status))
            {
                return Refuse(status, "surface block at 0x%llx is unreadable (%s)", static_cast<unsigned long long>(view.desc.address + offset),
                              Types::StatusName(status));
            }

            for (Types::U32 index = 0u; index < Surface::TILE_BLOCK_BYTES; ++index)
            {
                if (block[index] == 0u) continue;

                view.flags = Surface::FlagState::ZeroFlagsOverData;
                view.nonZeroDataOffset = offset + index;

                return Types::Status::Ok;
            }
        }
    }

    view.flags = Surface::FlagState::ZeroFlagsZeroData;

    return Types::Status::Ok;
}

static Types::Status WriteUncompressedFlags(Surface::View& view);

static Types::Status ExpandClearedBlocks(Surface::View& view)
{
    const Types::U32 blocksX = (view.desc.width + view.blockWidth - 1u) / view.blockWidth;
    const Types::U32 blocksY = (view.desc.height + view.blockHeight - 1u) / view.blockHeight;
    Types::U8 block[Surface::TILE_BLOCK_BYTES] = {};

    for (Types::U32 blockY = 0u; blockY < blocksY; ++blockY)
    {
        for (Types::U32 blockX = 0u; blockX < blocksX; ++blockX)
        {
            const Types::U64 offset = BlockOffset(view, blockX, blockY);
            const Types::Status status = view.access.write(view.access.context, view.desc.address + offset, block, Surface::TILE_BLOCK_BYTES);

            if (!Types::IsOk(status))
            {
                return Refuse(status, "surface block at 0x%llx is unwritable (%s)", static_cast<unsigned long long>(view.desc.address + offset),
                              Types::StatusName(status));
            }
        }
    }

    return WriteUncompressedFlags(view);
}

static Types::Status ScanFlags(Surface::View& view)
{
    Surface::FlagPlane plane = {};
    Types::Status status = Surface::ExpectedFlagPlane(view.desc, plane);

    if (!Types::IsOk(status)) return status;

    Types::U8 chunk[FLAG_CHUNK_BYTES];
    Types::U64 done = 0u;
    Types::U8 uniform = 0u;

    while (done < plane.bytes)
    {
        const Types::U64 length = plane.bytes - done < FLAG_CHUNK_BYTES ? plane.bytes - done : FLAG_CHUNK_BYTES;

        status = view.access.read(view.access.context, plane.address + done, chunk, length);

        if (!Types::IsOk(status))
        {
            return Refuse(status, "UBWC flag buffer at 0x%llx is unreadable (%s)", static_cast<unsigned long long>(plane.address + done),
                          Types::StatusName(status));
        }

        if (done == 0u) uniform = chunk[0];

        const bool known = uniform == Surface::UBWC_FLAG_UNCOMPRESSED || uniform == Surface::UBWC_FLAG_ZERO || uniform == Surface::UBWC_FLAG_CLEARED;

        for (Types::U64 index = 0u; index < length; ++index)
        {
            if (known && chunk[index] == uniform) continue;

            view.flags = Surface::FlagState::Foreign;
            view.foreignFlagOffset = done + index;
            view.foreignFlagValue = chunk[index];

            return Types::Status::Ok;
        }

        done += length;
    }

    if (uniform == Surface::UBWC_FLAG_UNCOMPRESSED)
    {
        view.flags = Surface::FlagState::Uncompressed;

        return Types::Status::Ok;
    }

    if (uniform == Surface::UBWC_FLAG_CLEARED) return ExpandClearedBlocks(view);

    return ScanZeroFlagData(view);
}

static Types::Status WriteUncompressedFlags(Surface::View& view)
{
    Surface::FlagPlane plane = {};
    Types::Status status = Surface::ExpectedFlagPlane(view.desc, plane);

    if (!Types::IsOk(status)) return status;

    Types::U8 chunk[FLAG_CHUNK_BYTES];
    std::memset(chunk, Surface::UBWC_FLAG_UNCOMPRESSED, sizeof(chunk));

    Types::U64 done = 0u;

    while (done < plane.bytes)
    {
        const Types::U64 length = plane.bytes - done < FLAG_CHUNK_BYTES ? plane.bytes - done : FLAG_CHUNK_BYTES;

        status = view.access.write(view.access.context, plane.address + done, chunk, length);

        if (!Types::IsOk(status))
        {
            return Refuse(status, "UBWC flag buffer at 0x%llx is unwritable (%s)", static_cast<unsigned long long>(plane.address + done),
                          Types::StatusName(status));
        }

        done += length;
    }

    view.flags = Surface::FlagState::Uncompressed;

    return Types::Status::Ok;
}

Types::Status Surface::Open(const Surface::Desc& desc, const Surface::Access& access, Surface::View& view)
{
    view = {};

    Types::Status status = Surface::Validate(desc);

    if (!Types::IsOk(status)) return status;
    if (!access.read || !access.write) return Refuse(Types::Status::InvalidArgument, "surface access has no read or write function");

    view.desc = desc;
    view.access = access;
    view.flags = Surface::FlagState::NotUbwc;
    Derive(desc, view);

    if (desc.ubwc)
    {
        status = ScanFlags(view);

        if (!Types::IsOk(status)) return status;
    }

    view.open = true;

    return Types::Status::Ok;
}

Types::Status Surface::RefreshFlags(Surface::View& view)
{
    if (!view.open) return Refuse(Types::Status::InvalidArgument, "surface view is not open");
    if (!view.desc.ubwc) return Types::Status::Ok;

    return ScanFlags(view);
}

static Types::Status CheckRect(const Surface::View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height)
{
    if (!view.open) return Refuse(Types::Status::InvalidArgument, "surface view is not open");

    if (static_cast<Types::U64>(x) + width > view.desc.width || static_cast<Types::U64>(y) + height > view.desc.height)
    {
        return Refuse(Types::Status::InvalidArgument, "rectangle %ux%u at (%u,%u) is outside the %ux%u surface", width, height, x, y,
                      view.desc.width, view.desc.height);
    }

    return Types::Status::Ok;
}

static Types::Status PrepareRead(const Surface::View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height)
{
    return CheckRect(view, x, y, width, height);
}

static Types::Status PrepareWrite(Surface::View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height)
{
    Types::Status status = CheckRect(view, x, y, width, height);

    if (!Types::IsOk(status)) return status;
    if (!view.desc.ubwc) return Types::Status::Ok;

    const bool whole = x == 0u && y == 0u && width == view.desc.width && height == view.desc.height;

    if (whole || view.flags != Surface::FlagState::Uncompressed) return WriteUncompressedFlags(view);

    return Types::Status::Ok;
}

static Types::Status TransferLinear(Surface::View& view, bool write, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height,
                                   Types::U8* host, Types::U64 hostPitch)
{
    const Types::U64 rowBytes = static_cast<Types::U64>(width) * view.bytesPerPixel;

    for (Types::U32 row = 0u; row < height; ++row)
    {
        const Types::U64 address = view.desc.address + OffsetOf(view, x, y + row);
        Types::U8* line = host + static_cast<Types::U64>(row) * hostPitch;
        const Types::Status status = write ? view.access.write(view.access.context, address, line, rowBytes)
                                           : view.access.read(view.access.context, address, line, rowBytes);

        if (!Types::IsOk(status))
        {
            return Refuse(status, "surface row at 0x%llx is %s (%s)", static_cast<unsigned long long>(address),
                          write ? "unwritable" : "unreadable", Types::StatusName(status));
        }
    }

    return Types::Status::Ok;
}

static Types::Status TransferTiled(Surface::View& view, bool write, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height,
                                   Types::U8* host, Types::U64 hostPitch)
{
    const Types::U32 firstBlockX = x / view.blockWidth;
    const Types::U32 lastBlockX = (x + width - 1u) / view.blockWidth;
    const Types::U32 firstBlockY = y / view.blockHeight;
    const Types::U32 lastBlockY = (y + height - 1u) / view.blockHeight;
    const Types::U32 bytesPerPixel = view.bytesPerPixel;
    Types::U8 block[Surface::TILE_BLOCK_BYTES];

    for (Types::U32 blockY = firstBlockY; blockY <= lastBlockY; ++blockY)
    {
        const Types::U32 top = blockY * view.blockHeight;
        const Types::U32 rowStart = top > y ? top : y;
        const Types::U32 rowEnd = top + view.blockHeight < y + height ? top + view.blockHeight : y + height;

        for (Types::U32 blockX = firstBlockX; blockX <= lastBlockX; ++blockX)
        {
            const Types::U32 left = blockX * view.blockWidth;
            const Types::U32 columnStart = left > x ? left : x;
            const Types::U32 columnEnd = left + view.blockWidth < x + width ? left + view.blockWidth : x + width;
            const Types::U64 address = view.desc.address + BlockOffset(view, blockX, blockY);
            const bool covered = columnStart == left && columnEnd == left + view.blockWidth && rowStart == top &&
                                 rowEnd == top + view.blockHeight;
            const Types::U8* mapped = !write && view.access.map ? view.access.map(view.access.context, address, Surface::TILE_BLOCK_BYTES) : nullptr;
            const Types::U8* stored = mapped ? mapped : block;

            if (!mapped && (!write || !covered))
            {
                const Types::Status status = view.access.read(view.access.context, address, block, Surface::TILE_BLOCK_BYTES);

                if (!Types::IsOk(status))
                {
                    return Refuse(status, "surface block at 0x%llx is unreadable (%s)", static_cast<unsigned long long>(address),
                                  Types::StatusName(status));
                }
            }

            for (Types::U32 row = rowStart; row < rowEnd; ++row)
            {
                Types::U8* line = host + static_cast<Types::U64>(row - y) * hostPitch;

                for (Types::U32 column = columnStart; column < columnEnd; ++column)
                {
                    Types::U8* hostPixel = line + static_cast<Types::U64>(column - x) * bytesPerPixel;

                    if (view.splitChannels)
                    {
                        for (Types::U32 byte = 0; byte < bytesPerPixel; ++byte)
                        {
                            const Types::U64 index = SplitByteInBlock(view, column - left, row - top, byte);

                            if (write) block[index] = hostPixel[byte];
                            else hostPixel[byte] = stored[index];
                        }

                        continue;
                    }

                    const Types::U64 pixel = static_cast<Types::U64>(PixelInBlock(column - left, row - top)) * bytesPerPixel;

                    if (write) std::memcpy(block + pixel, hostPixel, bytesPerPixel);
                    else std::memcpy(hostPixel, stored + pixel, bytesPerPixel);
                }
            }

            if (!write) continue;

            const Types::Status status = view.access.write(view.access.context, address, block, Surface::TILE_BLOCK_BYTES);

            if (!Types::IsOk(status))
            {
                return Refuse(status, "surface block at 0x%llx is unwritable (%s)", static_cast<unsigned long long>(address),
                              Types::StatusName(status));
            }
        }
    }

    return Types::Status::Ok;
}

static Types::Status Transfer(Surface::View& view, bool write, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height,
                              Types::U8* host, Types::U64 hostPitch)
{
    if (width == 0u || height == 0u) return Types::Status::Ok;
    if (view.desc.tileMode == Surface::TILE6_LINEAR) return TransferLinear(view, write, x, y, width, height, host, hostPitch);

    return TransferTiled(view, write, x, y, width, height, host, hostPitch);
}

Types::Status Surface::BeginRead(const Surface::View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height)
{
    return PrepareRead(view, x, y, width, height);
}

Types::Status Surface::BeginWrite(Surface::View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height)
{
    return PrepareWrite(view, x, y, width, height);
}

Types::Status Surface::ReadPixels(Surface::View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height,
                                  void* destination, Types::U64 destinationPitch)
{
    Types::Status status = PrepareRead(view, x, y, width, height);

    if (!Types::IsOk(status)) return status;
    if (!destination) return Refuse(Types::Status::InvalidArgument, "surface read has no destination");

    return Transfer(view, false, x, y, width, height, static_cast<Types::U8*>(destination), destinationPitch);
}

Types::Status Surface::WritePixels(Surface::View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height,
                                   const void* source, Types::U64 sourcePitch)
{
    if (!source) return Refuse(Types::Status::InvalidArgument, "surface write has no source");

    Types::Status status = PrepareWrite(view, x, y, width, height);

    if (!Types::IsOk(status)) return status;

    return Transfer(view, true, x, y, width, height, const_cast<Types::U8*>(static_cast<const Types::U8*>(source)), sourcePitch);
}

static float Clamp01(float value)
{
    if (!(value > 0.0f)) return 0.0f;
    if (value >= 1.0f) return 1.0f;

    return value;
}

static Types::U8 EncodeUnorm8(float value)
{
    if (!(value > 0.0f)) return 0u;
    if (value >= 1.0f) return 255u;

    return static_cast<Types::U8>(std::floor(value * 255.0f + 0.5f));
}

static void DepositBits(Types::U8* bytes, Types::U32 shift, Types::U32 bits, Types::U64 value)
{
    if ((shift & 7u) == 0u && (bits & 7u) == 0u)
    {
        std::memcpy(bytes + shift / 8u, &value, bits / 8u);

        return;
    }

    for (Types::U32 bit = 0u; bit < bits; ++bit)
    {
        const Types::U32 at = shift + bit;
        const Types::U8 mask = static_cast<Types::U8>(1u << (at % 8u));

        if (((value >> bit) & 1u) != 0u)
        {
            bytes[at / 8u] |= mask;
        }
        else
        {
            bytes[at / 8u] &= static_cast<Types::U8>(~mask);
        }
    }
}

static Types::U32 RoundShift(Types::U32 value, Types::U32 shift)
{
    if (shift == 0u) return value;
    if (shift >= 32u) return 0u;

    const Types::U32 rounded = value >> shift;
    const Types::U32 remainder = value & ((1u << shift) - 1u);
    const Types::U32 half = 1u << (shift - 1u);

    return remainder > half || (remainder == half && (rounded & 1u) != 0u) ? rounded + 1u : rounded;
}

static Types::U32 EncodeSmallFloat(float value, Types::U32 mantissaBits)
{
    const Types::U32 infinity = ((1u << SMALL_FLOAT_EXPONENT_BITS) - 1u) << mantissaBits;
    const Types::I32 bias = (1 << (SMALL_FLOAT_EXPONENT_BITS - 1u)) - 1;

    if (std::isnan(value)) return infinity | (1u << (mantissaBits - 1u));
    if (!(value > 0.0f)) return 0u;

    Types::U32 word = 0u;

    std::memcpy(&word, &value, 4u);

    const Types::I32 biased = static_cast<Types::I32>((word >> 23) & 0xFFu) - 127 + bias;

    if (biased >= static_cast<Types::I32>((1u << SMALL_FLOAT_EXPONENT_BITS) - 1u)) return infinity;

    const Types::U32 mantissa = (word & 0x7FFFFFu) | 0x800000u;
    Types::U32 result = 0u;

    if (biased <= 0)
    {
        result = RoundShift(mantissa, 24u - mantissaBits - static_cast<Types::U32>(biased));
    }
    else
    {
        result = (static_cast<Types::U32>(biased) << mantissaBits) + RoundShift(mantissa & 0x7FFFFFu, 23u - mantissaBits);
    }

    return std::min(result, infinity);
}

static Types::U64 EncodeComponent(Numeric numeric, float value, Types::U32 bits)
{
    const Types::U64 range = bits >= 64u ? ~0ull : (1ull << bits) - 1ull;

    switch (numeric)
    {
        case Numeric::Unorm:
            return static_cast<Types::U64>(std::floor(static_cast<double>(Clamp01(value)) * static_cast<double>(range) + 0.5));
        case Numeric::Snorm:
        {
            const double clamped = std::isnan(value) ? 0.0 : std::clamp(static_cast<double>(value), -1.0, 1.0);
            const Types::I64 scaled = static_cast<Types::I64>(std::floor(clamped * static_cast<double>(range >> 1) + 0.5));

            return static_cast<Types::U64>(scaled) & range;
        }
        case Numeric::Float:
        {
            if (bits == 16u)
            {
                const Types::U32 sign = std::signbit(value) && !std::isnan(value) ? 0x8000u : 0u;

                return sign | EncodeSmallFloat(std::fabs(value), HALF_MANTISSA_BITS);
            }

            Types::U32 word = 0u;

            std::memcpy(&word, &value, 4u);

            return word;
        }
        case Numeric::SmallFloat:
            return EncodeSmallFloat(value, bits - SMALL_FLOAT_EXPONENT_BITS);
        case Numeric::Uint:
        case Numeric::Sint:
            return 0u;
    }

    return 0u;
}

static bool PackedSpecially(Types::U32 format)
{
    return format == Surface::FMT6_8_UNORM || format == Surface::FMT6_8_8_8_8_UNORM || format == Surface::FMT6_8_8_8_X8_UNORM ||
           format == Surface::FMT6_10_10_10_2_UNORM || format == Surface::FMT6_10_10_10_2_UNORM_DEST;
}

static void PackGeneric(const FormatInfo& info, const float rgba[4], Types::U8* bytes)
{
    Types::U32 shift = 0u;

    for (Types::U32 component = 0u; component < info.components; ++component)
    {
        const float value = info.format == Surface::FMT6_A8_UNORM ? rgba[3] : rgba[component];

        DepositBits(bytes, shift, info.bits[component], EncodeComponent(info.numeric, value, info.bits[component]));
        shift += info.bits[component];
    }
}

bool Surface::IsFloatFormat(Types::U32 format)
{
    const FormatInfo* info = FindFormat(format);

    return info != nullptr && (info->numeric == Numeric::Float || info->numeric == Numeric::SmallFloat);
}

bool Surface::IsIntegerFormat(Types::U32 format)
{
    const FormatInfo* info = FindFormat(format);

    return info != nullptr && (info->numeric == Numeric::Uint || info->numeric == Numeric::Sint);
}

bool Surface::IsSignedIntegerFormat(Types::U32 format)
{
    const FormatInfo* info = FindFormat(format);

    return info != nullptr && info->numeric == Numeric::Sint;
}

bool Surface::UniformComponentBits(Types::U32 format, Types::U32& bits)
{
    const FormatInfo* info = FindFormat(format);

    bits = 0u;

    if (info == nullptr || info->components == 0u) return false;

    for (Types::U32 component = 1u; component < info->components; ++component)
    {
        if (info->bits[component] != info->bits[0]) return false;
    }

    bits = info->bits[0];

    return true;
}

bool Surface::ComponentLayout(Types::U32 format, Types::U32 bits[4], Types::U32& numeric)
{
    static constexpr Types::U32 NUMERICS[] = { Surface::NUMERIC_UNORM, Surface::NUMERIC_SNORM, Surface::NUMERIC_FLOAT,
                                               Surface::NUMERIC_SMALL_FLOAT, Surface::NUMERIC_UINT, Surface::NUMERIC_SINT };
    const FormatInfo* info = FindFormat(format);

    if (info == nullptr) return false;

    for (Types::U32 component = 0u; component < 4u; ++component) bits[component] = info->bits[component];

    numeric = NUMERICS[static_cast<Types::U32>(info->numeric)];

    return true;
}

Types::U32 Surface::ComponentCount(Types::U32 format)
{
    const FormatInfo* info = FindFormat(format);

    return info != nullptr ? info->components : 0u;
}

void Surface::PackInteger(Types::U32 format, const Types::U32 values[4], Types::U8* bytes)
{
    const FormatInfo* info = FindFormat(format);

    if (info == nullptr) return;

    Types::U32 shift = 0u;

    for (Types::U32 component = 0u; component < info->components; ++component)
    {
        const Types::U32 bits = info->bits[component];
        Types::U64 value = values[component];

        if (bits < 32u)
        {
            const Types::U64 range = (1ull << bits) - 1ull;

            if (info->numeric == Numeric::Uint)
            {
                value = std::min<Types::U64>(value, range);
            }
            else
            {
                const Types::I64 limit = static_cast<Types::I64>(range >> 1);
                const Types::I64 clamped = std::clamp<Types::I64>(static_cast<Types::I32>(values[component]), -limit - 1, limit);

                value = static_cast<Types::U64>(clamped) & range;
            }
        }

        DepositBits(bytes, shift, bits, value);
        shift += bits;
    }
}

void Surface::PackColor(Types::U32 format, const float rgba[4], Types::U8* bytes)
{
    const FormatInfo* info = FindFormat(format);

    if (info != nullptr && !PackedSpecially(format))
    {
        PackGeneric(*info, rgba, bytes);

        return;
    }

    if (format == Surface::FMT6_8_UNORM)
    {
        bytes[0] = EncodeUnorm8(rgba[0]);
        return;
    }

    if (format == Surface::FMT6_10_10_10_2_UNORM || format == Surface::FMT6_10_10_10_2_UNORM_DEST)
    {
        const Types::U32 r = static_cast<Types::U32>(std::floor(Clamp01(rgba[0]) * 1023.0f + 0.5f));
        const Types::U32 g = static_cast<Types::U32>(std::floor(Clamp01(rgba[1]) * 1023.0f + 0.5f));
        const Types::U32 b = static_cast<Types::U32>(std::floor(Clamp01(rgba[2]) * 1023.0f + 0.5f));
        const Types::U32 a = static_cast<Types::U32>(std::floor(Clamp01(rgba[3]) * 3.0f + 0.5f));
        const Types::U32 packed = r | (g << 10) | (b << 20) | (a << 30);

        bytes[0] = static_cast<Types::U8>(packed & 0xFFu);
        bytes[1] = static_cast<Types::U8>((packed >> 8) & 0xFFu);
        bytes[2] = static_cast<Types::U8>((packed >> 16) & 0xFFu);
        bytes[3] = static_cast<Types::U8>((packed >> 24) & 0xFFu);
        return;
    }

    for (Types::U32 component = 0u; component < 4u; ++component)
    {
        bytes[component] = EncodeUnorm8(rgba[component]);
    }
}

static Types::U64 ExtractBits(const Types::U8* bytes, Types::U32 shift, Types::U32 bits)
{
    Types::U64 value = 0u;

    if ((shift & 7u) == 0u && (bits & 7u) == 0u)
    {
        std::memcpy(&value, bytes + shift / 8u, bits / 8u);

        return value;
    }

    for (Types::U32 bit = 0u; bit < bits; ++bit)
    {
        const Types::U32 at = shift + bit;

        value |= static_cast<Types::U64>((bytes[at / 8u] >> (at % 8u)) & 1u) << bit;
    }

    return value;
}

static float DecodeSmallFloat(Types::U32 value, Types::U32 mantissaBits, Types::U32 exponentBits)
{
    const Types::U32 mantissa = value & ((1u << mantissaBits) - 1u);
    const Types::U32 exponent = (value >> mantissaBits) & ((1u << exponentBits) - 1u);
    const Types::I32 bias = (1 << (exponentBits - 1u)) - 1;
    const float scale = static_cast<float>(1u << mantissaBits);

    if (exponent == 0u) return std::ldexp(static_cast<float>(mantissa) / scale, 1 - bias);
    if (exponent == (1u << exponentBits) - 1u) return mantissa == 0u ? INFINITY : NAN;

    return std::ldexp(1.0f + static_cast<float>(mantissa) / scale, static_cast<Types::I32>(exponent) - bias);
}

static Types::I64 SignExtend(Types::U64 value, Types::U32 bits)
{
    return (static_cast<Types::I64>(value) ^ (1ll << (bits - 1u))) - (1ll << (bits - 1u));
}

static float DecodeComponent(Numeric numeric, Types::U64 value, Types::U32 bits)
{
    const Types::U64 range = bits >= 64u ? ~0ull : (1ull << bits) - 1ull;

    switch (numeric)
    {
        case Numeric::Unorm:
            return static_cast<float>(static_cast<double>(value) / static_cast<double>(range));
        case Numeric::Snorm:
            return static_cast<float>(std::max(static_cast<double>(SignExtend(value, bits)) / static_cast<double>(range >> 1), -1.0));
        case Numeric::Float:
        {
            if (bits == 16u)
            {
                const float magnitude = DecodeSmallFloat(static_cast<Types::U32>(value & 0x7FFFu), HALF_MANTISSA_BITS, SMALL_FLOAT_EXPONENT_BITS);

                return (value & 0x8000u) != 0u ? -magnitude : magnitude;
            }

            float single = 0.0f;
            const Types::U32 word = static_cast<Types::U32>(value);

            std::memcpy(&single, &word, 4u);

            return single;
        }
        case Numeric::SmallFloat:
            return DecodeSmallFloat(static_cast<Types::U32>(value), bits - SMALL_FLOAT_EXPONENT_BITS, SMALL_FLOAT_EXPONENT_BITS);
        case Numeric::Uint:
            return static_cast<float>(value);
        case Numeric::Sint:
            return static_cast<float>(SignExtend(value, bits));
    }

    return 0.0f;
}

static void UnpackGeneric(const FormatInfo& info, const Types::U8* bytes, Surface::Texel& texel)
{
    const bool integer = info.numeric == Numeric::Uint || info.numeric == Numeric::Sint;
    float rgba[4] = { 0.0f, 0.0f, 0.0f, 1.0f };
    Types::U32 values[4] = { 0u, 0u, 0u, 1u };
    Types::U32 shift = 0u;

    for (Types::U32 component = 0u; component < info.components; ++component)
    {
        const Types::U64 value = ExtractBits(bytes, shift, info.bits[component]);

        rgba[component] = DecodeComponent(info.numeric, value, info.bits[component]);
        values[component] = info.numeric == Numeric::Sint ? static_cast<Types::U32>(SignExtend(value, info.bits[component]))
                                                          : static_cast<Types::U32>(value);
        shift += info.bits[component];
    }

    if (integer)
    {
        for (Types::U32 component = 0u; component < 4u; ++component)
        {
            texel.rgba[component] = rgba[component];
            texel.raw[component] = values[component];
        }

        return;
    }

    if (info.format == Surface::FMT6_A8_UNORM)
    {
        rgba[3] = rgba[0];
        rgba[0] = 0.0f;
    }

    for (Types::U32 component = 0u; component < 4u; ++component)
    {
        texel.rgba[component] = rgba[component];
        texel.raw[component] = EncodeUnorm8(rgba[component]);
    }
}

void Surface::UnpackColor(Types::U32 format, const Types::U8* bytes, Surface::Texel& texel)
{
    const FormatInfo* info = FindFormat(format);

    if (info != nullptr && !PackedSpecially(format))
    {
        UnpackGeneric(*info, bytes, texel);

        return;
    }

    if (format == Surface::FMT6_10_10_10_2_UNORM || format == Surface::FMT6_10_10_10_2_UNORM_DEST)
    {
        const Types::U32 packed = static_cast<Types::U32>(bytes[0]) | (static_cast<Types::U32>(bytes[1]) << 8) |
                                  (static_cast<Types::U32>(bytes[2]) << 16) | (static_cast<Types::U32>(bytes[3]) << 24);
        const Types::U32 channel[4] = { packed & 0x3FFu, (packed >> 10) & 0x3FFu, (packed >> 20) & 0x3FFu, (packed >> 30) & 0x3u };

        texel.rgba[0] = static_cast<float>(channel[0]) / 1023.0f;
        texel.rgba[1] = static_cast<float>(channel[1]) / 1023.0f;
        texel.rgba[2] = static_cast<float>(channel[2]) / 1023.0f;
        texel.rgba[3] = static_cast<float>(channel[3]) / 3.0f;

        for (Types::U32 component = 0u; component < 4u; ++component)
        {
            texel.raw[component] = static_cast<Types::U8>(std::floor(texel.rgba[component] * 255.0f + 0.5f));
        }

        return;
    }

    if (format == Surface::FMT6_8_UNORM)
    {
        texel.raw[0] = bytes[0];
        texel.raw[1] = 0u;
        texel.raw[2] = 0u;
        texel.raw[3] = 255u;
    }
    else
    {
        for (Types::U32 component = 0u; component < 4u; ++component)
        {
            texel.raw[component] = bytes[component];
        }
    }

    for (Types::U32 component = 0u; component < 4u; ++component)
    {
        texel.rgba[component] = static_cast<float>(texel.raw[component]) / 255.0f;
    }
}

Types::U32 Surface::SwapSource(Types::U32 swap, Types::U32 component)
{
    static const Types::U32 SOURCES[4][4] = { { 0u, 1u, 2u, 3u }, { 2u, 1u, 0u, 3u }, { 1u, 2u, 3u, 0u }, { 3u, 2u, 1u, 0u } };

    return SOURCES[swap & 3u][component & 3u];
}

void Surface::PackColor(Types::U32 format, Types::U32 swap, const float rgba[4], Types::U8* bytes)
{
    if (swap == Surface::SWAP_WZYX || Surface::ComponentCount(format) < 3u)
    {
        Surface::PackColor(format, rgba, bytes);

        return;
    }

    float stored[4];

    for (Types::U32 component = 0u; component < 4u; ++component) stored[Surface::SwapSource(swap, component)] = rgba[component];

    Surface::PackColor(format, stored, bytes);
}

void Surface::UnpackColor(Types::U32 format, Types::U32 swap, const Types::U8* bytes, Surface::Texel& texel)
{
    Surface::UnpackColor(format, bytes, texel);

    if (swap == Surface::SWAP_WZYX || Surface::ComponentCount(format) < 3u) return;

    const Surface::Texel stored = texel;

    for (Types::U32 component = 0u; component < 4u; ++component)
    {
        texel.rgba[component] = stored.rgba[Surface::SwapSource(swap, component)];
        texel.raw[component] = stored.raw[Surface::SwapSource(swap, component)];
    }
}

Types::Status Surface::FetchTexel(Surface::View& view, Types::U32 x, Types::U32 y, Surface::Texel& texel)
{
    texel = {};

    Types::Status status = PrepareRead(view, x, y, 1u, 1u);

    if (!Types::IsOk(status)) return status;

    Types::U8 bytes[MAX_PIXEL_BYTES] = {};
    Types::U64 address = 0u;

    status = AccessPixel(view, false, x, y, bytes, address);

    if (!Types::IsOk(status))
    {
        return Refuse(status, "texel at 0x%llx is unreadable (%s)", static_cast<unsigned long long>(address), Types::StatusName(status));
    }

    Surface::UnpackColor(view.desc.format, view.desc.swap, bytes, texel);

    return Types::Status::Ok;
}

Types::Status Surface::StoreRaw(Surface::View& view, Types::U32 x, Types::U32 y, const Types::U8* bytes)
{
    if (!bytes) return Refuse(Types::Status::InvalidArgument, "surface store has no source");

    Types::Status status = PrepareWrite(view, x, y, 1u, 1u);

    if (!Types::IsOk(status)) return status;

    Types::U8 pixel[MAX_PIXEL_BYTES] = {};
    Types::U64 address = 0u;

    std::memcpy(pixel, bytes, view.bytesPerPixel);
    status = AccessPixel(view, true, x, y, pixel, address);

    if (!Types::IsOk(status))
    {
        return Refuse(status, "texel at 0x%llx is unwritable (%s)", static_cast<unsigned long long>(address), Types::StatusName(status));
    }

    return Types::Status::Ok;
}

Types::Status Surface::StoreTexel(Surface::View& view, Types::U32 x, Types::U32 y, const float rgba[4])
{
    if (!view.open) return Refuse(Types::Status::InvalidArgument, "surface view is not open");

    Types::U8 bytes[MAX_PIXEL_BYTES] = {};
    Surface::PackColor(view.desc.format, view.desc.swap, rgba, bytes);

    return Surface::StoreRaw(view, x, y, bytes);
}

Types::Status Surface::Fill(Surface::View& view, Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height, const float rgba[4])
{
    if (!view.open) return Refuse(Types::Status::InvalidArgument, "surface view is not open");

    Types::U8 bytes[MAX_PIXEL_BYTES] = {};
    Surface::PackColor(view.desc.format, view.desc.swap, rgba, bytes);

    const Types::U32 bytesPerPixel = view.bytesPerPixel;
    const Types::U32 columns = width < Surface::MAX_DIMENSION ? width : Surface::MAX_DIMENSION;

    for (Types::U32 column = 0u; column < columns; ++column)
    {
        std::memcpy(gFillRow + static_cast<Types::U64>(column) * bytesPerPixel, bytes, bytesPerPixel);
    }

    return Surface::WritePixels(view, x, y, width, height, gFillRow, 0u);
}

Types::Status Surface::CopyRect(Surface::View& source, Types::U32 sourceX, Types::U32 sourceY, Surface::View& destination,
                                Types::U32 destinationX, Types::U32 destinationY, Types::U32 width, Types::U32 height)
{
    if (!source.open || !destination.open) return Refuse(Types::Status::InvalidArgument, "surface view is not open");

    if (source.desc.format != destination.desc.format)
    {
        return Refuse(Types::Status::Unsupported, "unsupported surface copy: format 0x%02x to format 0x%02x", source.desc.format,
                      destination.desc.format);
    }

    Types::Status status = PrepareRead(source, sourceX, sourceY, width, height);

    if (!Types::IsOk(status)) return status;

    status = CheckRect(destination, destinationX, destinationY, width, height);

    if (!Types::IsOk(status)) return status;
    if (width == 0u || height == 0u) return Types::Status::Ok;

    static constexpr Types::U64 MAX_COPY_STAGING_BYTES = 256ull * 1024ull * 1024ull;
    const Types::U64 rowBytes = static_cast<Types::U64>(width) * source.bytesPerPixel;
    const Types::U64 totalBytes = rowBytes * height;

    if (totalBytes > MAX_COPY_STAGING_BYTES)
    {
        return Refuse(Types::Status::OutOfMemory, "surface copy of %ux%u exceeds staging limit", width, height);
    }

    Types::U8* staging = static_cast<Types::U8*>(std::malloc(totalBytes));

    if (!staging) return Refuse(Types::Status::OutOfMemory, "surface copy of %ux%u could not allocate staging", width, height);

    status = Transfer(source, false, sourceX, sourceY, width, height, staging, rowBytes);

    if (Types::IsOk(status)) status = PrepareWrite(destination, destinationX, destinationY, width, height);
    if (Types::IsOk(status)) status = Transfer(destination, true, destinationX, destinationY, width, height, staging, rowBytes);

    std::free(staging);

    return status;
}
