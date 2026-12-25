#include "GpuTexture.hpp"

#include "Astc.hpp"
#include "GpuExec.hpp"
#include "GpuSurface.hpp"
#include "Log.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

static thread_local GpuTexture::Counters counters;

static constexpr float LOD_FIXED_SCALE = 256.0f;
static constexpr Types::U32 PITCH_ALIGN_BASE_SHIFT = 6u;
static constexpr Types::U32 MIN_TILED_LEVEL_WIDTH = 16u;
static constexpr Types::U32 TILED_HEIGHT_ALIGNMENT = 16u;
static constexpr Types::U32 TILED_HEIGHT_ALIGNMENT_ONE_BYTE = 32u;
static constexpr float UNORM16_MAX = 65535.0f;
static constexpr Types::U32 DEPTH_SHIFT = 17u;
static constexpr Types::U32 DEPTH_MASK = 0xFFFu;
static constexpr Types::U64 NO_MEMO_PAGE = ~0ull;

static bool ReadBuffer(GpuTexture::Bound& bound, Types::U64 iova, void* data, Types::U32 bytes)
{
    const Types::U64 page = iova & ~GpuMemory::PAGE_OFFSET_MASK;
    const Types::U64 offset = iova - page;

    if (offset + bytes > GpuMemory::PAGE_BYTES) return GpuMemory::Read(*bound.space, iova, data, bytes);

    if (page != bound.memoPage)
    {
        bound.memoHost = bound.space->page(bound.space->opaque, page, false);

        if (bound.memoHost == nullptr)
        {
            bound.memoPage = NO_MEMO_PAGE;

            return false;
        }

        bound.memoPage = page;
    }

    std::memcpy(data, bound.memoHost + offset, bytes);

    return true;
}

bool GpuTexture::DecodeDescriptor(const Types::U32* words, GpuTexture::Descriptor& descriptor)
{
    descriptor = {};

    const Types::U32 samples = (words[0] >> 20) & 3u;

    descriptor.desc.tileMode = words[0] & 3u;
    descriptor.srgb = ((words[0] >> 2) & 1u) != 0u;
    descriptor.swizzle[0] = (words[0] >> 4) & 7u;
    descriptor.swizzle[1] = (words[0] >> 7) & 7u;
    descriptor.swizzle[2] = (words[0] >> 10) & 7u;
    descriptor.swizzle[3] = (words[0] >> 13) & 7u;
    descriptor.levels = (words[0] >> 16) & 0xFu;
    descriptor.desc.samples = 1u << samples;
    descriptor.desc.format = (words[0] >> 22) & 0xFFu;
    descriptor.desc.swap = (words[0] >> 30) & 3u;
    descriptor.desc.width = words[1] & 0x7FFFu;
    descriptor.desc.height = (words[1] >> 15) & 0x7FFFu;
    descriptor.desc.pitch = (words[2] >> 7) & 0x3FFFFFu;
    descriptor.pitchAlign = words[2] & 0xFu;
    descriptor.type = (words[2] >> 29) & 7u;
    descriptor.tileAll = ((words[3] >> 27) & 1u) != 0u;
    descriptor.arrayPitch = static_cast<Types::U64>(words[3] & 0x7FFFFFu) << GpuTexture::ARRAY_PITCH_SHIFT;
    descriptor.depth = std::max((words[5] >> DEPTH_SHIFT) & DEPTH_MASK, 1u);
    descriptor.desc.ubwc = ((words[3] >> 28) & 1u) != 0u;
    descriptor.desc.address = static_cast<Types::U64>(words[4] & ~0x1Fu) | (static_cast<Types::U64>(words[5] & 0x1FFFFu) << 32);
    descriptor.desc.flagAddress = descriptor.desc.ubwc ? (static_cast<Types::U64>(words[7] & ~0x1Fu) |
                                                          (static_cast<Types::U64>(words[8] & 0x1FFFFu) << 32))
                                                       : 0ull;
    descriptor.desc.flagPitch = descriptor.desc.ubwc ? ((words[10] & 0x7Fu) << 6) : 0u;
    descriptor.flagArrayPitch = descriptor.desc.ubwc ? static_cast<Types::U64>(words[9] & 0x1FFFFu) << GpuTexture::FLAG_ARRAY_PITCH_SHIFT : 0u;
    descriptor.desc.bank = Surface::A740_BANK_CONFIG;

    if (descriptor.desc.format == Surface::FMT6_R8_G8B8_2PLANE_420_UNORM)
    {
        descriptor.chromaAddress = static_cast<Types::U64>(words[7] & ~0x1Fu) | (static_cast<Types::U64>(words[8] & 0x1FFFFu) << 32);
        descriptor.desc.flagAddress = descriptor.desc.ubwc ? descriptor.desc.address : 0ull;
        descriptor.desc.flagPitch = 0u;
        descriptor.flagArrayPitch = 0u;
    }

    if (descriptor.type == GpuTexture::TYPE_BUFFER)
    {
        descriptor.elements = words[1] & 0x3FFFFFFFu;
        descriptor.startOffset = (words[2] >> 16) & 0x3Fu;

        return descriptor.elements != 0u && descriptor.desc.address != 0ull;
    }

    return descriptor.desc.width != 0u && descriptor.desc.height != 0u && descriptor.desc.address != 0ull;
}

GpuTexture::Sampler GpuTexture::DecodeSampler(const Types::U32* words)
{
    GpuTexture::Sampler sampler = {};

    sampler.mipLinear = (words[0] & 1u) != 0u;
    sampler.magLinear = ((words[0] >> 1) & 3u) != 0u;
    sampler.minLinear = ((words[0] >> 3) & 3u) != 0u;
    sampler.maxLod = static_cast<float>((words[1] >> 8) & 0xFFFu) / LOD_FIXED_SCALE;
    sampler.minLod = static_cast<float>((words[1] >> 20) & 0xFFFu) / LOD_FIXED_SCALE;
    sampler.wrapS = (words[0] >> 5) & 7u;
    sampler.wrapT = (words[0] >> 8) & 7u;
    sampler.wrapR = (words[0] >> 11) & 7u;
    sampler.lodBias = static_cast<float>(static_cast<Types::I32>(words[0]) >> 19) / 256.0f;
    sampler.unnormalized = ((words[1] >> 5) & 1u) != 0u;

    return sampler;
}

static bool BindGmem(const GpuMemory::Space& space, Types::U32 windowOffset, GpuTexture::Bound& bound)
{
    const Surface::Desc& base = bound.descriptor.desc;
    const Types::U32 bytes = Surface::BytesPerPixel(base.format);

    if (bytes == 0u || base.pitch == 0u || base.address >= GpuTexture::GMEM_GPU_BASE + GpuExec::GMEM_BYTES) return false;

    const Types::U64 offset = base.address - GpuTexture::GMEM_GPU_BASE;
    GpuSurface::Target target = {};

    target.desc = base;
    target.desc.address = GpuExec::GMEM_IOVA + offset;
    target.desc.tileMode = Surface::TILE6_LINEAR;
    target.desc.ubwc = false;
    target.desc.width = base.pitch / bytes;
    target.desc.height = static_cast<Types::U32>(std::min<Types::U64>((GpuExec::GMEM_BYTES - offset) / base.pitch, Surface::MAX_DIMENSION));
    target.gmem = true;

    if (target.desc.width == 0u || target.desc.height == 0u || !GpuSurface::Open(target, space, bound.levels[0].view, "gmem texture")) return false;

    bound.levels[0].width = base.width;
    bound.levels[0].height = base.height;
    bound.levelCount = 1u;
    bound.gmem = true;
    bound.windowX = static_cast<Types::I32>(windowOffset & 0x3FFFu);
    bound.windowY = static_cast<Types::I32>((windowOffset >> 16) & 0x3FFFu);
    bound.view = bound.levels[0].view;
    bound.open = true;

    return true;
}

static bool BindPlanar(const GpuMemory::Space& space, GpuTexture::Bound& bound)
{
    const Surface::Desc& base = bound.descriptor.desc;
    GpuSurface::Target luma = {};
    GpuSurface::Target chroma = {};

    Surface::YuvPlanes(base.address, bound.descriptor.chromaAddress, base.width, base.height, base.pitch, base.tileMode, base.ubwc, luma.desc,
                       chroma.desc);

    if (!GpuSurface::Open(luma, space, bound.levels[0].view, "luma plane")) return false;
    if (!GpuSurface::Open(chroma, space, bound.chroma, "chroma plane")) return false;

    bound.planar = true;
    bound.compressed = false;
    bound.blockWidth = 1u;
    bound.blockHeight = 1u;
    bound.levelCount = 1u;
    bound.levels[0].width = base.width;
    bound.levels[0].height = base.height;
    bound.view = bound.levels[0].view;
    bound.open = true;

    return true;
}

bool GpuTexture::Bind(const GpuMemory::Space& space, Types::U64 descriptorIova, Types::U64 samplerIova, Types::U32 windowOffset,
                      GpuTexture::Bound& bound)
{
    Types::U32 descriptor[GpuTexture::DESCRIPTOR_DWORDS];
    Types::U32 sampler[GpuTexture::SAMPLER_DWORDS];

    bound.open = false;
    bound.descriptorIova = descriptorIova;
    bound.samplerIova = samplerIova;
    bound.memoPage = NO_MEMO_PAGE;
    bound.memoHost = nullptr;
    bound.planar = false;

    ++counters.binds;

    if (!GpuMemory::Read(space, descriptorIova, descriptor, sizeof(descriptor)) ||
        !GpuMemory::Read(space, samplerIova, sampler, sizeof(sampler)))
    {
        ++counters.refused;

        return false;
    }

    const bool decoded = GpuTexture::DecodeDescriptor(descriptor, bound.descriptor);

    bound.space = &space;
    bound.buffer = false;
    bound.layers = 1u;
    bound.volume = false;
    bound.cube = false;

    if (decoded && bound.descriptor.type == GpuTexture::TYPE_BUFFER)
    {
        if (Surface::BytesPerPixel(bound.descriptor.desc.format) == 0u)
        {
            ++counters.refused;

            return false;
        }

        bound.sampler = GpuTexture::DecodeSampler(sampler);
        bound.buffer = true;
        bound.gmem = false;
        bound.compressed = false;
        bound.blockWidth = 1u;
        bound.blockHeight = 1u;
        bound.levelCount = 1u;
        bound.levels[0].width = bound.descriptor.elements;
        bound.levels[0].height = 1u;
        bound.open = true;

        return true;
    }

    const Types::U32 type = bound.descriptor.type;

    if (!decoded || (type != GpuTexture::TYPE_2D && type != GpuTexture::TYPE_3D && type != GpuTexture::TYPE_CUBE))
    {
        ++counters.refused;

        return false;
    }

    bound.sampler = GpuTexture::DecodeSampler(sampler);
    bound.volume = type == GpuTexture::TYPE_3D;
    bound.cube = type == GpuTexture::TYPE_CUBE;
    bound.layers = bound.descriptor.arrayPitch == 0u ? 1u : (bound.cube ? bound.descriptor.depth * GpuTexture::CUBE_FACES : bound.descriptor.depth);

    if (bound.cube && bound.layers < GpuTexture::CUBE_FACES)
    {
        ++counters.refused;

        return false;
    }

    const Surface::Desc& base = bound.descriptor.desc;

    bound.gmem = false;
    bound.windowX = 0;
    bound.windowY = 0;
    bound.compressed = Astc::BlockSize(base.format, bound.blockWidth, bound.blockHeight);

    if (!bound.compressed)
    {
        bound.blockWidth = 1u;
        bound.blockHeight = 1u;
    }

    bound.levelCount = std::min(bound.descriptor.levels + 1u, GpuTexture::MAX_LEVELS);
    bound.nextBlock = 0u;

    for (GpuTexture::BlockCache& entry : bound.blocks) entry.valid = false;

    if (base.tileMode == GpuTexture::TILE6_GMEM)
    {
        bound.blockWidth = 1u;
        bound.blockHeight = 1u;
        bound.compressed = false;

        if (BindGmem(space, windowOffset, bound)) return true;

        ++counters.refused;

        return false;
    }

    if (base.format == Surface::FMT6_R8_G8B8_2PLANE_420_UNORM)
    {
        if (BindPlanar(space, bound)) return true;

        ++counters.refused;

        return false;
    }

    if (base.ubwc && bound.levelCount > 1u)
    {
        ++counters.ubwcMipsBaseOnly;
        bound.levelCount = 1u;
    }

    const Types::U32 elementFormat = bound.compressed ? Surface::FMT6_32_32_32_32_UINT : base.format;
    const Types::U32 elementBytes = Surface::BytesPerPixel(elementFormat);
    Types::U64 offset = 0ull;

    for (Types::U32 level = 0; level < bound.levelCount; ++level)
    {
        GpuTexture::Level& entry = bound.levels[level];
        const Types::U32 width = std::max(base.width >> level, 1u);
        const Types::U32 height = std::max(base.height >> level, 1u);
        const bool tiled = base.tileMode != Surface::TILE6_LINEAR && (bound.descriptor.tileAll || width >= MIN_TILED_LEVEL_WIDTH);
        const Types::U32 alignment = 1u << (bound.descriptor.pitchAlign + PITCH_ALIGN_BASE_SHIFT);
        const Types::U32 pitch = level == 0u ? base.pitch : (std::max(base.pitch >> level, 1u) + alignment - 1u) / alignment * alignment;
        const Types::U32 rows = (height + bound.blockHeight - 1u) / bound.blockHeight;
        const Types::U32 heightAlignment = !tiled ? 1u : (elementBytes == 1u ? TILED_HEIGHT_ALIGNMENT_ONE_BYTE : TILED_HEIGHT_ALIGNMENT);
        GpuSurface::Target target = {};

        target.desc = base;
        target.desc.address = base.address + offset;
        target.desc.format = elementFormat;
        target.desc.width = (width + bound.blockWidth - 1u) / bound.blockWidth;
        target.desc.height = rows;
        target.desc.pitch = pitch;
        target.desc.tileMode = tiled ? base.tileMode : Surface::TILE6_LINEAR;
        target.desc.swap = bound.compressed ? Surface::SWAP_WZYX : base.swap;
        target.gmem = false;
        entry.width = width;
        entry.height = height;

        if (!GpuSurface::Open(target, space, entry.view, "texture"))
        {
            ++counters.refused;

            return false;
        }

        offset += static_cast<Types::U64>((rows + heightAlignment - 1u) / heightAlignment * heightAlignment) * pitch;
    }

    bound.view = bound.levels[0].view;
    bound.open = true;

    return true;
}

static Types::I32 Wrap(Types::I32 coordinate, Types::I32 size, Types::U32 mode, bool& border)
{
    border = false;

    if (mode == GpuTexture::WRAP_REPEAT)
    {
        const Types::I32 wrapped = coordinate % size;

        return wrapped < 0 ? wrapped + size : wrapped;
    }

    if (mode == GpuTexture::WRAP_MIRROR_REPEAT)
    {
        const Types::I32 period = 2 * size;
        Types::I32 wrapped = coordinate % period;

        if (wrapped < 0) wrapped += period;

        return wrapped < size ? wrapped : period - 1 - wrapped;
    }

    if (mode == GpuTexture::WRAP_MIRROR_CLAMP)
    {
        const Types::I32 mirrored = coordinate < 0 ? -1 - coordinate : coordinate;

        return mirrored >= size ? size - 1 : mirrored;
    }

    if (mode == GpuTexture::WRAP_CLAMP_TO_BORDER && (coordinate < 0 || coordinate >= size))
    {
        border = true;

        return 0;
    }

    if (coordinate < 0) return 0;
    if (coordinate >= size) return size - 1;

    return coordinate;
}

static float SrgbToLinear(float value)
{
    if (value <= 0.04045f) return value / 12.92f;

    return std::pow((value + 0.055f) / 1.055f, 2.4f);
}

static bool LayerView(const GpuTexture::Bound& bound, Types::U32 level, Types::U32 layer, Surface::View& view)
{
    view = bound.levels[level].view;

    if (layer == 0u) return true;
    if (layer >= bound.layers || (view.desc.ubwc && bound.descriptor.flagArrayPitch == 0u)) return false;

    view.desc.address += static_cast<Types::U64>(layer) * bound.descriptor.arrayPitch;

    if (view.desc.ubwc) view.desc.flagAddress += static_cast<Types::U64>(layer) * bound.descriptor.flagArrayPitch;

    return true;
}

static const GpuTexture::BlockCache* DecodedBlock(GpuTexture::Bound& bound, Types::U32 level, Types::U32 layer, Types::U32 blockX,
                                                  Types::U32 blockY)
{
    for (const GpuTexture::BlockCache& entry : bound.blocks)
    {
        if (entry.valid && entry.level == level && entry.layer == layer && entry.blockX == blockX && entry.blockY == blockY) return &entry;
    }

    Types::U8 block[Astc::BLOCK_BYTES];
    Surface::View view;

    if (!LayerView(bound, level, layer, view)) return nullptr;
    if (!Types::IsOk(Surface::ReadPixels(view, blockX, blockY, 1u, 1u, block, Astc::BLOCK_BYTES))) return nullptr;

    GpuTexture::BlockCache& entry = bound.blocks[bound.nextBlock];

    bound.nextBlock = (bound.nextBlock + 1u) % GpuTexture::BLOCK_CACHE_ENTRIES;
    Astc::DecodeBlock(block, bound.blockWidth, bound.blockHeight, bound.descriptor.srgb, entry.texels);
    entry.level = level;
    entry.layer = layer;
    entry.blockX = blockX;
    entry.blockY = blockY;
    entry.valid = true;

    return &entry;
}

static bool TexelData(GpuTexture::Bound& bound, Types::U32 level, Types::U32 layer, Types::I32 x, Types::I32 y, Surface::Texel& texel)
{
    texel = {};

    if (bound.buffer)
    {
        const Types::U32 bytes = Surface::BytesPerPixel(bound.descriptor.desc.format);
        Types::U8 data[16] = {};
        const Types::U64 address =
            bound.descriptor.desc.address + (static_cast<Types::U64>(x) + bound.descriptor.startOffset) * static_cast<Types::U64>(bytes);

        if (!ReadBuffer(bound, address, data, bytes)) return false;

        Surface::UnpackColor(bound.descriptor.desc.format, bound.descriptor.desc.swap, data, texel);

        return true;
    }

    if (bound.gmem)
    {
        const Types::I32 gx = x - bound.windowX;
        const Types::I32 gy = y - bound.windowY;
        const Surface::View& view = bound.levels[0].view;

        if (gx < 0 || gy < 0 || gx >= static_cast<Types::I32>(view.desc.width) || gy >= static_cast<Types::I32>(view.desc.height)) return true;

        return Types::IsOk(Surface::FetchTexel(bound.levels[0].view, static_cast<Types::U32>(gx), static_cast<Types::U32>(gy), texel));
    }

    if (bound.compressed)
    {
        const GpuTexture::BlockCache* block =
            DecodedBlock(bound, level, layer, static_cast<Types::U32>(x) / bound.blockWidth, static_cast<Types::U32>(y) / bound.blockHeight);

        if (block == nullptr) return false;

        const Types::U32 inside = (static_cast<Types::U32>(y) % bound.blockHeight) * bound.blockWidth + static_cast<Types::U32>(x) % bound.blockWidth;

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            texel.rgba[component] = bound.descriptor.srgb ? static_cast<float>(block->texels[inside][component] >> 8) / 255.0f
                                                          : static_cast<float>(block->texels[inside][component]) / UNORM16_MAX;
            texel.raw[component] = block->texels[inside][component] >> 8;
        }

        return true;
    }

    if (bound.planar)
    {
        Surface::Texel luma;
        Surface::Texel chroma;

        if (!Types::IsOk(Surface::FetchTexel(bound.levels[0].view, static_cast<Types::U32>(x), static_cast<Types::U32>(y), luma))) return false;
        if (!Types::IsOk(Surface::FetchTexel(bound.chroma, static_cast<Types::U32>(x) / 2u, static_cast<Types::U32>(y) / 2u, chroma))) return false;

        texel.rgba[0] = luma.rgba[0];
        texel.rgba[1] = chroma.rgba[0];
        texel.rgba[2] = chroma.rgba[1];
        texel.rgba[3] = 1.0f;
        texel.raw[0] = luma.raw[0];
        texel.raw[1] = chroma.raw[0];
        texel.raw[2] = chroma.raw[1];
        texel.raw[3] = 1u;

        return true;
    }

    if (layer == 0u) return Types::IsOk(Surface::FetchTexel(bound.levels[level].view, static_cast<Types::U32>(x), static_cast<Types::U32>(y), texel));

    Surface::View view;

    if (!LayerView(bound, level, layer, view)) return false;

    return Types::IsOk(Surface::FetchTexel(view, static_cast<Types::U32>(x), static_cast<Types::U32>(y), texel));
}

static bool Texel(GpuTexture::Bound& bound, Types::U32 level, Types::U32 layer, Types::I32 x, Types::I32 y, float rgba[4])
{
    const GpuTexture::Level& entry = bound.levels[level];
    bool borderX = false;
    bool borderY = false;
    const Types::I32 wx = Wrap(x, static_cast<Types::I32>(entry.width), bound.sampler.wrapS, borderX);
    const Types::I32 wy = Wrap(y, static_cast<Types::I32>(entry.height), bound.sampler.wrapT, borderY);

    if (borderX || borderY)
    {
        for (Types::U32 component = 0; component < 4u; ++component) rgba[component] = 0.0f;

        return true;
    }

    Surface::Texel texel;

    if (!TexelData(bound, level, layer, wx, wy, texel))
    {
        ++counters.texelFailures;

        return false;
    }

    for (Types::U32 component = 0; component < 4u; ++component) rgba[component] = texel.rgba[component];

    if (bound.descriptor.srgb)
    {
        for (Types::U32 component = 0; component < 3u; ++component) rgba[component] = SrgbToLinear(rgba[component]);
    }

    return true;
}

static Types::I32 FloorToIndex(float value)
{
    if (!std::isfinite(value)) return 0;

    static constexpr double MIN_INDEX = -1073741824.0;
    static constexpr double MAX_INDEX = 1073741824.0;

    return static_cast<Types::I32>(std::clamp(std::floor(static_cast<double>(value)), MIN_INDEX, MAX_INDEX));
}

static bool FilterSlice(GpuTexture::Bound& bound, Types::U32 level, Types::U32 layer, float s, float t, bool linear, float raw[4])
{
    const GpuTexture::Level& entry = bound.levels[level];
    const float x = bound.sampler.unnormalized ? s : s * static_cast<float>(entry.width);
    const float y = bound.sampler.unnormalized ? t : t * static_cast<float>(entry.height);

    if (!linear) return Texel(bound, level, layer, FloorToIndex(x), FloorToIndex(y), raw);

    const Types::I32 ix = FloorToIndex(x - 0.5f);
    const Types::I32 iy = FloorToIndex(y - 0.5f);
    const float ax = std::isfinite(x) ? std::clamp(x - 0.5f - std::floor(x - 0.5f), 0.0f, 1.0f) : 0.0f;
    const float ay = std::isfinite(y) ? std::clamp(y - 0.5f - std::floor(y - 0.5f), 0.0f, 1.0f) : 0.0f;
    float taps[4][4];

    if (!Texel(bound, level, layer, ix, iy, taps[0]) || !Texel(bound, level, layer, ix + 1, iy, taps[1]) ||
        !Texel(bound, level, layer, ix, iy + 1, taps[2]) || !Texel(bound, level, layer, ix + 1, iy + 1, taps[3]))
    {
        return false;
    }

    for (Types::U32 component = 0; component < 4u; ++component)
    {
        const float top = taps[0][component] + (taps[1][component] - taps[0][component]) * ax;
        const float bottom = taps[2][component] + (taps[3][component] - taps[2][component]) * ax;

        raw[component] = top + (bottom - top) * ay;
    }

    return true;
}

static Types::U32 ArrayLayer(const GpuTexture::Bound& bound, float r)
{
    if (!std::isfinite(r)) return 0u;

    const float rounded = std::floor(r + 0.5f);

    return static_cast<Types::U32>(std::clamp(rounded, 0.0f, static_cast<float>(bound.layers - 1u)));
}

static void CubeFace(float x, float y, float z, Types::U32& face, float& s, float& t)
{
    const float ax = std::fabs(x);
    const float ay = std::fabs(y);
    const float az = std::fabs(z);
    float major = 1.0f;
    float sc = 0.0f;
    float tc = 0.0f;

    if (ax >= ay && ax >= az)
    {
        face = x >= 0.0f ? 0u : 1u;
        major = ax;
        sc = x >= 0.0f ? -z : z;
        tc = -y;
    }
    else if (ay >= az)
    {
        face = y >= 0.0f ? 2u : 3u;
        major = ay;
        sc = x;
        tc = y >= 0.0f ? z : -z;
    }
    else
    {
        face = z >= 0.0f ? 4u : 5u;
        major = az;
        sc = z >= 0.0f ? x : -x;
        tc = -y;
    }

    const float scale = major > 0.0f ? 0.5f / major : 0.0f;

    s = sc * scale + 0.5f;
    t = tc * scale + 0.5f;
}

static Types::U32 CubeBase(const GpuTexture::Bound& bound, float a)
{
    const Types::U32 cubes = std::max(bound.layers / GpuTexture::CUBE_FACES, 1u);

    if (!std::isfinite(a)) return 0u;

    return static_cast<Types::U32>(std::clamp(std::floor(a + 0.5f), 0.0f, static_cast<float>(cubes - 1u))) * GpuTexture::CUBE_FACES;
}

static bool FilterLevel(GpuTexture::Bound& bound, Types::U32 level, float s, float t, float r, float a, bool linear, float raw[4])
{
    if (bound.cube)
    {
        Types::U32 face = 0u;
        float fs = 0.0f;
        float ft = 0.0f;

        CubeFace(s, t, r, face, fs, ft);

        return FilterSlice(bound, level, CubeBase(bound, a) + face, fs, ft, linear, raw);
    }

    if (!bound.volume || bound.layers <= 1u) return FilterSlice(bound, level, bound.volume ? 0u : ArrayLayer(bound, r), s, t, linear, raw);

    const Types::I32 depth = static_cast<Types::I32>(bound.layers);
    const float z = bound.sampler.unnormalized ? r : r * static_cast<float>(depth);
    bool border = false;

    if (!linear)
    {
        const Types::I32 slice = Wrap(FloorToIndex(z), depth, bound.sampler.wrapR, border);

        if (border)
        {
            for (Types::U32 component = 0; component < 4u; ++component) raw[component] = 0.0f;

            return true;
        }

        return FilterSlice(bound, level, static_cast<Types::U32>(slice), s, t, false, raw);
    }

    const Types::I32 iz = FloorToIndex(z - 0.5f);
    const float az = std::isfinite(z) ? std::clamp(z - 0.5f - std::floor(z - 0.5f), 0.0f, 1.0f) : 0.0f;
    bool borderNext = false;
    const Types::I32 lower = Wrap(iz, depth, bound.sampler.wrapR, border);
    const Types::I32 upper = Wrap(iz + 1, depth, bound.sampler.wrapR, borderNext);
    float near[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
    float far[4] = { 0.0f, 0.0f, 0.0f, 0.0f };

    if (!border && !FilterSlice(bound, level, static_cast<Types::U32>(lower), s, t, true, near)) return false;
    if (!borderNext && !FilterSlice(bound, level, static_cast<Types::U32>(upper), s, t, true, far)) return false;

    for (Types::U32 component = 0; component < 4u; ++component) raw[component] = near[component] + (far[component] - near[component]) * az;

    return true;
}

static void ApplySwizzle(const GpuTexture::Bound& bound, const float raw[4], float rgba[4])
{
    for (Types::U32 component = 0; component < 4u; ++component)
    {
        const Types::U32 swizzle = bound.descriptor.swizzle[component];

        if (swizzle < 4u) rgba[component] = raw[swizzle];
        else rgba[component] = swizzle == GpuTexture::SWIZZLE_ONE ? 1.0f : 0.0f;
    }
}

bool GpuTexture::Sample(GpuTexture::Bound& bound, float s, float t, float lod, float rgba[4])
{
    return GpuTexture::Sample(bound, s, t, 0.0f, 0.0f, lod, rgba);
}

static float SaturateCoordinate(float value)
{
    if (std::isnan(value)) return 0.0f;

    return std::clamp(value, -GpuTexture::COORDINATE_LIMIT, GpuTexture::COORDINATE_LIMIT);
}

bool GpuTexture::Sample(GpuTexture::Bound& bound, float s, float t, float r, float a, float lod, float rgba[4])
{
    for (Types::U32 component = 0; component < 4u; ++component) rgba[component] = 0.0f;

    if (!bound.open) return false;

    ++counters.samples;

    s = SaturateCoordinate(s);
    t = SaturateCoordinate(t);
    r = SaturateCoordinate(r);

    const float rawBiased = !std::isnan(lod) ? lod + bound.sampler.lodBias : 0.0f;
    const float biased = std::isnan(rawBiased) ? 0.0f : rawBiased;
    const bool minifying = biased > 0.0f;
    const bool linear = minifying ? bound.sampler.minLinear : bound.sampler.magLinear;
    const float highest = std::max(0.0f, std::min(bound.sampler.maxLod, static_cast<float>(bound.levelCount - 1u)));
    const float lowest = std::max(0.0f, std::min(bound.sampler.minLod, highest));
    const float clamped = std::clamp(minifying ? biased : 0.0f, lowest, highest);
    float raw[4] = { 0.0f, 0.0f, 0.0f, 0.0f };

    if (bound.sampler.unnormalized || !minifying || bound.levelCount == 1u)
    {
        if (!FilterLevel(bound, 0u, s, t, r, a, linear, raw)) return false;
    }
    else if (!bound.sampler.mipLinear)
    {
        const Types::U32 level = std::min(static_cast<Types::U32>(std::floor(clamped + 0.5f)), bound.levelCount - 1u);

        if (!FilterLevel(bound, level, s, t, r, a, linear, raw)) return false;
    }
    else
    {
        const Types::U32 lower = std::min(static_cast<Types::U32>(std::floor(clamped)), bound.levelCount - 1u);
        const Types::U32 upper = std::min(lower + 1u, bound.levelCount - 1u);
        const float fraction = clamped - std::floor(clamped);
        float first[4];
        float second[4];

        if (!FilterLevel(bound, lower, s, t, r, a, linear, first) || !FilterLevel(bound, upper, s, t, r, a, linear, second)) return false;

        for (Types::U32 component = 0; component < 4u; ++component) raw[component] = first[component] + (second[component] - first[component]) * fraction;
    }

    ApplySwizzle(bound, raw, rgba);

    return true;
}

bool GpuTexture::Gather(GpuTexture::Bound& bound, float s, float t, float r, float a, Types::U32 component, float rgba[4])
{
    for (Types::U32 index = 0; index < 4u; ++index) rgba[index] = 0.0f;

    if (!bound.open) return false;

    ++counters.samples;

    if (component >= 4u) return true;

    s = SaturateCoordinate(s);
    t = SaturateCoordinate(t);
    r = SaturateCoordinate(r);

    Types::U32 layer = 0u;

    if (bound.cube)
    {
        float fs = 0.0f;
        float ft = 0.0f;

        CubeFace(s, t, r, layer, fs, ft);
        layer += CubeBase(bound, a);
        s = fs;
        t = ft;
    }
    else if (!bound.volume)
    {
        layer = ArrayLayer(bound, r);
    }

    const GpuTexture::Level& entry = bound.levels[0];
    const float x = bound.sampler.unnormalized ? s : s * static_cast<float>(entry.width);
    const float y = bound.sampler.unnormalized ? t : t * static_cast<float>(entry.height);
    const Types::I32 ix = FloorToIndex(x - 0.5f);
    const Types::I32 iy = FloorToIndex(y - 0.5f);
    const Types::I32 offsets[4][2] = { { 0, 1 }, { 1, 1 }, { 1, 0 }, { 0, 0 } };

    for (Types::U32 index = 0; index < 4u; ++index)
    {
        float raw[4];
        float swizzled[4];

        if (!Texel(bound, 0u, layer, ix + offsets[index][0], iy + offsets[index][1], raw)) return false;

        ApplySwizzle(bound, raw, swizzled);
        rgba[index] = swizzled[component];
    }

    return true;
}

bool GpuTexture::Fetch(GpuTexture::Bound& bound, Types::I32 x, Types::I32 y, Types::U32 level, float rgba[4], Types::U32 integers[4])
{
    return GpuTexture::Fetch(bound, x, y, 0, level, rgba, integers);
}

bool GpuTexture::Fetch(GpuTexture::Bound& bound, Types::I32 x, Types::I32 y, Types::I32 z, Types::U32 level, float rgba[4], Types::U32 integers[4])
{
    for (Types::U32 component = 0; component < 4u; ++component)
    {
        rgba[component] = 0.0f;
        integers[component] = 0u;
    }

    if (!bound.open) return false;

    ++counters.samples;

    if (level >= bound.levelCount) return true;

    const GpuTexture::Level& entry = bound.levels[level];

    if (x < 0 || y < 0 || x >= static_cast<Types::I32>(entry.width) || y >= static_cast<Types::I32>(entry.height)) return true;
    if (z < 0 || z >= static_cast<Types::I32>(bound.layers)) return true;

    Surface::Texel texel;

    if (!TexelData(bound, level, static_cast<Types::U32>(z), x, y, texel))
    {
        ++counters.texelFailures;

        return false;
    }

    if (bound.descriptor.srgb)
    {
        for (Types::U32 component = 0; component < 3u; ++component) texel.rgba[component] = SrgbToLinear(texel.rgba[component]);
    }

    ApplySwizzle(bound, texel.rgba, rgba);

    for (Types::U32 component = 0; component < 4u; ++component)
    {
        const Types::U32 swizzle = bound.descriptor.swizzle[component];

        if (swizzle < 4u) integers[component] = texel.raw[swizzle];
        else integers[component] = swizzle == GpuTexture::SWIZZLE_ONE ? 1u : 0u;
    }

    return true;
}

bool GpuTexture::FetchElements(GpuTexture::Bound& bound, Types::I64 index, Types::U32 elementBytes, Types::U32 values[4])
{
    for (Types::U32 component = 0; component < 4u; ++component) values[component] = 0u;

    if (!bound.open || !bound.buffer || elementBytes == 0u || elementBytes > 4u) return false;

    ++counters.samples;

    const Types::U64 texelBytes = Surface::BytesPerPixel(bound.descriptor.desc.format);
    const Types::U64 start = bound.descriptor.desc.address + static_cast<Types::U64>(bound.descriptor.startOffset) * texelBytes;
    const Types::I64 size = static_cast<Types::I64>(static_cast<Types::U64>(bound.descriptor.elements) * texelBytes);

    for (Types::U32 component = 0; component < 4u; ++component)
    {
        const Types::I64 offset = (index + component) * static_cast<Types::I64>(elementBytes);

        if (offset < 0 || offset + elementBytes > size) continue;

        Types::U32 value = 0u;

        if (!ReadBuffer(bound, start + static_cast<Types::U64>(offset), &value, elementBytes))
        {
            ++counters.texelFailures;

            return false;
        }

        values[component] = value;
    }

    return true;
}

const GpuTexture::Counters& GpuTexture::Totals()
{
    return counters;
}

void GpuTexture::ResetTotals()
{
    counters = {};
}
