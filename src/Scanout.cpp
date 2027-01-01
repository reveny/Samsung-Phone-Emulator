#include "Scanout.hpp"
#include "Surface.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

#include <pthread.h>

#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

static constexpr Types::U32 COMPONENT_GREEN = 0u;
static constexpr Types::U32 COMPONENT_BLUE = 1u;
static constexpr Types::U32 COMPONENT_RED = 2u;
static constexpr Types::U32 COMPONENT_ALPHA = 3u;
static constexpr Types::U32 COMPONENT_COUNT = 4u;
static constexpr Types::U32 BORDER_FIELD_MASK = 0xFFFu;
static constexpr Types::U32 BORDER_FIELD_SHIFT = 2u;
static const Scanout::Pixel UNREACHABLE = { Mdss::UNREACHABLE_FILL, Mdss::UNREACHABLE_FILL, Mdss::UNREACHABLE_FILL, 0xFFu };

static const char* const REFUSAL_NAMES[] =
{
    "none", "no-commit", "geometry", "ubwc", "tile-fetch", "yuv", "ten-bit", "wide-format", "unpack", "rotation",
    "scaling", "decimation", "solid-fill", "secure", "color-key", "pitch"
};

const char* Scanout::RefusalName(Scanout::Refusal refusal)
{
    const Types::U32 index = static_cast<Types::U32>(refusal);

    if (index >= sizeof(REFUSAL_NAMES) / sizeof(REFUSAL_NAMES[0])) return "unknown";

    return REFUSAL_NAMES[index];
}

static Types::U32 ComponentWidth(Types::U32 code, bool alpha)
{
    static const Types::U32 COLOR_WIDTHS[4] = { 4u, 5u, 6u, 8u };
    static const Types::U32 ALPHA_WIDTHS[4] = { 1u, 4u, 6u, 8u };

    return alpha ? ALPHA_WIDTHS[code & 3u] : COLOR_WIDTHS[code & 3u];
}

static Scanout::Refusal DescribeYuv(Types::U32 format, Types::U32 unpack, Scanout::PixelFormat& described)
{
    const Types::U32 planes = (format >> Scanout::FORMAT_PLANES_SHIFT) & 3u;
    const Types::U32 chroma = (format >> Scanout::FORMAT_CHROMA_SHIFT) & 3u;
    const Types::U32 first = unpack & 0xFFu;
    const Types::U32 second = (unpack >> 8) & 0xFFu;

    if (planes != Scanout::PLANES_PSEUDO_PLANAR || chroma != Scanout::CHROMA_420) return Scanout::Refusal::Yuv;
    if ((format & Scanout::FORMAT_DX) != 0u) return Scanout::Refusal::TenBit;
    if (!(first == COMPONENT_BLUE && second == COMPONENT_RED) && !(first == COMPONENT_RED && second == COMPONENT_BLUE))
        return Scanout::Refusal::Unpack;

    described.yuv = true;
    described.chromaSwapped = first == COMPONENT_RED;
    described.bytesPerPixel = 1u;
    described.componentCount = 3u;

    return Scanout::Refusal::None;
}

static Types::I32 SignExtend(Types::U32 value, Types::U32 bits)
{
    const Types::U32 mask = (1u << bits) - 1u;
    const Types::U32 sign = 1u << (bits - 1u);

    return static_cast<Types::I32>(((value & mask) ^ sign)) - static_cast<Types::I32>(sign);
}

bool Scanout::DecodeCsc(const Types::U32* words, Scanout::Csc& csc)
{
    std::memset(&csc, 0, sizeof(csc));

    if ((words[0] & Scanout::CSC_OP_ENABLE) == 0u) return false;

    for (Types::U32 index = 0; index < 9u; ++index)
    {
        const Types::U32 word = words[Scanout::CSC_MATRIX_WORD + index / 2u];

        csc.matrix[index] = SignExtend(index % 2u == 0u ? word : word >> 16, Scanout::CSC_COEFFICIENT_BITS);
    }

    for (Types::U32 channel = 0; channel < 3u; ++channel)
    {
        const Types::U32 preClamp = words[Scanout::CSC_PRE_CLAMP_WORD + channel];
        const Types::U32 postClamp = words[Scanout::CSC_POST_CLAMP_WORD + channel];

        csc.preLow[channel] = static_cast<Types::I32>((preClamp >> 16) & Scanout::CSC_DATA_MASK);
        csc.preHigh[channel] = static_cast<Types::I32>(preClamp & Scanout::CSC_DATA_MASK);
        csc.postLow[channel] = static_cast<Types::I32>((postClamp >> 16) & Scanout::CSC_DATA_MASK);
        csc.postHigh[channel] = static_cast<Types::I32>(postClamp & Scanout::CSC_DATA_MASK);
        csc.preBias[channel] = SignExtend(words[Scanout::CSC_PRE_BIAS_WORD + channel], Scanout::CSC_BIAS_BITS);
        csc.postBias[channel] = SignExtend(words[Scanout::CSC_POST_BIAS_WORD + channel], Scanout::CSC_BIAS_BITS);
    }

    return true;
}

static Types::I32 Clamp(Types::I32 value, Types::I32 low, Types::I32 high)
{
    if (value < low) return low;
    if (value > high) return high;

    return value;
}

Scanout::Pixel Scanout::ConvertYuv(const Scanout::Csc& csc, Types::U8 luma, Types::U8 blueDifference, Types::U8 redDifference)
{
    const Types::I32 inputs[3] = { luma, blueDifference, redDifference };
    Types::I32 biased[3];
    Types::U8 outputs[3];

    for (Types::U32 channel = 0; channel < 3u; ++channel)
    {
        const Types::I32 expanded = inputs[channel] << Scanout::CSC_INPUT_SHIFT;

        biased[channel] = Clamp(expanded, csc.preLow[channel], csc.preHigh[channel]) + csc.preBias[channel];
    }

    for (Types::U32 row = 0; row < 3u; ++row)
    {
        const Types::I32 sum = csc.matrix[row * 3u] * biased[0] + csc.matrix[row * 3u + 1u] * biased[1] + csc.matrix[row * 3u + 2u] * biased[2];
        const Types::I32 rounded = (sum + (1 << (Scanout::CSC_FRACTION_BITS - 1u))) >> Scanout::CSC_FRACTION_BITS;
        const Types::I32 value = Clamp(rounded + csc.postBias[row], csc.postLow[row], csc.postHigh[row]);

        outputs[row] = static_cast<Types::U8>(Clamp(value >> Scanout::CSC_INPUT_SHIFT, 0, 255));
    }

    Scanout::Pixel pixel;

    pixel.red = outputs[0];
    pixel.green = outputs[1];
    pixel.blue = outputs[2];
    pixel.alpha = 0xFFu;

    return pixel;
}

Scanout::Refusal Scanout::DescribeFormat(Types::U32 format, Types::U32 unpack, Scanout::PixelFormat& described)
{
    std::memset(&described, 0, sizeof(described));

    if ((format & Scanout::FORMAT_YUV) != 0u) return DescribeYuv(format, unpack, described);
    if (((format >> Scanout::FORMAT_CHROMA_SHIFT) & 3u) != 0u) return Scanout::Refusal::Yuv;
    if (((format >> Scanout::FORMAT_PLANES_SHIFT) & 3u) != 0u) return Scanout::Refusal::Yuv;
    if ((format & Scanout::FORMAT_DX) != 0u) return Scanout::Refusal::TenBit;
    if ((format & Scanout::FORMAT_WIDE) != 0u) return Scanout::Refusal::WideFormat;
    if ((format & Scanout::FORMAT_UNPACK_TIGHT) == 0u) return Scanout::Refusal::Unpack;
    if ((format & Scanout::FORMAT_UNPACK_ALIGN_MSB) != 0u) return Scanout::Refusal::Unpack;

    described.bytesPerPixel = ((format >> Scanout::FORMAT_BPP_SHIFT) & 3u) + 1u;
    described.componentCount = ((format >> Scanout::FORMAT_UNPACK_COUNT_SHIFT) & 3u) + 1u;
    described.alphaEnabled = (format & Scanout::FORMAT_ALPHA_ENABLE) != 0u;

    if (described.bytesPerPixel < 2u) return Scanout::Refusal::Unpack;

    Types::U32 seen = 0;
    Types::U32 totalBits = 0;

    for (Types::U32 index = 0; index < described.componentCount; ++index)
    {
        const Types::U32 component = (unpack >> (8u * index)) & 0xFFu;

        if (component >= COMPONENT_COUNT) return Scanout::Refusal::Unpack;
        if ((seen & (1u << component)) != 0u) return Scanout::Refusal::Unpack;

        const Types::U32 width = ComponentWidth(format >> (2u * component), component == COMPONENT_ALPHA);

        if (described.bytesPerPixel > 2u && width != 8u) return Scanout::Refusal::Unpack;

        seen |= 1u << component;
        described.componentOf[index] = component;
        described.widthOf[index] = width;
        totalBits += width;
    }

    if (totalBits > described.bytesPerPixel * 8u) return Scanout::Refusal::Unpack;
    if ((seen & 0x7u) != 0x7u) return Scanout::Refusal::Unpack;

    return Scanout::Refusal::None;
}

static Types::U8 Expand(Types::U32 value, Types::U32 width)
{
    if (width >= 8u) return static_cast<Types::U8>(value);
    if (width == 1u) return value != 0u ? 0xFFu : 0x00u;

    Types::U32 expanded = value << (8u - width);
    Types::U32 filled = width;

    while (filled < 8u)
    {
        expanded |= expanded >> filled;
        filled = filled * 2u;
    }

    return static_cast<Types::U8>(expanded);
}

Scanout::Pixel Scanout::DecodePixel(const Scanout::PixelFormat& described, const Types::U8* bytes)
{
    Types::U32 packed = 0;

    for (Types::U32 index = 0; index < described.bytesPerPixel; ++index)
    {
        packed |= static_cast<Types::U32>(bytes[index]) << (8u * index);
    }

    Types::U8 values[COMPONENT_COUNT] = { 0u, 0u, 0u, 0xFFu };
    Types::U32 offset = 0;

    for (Types::U32 index = 0; index < described.componentCount; ++index)
    {
        const Types::U32 width = described.widthOf[index];
        const Types::U32 mask = (1u << width) - 1u;

        values[described.componentOf[index]] = Expand((packed >> offset) & mask, width);
        offset += width;
    }

    if (!described.alphaEnabled) values[COMPONENT_ALPHA] = 0xFFu;

    Scanout::Pixel pixel;

    pixel.red = values[COMPONENT_RED];
    pixel.green = values[COMPONENT_GREEN];
    pixel.blue = values[COMPONENT_BLUE];
    pixel.alpha = values[COMPONENT_ALPHA];

    return pixel;
}

static Types::U32 Scale(Types::U32 value, Types::U32 factor)
{
    return (value * factor + 127u) / 255u;
}

static Types::U32 SelectAlpha(Types::U32 selector, Types::U32 foregroundConstant, Types::U32 backgroundConstant,
                              const Scanout::Pixel& foreground, const Scanout::Pixel& background)
{
    if (selector == Scanout::SELECT_FG_CONST) return foregroundConstant;
    if (selector == Scanout::SELECT_BG_CONST) return backgroundConstant;
    if (selector == Scanout::SELECT_FG_PIXEL) return foreground.alpha;

    return background.alpha;
}

static Types::U8 Mix(Types::U32 foreground, Types::U32 foregroundAlpha, Types::U32 background, Types::U32 backgroundAlpha)
{
    const Types::U32 value = (foreground * foregroundAlpha + background * backgroundAlpha + 127u) / 255u;

    return static_cast<Types::U8>(value > 255u ? 255u : value);
}

Scanout::Pixel Scanout::Blend(Scanout::Pixel foreground, Scanout::Pixel background, Types::U32 blendOp,
                              Types::U32 foregroundConstant, Types::U32 backgroundConstant)
{
    Types::U32 foregroundAlpha = SelectAlpha(blendOp & Scanout::BLEND_FG_SELECT_MASK, foregroundConstant, backgroundConstant,
                                             foreground, background);
    Types::U32 backgroundAlpha = SelectAlpha((blendOp >> Scanout::BLEND_BG_SELECT_SHIFT) & Scanout::BLEND_FG_SELECT_MASK,
                                             foregroundConstant, backgroundConstant, foreground, background);

    if ((blendOp & Scanout::BLEND_FG_INV_ALPHA) != 0u) foregroundAlpha = 255u - foregroundAlpha;
    if ((blendOp & Scanout::BLEND_FG_MOD_ALPHA) != 0u) foregroundAlpha = Scale(foregroundAlpha, foregroundConstant);
    if ((blendOp & Scanout::BLEND_FG_INV_MOD_ALPHA) != 0u) foregroundAlpha = 255u - foregroundAlpha;
    if ((blendOp & Scanout::BLEND_BG_INV_ALPHA) != 0u) backgroundAlpha = 255u - backgroundAlpha;
    if ((blendOp & Scanout::BLEND_BG_MOD_ALPHA) != 0u) backgroundAlpha = Scale(backgroundAlpha, backgroundConstant);
    if ((blendOp & Scanout::BLEND_BG_INV_MOD_ALPHA) != 0u) backgroundAlpha = 255u - backgroundAlpha;

    Scanout::Pixel result;

    result.red = Mix(foreground.red, foregroundAlpha, background.red, backgroundAlpha);
    result.green = Mix(foreground.green, foregroundAlpha, background.green, backgroundAlpha);
    result.blue = Mix(foreground.blue, foregroundAlpha, background.blue, backgroundAlpha);
    result.alpha = Mix(foreground.alpha, foregroundAlpha, background.alpha, backgroundAlpha);

    return result;
}

static void PlanAlpha(Scanout::AlphaSource& source, Types::U32 selector, Types::U32 flags, Types::U32 constant, Types::U32 foregroundConstant,
                      Types::U32 backgroundConstant)
{
    const bool invert = (flags & Scanout::BLEND_FG_INV_ALPHA) != 0u;
    const bool modulate = (flags & Scanout::BLEND_FG_MOD_ALPHA) != 0u;
    const bool invertModulated = (flags & Scanout::BLEND_FG_INV_MOD_ALPHA) != 0u;

    for (Types::U32 selected = 0; selected < 256u; ++selected)
    {
        Types::U32 alpha = selected;

        if (invert) alpha = 255u - alpha;
        if (modulate) alpha = Scale(alpha, constant);
        if (invertModulated) alpha = 255u - alpha;

        source.table[selected] = static_cast<Types::U8>(alpha);
    }

    source.selector = selector;
    source.value = 0u;

    if (selector == Scanout::SELECT_FG_CONST) source.value = source.table[foregroundConstant];
    if (selector == Scanout::SELECT_BG_CONST) source.value = source.table[backgroundConstant];
}

static bool ConstantAlpha(const Scanout::AlphaSource& source)
{
    return source.selector == Scanout::SELECT_FG_CONST || source.selector == Scanout::SELECT_BG_CONST;
}

void Scanout::PlanBlend(Types::U32 blendOp, Types::U32 foregroundConstant, Types::U32 backgroundConstant, bool baseStage,
                        Scanout::BlendPlan& plan)
{
    PlanAlpha(plan.foreground, blendOp & Scanout::BLEND_FG_SELECT_MASK, blendOp, foregroundConstant, foregroundConstant, backgroundConstant);
    PlanAlpha(plan.background, (blendOp >> Scanout::BLEND_BG_SELECT_SHIFT) & Scanout::BLEND_FG_SELECT_MASK,
              blendOp >> Scanout::BLEND_BG_SELECT_SHIFT, backgroundConstant, foregroundConstant, backgroundConstant);

    plan.store = baseStage;
    plan.opaque = baseStage || (ConstantAlpha(plan.foreground) && plan.foreground.value == 255u && ConstantAlpha(plan.background) &&
                                plan.background.value == 0u);
}

static Types::U8 SourceAlpha(const Scanout::AlphaSource& source, Types::U8 foreground, Types::U8 background)
{
    if (source.selector == Scanout::SELECT_FG_PIXEL) return source.table[foreground];
    if (source.selector == Scanout::SELECT_BG_PIXEL) return source.table[background];

    return source.value;
}

static Types::U8 MixExact(Types::U32 foreground, Types::U32 foregroundAlpha, Types::U32 background, Types::U32 backgroundAlpha)
{
    const Types::U32 value = (foreground * foregroundAlpha + background * backgroundAlpha + 127u) / 255u;

    return static_cast<Types::U8>(value > 255u ? 255u : value);
}

#if defined(__ARM_NEON)
static uint8x8_t MixLanes(uint8x8_t foreground, uint8x8_t foregroundAlpha, uint8x8_t background, uint8x8_t backgroundAlpha)
{
    const uint16x8_t front = vmull_u8(foreground, foregroundAlpha);
    const uint16x8_t back = vmull_u8(background, backgroundAlpha);
    const uint32x4_t round = vdupq_n_u32(127u);
    const uint32x4_t one = vdupq_n_u32(1u);
    uint32x4_t low = vaddq_u32(vaddl_u16(vget_low_u16(front), vget_low_u16(back)), round);
    uint32x4_t high = vaddq_u32(vaddl_u16(vget_high_u16(front), vget_high_u16(back)), round);

    low = vaddq_u32(vaddq_u32(low, vshrq_n_u32(low, 8)), one);
    high = vaddq_u32(vaddq_u32(high, vshrq_n_u32(high, 8)), one);
    low = vshrq_n_u32(vaddq_u32(low, vshrq_n_u32(low, 16)), 8);
    high = vshrq_n_u32(vaddq_u32(high, vshrq_n_u32(high, 16)), 8);

    return vqmovn_u16(vcombine_u16(vmovn_u32(low), vmovn_u32(high)));
}
#endif

void Scanout::BlendRow(Types::U8* target, const Types::U8* source, Types::U32 count, const Scanout::BlendPlan& plan)
{
    if (plan.store || plan.opaque)
    {
        std::memcpy(target, source, static_cast<std::size_t>(count) * 4u);

        return;
    }

    Types::U32 index = 0;

#if defined(__ARM_NEON)
    Types::U8 foregroundAlphas[Scanout::BLEND_LANES];
    Types::U8 backgroundAlphas[Scanout::BLEND_LANES];

    for (; index + Scanout::BLEND_LANES <= count; index += Scanout::BLEND_LANES)
    {
        const uint8x8x4_t front = vld4_u8(source + index * 4u);
        const uint8x8x4_t back = vld4_u8(target + index * 4u);

        for (Types::U32 lane = 0; lane < Scanout::BLEND_LANES; ++lane)
        {
            const Types::U8 foregroundPixel = source[(index + lane) * 4u + 3u];
            const Types::U8 backgroundPixel = target[(index + lane) * 4u + 3u];

            foregroundAlphas[lane] = SourceAlpha(plan.foreground, foregroundPixel, backgroundPixel);
            backgroundAlphas[lane] = SourceAlpha(plan.background, foregroundPixel, backgroundPixel);
        }

        const uint8x8_t foregroundAlpha = vld1_u8(foregroundAlphas);
        const uint8x8_t backgroundAlpha = vld1_u8(backgroundAlphas);
        uint8x8x4_t mixed;

        for (Types::U32 channel = 0; channel < 4u; ++channel)
            mixed.val[channel] = MixLanes(front.val[channel], foregroundAlpha, back.val[channel], backgroundAlpha);

        vst4_u8(target + index * 4u, mixed);
    }
#endif

    for (; index < count; ++index)
    {
        const Types::U8* front = source + index * 4u;
        Types::U8* back = target + index * 4u;
        const Types::U32 foregroundAlpha = SourceAlpha(plan.foreground, front[3], back[3]);
        const Types::U32 backgroundAlpha = SourceAlpha(plan.background, front[3], back[3]);

        for (Types::U32 channel = 0; channel < 4u; ++channel)
            back[channel] = MixExact(front[channel], foregroundAlpha, back[channel], backgroundAlpha);
    }
}

static Scanout::Refusal CheckYuvLayer(const Mdss::Layer& layer, bool ubwc)
{
    Scanout::Csc csc;
    const Types::U64 lumaEnd = static_cast<Types::U64>(layer.srcX) + layer.srcWidth;
    const Types::U64 chromaEnd = (lumaEnd + 1u) / 2u * 2u;

    if (!Scanout::DecodeCsc(layer.csc, csc)) return Scanout::Refusal::Yuv;
    if (!layer.chromaAddress) return Scanout::Refusal::Yuv;
    if (ubwc && (!layer.metaAddress || !layer.metaPitch || !layer.chromaMetaAddress || !layer.chromaMetaPitch)) return Scanout::Refusal::Ubwc;
    if (lumaEnd > Scanout::MAX_ROW_BYTES) return Scanout::Refusal::Geometry;
    if (layer.colorPitch == 0u || lumaEnd > layer.colorPitch) return Scanout::Refusal::Pitch;
    if (layer.chromaPitch == 0u || chromaEnd > layer.chromaPitch) return Scanout::Refusal::Pitch;

    return Scanout::Refusal::None;
}

Scanout::Refusal Scanout::CheckLayer(const Mdss::Layer& layer)
{
    const Types::U32 transparency = Scanout::BLEND_FG_TRANSP_EN | Scanout::BLEND_BG_TRANSP_EN;

    if (layer.stage > Mdss::BASE_STAGE && (layer.blendOp & transparency) != 0u) return Scanout::Refusal::ColorKey;
    if (layer.kind == Mdss::LayerKind::ColorFill) return Scanout::Refusal::None;

    const Types::U32 fetch = layer.format >> Scanout::FORMAT_FETCH_SHIFT;

    const bool ubwc = fetch == Scanout::FETCH_UBWC;
    if (!ubwc && (layer.opMode & Scanout::OP_MODE_BWC_ENABLE) != 0u) return Scanout::Refusal::Ubwc;
    if (!ubwc && fetch != Scanout::FETCH_LINEAR) return Scanout::Refusal::TileFetch;
    if ((layer.format & Scanout::FORMAT_SOLID_FILL) != 0u) return Scanout::Refusal::SolidFill;
    if (layer.secureStatus != 0u) return Scanout::Refusal::Secure;
    if (layer.decimation != 0u) return Scanout::Refusal::Decimation;
    if (layer.srcWidth == 0u || layer.srcHeight == 0u || layer.outWidth == 0u || layer.outHeight == 0u) return Scanout::Refusal::Geometry;
    if (static_cast<Types::U64>(layer.srcWidth) * layer.srcHeight > Scanout::MAX_TRANSFORM_PIXELS) return Scanout::Refusal::Geometry;

    Scanout::PixelFormat described;
    const Scanout::Refusal formatRefusal = Scanout::DescribeFormat(layer.format, layer.unpack, described);

    if (formatRefusal != Scanout::Refusal::None) return formatRefusal;
    if (described.yuv) return CheckYuvLayer(layer, ubwc);
    if (ubwc && (described.bytesPerPixel != 4u || !layer.metaAddress || !layer.metaPitch))
        return Scanout::Refusal::Ubwc;

    const Types::U64 rowBytes = static_cast<Types::U64>(layer.srcWidth) * described.bytesPerPixel;
    const Types::U64 rowEnd = static_cast<Types::U64>(layer.srcX + layer.srcWidth) * described.bytesPerPixel;

    if (rowBytes > Scanout::MAX_ROW_BYTES) return Scanout::Refusal::Geometry;
    if (layer.colorPitch == 0u || rowEnd > layer.colorPitch) return Scanout::Refusal::Pitch;

    return Scanout::Refusal::None;
}

Types::U64 Scanout::FrameBytes(const Mdss::Composition& composition)
{
    return static_cast<Types::U64>(composition.width) * composition.height * 4ull;
}

static void StorePixel(Types::U8* rgba, const Scanout::Pixel& pixel)
{
    rgba[0] = pixel.red;
    rgba[1] = pixel.green;
    rgba[2] = pixel.blue;
    rgba[3] = pixel.alpha;
}

static Scanout::Pixel BorderPixel(const Mdss::Mixer& mixer)
{
    Scanout::Pixel pixel;

    pixel.green = static_cast<Types::U8>((mixer.borderColor0 & BORDER_FIELD_MASK) >> BORDER_FIELD_SHIFT);
    pixel.blue = static_cast<Types::U8>(((mixer.borderColor0 >> 16) & BORDER_FIELD_MASK) >> BORDER_FIELD_SHIFT);
    pixel.red = static_cast<Types::U8>((mixer.borderColor1 & BORDER_FIELD_MASK) >> BORDER_FIELD_SHIFT);
    pixel.alpha = 0xFFu;

    return pixel;
}

static Scanout::Pixel FillPixel(const Mdss::Layer& layer)
{
    Scanout::Pixel pixel;

    pixel.green = static_cast<Types::U8>((layer.fillColor0 & BORDER_FIELD_MASK) >> BORDER_FIELD_SHIFT);
    pixel.blue = static_cast<Types::U8>(((layer.fillColor0 >> 16) & BORDER_FIELD_MASK) >> BORDER_FIELD_SHIFT);
    pixel.red = static_cast<Types::U8>((layer.fillColor1 & BORDER_FIELD_MASK) >> BORDER_FIELD_SHIFT);
    pixel.alpha = static_cast<Types::U8>(((layer.fillColor1 >> 16) & BORDER_FIELD_MASK) >> 4u);

    return pixel;
}

struct Clip
{
    Types::U32 outputOrigin;
    Types::U32 left;
    Types::U32 top;
    Types::U32 right;
    Types::U32 bottom;
};

static bool ClipLayer(const Mdss::Layer& layer, const Mdss::Mixer& mixer, Clip& clip)
{
    const Types::U64 right = static_cast<Types::U64>(layer.outX) + layer.outWidth;
    const Types::U64 bottom = static_cast<Types::U64>(layer.outY) + layer.outHeight;

    // Source-split SSPPs use display coordinates on the right mixer too;
    // mixer color fills remain local to their owning mixer.
    const bool sourceSplit = layer.kind == Mdss::LayerKind::Pipe &&
                             (mixer.opMode & Mdss::LM_OP_MODE_RIGHT_MIXER) != 0u;
    const auto start = sourceSplit ? mixer.originX : 0u;
    const Types::U64 end = static_cast<Types::U64>(start) + mixer.width;
    clip.outputOrigin = sourceSplit ? 0u : mixer.originX;
    clip.left = layer.outX < start ? start : layer.outX;
    clip.top = layer.outY;
    clip.right = static_cast<Types::U32>(right > end ? end : right);
    clip.bottom = static_cast<Types::U32>(bottom > mixer.height ? mixer.height : bottom);

    return clip.left < clip.right && clip.top < clip.bottom;
}

static void PaintRefusal(Types::U8* rgba, Types::U32 frameWidth, const Clip& clip, Types::U32 rowStart, Types::U32 rowEnd)
{
    static const Scanout::Pixel STRIPE = { 0xFFu, 0x00u, 0xFFu, 0xFFu };
    static const Scanout::Pixel GAP = { 0x00u, 0x00u, 0x00u, 0xFFu };

    for (Types::U32 y = rowStart; y < rowEnd; ++y)
    {
        for (Types::U32 x = clip.left; x < clip.right; ++x)
        {
            const bool stripe = ((x + y) / (Scanout::REFUSAL_STRIPE_PERIOD / 2u)) % 2u == 0u;
            Types::U8* target = rgba + (static_cast<Types::U64>(y) * frameWidth + clip.outputOrigin + x) * 4ull;

            StorePixel(target, stripe ? STRIPE : GAP);
        }
    }
}

static void ComposeFill(Types::U8* rgba, Types::U32 frameWidth, const Mdss::Layer& layer, const Clip& clip, const Scanout::BlendPlan& blend,
                        Types::U32 rowStart, Types::U32 rowEnd, Types::U8* scratch, Scanout::LayerReport& layerReport)
{
    const Scanout::Pixel fill = FillPixel(layer);
    const Types::U32 count = clip.right - clip.left;

    for (Types::U32 x = 0; x < count; ++x) StorePixel(scratch + static_cast<Types::U64>(x) * 4ull, fill);

    for (Types::U32 y = rowStart; y < rowEnd; ++y)
    {
        Scanout::BlendRow(rgba + (static_cast<Types::U64>(y) * frameWidth + clip.outputOrigin + clip.left) * 4ull, scratch, count, blend);
        layerReport.pixelsWritten += count;
    }
}

struct FetchContext
{
    Scanout::LayerReport* report;
    Mdss::ScanoutPageCache* cache;
};

struct LayerPlan
{
    Clip clip;
    Scanout::PixelFormat described;
    Types::U32 byteOf[COMPONENT_COUNT];
    bool visible;
    bool refused;
    bool ubwc;
    bool byteAligned;
    bool transformed;
    bool covered;
    Scanout::BlendPlan blend;
    Surface::View view;
    std::vector<Scanout::Pixel> source;
};

struct Band
{
    Types::U32 top;
    Types::U32 bottom;
    Types::U8* rows;
    Types::U8* reachable;
    Types::U8* line;
    Mdss::ScanoutPageCache cache;
    Scanout::LayerReport reports[Mdss::MAX_LAYERS];
    bool fetched[Mdss::MAX_LAYERS];
    bool failed[Mdss::MAX_LAYERS];
};

static Types::Status SurfaceRead(void* context, Types::U64 address, void* destination, Types::U64 length)
{
    auto& fetch = *static_cast<FetchContext*>(context);
    Smmu::Mapping mapping;
    Types::GuestPhys physical;
    const auto faults = fetch.cache ?
        Mdss::FetchScanoutCached(*fetch.cache, address, static_cast<Types::U8*>(destination), length, nullptr, mapping, physical) :
        Mdss::FetchScanout(address, static_cast<Types::U8*>(destination), length, nullptr, mapping, physical);
    fetch.report->mapping = mapping;
    fetch.report->physical = physical;
    fetch.report->unreachableChunks += faults;
    return faults ? Types::Status::Unmapped : Types::Status::Ok;
}

static const Types::U8* SurfaceMap(void* context, Types::U64 address, Types::U64 length)
{
    auto& fetch = *static_cast<FetchContext*>(context);
    Smmu::Mapping mapping = Smmu::Mapping::Faulted;
    Types::GuestPhys physical = 0;
    const Types::U8* bytes = Mdss::MapScanout(fetch.cache, address, length, mapping, physical);

    if (bytes)
    {
        fetch.report->mapping = mapping;
        fetch.report->physical = physical;
    }

    return bytes;
}

static Types::Status SurfaceWriteDenied(void*, Types::U64, const void*, Types::U64)
{
    return Types::Status::Unsupported;
}

static Surface::Desc UbwcDesc(const Mdss::Layer& layer)
{
    Surface::Desc desc = {};
    desc.address = layer.colorAddress;
    desc.flagAddress = layer.metaAddress;
    desc.pitch = layer.colorPitch;
    desc.flagPitch = layer.metaPitch;
    desc.width = layer.srcX + layer.srcWidth;
    desc.height = layer.srcY + layer.srcHeight;
    desc.format = Surface::FMT6_8_8_8_8_UNORM;
    desc.tileMode = Surface::TILE6_3;
    desc.ubwc = true;
    desc.samples = 1;
    desc.bank = Surface::A740_BANK_CONFIG;
    desc.bank.highestBankBit = 14u + ((layer.fetchConfig >> 18) & 3u);

    return desc;
}

static Surface::Desc YuvDesc(const Mdss::Layer& layer, bool chroma)
{
    const Types::U32 width = layer.srcX + layer.srcWidth;
    const Types::U32 height = layer.srcY + layer.srcHeight;
    Surface::Desc desc = {};

    desc.address = chroma ? layer.chromaAddress : layer.colorAddress;
    desc.flagAddress = chroma ? layer.chromaMetaAddress : layer.metaAddress;
    desc.pitch = chroma ? layer.chromaPitch : layer.colorPitch;
    desc.flagPitch = chroma ? layer.chromaMetaPitch : layer.metaPitch;
    desc.width = chroma ? (width + 1u) / 2u : width;
    desc.height = chroma ? (height + 1u) / 2u : height;
    desc.format = chroma ? Surface::FMT6_NV12_UV : Surface::FMT6_NV12_Y;
    desc.tileMode = Surface::TILE6_3;
    desc.ubwc = true;
    desc.samples = 1;
    desc.swap = Surface::SWAP_WZYX;
    desc.bank = Surface::A740_BANK_CONFIG;
    desc.bank.highestBankBit = 14u + ((layer.fetchConfig >> 18) & 3u);

    return desc;
}

static Types::Status OpenUbwc(const Mdss::Layer& layer, FetchContext& fetch, Surface::View& view)
{
    const Surface::Desc desc = UbwcDesc(layer);
    const Surface::Access access = { SurfaceRead, SurfaceWriteDenied, &fetch, SurfaceMap };
    return Surface::Open(desc, access, view);
}

static void PlanBytes(LayerPlan& plan)
{
    for (Types::U32 channel = 0; channel < COMPONENT_COUNT; ++channel) plan.byteOf[channel] = Scanout::NO_BYTE;

    plan.byteAligned = plan.described.bytesPerPixel > 2u;

    if (!plan.byteAligned) return;

    for (Types::U32 index = 0; index < plan.described.componentCount; ++index) plan.byteOf[plan.described.componentOf[index]] = index;

    if (!plan.described.alphaEnabled) plan.byteOf[COMPONENT_ALPHA] = Scanout::NO_BYTE;
}

static Scanout::Pixel FetchPixel(const LayerPlan& plan, const Types::U8* bytes)
{
    if (!plan.byteAligned) return Scanout::DecodePixel(plan.described, bytes);

    Scanout::Pixel pixel;

    pixel.red = plan.byteOf[COMPONENT_RED] == Scanout::NO_BYTE ? 0u : bytes[plan.byteOf[COMPONENT_RED]];
    pixel.green = plan.byteOf[COMPONENT_GREEN] == Scanout::NO_BYTE ? 0u : bytes[plan.byteOf[COMPONENT_GREEN]];
    pixel.blue = plan.byteOf[COMPONENT_BLUE] == Scanout::NO_BYTE ? 0u : bytes[plan.byteOf[COMPONENT_BLUE]];
    pixel.alpha = plan.byteOf[COMPONENT_ALPHA] == Scanout::NO_BYTE ? 0xFFu : bytes[plan.byteOf[COMPONENT_ALPHA]];

    return pixel;
}

static bool PixelReachable(const Types::U8* reachable, Types::U64 byteOffset, Types::U32 bytesPerPixel)
{
    for (Types::U32 index = 0; index < bytesPerPixel; ++index)
    {
        if (reachable[byteOffset + index] == 0u) return false;
    }

    return true;
}

static void SwizzleRow(const LayerPlan& plan, const Types::U8* source, Types::U8* target, Types::U32 count)
{
    Types::U32 index = 0;

#if defined(__ARM_NEON)
    Types::U8 lanes[16];
    Types::U8 fill[16];

    for (Types::U32 pixel = 0; pixel < 4u; ++pixel)
    {
        static constexpr Types::U32 ORDER[4] = { COMPONENT_RED, COMPONENT_GREEN, COMPONENT_BLUE, COMPONENT_ALPHA };

        for (Types::U32 channel = 0; channel < 4u; ++channel)
        {
            const Types::U32 byte = plan.byteOf[ORDER[channel]];

            lanes[pixel * 4u + channel] = byte == Scanout::NO_BYTE ? 0xFFu : static_cast<Types::U8>(pixel * 4u + byte);
            fill[pixel * 4u + channel] = byte == Scanout::NO_BYTE && ORDER[channel] == COMPONENT_ALPHA ? 0xFFu : 0u;
        }
    }

    const uint8x16_t table = vld1q_u8(lanes);
    const uint8x16_t constant = vld1q_u8(fill);

    for (; index + 4u <= count; index += 4u)
        vst1q_u8(target + index * 4u, vorrq_u8(vqtbl1q_u8(vld1q_u8(source + index * 4u), table), constant));
#endif

    for (; index < count; ++index) StorePixel(target + index * 4u, FetchPixel(plan, source + index * 4u));
}

static void ComposeSourceRow(Types::U8* rgba, Types::U32 frameWidth, const Mdss::Layer& layer, const LayerPlan& plan, Types::U32 y,
                             const Types::U8* row, const Types::U8* reachable, Types::U8* scratch, Scanout::LayerReport& layerReport)
{
    const bool flipX = (layer.opMode & Scanout::OP_MODE_FLIP_LR) != 0u;
    const Types::U32 bytesPerPixel = plan.described.bytesPerPixel;
    const Clip& clip = plan.clip;
    const Types::U32 count = clip.right - clip.left;
    Types::U8* line = rgba + (static_cast<Types::U64>(y) * frameWidth + clip.outputOrigin + clip.left) * 4ull;
    bool complete = true;

    if (!flipX && plan.byteAligned && bytesPerPixel == 4u)
    {
        const Types::U64 start = static_cast<Types::U64>(clip.left - layer.outX) * 4ull;

        SwizzleRow(plan, row + start, scratch, count);
        complete = !reachable || std::memchr(reachable + start, 0, static_cast<std::size_t>(count) * 4u) == nullptr;
    }
    else
    {
        for (Types::U32 x = clip.left; x < clip.right; ++x)
        {
            const Types::U32 localX = x - layer.outX;
            const Types::U32 sourceX = flipX ? layer.srcWidth - 1u - localX : localX;
            const Types::U64 byteOffset = static_cast<Types::U64>(sourceX) * bytesPerPixel;

            StorePixel(scratch + static_cast<Types::U64>(x - clip.left) * 4ull, FetchPixel(plan, row + byteOffset));

            if (reachable && !PixelReachable(reachable, byteOffset, bytesPerPixel)) complete = false;
        }
    }

    layerReport.pixelsWritten += count;
    Scanout::BlendRow(line, scratch, count, plan.blend);

    if (complete) return;

    for (Types::U32 x = clip.left; x < clip.right; ++x)
    {
        const Types::U32 localX = x - layer.outX;
        const Types::U32 sourceX = flipX ? layer.srcWidth - 1u - localX : localX;

        if (!PixelReachable(reachable, static_cast<Types::U64>(sourceX) * bytesPerPixel, bytesPerPixel))
            StorePixel(line + static_cast<Types::U64>(x - clip.left) * 4ull, UNREACHABLE);
    }
}

static bool Rotated(const Mdss::Layer& layer)
{
    return (layer.format & Scanout::FORMAT_ROTATE_90) != 0u;
}

static Types::U32 RotatedWidth(const Mdss::Layer& layer)
{
    return Rotated(layer) ? layer.srcHeight : layer.srcWidth;
}

static Types::U32 RotatedHeight(const Mdss::Layer& layer)
{
    return Rotated(layer) ? layer.srcWidth : layer.srcHeight;
}

static bool NeedsTransform(const Mdss::Layer& layer)
{
    return Rotated(layer) || RotatedWidth(layer) != layer.outWidth || RotatedHeight(layer) != layer.outHeight;
}

struct YuvPlane
{
    Types::U32 left;
    Types::U32 top;
    Types::U32 width;
    Types::U32 height;
    std::vector<Types::U8> bytes;
    std::vector<Types::U8> reachable;
};

static bool ReadYuvPlane(const Mdss::Layer& layer, bool ubwc, bool chroma, YuvPlane& plane, Scanout::LayerReport& layerReport,
                         Mdss::ScanoutPageCache& cache)
{
    const Types::U32 bytesPerPixel = chroma ? 2u : 1u;
    const Types::U64 rowBytes = static_cast<Types::U64>(plane.width) * bytesPerPixel;

    plane.bytes.resize(rowBytes * plane.height);

    if (ubwc)
    {
        FetchContext fetch = { &layerReport, &cache };
        const Surface::Access access = { SurfaceRead, SurfaceWriteDenied, &fetch, SurfaceMap };
        Surface::View view = {};

        if (!Types::IsOk(Surface::Open(YuvDesc(layer, chroma), access, view))) return false;

        return Types::IsOk(Surface::ReadPixels(view, plane.left, plane.top, plane.width, plane.height, plane.bytes.data(), rowBytes));
    }

    const Types::U64 base = chroma ? layer.chromaAddress : layer.colorAddress;
    const Types::U32 pitch = chroma ? layer.chromaPitch : layer.colorPitch;

    plane.reachable.resize(plane.bytes.size());

    for (Types::U32 row = 0; row < plane.height; ++row)
    {
        const Types::U64 address = base + static_cast<Types::U64>(plane.top + row) * pitch + static_cast<Types::U64>(plane.left) * bytesPerPixel;
        Smmu::Mapping mapping = Smmu::Mapping::Faulted;
        Types::GuestPhys physical = 0;

        layerReport.unreachableChunks += Mdss::FetchScanoutCached(cache, address, plane.bytes.data() + row * rowBytes, rowBytes,
                                                                  plane.reachable.data() + row * rowBytes, mapping, physical);

        if (row != 0u || chroma) continue;

        layerReport.mapping = mapping;
        layerReport.physical = physical;
    }

    return true;
}

struct ChromaTap
{
    Types::U32 first;
    Types::U32 second;
    Types::U32 weight;
};

static ChromaTap TapOf(Types::U32 lumaPosition, const YuvPlane& plane, bool vertical)
{
    const Types::I32 quarter = 2 * static_cast<Types::I32>(lumaPosition) - 1;
    const Types::I32 below = quarter < 0 ? -1 : quarter / 4;
    const Types::I32 start = static_cast<Types::I32>(vertical ? plane.top : plane.left);
    const Types::I32 last = static_cast<Types::I32>(vertical ? plane.height : plane.width) - 1;
    ChromaTap tap;

    tap.first = static_cast<Types::U32>(Clamp(below - start, 0, last));
    tap.second = static_cast<Types::U32>(Clamp(below + 1 - start, 0, last));
    tap.weight = static_cast<Types::U32>(quarter - 4 * below);

    return tap;
}

static Types::U8 ChromaSample(const YuvPlane& plane, const ChromaTap& horizontal, const ChromaTap& vertical, Types::U32 byte)
{
    const Types::U64 rowBytes = static_cast<Types::U64>(plane.width) * 2u;
    const Types::U8* top = plane.bytes.data() + vertical.first * rowBytes + byte;
    const Types::U8* bottom = plane.bytes.data() + vertical.second * rowBytes + byte;
    const Types::U32 right = horizontal.weight;
    const Types::U32 left = 4u - right;
    const Types::U32 lower = vertical.weight;
    const Types::U32 upper = 4u - lower;
    const Types::U32 sum = upper * (left * top[horizontal.first * 2u] + right * top[horizontal.second * 2u]) +
                           lower * (left * bottom[horizontal.first * 2u] + right * bottom[horizontal.second * 2u]);

    return static_cast<Types::U8>((sum + 8u) >> 4);
}

static bool ChromaReachable(const YuvPlane& plane, const ChromaTap& horizontal, const ChromaTap& vertical)
{
    if (plane.reachable.empty()) return true;

    const Types::U64 rowBytes = static_cast<Types::U64>(plane.width) * 2u;
    const Types::U64 offsets[4] = {
        vertical.first * rowBytes + horizontal.first * 2u, vertical.first * rowBytes + horizontal.second * 2u,
        vertical.second * rowBytes + horizontal.first * 2u, vertical.second * rowBytes + horizontal.second * 2u };

    for (Types::U64 offset : offsets)
    {
        if (plane.reachable[offset] == 0u || plane.reachable[offset + 1u] == 0u) return false;
    }

    return true;
}

static bool FetchYuv(const Mdss::Layer& layer, LayerPlan& plan, Scanout::LayerReport& layerReport, Mdss::ScanoutPageCache& cache)
{
    Scanout::Csc csc;
    YuvPlane luma = { layer.srcX, layer.srcY, layer.srcWidth, layer.srcHeight, {}, {} };
    YuvPlane chroma = {};

    chroma.left = layer.srcX / 2u;
    chroma.top = layer.srcY / 2u;
    chroma.width = (layer.srcX + layer.srcWidth + 1u) / 2u - chroma.left;
    chroma.height = (layer.srcY + layer.srcHeight + 1u) / 2u - chroma.top;

    if (!Scanout::DecodeCsc(layer.csc, csc)) return false;
    if (!ReadYuvPlane(layer, plan.ubwc, false, luma, layerReport, cache)) return false;
    if (!ReadYuvPlane(layer, plan.ubwc, true, chroma, layerReport, cache)) return false;

    const Types::U32 blueByte = plan.described.chromaSwapped ? 1u : 0u;

    plan.source.resize(static_cast<Types::U64>(layer.srcWidth) * layer.srcHeight);

    for (Types::U32 y = 0; y < layer.srcHeight; ++y)
    {
        const ChromaTap vertical = TapOf(layer.srcY + y, chroma, true);

        for (Types::U32 x = 0; x < layer.srcWidth; ++x)
        {
            const ChromaTap horizontal = TapOf(layer.srcX + x, chroma, false);
            const Types::U64 index = static_cast<Types::U64>(y) * layer.srcWidth + x;

            if ((!luma.reachable.empty() && luma.reachable[index] == 0u) || !ChromaReachable(chroma, horizontal, vertical))
            {
                plan.source[index] = UNREACHABLE;

                continue;
            }

            plan.source[index] = Scanout::ConvertYuv(csc, luma.bytes[index], ChromaSample(chroma, horizontal, vertical, blueByte),
                                                     ChromaSample(chroma, horizontal, vertical, 1u - blueByte));
        }
    }

    return true;
}

static bool FetchSource(const Mdss::Layer& layer, LayerPlan& plan, Scanout::LayerReport& layerReport, Mdss::ScanoutPageCache& cache)
{
    if (plan.described.yuv) return FetchYuv(layer, plan, layerReport, cache);

    const Types::U32 bytesPerPixel = plan.described.bytesPerPixel;
    const Types::U64 rowBytes = static_cast<Types::U64>(layer.srcWidth) * bytesPerPixel;
    const Types::U64 pixelCount = static_cast<Types::U64>(layer.srcWidth) * layer.srcHeight;
    std::vector<Types::U8> bytes(rowBytes * layer.srcHeight);
    std::vector<Types::U8> reachable;

    if (plan.ubwc)
    {
        FetchContext fetch = { &layerReport, &cache };
        Surface::View view = plan.view;

        view.access.context = &fetch;

        if (!Types::IsOk(Surface::ReadPixels(view, layer.srcX, layer.srcY, layer.srcWidth, layer.srcHeight, bytes.data(), rowBytes)))
        {
            return false;
        }
    }
    else
    {
        reachable.resize(bytes.size());

        for (Types::U32 row = 0; row < layer.srcHeight; ++row)
        {
            const Types::U64 address = layer.colorAddress + static_cast<Types::U64>(layer.srcY + row) * layer.colorPitch +
                                       static_cast<Types::U64>(layer.srcX) * bytesPerPixel;
            Smmu::Mapping mapping = Smmu::Mapping::Faulted;
            Types::GuestPhys physical = 0;

            layerReport.unreachableChunks += Mdss::FetchScanoutCached(cache, address, bytes.data() + row * rowBytes, rowBytes,
                                                                      reachable.data() + row * rowBytes, mapping, physical);

            if (row != 0u) continue;

            layerReport.mapping = mapping;
            layerReport.physical = physical;
        }
    }

    plan.source.resize(pixelCount);

    for (Types::U64 pixel = 0; pixel < pixelCount; ++pixel)
    {
        const Types::U64 offset = pixel * bytesPerPixel;
        bool pixelReachable = true;

        for (Types::U32 index = 0; index < bytesPerPixel && !reachable.empty(); ++index)
        {
            if (reachable[offset + index] == 0u) pixelReachable = false;
        }

        plan.source[pixel] = pixelReachable ? FetchPixel(plan, bytes.data() + offset) : UNREACHABLE;
    }

    return true;
}

static const Scanout::Pixel& RotatedPixel(const Mdss::Layer& layer, const LayerPlan& plan, Types::I32 x, Types::I32 y)
{
    const Types::I32 width = static_cast<Types::I32>(RotatedWidth(layer));
    const Types::I32 height = static_cast<Types::I32>(RotatedHeight(layer));
    const Types::U32 clampedX = static_cast<Types::U32>(x < 0 ? 0 : (x >= width ? width - 1 : x));
    const Types::U32 clampedY = static_cast<Types::U32>(y < 0 ? 0 : (y >= height ? height - 1 : y));
    Types::U32 sourceX = Rotated(layer) ? clampedY : clampedX;
    Types::U32 sourceY = Rotated(layer) ? layer.srcHeight - 1u - clampedX : clampedY;

    if ((layer.opMode & Scanout::OP_MODE_FLIP_LR) != 0u) sourceX = layer.srcWidth - 1u - sourceX;
    if ((layer.opMode & Scanout::OP_MODE_FLIP_UD) != 0u) sourceY = layer.srcHeight - 1u - sourceY;

    return plan.source[static_cast<Types::U64>(sourceY) * layer.srcWidth + sourceX];
}

static Types::U8 Interpolate(Types::U8 topLeft, Types::U8 topRight, Types::U8 bottomLeft, Types::U8 bottomRight, float fractionX,
                             float fractionY)
{
    const float top = topLeft + (topRight - topLeft) * fractionX;
    const float bottom = bottomLeft + (bottomRight - bottomLeft) * fractionX;

    return static_cast<Types::U8>(top + (bottom - top) * fractionY + 0.5f);
}

static Scanout::Pixel ScaledPixel(const Mdss::Layer& layer, const LayerPlan& plan, Types::U32 localX, Types::U32 localY)
{
    const float u = (static_cast<float>(localX) + 0.5f) * static_cast<float>(RotatedWidth(layer)) / static_cast<float>(layer.outWidth) - 0.5f;
    const float v = (static_cast<float>(localY) + 0.5f) * static_cast<float>(RotatedHeight(layer)) / static_cast<float>(layer.outHeight) - 0.5f;
    const float floorU = std::floor(u);
    const float floorV = std::floor(v);
    const Types::I32 x = static_cast<Types::I32>(floorU);
    const Types::I32 y = static_cast<Types::I32>(floorV);
    const Scanout::Pixel& topLeft = RotatedPixel(layer, plan, x, y);
    const Scanout::Pixel& topRight = RotatedPixel(layer, plan, x + 1, y);
    const Scanout::Pixel& bottomLeft = RotatedPixel(layer, plan, x, y + 1);
    const Scanout::Pixel& bottomRight = RotatedPixel(layer, plan, x + 1, y + 1);
    const float fractionX = u - floorU;
    const float fractionY = v - floorV;
    Scanout::Pixel pixel;

    pixel.red = Interpolate(topLeft.red, topRight.red, bottomLeft.red, bottomRight.red, fractionX, fractionY);
    pixel.green = Interpolate(topLeft.green, topRight.green, bottomLeft.green, bottomRight.green, fractionX, fractionY);
    pixel.blue = Interpolate(topLeft.blue, topRight.blue, bottomLeft.blue, bottomRight.blue, fractionX, fractionY);
    pixel.alpha = Interpolate(topLeft.alpha, topRight.alpha, bottomLeft.alpha, bottomRight.alpha, fractionX, fractionY);

    return pixel;
}

static void ComposeTransformed(Types::U8* rgba, Types::U32 frameWidth, const Mdss::Layer& layer, const LayerPlan& plan,
                               Types::U32 rowStart, Types::U32 rowEnd, Types::U8* scratch, Scanout::LayerReport& layerReport)
{
    const bool scaled = RotatedWidth(layer) != layer.outWidth || RotatedHeight(layer) != layer.outHeight;
    const Clip& clip = plan.clip;
    const Types::U32 count = clip.right - clip.left;

    for (Types::U32 y = rowStart; y < rowEnd; ++y)
    {
        const Types::U32 localY = y - layer.outY;

        for (Types::U32 x = clip.left; x < clip.right; ++x)
        {
            const Types::U32 localX = x - layer.outX;
            const Scanout::Pixel pixel = scaled ? ScaledPixel(layer, plan, localX, localY)
                                                : RotatedPixel(layer, plan, static_cast<Types::I32>(localX), static_cast<Types::I32>(localY));

            StorePixel(scratch + static_cast<Types::U64>(x - clip.left) * 4ull, pixel);
        }

        Scanout::BlendRow(rgba + (static_cast<Types::U64>(y) * frameWidth + clip.outputOrigin + clip.left) * 4ull, scratch, count, plan.blend);
        layerReport.pixelsWritten += count;
    }
}

static Types::U32 SourceRowOf(const Mdss::Layer& layer, Types::U32 y)
{
    const bool flipY = (layer.opMode & Scanout::OP_MODE_FLIP_UD) != 0u;
    const Types::U32 localY = y - layer.outY;

    return layer.srcY + (flipY ? layer.srcHeight - 1u - localY : localY);
}

static Types::U32 OutputRowOf(const Mdss::Layer& layer, Types::U32 sourceY)
{
    const bool flipY = (layer.opMode & Scanout::OP_MODE_FLIP_UD) != 0u;
    const Types::U32 localY = sourceY - layer.srcY;

    return layer.outY + (flipY ? layer.srcHeight - 1u - localY : localY);
}

static Types::Status ComposeUbwcRows(Types::U8* rgba, Types::U32 frameWidth, const Mdss::Layer& layer, LayerPlan& plan, Band& band,
                                     Types::U32 layerIndex, Types::U32 rowStart, Types::U32 rowEnd)
{
    const Types::U64 rowBytes = static_cast<Types::U64>(layer.srcWidth) * plan.described.bytesPerPixel;
    const Types::U32 firstSource = SourceRowOf(layer, rowStart);
    const Types::U32 lastSource = SourceRowOf(layer, rowEnd - 1u);
    const Types::U32 low = firstSource < lastSource ? firstSource : lastSource;
    const Types::U32 high = firstSource < lastSource ? lastSource : firstSource;
    FetchContext fetch = { &band.reports[layerIndex], &band.cache };
    Surface::View view = plan.view;

    view.access.context = &fetch;

    for (Types::U32 source = low; source <= high; )
    {
        const Types::U32 aligned = Scanout::CHUNK_ROWS - source % Scanout::CHUNK_ROWS;
        const Types::U32 count = aligned < high - source + 1u ? aligned : high - source + 1u;
        const auto status = Surface::ReadPixels(view, layer.srcX, source, layer.srcWidth, count, band.rows, rowBytes);

        band.fetched[layerIndex] = true;

        if (!Types::IsOk(status)) return status;

        for (Types::U32 index = 0; index < count; ++index)
        {
            ComposeSourceRow(rgba, frameWidth, layer, plan, OutputRowOf(layer, source + index), band.rows + index * rowBytes, nullptr,
                             band.line, band.reports[layerIndex]);
        }

        source += count;
    }

    return Types::Status::Ok;
}

static void ComposeLinearRows(Types::U8* rgba, Types::U32 frameWidth, const Mdss::Layer& layer, LayerPlan& plan, Band& band,
                              Types::U32 layerIndex, Types::U32 rowStart, Types::U32 rowEnd)
{
    const Types::U64 rowBytes = static_cast<Types::U64>(layer.srcWidth) * plan.described.bytesPerPixel;
    Scanout::LayerReport& layerReport = band.reports[layerIndex];

    for (Types::U32 y = rowStart; y < rowEnd; ++y)
    {
        const Types::U64 address = layer.colorAddress + static_cast<Types::U64>(SourceRowOf(layer, y)) * layer.colorPitch +
                                   static_cast<Types::U64>(layer.srcX) * plan.described.bytesPerPixel;
        Smmu::Mapping mapping = Smmu::Mapping::Faulted;
        Types::GuestPhys physical = 0;

        layerReport.unreachableChunks += Mdss::FetchScanoutCached(band.cache, address, band.rows, rowBytes, band.reachable, mapping, physical);

        if (!band.fetched[layerIndex])
        {
            layerReport.mapping = mapping;
            layerReport.physical = physical;
            band.fetched[layerIndex] = true;
        }

        ComposeSourceRow(rgba, frameWidth, layer, plan, y, band.rows, band.reachable, band.line, layerReport);
    }
}

static void ComposeBand(const Mdss::Composition& composition, Types::U8* rgba, LayerPlan* plans, Band& band)
{
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    const Types::U32 frameWidth = composition.width;
    const Types::U64 rowBytes = static_cast<Types::U64>(frameWidth) * 4ull;

    std::memset(rgba + band.top * rowBytes, 0, (band.bottom - band.top) * rowBytes);

    for (Types::U32 slot = 0; slot < composition.mixerCount; ++slot)
    {
        const Mdss::Mixer& mixer = composition.mixers[slot];
        const Scanout::Pixel border = BorderPixel(mixer);
        const Types::U32 end = mixer.height < band.bottom ? mixer.height : band.bottom;

        for (Types::U32 y = band.top; y < end; ++y)
        {
            for (Types::U32 x = 0; x < mixer.width; ++x)
            {
                StorePixel(rgba + (static_cast<Types::U64>(y) * frameWidth + mixer.originX + x) * 4ull, border);
            }
        }
    }

    for (Types::U32 index = 0; index < composition.layerCount; ++index)
    {
        const Mdss::Layer& layer = composition.layers[index];
        LayerPlan& plan = plans[index];

        if (!plan.visible) continue;

        const Types::U32 rowStart = plan.clip.top > band.top ? plan.clip.top : band.top;
        const Types::U32 rowEnd = plan.clip.bottom < band.bottom ? plan.clip.bottom : band.bottom;

        if (rowStart >= rowEnd) continue;

        if (plan.refused)
        {
            PaintRefusal(rgba, frameWidth, plan.clip, rowStart, rowEnd);

            continue;
        }

        if (plan.covered)
        {
            band.reports[index].pixelsWritten += (plan.clip.right - plan.clip.left) * (rowEnd - rowStart);

            continue;
        }

        if (layer.kind == Mdss::LayerKind::ColorFill)
        {
            ComposeFill(rgba, frameWidth, layer, plan.clip, plan.blend, rowStart, rowEnd, band.line, band.reports[index]);

            continue;
        }

        if (plan.transformed)
        {
            ComposeTransformed(rgba, frameWidth, layer, plan, rowStart, rowEnd, band.line, band.reports[index]);

            continue;
        }

        if (!plan.ubwc)
        {
            ComposeLinearRows(rgba, frameWidth, layer, plan, band, index, rowStart, rowEnd);

            continue;
        }

        if (Types::IsOk(ComposeUbwcRows(rgba, frameWidth, layer, plan, band, index, rowStart, rowEnd))) continue;

        band.failed[index] = true;
        PaintRefusal(rgba, frameWidth, plan.clip, rowStart, rowEnd);
    }

    for (Types::U32 y = band.top; y < band.bottom; ++y)
    {
        Types::U8* line = rgba + y * rowBytes;

        for (Types::U32 x = 0; x < frameWidth; ++x) line[x * 4u + 3u] = 0xFFu;
    }
}

static bool Encloses(const Clip& outer, const Clip& inner)
{
    return outer.outputOrigin == inner.outputOrigin && outer.left <= inner.left && outer.right >= inner.right && outer.top <= inner.top &&
           outer.bottom >= inner.bottom;
}

static void MarkCovered(const Mdss::Composition& composition, std::vector<LayerPlan>& plans)
{
    for (Types::U32 index = 0; index < composition.layerCount; ++index)
    {
        LayerPlan& plan = plans[index];

        if (!plan.visible || plan.refused) continue;

        for (Types::U32 later = index + 1u; later < composition.layerCount && !plan.covered; ++later)
        {
            const LayerPlan& cover = plans[later];

            plan.covered = cover.visible && (cover.refused || cover.blend.opaque) && Encloses(cover.clip, plan.clip);
        }
    }
}

static void ReleaseBands(std::vector<Band>& bands)
{
    for (Band& band : bands)
    {
        std::free(band.rows);
        std::free(band.reachable);
        std::free(band.line);
    }

    bands.clear();
}

static bool RunBands(const Mdss::Composition& composition, Types::U8* rgba, LayerPlan* plans, Types::U32 bandCount,
                     const Mdss::SourceSnapshot* sources, std::vector<Band>& bands)
{
    ReleaseBands(bands);
    bands.resize(bandCount);

    const Types::U32 rowsPerBand = (composition.height + bandCount - 1u) / bandCount;
    bool allocated = true;

    for (Types::U32 index = 0; index < bandCount; ++index)
    {
        Band& band = bands[index];
        const Types::U32 top = index * rowsPerBand;

        band.top = top < composition.height ? top : composition.height;
        band.bottom = top + rowsPerBand < composition.height ? top + rowsPerBand : composition.height;
        band.cache.snapshot = sources;
        band.rows = static_cast<Types::U8*>(std::malloc(static_cast<Types::U64>(Scanout::CHUNK_ROWS) * Scanout::MAX_ROW_BYTES));
        band.reachable = static_cast<Types::U8*>(std::malloc(Scanout::MAX_ROW_BYTES));
        band.line = static_cast<Types::U8*>(std::malloc(static_cast<Types::U64>(Scanout::MAX_WIDTH) * 4ull));

        if (!band.rows || !band.reachable || !band.line) allocated = false;
    }

    if (!allocated)
    {
        ReleaseBands(bands);

        return false;
    }

    std::vector<std::thread> workers;

    for (Types::U32 index = 1; index < bandCount; ++index)
        workers.emplace_back(ComposeBand, std::cref(composition), rgba, plans, std::ref(bands[index]));

    ComposeBand(composition, rgba, plans, bands[0]);

    for (std::thread& worker : workers) worker.join();

    return true;
}

Types::Status Scanout::Compose(const Mdss::Composition& composition, Types::U8* rgba, Types::U64 capacity,
                               Scanout::Report& report)
{
    return Scanout::Compose(composition, rgba, capacity, report, nullptr);
}

static void CaptureYuvSources(const Mdss::Layer& layer, Mdss::SourceSnapshot& snapshot)
{
    const bool ubwc = (layer.format >> Scanout::FORMAT_FETCH_SHIFT) == Scanout::FETCH_UBWC;

    for (Types::U32 plane = 0; plane < 2u; ++plane)
    {
        const bool chroma = plane != 0u;
        const Surface::Desc desc = YuvDesc(layer, chroma);
        const Types::U32 top = chroma ? layer.srcY / 2u : layer.srcY;

        if (!ubwc)
        {
            const Types::U32 left = chroma ? layer.srcX / 2u * 2u : layer.srcX;
            const Types::U64 start = desc.address + static_cast<Types::U64>(top) * desc.pitch + left;
            const Types::U64 length = static_cast<Types::U64>(desc.height - top - 1u) * desc.pitch + (chroma ? desc.width * 2u : desc.width) - left;

            Mdss::CaptureSourceSpan(snapshot, start, length);

            continue;
        }

        const Types::U64 rows = (static_cast<Types::U64>(desc.height) + Scanout::UBWC_CAPTURE_ROW_ALIGNMENT - 1u) /
                                Scanout::UBWC_CAPTURE_ROW_ALIGNMENT * Scanout::UBWC_CAPTURE_ROW_ALIGNMENT;
        Surface::FlagPlane flags = {};

        Mdss::CaptureSourceSpan(snapshot, desc.address, rows * desc.pitch);

        if (Types::IsOk(Surface::ExpectedFlagPlane(desc, flags))) Mdss::CaptureSourceSpan(snapshot, flags.address, flags.allocationBytes);
    }
}

void Scanout::CaptureSources(const Mdss::Composition& composition, Mdss::SourceSnapshot& snapshot)
{
    for (Types::U32 index = 0; index < composition.layerCount && index < Mdss::MAX_LAYERS; ++index)
    {
        const Mdss::Layer& layer = composition.layers[index];
        Clip clip;
        Scanout::PixelFormat described;

        if (layer.kind == Mdss::LayerKind::ColorFill || Scanout::CheckLayer(layer) != Scanout::Refusal::None) continue;
        if (!ClipLayer(layer, composition.mixers[layer.mixer], clip) || layer.srcWidth == 0u || layer.srcHeight == 0u) continue;

        Scanout::DescribeFormat(layer.format, layer.unpack, described);

        if (described.yuv)
        {
            CaptureYuvSources(layer, snapshot);

            continue;
        }

        if ((layer.format >> Scanout::FORMAT_FETCH_SHIFT) != Scanout::FETCH_UBWC)
        {
            const Types::U64 start = layer.colorAddress + static_cast<Types::U64>(layer.srcY) * layer.colorPitch +
                                     static_cast<Types::U64>(layer.srcX) * described.bytesPerPixel;
            const Types::U64 length = static_cast<Types::U64>(layer.srcHeight - 1u) * layer.colorPitch +
                                      static_cast<Types::U64>(layer.srcWidth) * described.bytesPerPixel;

            Mdss::CaptureSourceSpan(snapshot, start, length);

            continue;
        }

        const Surface::Desc desc = UbwcDesc(layer);
        const Types::U64 rows = (static_cast<Types::U64>(desc.height) + Scanout::UBWC_CAPTURE_ROW_ALIGNMENT - 1u) /
                                Scanout::UBWC_CAPTURE_ROW_ALIGNMENT * Scanout::UBWC_CAPTURE_ROW_ALIGNMENT;
        Surface::FlagPlane plane = {};

        Mdss::CaptureSourceSpan(snapshot, layer.colorAddress, rows * layer.colorPitch);

        if (Types::IsOk(Surface::ExpectedFlagPlane(desc, plane))) Mdss::CaptureSourceSpan(snapshot, plane.address, plane.allocationBytes);
    }
}

static const char* FlagStateName(Surface::FlagState state)
{
    switch (state)
    {
        case Surface::FlagState::NotUbwc: return "not-ubwc";
        case Surface::FlagState::Uncompressed: return "uncompressed";
        case Surface::FlagState::Foreign: return "foreign";
        case Surface::FlagState::ZeroFlagsZeroData: return "zero-flags-zero-data";
        case Surface::FlagState::ZeroFlagsOverData: return "zero-flags-over-data";
    }

    return "unknown";
}

static bool WriteDump(const std::string& path, const std::vector<Types::U8>& bytes)
{
    std::FILE* file = std::fopen(path.c_str(), "wb");

    if (!file) return false;

    const bool written = std::fwrite(bytes.data(), 1, bytes.size(), file) == bytes.size();

    return std::fclose(file) == 0 && written;
}

static std::string DumpPlane(const char* name, Types::U64 address, Types::U64 length, const std::string& path)
{
    std::vector<Types::U8> bytes(length);
    Smmu::Mapping mapping = Smmu::Mapping::Faulted;
    Types::GuestPhys physical = 0;
    const Types::U32 unreachable = length != 0u ?
        Mdss::FetchScanout(address, bytes.data(), length, nullptr, mapping, physical) : 0u;
    Types::U64 histogram[256] = {};
    Types::U64 nonZero = 0;

    for (Types::U8 byte : bytes)
    {
        ++histogram[byte];
        if (byte != 0u) ++nonZero;
    }

    std::string text;
    char line[256];

    std::snprintf(line, sizeof(line), "%s=0x%llx+0x%llx pa=0x%llx unreachable_pages=%u nonzero_bytes=%llu file=%s%s top=", name,
                  static_cast<unsigned long long>(address), static_cast<unsigned long long>(length), static_cast<unsigned long long>(physical),
                  unreachable, static_cast<unsigned long long>(nonZero), path.c_str(), WriteDump(path, bytes) ? "" : "(unwritten)");
    text += line;

    for (Types::U32 rank = 0; rank < Scanout::DUMP_HISTOGRAM_ENTRIES; ++rank)
    {
        Types::U32 best = 0;

        for (Types::U32 value = 1; value < 256u; ++value) if (histogram[value] > histogram[best]) best = value;
        if (histogram[best] == 0u) break;

        std::snprintf(line, sizeof(line), "%02x:%llu,", best, static_cast<unsigned long long>(histogram[best]));
        text += line;
        histogram[best] = 0;
    }

    return text;
}

std::string Scanout::DumpLayer(const Mdss::Layer& layer, const std::string& prefix)
{
    std::string text;
    char line[256];
    Scanout::PixelFormat described;
    const Scanout::Refusal refusal = Scanout::DescribeFormat(layer.format, layer.unpack, described);

    std::snprintf(line, sizeof(line), "pipe=%u fmt=0x%08x unpack=0x%08x op=0x%08x src=%u,%u %ux%u pitch=%u,%u fetch=0x%08x ", layer.pipe,
                  layer.format, layer.unpack, layer.opMode, layer.srcX, layer.srcY, layer.srcWidth, layer.srcHeight, layer.colorPitch,
                  layer.metaPitch, layer.fetchConfig);
    text += line;

    if (layer.kind == Mdss::LayerKind::ColorFill || layer.srcWidth == 0u || layer.srcHeight == 0u) return text + "no-source";
    if (refusal != Scanout::Refusal::None || described.bytesPerPixel == 0u)
        return text + "undecoded format " + Scanout::RefusalName(refusal);

    if (described.yuv)
    {
        std::snprintf(line, sizeof(line), "yuv420 %s chroma=0x%llx pitch=%u,%u csc_op=0x%x refusal=%s", described.chromaSwapped ? "crcb" : "cbcr",
                      static_cast<unsigned long long>(layer.chromaAddress), layer.chromaPitch, layer.chromaMetaPitch, layer.csc[0],
                      Scanout::RefusalName(Scanout::CheckLayer(layer)));

        return text + line;
    }

    static constexpr Types::U64 MAX_DUMP_BYTES = 256ull * 1024ull * 1024ull;

    if ((layer.format >> Scanout::FORMAT_FETCH_SHIFT) != Scanout::FETCH_UBWC)
    {
        const Types::U64 totalRows = static_cast<Types::U64>(layer.srcY) + layer.srcHeight;

        if (layer.colorPitch == 0u || totalRows > MAX_DUMP_BYTES / layer.colorPitch) return text + "linear oversized";

        const Types::U64 length = totalRows * layer.colorPitch;

        return text + "linear " + DumpPlane("color", layer.colorAddress, length, prefix + "-color.bin");
    }

    if (layer.srcWidth > Scanout::MAX_WIDTH || layer.srcHeight > Scanout::MAX_HEIGHT ||
        static_cast<Types::U64>(layer.srcWidth) * layer.srcHeight > Scanout::MAX_TRANSFORM_PIXELS)
    {
        return text + "ubwc oversized";
    }

    const Surface::Desc desc = UbwcDesc(layer);
    const Types::U64 rows = (static_cast<Types::U64>(desc.height) + Scanout::UBWC_CAPTURE_ROW_ALIGNMENT - 1u) /
                            Scanout::UBWC_CAPTURE_ROW_ALIGNMENT * Scanout::UBWC_CAPTURE_ROW_ALIGNMENT;

    if (layer.colorPitch != 0u && rows > MAX_DUMP_BYTES / layer.colorPitch) return text + "ubwc oversized";

    const Types::U64 colorBytes = rows * layer.colorPitch;
    Surface::FlagPlane plane = {};
    Scanout::LayerReport layerReport = {};
    FetchContext fetch = { &layerReport, nullptr };
    Surface::View view = {};
    const Types::Status opened = OpenUbwc(layer, fetch, view);

    Surface::ExpectedFlagPlane(desc, plane);

    if (plane.allocationBytes > MAX_DUMP_BYTES) return text + "ubwc oversized";

    const Types::U64 rowBytes = static_cast<Types::U64>(layer.srcWidth) * described.bytesPerPixel;

    if (layer.srcHeight != 0u && rowBytes > MAX_DUMP_BYTES / layer.srcHeight) return text + "ubwc oversized";

    std::snprintf(line, sizeof(line), "ubwc open=%s flags=%s foreign_at=0x%llx foreign_value=0x%02x nonzero_data_at=0x%llx hbb=%u ",
                  Types::StatusName(opened), FlagStateName(view.flags), static_cast<unsigned long long>(view.foreignFlagOffset),
                  view.foreignFlagValue, static_cast<unsigned long long>(view.nonZeroDataOffset), desc.bank.highestBankBit);
    text += line;
    text += DumpPlane("color", layer.colorAddress, colorBytes, prefix + "-color.bin") + " ";
    text += DumpPlane("flags", plane.address, plane.allocationBytes, prefix + "-flags.bin") + " ";

    std::vector<Types::U8> pixels(rowBytes * layer.srcHeight);
    Types::U64 lit = 0;
    const Types::Status decoded = Types::IsOk(opened) ?
        Surface::ReadPixels(view, layer.srcX, layer.srcY, layer.srcWidth, layer.srcHeight, pixels.data(), rowBytes) : opened;
    const Types::U32 channels = described.bytesPerPixel < 3u ? described.bytesPerPixel : 3u;

    for (Types::U64 offset = 0; offset + described.bytesPerPixel <= pixels.size(); offset += described.bytesPerPixel)
    {
        bool nonzero = false;

        for (Types::U32 ch = 0u; ch < channels; ++ch)
        {
            if (pixels[offset + ch] != 0u)
            {
                nonzero = true;
                break;
            }
        }

        if (nonzero) ++lit;
    }

    std::snprintf(line, sizeof(line), "decode=%s lit_pixels=%llu/%llu", Types::StatusName(decoded), static_cast<unsigned long long>(lit),
                  static_cast<unsigned long long>(pixels.size() / described.bytesPerPixel));
    text += line;
    WriteDump(prefix + "-decoded.rgba", pixels);

    return text;
}

Types::Status Scanout::Compose(const Mdss::Composition& composition, Types::U8* rgba, Types::U64 capacity,
                               Scanout::Report& report, const Mdss::SourceSnapshot* sources)
{
    std::memset(&report, 0, sizeof(report));

    report.firstRefusal = Scanout::Refusal::None;

    if (!rgba) return Types::Status::InvalidArgument;

    if (composition.commitCount == 0u || composition.mixerCount == 0u)
    {
        report.firstRefusal = Scanout::Refusal::NoCommit;

        return Types::Status::NotFound;
    }

    if (composition.width == 0u || composition.height == 0u || composition.width > Scanout::MAX_WIDTH ||
        composition.height > Scanout::MAX_HEIGHT)
    {
        report.firstRefusal = Scanout::Refusal::Geometry;

        return Types::Status::InvalidArgument;
    }

    if (capacity < Scanout::FrameBytes(composition)) return Types::Status::OutOfMemory;

    report.width = composition.width;
    report.height = composition.height;
    report.layerCount = composition.layerCount;

    std::vector<LayerPlan> plans(composition.layerCount);
    Mdss::ScanoutPageCache openCache = {};

    openCache.snapshot = sources;

    for (Types::U32 index = 0; index < composition.layerCount; ++index)
    {
        const Mdss::Layer& layer = composition.layers[index];
        Scanout::LayerReport& layerReport = report.layers[index];
        LayerPlan& plan = plans[index];

        layerReport.mapping = Smmu::Mapping::NotAttached;
        layerReport.refusal = Scanout::CheckLayer(layer);
        plan.visible = ClipLayer(layer, composition.mixers[layer.mixer], plan.clip);
        Scanout::PlanBlend(layer.blendOp, layer.foregroundAlpha, layer.backgroundAlpha, layer.stage <= Mdss::BASE_STAGE, plan.blend);

        if (layerReport.refusal != Scanout::Refusal::None)
        {
            if (report.firstRefusal == Scanout::Refusal::None) report.firstRefusal = layerReport.refusal;

            ++report.refusedLayers;
            plan.refused = true;

            continue;
        }

        if (!plan.visible || layer.kind == Mdss::LayerKind::ColorFill) continue;

        Scanout::DescribeFormat(layer.format, layer.unpack, plan.described);
        PlanBytes(plan);
        plan.ubwc = (layer.format >> Scanout::FORMAT_FETCH_SHIFT) == Scanout::FETCH_UBWC;
        plan.transformed = plan.described.yuv || NeedsTransform(layer);

        FetchContext fetch = { &layerReport, &openCache };
        const bool opened = !plan.ubwc || plan.described.yuv || Types::IsOk(OpenUbwc(layer, fetch, plan.view));

        if (opened && (!plan.transformed || FetchSource(layer, plan, layerReport, openCache))) continue;

        layerReport.refusal = Scanout::Refusal::Ubwc;
        if (report.firstRefusal == Scanout::Refusal::None) report.firstRefusal = layerReport.refusal;
        ++report.refusedLayers;
        plan.refused = true;
        report.unreachableChunks += layerReport.unreachableChunks;
    }

    MarkCovered(composition, plans);

    Types::U32 bandCount = composition.height / Scanout::MIN_BAND_ROWS;
    const Types::U32 hostThreads = std::thread::hardware_concurrency() / 2u;

    if (bandCount > Scanout::MAX_BANDS) bandCount = Scanout::MAX_BANDS;
    if (bandCount > hostThreads) bandCount = hostThreads;
    if (bandCount == 0u) bandCount = 1u;

    std::vector<Band> bands;

    if (!RunBands(composition, rgba, plans.data(), bandCount, sources, bands)) return Types::Status::OutOfMemory;

    bool failed = false;

    for (const Band& band : bands)
    {
        for (Types::U32 index = 0; index < composition.layerCount; ++index) failed = failed || band.failed[index];
    }

    if (failed && bandCount > 1u && !RunBands(composition, rgba, plans.data(), 1u, sources, bands)) return Types::Status::OutOfMemory;

    for (Types::U32 index = 0; index < composition.layerCount; ++index)
    {
        const LayerPlan& plan = plans[index];
        Scanout::LayerReport& layerReport = report.layers[index];

        if (plan.refused || !plan.visible || composition.layers[index].kind == Mdss::LayerKind::ColorFill)
        {
            for (const Band& band : bands) layerReport.pixelsWritten += band.reports[index].pixelsWritten;

            continue;
        }

        bool mapped = false;
        bool layerFailed = false;

        for (const Band& band : bands)
        {
            layerReport.pixelsWritten += band.reports[index].pixelsWritten;
            layerReport.unreachableChunks += band.reports[index].unreachableChunks;
            layerFailed = layerFailed || band.failed[index];

            if (!band.fetched[index] || (mapped && !plan.ubwc)) continue;

            layerReport.mapping = band.reports[index].mapping;
            layerReport.physical = band.reports[index].physical;
            mapped = true;
        }

        if (layerFailed)
        {
            layerReport.refusal = Scanout::Refusal::Ubwc;
            if (report.firstRefusal == Scanout::Refusal::None) report.firstRefusal = layerReport.refusal;
            ++report.refusedLayers;
        }

        report.unreachableChunks += layerReport.unreachableChunks;
    }

    ReleaseBands(bands);

    if (report.refusedLayers != 0u) return Types::Status::Unsupported;
    if (report.unreachableChunks != 0u) return Types::Status::Unmapped;

    return Types::Status::Ok;
}
