#include "GpuBlit.hpp"

#include "GpuMetal.hpp"
#include "GpuMetalMsl.hpp"
#include "GpuRegs.hpp"
#include "GpuSurface.hpp"
#include "HostGpu.hpp"
#include "Log.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <vector>

static constexpr Types::U64 MAX_BLIT_STAGING_BYTES = 256ull * 1024ull * 1024ull;

static GpuBlit::Counters counters;
static Types::U32 unsupportedLog;

static void Unsupported(const char* why, Types::U32 detail)
{
    ++counters.unsupported;

    if (unsupportedLog >= 16u) return;

    ++unsupportedLog;

    LOG_WARN(Log::Category::Device, "gpu: 2d blit not executed: %s (0x%x)", why, detail);
}

static Types::U64 Join(const Types::U32* regs, Types::U32 low)
{
    return static_cast<Types::U64>(regs[low]) | (static_cast<Types::U64>(regs[low + 1u]) << 32);
}

static float Fixed(Types::U32 value)
{
    const Types::I32 field = static_cast<Types::I32>((value >> 8) << 15) >> 15;

    return static_cast<float>(field) + static_cast<float>(value & 0xFFu) / 256.0f;
}

static bool DestinationView(const Types::U32* regs, const GpuMemory::Space& space, Types::U32 height, Surface::View& view)
{
    const Types::U32 info = regs[GpuRegs::RB_A2D_DEST_BUFFER_INFO];
    const Types::U32 format = info & 0xFFu;
    const Types::U32 bytes = GpuSurface::BytesPerPixel(format);
    const Types::U32 pitch = (regs[GpuRegs::RB_A2D_DEST_BUFFER_PITCH] & 0xFFFFu) << 6;

    if (bytes == 0u || pitch == 0u)
    {
        Unsupported("destination format", info);

        return false;
    }

    const GpuSurface::Target target = GpuSurface::SystemTarget(format, (info >> 8) & 3u, (info >> 10) & 3u, ((info >> 12) & 1u) != 0u,
                                                               (info >> 14) & 3u, Join(regs, GpuRegs::RB_A2D_DEST_BUFFER_BASE), pitch,
                                                               Join(regs, GpuRegs::RB_A2D_DEST_FLAG_BUFFER_BASE),
                                                               (regs[GpuRegs::RB_A2D_DEST_FLAG_BUFFER_PITCH] & 0x7FFu) << 6,
                                                               std::min(pitch / bytes, Surface::MAX_DIMENSION), height);

    return GpuSurface::Open(target, space, view, "2d blit destination");
}

static bool SourceIsGmem(const Types::U32* regs)
{
    const Types::U64 base = Join(regs, GpuRegs::TPL1_A2D_SRC_TEXTURE_BASE);

    return ((regs[GpuRegs::TPL1_A2D_SRC_TEXTURE_INFO] >> 8) & 3u) == GpuRegs::TILE6_2 && base < GpuExec::GMEM_BYTES;
}

static bool SourceView(const Types::U32* regs, const GpuMemory::Space& space, Surface::View& view)
{
    const Types::U32 info = regs[GpuRegs::TPL1_A2D_SRC_TEXTURE_INFO];
    const Types::U32 size = regs[GpuRegs::TPL1_A2D_SRC_TEXTURE_SIZE];
    const Types::U32 format = info & 0xFFu;

    if (SourceIsGmem(regs))
    {
        const Types::U32 bytes = GpuSurface::BytesPerPixel(format);
        const Types::U32 pitch = (regs[GpuRegs::TPL1_A2D_SRC_TEXTURE_PITCH] >> 3) & 0x1FFFFFu;
        const Types::U32 offset = regs[GpuRegs::TPL1_A2D_SRC_TEXTURE_BASE];
        const Types::U32 bin = regs[GpuRegs::GRAS_SC_BIN_CNTL];

        if (bytes == 0u || pitch == 0u || ((info >> 12) & 1u) != 0u)
        {
            Unsupported("gmem source format", info);

            return false;
        }

        const GpuSurface::Target target = GpuSurface::GmemTarget(format, offset, pitch / bytes, ((bin >> 8) & 0x7Fu) << 4);

        return GpuSurface::Open(target, space, view, "2d blit gmem source");
    }

    const GpuSurface::Target target = GpuSurface::SystemTarget(format, (info >> 8) & 3u, (info >> 10) & 3u, ((info >> 12) & 1u) != 0u,
                                                               (info >> 14) & 3u, Join(regs, GpuRegs::TPL1_A2D_SRC_TEXTURE_BASE),
                                                               (regs[GpuRegs::TPL1_A2D_SRC_TEXTURE_PITCH] >> 3) & 0x1FFFFFu,
                                                               Join(regs, GpuRegs::TPL1_A2D_SRC_TEXTURE_FLAG_BASE),
                                                               (regs[GpuRegs::TPL1_A2D_SRC_TEXTURE_FLAG_PITCH] & 0xFFu) << 6, size & 0x7FFFu,
                                                               (size >> 15) & 0x7FFFu);

    return GpuSurface::Open(target, space, view, "2d blit source");
}

static bool MetalCopy(const GpuMemory::Space& space, Surface::View& source, Types::U32 sourceX, Types::U32 sourceY, Surface::View& destination,
                      Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height, Types::U32 samples, Types::U32 mode)
{
    if (!GpuMetal::Enabled()) return false;
    if (!Types::IsOk(Surface::BeginRead(source, sourceX * samples, sourceY, width * samples, height))) return false;
    if (!Types::IsOk(Surface::BeginWrite(destination, x, y, width, height))) return false;

    return GpuMetal::Copy(space, source, sourceX, sourceY, destination, x, y, width, height, samples, 1u, mode);
}

static bool MetalFill(const GpuMemory::Space& space, Surface::View& destination, Types::U32 x, Types::U32 y, Types::U32 width,
                      Types::U32 height, const float rgba[4])
{
    if (!GpuMetal::Enabled()) return false;
    if (!Types::IsOk(Surface::BeginWrite(destination, x, y, width, height))) return false;

    Types::U8 packed[16] = {};

    Surface::PackColor(destination.desc.format, rgba, packed);

    return GpuMetal::Fill(space, destination, x, y, width, height, packed, (1u << destination.bytesPerPixel) - 1u);
}

static bool Fill(const GpuMemory::Space& space, const Types::U32* regs, Surface::View& destination, Types::U32 x, Types::U32 y,
                 Types::U32 width, Types::U32 height, Types::U32 control)
{
    const Types::U32 inputFormat = (control >> 24) & 7u;

    if (inputFormat != 0u)
    {
        Unsupported("solid fill in a non-unorm8 intermediate format", control);

        return false;
    }

    float rgba[4];

    for (Types::U32 component = 0; component < 4u; ++component)
    {
        rgba[component] = static_cast<float>(regs[GpuRegs::RB_A2D_CLEAR_COLOR_DW0 + component] & 0xFFu) / 255.0f;
    }

    if (MetalFill(space, destination, x, y, width, height, rgba))
    {
        ++counters.fills;
        counters.pixels += static_cast<Types::U64>(width) * height;

        return true;
    }

    GpuMetal::Flush();

    if (!Types::IsOk(Surface::Fill(destination, x, y, width, height, rgba)))
    {
        ++counters.refused;
        Unsupported(Surface::LastError(), control);

        return false;
    }

    ++counters.fills;
    counters.pixels += static_cast<Types::U64>(width) * height;

    return true;
}

static bool Scaled(Surface::View& source, Surface::View& destination, float sourceX, float sourceY, float sourceWidth, float sourceHeight,
                   Types::U32 x, Types::U32 y, Types::U32 width, Types::U32 height, bool filter)
{
    const float stepX = sourceWidth / static_cast<float>(width);
    const float stepY = sourceHeight / static_cast<float>(height);
    const Types::U32 maxX = source.desc.width - 1u;
    const Types::U32 maxY = source.desc.height - 1u;

    const HostGpu::Scale scale = { source.desc.width, source.desc.height, width, height,
                                   sourceX, sourceY, stepX, stepY, filter ? 1u : 0u };
    Types::Status status = Types::Status::Ok;

    if (HostGpu::ScaleSurface(source, destination, scale, x, y, status)) return Types::IsOk(status);

    for (Types::U32 row = 0; row < height; ++row)
    {
        for (Types::U32 column = 0; column < width; ++column)
        {
            const float u = sourceX + (static_cast<float>(column) + 0.5f) * stepX - 0.5f;
            const float v = sourceY + (static_cast<float>(row) + 0.5f) * stepY - 0.5f;
            float rgba[4] = { 0.0f, 0.0f, 0.0f, 0.0f };

            if (!filter)
            {
                Types::I32 sx = static_cast<Types::I32>(std::floor(u + 0.5f));
                Types::I32 sy = static_cast<Types::I32>(std::floor(v + 0.5f));

                sx = sx < 0 ? 0 : (sx > static_cast<Types::I32>(maxX) ? static_cast<Types::I32>(maxX) : sx);
                sy = sy < 0 ? 0 : (sy > static_cast<Types::I32>(maxY) ? static_cast<Types::I32>(maxY) : sy);

                Surface::Texel texel;

                if (!Types::IsOk(Surface::FetchTexel(source, static_cast<Types::U32>(sx), static_cast<Types::U32>(sy), texel))) return false;

                std::memcpy(rgba, texel.rgba, sizeof(rgba));
            }
            else
            {
                const float fx = std::floor(u);
                const float fy = std::floor(v);
                const float ax = u - fx;
                const float ay = v - fy;

                for (Types::U32 tap = 0; tap < 4u; ++tap)
                {
                    Types::I32 sx = static_cast<Types::I32>(fx) + static_cast<Types::I32>(tap & 1u);
                    Types::I32 sy = static_cast<Types::I32>(fy) + static_cast<Types::I32>(tap >> 1);

                    sx = sx < 0 ? 0 : (sx > static_cast<Types::I32>(maxX) ? static_cast<Types::I32>(maxX) : sx);
                    sy = sy < 0 ? 0 : (sy > static_cast<Types::I32>(maxY) ? static_cast<Types::I32>(maxY) : sy);

                    Surface::Texel texel;

                    if (!Types::IsOk(Surface::FetchTexel(source, static_cast<Types::U32>(sx), static_cast<Types::U32>(sy), texel))) return false;

                    const float weight = ((tap & 1u) != 0u ? ax : 1.0f - ax) * ((tap >> 1) != 0u ? ay : 1.0f - ay);

                    for (Types::U32 component = 0; component < 4u; ++component) rgba[component] += weight * texel.rgba[component];
                }
            }

            if (!Types::IsOk(Surface::StoreTexel(destination, x + column, y + row, rgba))) return false;
        }
    }

    return true;
}

static bool ResolveSamples(Surface::View& source, Surface::View& destination, Types::U32 sourceX, Types::U32 sourceY, Types::U32 x,
                           Types::U32 y, Types::U32 width, Types::U32 height, Types::U32 samples, bool average)
{
    const Types::U32 bytes = source.bytesPerPixel;

    if (samples == 0u || bytes == 0u) return false;
    if (static_cast<Types::U64>(sourceX) + width > source.desc.width / samples ||
        static_cast<Types::U64>(sourceY) + height > source.desc.height ||
        static_cast<Types::U64>(x) + width > destination.desc.width ||
        static_cast<Types::U64>(y) + height > destination.desc.height)
    {
        return false;
    }

    const Types::U64 gatheredBytes = static_cast<Types::U64>(width) * samples * height * bytes;

    if (gatheredBytes > MAX_BLIT_STAGING_BYTES) return false;

    std::vector<Types::U8> gathered(static_cast<std::size_t>(gatheredBytes));
    std::vector<Types::U8> reduced(static_cast<std::size_t>(width) * height * bytes);

    if (!Types::IsOk(Surface::ReadPixels(source, sourceX * samples, sourceY, width * samples, height, gathered.data(),
                                         static_cast<Types::U64>(width) * samples * bytes)))
    {
        return false;
    }

    for (Types::U64 pixel = 0; pixel < static_cast<Types::U64>(width) * height; ++pixel)
    {
        for (Types::U32 byte = 0; byte < bytes; ++byte)
        {
            Types::U32 sum = 0;

            for (Types::U32 sample = 0; sample < (average ? samples : 1u); ++sample) sum += gathered[(pixel * samples + sample) * bytes + byte];

            reduced[pixel * bytes + byte] = static_cast<Types::U8>(average ? (sum + samples / 2u) / samples : sum);
        }
    }

    return Types::IsOk(Surface::WritePixels(destination, x, y, width, height, reduced.data(), static_cast<Types::U64>(width) * bytes));
}

bool GpuBlit::Execute(GpuExec::Context& context, const GpuMemory::Space& space, const Types::U32* payload, Types::U32 count)
{
    const Types::U32* regs = context.regs;
    const Types::U32 control = regs[GpuRegs::RB_A2D_BLT_CNTL];
    const Types::U32 topLeft = regs[GpuRegs::GRAS_A2D_DEST_TL];
    const Types::U32 bottomRight = regs[GpuRegs::GRAS_A2D_DEST_BR];

    if (count < 1u || (payload[0] & 0xFu) != 3u)
    {
        Unsupported("CP_BLIT operation other than BLIT_OP_SCALE", count > 0u ? payload[0] : 0u);

        return false;
    }

    if ((control & 7u) != 0u || ((control >> 19) & 1u) != 0u || regs[GpuRegs::RB_A2D_PIXEL_CNTL] != 0u)
    {
        Unsupported("rotation, yuv or blending in a 2d blit", control);

        return false;
    }

    Types::I32 x1 = static_cast<Types::I32>(topLeft & 0x3FFFu);
    Types::I32 y1 = static_cast<Types::I32>((topLeft >> 16) & 0x3FFFu);
    Types::I32 x2 = static_cast<Types::I32>(bottomRight & 0x3FFFu);
    Types::I32 y2 = static_cast<Types::I32>((bottomRight >> 16) & 0x3FFFu);
    const Types::I32 fullX1 = x1;
    const Types::I32 fullY1 = y1;
    const Types::I32 fullWidth = x2 - x1 + 1;
    const Types::I32 fullHeight = y2 - y1 + 1;

    if (((control >> 16) & 1u) != 0u)
    {
        const Types::U32 scissorTopLeft = regs[GpuRegs::GRAS_A2D_SCISSOR_TL];
        const Types::U32 scissorBottomRight = regs[GpuRegs::GRAS_A2D_SCISSOR_BR];
        const Types::I32 sx1 = static_cast<Types::I32>(scissorTopLeft & 0x3FFFu);
        const Types::I32 sy1 = static_cast<Types::I32>((scissorTopLeft >> 16) & 0x3FFFu);
        const Types::I32 sx2 = static_cast<Types::I32>(scissorBottomRight & 0x3FFFu);
        const Types::I32 sy2 = static_cast<Types::I32>((scissorBottomRight >> 16) & 0x3FFFu);

        x1 = x1 > sx1 ? x1 : sx1;
        y1 = y1 > sy1 ? y1 : sy1;
        x2 = x2 < sx2 ? x2 : sx2;
        y2 = y2 < sy2 ? y2 : sy2;
    }

    if (x2 < x1 || y2 < y1 || fullWidth <= 0 || fullHeight <= 0) return true;

    const Types::U32 width = static_cast<Types::U32>(x2 - x1 + 1);
    const Types::U32 height = static_cast<Types::U32>(y2 - y1 + 1);

    Surface::View destination;

    if (!DestinationView(regs, space, static_cast<Types::U32>(fullY1 + fullHeight), destination))
    {
        ++counters.refused;

        return false;
    }

    if (((control >> 7) & 1u) != 0u) return Fill(space, regs, destination, static_cast<Types::U32>(x1), static_cast<Types::U32>(y1), width,
                                                  height, control);

    Surface::View source;

    if (!SourceView(regs, space, source))
    {
        ++counters.refused;

        return false;
    }

    const Types::U32 window = SourceIsGmem(regs) ? regs[GpuRegs::TPL1_A2D_WINDOW_OFFSET] : 0u;
    const float windowX = static_cast<float>(window & 0x3FFFu);
    const float windowY = static_cast<float>((window >> 16) & 0x3FFFu);
    const float sourceX1 = Fixed(regs[GpuRegs::GRAS_A2D_SRC_XMIN]) - windowX;
    const float sourceX2 = Fixed(regs[GpuRegs::GRAS_A2D_SRC_XMAX]) - windowX;
    const float sourceY1 = Fixed(regs[GpuRegs::GRAS_A2D_SRC_YMIN]) - windowY;
    const float sourceY2 = Fixed(regs[GpuRegs::GRAS_A2D_SRC_YMAX]) - windowY;
    const float sourceWidth = sourceX2 - sourceX1 + 1.0f;
    const float sourceHeight = sourceY2 - sourceY1 + 1.0f;
    const bool sameSize = sourceWidth == static_cast<float>(fullWidth) && sourceHeight == static_cast<float>(fullHeight);
    const bool integral = sourceX1 == std::floor(sourceX1) && sourceY1 == std::floor(sourceY1);

    const float firstX = sourceX1 + static_cast<float>(x1 - fullX1);
    const float firstY = sourceY1 + static_cast<float>(y1 - fullY1);

    const Types::U32 sourceSamples = SourceIsGmem(regs) ? 1u << ((regs[GpuRegs::TPL1_A2D_SRC_TEXTURE_INFO] >> 14) & 3u) : 1u;

    if (sourceSamples > 1u)
    {
        if (!sameSize || !integral || source.desc.format != destination.desc.format || firstX < 0.0f || firstY < 0.0f)
        {
            Unsupported("scaled or converting multisample resolve", control);

            return false;
        }

        const bool average = ((regs[GpuRegs::TPL1_A2D_SRC_TEXTURE_INFO] >> 18) & 1u) != 0u;

        if (MetalCopy(space, source, static_cast<Types::U32>(firstX), static_cast<Types::U32>(firstY), destination, static_cast<Types::U32>(x1),
                      static_cast<Types::U32>(y1), width, height, sourceSamples,
                      average ? GpuMetalMsl::COPY_AVERAGE : GpuMetalMsl::COPY_FIRST_SAMPLE))
        {
            ++counters.copies;
            counters.pixels += static_cast<Types::U64>(width) * height;

            return true;
        }

        GpuMetal::Flush();

        if (!ResolveSamples(source, destination, static_cast<Types::U32>(firstX), static_cast<Types::U32>(firstY), static_cast<Types::U32>(x1),
                            static_cast<Types::U32>(y1), width, height, sourceSamples, average))
        {
            ++counters.refused;
            Unsupported(Surface::LastError(), control);

            return false;
        }

        ++counters.copies;
        counters.pixels += static_cast<Types::U64>(width) * height;

        return true;
    }

    if (sameSize && integral && source.desc.format == destination.desc.format && firstX >= 0.0f && firstY >= 0.0f)
    {
        const Types::U32 sx = static_cast<Types::U32>(firstX);
        const Types::U32 sy = static_cast<Types::U32>(firstY);

        if (MetalCopy(space, source, sx, sy, destination, static_cast<Types::U32>(x1), static_cast<Types::U32>(y1), width, height, 1u,
                      GpuMetalMsl::COPY_DUPLICATE))
        {
            ++counters.copies;
            counters.pixels += static_cast<Types::U64>(width) * height;

            return true;
        }

        GpuMetal::Flush();

        const Types::Status status = Surface::CopyRect(source, sx, sy, destination, static_cast<Types::U32>(x1), static_cast<Types::U32>(y1),
                                                       width, height);

        if (!Types::IsOk(status))
        {
            ++counters.refused;
            Unsupported(Surface::LastError(), control);

            return false;
        }

        ++counters.copies;
        counters.pixels += static_cast<Types::U64>(width) * height;

        return true;
    }

    const float stepX = sourceWidth / static_cast<float>(fullWidth);
    const float stepY = sourceHeight / static_cast<float>(fullHeight);
    const bool filter = ((regs[GpuRegs::TPL1_A2D_SRC_TEXTURE_INFO] >> 16) & 1u) != 0u;

    GpuMetal::Flush();

    if (!Scaled(source, destination, sourceX1 + static_cast<float>(x1 - fullX1) * stepX, sourceY1 + static_cast<float>(y1 - fullY1) * stepY,
                static_cast<float>(width) * stepX, static_cast<float>(height) * stepY, static_cast<Types::U32>(x1),
                static_cast<Types::U32>(y1), width, height, filter))
    {
        ++counters.refused;
        Unsupported(Surface::LastError(), control);

        return false;
    }

    ++counters.scaled;
    counters.pixels += static_cast<Types::U64>(width) * height;

    return true;
}

const GpuBlit::Counters& GpuBlit::Totals()
{
    return counters;
}

void GpuBlit::ResetTotals()
{
    counters = {};
    unsupportedLog = 0u;
}
