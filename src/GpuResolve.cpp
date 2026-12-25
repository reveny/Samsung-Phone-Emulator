#include "GpuResolve.hpp"

#include "GpuMetal.hpp"
#include "GpuMetalMsl.hpp"
#include "GpuRegs.hpp"
#include "GpuSurface.hpp"
#include "Log.hpp"
#include "Surface.hpp"

#include <algorithm>
#include <cstring>
#include <vector>

static constexpr Types::U64 MAX_RESOLVE_STAGING_BYTES = 256ull * 1024ull * 1024ull;

static GpuResolve::Counters counters;
static Types::U32 unsupportedLog;

static void Unsupported(const GpuResolve::Operation& operation, const char* why)
{
    ++counters.unsupported;

    if (unsupportedLog >= 16u) return;

    ++unsupportedLog;

    LOG_WARN(Log::Category::Device, "gpu: resolve type %u depth %u buffer %u format 0x%x tile %u samples %u not executed: %s",
             operation.type, operation.depth ? 1u : 0u, operation.bufferId, operation.format, operation.tileMode, operation.samples,
             why);
}

static bool DepthFormat(Types::U32 format)
{
    return format == GpuRegs::FMT6_Z24_UNORM_S8_UINT || format == GpuRegs::FMT6_Z24_UNORM_S8_UINT_AS_R8G8B8A8 ||
           format == Surface::FMT6_Z24_UINT_S8_UINT;
}

GpuResolve::Operation GpuResolve::Decode(const GpuExec::Context& context)
{
    const Types::U32* regs = context.regs;
    const Types::U32 op = regs[GpuRegs::RB_RESOLVE_OPERATION];
    const Types::U32 info = regs[GpuRegs::RB_RESOLVE_SYSTEM_BUFFER_INFO];
    const Types::U32 topLeft = regs[GpuRegs::RB_RESOLVE_CNTL_1];
    const Types::U32 bottomRight = regs[GpuRegs::RB_RESOLVE_CNTL_2];
    const Types::U32 offset = regs[GpuRegs::RB_RESOLVE_WINDOW_OFFSET];
    const Types::U32 bin = regs[GpuRegs::RB_RESOLVE_CNTL_3];

    GpuResolve::Operation operation = {};
    operation.type = op & 3u;
    operation.sampleZero = ((op >> 2) & 1u) != 0u;
    operation.depth = ((op >> 3) & 1u) != 0u;
    operation.clearMask = (op >> 4) & 0xFu;
    operation.bufferId = (op >> 12) & 0xFu;
    operation.clearToGmem = (regs[GpuRegs::RB_CLEAR_TARGET] & 1u) != 0u;
    operation.x1 = topLeft & 0x3FFFu;
    operation.y1 = (topLeft >> 16) & 0x3FFFu;
    operation.x2 = bottomRight & 0x3FFFu;
    operation.y2 = (bottomRight >> 16) & 0x3FFFu;
    operation.surfaceHeight = operation.y2 + 1u;
    operation.offsetX = offset & 0x3FFFu;
    operation.offsetY = (offset >> 16) & 0x3FFFu;
    operation.binWidth = (bin & 0x3Fu) << 5;
    operation.binHeight = ((bin >> 8) & 0x7Fu) << 4;
    operation.gmemOffset = regs[GpuRegs::RB_RESOLVE_GMEM_BUFFER_BASE] & ~0xFFFu;
    operation.gmemSamples = 1u << ((regs[GpuRegs::RB_RESOLVE_GMEM_BUFFER_INFO] >> 3) & 3u);
    operation.samples = (info >> 3) & 3u;
    operation.format = (info >> 7) & 0xFFu;
    operation.tileMode = info & 3u;
    operation.swap = (info >> 5) & 3u;
    operation.ubwc = ((info >> 2) & 1u) != 0u;
    operation.base = static_cast<Types::U64>(regs[GpuRegs::RB_RESOLVE_SYSTEM_BUFFER_BASE]) |
                     (static_cast<Types::U64>(regs[GpuRegs::RB_RESOLVE_SYSTEM_BUFFER_BASE + 1u]) << 32);
    operation.pitch = (regs[GpuRegs::RB_RESOLVE_SYSTEM_BUFFER_PITCH] & 0xFFFFu) << 6;
    operation.flagBase = static_cast<Types::U64>(regs[GpuRegs::RB_RESOLVE_SYSTEM_FLAG_BUFFER_BASE]) |
                         (static_cast<Types::U64>(regs[GpuRegs::RB_RESOLVE_SYSTEM_FLAG_BUFFER_BASE + 1u]) << 32);
    operation.flagPitch = (regs[GpuRegs::RB_RESOLVE_SYSTEM_FLAG_BUFFER_PITCH] & 0x7FFu) << 6;

    for (Types::U32 index = 0; index < 4u; ++index) operation.clear[index] = regs[GpuRegs::RB_RESOLVE_CLEAR_COLOR_DW0 + index];

    return operation;
}

static bool DepthLike(const GpuResolve::Operation& operation)
{
    return operation.depth || DepthFormat(operation.format);
}

static Types::U32 ViewFormat(const GpuResolve::Operation& operation)
{
    if (!DepthLike(operation)) return operation.format;

    return GpuSurface::BytesPerPixel(operation.format) == 2u ? GpuRegs::FMT6_8_8_UNORM : GpuRegs::FMT6_8_8_8_8_UNORM;
}

static bool SystemView(const GpuResolve::Operation& operation, const GpuMemory::Space& space, Surface::View& view)
{
    const Types::U32 bytes = GpuSurface::BytesPerPixel(operation.format);

    if (bytes == 0u || operation.pitch == 0u) return false;

    const GpuSurface::Target target = GpuSurface::SystemTarget(ViewFormat(operation), operation.tileMode, operation.swap, operation.ubwc,
                                                               operation.samples, operation.base, operation.pitch, operation.flagBase,
                                                               operation.flagPitch, std::min(operation.pitch / bytes, Surface::MAX_DIMENSION),
                                                               operation.surfaceHeight);

    return GpuSurface::Open(target, space, view, "resolve system buffer");
}

static bool GmemView(const GpuResolve::Operation& operation, const GpuMemory::Space& space, Surface::View& view)
{
    const GpuSurface::Target target = GpuSurface::GmemTarget(ViewFormat(operation), operation.gmemOffset,
                                                             operation.binWidth * operation.gmemSamples, operation.binHeight);

    return GpuSurface::Open(target, space, view, "resolve gmem buffer");
}

static GpuResolve::Operation ClipToBin(const GpuResolve::Operation& input)
{
    GpuResolve::Operation operation = input;

    if (operation.binWidth == 0u || operation.binHeight == 0u) return operation;

    const Types::U32 right = operation.offsetX + operation.binWidth - 1u;
    const Types::U32 bottom = operation.offsetY + operation.binHeight - 1u;

    if (operation.x1 < operation.offsetX) operation.x1 = operation.offsetX;
    if (operation.y1 < operation.offsetY) operation.y1 = operation.offsetY;
    if (operation.x2 > right) operation.x2 = right;
    if (operation.y2 > bottom) operation.y2 = bottom;

    return operation;
}

static bool GmemRect(const GpuResolve::Operation& operation, Types::U32& x, Types::U32& y, Types::U32& width, Types::U32& height)
{
    if (operation.x1 < operation.offsetX || operation.y1 < operation.offsetY) return false;

    x = operation.x1 - operation.offsetX;
    y = operation.y1 - operation.offsetY;
    width = operation.x2 - operation.x1 + 1u;
    height = operation.y2 - operation.y1 + 1u;

    return x + width <= operation.binWidth && y + height <= operation.binHeight;
}

static Types::U32 ByteMask(const GpuResolve::Operation& operation, Types::U32 bytes)
{
    const Types::U32 fullMask = bytes >= 32u ? ~0u : (1u << bytes) - 1u;

    if (DepthLike(operation))
    {
        if (DepthFormat(operation.format))
        {
            Types::U32 mask = 0u;

            if ((operation.clearMask & 1u) != 0u) mask |= 0x7u;
            if ((operation.clearMask & 2u) != 0u) mask |= 0x8u;

            return mask & fullMask;
        }

        return (operation.clearMask & 1u) != 0u ? fullMask : 0u;
    }

    if (operation.clearMask == 0u) return 0u;

    Types::U32 bits[4] = {};
    Types::U32 numeric = 0u;
    const Types::U32 components = Surface::ComponentCount(operation.format);

    if (components != 0u && Surface::ComponentLayout(operation.format, bits, numeric))
    {
        Types::U32 mask = 0u;
        Types::U32 bitOffset = 0u;

        for (Types::U32 component = 0u; component < components && component < 4u; ++component)
        {
            const Types::U32 width = bits[component];

            if (width != 0u && ((operation.clearMask >> component) & 1u) != 0u)
            {
                const Types::U32 firstByte = bitOffset / 8u;
                const Types::U32 lastByte = (bitOffset + width - 1u) / 8u;

                for (Types::U32 byte = firstByte; byte <= lastByte && byte < bytes; ++byte) mask |= 1u << byte;
            }

            bitOffset += width;
        }

        if (operation.format == Surface::FMT6_A8_UNORM && ((operation.clearMask >> 3u) & 1u) != 0u) mask |= 1u;

        return mask & fullMask;
    }

    return operation.clearMask & fullMask;
}

static bool ClearView(const GpuMemory::Space& space, const GpuResolve::Operation& operation, Surface::View& view, Types::U32 x,
                      Types::U32 y, Types::U32 width, Types::U32 height)
{
    const Types::U32 bytes = view.bytesPerPixel;
    Types::U8 packed[16];

    if (bytes == 0u || bytes > sizeof(packed)) return false;

    const Types::U32 fullMask = (1u << bytes) - 1u;
    const Types::U32 mask = ByteMask(operation, bytes);

    std::memcpy(packed, operation.clear, sizeof(packed));

    if (mask != 0u && GpuMetal::Enabled())
    {
        if (mask != fullMask && !Types::IsOk(Surface::BeginRead(view, x, y, width, height))) return false;
        if (!Types::IsOk(Surface::BeginWrite(view, x, y, width, height))) return false;
        if (GpuMetal::Fill(space, view, x, y, width, height, packed, mask)) return true;

        GpuMetal::Flush();
    }

    std::vector<Types::U8> row(static_cast<std::size_t>(width) * bytes);

    if (mask == fullMask)
    {
        for (Types::U32 column = 0; column < width; ++column) std::memcpy(row.data() + column * bytes, packed, bytes);

        return Types::IsOk(Surface::WritePixels(view, x, y, width, height, row.data(), 0u));
    }

    if (mask == 0u) return true;

    for (Types::U32 line = 0; line < height; ++line)
    {
        if (!Types::IsOk(Surface::ReadPixels(view, x, y + line, width, 1u, row.data(), row.size()))) return false;

        for (Types::U32 column = 0; column < width; ++column)
        {
            for (Types::U32 byte = 0; byte < bytes; ++byte)
            {
                if (((mask >> byte) & 1u) != 0u) row[column * bytes + byte] = packed[byte];
            }
        }

        if (!Types::IsOk(Surface::WritePixels(view, x, y + line, width, 1u, row.data(), row.size()))) return false;
    }

    return true;
}

static bool Load(const GpuMemory::Space& space, const GpuResolve::Operation& operation, Surface::View& system, Surface::View& gmem,
                 Types::U32 gx, Types::U32 gy, Types::U32 width, Types::U32 height)
{
    const Types::U32 bytes = system.bytesPerPixel;
    const Types::U32 samples = operation.gmemSamples;

    if (GpuMetal::Enabled())
    {
        if (!Types::IsOk(Surface::BeginRead(system, operation.x1, operation.y1, width, height))) return false;
        if (!Types::IsOk(Surface::BeginWrite(gmem, gx * samples, gy, width * samples, height))) return false;
        if (GpuMetal::Copy(space, system, operation.x1, operation.y1, gmem, gx, gy, width, height, 1u, samples, GpuMetalMsl::COPY_DUPLICATE))
        {
            return true;
        }

        GpuMetal::Flush();
    }
    if (samples == 0u || static_cast<Types::U64>(width) * height * bytes * samples > MAX_RESOLVE_STAGING_BYTES) return false;

    std::vector<Types::U8> source(static_cast<std::size_t>(width) * height * bytes);
    std::vector<Types::U8> expanded(source.size() * samples);

    if (!Types::IsOk(Surface::ReadPixels(system, operation.x1, operation.y1, width, height, source.data(),
                                         static_cast<Types::U64>(width) * bytes)))
    {
        return false;
    }

    for (Types::U64 pixel = 0; pixel < static_cast<Types::U64>(width) * height; ++pixel)
    {
        for (Types::U32 sample = 0; sample < samples; ++sample)
        {
            std::memcpy(expanded.data() + (pixel * samples + sample) * bytes, source.data() + pixel * bytes, bytes);
        }
    }

    return Types::IsOk(Surface::WritePixels(gmem, gx * samples, gy, width * samples, height, expanded.data(),
                                            static_cast<Types::U64>(width) * samples * bytes));
}

static bool Store(const GpuMemory::Space& space, const GpuResolve::Operation& operation, Surface::View& system, Surface::View& gmem,
                  Types::U32 gx, Types::U32 gy, Types::U32 width, Types::U32 height)
{
    const Types::U32 bytes = system.bytesPerPixel;
    const Types::U32 samples = operation.gmemSamples;
    const bool average = samples > 1u && !operation.sampleZero && !DepthLike(operation);

    if (GpuMetal::Enabled())
    {
        if (!Types::IsOk(Surface::BeginRead(gmem, gx * samples, gy, width * samples, height))) return false;
        if (!Types::IsOk(Surface::BeginWrite(system, operation.x1, operation.y1, width, height))) return false;
        if (GpuMetal::Copy(space, gmem, gx, gy, system, operation.x1, operation.y1, width, height, samples, 1u,
                           average ? GpuMetalMsl::COPY_AVERAGE : GpuMetalMsl::COPY_FIRST_SAMPLE))
        {
            return true;
        }

        GpuMetal::Flush();
    }

    if (samples == 0u || static_cast<Types::U64>(width) * height * bytes * samples > MAX_RESOLVE_STAGING_BYTES) return false;

    std::vector<Types::U8> source(static_cast<std::size_t>(width) * height * bytes * samples);
    std::vector<Types::U8> reduced(static_cast<std::size_t>(width) * height * bytes);

    if (!Types::IsOk(Surface::ReadPixels(gmem, gx * samples, gy, width * samples, height, source.data(),
                                         static_cast<Types::U64>(width) * samples * bytes)))
    {
        return false;
    }

    for (Types::U64 pixel = 0; pixel < static_cast<Types::U64>(width) * height; ++pixel)
    {
        for (Types::U32 byte = 0; byte < bytes; ++byte)
        {
            if (!average)
            {
                reduced[pixel * bytes + byte] = source[pixel * samples * bytes + byte];
                continue;
            }

            Types::U32 sum = 0;

            for (Types::U32 sample = 0; sample < samples; ++sample) sum += source[(pixel * samples + sample) * bytes + byte];

            reduced[pixel * bytes + byte] = static_cast<Types::U8>((sum + samples / 2u) / samples);
        }
    }

    return Types::IsOk(Surface::WritePixels(system, operation.x1, operation.y1, width, height, reduced.data(),
                                            static_cast<Types::U64>(width) * bytes));
}

bool GpuResolve::Execute(GpuExec::Context& context, const GpuMemory::Space& space, Types::U32 marker, Types::U32 mask)
{
    GpuResolve::Operation operation = GpuResolve::Decode(context);

    if (operation.x2 < operation.x1 || operation.y2 < operation.y1) return true;

    const Types::U32 bytes = GpuSurface::BytesPerPixel(operation.format);
    const bool usesSystem = !(operation.type == GpuResolve::TYPE_CLEAR && operation.clearToGmem);

    if (bytes == 0u)
    {
        Unsupported(operation, "format without a known size");

        return false;
    }

    if (DepthLike(operation) && bytes != 4u && bytes != 2u)
    {
        Unsupported(operation, "depth or stencil format other than 16-bit or 32-bit");

        return false;
    }

    if (usesSystem && operation.samples != 0u)
    {
        Unsupported(operation, "multisampled system-memory buffer");

        return false;
    }

    if (operation.type == GpuResolve::TYPE_CLEAR && !operation.clearToGmem)
    {
        Surface::View view;

        if (!SystemView(operation, space, view))
        {
            ++counters.refused;

            return false;
        }

        const Types::U32 width = operation.x2 - operation.x1 + 1u;
        const Types::U32 height = operation.y2 - operation.y1 + 1u;

        if (!ClearView(space, operation, view, operation.x1, operation.y1, width, height))
        {
            ++counters.refused;
            Unsupported(operation, Surface::LastError());

            return false;
        }

        ++counters.sysmemClears;
        counters.pixels += static_cast<Types::U64>(width) * height;

        return true;
    }

    operation = ClipToBin(operation);

    if (operation.x2 < operation.x1 || operation.y2 < operation.y1) return true;

    Types::U32 gx = 0;
    Types::U32 gy = 0;
    Types::U32 gw = 0;
    Types::U32 gh = 0;

    if (!GmemRect(operation, gx, gy, gw, gh))
    {
        Unsupported(operation, "rectangle outside the bin");

        return false;
    }

    Surface::View gmemView;

    if (!GmemView(operation, space, gmemView))
    {
        ++counters.refused;

        return false;
    }

    if (operation.type == GpuResolve::TYPE_CLEAR)
    {
        if (!ClearView(space, operation, gmemView, gx * operation.gmemSamples, gy, gw * operation.gmemSamples, gh))
        {
            ++counters.refused;
            Unsupported(operation, Surface::LastError());

            return false;
        }

        if (DepthLike(operation)) ++counters.depthGmemOperations;
        else ++counters.gmemClears;

        counters.pixels += static_cast<Types::U64>(gw) * gh;

        return true;
    }

    Surface::View systemView;

    if (!SystemView(operation, space, systemView))
    {
        ++counters.refused;

        return false;
    }

    bool done = false;

    if (operation.type == GpuResolve::TYPE_LOAD)
    {
        done = Load(space, operation, systemView, gmemView, gx, gy, gw, gh);

        if (done) ++counters.loads;
    }
    else
    {
        done = Store(space, operation, systemView, gmemView, gx, gy, gw, gh);

        if (done) ++counters.stores;

        if (done && operation.type == GpuResolve::TYPE_STORE_AND_CLEAR)
        {
            done = ClearView(space, operation, gmemView, gx * operation.gmemSamples, gy, gw * operation.gmemSamples, gh);
        }
    }

    if (!done)
    {
        ++counters.refused;
        Unsupported(operation, Surface::LastError());

        return false;
    }

    if (DepthLike(operation)) ++counters.depthGmemOperations;

    counters.pixels += static_cast<Types::U64>(gw) * gh;

    return true;
}

const GpuResolve::Counters& GpuResolve::Totals()
{
    return counters;
}

void GpuResolve::ResetTotals()
{
    counters = {};
    unsupportedLog = 0u;
}
