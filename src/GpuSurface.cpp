#include "GpuSurface.hpp"

#include "GpuExec.hpp"
#include "GpuRegs.hpp"
#include "Log.hpp"

#include <cstdio>
#include <mutex>

static std::mutex refusalMutex;
static Types::U64 refusals;
static Types::U32 refusalLog;
static char lastRefusal[512];

static Types::Status AccessRead(void* context, Types::U64 address, void* destination, Types::U64 length)
{
    const GpuMemory::Space* space = static_cast<const GpuMemory::Space*>(context);

    return GpuMemory::Read(*space, address, destination, length) ? Types::Status::Ok : Types::Status::Unmapped;
}

static Types::Status AccessWrite(void* context, Types::U64 address, const void* source, Types::U64 length)
{
    const GpuMemory::Space* space = static_cast<const GpuMemory::Space*>(context);

    return GpuMemory::Write(*space, address, source, length) ? Types::Status::Ok : Types::Status::Unmapped;
}

Surface::Access GpuSurface::AccessFor(const GpuMemory::Space* space)
{
    Surface::Access access = {};
    access.read = AccessRead;
    access.write = AccessWrite;
    access.context = const_cast<GpuMemory::Space*>(space);

    return access;
}

GpuSurface::Target GpuSurface::SystemTarget(Types::U32 format, Types::U32 tileMode, Types::U32 swap, bool ubwc,
                                            Types::U32 samplesField, Types::U64 base, Types::U32 pitch, Types::U64 flagBase,
                                            Types::U32 flagPitch, Types::U32 width, Types::U32 height)
{
    GpuSurface::Target target = {};
    target.desc.address = base;
    target.desc.format = format;
    target.desc.tileMode = tileMode;
    target.desc.ubwc = ubwc;
    target.desc.flagAddress = ubwc ? flagBase : 0ull;
    target.desc.flagPitch = ubwc ? flagPitch : 0u;
    target.desc.pitch = pitch;
    target.desc.width = width;
    target.desc.height = height;
    target.desc.samples = 1u << (samplesField & 3u);
    target.desc.swap = swap;
    target.desc.bank = Surface::A740_BANK_CONFIG;
    target.gmem = false;

    return target;
}

GpuSurface::Target GpuSurface::GmemTarget(Types::U32 format, Types::U32 offset, Types::U32 binWidth, Types::U32 binHeight)
{
    GpuSurface::Target target = {};
    target.desc.address = GpuExec::GMEM_IOVA + offset;
    target.desc.format = format;
    target.desc.tileMode = GpuRegs::TILE6_LINEAR;
    target.desc.ubwc = false;
    target.desc.pitch = binWidth * GpuSurface::BytesPerPixel(format);
    target.desc.width = binWidth;
    target.desc.height = binHeight;
    target.desc.samples = 1u;
    target.desc.swap = 0u;
    target.desc.bank = Surface::A740_BANK_CONFIG;
    target.gmem = true;

    return target;
}

bool GpuSurface::Open(const GpuSurface::Target& target, const GpuMemory::Space& space, Surface::View& view, const char* purpose)
{
    if (target.gmem)
    {
        const Types::U64 end = (target.desc.address - GpuExec::GMEM_IOVA) + static_cast<Types::U64>(target.desc.pitch) * target.desc.height;

        if (end > GpuExec::GMEM_BYTES)
        {
            std::lock_guard<std::mutex> lock(refusalMutex);

            ++refusals;
            std::snprintf(lastRefusal, sizeof(lastRefusal), "%s: gmem surface ends at 0x%llx, beyond the %llu byte gmem", purpose,
                          static_cast<unsigned long long>(end), static_cast<unsigned long long>(GpuExec::GMEM_BYTES));

            if (refusalLog < 16u)
            {
                ++refusalLog;
                LOG_WARN(Log::Category::Device, "gpu: %s", lastRefusal);
            }

            return false;
        }
    }

    const Types::Status status = Surface::Open(target.desc, GpuSurface::AccessFor(&space), view);

    if (Types::IsOk(status)) return true;

    std::lock_guard<std::mutex> lock(refusalMutex);

    ++refusals;
    std::snprintf(lastRefusal, sizeof(lastRefusal), "%s: %s", purpose, Surface::LastError());

    if (refusalLog < 16u)
    {
        ++refusalLog;
        LOG_WARN(Log::Category::Device, "gpu: %s refused by the surface layer: %s", purpose, Surface::LastError());
    }

    return false;
}

Types::U32 GpuSurface::BytesPerPixel(Types::U32 format)
{
    if (format == GpuRegs::FMT6_Z24_UNORM_S8_UINT || format == GpuRegs::FMT6_Z24_UNORM_S8_UINT_AS_R8G8B8A8) return 4u;

    return Surface::BytesPerPixel(format);
}

Types::U64 GpuSurface::Refusals()
{
    return refusals;
}

const char* GpuSurface::LastRefusal()
{
    return lastRefusal;
}

void GpuSurface::ResetCounters()
{
    refusals = 0u;
    refusalLog = 0u;
    lastRefusal[0] = '\0';
}
