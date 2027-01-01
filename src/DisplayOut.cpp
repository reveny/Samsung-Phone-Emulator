#include "DisplayOut.hpp"

#include "Clock.hpp"
#include "Log.hpp"
#include "Png.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <sys/stat.h>

static constexpr Types::U64 FNV_OFFSET_BASIS = 0xCBF29CE484222325ull;
static constexpr Types::U64 FNV_PRIME = 0x00000100000001B3ull;
static constexpr Types::U32 REFUSAL_KINDS = 32u;
static constexpr Types::U32 PATH_SLACK = 160u;

static const char* const PIPE_NAMES[Mdss::SSPP_COUNT] =
{
    "VIG0", "VIG1", "VIG2", "VIG3", "DMA0", "DMA1", "DMA2", "DMA3", "DMA4", "DMA5"
};

static const char* const MAPPING_NAMES[3] = { "not-attached", "translated", "faulted" };

static char gDirectory[DisplayOut::PATH_CAPACITY];
static std::FILE* gIndex;
static bool gActive;
static Types::U64 gIntervalNanos;
static Types::U64 gLastCapturedCommit;
static Types::U64 gLastCaptureNanos;
static bool gCapturedOnce;
static Types::U64 gLastHash;
static Types::U32 gCaptures;
static Types::U32 gFramesWritten;
static Types::U32 gDuplicates;
static Types::U32 gLastWrittenFrame;
static Types::Status gLastStatus = Types::Status::NotFound;
static bool gRefusalWarned[REFUSAL_KINDS];
static bool gUnreachableWarned;
static Types::U8* gFrame;
static Types::U64 gFrameCapacity;
static Mdss::Composition gComposition;
static Scanout::Report gReport;

const char* DisplayOut::PipeName(Types::U32 pipe)
{
    if (pipe >= Mdss::SSPP_COUNT) return "none";

    return PIPE_NAMES[pipe];
}

Types::U64 DisplayOut::FrameHash(const Types::U8* rgba, Types::U64 length)
{
    Types::U64 hash = FNV_OFFSET_BASIS;

    for (Types::U64 index = 0; index < length; ++index)
    {
        hash ^= rgba[index];
        hash *= FNV_PRIME;
    }

    return hash;
}

static const char* MappingName(Smmu::Mapping mapping)
{
    const Types::U32 index = static_cast<Types::U32>(mapping);

    if (index >= 3u) return "unknown";

    return MAPPING_NAMES[index];
}

Types::Status DisplayOut::Start(const char* directory, Types::U64 intervalNanos)
{
    if (!directory || directory[0] == 0) return Types::Status::InvalidArgument;
    if (std::strlen(directory) + 32u >= DisplayOut::PATH_CAPACITY) return Types::Status::InvalidArgument;
    if (gActive) DisplayOut::Stop();

    if (::mkdir(directory, 0755) != 0 && errno != EEXIST)
    {
        LOG_ERROR(Log::Category::Device, "display-out: cannot create %s (%s)", directory, std::strerror(errno));

        return Types::Status::NotFound;
    }

    std::snprintf(gDirectory, sizeof(gDirectory), "%s", directory);

    char indexPath[DisplayOut::PATH_CAPACITY + PATH_SLACK];

    std::snprintf(indexPath, sizeof(indexPath), "%s/%s", gDirectory, DisplayOut::INDEX_NAME);

    gIndex = std::fopen(indexPath, "w");

    if (!gIndex)
    {
        LOG_ERROR(Log::Category::Device, "display-out: cannot open %s (%s)", indexPath, std::strerror(errno));

        return Types::Status::NotFound;
    }

    std::fprintf(gIndex, "capture\tguest_ns\tcommit\tcommit_ns\tsize\tstatus\trefusal\tfile\thash\tctl\tlayers\n");
    std::fflush(gIndex);

    gActive = true;
    gIntervalNanos = intervalNanos;
    gLastCapturedCommit = 0;
    gLastCaptureNanos = 0;
    gCapturedOnce = false;
    gLastHash = 0;
    gCaptures = 0;
    gFramesWritten = 0;
    gDuplicates = 0;
    gLastWrittenFrame = 0;
    gLastStatus = Types::Status::NotFound;
    gUnreachableWarned = false;

    for (Types::U32 index = 0; index < REFUSAL_KINDS; ++index) gRefusalWarned[index] = false;

    LOG_INFO(Log::Category::Device, "display-out: writing scanout frames to %s at most every %llu ms of guest time", gDirectory,
             static_cast<unsigned long long>(intervalNanos / 1000000ull));

    return Types::Status::Ok;
}

void DisplayOut::Stop()
{
    if (!gActive) return;

    if (Mdss::CommitCount() != gLastCapturedCommit) DisplayOut::Capture();

    LOG_INFO(Log::Category::Device, "display-out: %u captures, %u frames written, %u unchanged, last commit %llu", gCaptures,
             gFramesWritten, gDuplicates, static_cast<unsigned long long>(Mdss::CommitCount()));

    if (gIndex) std::fclose(gIndex);

    std::free(gFrame);

    gIndex = nullptr;
    gFrame = nullptr;
    gFrameCapacity = 0;
    gActive = false;
}

bool DisplayOut::Active()
{
    return gActive;
}

void DisplayOut::Poll()
{
    if (!gActive) return;
    if (Mdss::CommitCount() == gLastCapturedCommit) return;

    const Types::U64 now = Clock::GuestNanos();

    if (gCapturedOnce && now - gLastCaptureNanos < gIntervalNanos) return;

    DisplayOut::Capture();
}

static void DescribeLayers(char* text, Types::U64 capacity)
{
    Types::U64 used = 0;

    text[0] = 0;

    for (Types::U32 index = 0; index < gComposition.layerCount && used + 1u < capacity; ++index)
    {
        const Mdss::Layer& layer = gComposition.layers[index];
        const Scanout::LayerReport& layerReport = gReport.layers[index];
        int written = 0;

        if (layer.kind == Mdss::LayerKind::ColorFill)
        {
            written = std::snprintf(text + used, capacity - used,
                                    "%sfill lm%u stage=%u out=%u,%u,%ux%u blend=0x%x alpha=%u/%u color=0x%08x,0x%08x refusal=%s",
                                    index == 0u ? "" : " | ", gComposition.mixers[layer.mixer].index, layer.stage, layer.outX,
                                    layer.outY, layer.outWidth, layer.outHeight, layer.blendOp, layer.foregroundAlpha,
                                    layer.backgroundAlpha, layer.fillColor0, layer.fillColor1,
                                    Scanout::RefusalName(layerReport.refusal));
        }
        else
        {
            written = std::snprintf(text + used, capacity - used,
                                    "%s%s.r%u lm%u stage=%u fmt=0x%08x unpack=0x%08x op=0x%08x addr=0x%llx meta=0x%llx pitch=%u,%u "
                                    "src=%u,%u,%ux%u out=%u,%u,%ux%u blend=0x%x alpha=%u/%u map=%s pa=0x%llx unreachable=%u "
                                    "refusal=%s",
                                    index == 0u ? "" : " | ", DisplayOut::PipeName(layer.pipe), layer.rect,
                                    gComposition.mixers[layer.mixer].index, layer.stage, layer.format, layer.unpack, layer.opMode,
                                    static_cast<unsigned long long>(layer.colorAddress),
                                    static_cast<unsigned long long>(layer.metaAddress), layer.colorPitch, layer.metaPitch,
                                    layer.srcX, layer.srcY, layer.srcWidth, layer.srcHeight, layer.outX, layer.outY,
                                    layer.outWidth, layer.outHeight, layer.blendOp, layer.foregroundAlpha, layer.backgroundAlpha,
                                    MappingName(layerReport.mapping), static_cast<unsigned long long>(layerReport.physical),
                                    layerReport.unreachableChunks, Scanout::RefusalName(layerReport.refusal));
        }

        if (written < 0) break;

        used += static_cast<Types::U64>(written);

        if (used >= capacity) used = capacity - 1u;
    }
}

static void WarnOnce()
{
    for (Types::U32 index = 0; index < gReport.layerCount; ++index)
    {
        const Scanout::Refusal refusal = gReport.layers[index].refusal;
        const Types::U32 kind = static_cast<Types::U32>(refusal);

        if (refusal == Scanout::Refusal::None || kind >= REFUSAL_KINDS || gRefusalWarned[kind]) continue;

        gRefusalWarned[kind] = true;

        const Mdss::Layer& layer = gComposition.layers[index];

        LOG_WARN(Log::Category::Device,
                 "display-out: commit %llu layer %s stage %u is %s, which cannot be decoded yet; its rectangle is painted with the "
                 "magenta refusal stripes, not guessed",
                 static_cast<unsigned long long>(gComposition.commitCount),
                 layer.kind == Mdss::LayerKind::ColorFill ? "color-fill" : DisplayOut::PipeName(layer.pipe), layer.stage,
                 Scanout::RefusalName(refusal));
    }

    if (gReport.unreachableChunks == 0u || gUnreachableWarned) return;

    gUnreachableWarned = true;

    LOG_WARN(Log::Category::Device,
             "display-out: commit %llu has %u scanout chunks the display SMMU refuses; they are painted with the unreachable grey",
             static_cast<unsigned long long>(gComposition.commitCount), gReport.unreachableChunks);
}

Types::Status DisplayOut::Capture()
{
    if (!gActive) return Types::Status::InvalidArgument;

    const Types::U64 now = Clock::GuestNanos();

    Mdss::DisplayComposition(gComposition);

    gLastCapturedCommit = gComposition.commitCount;
    gLastCaptureNanos = now;
    gCapturedOnce = true;
    gCaptures = gCaptures + 1u;

    const bool validGeometry = gComposition.width <= Scanout::MAX_WIDTH && gComposition.height <= Scanout::MAX_HEIGHT;
    const Types::U64 frameBytes = validGeometry ? Scanout::FrameBytes(gComposition) : 0u;

    if (frameBytes > gFrameCapacity)
    {
        std::free(gFrame);

        gFrame = static_cast<Types::U8*>(std::malloc(frameBytes));
        gFrameCapacity = gFrame ? frameBytes : 0u;
    }

    Types::Status status = validGeometry ? Types::Status::NotFound : Types::Status::Unsupported;

    if (gFrame && frameBytes != 0u) status = Mdss::ReadDisplay(gComposition, gFrame, gFrameCapacity, gReport);
    if (frameBytes == 0u) std::memset(&gReport, 0, sizeof(gReport));

    gLastStatus = status;

    char file[DisplayOut::PATH_CAPACITY];
    Types::U64 hash = 0;
    const bool composed = validGeometry && gFrame != nullptr && frameBytes != 0u &&
                          (status == Types::Status::Ok || status == Types::Status::Unmapped || status == Types::Status::Unsupported);

    std::snprintf(file, sizeof(file), "-");

    if (composed)
    {
        hash = DisplayOut::FrameHash(gFrame, frameBytes);

        if (gFramesWritten != 0u && hash == gLastHash)
        {
            gDuplicates = gDuplicates + 1u;
            std::snprintf(file, sizeof(file), "same-as-frame-%06u", gLastWrittenFrame);
        }
        else
        {
            char path[DisplayOut::PATH_CAPACITY + PATH_SLACK];
            char name[96];

            if (status == Types::Status::Unsupported)
            {
                std::snprintf(name, sizeof(name), "frame-%06u-refused-%s.png", gFramesWritten,
                              Scanout::RefusalName(gReport.firstRefusal));
            }
            else if (status == Types::Status::Unmapped)
            {
                std::snprintf(name, sizeof(name), "frame-%06u-unmapped.png", gFramesWritten);
            }
            else
            {
                std::snprintf(name, sizeof(name), "frame-%06u.png", gFramesWritten);
            }
            std::snprintf(path, sizeof(path), "%s/%s", gDirectory, name);

            const Types::Status written = Png::WriteRgba(path, gFrame, gComposition.width, gComposition.height);

            if (Types::IsOk(written))
            {
                gLastWrittenFrame = gFramesWritten;
                gFramesWritten = gFramesWritten + 1u;
                gLastHash = hash;
                std::snprintf(file, sizeof(file), "%s", name);
            }
            else
            {
                LOG_ERROR(Log::Category::Device, "display-out: writing %s failed (%s)", path, Types::StatusName(written));
                std::snprintf(file, sizeof(file), "write-failed");
            }
        }
    }

    WarnOnce();

    static char layers[16384];

    DescribeLayers(layers, sizeof(layers));

    if (gIndex)
    {
        std::fprintf(gIndex, "%u\t%llu\t%llu\t%llu\t%ux%u\t%s\t%s\t%s\t%016llx\t%u\t%s\n", gCaptures,
                     static_cast<unsigned long long>(now), static_cast<unsigned long long>(gComposition.commitCount),
                     static_cast<unsigned long long>(gComposition.commitNanos), gComposition.width, gComposition.height,
                     Types::StatusName(status), Scanout::RefusalName(gReport.firstRefusal), file,
                     static_cast<unsigned long long>(hash), gComposition.ctl, layers);
        std::fflush(gIndex);
    }

    LOG_INFO(Log::Category::Device, "display-out: commit %llu %ux%u %u layers %s refusal %s -> %s",
             static_cast<unsigned long long>(gComposition.commitCount), gComposition.width, gComposition.height,
             gComposition.layerCount, Types::StatusName(status), Scanout::RefusalName(gReport.firstRefusal), file);

    return status;
}

Types::U32 DisplayOut::CapturesTaken()
{
    return gCaptures;
}

Types::U32 DisplayOut::FramesWritten()
{
    return gFramesWritten;
}

Types::U32 DisplayOut::DuplicateCaptures()
{
    return gDuplicates;
}

Types::U64 DisplayOut::LastCapturedCommit()
{
    return gLastCapturedCommit;
}

Types::Status DisplayOut::LastStatus()
{
    return gLastStatus;
}

const Scanout::Report& DisplayOut::LastReport()
{
    return gReport;
}
