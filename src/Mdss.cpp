#include "Mdss.hpp"

#include "Clock.hpp"
#include "FrameStats.hpp"
#include "Gic.hpp"
#include "Log.hpp"
#include "Memory.hpp"
#include "Mmio.hpp"
#include "Smmu.hpp"
#include "SocMap.hpp"
#include "Scanout.hpp"
#include "Tlmm.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <thread>

#include <pthread.h>

struct RegionRecord
{
    const char* name;
    Types::GuestPhys base;
    Types::U64 size;
};

static const Types::U64 SSPP_BASES[Mdss::SSPP_COUNT] =
{
    0x04000ull, 0x06000ull, 0x08000ull, 0x0A000ull,
    0x24000ull, 0x26000ull, 0x28000ull, 0x2A000ull, 0x2C000ull, 0x2E000ull
};

static Types::U32 mdpTopRegs[Mdss::MDP_TOP_WORDS];
static Types::U32 ctlRegs[Mdss::MDP_CTL_COUNT][Mdss::MDP_CTL_WORDS];
static Types::U32 intfRegs[Mdss::MDP_INTF_COUNT][Mdss::MDP_INTF_WORDS];
static Types::U32 ppRegs[Mdss::MDP_PP_COUNT][Mdss::MDP_PP_WORDS];
static Types::U32 vbifRegs[Mdss::VBIF_WORDS];
static Types::U32 dsiRegs[Mdss::DSI_COUNT][Mdss::DSI_WORDS];
static Types::U32 dsiPhyRegs[Mdss::DSI_COUNT][Mdss::DSI_PHY_WORDS];
static Types::U32 rscRegs[Mdss::RSC_WORDS];

struct StageField
{
    Types::U32 word;
    Types::U32 start;
    Types::U32 bits;
    Types::U32 overflowMask;
};

static const StageField STAGE_FIELDS[Mdss::SSPP_COUNT][Mdss::SSPP_RECTS] =
{
    { { 0u, 0u, 3u, 1u << 0 }, { 3u, 0u, 4u, 0u } },
    { { 0u, 3u, 3u, 1u << 2 }, { 3u, 4u, 4u, 0u } },
    { { 0u, 6u, 3u, 1u << 4 }, { 3u, 8u, 4u, 0u } },
    { { 0u, 26u, 3u, 1u << 6 }, { 3u, 12u, 4u, 0u } },
    { { 0u, 18u, 3u, 1u << 16 }, { 2u, 8u, 4u, 0u } },
    { { 0u, 21u, 3u, 1u << 18 }, { 2u, 12u, 4u, 0u } },
    { { 2u, 0u, 4u, 0u }, { 2u, 16u, 4u, 0u } },
    { { 2u, 4u, 4u, 0u }, { 2u, 20u, 4u, 0u } },
    { { 4u, 0u, 4u, 0u }, { 4u, 8u, 4u, 0u } },
    { { 4u, 4u, 4u, 0u }, { 4u, 12u, 4u, 0u } }
};

static Types::U32 ssppRegs[Mdss::SSPP_COUNT][Mdss::SSPP_WORDS];
static Types::U32 lmRegs[Mdss::MDP_LM_COUNT][Mdss::LM_WORDS];
static Types::U32 latchedSspp[Mdss::SSPP_COUNT][Mdss::SSPP_WORDS];
static Types::U32 latchedLm[Mdss::MDP_LM_COUNT][Mdss::LM_WORDS];
static Types::U32 latchedCtl[Mdss::MDP_CTL_WORDS];
static Types::U32 latchedCtlIndex;
static Types::U64 commitCount;
static Types::U64 commitNanos;
static Mdss::PanelState panel;
static Scanout::Report panelReport;
static Types::U8 transferPixels[Mdss::DCS_PANEL_BYTES];

struct DisplayStats
{
    Types::U64 windowStart;
    Types::U64 commits;
    Types::U64 transfers;
    Types::U64 transferNanos;
    Types::U64 transferMaxNanos;
    Types::U64 vsyncs;
};

struct TransferJob
{
    Mdss::Composition composition;
    Types::U32 x;
    Types::U32 y;
    Types::U32 width;
    Types::U32 height;
    Types::U64 sequence;
};

static DisplayStats displayStats;
static std::atomic<Types::U64> composeCount{0u};
static std::atomic<Types::U64> composeNanosTotal{0u};
static std::atomic<Types::U64> composeNanosMax{0u};
static Types::U64 kickoffNanos[Mdss::MDP_CTL_COUNT];
static bool dsiStreamChanged;

struct ComposeEntry
{
    TransferJob job;
    Types::U32 slot;
};

static std::mutex panelMutex;
static std::mutex engineMutex;
static std::condition_variable engineWake;
static std::thread engineThread;
static std::mutex* engineDeviceMutex;
static bool engineStop;
static bool jobPending;
static std::atomic<bool> engineActive{false};
static TransferJob engineJob;
static TransferJob engineWork;
static TransferJob latchedWork;
static std::atomic<Types::U64> queuedSequence{0u};
static std::atomic<Types::U64> snapshotSequence{0u};
static std::atomic<Types::U64> composedSequence{0u};
static std::atomic<Types::U64> composedCommit{0u};
static Mdss::Composition panelComposition;
static Types::U64 panelSequence;
static std::mutex composedMutex;
static std::condition_variable composedWake;
static Mdss::SourceSnapshot sourceSnapshots[Mdss::SOURCE_SNAPSHOT_SLOTS];
static bool snapshotBusy[Mdss::SOURCE_SNAPSHOT_SLOTS];
static ComposeEntry composeQueue[Mdss::SOURCE_SNAPSHOT_SLOTS];
static Types::U32 composeQueued;
static std::mutex composeMutex;
static std::condition_variable composeWake;
static std::condition_variable slotWake;
static std::thread composeThread;
static bool composeStop;
static Types::U64 transferSequences[Mdss::MDP_CTL_COUNT];
static Types::U64 transferCommits[Mdss::MDP_CTL_COUNT];
static std::atomic<Types::U64> nextEventNanos{0u};
static Types::U64 tearPinFallNanos;
static Types::U64 lastTearNanos;

static Types::U64 HostNanos()
{
    return static_cast<Types::U64>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

static void ReportDisplayStats(Types::U64 now)
{
    if (displayStats.windowStart == 0u)
    {
        displayStats.windowStart = now;

        return;
    }

    const Types::U64 elapsed = now - displayStats.windowStart;

    if (elapsed < Mdss::STATS_INTERVAL_NANOS) return;

    if (displayStats.commits != 0u)
    {
        const double seconds = static_cast<double>(elapsed) / 1e9;
        const Types::U64 composes = composeCount.exchange(0u);
        const Types::U64 composeNanos = composeNanosTotal.exchange(0u);
        const Types::U64 composeMax = composeNanosMax.exchange(0u);
        const double composeAverage = composes != 0u ? static_cast<double>(composeNanos) / static_cast<double>(composes) / 1e6 : 0.0;
        const double transferAverage = displayStats.transfers != 0u ?
            static_cast<double>(displayStats.transferNanos) / static_cast<double>(displayStats.transfers) / 1e6 : 0.0;

        LOG_INFO(Log::Category::Device,
                 "mdss: %.1f commits/s %.1f vsync/s compose avg %.2f max %.2f ms kickoff-to-done avg %.2f max %.2f ms",
                 static_cast<double>(displayStats.commits) / seconds, static_cast<double>(displayStats.vsyncs) / seconds,
                 composeAverage, static_cast<double>(composeMax) / 1e6, transferAverage,
                 static_cast<double>(displayStats.transferMaxNanos) / 1e6);
    }

    displayStats = {};
    displayStats.windowStart = now;
}

static bool TransferWindow(const Mdss::Composition& composition, TransferJob& job)
{
    if (panel.roiMask != 3u)
    {
        if (composition.width != Mdss::DCS_PANEL_WIDTH || composition.height != Mdss::DCS_PANEL_HEIGHT) return false;

        job.x = 0u;
        job.y = 0u;
        job.width = Mdss::DCS_PANEL_WIDTH;
        job.height = Mdss::DCS_PANEL_HEIGHT;

        return true;
    }

    if (composition.width != panel.width || composition.height != panel.height ||
        panel.x + panel.width > Mdss::DCS_PANEL_WIDTH || panel.y + panel.height > Mdss::DCS_PANEL_HEIGHT)
    {
        LOG_WARN(Log::Category::Device, "mdss: transfer %ux%u disagrees with DCS region %u,%u %ux%u",
                 composition.width, composition.height, panel.x, panel.y, panel.width, panel.height);

        return false;
    }

    job.x = panel.x;
    job.y = panel.y;
    job.width = panel.width;
    job.height = panel.height;

    return true;
}

static void ReportRefusedLayers(const Mdss::Composition& composition, const Scanout::Report& report)
{
    static Types::U64 lastSignature;

    if (report.refusedLayers == 0u) return;

    for (Types::U32 index = 0; index < composition.layerCount && index < Mdss::MAX_LAYERS; ++index)
    {
        const Scanout::Refusal refusal = report.layers[index].refusal;

        if (refusal == Scanout::Refusal::None) continue;

        const Mdss::Layer& layer = composition.layers[index];
        const Types::U64 signature = (static_cast<Types::U64>(refusal) << 56) ^ (static_cast<Types::U64>(layer.format) << 24) ^ layer.opMode ^
                                     (static_cast<Types::U64>(layer.srcWidth) << 40) ^ (static_cast<Types::U64>(layer.outWidth) << 12);

        if (signature == lastSignature) return;

        lastSignature = signature;
        LOG_INFO(Log::Category::Device,
                 "mdss: layer %u on pipe %u refused (%s): format 0x%08x unpack 0x%08x op 0x%08x fetch 0x%08x src %ux%u out %ux%u decimation 0x%x",
                 index, layer.pipe, Scanout::RefusalName(refusal), layer.format, layer.unpack, layer.opMode, layer.fetchConfig, layer.srcWidth,
                 layer.srcHeight, layer.outWidth, layer.outHeight, layer.decimation);

        return;
    }
}

static void ComposeTransfer(const TransferJob& job, const Mdss::SourceSnapshot* sources)
{
    static Scanout::Report report;

    const Types::U64 composeStart = HostNanos();
    const auto status = Scanout::Compose(job.composition, transferPixels, sizeof(transferPixels), report, sources);
    const Types::U64 composeNanos = HostNanos() - composeStart;

    composeCount.fetch_add(1u);
    composeNanosTotal.fetch_add(composeNanos);
    if (composeNanos > composeNanosMax.load()) composeNanosMax.store(composeNanos);
    FrameStats::NoteCompose(composeNanos);

    ReportRefusedLayers(job.composition, report);

    if (status == Types::Status::Ok || status == Types::Status::Unsupported || status == Types::Status::Unmapped)
    {
        std::lock_guard<std::mutex> lock(panelMutex);

        for (Types::U32 y = 0; y < job.height; ++y)
            std::memcpy(panel.pixels + ((job.y + y) * Mdss::DCS_PANEL_WIDTH + job.x) * 4u,
                        transferPixels + y * job.width * 4u, job.width * 4u);
        panel.status = static_cast<Types::U32>(status);
        panel.valid = 1u;
        panelReport = report;
        panelComposition = job.composition;
        panelSequence = job.sequence;
        composedCommit.store(job.composition.commitCount);
    }

    {
        std::lock_guard<std::mutex> lock(composedMutex);

        composedSequence.store(job.sequence);
    }

    composedWake.notify_all();
}

static bool Covers(const TransferJob& outer, const TransferJob& inner)
{
    return outer.x <= inner.x && outer.y <= inner.y && outer.x + outer.width >= inner.x + inner.width &&
           outer.y + outer.height >= inner.y + inner.height;
}

static void ReleaseSnapshot(Types::U32 slot)
{
    {
        std::lock_guard<std::mutex> lock(composeMutex);

        snapshotBusy[slot] = false;
    }

    slotWake.notify_all();
}

static void ComposeLoop()
{
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
#ifdef __APPLE__
    pthread_setname_np("mdss-compose");
#else
    pthread_setname_np(pthread_self(), "mdss-compose");
#endif
    static ComposeEntry entries[Mdss::SOURCE_SNAPSHOT_SLOTS];
    std::unique_lock<std::mutex> lock(composeMutex);

    while (true)
    {
        composeWake.wait(lock, []() { return composeStop || composeQueued != 0u; });

        if (composeStop) return;

        const Types::U32 count = composeQueued;

        for (Types::U32 index = 0; index < count; ++index) entries[index] = composeQueue[index];
        composeQueued = 0u;
        lock.unlock();

        for (Types::U32 index = 0; index < count; ++index)
        {
            bool covered = false;

            for (Types::U32 later = index + 1u; later < count && !covered; ++later) covered = Covers(entries[later].job, entries[index].job);

            if (covered) FrameStats::NoteSkippedCompose();
            else ComposeTransfer(entries[index].job, &sourceSnapshots[entries[index].slot]);

            ReleaseSnapshot(entries[index].slot);
        }

        lock.lock();
    }
}

static bool AcquireSnapshot(Types::U32& slot)
{
    std::unique_lock<std::mutex> lock(composeMutex);

    while (!composeStop)
    {
        for (Types::U32 index = 0; index < Mdss::SOURCE_SNAPSHOT_SLOTS; ++index)
        {
            if (snapshotBusy[index]) continue;

            snapshotBusy[index] = true;
            slot = index;

            return true;
        }

        slotWake.wait(lock);
    }

    return false;
}

static void SnapshotTransfer(const TransferJob& job)
{
    Types::U32 slot = 0;

    if (!AcquireSnapshot(slot)) return;

    Mdss::SourceSnapshot& snapshot = sourceSnapshots[slot];
    const Types::U64 start = HostNanos();

    Mdss::ClearSourceSnapshot(snapshot);
    Scanout::CaptureSources(job.composition, snapshot);
    FrameStats::NoteSnapshot(HostNanos() - start, Mdss::SourceSnapshotBytes(snapshot));
    snapshotSequence.store(job.sequence);

    {
        std::lock_guard<std::mutex> lock(composeMutex);

        composeQueue[composeQueued] = { job, slot };
        composeQueued = composeQueued + 1u;
    }

    composeWake.notify_one();
}

static Types::U64 QueueTransfer()
{
    if (!Mdss::LatchedComposition(latchedWork.composition)) return 0u;
    if (!TransferWindow(latchedWork.composition, latchedWork)) return 0u;

    latchedWork.sequence = queuedSequence.load() + 1u;
    queuedSequence.store(latchedWork.sequence);

    if (!engineActive.load())
    {
        ComposeTransfer(latchedWork, nullptr);
        snapshotSequence.store(latchedWork.sequence);

        return latchedWork.sequence;
    }

    {
        std::lock_guard<std::mutex> lock(engineMutex);

        engineJob = latchedWork;
        jobPending = true;
    }

    engineWake.notify_one();

    return latchedWork.sequence;
}

static Mdss::PendingTransfer transfers[Mdss::MDP_CTL_COUNT];
static Types::U32 intrEnable;
static Types::U32 intrStatus;
static Types::U32 intr2Enable;
static Types::U32 intr2Status;
static Types::U32 intfIntrEnable[Mdss::MDP_INTF_COUNT];
static Types::U32 intfIntrStatus[Mdss::MDP_INTF_COUNT];
static Types::U32 mdpIntfIntrEnable;
static Types::U32 intfTimingEnable[Mdss::MDP_INTF_COUNT];

static Types::U32 frameCount;
static Types::U64 vsyncTimestamp;
static Types::U64 nextVsyncNanos;

static std::atomic<Types::U32> translatedScanoutPages{0u};
static std::atomic<Types::U32> unreachableScanoutPages{0u};

static bool rscCollapsed;
static bool panelIdle[Mdss::DSI_COUNT];

static Types::U32 dsiPortIndex[Mdss::DSI_COUNT] = { 0u, 1u };
static Types::U32 phyPortIndex[Mdss::DSI_COUNT] = { 0u, 1u };

static Irq::Line interruptLine = Irq::INVALID_LINE;

static RegionRecord registeredRegions[Mdss::REGION_COUNT];
static Types::U32 registeredCount;
static bool registered;

static Types::U64 AccessWidth(Types::AccessSize size)
{
    const Types::U64 width = static_cast<Types::U64>(size);

    return width > 8ull ? 8ull : width;
}

static Types::U64 MaskToWidth(Types::U64 value, Types::U64 width)
{
    if (width >= 8ull) return value;

    return value & ((1ull << (width * 8ull)) - 1ull);
}

static void UpdateInterrupt()
{
    if (interruptLine == Irq::INVALID_LINE) return;

    bool level = ((intrStatus & intrEnable) != 0u) || ((intr2Status & intr2Enable) != 0u);

    for (Types::U32 index = 0; index < Mdss::MDP_INTF_COUNT; ++index)
    {
        if ((intfIntrStatus[index] & intfIntrEnable[index]) != 0u) level = true;
    }
    for (Types::U32 index = 0; index < Mdss::DSI_COUNT; ++index)
    {
        const auto control = dsiRegs[index][Mdss::DSI_INT_CTRL / 4ull];
        if ((control & (Mdss::DSI_INT_DMA_DONE_STATUS | Mdss::DSI_INT_DMA_DONE_ENABLE)) ==
            (Mdss::DSI_INT_DMA_DONE_STATUS | Mdss::DSI_INT_DMA_DONE_ENABLE)) level = true;
    }

    Irq::SetLevel(interruptLine, level);
}

static void RaiseVsync()
{
    vsyncTimestamp = Clock::CounterValue();
    lastTearNanos = Clock::GuestNanos();
    frameCount = frameCount + 1u;
    displayStats.vsyncs = displayStats.vsyncs + 1u;

    for (Types::U32 index = 0; index < Mdss::MDP_INTF_COUNT; ++index)
    {
        if (intfRegs[index][Mdss::INTF_TEAR_CHECK_EN / 4u] & 1u)
            intfIntrStatus[index] |= Mdss::INTF_TEAR_RD_PTR | Mdss::INTF_TEAR_DETECTED;
        const Types::U32 bit = Mdss::VSYNC_BIT_BASE + Mdss::VSYNC_BIT_STEP * index;

        if (bit >= 32u) break;
        if (index != Mdss::PRIMARY_INTF_INDEX && intfTimingEnable[index] == 0u) continue;

        intrStatus |= 1u << bit;
    }

    UpdateInterrupt();
}

static Types::U32 ClampDimension(Types::U32 value, Types::U32 limit)
{
    return value > limit ? limit : value;
}

static bool SsppIndexOf(Types::U64 offset, Types::U32& index, Types::U64& blockOffset)
{
    for (Types::U32 candidate = 0; candidate < Mdss::SSPP_COUNT; ++candidate)
    {
        const Types::U64 base = SSPP_BASES[candidate];

        if (offset < base) continue;
        if (offset >= base + Mdss::SSPP_SPAN) continue;

        index = candidate;
        blockOffset = offset - base;

        return true;
    }

    return false;
}

static Types::U32 AggregateIntfStatus()
{
    Types::U32 aggregate = 0;

    for (Types::U32 index = 0; index < Mdss::MDP_INTF_COUNT; ++index)
    {
        if ((intfIntrStatus[index] & intfIntrEnable[index]) != 0u) aggregate |= 1u << index;
    }

    return aggregate;
}

static Types::U64 MdpTopRead(Types::U64 offset)
{
    const Types::U64 index = offset / 4ull;

    if (offset == Mdss::MDP_HW_VERSION) return Mdss::SDE_HW_VERSION;
    if (offset == Mdss::MDP_INTR2_EN) return intr2Enable;
    if (offset == Mdss::MDP_INTR2_STATUS) return intr2Status;
    if (offset == Mdss::MDP_INTR_EN) return intrEnable;
    if (offset == Mdss::MDP_INTR_STATUS) return intrStatus;
    if (offset == Mdss::MDP_HIST_INTR_EN) return 0;
    if (offset == Mdss::MDP_HIST_INTR_STATUS) return 0;
    if (offset == Mdss::MDP_INTF_INTR_EN) return mdpIntfIntrEnable;
    if (offset == Mdss::MDP_INTF_INTR_STATUS) return AggregateIntfStatus();
    if (offset == Mdss::MDP_PERIPH_TOP0) return 0;
    if (index >= Mdss::MDP_TOP_WORDS) return 0;

    return mdpTopRegs[index];
}

static void MdpTopWrite(Types::U64 offset, Types::U32 word)
{
    const Types::U64 index = offset / 4ull;

    if (index < Mdss::MDP_TOP_WORDS) mdpTopRegs[index] = word;

    if (offset == Mdss::MDP_INTR_EN)
    {
        intrEnable = word;
        UpdateInterrupt();

        return;
    }

    if (offset == Mdss::MDP_INTR_CLEAR)
    {
        intrStatus &= ~word;
        UpdateInterrupt();

        return;
    }

    if (offset == Mdss::MDP_INTR2_EN)
    {
        intr2Enable = word;
        UpdateInterrupt();

        return;
    }

    if (offset == Mdss::MDP_INTR2_CLEAR)
    {
        intr2Status &= ~word;
        UpdateInterrupt();

        return;
    }

    if (offset == Mdss::MDP_INTF_INTR_EN)
    {
        mdpIntfIntrEnable = word;
        UpdateInterrupt();

        return;
    }

    if (offset == Mdss::MDP_INTF_INTR_CLEAR)
    {
        for (Types::U32 index2 = 0; index2 < Mdss::MDP_INTF_COUNT; ++index2)
        {
            if ((word & (1u << index2)) != 0u) intfIntrStatus[index2] = 0;
        }

        UpdateInterrupt();
    }
}

static bool TraceTiming()
{
    static const bool enabled = std::getenv(Mdss::TIMING_TRACE_ENV) != nullptr;

    return enabled;
}

static bool TimingRegister(Types::U64 offset)
{
    return offset == Mdss::INTF_FRAME_COUNT || offset == Mdss::INTF_LINE_COUNT || offset == Mdss::INTF_TEAR_LINE_COUNT ||
           offset == Mdss::INTF_VSYNC_TIMESTAMP0 || offset == Mdss::INTF_VSYNC_TIMESTAMP1 || offset == Mdss::INTF_MDP_VSYNC_TIMESTAMP0 ||
           offset == Mdss::INTF_MDP_VSYNC_TIMESTAMP1 || offset == Mdss::INTF_VSYNC_TIMESTAMP_CTRL || offset == Mdss::INTF_INTR_STATUS ||
           offset == Mdss::INTF_INTR_EN || offset == Mdss::INTF_INTR_CLEAR;
}

static void TraceIntfAccess(const char* kind, Types::U32 intfIndex, Types::U64 offset, Types::U64 value)
{
    const Types::U64 now = Clock::GuestNanos();

    LOG_INFO(Log::Category::Device, "mdss: timing intf%u %s 0x%03llx = 0x%llx now %llu last te %llu (%lld us ago) next te %llu status 0x%x enable 0x%x",
             intfIndex, kind, static_cast<unsigned long long>(offset), static_cast<unsigned long long>(value), static_cast<unsigned long long>(now),
             static_cast<unsigned long long>(lastTearNanos), static_cast<long long>(now - lastTearNanos) / 1000ll,
             static_cast<unsigned long long>(nextVsyncNanos), intfIntrStatus[intfIndex], intfIntrEnable[intfIndex]);
}

static Types::U64 IntfReadValue(Types::U32 intfIndex, Types::U64 offset);
static bool TearLineCount(Types::U32 intfIndex, Types::U64& line);

static Types::U64 IntfRead(Types::U32 intfIndex, Types::U64 offset)
{
    const Types::U64 value = IntfReadValue(intfIndex, offset);

    if (TraceTiming() && TimingRegister(offset)) TraceIntfAccess("read", intfIndex, offset, value);

    return value;
}

static Types::U64 IntfReadValue(Types::U32 intfIndex, Types::U64 offset)
{
    const Types::U64 index = offset / 4ull;

    if (offset == Mdss::INTF_STATUS || offset == Mdss::INTF_STATUS_V1)
    {
        return intfTimingEnable[intfIndex] != 0u ? 1u : 0u;
    }

    if (offset == Mdss::INTF_TIMING_ENGINE_EN) return intfTimingEnable[intfIndex];
    if (offset == Mdss::INTF_FRAME_COUNT) return frameCount;

    Types::U64 tearLine = 0;

    if (offset == Mdss::INTF_TEAR_LINE_COUNT && TearLineCount(intfIndex, tearLine)) return tearLine;

    if (offset == Mdss::INTF_LINE_COUNT || offset == Mdss::INTF_TEAR_LINE_COUNT)
    {
        Types::U32 width = 0;
        Types::U32 height = 0;

        Mdss::ScanoutGeometry(width, height);

        if (height == 0u) return 0;

        return (frameCount * Mdss::INTF_LINE_COUNT_STEP) % height;
    }

    if (offset == Mdss::INTF_VSYNC_TIMESTAMP0 || offset == Mdss::INTF_MDP_VSYNC_TIMESTAMP0)
    {
        return static_cast<Types::U32>(vsyncTimestamp);
    }

    if (offset == Mdss::INTF_VSYNC_TIMESTAMP1 || offset == Mdss::INTF_MDP_VSYNC_TIMESTAMP1)
    {
        return static_cast<Types::U32>(vsyncTimestamp >> 32);
    }

    if (offset == Mdss::INTF_INTR_EN) return intfIntrEnable[intfIndex];
    if (offset == Mdss::INTF_INTR_STATUS) return intfIntrStatus[intfIndex];
    if (index >= Mdss::MDP_INTF_WORDS) return 0;

    return intfRegs[intfIndex][index];
}

static void IntfWrite(Types::U32 intfIndex, Types::U64 offset, Types::U32 word)
{
    if (TraceTiming() && TimingRegister(offset)) TraceIntfAccess("write", intfIndex, offset, word);

    const Types::U64 index = offset / 4ull;
    const Types::U32 previous = index < Mdss::MDP_INTF_WORDS ? intfRegs[intfIndex][index] : 0u;

    if (index < Mdss::MDP_INTF_WORDS) intfRegs[intfIndex][index] = word;

    if (offset == Mdss::INTF_TIMING_ENGINE_EN)
    {
        intfTimingEnable[intfIndex] = word & 1u;

        return;
    }

    if (offset == Mdss::INTF_INTR_EN)
    {
        intfIntrEnable[intfIndex] = word;
        UpdateInterrupt();

        return;
    }

    if (offset == Mdss::INTF_INTR_CLEAR)
    {
        intfIntrStatus[intfIndex] &= ~word;
        UpdateInterrupt();

        return;
    }

    if (offset == Mdss::INTF_TEAR_SYNC_CONFIG_VSYNC &&
        (previous & Mdss::TEAR_VSYNC_COUNT_MASK) != (word & Mdss::TEAR_VSYNC_COUNT_MASK))
    {
        LOG_INFO(Log::Category::Device, "mdss: intf%u tear check counts %u vsync clocks per line, %u active lines", intfIndex,
                 word & Mdss::TEAR_VSYNC_COUNT_MASK, intfRegs[intfIndex][Mdss::INTF_TEAR_VSYNC_INIT_VAL / 4u]);
    }
}

static Types::U64 PanelScanPeriodNanos()
{
    std::lock_guard<std::mutex> lock(panelMutex);

    if ((panel.registers[0][Mdss::PANEL_REFRESH_REGISTER][0] & Mdss::PANEL_REFRESH_NORMAL) != 0u) return Mdss::VSYNC_PERIOD_NANOS;

    return Mdss::HIGH_SPEED_VSYNC_PERIOD_NANOS;
}

static Types::U64 FramePeriodNanos()
{
    Types::U8 control = 0u;

    {
        std::lock_guard<std::mutex> lock(panelMutex);
        control = panel.registers[0][Mdss::PANEL_TE_REGISTER][Mdss::PANEL_TE_SKIP_INDEX];
    }

    const Types::U64 frames = (control & Mdss::PANEL_TE_ENABLE) != 0u ? ((control >> 1) & Mdss::PANEL_TE_SKIP_MASK) + 1u : 1u;

    return PanelScanPeriodNanos() * frames;
}

Types::U64 Mdss::TransferLineNanos()
{
    const Types::U32* regs = intfRegs[Mdss::PRIMARY_INTF_INDEX];
    const Types::U32 count = regs[Mdss::INTF_TEAR_SYNC_CONFIG_VSYNC / 4u] & Mdss::TEAR_VSYNC_COUNT_MASK;

    if ((regs[Mdss::INTF_TEAR_CHECK_EN / 4u] & 1u) == 0u || count == 0u) return 0u;

    return static_cast<Types::U64>(count) * 1000000000ull / Mdss::TEAR_VSYNC_CLOCK_HZ;
}

static bool TearLineCount(Types::U32 intfIndex, Types::U64& line)
{
    const Types::U32* regs = intfRegs[intfIndex];
    const Types::U64 count = regs[Mdss::INTF_TEAR_SYNC_CONFIG_VSYNC / 4u] & Mdss::TEAR_VSYNC_COUNT_MASK;
    const Types::U64 start = regs[Mdss::INTF_TEAR_VSYNC_INIT_VAL / 4u] & Mdss::TEAR_LINE_MASK;
    const Types::U64 height = regs[Mdss::INTF_TEAR_SYNC_CONFIG_HEIGHT / 4u] & Mdss::TEAR_LINE_MASK;

    if ((regs[Mdss::INTF_TEAR_CHECK_EN / 4u] & 1u) == 0u || count == 0u || start == 0u || lastTearNanos == 0u) return false;

    const Types::U64 now = Clock::GuestNanos();
    const Types::U64 elapsed = now >= lastTearNanos ? now - lastTearNanos : 0ull;

    line = start + static_cast<Types::U64>(static_cast<__uint128_t>(elapsed) * Mdss::TEAR_VSYNC_CLOCK_HZ /
                                           (static_cast<__uint128_t>(count) * 1000000000ull));

    if (height != 0u) line %= height + 1u;

    return true;
}

Types::U64 Mdss::LinkTransferNanos()
{
    const Types::U32* regs = dsiRegs[0];
    const Types::U32 lanes = static_cast<Types::U32>(
        __builtin_popcount((regs[Mdss::DSI_CTRL / 4u] >> Mdss::DSI_CTRL_LANE_SHIFT) & Mdss::DSI_CTRL_LANE_MASK));
    const Types::U32 streamControl = regs[Mdss::DSI_COMMAND_MODE_MDP_STREAM0_CTRL / 4u];
    const Types::U32 streamTotal = regs[Mdss::DSI_COMMAND_MODE_MDP_STREAM0_TOTAL / 4u];
    const Types::U64 packetBytes = streamControl >> 16;
    const Types::U64 lineBytes = static_cast<Types::U64>(streamTotal & 0xFFFFu) * Mdss::DSI_PIXEL_CLOCK_BYTES;
    const Types::U64 lines = streamTotal >> 16;

    if (lanes == 0u || packetBytes <= 1u || lineBytes == 0u || lines == 0u) return 0u;

    const Types::U32 compression = regs[Mdss::DSI_COMPRESSION_MODE_CTRL / 4u];
    const Types::U32 packetField = (compression >> Mdss::DSI_COMPRESSION_PACKETS_SHIFT) & 3u;
    const Types::U64 compressedPackets = packetField == 2u ? 4u : packetField + 1u;
    const Types::U64 packets = (compression & Mdss::DSI_COMPRESSION_ENABLE) != 0u ? compressedPackets
                                                                                   : (lineBytes + packetBytes - 2u) / (packetBytes - 1u);
    const __uint128_t wireBytes = static_cast<__uint128_t>(lines) * packets * (packetBytes + Mdss::DSI_LONG_PACKET_OVERHEAD_BYTES);

    return static_cast<Types::U64>(wireBytes * 8u * 1000000000ull / (static_cast<__uint128_t>(Mdss::DSI_LANE_BIT_RATE_HZ) * lanes));
}

static Types::U64 TransferDeadline(Types::U64 now)
{
    const Types::U32* regs = intfRegs[Mdss::PRIMARY_INTF_INDEX];
    const Types::U64 count = regs[Mdss::INTF_TEAR_SYNC_CONFIG_VSYNC / 4u] & Mdss::TEAR_VSYNC_COUNT_MASK;
    const Types::U64 lines = regs[Mdss::INTF_TEAR_VSYNC_INIT_VAL / 4u] & Mdss::TEAR_LINE_MASK;

    if (Mdss::TransferLineNanos() == 0u || lines == 0u) return now + FramePeriodNanos();

    const Types::U64 start = nextVsyncNanos > now ? nextVsyncNanos : now;
    const Types::U64 link = Mdss::LinkTransferNanos();

    if (link != 0u) return start + link;

    return start + static_cast<Types::U64>(static_cast<__uint128_t>(lines) * count * 1000000000ull / Mdss::TEAR_VSYNC_CLOCK_HZ);
}

static void NoteEvent(Types::U64 when)
{
    if (when == 0u) return;

    const Types::U64 current = nextEventNanos.load();

    if (current == 0u || when < current) nextEventNanos.store(when);

    engineWake.notify_one();
}

static void RefreshNextEvent()
{
    Types::U64 next = nextVsyncNanos;

    for (const auto& transfer : transfers)
    {
        if (transfer.deadline != 0u && transfer.deadline < next) next = transfer.deadline;
    }

    if (tearPinFallNanos != 0u && tearPinFallNanos < next) next = tearPinFallNanos;

    nextEventNanos.store(next);
}

static void PulseTearPin(Types::U64 now)
{
    Tlmm::SetInput(Mdss::PANEL_TE_GPIO, true);
    tearPinFallNanos = now + PanelScanPeriodNanos() / 2u;
}

static void RetimeTearEffect()
{
    const Types::U64 limit = Clock::GuestNanos() + PanelScanPeriodNanos();

    if (nextVsyncNanos == 0u || nextVsyncNanos <= limit) return;

    nextVsyncNanos = limit;
    NoteEvent(nextVsyncNanos);
}

static void EngineLoop()
{
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
#ifdef __APPLE__
    pthread_setname_np("mdss-engine");
#else
    pthread_setname_np(pthread_self(), "mdss-engine");
#endif
    std::unique_lock<std::mutex> lock(engineMutex);

    while (!engineStop)
    {
        if (!jobPending)
        {
            const Types::U64 now = Clock::GuestNanos();
            const Types::U64 next = nextEventNanos.load();
            Types::U64 wait = next > now ? next - now : Mdss::ENGINE_MIN_WAIT_NANOS;

            if (next == 0u || wait > Mdss::ENGINE_MAX_WAIT_NANOS) wait = Mdss::ENGINE_MAX_WAIT_NANOS;

            engineWake.wait_for(lock, std::chrono::nanoseconds(wait));

            if (engineStop) break;
        }

        const bool compose = jobPending;

        if (compose)
        {
            engineWork = engineJob;
            jobPending = false;
        }

        lock.unlock();

        if (compose) SnapshotTransfer(engineWork);

        {
            std::lock_guard<std::mutex> device(*engineDeviceMutex);

            Mdss::ServiceVsync();
        }

        lock.lock();
    }
}

void Mdss::StartEngine(std::mutex& deviceMutex)
{
    if (engineActive.load()) return;

    engineDeviceMutex = &deviceMutex;
    engineStop = false;
    jobPending = false;
    composeStop = false;
    composeQueued = 0u;
    for (bool& busy : snapshotBusy) busy = false;
    engineActive.store(true);
    composeThread = std::thread(ComposeLoop);
    engineThread = std::thread(EngineLoop);
}

void Mdss::StopEngine()
{
    if (!engineActive.load()) return;

    {
        std::lock_guard<std::mutex> lock(engineMutex);

        engineStop = true;
    }

    {
        std::lock_guard<std::mutex> lock(composeMutex);

        composeStop = true;
    }

    engineWake.notify_all();
    composeWake.notify_all();
    slotWake.notify_all();

    if (engineThread.joinable()) engineThread.join();
    if (composeThread.joinable()) composeThread.join();

    engineActive.store(false);
    engineDeviceMutex = nullptr;
}

bool Mdss::EngineActive()
{
    return engineActive.load();
}

static Types::U64 CtlRead(Types::U32 ctlIndex, Types::U64 offset)
{
    const Types::U64 index = offset / 4ull;

    if (offset == Mdss::CTL_FLUSH) return 0;
    if (offset == Mdss::CTL_START) return 0;
    if (offset == Mdss::CTL_SW_RESET) return 0;
    if (index >= Mdss::MDP_CTL_WORDS) return 0;

    return ctlRegs[ctlIndex][index];
}

static bool CtlDrivesPrimary(Types::U32 ctlIndex)
{
    return (ctlRegs[ctlIndex][Mdss::CTL_INTF_ACTIVE / 4ull] & (1u << Mdss::PRIMARY_INTF_INDEX)) != 0u;
}

static bool CtlCommandMode(Types::U32 ctlIndex)
{
    return (ctlRegs[ctlIndex][Mdss::CTL_TOP / 4ull] & Mdss::CTL_TOP_COMMAND_MODE) != 0u;
}

static Types::U64 LatchCommit(Types::U32 ctlIndex)
{
    std::memcpy(latchedSspp, ssppRegs, sizeof(latchedSspp));
    std::memcpy(latchedLm, lmRegs, sizeof(latchedLm));
    std::memcpy(latchedCtl, ctlRegs[ctlIndex], sizeof(latchedCtl));

    latchedCtlIndex = ctlIndex;
    commitNanos = Clock::GuestNanos();
    commitCount = commitCount + 1u;
    displayStats.commits = displayStats.commits + 1u;
    LOG_DEBUG(Log::Category::Device, "mdss: commit %llu ctl=%u top=0x%x interfaces=0x%x",
              static_cast<unsigned long long>(commitCount), ctlIndex,
              latchedCtl[Mdss::CTL_TOP / 4u], latchedCtl[Mdss::CTL_INTF_ACTIVE / 4u]);

    return QueueTransfer();
}

static Types::U32 LatchedSspp(Types::U32 pipe, Types::U64 offset)
{
    return latchedSspp[pipe][offset / 4ull];
}

static Types::U32 LatchedLm(Types::U32 mixer, Types::U64 offset)
{
    return latchedLm[mixer][offset / 4ull];
}

static Types::U64 CtlLayerOffset(Types::U32 mixer, Types::U32 word)
{
    static const Types::U64 BASES[Mdss::CTL_LAYER_WORDS] =
    {
        Mdss::CTL_LAYER, Mdss::CTL_LAYER_EXT, Mdss::CTL_LAYER_EXT2, Mdss::CTL_LAYER_EXT3, Mdss::CTL_LAYER_EXT4
    };

    if (word == 0u && mixer == 5u) return Mdss::CTL_LAYER_LM5;

    return BASES[word] + static_cast<Types::U64>(mixer) * 4ull;
}

static bool LatchedMixerUsed(Types::U32 mixer)
{
    for (Types::U32 word = 0; word < Mdss::CTL_LAYER_WORDS; ++word)
    {
        if (latchedCtl[CtlLayerOffset(mixer, word) / 4ull] != 0u) return true;
    }

    return false;
}

static bool LatchedOutputSize(Types::U32& width, Types::U32& height)
{
    if (commitCount == 0u) return false;

    Types::U32 totalWidth = 0;
    Types::U32 maxHeight = 0;

    for (Types::U32 mixer = 0; mixer < Mdss::MDP_LM_COUNT; ++mixer)
    {
        if (!LatchedMixerUsed(mixer)) continue;

        const Types::U32 outSize = LatchedLm(mixer, Mdss::LM_OUT_SIZE);

        totalWidth += outSize & 0xFFFFu;

        if ((outSize >> 16) > maxHeight) maxHeight = outSize >> 16;
    }

    if (totalWidth < Mdss::MIN_DIMENSION || totalWidth > Mdss::MAX_DIMENSION) return false;
    if (maxHeight < Mdss::MIN_DIMENSION || maxHeight > Mdss::MAX_DIMENSION) return false;

    width = totalWidth;
    height = maxHeight;

    return true;
}

static void CtlWrite(Types::U32 ctlIndex, Types::U64 offset, Types::U32 word)
{
    const Types::U64 index = offset / 4ull;

    if (index < Mdss::MDP_CTL_WORDS) ctlRegs[ctlIndex][index] = word;

    if (offset == Mdss::CTL_SW_RESET && (word & 1u))
    {
        transfers[ctlIndex] = {};
        transferSequences[ctlIndex] = 0u;
    }

    if (offset == Mdss::CTL_FLUSH && word != 0u && !CtlCommandMode(ctlIndex) && CtlDrivesPrimary(ctlIndex))
    {
        LatchCommit(ctlIndex);
    }

    if (offset != Mdss::CTL_START) return;
    if (word == 0u) return;

    const Types::U64 now = Clock::GuestNanos();

    kickoffNanos[ctlIndex] = now;

    if (dsiStreamChanged && CtlDrivesPrimary(ctlIndex))
    {
        const Types::U32* dsi = dsiRegs[0];

        dsiStreamChanged = false;
        LOG_INFO(Log::Category::Device,
                 "mdss: dsi0 command stream total 0x%x stream 0x%x ctrl 0x%x mdp 0x%x mdp2 0x%x compression 0x%x/0x%x, link transfer %llu us",
                 dsi[Mdss::DSI_COMMAND_MODE_MDP_STREAM0_TOTAL / 4u], dsi[Mdss::DSI_COMMAND_MODE_MDP_STREAM0_CTRL / 4u], dsi[Mdss::DSI_CTRL / 4u],
                 dsi[Mdss::DSI_COMMAND_MODE_MDP_CTRL / 4u], dsi[Mdss::DSI_COMMAND_MODE_MDP_CTRL2 / 4u], dsi[Mdss::DSI_COMPRESSION_MODE_CTRL / 4u],
                 dsi[Mdss::DSI_COMPRESSION_MODE_CTRL2 / 4u], static_cast<unsigned long long>(Mdss::LinkTransferNanos() / 1000ull));
    }
    transferSequences[ctlIndex] = CtlDrivesPrimary(ctlIndex) ? LatchCommit(ctlIndex) : 0u;
    transferCommits[ctlIndex] = CtlDrivesPrimary(ctlIndex) ? commitCount : 0u;
    if (CtlDrivesPrimary(ctlIndex)) FrameStats::NoteKickoff(commitCount);

    intr2Status |= ctlIndex == 5u ? (1u << 23) : (1u << (9u + ctlIndex));
    auto& transfer = transfers[ctlIndex];
    transfer.deadline = TransferDeadline(now);
    transfer.interfaces = ctlRegs[ctlIndex][Mdss::CTL_INTF_ACTIVE / 4u] & ((1u << Mdss::MDP_INTF_COUNT) - 1u);
    transfer.pingpongs = 0;
    for (Types::U32 index = 0; index < Mdss::MDP_INTF_COUNT; ++index)
    {
        if (!(transfer.interfaces & (1u << index))) continue;
        const auto pingpong = intfRegs[index][Mdss::INTF_MUX / 4u] & 0xfu;
        if (pingpong < 6u) transfer.pingpongs |= 1u << pingpong;
    }

    UpdateInterrupt();
    NoteEvent(transfer.deadline);
}

static void CompleteTransfers(Types::U64 now)
{
    for (Types::U32 ctlIndex = 0; ctlIndex < Mdss::MDP_CTL_COUNT; ++ctlIndex)
    {
        auto& transfer = transfers[ctlIndex];
        if (!transfer.deadline || now < transfer.deadline) continue;
        if (transferSequences[ctlIndex] > snapshotSequence.load()) continue;
        transfer.deadline = 0;
        if (kickoffNanos[ctlIndex] != 0u && now > kickoffNanos[ctlIndex])
        {
            const Types::U64 duration = now - kickoffNanos[ctlIndex];

            displayStats.transfers = displayStats.transfers + 1u;
            displayStats.transferNanos = displayStats.transferNanos + duration;
            if (duration > displayStats.transferMaxNanos) displayStats.transferMaxNanos = duration;
            if (transferCommits[ctlIndex] != 0u) FrameStats::NoteDone(transferCommits[ctlIndex], duration);
        }
        ++frameCount;
        intr2Status |= 1u << ctlIndex;
        intrStatus |= (transfer.pingpongs & 15u) << 8;
        intr2Status |= (transfer.pingpongs & 48u) << 26;
        for (Types::U32 index = 0; index < Mdss::MDP_INTF_COUNT; ++index)
            if (transfer.interfaces & (1u << index)) intfIntrStatus[index] |= Mdss::INTF_TEAR_WR_PTR;
        UpdateInterrupt();
    }
}

static bool SsppStatusRegister(Types::U64 offset)
{
    if (offset == Mdss::SSPP_UBWC_STATS_DATA || offset == Mdss::SSPP_UBWC_STATS_DATA_REC1) return true;
    if (offset == Mdss::SSPP_META_ERROR_STATUS || offset == Mdss::SSPP_META_ERROR_STATUS_REC1) return true;
    if (offset == Mdss::SSPP_UBWC_ERROR_STATUS || offset == Mdss::SSPP_UBWC_ERROR_STATUS_REC1) return true;

    return offset == Mdss::SSPP_CLK_STATUS;
}

static void SsppWrite(Types::U32 ssppIndex, Types::U64 offset, Types::U32 word)
{
    const Types::U64 index = offset / 4ull;

    if (index >= Mdss::SSPP_WORDS) return;
    if (SsppStatusRegister(offset)) return;

    ssppRegs[ssppIndex][index] = word;
}

static Types::U64 SsppRead(Types::U32 ssppIndex, Types::U64 offset)
{
    const Types::U64 index = offset / 4ull;

    if (index >= Mdss::SSPP_WORDS) return 0;
    if (SsppStatusRegister(offset)) return 0;

    return ssppRegs[ssppIndex][index];
}

static bool LmIndexOf(Types::U64 offset, Types::U32& index, Types::U64& blockOffset)
{
    if (offset < Mdss::MDP_LM0_OFFSET) return false;
    if (offset >= Mdss::MDP_LM0_OFFSET + Mdss::MDP_LM_COUNT * Mdss::MDP_LM_STRIDE) return false;

    const Types::U64 relative = offset - Mdss::MDP_LM0_OFFSET;

    index = static_cast<Types::U32>(relative / Mdss::MDP_LM_STRIDE);
    blockOffset = relative % Mdss::MDP_LM_STRIDE;

    return blockOffset / 4ull < Mdss::LM_WORDS;
}

static Types::U64 MdpRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    Mdss::ServiceVsync();

    Types::U64 value = 0;

    if (offset < Mdss::MDP_TOP_WINDOW)
    {
        value = MdpTopRead(offset);

        return MaskToWidth(value, AccessWidth(size));
    }

    Types::U32 ssppIndex = 0;
    Types::U64 blockOffset = 0;

    if (SsppIndexOf(offset, ssppIndex, blockOffset))
    {
        value = SsppRead(ssppIndex, blockOffset);

        return MaskToWidth(value, AccessWidth(size));
    }

    Types::U32 lmIndex = 0;

    if (LmIndexOf(offset, lmIndex, blockOffset))
    {
        value = lmRegs[lmIndex][blockOffset / 4ull];

        return MaskToWidth(value, AccessWidth(size));
    }

    if (offset >= Mdss::MDP_CTL0_OFFSET && offset < Mdss::MDP_CTL0_OFFSET + Mdss::MDP_CTL_COUNT * Mdss::MDP_CTL_STRIDE)
    {
        const Types::U64 relative = offset - Mdss::MDP_CTL0_OFFSET;

        value = CtlRead(static_cast<Types::U32>(relative / Mdss::MDP_CTL_STRIDE), relative % Mdss::MDP_CTL_STRIDE);

        return MaskToWidth(value, AccessWidth(size));
    }

    if (offset >= Mdss::MDP_INTF0_OFFSET && offset < Mdss::MDP_INTF0_OFFSET + Mdss::MDP_INTF_COUNT * Mdss::MDP_INTF_STRIDE)
    {
        const Types::U64 relative = offset - Mdss::MDP_INTF0_OFFSET;

        value = IntfRead(static_cast<Types::U32>(relative / Mdss::MDP_INTF_STRIDE), relative % Mdss::MDP_INTF_STRIDE);

        return MaskToWidth(value, AccessWidth(size));
    }

    if (offset >= Mdss::MDP_PP0_OFFSET && offset < Mdss::MDP_PP0_OFFSET + Mdss::MDP_PP_COUNT * Mdss::MDP_PP_STRIDE)
    {
        const Types::U64 relative = offset - Mdss::MDP_PP0_OFFSET;
        const Types::U64 wordIndex = (relative % Mdss::MDP_PP_STRIDE) / 4ull;

        if (wordIndex < Mdss::MDP_PP_WORDS) value = ppRegs[relative / Mdss::MDP_PP_STRIDE][wordIndex];

        return MaskToWidth(value, AccessWidth(size));
    }

    return 0;
}

static void MdpWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    Mdss::ServiceVsync();

    const Types::U32 word = static_cast<Types::U32>(value);

    if (offset < Mdss::MDP_TOP_WINDOW)
    {
        MdpTopWrite(offset, word);

        return;
    }

    Types::U32 ssppIndex = 0;
    Types::U64 blockOffset = 0;

    if (SsppIndexOf(offset, ssppIndex, blockOffset))
    {
        SsppWrite(ssppIndex, blockOffset, word);

        return;
    }

    Types::U32 lmIndex = 0;

    if (LmIndexOf(offset, lmIndex, blockOffset))
    {
        lmRegs[lmIndex][blockOffset / 4ull] = word;

        return;
    }

    if (offset >= Mdss::MDP_CTL0_OFFSET && offset < Mdss::MDP_CTL0_OFFSET + Mdss::MDP_CTL_COUNT * Mdss::MDP_CTL_STRIDE)
    {
        const Types::U64 relative = offset - Mdss::MDP_CTL0_OFFSET;

        CtlWrite(static_cast<Types::U32>(relative / Mdss::MDP_CTL_STRIDE), relative % Mdss::MDP_CTL_STRIDE, word);

        return;
    }

    if (offset >= Mdss::MDP_INTF0_OFFSET && offset < Mdss::MDP_INTF0_OFFSET + Mdss::MDP_INTF_COUNT * Mdss::MDP_INTF_STRIDE)
    {
        const Types::U64 relative = offset - Mdss::MDP_INTF0_OFFSET;

        IntfWrite(static_cast<Types::U32>(relative / Mdss::MDP_INTF_STRIDE), relative % Mdss::MDP_INTF_STRIDE, word);

        return;
    }

    if (offset >= Mdss::MDP_PP0_OFFSET && offset < Mdss::MDP_PP0_OFFSET + Mdss::MDP_PP_COUNT * Mdss::MDP_PP_STRIDE)
    {
        const Types::U64 relative = offset - Mdss::MDP_PP0_OFFSET;
        const Types::U64 wordIndex = (relative % Mdss::MDP_PP_STRIDE) / 4ull;

        if (wordIndex < Mdss::MDP_PP_WORDS) ppRegs[relative / Mdss::MDP_PP_STRIDE][wordIndex] = word;
    }
}

static Types::U64 TopRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    Mdss::ServiceVsync();

    if (offset == Mdss::MDSS_HW_VERSION) return MaskToWidth(Mdss::SDE_HW_VERSION, AccessWidth(size));
    if (offset == Mdss::MDSS_UBWC_DEC_HW_VERSION) return MaskToWidth(Mdss::UBWC_DEC_HW_VERSION, AccessWidth(size));
    if (offset != Mdss::MDSS_HW_INTR_STATUS) return 0;

    Types::U32 sources = 0;

    if ((intrStatus & intrEnable) != 0u || (intr2Status & intr2Enable) != 0u) sources |= Mdss::IRQ_SOURCE_MDP;
    if (AggregateIntfStatus() != 0u) sources |= Mdss::IRQ_SOURCE_MDP;

    for (Types::U32 index = 0; index < Mdss::DSI_COUNT; ++index)
    {
        const Types::U32 control = dsiRegs[index][Mdss::DSI_INT_CTRL / 4ull];

        if ((control & Mdss::DSI_INT_DMA_DONE_STATUS) == 0u) continue;
        if ((control & Mdss::DSI_INT_DMA_DONE_ENABLE) == 0u) continue;

        sources |= index == 0u ? Mdss::IRQ_SOURCE_DSI0 : Mdss::IRQ_SOURCE_DSI1;
    }

    return MaskToWidth(sources, AccessWidth(size));
}

static void TopWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;
}

static Types::U64 VbifRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    const Types::U64 index = offset / 4ull;

    status = Types::Status::Ok;

    if (index >= Mdss::VBIF_WORDS) return 0;

    return MaskToWidth(vbifRegs[index], AccessWidth(size));
}

static void VbifWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    const Types::U64 index = offset / 4ull;
    const Types::U32 word = static_cast<Types::U32>(value);

    status = Types::Status::Ok;

    if (index >= Mdss::VBIF_WORDS) return;

    vbifRegs[index] = word;

    if (offset == Mdss::VBIF_XIN_HALT_CTRL0)
    {
        vbifRegs[Mdss::VBIF_XIN_HALT_CTRL1 / 4ull] = word << Mdss::VBIF_XIN_HALT_ACK_SHIFT;

        return;
    }

    if (offset == Mdss::VBIF_AXI_HALT_CTRL0) vbifRegs[Mdss::VBIF_AXI_HALT_CTRL1 / 4ull] = word & 1u;
}

static Types::U64 DsiRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    const Types::U32 port = *static_cast<const Types::U32*>(context);
    const Types::U64 index = offset / 4ull;

    status = Types::Status::Ok;

    if (offset == Mdss::DSI_HW_VERSION) return MaskToWidth(Mdss::DSI_HW_VERSION_VALUE, AccessWidth(size));
    if (offset == Mdss::DSI_STATUS) return 0;
    if (offset == Mdss::DSI_FIFO_STATUS) return MaskToWidth(Mdss::DSI_FIFO_STATUS_VALUE, AccessWidth(size));
    if (offset == Mdss::DSI_ACK_ERR_STATUS) return 0;
    if (offset == Mdss::DSI_LANE_STATUS) return MaskToWidth(Mdss::DSI_LANE_STATUS_VALUE, AccessWidth(size));
    if (offset == Mdss::DSI_DLN0_PHY_ERR) return 0;
    if (offset == Mdss::DSI_TIMEOUT_STATUS) return 0;
    if (index >= Mdss::DSI_WORDS) return 0;

    return MaskToWidth(dsiRegs[port][index], AccessWidth(size));
}

static Types::U8 DsiHeaderEcc(const Types::U8* bytes)
{
    static constexpr Types::U32 MASKS[] = { 0xF12CB7, 0xF2555B, 0x749A6D, 0xB8E38E, 0xDF03F0, 0xEFFC00 };
    const Types::U32 header = bytes[0] | (Types::U32(bytes[1]) << 8) | (Types::U32(bytes[2]) << 16);
    Types::U8 result = 0;
    for (Types::U32 bit = 0; bit < 6; ++bit)
    {
        Types::U32 value = header & MASKS[bit];
        Types::U32 parity = 0;
        while (value) { parity ^= value & 1u; value >>= 1; }
        result |= parity << bit;
    }
    return result;
}

static void DsiPanelRead(Types::U32 port, Types::U8 command, Types::U8 channel)
{
    Types::U8 response[262] = {};
    const Types::U32 requested = panel.returnBytes[port] ? panel.returnBytes[port] : 1u;
    const Types::U32 count = requested < 256u ? requested : 256u;
    const Types::U32 offset = panel.registerOffset[port][command];
    const bool longResponse = count > 2u;
    response[0] = channel | (longResponse ? 0x1cu : count == 2u ? 0x22u : 0x21u);
    if (longResponse) { response[1] = count; response[2] = count >> 8; }
    for (Types::U32 index = 0; index < count; ++index)
        response[(longResponse ? 4u : 1u) + index] = offset + index < 256u ? panel.registers[port][command][offset + index] : 0u;
    response[3] = DsiHeaderEcc(response);
    const Types::U32 length = longResponse ? count + 6u : 4u;
    if (longResponse)
    {
        Types::U16 crc = 0xFFFFu;
        for (Types::U32 index = 0; index < count; ++index)
        {
            crc ^= response[index + 4u];
            for (Types::U32 bit = 0; bit < 8; ++bit) crc = (crc >> 1) ^ ((crc & 1u) ? 0x8408u : 0u);
        }
        response[count + 4u] = crc;
        response[count + 5u] = crc >> 8;
    }
    const Types::U32 words = longResponse ? 4u : 1u;
    const Types::U32 first = length > 16u ? length - 16u : 0u;
    for (Types::U32 word = 0; word < 4u; ++word) dsiRegs[port][Mdss::DSI_READBACK_DATA / 4u + word] = 0;
    for (Types::U32 index = first; index < length; ++index)
    {
        const Types::U32 position = index - first + (longResponse && length < 16u ? 16u - length : 0u);
        dsiRegs[port][Mdss::DSI_READBACK_DATA / 4u + words - 1u - position / 4u] |=
            Types::U32(response[index]) << (24u - (position & 3u) * 8u);
    }
    dsiRegs[port][Mdss::DSI_READBACK_CTRL / 4u] = length << 16;
    LOG_DEBUG(Log::Category::Device, "dsi: port %u read command 0x%02x offset %u length %u", port, command, offset, count);
}

static bool TraceDsi()
{
    static const bool enabled = std::getenv(Mdss::DSI_TRACE_ENV) != nullptr;

    return enabled;
}

static void TraceDsiWrite(Types::U32 port, const Types::U8* bytes, Types::U32 length)
{
    char text[Mdss::DSI_TRACE_BYTES * 3 + 1] = {};
    const Types::U32 shown = length < Mdss::DSI_TRACE_BYTES ? length : Mdss::DSI_TRACE_BYTES;

    for (Types::U32 index = 0; index < shown; ++index) std::snprintf(text + index * 3, 4, " %02x", bytes[index]);

    LOG_INFO(Log::Category::Device, "dsi: trace port %u write %u bytes:%s at commit %llu", port, length, text,
             static_cast<unsigned long long>(commitCount));
}

static void DsiPanelWrite(Types::U32 port, const Types::U8* bytes, Types::U32 length)
{
    if (!length) return;
    if (TraceDsi()) TraceDsiWrite(port, bytes, length);
    const Types::U8 command = bytes[0];
    if (command == 0xB0u && length >= 3u)
    {
        const Types::U32 offset = length >= 4u ? (Types::U32(bytes[1]) << 8) | bytes[2] : bytes[1];
        std::lock_guard<std::mutex> lock(panelMutex);
        panel.registerOffset[port][bytes[length - 1u]] = offset;
        return;
    }
    if (command == 0x10u || command == 0x11u || command == 0x28u || command == 0x29u || command == 0x38u || command == 0x39u ||
        command == 0x51u || command == 0x53u)
    {
        LOG_INFO(Log::Category::Device, "dsi: port %u panel dcs 0x%02x length %u bytes %02x %02x at commit %llu", port, command, length,
                 length > 1u ? bytes[1] : 0u, length > 2u ? bytes[2] : 0u, static_cast<unsigned long long>(commitCount));
    }
    if (command == 0x39u) panelIdle[port] = true;
    if (command == 0x38u) panelIdle[port] = false;
    {
        std::lock_guard<std::mutex> lock(panelMutex);
        if (command == 0x11u) panel.registers[port][0x0A][0] |= 0x10u;
        if (command == 0x10u) panel.registers[port][0x0A][0] &= ~0x10u;
        if (command == 0x29u) panel.registers[port][0x0A][0] |= 0x04u;
        if (command == 0x28u) panel.registers[port][0x0A][0] &= ~0x04u;
        const Types::U32 offset = panel.registerOffset[port][command];
        for (Types::U32 index = 1; index < length && offset + index - 1u < 256u; ++index)
            panel.registers[port][command][offset + index - 1u] = bytes[index];
        if (length > 1u) panel.registerOffset[port][command] = 0u;
    }
    if (port == 0u && (command == Mdss::PANEL_TE_REGISTER || command == Mdss::PANEL_REFRESH_REGISTER)) RetimeTearEffect();
}

static void DsiCommands(Types::U32 port)
{
    Types::U8 dma[Mdss::DSI_COMMAND_BYTES];
    const auto length = dsiRegs[port][0x4cu / 4u];
    if (length > sizeof(dma)) return;
    const Types::U8* bytes = panel.fifo[port];
    if (!(dsiRegs[port][0x15cu / 4u] & (1u << 2)))
    {
        Smmu::Mapping mapping;
        Types::GuestPhys physical;
        if (Mdss::FetchScanout(dsiRegs[port][0x48u / 4u], dma, length, nullptr, mapping, physical)) return;
        bytes = dma;
    }
    else if (length > panel.fifoLength[port]) return;
    for (Types::U32 at = 0; at + 4u <= length; )
    {
        const auto* packet = bytes + at;
        const bool longPacket = (packet[3] & 0x40u) != 0u;
        const Types::U32 payload = longPacket ? packet[0] | (Types::U32(packet[1]) << 8) : 0u;
        if (payload > length - at - 4u) break;
        const Types::U8 type = packet[2] & 0x3fu;
        if (!longPacket && type == 0x37u) panel.returnBytes[port] = packet[0] | (Types::U16(packet[1]) << 8);
        if (!longPacket && type == 0x06u) DsiPanelRead(port, packet[0], packet[2] & 0xC0u);
        if (!longPacket && (type == 0x05u || type == 0x15u)) DsiPanelWrite(port, packet, type == 0x05u ? 1u : 2u);
        if (!longPacket && (type == 0x13u || type == 0x23u)) DsiPanelWrite(port, packet, type == 0x13u ? 1u : 2u);
        if (longPacket && (type == 0x39u || type == 0x29u)) DsiPanelWrite(port, packet + 4u, payload);

        if (port == 0u && (packet[2] & 0x3fu) == 0x39u && payload == 5u &&
            (packet[4] == 0x2au || packet[4] == 0x2bu))
        {
            const Types::U32 first = (Types::U32(packet[5]) << 8) | packet[6];
            const Types::U32 last = (Types::U32(packet[7]) << 8) | packet[8];
            const auto limit = packet[4] == 0x2au ? Mdss::DCS_PANEL_WIDTH : Mdss::DCS_PANEL_HEIGHT;
            if (first <= last && last < limit)
            {
                if (packet[4] == 0x2au) { panel.x = first; panel.width = last - first + 1u; panel.roiMask |= 1u; }
                else { panel.y = first; panel.height = last - first + 1u; panel.roiMask |= 2u; }
                LOG_DEBUG(Log::Category::Device, "dsi: DCS region %u,%u %ux%u", panel.x, panel.y, panel.width, panel.height);
            }
        }
        at += (4u + payload + 3u) & ~3u;
    }
    panel.fifoLength[port] = 0;
}

static void DsiWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    const Types::U32 port = *static_cast<const Types::U32*>(context);
    const Types::U64 index = offset / 4ull;
    const Types::U32 word = static_cast<Types::U32>(value);

    status = Types::Status::Ok;

    if (index >= Mdss::DSI_WORDS) return;
    if (offset == 0x17cu)
    {
        auto& length = panel.fifoLength[port];
        if (length + 4u <= Mdss::DSI_COMMAND_BYTES)
        {
            for (unsigned i = 0; i < 4; ++i) panel.fifo[port][length + i] = static_cast<Types::U8>(word >> (i * 8u));
            length += 4u;
        }
    }

    if (offset == Mdss::DSI_READBACK_CTRL)
    {
        if (word & 1u)
        {
            dsiRegs[port][index] = 0;
            for (Types::U32 i = 0; i < 4u; ++i) dsiRegs[port][Mdss::DSI_READBACK_DATA / 4u + i] = 0;
        }
        return;
    }
    if (offset == Mdss::DSI_INT_CTRL)
    {
        const auto pending = dsiRegs[port][index] & Mdss::DSI_INT_DMA_DONE_STATUS;
        dsiRegs[port][index] = (word & ~Mdss::DSI_INT_DMA_DONE_STATUS) | (pending & ~word);
        UpdateInterrupt();
        return;
    }
    const Types::U32 previous = dsiRegs[port][index];

    dsiRegs[port][index] = word;

    if (port == 0u && previous != word &&
        (offset == Mdss::DSI_COMMAND_MODE_MDP_STREAM0_CTRL || offset == Mdss::DSI_COMMAND_MODE_MDP_STREAM0_TOTAL ||
         offset == Mdss::DSI_COMPRESSION_MODE_CTRL || offset == Mdss::DSI_COMPRESSION_MODE_CTRL2))
        dsiStreamChanged = true;

    if (offset == Mdss::DSI_CMD_MODE_DMA_SW_TRIGGER)
    {
        if (word & 1u) DsiCommands(port);
        dsiRegs[port][Mdss::DSI_INT_CTRL / 4ull] |= Mdss::DSI_INT_DMA_DONE_STATUS;
        UpdateInterrupt();

        return;
    }

}

static Types::U64 DsiPhyRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    const Types::U32 port = *static_cast<const Types::U32*>(context);
    const Types::U64 index = offset / 4ull;

    status = Types::Status::Ok;

    if (offset == Mdss::DSI_PHY_CMN_PHY_STATUS) return Mdss::DSI_PHY_READY;
    if (offset == Mdss::DSI_PHY_PLL_COMMON_STATUS_ONE) return Mdss::DSI_PHY_READY;
    if (offset == Mdss::DSI_PHY_PLL_COMMON_STATUS_TWO) return Mdss::DSI_PHY_READY;
    if (index >= Mdss::DSI_PHY_WORDS) return 0;

    return MaskToWidth(dsiPhyRegs[port][index], AccessWidth(size));
}

static void DsiPhyWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    const Types::U32 port = *static_cast<const Types::U32*>(context);
    const Types::U64 index = offset / 4ull;

    status = Types::Status::Ok;

    if (index >= Mdss::DSI_PHY_WORDS) return;

    if (offset == Mdss::DSI_PHY_LANE_ULPS_STATUS || offset == Mdss::DSI_PHY_LANE_STOP_STATUS) return;
    const Types::U32 lanes = static_cast<Types::U32>(value) & Mdss::DSI_PHY_LANE_MASK;
    if (offset == Mdss::DSI_PHY_ULPS_ENTRY)
    {
        dsiPhyRegs[port][Mdss::DSI_PHY_LANE_ULPS_STATUS / 4u] &= ~lanes;
        dsiPhyRegs[port][Mdss::DSI_PHY_LANE_STOP_STATUS / 4u] &= ~lanes;
    }
    if (offset == Mdss::DSI_PHY_ULPS_EXIT)
    {
        dsiPhyRegs[port][Mdss::DSI_PHY_LANE_ULPS_STATUS / 4u] |= lanes;
        dsiPhyRegs[port][Mdss::DSI_PHY_LANE_STOP_STATUS / 4u] |= lanes;
    }
    dsiPhyRegs[port][index] = static_cast<Types::U32>(value);
}

static Types::U64 RscRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    const Types::U64 index = offset / 4ull;

    status = Types::Status::Ok;

    if (index >= Mdss::RSC_WORDS) return 0;

    Types::U32 word = rscRegs[index];

    if (offset == Mdss::RSC_PWR_CTRL)
    {
        word = rscCollapsed ? (word | Mdss::RSC_PWR_COLLAPSED) : (word & ~Mdss::RSC_PWR_COLLAPSED);
    }

    if (offset == Mdss::RSC_WRAPPER_DEBUG_CTRL2) word |= Mdss::RSC_BWI_STATUS_DONE;

    return MaskToWidth(word, AccessWidth(size));
}

static void RscWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    const Types::U64 index = offset / 4ull;
    const Types::U32 word = static_cast<Types::U32>(value);

    status = Types::Status::Ok;

    if (index >= Mdss::RSC_WORDS) return;

    rscRegs[index] = word;

    if (offset == Mdss::RSC_WRAPPER_CTRL) rscCollapsed = (word & Mdss::RSC_MODE2_EN) != 0u;
}

static void ResetState()
{
    std::memset(mdpTopRegs, 0, sizeof(mdpTopRegs));
    std::memset(ctlRegs, 0, sizeof(ctlRegs));
    std::memset(intfRegs, 0, sizeof(intfRegs));
    std::memset(ppRegs, 0, sizeof(ppRegs));
    std::memset(vbifRegs, 0, sizeof(vbifRegs));
    std::memset(dsiRegs, 0, sizeof(dsiRegs));
    std::memset(dsiPhyRegs, 0, sizeof(dsiPhyRegs));
    std::memset(rscRegs, 0, sizeof(rscRegs));
    std::memset(ssppRegs, 0, sizeof(ssppRegs));
    std::memset(lmRegs, 0, sizeof(lmRegs));
    std::memset(latchedSspp, 0, sizeof(latchedSspp));
    std::memset(latchedLm, 0, sizeof(latchedLm));
    std::memset(latchedCtl, 0, sizeof(latchedCtl));
    std::memset(intfIntrEnable, 0, sizeof(intfIntrEnable));
    std::memset(intfIntrStatus, 0, sizeof(intfIntrStatus));
    std::memset(intfTimingEnable, 0, sizeof(intfTimingEnable));
    std::memset(panelIdle, 0, sizeof(panelIdle));

    intrEnable = 0;
    intrStatus = 0;
    intr2Enable = 0;
    intr2Status = 0;
    std::memset(transfers, 0, sizeof(transfers));
    std::memset(transferSequences, 0, sizeof(transferSequences));
    std::memset(transferCommits, 0, sizeof(transferCommits));
    std::memset(kickoffNanos, 0, sizeof(kickoffNanos));
    queuedSequence.store(0u);
    snapshotSequence.store(0u);
    composedSequence.store(0u);
    composedCommit.store(0u);
    panelSequence = 0u;
    panelComposition = {};
    nextEventNanos.store(0u);
    tearPinFallNanos = 0u;
    displayStats = {};
    mdpIntfIntrEnable = 0;
    frameCount = 0;
    vsyncTimestamp = 0;
    nextVsyncNanos = 0;
    latchedCtlIndex = 0;
    commitCount = 0;
    std::memset(&panel, 0, sizeof(panel));
    for (Types::U32 port = 0; port < Mdss::DSI_COUNT; ++port)
    {
        panel.registers[port][0xDA][0] = 0x80;
        panel.registers[port][0xDC][0] = 0x05;
        panel.registers[port][0x0A][0] = 0x88;
        panel.registers[port][0x0F][0] = 0x80;
        panel.registers[port][Mdss::PANEL_REFRESH_REGISTER][0] = Mdss::PANEL_REFRESH_NORMAL;
        panel.returnBytes[port] = 1;
        dsiPhyRegs[port][Mdss::DSI_PHY_LANE_ULPS_STATUS / 4u] = Mdss::DSI_PHY_LANE_MASK;
        dsiPhyRegs[port][Mdss::DSI_PHY_LANE_STOP_STATUS / 4u] = Mdss::DSI_PHY_LANE_MASK;
    }

    std::memset(&panelReport, 0, sizeof(panelReport));
    commitNanos = 0;
    translatedScanoutPages = 0;
    unreachableScanoutPages = 0;
    rscCollapsed = true;
}

static Types::Status AddRegion(const char* name, Types::GuestPhys base, Types::U64 size, Mmio::ReadHandler read,
                               Mmio::WriteHandler write, void* context)
{
    if (registeredCount >= Mdss::REGION_COUNT) return Types::Status::OutOfMemory;

    Mmio::Region region;
    region.base = base;
    region.size = size;
    region.read = read;
    region.write = write;
    region.context = context;
    region.name = name;

    const Types::Status status = Mmio::Register(region);

    if (!Types::IsOk(status))
    {
        LOG_ERROR(Log::Category::Device, "mdss: %s registration failed (%s)", name, Types::StatusName(status));

        return status;
    }

    registeredRegions[registeredCount].name = name;
    registeredRegions[registeredCount].base = base;
    registeredRegions[registeredCount].size = size;
    registeredCount = registeredCount + 1u;

    return Types::Status::Ok;
}

Types::Status Mdss::RegisterAll()
{
    if (registered) return Types::Status::Ok;

    ResetState();

    registeredCount = 0;

    interruptLine = Irq::Allocate(Gic::SPI_BASE + static_cast<Types::U32>(SocMap::MDSS_TOP_IRQ), "mdss");

    if (interruptLine == Irq::INVALID_LINE)
    {
        LOG_WARN(Log::Category::Device, "mdss: no interrupt line available");
    }

    Types::Status status = AddRegion("mdss-top", SocMap::MDSS_TOP_BASE, SocMap::MDSS_TOP_SIZE, TopRead, TopWrite, nullptr);
    if (!Types::IsOk(status)) return status;

    status = AddRegion("mdp", SocMap::MDP_BASE, SocMap::MDP_SIZE, MdpRead, MdpWrite, nullptr);
    if (!Types::IsOk(status)) return status;

    status = AddRegion("dsi0", SocMap::DSI0_BASE, SocMap::DSI0_SIZE, DsiRead, DsiWrite, &dsiPortIndex[0]);
    if (!Types::IsOk(status)) return status;

    status = AddRegion("dsi-phy0", SocMap::DSI_PHY0_BASE, SocMap::DSI_PHY0_SIZE, DsiPhyRead, DsiPhyWrite, &phyPortIndex[0]);
    if (!Types::IsOk(status)) return status;

    status = AddRegion("dsi1", SocMap::DSI1_BASE, SocMap::DSI1_SIZE, DsiRead, DsiWrite, &dsiPortIndex[1]);
    if (!Types::IsOk(status)) return status;

    status = AddRegion("dsi-phy1", SocMap::DSI_PHY1_BASE, SocMap::DSI_PHY1_SIZE, DsiPhyRead, DsiPhyWrite, &phyPortIndex[1]);
    if (!Types::IsOk(status)) return status;

    status = AddRegion("vbif", SocMap::VBIF_BASE, SocMap::VBIF_SIZE, VbifRead, VbifWrite, nullptr);
    if (!Types::IsOk(status)) return status;

    status = AddRegion("sde-rsc-wrapper", SocMap::SDE_RSC_WRAPPER_BASE, SocMap::SDE_RSC_WRAPPER_SIZE, RscRead, RscWrite,
                       nullptr);
    if (!Types::IsOk(status)) return status;

    nextVsyncNanos = Clock::GuestNanos() + Mdss::VSYNC_PERIOD_NANOS;
    registered = true;

    LOG_INFO(Log::Category::Device, "mdss: %u regions registered, panel %ux%u on intf %u", registeredCount,
             Mdss::PANEL_WIDTH, Mdss::PANEL_HEIGHT, Mdss::PRIMARY_INTF_INDEX);

    return Types::Status::Ok;
}

void Mdss::Shutdown()
{
    Mdss::StopEngine();

    ResetState();

    registeredCount = 0;
    registered = false;
    interruptLine = Irq::INVALID_LINE;
}

bool Mdss::IsRegistered()
{
    return registered;
}

Types::U32 Mdss::RegionCount()
{
    return registeredCount;
}

const char* Mdss::RegionName(Types::U32 index)
{
    if (index >= registeredCount) return nullptr;

    return registeredRegions[index].name;
}

bool Mdss::RegionExtent(Types::U32 index, Types::GuestPhys& base, Types::U64& size)
{
    if (index >= registeredCount) return false;

    base = registeredRegions[index].base;
    size = registeredRegions[index].size;

    return true;
}

Irq::Line Mdss::InterruptLine()
{
    return interruptLine;
}

void Mdss::ServiceVsync()
{
    if (!registered) return;

    const Types::U64 now = Clock::GuestNanos();

    CompleteTransfers(now);
    ReportDisplayStats(now);

    if (tearPinFallNanos != 0u && now >= tearPinFallNanos)
    {
        tearPinFallNanos = 0u;
        Tlmm::SetInput(Mdss::PANEL_TE_GPIO, false);
    }

    if (now >= nextVsyncNanos)
    {
        const Types::U64 period = FramePeriodNanos();
        Types::U32 due = 0;

        while (nextVsyncNanos <= now && due < Mdss::VSYNC_CATCHUP_LIMIT)
        {
            nextVsyncNanos = nextVsyncNanos + period;
            due = due + 1u;
        }

        if (nextVsyncNanos <= now) nextVsyncNanos = now + period;

        for (Types::U32 index = 0; index < due; ++index) RaiseVsync();

        PulseTearPin(now);
    }

    RefreshNextEvent();
}

void Mdss::TriggerVsync()
{
    nextVsyncNanos = Clock::GuestNanos() + FramePeriodNanos();

    RaiseVsync();
    PulseTearPin(Clock::GuestNanos());
    RefreshNextEvent();
}

Types::U32 Mdss::FrameCount()
{
    return frameCount;
}

Types::U64 Mdss::VsyncTimestamp()
{
    return vsyncTimestamp;
}

Types::U32 Mdss::InterruptStatus()
{
    return intrStatus;
}

Types::U32 Mdss::InterruptEnable()
{
    return intrEnable;
}

bool Mdss::TimingEngineEnabled(Types::U32 intfIndex)
{
    if (intfIndex >= Mdss::MDP_INTF_COUNT) return false;

    return intfTimingEnable[intfIndex] != 0u;
}

bool Mdss::IntfMode(Types::U32 intfIndex, Types::U32& width, Types::U32& height)
{
    if (intfIndex >= Mdss::MDP_INTF_COUNT) return false;

    const Types::U32* regs = intfRegs[intfIndex];
    const Types::U32 hsyncPeriod = regs[Mdss::INTF_HSYNC_CTL / 4ull] >> 16;
    const Types::U32 activeHctl = regs[Mdss::INTF_ACTIVE_HCTL / 4ull];
    const Types::U32 verticalStart = regs[Mdss::INTF_ACTIVE_V_START_F0 / 4ull];
    const Types::U32 verticalEnd = regs[Mdss::INTF_ACTIVE_V_END_F0 / 4ull];

    if (hsyncPeriod == 0u) return false;
    if (verticalEnd <= verticalStart) return false;

    const Types::U32 right = (activeHctl >> 16) & 0xFFFFu;
    const Types::U32 left = activeHctl & 0xFFFFu;

    if (right < left) return false;

    const Types::U32 candidateWidth = right - left + 1u;
    const Types::U32 candidateHeight = (verticalEnd - verticalStart + 1u) / hsyncPeriod;

    if (candidateWidth < Mdss::MIN_DIMENSION || candidateWidth > Mdss::MAX_DIMENSION) return false;
    if (candidateHeight < Mdss::MIN_DIMENSION || candidateHeight > Mdss::MAX_DIMENSION) return false;

    width = candidateWidth;
    height = candidateHeight;

    return true;
}

void Mdss::ScanoutGeometry(Types::U32& width, Types::U32& height)
{
    Types::U32 candidateWidth = 0;
    Types::U32 candidateHeight = 0;

    if (Mdss::IntfMode(Mdss::PRIMARY_INTF_INDEX, candidateWidth, candidateHeight))
    {
        width = ClampDimension(candidateWidth, Mdss::CONSOLE_WIDTH);
        height = ClampDimension(candidateHeight, Mdss::CONSOLE_HEIGHT);

        return;
    }

    if (LatchedOutputSize(candidateWidth, candidateHeight))
    {
        width = ClampDimension(candidateWidth, Mdss::CONSOLE_WIDTH);
        height = ClampDimension(candidateHeight, Mdss::CONSOLE_HEIGHT);

        return;
    }

    width = ClampDimension(Mdss::PANEL_WIDTH, Mdss::CONSOLE_WIDTH);
    height = ClampDimension(Mdss::PANEL_HEIGHT, Mdss::CONSOLE_HEIGHT);
}

Types::U64 Mdss::CommitCount()
{
    return commitCount;
}

Types::U64 Mdss::LastCommitNanos()
{
    return commitNanos;
}

float Mdss::PanelLuminance()
{
    std::lock_guard<std::mutex> lock(panelMutex);

    const Types::U8 power = panel.registers[0][0x0A][0];

    if (!panel.valid) return 1.0f;
    if ((power & Mdss::PANEL_POWER_LIT) != Mdss::PANEL_POWER_LIT) return 0.0f;

    const float reference = static_cast<float>(Mdss::PANEL_REFERENCE_NITS);

    if ((panel.registers[0][0x53][0] & Mdss::PANEL_HLPM_LEVEL_MASK) != 0u) return static_cast<float>(Mdss::PANEL_HLPM_NITS) / reference;

    const Types::U32 code = ((static_cast<Types::U32>(panel.registers[0][0x51][0]) << 8) | panel.registers[0][0x51][1]) & Mdss::PANEL_BRIGHTNESS_MAX;
    const float nits = static_cast<float>(code) * static_cast<float>(Mdss::PANEL_PEAK_NITS) / static_cast<float>(Mdss::PANEL_BRIGHTNESS_MAX);

    return nits >= reference ? 1.0f : nits / reference;
}

std::string Mdss::PipeRegisterReport(Types::U32 pipe)
{
    std::string text;
    char line[64];

    if (pipe >= Mdss::SSPP_COUNT) return text;

    for (Types::U32 index = Mdss::PIPE_REPORT_FIRST_WORD; index < Mdss::SSPP_WORDS; ++index)
    {
        if (latchedSspp[pipe][index] == 0u) continue;
        std::snprintf(line, sizeof(line), "%04x:%x,", index * 4u, latchedSspp[pipe][index]);
        text += line;
    }

    return text;
}

std::string Mdss::PanelPowerReport()
{
    std::string text;
    char line[256];

    for (Types::U32 port = 0; port < Mdss::DSI_COUNT; ++port)
    {
        const Types::U8 power = panel.registers[port][0x0A][0];

        std::snprintf(line, sizeof(line), "port%u_power=0x%02x port%u_sleep_out=%u port%u_display_on=%u port%u_idle=%u "
                      "port%u_brightness=%02x%02x port%u_control=0x%02x ",
                      port, power, port, (power & 0x10u) != 0u ? 1u : 0u, port, (power & 0x04u) != 0u ? 1u : 0u, port,
                      panelIdle[port] ? 1u : 0u, port, panel.registers[port][0x51][0], panel.registers[port][0x51][1], port,
                      panel.registers[port][0x53][0]);
        text += line;
    }

    Types::U32 lit = 0;
    Types::U32 sampled = 0;

    {
        std::lock_guard<std::mutex> lock(panelMutex);

        for (Types::U64 offset = 0; offset < DCS_PANEL_BYTES; offset += PANEL_SAMPLE_STRIDE_BYTES)
        {
            ++sampled;
            if (panel.pixels[offset] != 0u || panel.pixels[offset + 1u] != 0u || panel.pixels[offset + 2u] != 0u) ++lit;
        }
    }

    std::snprintf(line, sizeof(line), "panel_lit_samples=%u/%u panel_luminance=%.3f ", lit, sampled, Mdss::PanelLuminance());
    text += line;
    text += "phy0=";
    for (Types::U32 index = 0; index < Mdss::DSI_PHY_WORDS; ++index)
    {
        if (dsiPhyRegs[0][index] == 0u) continue;
        std::snprintf(line, sizeof(line), "%03x:%x,", index * 4u, dsiPhyRegs[0][index]);
        text += line;
    }
    text += " dsi0=";
    for (Types::U32 index = 0; index < Mdss::DSI_WORDS; ++index)
    {
        if (dsiRegs[0][index] == 0u) continue;
        std::snprintf(line, sizeof(line), "%03x:%x,", index * 4u, dsiRegs[0][index]);
        text += line;
    }
    text += " intf0=";
    for (Types::U32 index = 0; index < Mdss::MDP_INTF_WORDS; ++index)
    {
        if (intfRegs[Mdss::PRIMARY_INTF_INDEX][index] == 0u) continue;
        std::snprintf(line, sizeof(line), "%03x:%x,", index * 4u, intfRegs[Mdss::PRIMARY_INTF_INDEX][index]);
        text += line;
    }
    text += " ";
    text += "intf_timing=";
    for (Types::U32 index = 0; index < Mdss::MDP_INTF_COUNT; ++index) text += intfTimingEnable[index] != 0u ? '1' : '0';

    std::snprintf(line, sizeof(line), " rsc_collapsed=%u panel_valid=%u roi=%u,%u %ux%u commits=%llu composed_commit=%llu frames=%u",
                  rscCollapsed ? 1u : 0u, panel.valid, panel.x, panel.y, panel.width, panel.height,
                  static_cast<unsigned long long>(commitCount), static_cast<unsigned long long>(composedCommit.load()), frameCount);
    text += line;

    return text;
}

Types::U64 Mdss::QueuedSequence()
{
    return queuedSequence.load();
}

Types::U64 Mdss::ComposedSequence()
{
    return composedSequence.load();
}

Types::U64 Mdss::WaitComposed(Types::U64 seenSequence, Types::U64 timeoutNanos)
{
    std::unique_lock<std::mutex> lock(composedMutex);

    composedWake.wait_for(lock, std::chrono::nanoseconds(timeoutNanos), [seenSequence]() { return composedSequence.load() > seenSequence; });

    return composedSequence.load();
}

Types::Status Mdss::ReadComposed(Mdss::Composition& composition, Types::U8* rgba, Types::U64 capacity, Scanout::Report& report,
                                 Types::U64& sequence)
{
    if (!rgba || capacity < DCS_PANEL_BYTES) return Types::Status::InvalidArgument;

    std::lock_guard<std::mutex> lock(panelMutex);

    if (!panel.valid || panelSequence == 0u) return Types::Status::NotFound;

    std::memcpy(rgba, panel.pixels, DCS_PANEL_BYTES);
    report = panelReport;
    report.width = DCS_PANEL_WIDTH;
    report.height = DCS_PANEL_HEIGHT;
    composition = panelComposition;
    composition.width = DCS_PANEL_WIDTH;
    composition.height = DCS_PANEL_HEIGHT;
    sequence = panelSequence;

    return static_cast<Types::Status>(panel.status);
}

Types::U64 Mdss::ComposedCommit()
{
    return composedCommit.load();
}

static void AddPipeLayer(Mdss::Composition& composition, Types::U32 mixerSlot, Types::U32 pipe, Types::U32 rect,
                         Types::U32 stage)
{
    if (composition.layerCount >= Mdss::MAX_LAYERS) return;

    Mdss::Layer& layer = composition.layers[composition.layerCount];
    const bool second = rect != 0u;
    const Types::U32 mixer = composition.mixers[mixerSlot].index;
    const Types::U32 size = LatchedSspp(pipe, second ? Mdss::SSPP_SRC_SIZE_REC1 : Mdss::SSPP_SRC_SIZE);
    const Types::U32 origin = LatchedSspp(pipe, second ? Mdss::SSPP_SRC_XY_REC1 : Mdss::SSPP_SRC_XY);
    const Types::U32 outSize = LatchedSspp(pipe, second ? Mdss::SSPP_OUT_SIZE_REC1 : Mdss::SSPP_OUT_SIZE);
    const Types::U32 outOrigin = LatchedSspp(pipe, second ? Mdss::SSPP_OUT_XY_REC1 : Mdss::SSPP_OUT_XY);
    const Types::U32 colorStride = LatchedSspp(pipe, Mdss::SSPP_SRC_YSTRIDE0);
    const Types::U32 metaStride = LatchedSspp(pipe, Mdss::SSPP_SRC_YSTRIDE1);

    std::memset(&layer, 0, sizeof(layer));

    layer.kind = Mdss::LayerKind::Pipe;
    layer.mixer = mixerSlot;
    layer.pipe = pipe;
    layer.rect = rect;
    layer.stage = stage;
    layer.colorAddress = LatchedSspp(pipe, second ? Mdss::SSPP_SRC1_ADDR : Mdss::SSPP_SRC0_ADDR);
    layer.metaAddress = LatchedSspp(pipe, second ? Mdss::SSPP_SRC3_ADDR : Mdss::SSPP_SRC2_ADDR);
    layer.colorPitch = second ? colorStride >> 16 : colorStride & 0xFFFFu;
    layer.metaPitch = second ? metaStride >> 16 : metaStride & 0xFFFFu;
    layer.format = LatchedSspp(pipe, second ? Mdss::SSPP_SRC_FORMAT_REC1 : Mdss::SSPP_SRC_FORMAT);
    layer.unpack = LatchedSspp(pipe, second ? Mdss::SSPP_SRC_UNPACK_PATTERN_REC1 : Mdss::SSPP_SRC_UNPACK_PATTERN);
    layer.opMode = LatchedSspp(pipe, second ? Mdss::SSPP_SRC_OP_MODE_REC1 : Mdss::SSPP_SRC_OP_MODE);
    layer.fetchConfig = LatchedSspp(pipe, 0x48u); // SSPP_FETCH_CONFIG, shared by both rectangles.
    layer.constantColor = LatchedSspp(pipe, second ? Mdss::SSPP_SRC_CONSTANT_COLOR_REC1 : Mdss::SSPP_SRC_CONSTANT_COLOR);
    layer.srcX = origin & 0xFFFFu;
    layer.srcY = origin >> 16;
    layer.srcWidth = size & 0xFFFFu;
    layer.srcHeight = size >> 16;
    layer.outX = outOrigin & 0xFFFFu;
    layer.outY = outOrigin >> 16;
    layer.outWidth = outSize & 0xFFFFu;
    layer.outHeight = outSize >> 16;
    layer.secureStatus = LatchedSspp(pipe, Mdss::SSPP_SRC_ADDR_SW_STATUS);
    layer.decimation = pipe < Mdss::SSPP_VIG_COUNT ? LatchedSspp(pipe, Mdss::SSPP_DECIMATION_CONFIG) : 0u;

    if (!second)
    {
        layer.chromaAddress = LatchedSspp(pipe, Mdss::SSPP_SRC1_ADDR);
        layer.chromaMetaAddress = LatchedSspp(pipe, Mdss::SSPP_SRC3_ADDR);
        layer.chromaPitch = colorStride >> 16;
        layer.chromaMetaPitch = metaStride >> 16;
    }

    for (Types::U32 word = 0; word < Mdss::SSPP_CSC_WORDS && pipe < Mdss::SSPP_VIG_COUNT; ++word)
        layer.csc[word] = LatchedSspp(pipe, Mdss::SSPP_VIG_CSC_10BIT + word * 4ull);

    if (stage > Mdss::BASE_STAGE && stage - Mdss::BASE_STAGE - 1u < Mdss::LM_BLEND_STAGES)
    {
        const Types::U64 blend = Mdss::LM_BLEND_STAGE_BASES[stage - Mdss::BASE_STAGE - 1u];
        const Types::U32 constants = LatchedLm(mixer, blend + Mdss::LM_BLEND_CONST_ALPHA);

        layer.blendOp = LatchedLm(mixer, blend + Mdss::LM_BLEND_OP);
        layer.foregroundAlpha = (constants >> 16) & 0xFFu;
        layer.backgroundAlpha = constants & 0xFFu;
    }

    composition.layerCount = composition.layerCount + 1u;
}

static void AddColorFillLayers(Mdss::Composition& composition, Types::U32 mixerSlot)
{
    const Types::U32 mixer = composition.mixers[mixerSlot].index;

    for (Types::U32 stageIndex = 0; stageIndex < Mdss::LM_BLEND_STAGES; ++stageIndex)
    {
        const Types::U64 blend = Mdss::LM_BLEND_STAGE_BASES[stageIndex];
        const Types::U32 blendOp = LatchedLm(mixer, blend + Mdss::LM_BLEND_OP);

        if ((blendOp & Mdss::LM_BLEND_COLOR_FILL) == 0u) continue;
        if (composition.layerCount >= Mdss::MAX_LAYERS) return;

        Mdss::Layer& layer = composition.layers[composition.layerCount];
        const Types::U32 constants = LatchedLm(mixer, blend + Mdss::LM_BLEND_CONST_ALPHA);
        const Types::U32 size = LatchedLm(mixer, blend + Mdss::LM_FILL_SIZE);
        const Types::U32 origin = LatchedLm(mixer, blend + Mdss::LM_FILL_XY);

        std::memset(&layer, 0, sizeof(layer));

        layer.kind = Mdss::LayerKind::ColorFill;
        layer.mixer = mixerSlot;
        layer.stage = stageIndex + Mdss::BASE_STAGE + 1u;
        layer.outX = origin & 0xFFFFu;
        layer.outY = origin >> 16;
        layer.outWidth = size & 0xFFFFu;
        layer.outHeight = size >> 16;
        layer.blendOp = blendOp;
        layer.foregroundAlpha = (constants >> 16) & 0xFFu;
        layer.backgroundAlpha = constants & 0xFFu;
        layer.fillColor0 = LatchedLm(mixer, blend + Mdss::LM_FILL_COLOR_0);
        layer.fillColor1 = LatchedLm(mixer, blend + Mdss::LM_FILL_COLOR_1);

        composition.layerCount = composition.layerCount + 1u;
    }
}

static void AddStagedPipes(Mdss::Composition& composition, Types::U32 mixerSlot, const Types::U32* layerWords)
{
    for (Types::U32 pipe = 0; pipe < Mdss::SSPP_COUNT; ++pipe)
    {
        for (Types::U32 rect = 0; rect < Mdss::SSPP_RECTS; ++rect)
        {
            const StageField& field = STAGE_FIELDS[pipe][rect];
            Types::U32 stage = (layerWords[field.word] >> field.start) & ((1u << field.bits) - 1u);

            if (field.overflowMask != 0u && (layerWords[1] & field.overflowMask) != 0u) stage += 1u << field.bits;
            if (stage == 0u) continue;

            AddPipeLayer(composition, mixerSlot, pipe, rect, stage);
        }
    }
}

static void SortLayersByStage(Mdss::Composition& composition)
{
    for (Types::U32 outer = 1; outer < composition.layerCount; ++outer)
    {
        Mdss::Layer moving = composition.layers[outer];
        Types::U32 inner = outer;

        while (inner > 0u)
        {
            const Mdss::Layer& before = composition.layers[inner - 1u];
            const bool after = before.mixer > moving.mixer || (before.mixer == moving.mixer && before.stage > moving.stage);

            if (!after) break;

            composition.layers[inner] = before;
            inner = inner - 1u;
        }

        composition.layers[inner] = moving;
    }
}

bool Mdss::LatchedComposition(Mdss::Composition& composition)
{
    composition.commitCount = commitCount;
    composition.commitNanos = commitNanos;
    composition.ctl = latchedCtlIndex;
    composition.ctlTop = latchedCtl[Mdss::CTL_TOP / 4ull];
    composition.width = 0;
    composition.height = 0;
    composition.mixerCount = 0;
    composition.layerCount = 0;

    if (commitCount == 0u) return false;

    Types::U32 layerWords[Mdss::MDP_LM_COUNT][Mdss::CTL_LAYER_WORDS];

    for (Types::U32 mixer = 0; mixer < Mdss::MDP_LM_COUNT; ++mixer)
    {
        bool used = false;

        for (Types::U32 word = 0; word < Mdss::CTL_LAYER_WORDS; ++word)
        {
            layerWords[mixer][word] = latchedCtl[CtlLayerOffset(mixer, word) / 4ull];

            if (layerWords[mixer][word] != 0u) used = true;
        }

        if (!used) continue;

        Mdss::Mixer& slot = composition.mixers[composition.mixerCount];
        const Types::U32 outSize = LatchedLm(mixer, Mdss::LM_OUT_SIZE);

        slot.index = mixer;
        slot.opMode = LatchedLm(mixer, Mdss::LM_OP_MODE);
        slot.width = outSize & 0xFFFFu;
        slot.height = outSize >> 16;
        slot.originX = 0;
        slot.borderColor0 = LatchedLm(mixer, Mdss::LM_BORDER_COLOR_0);
        slot.borderColor1 = LatchedLm(mixer, Mdss::LM_BORDER_COLOR_1);
        slot.borderOut = (layerWords[mixer][0] & Mdss::CTL_MIXER_BORDER_OUT) != 0u;

        composition.mixerCount = composition.mixerCount + 1u;
    }

    for (Types::U32 outer = 1; outer < composition.mixerCount; ++outer)
    {
        const Mdss::Mixer moving = composition.mixers[outer];
        const bool movingRight = (moving.opMode & Mdss::LM_OP_MODE_RIGHT_MIXER) != 0u;
        Types::U32 inner = outer;

        while (inner > 0u)
        {
            const bool beforeRight = (composition.mixers[inner - 1u].opMode & Mdss::LM_OP_MODE_RIGHT_MIXER) != 0u;

            if (!beforeRight || movingRight) break;

            composition.mixers[inner] = composition.mixers[inner - 1u];
            inner = inner - 1u;
        }

        composition.mixers[inner] = moving;
    }

    for (Types::U32 slot = 0; slot < composition.mixerCount; ++slot)
    {
        Mdss::Mixer& mixer = composition.mixers[slot];

        mixer.originX = composition.width;
        composition.width = composition.width + mixer.width;

        if (mixer.height > composition.height) composition.height = mixer.height;

        AddStagedPipes(composition, slot, layerWords[mixer.index]);
        AddColorFillLayers(composition, slot);
    }

    SortLayersByStage(composition);

    return composition.mixerCount != 0u;
}

bool Mdss::DisplayComposition(Mdss::Composition& composition)
{
    const bool valid = LatchedComposition(composition);
    std::lock_guard<std::mutex> lock(panelMutex);
    if (panel.valid)
    {
        composition.width = DCS_PANEL_WIDTH;
        composition.height = DCS_PANEL_HEIGHT;
    }
    return valid;
}

Types::Status Mdss::ReadDisplay(const Mdss::Composition& composition, Types::U8* rgba, Types::U64 capacity, Scanout::Report& report)
{
    {
        std::lock_guard<std::mutex> lock(panelMutex);
        if (panel.valid)
        {
            if (!rgba || capacity < DCS_PANEL_BYTES) return Types::Status::InvalidArgument;
            std::memcpy(rgba, panel.pixels, DCS_PANEL_BYTES);
            report = panelReport;
            report.width = DCS_PANEL_WIDTH;
            report.height = DCS_PANEL_HEIGHT;
            return static_cast<Types::Status>(panel.status);
        }
    }
    return Scanout::Compose(composition, rgba, capacity, report);
}

Smmu::Mapping Mdss::ScanoutPhysical(Types::U64 deviceAddress, Types::GuestPhys& physical)
{
    physical = 0;

    Types::GuestPhys translated = 0;
    const Smmu::Mapping mapping = Smmu::TranslateStream(Mdss::UNSECURE_STREAM_ID, deviceAddress, translated);

    if (mapping == Smmu::Mapping::NotAttached) physical = deviceAddress;
    if (mapping == Smmu::Mapping::Translated) physical = translated;

    return mapping;
}

Types::U32 Mdss::TranslatedScanoutPages()
{
    return translatedScanoutPages;
}

Types::U32 Mdss::UnreachableScanoutPages()
{
    return unreachableScanoutPages;
}

static Smmu::Mapping CachedScanoutPhysical(Mdss::ScanoutPageCache* cache, Types::U64 deviceAddress, Types::GuestPhys& physical)
{
    if (!cache) return Mdss::ScanoutPhysical(deviceAddress, physical);

    const Types::U64 page = deviceAddress >> Smmu::PAGE_SHIFT;
    const Types::U64 offset = deviceAddress & (Smmu::PAGE_BYTES - 1ull);
    const Types::U32 slot = static_cast<Types::U32>(page % Mdss::SCANOUT_CACHE_PAGES);

    if (!cache->valid[slot] || cache->page[slot] != page)
    {
        Types::GuestPhys base = 0;

        cache->mapping[slot] = Mdss::ScanoutPhysical(page << Smmu::PAGE_SHIFT, base);
        cache->physical[slot] = base;
        cache->page[slot] = page;
        cache->valid[slot] = true;
    }

    physical = cache->mapping[slot] == Smmu::Mapping::Faulted ? 0 : cache->physical[slot] + offset;

    return cache->mapping[slot];
}

void Mdss::ClearSourceSnapshot(Mdss::SourceSnapshot& snapshot)
{
    snapshot.spanCount = 0u;
    snapshot.pages.clear();
    snapshot.bytes.clear();
}

bool Mdss::CaptureSourceSpan(Mdss::SourceSnapshot& snapshot, Types::U64 deviceAddress, Types::U64 length)
{
    if (length == 0u || length > Mdss::SOURCE_SNAPSHOT_MAX_SPAN_BYTES || snapshot.spanCount >= Mdss::SOURCE_SNAPSHOT_SPANS) return false;
    if (deviceAddress > ~0ull - (length - 1ull)) return false;

    const Types::U64 firstPage = deviceAddress >> Smmu::PAGE_SHIFT;
    const Types::U64 endPage = (deviceAddress + length - 1ull) >> Smmu::PAGE_SHIFT;

    for (Types::U32 index = 0; index < snapshot.spanCount; ++index)
    {
        const Mdss::SourceSpan& span = snapshot.spans[index];

        if (firstPage >= span.firstPage && endPage < span.firstPage + span.pageCount) return true;
    }

    static constexpr Types::U64 MAX_TOTAL_SNAPSHOT_PAGES = (Mdss::SOURCE_SNAPSHOT_MAX_SPAN_BYTES * 4ull) / Smmu::PAGE_BYTES;
    const Types::U64 pageIndex = snapshot.pages.size();
    const Types::U64 pageCount = endPage - firstPage + 1ull;

    if (pageCount > MAX_TOTAL_SNAPSHOT_PAGES || pageIndex > MAX_TOTAL_SNAPSHOT_PAGES - pageCount) return false;

    snapshot.pages.resize(pageIndex + pageCount);
    snapshot.bytes.resize((pageIndex + pageCount) * Smmu::PAGE_BYTES);

    for (Types::U64 page = 0; page < pageCount; ++page)
    {
        Mdss::SourcePage& entry = snapshot.pages[pageIndex + page];
        Types::U8* bytes = snapshot.bytes.data() + (pageIndex + page) * Smmu::PAGE_BYTES;

        entry.mapping = Mdss::ScanoutPhysical((firstPage + page) << Smmu::PAGE_SHIFT, entry.physical);
        entry.readable = entry.mapping != Smmu::Mapping::Faulted && Memory::IsRam(entry.physical) &&
                         Memory::IsRam(entry.physical + Smmu::PAGE_BYTES - 1ull) &&
                         Types::IsOk(Memory::ReadBlock(entry.physical, bytes, Smmu::PAGE_BYTES));
    }

    snapshot.spans[snapshot.spanCount] = { firstPage, pageCount, pageIndex };
    snapshot.spanCount = snapshot.spanCount + 1u;

    return true;
}

Types::U64 Mdss::SourceSnapshotBytes(const Mdss::SourceSnapshot& snapshot)
{
    return snapshot.bytes.size();
}

static const Mdss::SourcePage* SnapshotPage(const Mdss::SourceSnapshot& snapshot, Types::U64 page, const Types::U8*& bytes)
{
    for (Types::U32 index = 0; index < snapshot.spanCount; ++index)
    {
        const Mdss::SourceSpan& span = snapshot.spans[index];

        if (page < span.firstPage || page - span.firstPage >= span.pageCount) continue;

        const Types::U64 slot = span.pageIndex + page - span.firstPage;

        bytes = snapshot.bytes.data() + slot * Smmu::PAGE_BYTES;

        return &snapshot.pages[slot];
    }

    return nullptr;
}

const Types::U8* Mdss::MapScanout(Mdss::ScanoutPageCache* cache, Types::U64 deviceAddress, Types::U64 length, Smmu::Mapping& mapping,
                                  Types::GuestPhys& physical)
{
    const Types::U64 offset = deviceAddress & (Smmu::PAGE_BYTES - 1ull);

    if (length == 0u || offset + length > Smmu::PAGE_BYTES) return nullptr;

    const Types::U8* captured = nullptr;
    const Mdss::SourcePage* page = cache && cache->snapshot ? SnapshotPage(*cache->snapshot, deviceAddress >> Smmu::PAGE_SHIFT, captured) : nullptr;

    if (page)
    {
        mapping = page->mapping;
        physical = page->mapping == Smmu::Mapping::Faulted ? 0 : page->physical + offset;

        return page->readable ? captured + offset : nullptr;
    }

    mapping = CachedScanoutPhysical(cache, deviceAddress, physical);

    if (mapping == Smmu::Mapping::Faulted || !Memory::IsRam(physical) || !Memory::IsRam(physical + length - 1ull)) return nullptr;

    return static_cast<const Types::U8*>(Memory::HostPointer(physical));
}

static bool ReadScanoutChunkCached(Mdss::ScanoutPageCache* cache, Types::U64 deviceAddress, Types::U8* destination, Types::U64 length,
                                   Smmu::Mapping& mapping, Types::GuestPhys& physical)
{
    const Types::U8* captured = nullptr;
    const Mdss::SourcePage* page = cache && cache->snapshot ?
        SnapshotPage(*cache->snapshot, deviceAddress >> Smmu::PAGE_SHIFT, captured) : nullptr;

    if (page)
    {
        const Types::U64 offset = deviceAddress & (Smmu::PAGE_BYTES - 1ull);

        mapping = page->mapping;
        physical = page->mapping == Smmu::Mapping::Faulted ? 0 : page->physical + offset;

        if (!page->readable) return false;

        std::memcpy(destination, captured + offset, length);

        if (mapping == Smmu::Mapping::Translated) ++translatedScanoutPages;

        return true;
    }

    mapping = CachedScanoutPhysical(cache, deviceAddress, physical);

    if (mapping == Smmu::Mapping::Faulted) return false;
    if (!Memory::IsRam(physical) || !Memory::IsRam(physical + length - 1ull)) return false;
    if (!Types::IsOk(Memory::ReadBlock(physical, destination, length))) return false;

    if (mapping == Smmu::Mapping::Translated) ++translatedScanoutPages;

    return true;
}

static Types::U32 FetchScanoutChunks(Mdss::ScanoutPageCache* cache, Types::U64 deviceAddress, Types::U8* destination, Types::U64 length,
                                     Types::U8* reachable, Smmu::Mapping& firstMapping, Types::GuestPhys& firstPhysical)
{
    Types::U64 done = 0;
    Types::U32 unreachable = 0;

    while (done < length)
    {
        const Types::U64 address = deviceAddress + done;
        const Types::U64 toPageEnd = Smmu::PAGE_BYTES - (address & (Smmu::PAGE_BYTES - 1ull));

        Types::U64 chunk = length - done;

        if (chunk > toPageEnd) chunk = toPageEnd;

        Smmu::Mapping mapping = Smmu::Mapping::Faulted;
        Types::GuestPhys physical = 0;
        const bool readable = ReadScanoutChunkCached(cache, address, destination + done, chunk, mapping, physical);

        if (done == 0u)
        {
            firstMapping = mapping;
            firstPhysical = physical;
        }

        if (!readable)
        {
            std::memset(destination + done, Mdss::UNREACHABLE_FILL, chunk);
            ++unreachableScanoutPages;
            ++unreachable;
        }

        if (reachable) std::memset(reachable + done, readable ? 1 : 0, chunk);

        done += chunk;
    }

    return unreachable;
}

Types::U32 Mdss::FetchScanout(Types::U64 deviceAddress, Types::U8* destination, Types::U64 length, Types::U8* reachable,
                               Smmu::Mapping& firstMapping, Types::GuestPhys& firstPhysical)
{
    return FetchScanoutChunks(nullptr, deviceAddress, destination, length, reachable, firstMapping, firstPhysical);
}

Types::U32 Mdss::FetchScanoutCached(Mdss::ScanoutPageCache& cache, Types::U64 deviceAddress, Types::U8* destination, Types::U64 length,
                                     Types::U8* reachable, Smmu::Mapping& firstMapping, Types::GuestPhys& firstPhysical)
{
    return FetchScanoutChunks(&cache, deviceAddress, destination, length, reachable, firstMapping, firstPhysical);
}

bool Mdss::RscCollapsed()
{
    return rscCollapsed;
}

Types::U32 Mdss::DsiInterruptControl(Types::U32 controller)
{
    if (controller >= Mdss::DSI_COUNT) return 0;

    return dsiRegs[controller][Mdss::DSI_INT_CTRL / 4ull];
}

void Mdss::SaveState(Mdss::SavedState& saved)
{
    {
        std::lock_guard<std::mutex> lock(panelMutex);

        saved.panel = panel;
    }
    std::memcpy(saved.transfers, transfers, sizeof(transfers));
    saved.vsyncTimestamp = vsyncTimestamp;
    saved.nextVsyncNanos = nextVsyncNanos;
    saved.commitCount = commitCount;
    saved.commitNanos = commitNanos;
    saved.intrEnable = intrEnable;
    saved.intrStatus = intrStatus;
    saved.intr2Enable = intr2Enable;
    saved.intr2Status = intr2Status;
    saved.mdpIntfIntrEnable = mdpIntfIntrEnable;
    saved.frameCount = frameCount;
    saved.rscCollapsed = rscCollapsed ? 1u : 0u;
    saved.latchedCtlIndex = latchedCtlIndex;

    std::memcpy(saved.ssppRegs, ssppRegs, sizeof(ssppRegs));
    std::memcpy(saved.lmRegs, lmRegs, sizeof(lmRegs));
    std::memcpy(saved.latchedSspp, latchedSspp, sizeof(latchedSspp));
    std::memcpy(saved.latchedLm, latchedLm, sizeof(latchedLm));
    std::memcpy(saved.latchedCtl, latchedCtl, sizeof(latchedCtl));

    for (Types::U32 index = 0; index < Mdss::MDP_TOP_WORDS; ++index) saved.mdpTopRegs[index] = mdpTopRegs[index];

    for (Types::U32 block = 0; block < Mdss::MDP_CTL_COUNT; ++block)
    {
        for (Types::U32 index = 0; index < Mdss::MDP_CTL_WORDS; ++index) saved.ctlRegs[block][index] = ctlRegs[block][index];
    }

    for (Types::U32 block = 0; block < Mdss::MDP_INTF_COUNT; ++block)
    {
        for (Types::U32 index = 0; index < Mdss::MDP_INTF_WORDS; ++index) saved.intfRegs[block][index] = intfRegs[block][index];

        saved.intfIntrEnable[block] = intfIntrEnable[block];
        saved.intfIntrStatus[block] = intfIntrStatus[block];
        saved.intfTimingEnable[block] = intfTimingEnable[block];
    }

    for (Types::U32 block = 0; block < Mdss::MDP_PP_COUNT; ++block)
    {
        for (Types::U32 index = 0; index < Mdss::MDP_PP_WORDS; ++index) saved.ppRegs[block][index] = ppRegs[block][index];
    }

    for (Types::U32 index = 0; index < Mdss::VBIF_WORDS; ++index) saved.vbifRegs[index] = vbifRegs[index];

    for (Types::U32 block = 0; block < Mdss::DSI_COUNT; ++block)
    {
        for (Types::U32 index = 0; index < Mdss::DSI_WORDS; ++index) saved.dsiRegs[block][index] = dsiRegs[block][index];

        for (Types::U32 index = 0; index < Mdss::DSI_PHY_WORDS; ++index) saved.dsiPhyRegs[block][index] = dsiPhyRegs[block][index];

        saved.dsiPortIndex[block] = dsiPortIndex[block];
        saved.phyPortIndex[block] = phyPortIndex[block];
    }

    for (Types::U32 index = 0; index < Mdss::RSC_WORDS; ++index) saved.rscRegs[index] = rscRegs[index];
}

bool Mdss::RestoreState(const Mdss::SavedState& saved)
{
    if (saved.latchedCtlIndex >= Mdss::MDP_CTL_COUNT) return false;
    if (saved.panel.roiMask > 3u || saved.panel.valid > 1u || saved.panel.status > static_cast<Types::U32>(Types::Status::NotFound) ||
        saved.panel.x > DCS_PANEL_WIDTH || saved.panel.width > DCS_PANEL_WIDTH - saved.panel.x ||
        saved.panel.y > DCS_PANEL_HEIGHT || saved.panel.height > DCS_PANEL_HEIGHT - saved.panel.y) return false;
    for (auto length : saved.panel.fifoLength) if (length > DSI_COMMAND_BYTES) return false;
    for (const auto& transfer : saved.transfers)
        if (transfer.interfaces >= (1u << MDP_INTF_COUNT) || transfer.pingpongs >= 64u) return false;
    {
        std::lock_guard<std::mutex> lock(panelMutex);

        panel = saved.panel;
        panelReport = {};
        panelSequence = 0u;
    }
    std::memcpy(transfers, saved.transfers, sizeof(transfers));
    std::memset(transferSequences, 0, sizeof(transferSequences));

    vsyncTimestamp = saved.vsyncTimestamp;
    nextVsyncNanos = saved.nextVsyncNanos;
    commitCount = saved.commitCount;
    commitNanos = saved.commitNanos;
    intrEnable = saved.intrEnable;
    intrStatus = saved.intrStatus;
    intr2Enable = saved.intr2Enable;
    intr2Status = saved.intr2Status;
    mdpIntfIntrEnable = saved.mdpIntfIntrEnable;
    frameCount = saved.frameCount;
    rscCollapsed = saved.rscCollapsed != 0;
    latchedCtlIndex = saved.latchedCtlIndex;

    std::memcpy(ssppRegs, saved.ssppRegs, sizeof(ssppRegs));
    std::memcpy(lmRegs, saved.lmRegs, sizeof(lmRegs));
    std::memcpy(latchedSspp, saved.latchedSspp, sizeof(latchedSspp));
    std::memcpy(latchedLm, saved.latchedLm, sizeof(latchedLm));
    std::memcpy(latchedCtl, saved.latchedCtl, sizeof(latchedCtl));

    for (Types::U32 index = 0; index < Mdss::MDP_TOP_WORDS; ++index) mdpTopRegs[index] = saved.mdpTopRegs[index];

    for (Types::U32 block = 0; block < Mdss::MDP_CTL_COUNT; ++block)
    {
        for (Types::U32 index = 0; index < Mdss::MDP_CTL_WORDS; ++index) ctlRegs[block][index] = saved.ctlRegs[block][index];
    }

    for (Types::U32 block = 0; block < Mdss::MDP_INTF_COUNT; ++block)
    {
        for (Types::U32 index = 0; index < Mdss::MDP_INTF_WORDS; ++index) intfRegs[block][index] = saved.intfRegs[block][index];

        intfIntrEnable[block] = saved.intfIntrEnable[block];
        intfIntrStatus[block] = saved.intfIntrStatus[block];
        intfTimingEnable[block] = saved.intfTimingEnable[block];
    }

    for (Types::U32 block = 0; block < Mdss::MDP_PP_COUNT; ++block)
    {
        for (Types::U32 index = 0; index < Mdss::MDP_PP_WORDS; ++index) ppRegs[block][index] = saved.ppRegs[block][index];
    }

    for (Types::U32 index = 0; index < Mdss::VBIF_WORDS; ++index) vbifRegs[index] = saved.vbifRegs[index];

    for (Types::U32 block = 0; block < Mdss::DSI_COUNT; ++block)
    {
        for (Types::U32 index = 0; index < Mdss::DSI_WORDS; ++index) dsiRegs[block][index] = saved.dsiRegs[block][index];

        for (Types::U32 index = 0; index < Mdss::DSI_PHY_WORDS; ++index) dsiPhyRegs[block][index] = saved.dsiPhyRegs[block][index];

        dsiPortIndex[block] = saved.dsiPortIndex[block];
        phyPortIndex[block] = saved.phyPortIndex[block];
    }

    for (Types::U32 index = 0; index < Mdss::RSC_WORDS; ++index) rscRegs[index] = saved.rscRegs[index];

    bool level = ((intrStatus & intrEnable) != 0u) || ((intr2Status & intr2Enable) != 0u);

    for (Types::U32 index = 0; index < Mdss::MDP_INTF_COUNT; ++index)
    {
        if ((intfIntrStatus[index] & intfIntrEnable[index]) != 0u) level = true;
    }

    for (Types::U32 index = 0; index < Mdss::DSI_COUNT; ++index)
    {
        const auto control = dsiRegs[index][Mdss::DSI_INT_CTRL / 4ull];
        if ((control & (Mdss::DSI_INT_DMA_DONE_STATUS | Mdss::DSI_INT_DMA_DONE_ENABLE)) ==
            (Mdss::DSI_INT_DMA_DONE_STATUS | Mdss::DSI_INT_DMA_DONE_ENABLE)) level = true;
    }

    return interruptLine == Irq::INVALID_LINE || Irq::CurrentLevel(interruptLine) == level;
}
