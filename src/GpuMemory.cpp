#include "GpuMemory.hpp"

#include "KgslSmmu.hpp"
#include "Log.hpp"
#include "Memory.hpp"
#include "Smmu.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_set>
#include <vector>

struct CacheSlot
{
    Types::U64 page;
    Types::U8* host;
    Types::U32 generation;
};

struct RecordedPage
{
    Types::U64 page;
    Types::U32 offset;
};

static constexpr Types::U32 RD_CMD = 2u;
static constexpr Types::U32 RD_GPUADDR = 3u;
static constexpr Types::U32 RD_CMDSTREAM_ADDR = 6u;
static constexpr Types::U32 RD_BUFFER_CONTENTS = 12u;
static constexpr Types::U32 RD_CHIP_ID = 14u;
static constexpr Types::U64 CHIP_ID = 0x43050A01ull;

static thread_local CacheSlot cacheSlots[GpuMemory::CACHE_SLOTS];
static std::atomic<Types::U32> cacheGeneration{1u};
static Types::U64 livePageTable;
static bool liveActive;
static std::atomic<Types::U64> liveFaults{0u};
static std::atomic<Types::U64> livePagesResolved{0u};
static std::atomic<Types::U32> faultLog{0u};
static std::atomic<Types::U64> writeGeneration{0u};
static std::mutex regionMutex;
static std::vector<GpuMemory::HostRegion> hostRegions;
static Types::U64 regionSerial;
static Types::U64 regionGeneration;

static std::mutex recordMutex;
static std::atomic<bool> recordingActive{false};
static std::FILE* recordStream;
static std::vector<Types::U8> recordBytes;
static std::vector<RecordedPage> recordPages;
static std::unordered_set<Types::U64> recordSeen;
static Types::U64 recordedPages;

static Types::U32 SlotFor(Types::U64 page)
{
    Types::U64 mixed = page >> 12;

    mixed ^= mixed >> 17;
    mixed *= 0x9E3779B97F4A7C15ull;

    return static_cast<Types::U32>(mixed >> 40) & (GpuMemory::CACHE_SLOTS - 1u);
}

static void Remember(Types::U64 page, const Types::U8* host)
{
    if (recordStream == nullptr) return;

    RecordedPage entry;
    entry.page = page;
    entry.offset = static_cast<Types::U32>(recordBytes.size());

    recordBytes.insert(recordBytes.end(), host, host + GpuMemory::PAGE_BYTES);
    recordPages.push_back(entry);
}

static Types::U8* ResolveLive(Types::U64 page)
{
    Types::GuestPhys physical = 0;

    if (KgslSmmu::TranslatePageTable(livePageTable, page, physical) != Smmu::Mapping::Translated) return nullptr;
    if ((physical & GpuMemory::PAGE_OFFSET_MASK) != 0ull) return nullptr;
    if (!Memory::IsRam(physical) || !Memory::IsRam(physical + GpuMemory::PAGE_OFFSET_MASK)) return nullptr;

    return static_cast<Types::U8*>(Memory::ResolveHost(physical, GpuMemory::PAGE_BYTES));
}

static Types::U8* LivePage(void* opaque, Types::U64 page, bool write)
{
    if (!liveActive) return nullptr;

    CacheSlot& slot = cacheSlots[SlotFor(page)];
    const Types::U32 generation = cacheGeneration.load(std::memory_order_relaxed);

    if (slot.generation == generation && slot.page == page) return slot.host;

    Types::U8* host = ResolveLive(page);

    if (host == nullptr)
    {
        ++liveFaults;

        if (faultLog.fetch_add(1u, std::memory_order_relaxed) < 16u)
        {
            LOG_WARN(Log::Category::Device, "gpu: %s of iova 0x%llx did not translate through the submission's page table",
                     write ? "write" : "read", static_cast<unsigned long long>(page));
        }

        return nullptr;
    }

    ++livePagesResolved;

    if (recordingActive.load(std::memory_order_acquire))
    {
        std::lock_guard<std::mutex> lock(recordMutex);

        if (recordStream != nullptr && recordSeen.insert(page).second) Remember(page, host);
    }

    slot.page = page;
    slot.host = host;
    slot.generation = generation;

    return host;
}

void GpuMemory::RegisterHostRegion(Types::U8* base, Types::U64 length)
{
    std::lock_guard<std::mutex> lock(regionMutex);

    GpuMemory::HostRegion region;
    region.base = base;
    region.length = length;
    region.id = ++regionSerial;

    hostRegions.push_back(region);
    std::sort(hostRegions.begin(), hostRegions.end(),
              [](const GpuMemory::HostRegion& left, const GpuMemory::HostRegion& right) { return left.base < right.base; });
    ++regionGeneration;
}

void GpuMemory::UnregisterHostRegion(Types::U8* base)
{
    std::lock_guard<std::mutex> lock(regionMutex);

    for (auto region = hostRegions.begin(); region != hostRegions.end(); ++region)
    {
        if (region->base != base) continue;

        hostRegions.erase(region);
        ++regionGeneration;

        return;
    }
}

bool GpuMemory::FindHostRegion(const Types::U8* host, GpuMemory::HostRegion& region)
{
    std::lock_guard<std::mutex> lock(regionMutex);

    auto after = std::upper_bound(hostRegions.begin(), hostRegions.end(), host,
                                  [](const Types::U8* value, const GpuMemory::HostRegion& entry) { return value < entry.base; });

    if (after == hostRegions.begin()) return false;

    const GpuMemory::HostRegion& candidate = *(after - 1);

    if (host >= candidate.base + candidate.length) return false;

    region = candidate;

    return true;
}

Types::U64 GpuMemory::HostRegionGeneration()
{
    std::lock_guard<std::mutex> lock(regionMutex);

    return regionGeneration;
}

static Types::U8* OverlayPage(void* opaque, Types::U64 page, bool write)
{
    const GpuMemory::Overlay* overlay = static_cast<const GpuMemory::Overlay*>(opaque);

    if (page >= overlay->iova && page - overlay->iova < overlay->length) return overlay->bytes + (page - overlay->iova);

    return overlay->base->page(overlay->base->opaque, page, write);
}

GpuMemory::Space GpuMemory::OverlaySpace(GpuMemory::Overlay* overlay)
{
    GpuMemory::Space space;
    space.page = OverlayPage;
    space.opaque = overlay;

    return space;
}

bool GpuMemory::Read(const Space& space, Types::U64 iova, void* data, Types::U64 bytes)
{
    Types::U8* out = static_cast<Types::U8*>(data);

    while (bytes != 0ull)
    {
        const Types::U64 page = iova & ~GpuMemory::PAGE_OFFSET_MASK;
        const Types::U64 offset = iova - page;
        const Types::U64 chunk = (GpuMemory::PAGE_BYTES - offset) < bytes ? (GpuMemory::PAGE_BYTES - offset) : bytes;
        const Types::U8* host = space.page(space.opaque, page, false);

        if (host == nullptr) return false;

        std::memcpy(out, host + offset, chunk);

        out += chunk;
        iova += chunk;
        bytes -= chunk;
    }

    return true;
}

Types::U64 GpuMemory::WriteGeneration()
{
    return writeGeneration.load(std::memory_order_relaxed);
}

bool GpuMemory::Write(const Space& space, Types::U64 iova, const void* data, Types::U64 bytes)
{
    const Types::U8* in = static_cast<const Types::U8*>(data);

    writeGeneration.fetch_add(1u, std::memory_order_relaxed);

    while (bytes != 0ull)
    {
        const Types::U64 page = iova & ~GpuMemory::PAGE_OFFSET_MASK;
        const Types::U64 offset = iova - page;
        const Types::U64 chunk = (GpuMemory::PAGE_BYTES - offset) < bytes ? (GpuMemory::PAGE_BYTES - offset) : bytes;
        Types::U8* host = space.page(space.opaque, page, true);

        if (host == nullptr) return false;

        std::memcpy(host + offset, in, chunk);

        in += chunk;
        iova += chunk;
        bytes -= chunk;
    }

    return true;
}

bool GpuMemory::Read32(const Space& space, Types::U64 iova, Types::U32& value)
{
    value = 0;

    return GpuMemory::Read(space, iova, &value, 4ull);
}

bool GpuMemory::Write32(const Space& space, Types::U64 iova, Types::U32 value)
{
    return GpuMemory::Write(space, iova, &value, 4ull);
}

bool GpuMemory::Write64(const Space& space, Types::U64 iova, Types::U64 value)
{
    return GpuMemory::Write(space, iova, &value, 8ull);
}

void GpuMemory::BeginLive(Types::U64 pageTable)
{
    if (cacheGeneration.fetch_add(1u) + 1u == 0u)
    {
        for (Types::U32 index = 0; index < GpuMemory::CACHE_SLOTS; ++index) cacheSlots[index].generation = 0u;

        cacheGeneration.store(1u);
    }

    livePageTable = pageTable;
    liveActive = true;

    {
        std::lock_guard<std::mutex> lock(recordMutex);

        recordBytes.clear();
        recordPages.clear();
        recordSeen.clear();
    }
}

GpuMemory::Space GpuMemory::LiveSpace()
{
    GpuMemory::Space space;
    space.page = LivePage;
    space.opaque = nullptr;

    return space;
}

void GpuMemory::EndLive()
{
    liveActive = false;
    livePageTable = 0;

    ++cacheGeneration;

    std::lock_guard<std::mutex> lock(recordMutex);

    recordBytes.clear();
    recordPages.clear();
    recordSeen.clear();
}

Types::U64 GpuMemory::LiveFaults()
{
    return liveFaults;
}

Types::U64 GpuMemory::LivePagesResolved()
{
    return livePagesResolved;
}

static void WriteSection(Types::U32 type, const void* data, Types::U32 bytes)
{
    std::fwrite(&type, sizeof(type), 1, recordStream);
    std::fwrite(&bytes, sizeof(bytes), 1, recordStream);

    if (bytes != 0u) std::fwrite(data, 1, bytes, recordStream);
}

static void WriteAddress(Types::U32 type, Types::U64 iova, Types::U32 length)
{
    const Types::U32 words[3] = { static_cast<Types::U32>(iova), length, static_cast<Types::U32>(iova >> 32) };

    WriteSection(type, words, sizeof(words));
}

static void CloseRecordingLocked()
{
    if (recordStream == nullptr) return;

    std::fclose(recordStream);
    recordStream = nullptr;
    recordingActive.store(false, std::memory_order_release);
}

bool GpuMemory::OpenRecording(const char* path)
{
    std::lock_guard<std::mutex> lock(recordMutex);

    CloseRecordingLocked();

    if (path == nullptr || path[0] == '\0') return false;

    recordStream = std::fopen(path, "wb");

    if (recordStream == nullptr)
    {
        LOG_WARN(Log::Category::Device, "gpu: cannot open the execution recording %s", path);

        return false;
    }

    WriteSection(RD_CHIP_ID, &CHIP_ID, sizeof(CHIP_ID));
    std::fflush(recordStream);
    recordingActive.store(true, std::memory_order_release);

    LOG_INFO(Log::Category::Device, "gpu: recording every page each submission touches into %s", path);

    return true;
}

bool GpuMemory::OpenRecordingFromEnvironment()
{
    const char* path = std::getenv(GpuMemory::RECORD_ENV);

    if (path == nullptr) return false;

    return GpuMemory::OpenRecording(path);
}

void GpuMemory::CloseRecording()
{
    std::lock_guard<std::mutex> lock(recordMutex);

    CloseRecordingLocked();
}

bool GpuMemory::IsRecording()
{
    return recordingActive.load(std::memory_order_acquire);
}

void GpuMemory::RecordSubmission(const char* text)
{
    std::lock_guard<std::mutex> lock(recordMutex);

    if (recordStream == nullptr) return;

    WriteSection(RD_CMD, text, static_cast<Types::U32>(std::strlen(text)) + 1u);

    for (const RecordedPage& entry : recordPages)
    {
        WriteAddress(RD_GPUADDR, entry.page, GpuMemory::PAGE_BYTES);
        WriteSection(RD_BUFFER_CONTENTS, recordBytes.data() + entry.offset, GpuMemory::PAGE_BYTES);
    }

    recordedPages += recordPages.size();
}

void GpuMemory::RecordStream(Types::U64 ibIova, Types::U32 ibDwords)
{
    std::lock_guard<std::mutex> lock(recordMutex);

    if (recordStream == nullptr) return;

    WriteAddress(RD_CMDSTREAM_ADDR, ibIova, ibDwords);
    std::fflush(recordStream);
}

Types::U64 GpuMemory::RecordedPages()
{
    std::lock_guard<std::mutex> lock(recordMutex);

    return recordedPages;
}
