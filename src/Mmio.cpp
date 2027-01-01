#include "Mmio.hpp"

#include <atomic>
#include <cstdint>

static constexpr Types::U32 MAX_REGIONS = 256;
static constexpr Types::U64 ADDRESS_LIMIT = ~static_cast<Types::U64>(0);

static constexpr Types::U32 PAGE_CACHE_SIZE = 1u << 10;
static constexpr Types::U32 PAGE_CACHE_MASK = PAGE_CACHE_SIZE - 1;
static constexpr Types::U32 PAGE_CACHE_REGION_BITS = 9;
static constexpr Types::U64 PAGE_CACHE_REGION_MASK = (Types::U64(1) << PAGE_CACHE_REGION_BITS) - 1;
static constexpr Types::U64 PAGE_CACHE_NO_REGION = PAGE_CACHE_REGION_MASK;
static constexpr Types::U64 PAGE_CACHE_EMPTY = ~static_cast<Types::U64>(0);
static constexpr Types::U64 PAGE_CACHE_HASH = 0x9E3779B97F4A7C15ull;
static constexpr Types::U32 PAGE_CACHE_HASH_SHIFT = 54;

static_assert(MAX_REGIONS < PAGE_CACHE_NO_REGION, "a region index must stay distinguishable from the unmapped marker");
static_assert(PAGE_CACHE_EMPTY >> PAGE_CACHE_REGION_BITS > (ADDRESS_LIMIT >> Types::PAGE_SHIFT),
              "the empty marker must decode to a page number that no address can produce");

static constexpr Types::U32 MAX_OVERLAYS = 32;

static_assert(MAX_REGIONS + MAX_OVERLAYS == Mmio::INDEX_CAPACITY, "every region and overlay needs its own statistics slot");

static Mmio::Region regions[MAX_REGIONS];
static std::atomic<Types::U32> regionCount{0};
static Mmio::Region overlays[MAX_OVERLAYS];
static std::atomic<Types::U32> overlayCount{0};
static std::atomic<bool> frozen{false};
static std::atomic<Types::U64> pageCache[PAGE_CACHE_SIZE];
static std::atomic<Types::U64> fallbackAccesses{0};

static Types::U32 PageCacheSlot(Types::U64 page)
{
    return static_cast<Types::U32>((page * PAGE_CACHE_HASH) >> PAGE_CACHE_HASH_SHIFT) & PAGE_CACHE_MASK;
}

static void ClearPageCache()
{
    for (Types::U32 index = 0; index < PAGE_CACHE_SIZE; ++index)
    {
        pageCache[index].store(PAGE_CACHE_EMPTY, std::memory_order_relaxed);
    }
}

static bool Overlaps(const Mmio::Region& left, const Mmio::Region& right)
{
    if (left.size == 0 || right.size == 0) return false;

    const Types::U64 leftLast = left.base + (left.size - 1);
    const Types::U64 rightLast = right.base + (right.size - 1);

    if (leftLast < right.base) return false;
    if (rightLast < left.base) return false;

    return true;
}

static void SortByBase(Types::U32 count)
{
    for (Types::U32 index = 1; index < count; ++index)
    {
        const Mmio::Region current = regions[index];
        Types::U32 slot = index;

        while (slot > 0 && regions[slot - 1].base > current.base)
        {
            regions[slot] = regions[slot - 1];
            --slot;
        }

        regions[slot] = current;
    }
}

static const Mmio::Region* FindLinear(Types::GuestPhys address, Types::U32 count)
{
    for (Types::U32 index = 0; index < count; ++index)
    {
        const Mmio::Region& region = regions[index];
        if (address >= region.base && address - region.base < region.size) return &region;
    }

    return nullptr;
}

static const Mmio::Region* FindBinaryAndRecord(Types::GuestPhys address, Types::U32 count, Types::U64 page, Types::U32 slot)
{
    Types::U32 low = 0;
    Types::U32 high = count;

    while (low < high)
    {
        const Types::U32 middle = low + ((high - low) >> 1);
        if (regions[middle].base <= address) low = middle + 1;
        else high = middle;
    }

    const Types::U64 pageFirst = page << Types::PAGE_SHIFT;
    const Types::U64 pageLast = pageFirst | Types::PAGE_MASK;

    if (low != 0)
    {
        const Mmio::Region& candidate = regions[low - 1];

        if (address - candidate.base < candidate.size)
        {
            if (candidate.base <= pageFirst && pageLast - candidate.base < candidate.size)
            {
                pageCache[slot].store((page << PAGE_CACHE_REGION_BITS) | (low - 1), std::memory_order_relaxed);
            }

            return &candidate;
        }

        if (candidate.base + (candidate.size - 1) >= pageFirst) return nullptr;
    }

    if (low < count && regions[low].base <= pageLast) return nullptr;

    pageCache[slot].store((page << PAGE_CACHE_REGION_BITS) | PAGE_CACHE_NO_REGION, std::memory_order_relaxed);

    return nullptr;
}

static const Mmio::Region* FindOverlay(Types::GuestPhys address)
{
    const Types::U32 count = overlayCount.load(std::memory_order_acquire);

    for (Types::U32 index = 0; index < count; ++index)
    {
        const Mmio::Region& overlay = overlays[index];
        if (address >= overlay.base && address - overlay.base < overlay.size) return &overlay;
    }

    return nullptr;
}

Types::Status Mmio::Initialise()
{
    ClearPageCache();

    overlayCount.store(0, std::memory_order_relaxed);
    regionCount.store(0, std::memory_order_relaxed);
    fallbackAccesses.store(0, std::memory_order_relaxed);
    frozen.store(false, std::memory_order_release);

    return Types::Status::Ok;
}

void Mmio::Shutdown()
{
    ClearPageCache();

    overlayCount.store(0, std::memory_order_relaxed);
    regionCount.store(0, std::memory_order_relaxed);
    fallbackAccesses.store(0, std::memory_order_relaxed);
    frozen.store(false, std::memory_order_release);
}

Types::Status Mmio::Register(const Mmio::Region& region)
{
    if (frozen.load(std::memory_order_acquire)) return Types::Status::Unsupported;
    if (region.size == 0) return Types::Status::InvalidArgument;
    if (region.base > ADDRESS_LIMIT - (region.size - 1)) return Types::Status::InvalidArgument;
    if (!region.read && !region.write) return Types::Status::InvalidArgument;

    const Types::U32 count = regionCount.load(std::memory_order_relaxed);
    if (count >= MAX_REGIONS) return Types::Status::OutOfMemory;

    for (Types::U32 index = 0; index < count; ++index)
    {
        if (Overlaps(regions[index], region)) return Types::Status::InvalidArgument;
    }

    regions[count] = region;
    ClearPageCache();
    regionCount.store(count + 1, std::memory_order_release);

    return Types::Status::Ok;
}

Types::Status Mmio::RegisterOverlay(const Mmio::Region& region)
{
    if (frozen.load(std::memory_order_acquire)) return Types::Status::Unsupported;
    if (region.size == 0) return Types::Status::InvalidArgument;
    if (region.base > ADDRESS_LIMIT - (region.size - 1)) return Types::Status::InvalidArgument;
    if (!region.read && !region.write) return Types::Status::InvalidArgument;

    const Types::U32 count = overlayCount.load(std::memory_order_relaxed);
    if (count >= MAX_OVERLAYS) return Types::Status::OutOfMemory;

    for (Types::U32 index = 0; index < count; ++index)
    {
        if (Overlaps(overlays[index], region)) return Types::Status::InvalidArgument;
    }

    overlays[count] = region;
    overlayCount.store(count + 1, std::memory_order_release);

    return Types::Status::Ok;
}

Types::U32 Mmio::OverlayCount()
{
    return overlayCount.load(std::memory_order_acquire);
}

Types::Status Mmio::Freeze()
{
    if (frozen.load(std::memory_order_acquire)) return Types::Status::Ok;

    SortByBase(regionCount.load(std::memory_order_relaxed));
    ClearPageCache();
    frozen.store(true, std::memory_order_release);

    return Types::Status::Ok;
}

const Mmio::Region* Mmio::Find(Types::GuestPhys address)
{
    if (overlayCount.load(std::memory_order_relaxed) != 0)
    {
        const Mmio::Region* overlay = FindOverlay(address);
        if (overlay) return overlay;
    }

    const bool isFrozen = frozen.load(std::memory_order_acquire);
    const Types::U32 count = regionCount.load(std::memory_order_acquire);

    if (count == 0) return nullptr;
    if (!isFrozen) return FindLinear(address, count);

    const Types::U64 page = address >> Types::PAGE_SHIFT;
    const Types::U32 slot = PageCacheSlot(page);
    const Types::U64 cached = pageCache[slot].load(std::memory_order_relaxed);

    if ((cached >> PAGE_CACHE_REGION_BITS) == page)
    {
        const Types::U64 region = cached & PAGE_CACHE_REGION_MASK;

        if (region == PAGE_CACHE_NO_REGION) return nullptr;
        if (region >= count) return FindBinaryAndRecord(address, count, page, slot);

        return &regions[region];
    }

    return FindBinaryAndRecord(address, count, page, slot);
}

static Mmio::FallbackRead fallbackRead = nullptr;
static Mmio::FallbackWrite fallbackWrite = nullptr;

Types::Status Mmio::SetFallback(Mmio::FallbackRead read, Mmio::FallbackWrite write)
{
    if (!read || !write) return Types::Status::InvalidArgument;

    fallbackRead = read;
    fallbackWrite = write;

    return Types::Status::Ok;
}

void Mmio::ClearFallback()
{
    fallbackRead = nullptr;
    fallbackWrite = nullptr;
}

Types::U64 Mmio::FallbackAccessCount()
{
    return fallbackAccesses.load(std::memory_order_relaxed);
}

Types::U64 Mmio::Read(Types::GuestPhys address, Types::AccessSize size, Types::Status& status)
{
    const Mmio::Region* region = Mmio::Find(address);
    if (!region)
    {
        if (fallbackRead)
        {
            fallbackAccesses.fetch_add(1, std::memory_order_relaxed);
            status = Types::Status::Ok;
            return fallbackRead(address, size);
        }

        status = Types::Status::Unmapped;
        return 0;
    }

    const Types::U64 offset = address - region->base;
    if (static_cast<Types::U64>(size) > region->size - offset)
    {
        status = Types::Status::Unmapped;
        return 0;
    }

    if (!region->read)
    {
        status = Types::Status::Permission;
        return 0;
    }

    status = Types::Status::Ok;

    return region->read(region->context, offset, size, status);
}

void Mmio::Write(Types::GuestPhys address, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    const Mmio::Region* region = Mmio::Find(address);
    if (!region)
    {
        if (fallbackWrite)
        {
            fallbackAccesses.fetch_add(1, std::memory_order_relaxed);
            status = Types::Status::Ok;
            fallbackWrite(address, value, size);
            return;
        }

        status = Types::Status::Unmapped;
        return;
    }

    const Types::U64 offset = address - region->base;
    if (static_cast<Types::U64>(size) > region->size - offset)
    {
        status = Types::Status::Unmapped;
        return;
    }

    if (!region->write)
    {
        status = Types::Status::Permission;
        return;
    }

    status = Types::Status::Ok;
    region->write(region->context, offset, value, size, status);
}

Types::U32 Mmio::RegionCount()
{
    return regionCount.load(std::memory_order_acquire);
}

Types::U32 Mmio::IndexOf(const Mmio::Region* region)
{
    if (!region) return Mmio::NO_INDEX;

    const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(region);
    const std::uintptr_t regionsBase = reinterpret_cast<std::uintptr_t>(regions);
    const std::uintptr_t regionsEnd = regionsBase + sizeof(regions);
    if (address >= regionsBase && address < regionsEnd && ((address - regionsBase) % sizeof(Mmio::Region)) == 0)
    {
        return static_cast<Types::U32>((address - regionsBase) / sizeof(Mmio::Region));
    }

    const std::uintptr_t overlaysBase = reinterpret_cast<std::uintptr_t>(overlays);
    const std::uintptr_t overlaysEnd = overlaysBase + sizeof(overlays);
    if (address >= overlaysBase && address < overlaysEnd && ((address - overlaysBase) % sizeof(Mmio::Region)) == 0)
    {
        return MAX_REGIONS + static_cast<Types::U32>((address - overlaysBase) / sizeof(Mmio::Region));
    }

    return Mmio::NO_INDEX;
}

const Mmio::Region* Mmio::RegionAtIndex(Types::U32 index)
{
    if (index < regionCount.load(std::memory_order_acquire)) return &regions[index];
    if (index >= MAX_REGIONS && index - MAX_REGIONS < overlayCount.load(std::memory_order_acquire)) return &overlays[index - MAX_REGIONS];
    return nullptr;
}
