#include "UfsLayout.hpp"

#include "Log.hpp"
#include "Png.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <vector>

struct Extent
{
    Types::U64 firstLba;
    Types::U64 blocks;
    Types::U64 backingOffset;
    char name[UfsLayout::NAME_BYTES / 2 + 1];
};

struct UsageRange
{
    Types::U64 backingOffset;
    Types::U64 length;
    char name[UfsLayout::NAME_BYTES / 2 + 1];
    std::atomic<Types::U64> writtenBytes;
    std::atomic<Types::U64> zeroBytes;
    std::atomic<Types::U64> discardedBytes;
};

struct VirtualLun
{
    Types::U64 blockCount;
    Types::U32 partitionCount;
    Extent extents[UfsLayout::MAX_PARTITIONS];
    Types::U8 entries[UfsLayout::ENTRY_COUNT * UfsLayout::ENTRY_BYTES];
    Types::U8 head[UfsLayout::HEAD_BLOCKS * UfsLayout::BLOCK_BYTES];
    Types::U8 tail[UfsLayout::TAIL_BLOCKS * UfsLayout::BLOCK_BYTES];
};

static constexpr Types::U64 GPT_HEADER_BYTES = 92;
static constexpr Types::U32 GPT_REVISION = 0x00010000u;
static constexpr Types::U64 MBR_PARTITION_OFFSET = 446;
static constexpr Types::U64 MBR_SIGNATURE_OFFSET = 510;
static constexpr Types::U8 MBR_PROTECTIVE_TYPE = 0xEE;

static const UfsLayout::LunStart LUN_STARTS[] =
{
    { "xbl", 1 },
    { "xbl_b", 2 },
    { "ddr", 3 },
    { "tz", 4 },
};

static const UfsLayout::TypeGuid TYPE_GUIDS[] =
{
    { "uefi", "400ffdcd-22e0-47e7-9a23-f16ed9382388" },
    { "tz", "a053aa7f-40b8-4b1c-ba08-2f68ac71a4f4" },
    { "hyp", "e1a6a689-0c8d-4cc6-b4e8-55a4320fbd8a" },
    { "ddr", "20a0c19c-286a-42fa-9ce7-f64c3226a794" },
    { "xbl_ramdump", "0382f197-e41f-4e84-b18b-0b564aead875" },
    { "secdata", "76cfc7ef-039d-4e2c-b81e-4dd8c2cb2a93" },
    { "devcfg", "f65d4b16-343d-4e25-aafc-be99b6556a6d" },
    { "apdp", "e6e98da2-e22a-4d12-ab33-169e7deaa507" },
    { "shrm", "cb74ca22-2f0d-4b82-a1d6-c4213f348d73" },
    { "aop", "d69e90a5-4cab-0071-f6df-ab977f141a7f" },
    { "aop_config", "3d12f234-c882-4b46-a20c-17d52c8fc03d" },
    { "xbl_config", "5a325ae4-4276-b66d-0add-3494df27706a" },
    { "xbl_config_b", "5a325ae4-4276-b66d-0add-3494df27706a" },
    { "cpucp", "1e8615bd-6d8c-41ad-b3ea-50e8bf40e43f" },
    { "xbl_sc_logs", "f7eecb66-781a-439a-8955-70e12ed4a7a0" },
};

static VirtualLun luns[UfsLayout::MAX_LUNS];
static UsageRange usageRanges[UfsLayout::MAX_PARTITIONS + 1];
static Types::U32 usageCount = 0;
static Types::U32 lunCount = 0;
static bool active = false;

static Types::U32 Load32(const Types::U8* bytes)
{
    Types::U32 value = 0;
    std::memcpy(&value, bytes, sizeof(value));

    return value;
}

static Types::U64 Load64(const Types::U8* bytes)
{
    Types::U64 value = 0;
    std::memcpy(&value, bytes, sizeof(value));

    return value;
}

static void Store32(Types::U8* bytes, Types::U32 value)
{
    std::memcpy(bytes, &value, sizeof(value));
}

static void Store64(Types::U8* bytes, Types::U64 value)
{
    std::memcpy(bytes, &value, sizeof(value));
}

static void EntryName(const Types::U8* entry, char* name, Types::U32 capacity)
{
    Types::U32 index = 0;

    for (; index + 1 < capacity && index * 2 + 1 < UfsLayout::NAME_BYTES; ++index)
    {
        const Types::U16 unit = static_cast<Types::U16>(entry[56 + index * 2] | (entry[57 + index * 2] << 8));
        if (unit == 0) break;

        name[index] = unit < 0x80 ? static_cast<char>(unit) : '?';
    }

    name[index] = 0;
}

static int HexValue(char character)
{
    if (character >= '0' && character <= '9') return character - '0';
    if (character >= 'a' && character <= 'f') return character - 'a' + 10;
    if (character >= 'A' && character <= 'F') return character - 'A' + 10;

    return -1;
}

bool UfsLayout::ParseGuid(const char* text, Types::U8* bytes)
{
    Types::U8 raw[16] = {};
    Types::U32 digits = 0;

    for (const char* cursor = text; *cursor != 0; ++cursor)
    {
        if (*cursor == '-') continue;

        const int value = HexValue(*cursor);
        if (value < 0 || digits >= 32) return false;

        raw[digits / 2] = static_cast<Types::U8>(raw[digits / 2] | (value << ((digits & 1) ? 0 : 4)));
        digits = digits + 1;
    }

    if (digits != 32) return false;

    static const Types::U32 ORDER[16] = { 3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15 };

    for (Types::U32 index = 0; index < 16; ++index) bytes[index] = raw[ORDER[index]];

    return true;
}

static void ApplyTypeGuid(const char* name, Types::U8* entry)
{
    for (const UfsLayout::TypeGuid& type : TYPE_GUIDS)
    {
        if (std::strcmp(type.partition, name) != 0) continue;

        UfsLayout::ParseGuid(type.guid, entry);
        return;
    }
}

static Types::U32 StartingLun(const char* name, Types::U32 current)
{
    for (const UfsLayout::LunStart& start : LUN_STARTS)
    {
        if (std::strcmp(start.firstPartition, name) == 0) return start.lun;
    }

    return current;
}

static void BuildHeader(Types::U8* header, const Types::U8* diskGuid, Types::U64 myLba, Types::U64 alternateLba, Types::U64 lastUsable,
                        Types::U64 entriesLba, Types::U32 entriesCrc)
{
    std::memset(header, 0, GPT_HEADER_BYTES);
    std::memcpy(header, "EFI PART", 8);
    Store32(header + 8, GPT_REVISION);
    Store32(header + 12, static_cast<Types::U32>(GPT_HEADER_BYTES));
    Store64(header + 24, myLba);
    Store64(header + 32, alternateLba);
    Store64(header + 40, UfsLayout::HEAD_BLOCKS);
    Store64(header + 48, lastUsable);
    std::memcpy(header + 56, diskGuid, 16);
    Store64(header + 72, entriesLba);
    Store32(header + 80, UfsLayout::ENTRY_COUNT);
    Store32(header + 84, UfsLayout::ENTRY_BYTES);
    Store32(header + 88, entriesCrc);
    Store32(header + 16, Png::Crc32(header, GPT_HEADER_BYTES, 0));
}

static void LayOut(VirtualLun& lun, Types::U32 index, const Types::U8* sourceGuid)
{
    Types::U64 cursor = UfsLayout::HEAD_BLOCKS;

    for (Types::U32 partition = 0; partition < lun.partitionCount; ++partition)
    {
        Extent& extent = lun.extents[partition];
        Types::U8* entry = lun.entries + partition * UfsLayout::ENTRY_BYTES;

        extent.firstLba = cursor;
        Store64(entry + 32, cursor);
        Store64(entry + 40, cursor + extent.blocks - 1);
        cursor = cursor + extent.blocks;
    }

    const Types::U64 lastUsable = cursor - 1;
    lun.blockCount = cursor + UfsLayout::TAIL_BLOCKS;

    Types::U8 diskGuid[16];
    std::memcpy(diskGuid, sourceGuid, sizeof(diskGuid));
    diskGuid[15] = static_cast<Types::U8>(diskGuid[15] ^ (index + 1));

    const Types::U32 entriesCrc = Png::Crc32(lun.entries, sizeof(lun.entries), 0);
    const Types::U64 lastLba = lun.blockCount - 1;
    const Types::U64 backupEntriesLba = lastLba - UfsLayout::ENTRY_BLOCKS;

    std::memset(lun.head, 0, sizeof(lun.head));
    std::memset(lun.tail, 0, sizeof(lun.tail));

    Types::U8* mbr = lun.head + MBR_PARTITION_OFFSET;
    mbr[1] = 0x00;
    mbr[2] = 0x02;
    mbr[4] = MBR_PROTECTIVE_TYPE;
    mbr[5] = 0xFF;
    mbr[6] = 0xFF;
    mbr[7] = 0xFF;
    Store32(mbr + 8, 1);
    Store32(mbr + 12, lastLba > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<Types::U32>(lastLba));
    lun.head[MBR_SIGNATURE_OFFSET] = 0x55;
    lun.head[MBR_SIGNATURE_OFFSET + 1] = 0xAA;

    BuildHeader(lun.head + UfsLayout::BLOCK_BYTES, diskGuid, 1, lastLba, lastUsable, 2, entriesCrc);
    std::memcpy(lun.head + 2 * UfsLayout::BLOCK_BYTES, lun.entries, sizeof(lun.entries));

    std::memcpy(lun.tail, lun.entries, sizeof(lun.entries));
    BuildHeader(lun.tail + UfsLayout::ENTRY_BLOCKS * UfsLayout::BLOCK_BYTES, diskGuid, lastLba, 1, lastUsable, backupEntriesLba,
                entriesCrc);
}

Types::Status UfsLayout::Build(UfsLayout::ReadFunction read)
{
    UfsLayout::Clear();

    if (!read) return Types::Status::InvalidArgument;

    Types::U8 header[GPT_HEADER_BYTES];
    if (!read(UfsLayout::BLOCK_BYTES, header, sizeof(header))) return Types::Status::Fault;
    if (std::memcmp(header, "EFI PART", 8) != 0) return Types::Status::NotFound;

    const Types::U64 entriesLba = Load64(header + 72);
    const Types::U32 entryCount = Load32(header + 80);
    const Types::U32 entryBytes = Load32(header + 84);

    if (entryBytes != UfsLayout::ENTRY_BYTES || entryCount > UfsLayout::MAX_PARTITIONS ||
        entriesLba > ~Types::U64(0) / UfsLayout::BLOCK_BYTES)
        return Types::Status::Unsupported;

    Types::U8 sourceEntries[UfsLayout::MAX_PARTITIONS * UfsLayout::ENTRY_BYTES];
    if (!read(entriesLba * UfsLayout::BLOCK_BYTES, sourceEntries, static_cast<Types::U64>(entryCount) * entryBytes)) return Types::Status::Fault;

    Types::U32 current = 0;

    for (Types::U32 index = 0; index < entryCount; ++index)
    {
        const Types::U8* entry = sourceEntries + index * entryBytes;
        const Types::U64 firstLba = Load64(entry + 32);
        const Types::U64 lastLba = Load64(entry + 40);

        if (firstLba == 0 || lastLba < firstLba) continue;
        if (lastLba >= (~Types::U64(0) / UfsLayout::BLOCK_BYTES)) return Types::Status::Unsupported;

        char name[UfsLayout::NAME_BYTES / 2 + 1];
        EntryName(entry, name, sizeof(name));
        current = StartingLun(name, current);
        if (current >= UfsLayout::MAX_LUNS) return Types::Status::Unsupported;

        VirtualLun& lun = luns[current];
        if (lun.partitionCount >= UfsLayout::ENTRY_COUNT) return Types::Status::OutOfMemory;

        Types::U8* stored = lun.entries + lun.partitionCount * UfsLayout::ENTRY_BYTES;
        std::memcpy(stored, entry, UfsLayout::ENTRY_BYTES);
        ApplyTypeGuid(name, stored);
        lun.extents[lun.partitionCount].blocks = lastLba - firstLba + 1;
        lun.extents[lun.partitionCount].backingOffset = firstLba * UfsLayout::BLOCK_BYTES;
        std::memcpy(lun.extents[lun.partitionCount].name, name, sizeof(name));
        lun.partitionCount = lun.partitionCount + 1;

        if (current + 1 > lunCount) lunCount = current + 1;
    }

    for (Types::U32 index = 0; index < lunCount; ++index) LayOut(luns[index], index, header + 56);

    active = true;

    for (Types::U32 index = 0; index < lunCount; ++index)
    {
        LOG_INFO(Log::Category::Device, "ufs layout: lun %u holds %u partitions in %llu blocks", index, luns[index].partitionCount,
                 static_cast<unsigned long long>(luns[index].blockCount));
    }

    return Types::Status::Ok;
}

static Types::U64 ZeroBlocks(const Types::U8* data, Types::U64 blocks)
{
    Types::U64 zero = 0;

    for (Types::U64 block = 0; block < blocks; ++block)
    {
        if (UfsLayout::ZeroBlock(data + block * UfsLayout::BLOCK_BYTES)) ++zero;
    }

    return zero;
}

bool UfsLayout::ZeroBlock(const Types::U8* block)
{
    Types::U64 merged = 0;
    for (Types::U32 index = 0; index < UfsLayout::BLOCK_BYTES; index += sizeof(Types::U64))
    {
        Types::U64 word;
        std::memcpy(&word, block + index, sizeof(word));
        merged |= word;
    }
    return merged == 0;
}

static void ResetRange(UsageRange& range, Types::U64 offset, Types::U64 length, const char* name)
{
    range.backingOffset = offset;
    range.length = length;
    std::snprintf(range.name, sizeof(range.name), "%s", name);
    range.writtenBytes.store(0, std::memory_order_relaxed);
    range.zeroBytes.store(0, std::memory_order_relaxed);
    range.discardedBytes.store(0, std::memory_order_relaxed);
}

void UfsLayout::MapUsage(UfsLayout::ReadFunction read)
{
    usageCount = 0;

    Types::U8 header[GPT_HEADER_BYTES];
    Types::U8 sourceEntries[UfsLayout::MAX_PARTITIONS * UfsLayout::ENTRY_BYTES];
    Types::U32 entryCount = 0;

    Types::U64 entriesLba = 0;

    const bool valid = read && read(UfsLayout::BLOCK_BYTES, header, sizeof(header)) && std::memcmp(header, "EFI PART", 8) == 0 &&
                       Load32(header + 84) == UfsLayout::ENTRY_BYTES && (entryCount = Load32(header + 80)) <= UfsLayout::MAX_PARTITIONS &&
                       (entriesLba = Load64(header + 72)) <= ~Types::U64(0) / UfsLayout::BLOCK_BYTES &&
                       read(entriesLba * UfsLayout::BLOCK_BYTES, sourceEntries, static_cast<Types::U64>(entryCount) * UfsLayout::ENTRY_BYTES);

    for (Types::U32 index = 0; valid && index < entryCount; ++index)
    {
        const Types::U8* entry = sourceEntries + index * UfsLayout::ENTRY_BYTES;
        const Types::U64 firstLba = Load64(entry + 32);
        const Types::U64 lastLba = Load64(entry + 40);

        if (firstLba == 0 || lastLba < firstLba || lastLba >= (~Types::U64(0) / UfsLayout::BLOCK_BYTES)) continue;
        if (usageCount >= UfsLayout::MAX_PARTITIONS) break;

        char name[UfsLayout::NAME_BYTES / 2 + 1];
        EntryName(entry, name, sizeof(name));
        ResetRange(usageRanges[usageCount++], firstLba * UfsLayout::BLOCK_BYTES, (lastLba - firstLba + 1) * UfsLayout::BLOCK_BYTES, name);
    }

    for (Types::U32 index = 1; index < usageCount; ++index)
    {
        for (Types::U32 slot = index; slot > 0 && usageRanges[slot - 1].backingOffset > usageRanges[slot].backingOffset; --slot)
        {
            UsageRange& left = usageRanges[slot - 1];
            UsageRange& right = usageRanges[slot];
            char name[sizeof(left.name)];
            std::memcpy(name, left.name, sizeof(name));
            const Types::U64 offset = left.backingOffset;
            const Types::U64 length = left.length;
            ResetRange(left, right.backingOffset, right.length, right.name);
            ResetRange(right, offset, length, name);
        }
    }

    ResetRange(usageRanges[usageCount++], 0, 0, "other");
}

static UsageRange& RangeAt(Types::U64 offset, Types::U64& remaining)
{
    Types::U32 low = 0;
    Types::U32 high = usageCount > 0 ? usageCount - 1 : 0;

    while (low < high)
    {
        const Types::U32 middle = (low + high) / 2;
        if (usageRanges[middle].backingOffset + usageRanges[middle].length <= offset) low = middle + 1;
        else high = middle;
    }

    if (low + 1 < usageCount && offset >= usageRanges[low].backingOffset && offset - usageRanges[low].backingOffset < usageRanges[low].length)
    {
        remaining = usageRanges[low].backingOffset + usageRanges[low].length - offset;
        return usageRanges[low];
    }

    remaining = low + 1 < usageCount && usageRanges[low].backingOffset > offset ? usageRanges[low].backingOffset - offset : ~0ull;
    return usageRanges[usageCount - 1];
}

void UfsLayout::RecordWrite(Types::U64 offset, const void* source, Types::U64 length)
{
    if (usageCount == 0) return;

    const Types::U8* data = static_cast<const Types::U8*>(source);

    while (length > 0)
    {
        Types::U64 remaining = 0;
        UsageRange& range = RangeAt(offset, remaining);
        const Types::U64 run = remaining < length ? remaining : length;

        range.writtenBytes.fetch_add(run, std::memory_order_relaxed);
        if (offset % UfsLayout::BLOCK_BYTES == 0 && run % UfsLayout::BLOCK_BYTES == 0)
            range.zeroBytes.fetch_add(ZeroBlocks(data, run / UfsLayout::BLOCK_BYTES) * UfsLayout::BLOCK_BYTES, std::memory_order_relaxed);

        offset += run;
        data += run;
        length -= run;
    }
}

void UfsLayout::RecordDiscard(Types::U64 offset, Types::U64 length)
{
    if (usageCount == 0) return;

    while (length > 0)
    {
        Types::U64 remaining = 0;
        UsageRange& range = RangeAt(offset, remaining);
        const Types::U64 run = remaining < length ? remaining : length;

        range.discardedBytes.fetch_add(run, std::memory_order_relaxed);

        offset += run;
        length -= run;
    }
}

void UfsLayout::Clear()
{
    std::memset(luns, 0, sizeof(luns));
    lunCount = 0;
    active = false;
}

bool UfsLayout::Active()
{
    return active;
}

Types::U32 UfsLayout::LunCount()
{
    return active ? lunCount : 0;
}

Types::U64 UfsLayout::BlockCount(Types::U32 lun)
{
    if (!active || lun >= lunCount) return 0;

    return luns[lun].blockCount;
}

Types::U32 UfsLayout::PartitionCount(Types::U32 lun)
{
    if (!active || lun >= lunCount) return 0;

    return luns[lun].partitionCount;
}

static const Extent* FindExtent(const VirtualLun& lun, Types::U64 block)
{
    for (Types::U32 index = 0; index < lun.partitionCount; ++index)
    {
        const Extent& extent = lun.extents[index];
        if (block >= extent.firstLba && block - extent.firstLba < extent.blocks) return &extent;
    }

    return nullptr;
}

static Types::U8* MetadataBlock(VirtualLun& lun, Types::U64 block)
{
    if (block < UfsLayout::HEAD_BLOCKS) return lun.head + block * UfsLayout::BLOCK_BYTES;
    if (lun.blockCount < UfsLayout::HEAD_BLOCKS + UfsLayout::TAIL_BLOCKS) return nullptr;
    if (block >= lun.blockCount - UfsLayout::TAIL_BLOCKS) return lun.tail + (block - (lun.blockCount - UfsLayout::TAIL_BLOCKS)) * UfsLayout::BLOCK_BYTES;

    return nullptr;
}

bool UfsLayout::Read(Types::U32 lun, Types::U64 lba, Types::U64 blocks, Types::U8* destination, UfsLayout::ReadFunction read)
{
    if (!active || lun >= lunCount || !read) return false;

    VirtualLun& unit = luns[lun];
    if (lba > unit.blockCount || blocks > unit.blockCount - lba) return false;

    Types::U64 done = 0;

    while (done < blocks)
    {
        const Types::U64 block = lba + done;
        Types::U8* target = destination + done * UfsLayout::BLOCK_BYTES;
        const Types::U8* metadata = MetadataBlock(unit, block);

        if (metadata)
        {
            std::memcpy(target, metadata, UfsLayout::BLOCK_BYTES);
            done = done + 1;
            continue;
        }

        const Extent* extent = FindExtent(unit, block);

        if (!extent)
        {
            std::memset(target, 0, UfsLayout::BLOCK_BYTES);
            done = done + 1;
            continue;
        }

        const Types::U64 within = block - extent->firstLba;
        Types::U64 run = extent->blocks - within;
        if (run > blocks - done) run = blocks - done;

        if (!read(extent->backingOffset + within * UfsLayout::BLOCK_BYTES, target, run * UfsLayout::BLOCK_BYTES)) return false;

        done = done + run;
    }

    return true;
}

bool UfsLayout::Write(Types::U32 lun, Types::U64 lba, Types::U64 blocks, const Types::U8* source, UfsLayout::WriteFunction write)
{
    if (!active || lun >= lunCount || !write) return false;

    VirtualLun& unit = luns[lun];
    if (lba > unit.blockCount || blocks > unit.blockCount - lba) return false;

    Types::U64 done = 0;

    while (done < blocks)
    {
        const Types::U64 block = lba + done;
        const Types::U8* origin = source + done * UfsLayout::BLOCK_BYTES;
        Types::U8* metadata = MetadataBlock(unit, block);

        if (metadata)
        {
            std::memcpy(metadata, origin, UfsLayout::BLOCK_BYTES);
            done = done + 1;
            continue;
        }

        const Extent* extent = FindExtent(unit, block);

        if (!extent)
        {
            done = done + 1;
            continue;
        }

        const Types::U64 within = block - extent->firstLba;
        Types::U64 run = extent->blocks - within;
        if (run > blocks - done) run = blocks - done;

        if (!write(extent->backingOffset + within * UfsLayout::BLOCK_BYTES, origin, run * UfsLayout::BLOCK_BYTES)) return false;

        done = done + run;
    }

    return true;
}

bool UfsLayout::Discard(Types::U32 lun, Types::U64 lba, Types::U64 blocks, UfsLayout::DiscardFunction discard)
{
    if (!active || lun >= lunCount || !discard) return false;

    VirtualLun& unit = luns[lun];
    if (lba > unit.blockCount || blocks > unit.blockCount - lba) return false;

    Types::U64 done = 0;

    while (done < blocks)
    {
        const Types::U64 block = lba + done;
        Types::U8* metadata = MetadataBlock(unit, block);

        if (metadata)
        {
            std::memset(metadata, 0, UfsLayout::BLOCK_BYTES);
            done = done + 1;
            continue;
        }

        const Extent* extent = FindExtent(unit, block);

        if (!extent)
        {
            done = done + 1;
            continue;
        }

        const Types::U64 within = block - extent->firstLba;
        Types::U64 run = extent->blocks - within;
        if (run > blocks - done) run = blocks - done;

        if (!discard(extent->backingOffset + within * UfsLayout::BLOCK_BYTES, run * UfsLayout::BLOCK_BYTES)) return false;

        done = done + run;
    }

    return true;
}

Types::U32 UfsLayout::Usage(UfsLayout::PartitionUsage* entries, Types::U32 capacity)
{
    if (!entries) return 0;

    Types::U32 count = 0;

    for (Types::U32 index = 0; index < usageCount && count < capacity; ++index)
    {
        UfsLayout::PartitionUsage& entry = entries[count++];
        std::memcpy(entry.name, usageRanges[index].name, sizeof(entry.name));
        entry.backingOffset = usageRanges[index].backingOffset;
        entry.writtenBytes = usageRanges[index].writtenBytes.load(std::memory_order_relaxed);
        entry.zeroBytes = usageRanges[index].zeroBytes.load(std::memory_order_relaxed);
        entry.discardedBytes = usageRanges[index].discardedBytes.load(std::memory_order_relaxed);
    }

    return count;
}

bool UfsLayout::FindRange(const char* name, Types::U64& backingOffset, Types::U64& length)
{
    for (Types::U32 index = 0; index < usageCount; ++index)
    {
        if (usageRanges[index].length == 0 || std::strcmp(usageRanges[index].name, name) != 0) continue;

        backingOffset = usageRanges[index].backingOffset;
        length = usageRanges[index].length;

        return true;
    }

    return false;
}

void UfsLayout::UsageLine(std::string& out, Types::U32 top)
{
    std::vector<UfsLayout::PartitionUsage> entries(UfsLayout::MAX_PARTITIONS + 1);

    const Types::U32 count = UfsLayout::Usage(entries.data(), static_cast<Types::U32>(entries.size()));

    std::sort(entries.begin(), entries.begin() + count, [](const UfsLayout::PartitionUsage& left, const UfsLayout::PartitionUsage& right)
    {
        return left.writtenBytes + left.discardedBytes > right.writtenBytes + right.discardedBytes;
    });

    char text[160];

    for (Types::U32 index = 0; index < count && index < top; ++index)
    {
        const UfsLayout::PartitionUsage& entry = entries[index];
        if (entry.writtenBytes == 0 && entry.discardedBytes == 0) break;

        std::snprintf(text, sizeof(text), "%s%s=w%llu/z%llu/d%llu", index ? "," : "", entry.name,
                      static_cast<unsigned long long>(entry.writtenBytes >> 20), static_cast<unsigned long long>(entry.zeroBytes >> 20),
                      static_cast<unsigned long long>(entry.discardedBytes >> 20));
        out += text;
    }
}
