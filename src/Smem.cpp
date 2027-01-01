#include "Smem.hpp"

#include "Log.hpp"
#include "Memory.hpp"
#include "Peripherals.hpp"
#include "Scm.hpp"
#include "SocMap.hpp"

#include <cstring>

static constexpr Types::U32 PARTITION_MAGIC = 0x54525024u;
static constexpr Types::U32 PTABLE_VERSION = 1u;
static constexpr Types::U64 PART_OFFSET_HOST0 = 4ull;
static constexpr Types::U64 PART_OFFSET_HOST1 = 6ull;
static constexpr Types::U64 PART_OFFSET_SIZE = 8ull;
static constexpr Types::U64 PART_OFFSET_FREE_UNCACHED = 12ull;
static constexpr Types::U64 PART_OFFSET_FREE_CACHED = 16ull;
static constexpr Types::U64 ENTRY_OFFSET_CANARY = 0ull;
static constexpr Types::U64 ENTRY_OFFSET_ITEM = 2ull;
static constexpr Types::U64 ENTRY_OFFSET_SIZE = 4ull;
static constexpr Types::U64 ENTRY_OFFSET_PAD_DATA = 8ull;
static constexpr Types::U64 ENTRY_OFFSET_PAD_HDR = 10ull;
static constexpr Types::U64 ENTRY_OFFSET_RESERVED = 12ull;

static_assert(Smem::SOCINFO_FORMAT >= 16u,
              "socinfo_get_partinfo_chip_id() and socinfo_enumerate_partinfo_details() both refuse to read the part "
              "name map below SOCINFO_VERSION(0, 16), and adreno_get_chipid() has no other source once the devicetree "
              "carries no qcom,chipid");
static_assert(Smem::SOCINFO_SUBSET_PART_OFFSET >= Smem::SOCINFO_VERSION_16_BYTES,
              "the version 16 struct socinfo runs to 192 bytes, so a trailing array placed below that overwrites "
              "feature_code, pcode or the part name map offsets");
static_assert(Smem::SOCINFO_PARTNAME_MAP_OFFSET >=
              Smem::SOCINFO_SUBSET_PART_OFFSET + Smem::SOCINFO_SUBSET_PART_COUNT * 4u,
              "the part name map must start past the subset part array");
static_assert(Smem::SOCINFO_PARTNAME_MAP_OFFSET +
              Smem::SOCINFO_PARTNAME_MAP_COUNT * Smem::SOCINFO_PARTNAME_ENTRY_BYTES <= Smem::SOCINFO_BYTES,
              "the whole part name map must fit inside the advertised item size, because that is the only bound the "
              "guest has on it");
static_assert(Smem::SOCINFO_PARTNAME_MAP_COUNT <= Smem::SOCINFO_PART_MAX_TYPE,
              "socinfo_enumerate_partinfo_details() rejects a mapping count above SOCINFO_PART_MAX_PARTTYPE and reads "
              "nothing at all");
static_assert(Smem::SOCINFO_PART_GPU < Smem::SOCINFO_PART_MAX_TYPE,
              "socinfo_enumerate_partinfo_details() indexes partinfo[] by the part type it reads, so a type at or "
              "above the maximum writes past the end of that array in the guest");

static const Types::U16 EDGE_HOSTS[Smem::EDGE_COUNT] =
{
    Smem::HOST_MODEM,
    Smem::HOST_ADSP,
    Smem::HOST_CDSP,
    Smem::HOST_SPSS
};

static const char* const SMP2P_INBOUND_NAMES[Smem::SMP2P_INBOUND_ENTRIES] =
{
    "slave-kernel",
    "sleepstate_see",
    "rdbg"
};

static bool initialised = false;
static Smem::Config activeConfig = {};
static Smem::ResetSink resetSink = nullptr;
static void* resetSinkContext = nullptr;
static Types::U32 partitionFullEvents = 0;
static Types::U32 redundantDoorbellEvents = 0;

static bool InRegion(Types::GuestPhys address, Types::U32 length)
{
    if (!initialised) return false;
    if (address < activeConfig.base) return false;

    const Types::U64 offset = address - activeConfig.base;

    if (offset > activeConfig.size) return false;

    return length <= activeConfig.size - offset;
}

static Types::GuestPhys PartitionZero()
{
    return activeConfig.base + Smem::PARTITION0_OFFSET;
}

static Types::U32 AlignUpTo(Types::U32 value, Types::U32 alignment)
{
    return (value + (alignment - 1u)) & ~(alignment - 1u);
}

Smem::Config Smem::DefaultConfig()
{
    Smem::Config config = {};

    config.base = SocMap::SMEM_BASE;
    config.size = SocMap::SMEM_SIZE;

    return config;
}

bool Smem::ReadBytes(Types::GuestPhys address, void* destination, Types::U32 length)
{
    if (!destination) return false;
    if (length == 0) return true;
    if (!InRegion(address, length)) return false;

    return Types::IsOk(Memory::ReadBlock(address, destination, length));
}

bool Smem::WriteBytes(Types::GuestPhys address, const void* source, Types::U32 length)
{
    if (!source) return false;
    if (length == 0) return true;
    if (!InRegion(address, length)) return false;

    return Types::IsOk(Memory::WriteBlock(address, source, length));
}

bool Smem::FillBytes(Types::GuestPhys address, Types::U8 value, Types::U32 length)
{
    Types::U8 chunk[512];

    if (length == 0) return true;
    if (!InRegion(address, length)) return false;

    std::memset(chunk, value, sizeof(chunk));

    Types::U32 done = 0;

    while (done < length)
    {
        const Types::U32 step = length - done < sizeof(chunk) ? length - done : static_cast<Types::U32>(sizeof(chunk));

        if (!Types::IsOk(Memory::WriteBlock(address + done, chunk, step))) return false;

        done += step;
    }

    return true;
}

Types::U32 Smem::ReadWord(Types::GuestPhys address)
{
    Types::U8 raw[4] = {};

    if (!Smem::ReadBytes(address, raw, sizeof(raw))) return 0;

    return static_cast<Types::U32>(raw[0]) | (static_cast<Types::U32>(raw[1]) << 8)
        | (static_cast<Types::U32>(raw[2]) << 16) | (static_cast<Types::U32>(raw[3]) << 24);
}

bool Smem::WriteWord(Types::GuestPhys address, Types::U32 value)
{
    Types::U8 raw[4];

    raw[0] = static_cast<Types::U8>(value);
    raw[1] = static_cast<Types::U8>(value >> 8);
    raw[2] = static_cast<Types::U8>(value >> 16);
    raw[3] = static_cast<Types::U8>(value >> 24);

    return Smem::WriteBytes(address, raw, sizeof(raw));
}

Types::U16 Smem::ReadHalf(Types::GuestPhys address)
{
    Types::U8 raw[2] = {};

    if (!Smem::ReadBytes(address, raw, sizeof(raw))) return 0;

    return static_cast<Types::U16>(static_cast<Types::U16>(raw[0]) | (static_cast<Types::U16>(raw[1]) << 8));
}

bool Smem::WriteHalf(Types::GuestPhys address, Types::U16 value)
{
    Types::U8 raw[2];

    raw[0] = static_cast<Types::U8>(value);
    raw[1] = static_cast<Types::U8>(value >> 8);

    return Smem::WriteBytes(address, raw, sizeof(raw));
}

static bool WriteMagic(Types::GuestPhys address, const char* magic)
{
    return Smem::WriteBytes(address, magic, 4);
}

static Types::U32 TerminatedLength(const char* text)
{
    Types::U32 length = 0;

    while (text[length] != 0) ++length;

    return length + 1u;
}

static void SeedSocinfo(Types::GuestPhys address)
{
    Smem::FillBytes(address, 0, Smem::SOCINFO_BYTES);

    Smem::WriteWord(address + 0, Smem::SOCINFO_FORMAT);
    Smem::WriteWord(address + 4, Smem::SOCINFO_ID_KALAMA);
    Smem::WriteWord(address + 8, Smem::SOCINFO_VERSION);
    Smem::WriteBytes(address + 12, "QEMU-SM8550", 12);
    Smem::WriteWord(address + 44, Smem::SOCINFO_ID_KALAMA);
    Smem::WriteWord(address + 48, Smem::SOCINFO_VERSION);
    Smem::WriteWord(address + 52, 8u);
    Smem::WriteWord(address + 56, 0x10000u);
    Smem::WriteWord(address + 108, 6u);
    Smem::WriteWord(address + 112, 6u);
    Smem::WriteWord(address + 116, Smem::SOCINFO_ID_KALAMA);
    Smem::WriteBytes(address + 124, "kalama", 7);
    Smem::WriteWord(address + 156, 3u);
    Smem::WriteWord(address + 160, 0u);
    Smem::WriteWord(address + 164, Smem::SOCINFO_SUBSET_PART_COUNT);
    Smem::WriteWord(address + 168, Smem::SOCINFO_SUBSET_PART_OFFSET);

    Smem::WriteWord(address + Smem::SOCINFO_OFFSET_NMODEM_SUPPORTED, Smem::SOCINFO_NMODEM_SUPPORTED);
    Smem::WriteWord(address + Smem::SOCINFO_OFFSET_FEATURE_CODE, Smem::SOCINFO_FEATURE_CODE_UNKNOWN);
    Smem::WriteWord(address + Smem::SOCINFO_OFFSET_PCODE, Smem::SOCINFO_PCODE_UNKNOWN);
    Smem::WriteWord(address + Smem::SOCINFO_OFFSET_PARTNAME_MAP, Smem::SOCINFO_PARTNAME_MAP_OFFSET);
    Smem::WriteWord(address + Smem::SOCINFO_OFFSET_PARTNAME_COUNT, Smem::SOCINFO_PARTNAME_MAP_COUNT);

    for (Types::U32 index = 0; index < Smem::SOCINFO_SUBSET_PART_COUNT; ++index)
    {
        Smem::WriteWord(address + Smem::SOCINFO_SUBSET_PART_OFFSET + index * 4u, 0u);
    }

    const Types::GuestPhys gpuPart = address + Smem::SOCINFO_PARTNAME_MAP_OFFSET;

    Smem::WriteWord(gpuPart + 0, Smem::SOCINFO_PART_GPU);
    Smem::WriteWord(gpuPart + 4, Smem::SOCINFO_GPU_CHIP_ID);
    Smem::WriteWord(gpuPart + 8, Smem::SOCINFO_GPU_VULKAN_ID);
    Smem::WriteBytes(gpuPart + 12, Smem::SOCINFO_GPU_PART_NAME, TerminatedLength(Smem::SOCINFO_GPU_PART_NAME));
}

static void SeedMinidump(Types::GuestPhys address)
{
    Smem::FillBytes(address, 0, Smem::MINIDUMP_BYTES);
    Smem::WriteWord(address + 0, 1u);
    Smem::WriteWord(address + 4, Smem::MINIDUMP_REVISION);
    Smem::WriteWord(address + 8, Smem::MINIDUMP_ENABLE_STATUS);
}

static void SeedQmpTme(Types::GuestPhys address)
{
    Smem::FillBytes(address, 0, Smem::QMP_TME_BYTES);
    Smem::WriteWord(address + 0, Peripherals::QMP_MAGIC);
    Smem::WriteWord(address + 4, Peripherals::QMP_VERSION);
    Smem::WriteWord(address + 8, 0u);
    Smem::WriteWord(address + 12, Peripherals::QMP_STATE_UP);
    Smem::WriteWord(address + 16, 0xFFFF0000u);
    Smem::WriteWord(address + 20, Peripherals::QMP_STATE_UP);
    Smem::WriteWord(address + 24, 0xFFFF0000u);
    Smem::WriteWord(address + 28, Peripherals::TME_MBOX_SIZE);
    Smem::WriteWord(address + 32, Peripherals::TME_UCORE_MBOX_OFFSET);
    Smem::WriteWord(address + 36, 0xFFFF0000u);
    Smem::WriteWord(address + 40, 0xFFFF0000u);
    Smem::WriteWord(address + 44, 0xFFFF0000u);
    Smem::WriteWord(address + 48, 0xFFFF0000u);
    Smem::WriteWord(address + 52, Peripherals::TME_MBOX_SIZE);
    Smem::WriteWord(address + 56, Peripherals::TME_MCORE_MBOX_OFFSET);
}

static void WriteEntryHeader(Types::GuestPhys entry, Types::U16 item, Types::U32 size)
{
    Smem::WriteHalf(entry + ENTRY_OFFSET_CANARY, Smem::PRIVATE_CANARY);
    Smem::WriteHalf(entry + ENTRY_OFFSET_ITEM, item);
    Smem::WriteWord(entry + ENTRY_OFFSET_SIZE, size);
    Smem::WriteHalf(entry + ENTRY_OFFSET_PAD_DATA, 0);
    Smem::WriteHalf(entry + ENTRY_OFFSET_PAD_HDR, 0);
    Smem::WriteWord(entry + ENTRY_OFFSET_RESERVED, 0);
}

static void SeedGlobalPartition()
{
    const Types::GuestPhys partition = Smem::GlobalPartition();
    const Types::U32 socinfoEntry = Smem::PARTITION_HEADER_BYTES;
    const Types::U32 socinfoData = socinfoEntry + Smem::PRIVATE_ENTRY_BYTES;
    const Types::U32 minidumpEntry = socinfoData + Smem::SOCINFO_BYTES;
    const Types::U32 minidumpData = minidumpEntry + Smem::PRIVATE_ENTRY_BYTES;
    const Types::U32 qmpEntry = minidumpData + Smem::MINIDUMP_BYTES;
    const Types::U32 qmpData = Smem::QMP_TME_DATA_OFFSET;
    const Types::U32 freeUncached = qmpData + Smem::QMP_TME_BYTES;

    WriteMagic(partition, "$PRT");
    Smem::WriteHalf(partition + PART_OFFSET_HOST0, Smem::GLOBAL_HOST);
    Smem::WriteHalf(partition + PART_OFFSET_HOST1, Smem::GLOBAL_HOST);
    Smem::WriteWord(partition + PART_OFFSET_SIZE, Smem::GLOBAL_PARTITION_SIZE);
    Smem::WriteWord(partition + PART_OFFSET_FREE_UNCACHED, freeUncached);
    Smem::WriteWord(partition + PART_OFFSET_FREE_CACHED, Smem::GLOBAL_PARTITION_SIZE);

    WriteEntryHeader(partition + socinfoEntry, Smem::ITEM_SOCINFO, Smem::SOCINFO_BYTES);
    SeedSocinfo(partition + socinfoData);

    WriteEntryHeader(partition + minidumpEntry, Smem::ITEM_MINIDUMP, Smem::MINIDUMP_BYTES);
    SeedMinidump(partition + minidumpData);

    WriteEntryHeader(partition + qmpEntry, Smem::ITEM_QMP_TME, Smem::QMP_TME_BYTES);
    SeedQmpTme(partition + qmpData);
}

static void SeedPartitionTable()
{
    const Types::GuestPhys ptable = activeConfig.base + activeConfig.size - Smem::PTABLE_TAIL_OFFSET;

    WriteMagic(ptable, "$TOC");
    Smem::WriteWord(ptable + 4, PTABLE_VERSION);
    Smem::WriteWord(ptable + 8, 1u + Smem::EDGE_COUNT);

    const Types::GuestPhys globalEntry = ptable + Smem::PTABLE_HEADER_BYTES;

    Smem::WriteWord(globalEntry + 0, static_cast<Types::U32>(Smem::GLOBAL_PARTITION_OFFSET));
    Smem::WriteWord(globalEntry + 4, Smem::GLOBAL_PARTITION_SIZE);
    Smem::WriteWord(globalEntry + 8, 0u);
    Smem::WriteHalf(globalEntry + 12, Smem::GLOBAL_HOST);
    Smem::WriteHalf(globalEntry + 14, Smem::GLOBAL_HOST);
    Smem::WriteWord(globalEntry + 16, 0u);

    for (Types::U32 index = 0; index < Smem::EDGE_COUNT; ++index)
    {
        const Types::U32 partitionOffset = static_cast<Types::U32>(Smem::PARTITION0_OFFSET) + index * Smem::PARTITION_SIZE;
        const Types::GuestPhys entry = ptable + Smem::PTABLE_HEADER_BYTES + (index + 1u) * Smem::PTABLE_ENTRY_BYTES;
        const Types::GuestPhys partition = activeConfig.base + partitionOffset;

        Smem::WriteWord(entry + 0, partitionOffset);
        Smem::WriteWord(entry + 4, Smem::PARTITION_SIZE);
        Smem::WriteWord(entry + 8, 0u);
        Smem::WriteHalf(entry + 12, Smem::HOST_APPS);
        Smem::WriteHalf(entry + 14, EDGE_HOSTS[index]);
        Smem::WriteWord(entry + 16, 0u);

        WriteMagic(partition, "$PRT");
        Smem::WriteHalf(partition + PART_OFFSET_HOST0, Smem::HOST_APPS);
        Smem::WriteHalf(partition + PART_OFFSET_HOST1, EDGE_HOSTS[index]);
        Smem::WriteWord(partition + PART_OFFSET_SIZE, Smem::PARTITION_SIZE);
        Smem::WriteWord(partition + PART_OFFSET_FREE_UNCACHED, Smem::PARTITION_HEADER_BYTES);
        Smem::WriteWord(partition + PART_OFFSET_FREE_CACHED, Smem::PARTITION_SIZE);
    }

    const Types::GuestPhys info = ptable + Smem::PTABLE_HEADER_BYTES + (1u + Smem::EDGE_COUNT) * Smem::PTABLE_ENTRY_BYTES;

    WriteMagic(info, "SIII");
    Smem::WriteWord(info + 4, static_cast<Types::U32>(activeConfig.size));
    Smem::WriteWord(info + 8, static_cast<Types::U32>(activeConfig.base));
    Smem::WriteWord(info + 12, 0u);
    Smem::WriteHalf(info + 16, static_cast<Types::U16>(Smem::NUM_ITEMS));
}

static void PasSinkEntry(void* context, Types::U32 pasId, bool start)
{
    Smem::PasEvent(pasId, start);
}

Types::Status Smem::Initialise(const Smem::Config& config)
{
    if (config.size < Smem::PARTITION0_OFFSET + Smem::EDGE_COUNT * Smem::PARTITION_SIZE + Smem::PTABLE_TAIL_OFFSET)
    {
        return Types::Status::InvalidArgument;
    }

    activeConfig = config;
    initialised = true;
    partitionFullEvents = 0;
    redundantDoorbellEvents = 0;

    if (!Smem::FillBytes(config.base, 0, static_cast<Types::U32>(config.size)))
    {
        initialised = false;
        return Types::Status::Unmapped;
    }

    Smem::WriteWord(config.base + Smem::HEADER_VERSION_OFFSET + Smem::MASTER_SBL_VERSION_INDEX * 4u,
                    Smem::GLOBAL_PART_VERSION << 16);
    Smem::WriteWord(config.base + Smem::HEADER_VERSION_OFFSET + 11u * 4u, Smem::GLOBAL_HEAP_VERSION << 16);
    Smem::WriteWord(config.base + Smem::HEADER_VERSION_OFFSET + 12u * 4u, Smem::GLOBAL_PART_VERSION << 16);
    Smem::WriteWord(config.base + Smem::HEADER_INITIALISED_OFFSET, 1u);
    Smem::WriteWord(config.base + Smem::HEADER_FREE_OFFSET, static_cast<Types::U32>(Smem::LEGACY_HEAP_OFFSET));
    Smem::WriteWord(config.base + Smem::HEADER_AVAILABLE_OFFSET,
                    static_cast<Types::U32>(config.size - Smem::LEGACY_HEAP_OFFSET - Smem::PTABLE_TAIL_OFFSET));

    const Types::GuestPhys legacySocinfo = config.base + Smem::LEGACY_HEAP_OFFSET;
    const Types::GuestPhys toc = config.base + Smem::HEADER_TOC_OFFSET + Smem::ITEM_SOCINFO * Smem::HEADER_TOC_ENTRY_BYTES;

    Smem::WriteWord(toc + 0, 1u);
    Smem::WriteWord(toc + 4, static_cast<Types::U32>(Smem::LEGACY_HEAP_OFFSET));
    Smem::WriteWord(toc + 8, Smem::SOCINFO_BYTES);
    Smem::WriteWord(toc + 12, 0u);
    SeedSocinfo(legacySocinfo);

    SeedPartitionTable();
    SeedGlobalPartition();

    const Types::Status sinkStatus = Scm::AddPasSink(PasSinkEntry, nullptr);

    if (!Types::IsOk(sinkStatus))
    {
        LOG_ERROR(Log::Category::Device,
                  "smem: no pas sink slot, so the adsp and cdsp smp2p ready bits would never be raised and the guest "
                  "would panic on the remoteproc start timeout (%s)",
                  Types::StatusName(sinkStatus));

        initialised = false;

        return sinkStatus;
    }

    LOG_INFO(Log::Category::Device, "smem: initialised at 0x%llx size 0x%llx, %u private partitions",
             static_cast<unsigned long long>(config.base), static_cast<unsigned long long>(config.size), Smem::EDGE_COUNT);

    return Types::Status::Ok;
}

void Smem::Shutdown()
{
    Scm::RemovePasSink(PasSinkEntry, nullptr);

    initialised = false;
    activeConfig = {};
    resetSink = nullptr;
    resetSinkContext = nullptr;
}

bool Smem::IsInitialised()
{
    return initialised;
}

Types::GuestPhys Smem::Base()
{
    return initialised ? activeConfig.base : 0;
}

Types::U64 Smem::Size()
{
    return initialised ? activeConfig.size : 0;
}

Types::GuestPhys Smem::GlobalPartition()
{
    if (!initialised) return 0;

    return activeConfig.base + Smem::GLOBAL_PARTITION_OFFSET;
}

Types::U16 Smem::EdgeHost(Types::U32 index)
{
    if (index >= Smem::EDGE_COUNT) return 0xFFFFu;

    return EDGE_HOSTS[index];
}

Types::GuestPhys Smem::HostPartition(Types::U16 host)
{
    if (!initialised) return 0;

    for (Types::U32 index = 0; index < Smem::EDGE_COUNT; ++index)
    {
        if (EDGE_HOSTS[index] == host) return PartitionZero() + index * Smem::PARTITION_SIZE;
    }

    return 0;
}

bool Smem::PartitionValid(Types::GuestPhys partition)
{
    if (!initialised || partition == 0) return false;

    Types::U8 magic[4] = {};

    if (!Smem::ReadBytes(partition, magic, sizeof(magic))) return false;

    const Types::U32 value = static_cast<Types::U32>(magic[0]) | (static_cast<Types::U32>(magic[1]) << 8)
        | (static_cast<Types::U32>(magic[2]) << 16) | (static_cast<Types::U32>(magic[3]) << 24);

    return value == PARTITION_MAGIC;
}

Types::U32 Smem::PartitionSize(Types::GuestPhys partition)
{
    if (!Smem::PartitionValid(partition)) return 0;

    return Smem::ReadWord(partition + PART_OFFSET_SIZE);
}

Types::U32 Smem::PartitionFreeUncached(Types::GuestPhys partition)
{
    if (!Smem::PartitionValid(partition)) return 0;

    return Smem::ReadWord(partition + PART_OFFSET_FREE_UNCACHED);
}

Types::U32 Smem::PartitionFreeCached(Types::GuestPhys partition)
{
    if (!Smem::PartitionValid(partition)) return 0;

    return Smem::ReadWord(partition + PART_OFFSET_FREE_CACHED);
}

static bool PartitionLimit(Types::GuestPhys partition, Types::U32& partSize)
{
    partSize = 0;

    if (!Smem::PartitionValid(partition)) return false;
    if (partition < activeConfig.base || partition - activeConfig.base > activeConfig.size) return false;

    const Types::U64 remaining = activeConfig.size - (partition - activeConfig.base);
    const Types::U32 size = Smem::ReadWord(partition + PART_OFFSET_SIZE);

    if (size < Smem::PARTITION_HEADER_BYTES || size > remaining) return false;

    partSize = size;
    return true;
}

static bool ReadEntry(Types::GuestPhys partition, Types::U32 offset, Types::U32 limit, Smem::Entry& entry)
{
    if (offset > limit || limit - offset < Smem::PRIVATE_ENTRY_BYTES) return false;

    const Types::GuestPhys address = partition + offset;
    if (!InRegion(address, Smem::PRIVATE_ENTRY_BYTES)) return false;

    if (Smem::ReadHalf(address + ENTRY_OFFSET_CANARY) != Smem::PRIVATE_CANARY) return false;

    const Types::U16 padHeader = Smem::ReadHalf(address + ENTRY_OFFSET_PAD_HDR);
    const Types::U16 padData = Smem::ReadHalf(address + ENTRY_OFFSET_PAD_DATA);
    const Types::U32 size = Smem::ReadWord(address + ENTRY_OFFSET_SIZE);
    const Types::U64 stride = static_cast<Types::U64>(Smem::PRIVATE_ENTRY_BYTES) + padHeader + size;

    if (stride > limit - offset) return false;

    entry.item = Smem::ReadHalf(address + ENTRY_OFFSET_ITEM);
    entry.size = size;
    entry.reportedSize = entry.size >= padData ? entry.size - padData : 0;
    entry.entryOffset = offset;
    entry.dataAddress = address + Smem::PRIVATE_ENTRY_BYTES + padHeader;

    return true;
}

static Types::U64 EntryStride(Types::GuestPhys partition, Types::U32 offset)
{
    const Types::GuestPhys address = partition + offset;
    const Types::U16 padHeader = Smem::ReadHalf(address + ENTRY_OFFSET_PAD_HDR);
    const Types::U32 size = Smem::ReadWord(address + ENTRY_OFFSET_SIZE);

    return static_cast<Types::U64>(Smem::PRIVATE_ENTRY_BYTES) + padHeader + size;
}

Types::U32 Smem::WalkPartition(Types::GuestPhys partition, Smem::Entry* entries, Types::U32 maxEntries)
{
    Types::U32 partSize = 0;
    if (!PartitionLimit(partition, partSize)) return 0;

    const Types::U32 freeUncached = Smem::ReadWord(partition + PART_OFFSET_FREE_UNCACHED);
    if (freeUncached < Smem::PARTITION_HEADER_BYTES || freeUncached > partSize) return 0;

    Types::U32 offset = Smem::PARTITION_HEADER_BYTES;
    Types::U32 found = 0;

    while (offset <= freeUncached && freeUncached - offset >= Smem::PRIVATE_ENTRY_BYTES && found < Smem::MAX_WALK_ENTRIES)
    {
        Smem::Entry entry = {};

        if (!ReadEntry(partition, offset, freeUncached, entry)) break;

        const Types::U64 stride = EntryStride(partition, offset);

        if (stride < Smem::PRIVATE_ENTRY_BYTES || (stride == Smem::PRIVATE_ENTRY_BYTES && entry.size == 0) ||
            stride > freeUncached - offset)
            break;

        if (entries && found < maxEntries) entries[found] = entry;

        ++found;
        offset += static_cast<Types::U32>(stride);
    }

    return found;
}

bool Smem::FindItem(Types::GuestPhys partition, Types::U16 item, Smem::Entry& entry)
{
    Types::U32 partSize = 0;
    if (!PartitionLimit(partition, partSize)) return false;

    const Types::U32 freeUncached = Smem::ReadWord(partition + PART_OFFSET_FREE_UNCACHED);
    if (freeUncached < Smem::PARTITION_HEADER_BYTES || freeUncached > partSize) return false;

    Types::U32 offset = Smem::PARTITION_HEADER_BYTES;
    Types::U32 visited = 0;

    while (offset <= freeUncached && freeUncached - offset >= Smem::PRIVATE_ENTRY_BYTES && visited < Smem::MAX_WALK_ENTRIES)
    {
        Smem::Entry candidate = {};

        if (!ReadEntry(partition, offset, freeUncached, candidate)) return false;

        if (candidate.item == item)
        {
            entry = candidate;
            return true;
        }

        const Types::U64 stride = EntryStride(partition, offset);

        if (stride < Smem::PRIVATE_ENTRY_BYTES || (stride == Smem::PRIVATE_ENTRY_BYTES && candidate.size == 0) ||
            stride > freeUncached - offset)
            return false;

        ++visited;
        offset += static_cast<Types::U32>(stride);
    }

    return false;
}

bool Smem::AllocateItem(Types::GuestPhys partition, Types::U16 item, Types::U32 size, Smem::Entry& entry)
{
    Types::U32 partSize = 0;
    if (!PartitionLimit(partition, partSize)) return false;
    if (size == 0 || size > 0xFFFFFFF0u) return false;
    if (Smem::FindItem(partition, item, entry)) return true;

    const Types::U32 freeUncached = Smem::ReadWord(partition + PART_OFFSET_FREE_UNCACHED);
    const Types::U32 freeCached = Smem::ReadWord(partition + PART_OFFSET_FREE_CACHED);
    if (freeUncached < Smem::PARTITION_HEADER_BYTES || freeCached > partSize || freeUncached > freeCached) return false;

    const Types::U32 aligned = AlignUpTo(size, 8u);
    const Types::U64 needed = static_cast<Types::U64>(Smem::PRIVATE_ENTRY_BYTES) + aligned;

    if (needed > static_cast<Types::U64>(freeCached - freeUncached))
    {
        ++partitionFullEvents;
        LOG_WARN(Log::Category::Device, "smem: partition full, cannot add item %u of %u bytes (free=%u limit=%u)",
                 item, size, freeUncached, freeCached);
        return false;
    }

    const Types::GuestPhys headerAddress = partition + freeUncached;
    WriteEntryHeader(headerAddress, item, aligned);
    if (!Smem::WriteHalf(headerAddress + ENTRY_OFFSET_PAD_DATA, static_cast<Types::U16>(aligned - size))) return false;
    if (!Smem::FillBytes(headerAddress + Smem::PRIVATE_ENTRY_BYTES, 0, aligned)) return false;
    if (!Smem::WriteWord(partition + PART_OFFSET_FREE_UNCACHED, freeUncached + static_cast<Types::U32>(needed))) return false;

    entry.item = item;
    entry.size = aligned;
    entry.reportedSize = size;
    entry.entryOffset = freeUncached;
    entry.dataAddress = headerAddress + Smem::PRIVATE_ENTRY_BYTES;

    return true;
}

Types::GuestPhys Smem::ItemAddress(Types::GuestPhys partition, Types::U16 item, Types::U32 allocateSize)
{
    Smem::Entry entry = {};

    if (Smem::FindItem(partition, item, entry)) return entry.dataAddress;
    if (allocateSize == 0) return 0;
    if (!Smem::AllocateItem(partition, item, allocateSize, entry)) return 0;

    return entry.dataAddress;
}

Types::U32 Smem::ItemSize(Types::GuestPhys partition, Types::U16 item)
{
    Smem::Entry entry = {};

    if (!Smem::FindItem(partition, item, entry)) return 0;

    return entry.reportedSize;
}

Types::Status Smem::SetResetSink(Smem::ResetSink sink, void* context)
{
    resetSink = sink;
    resetSinkContext = context;

    return Types::Status::Ok;
}

bool Smem::Smp2pPublish(Types::U16 host, Types::U16 item)
{
    const Types::GuestPhys partition = Smem::HostPartition(host);

    if (partition == 0) return false;

    const Types::GuestPhys address = Smem::ItemAddress(partition, item, Smem::SMP2P_ITEM_BYTES);

    if (address == 0) return false;
    if (Smem::ReadWord(address) == Smem::SMP2P_MAGIC) return true;

    Smem::FillBytes(address, 0, Smem::SMP2P_ITEM_BYTES);
    Smem::WriteWord(address, Smem::SMP2P_MAGIC);
    Smem::WriteBytes(address + 4, "\x01", 1);
    Smem::WriteHalf(address + 8, host);
    Smem::WriteHalf(address + 10, Smem::HOST_APPS);
    Smem::WriteHalf(address + 12, static_cast<Types::U16>(Smem::SMP2P_MAX_ENTRY));
    Smem::WriteHalf(address + 14, static_cast<Types::U16>(Smem::SMP2P_INBOUND_ENTRIES));
    Smem::WriteWord(address + 16, 0u);

    for (Types::U32 index = 0; index < Smem::SMP2P_INBOUND_ENTRIES; ++index)
    {
        const Types::GuestPhys slot = address + Smem::SMP2P_HEADER_BYTES + index * (Smem::SMP2P_ENTRY_NAME_BYTES + 4u);
        const Types::U32 length = static_cast<Types::U32>(std::strlen(SMP2P_INBOUND_NAMES[index]));

        Smem::WriteBytes(slot, SMP2P_INBOUND_NAMES[index], length);
        Smem::WriteWord(slot + Smem::SMP2P_ENTRY_NAME_BYTES, 0u);
    }

    LOG_INFO(Log::Category::Device, "smem: created smp2p inbound entry for host %u (item %u)", host, item);

    return true;
}

Types::U32 Smem::Smp2pValue(Types::U16 host, Types::U16 item)
{
    const Types::GuestPhys partition = Smem::HostPartition(host);

    if (partition == 0) return 0;

    Smem::Entry entry = {};

    if (!Smem::FindItem(partition, item, entry)) return 0;
    if (Smem::ReadWord(entry.dataAddress) != Smem::SMP2P_MAGIC) return 0;

    return Smem::ReadWord(entry.dataAddress + Smem::SMP2P_HEADER_BYTES + Smem::SMP2P_ENTRY_NAME_BYTES);
}

bool Smem::Smp2pSetBit(Types::U16 host, Types::U16 item, Types::U32 ipccClient, Types::U32 ipccSignal, Types::U32 bit)
{
    if (bit >= 32u) return false;
    if (!Smem::Smp2pPublish(host, item)) return false;

    const Types::GuestPhys partition = Smem::HostPartition(host);
    const Types::GuestPhys address = Smem::ItemAddress(partition, item, 0);

    if (address == 0) return false;

    const Types::GuestPhys valueAddress = address + Smem::SMP2P_HEADER_BYTES + Smem::SMP2P_ENTRY_NAME_BYTES;
    const Types::U32 previous = Smem::ReadWord(valueAddress);
    const Types::U32 updated = previous | (1u << bit);

    if (updated == previous)
    {
        ++redundantDoorbellEvents;
        LOG_WARN(Log::Category::Device, "smem: smp2p host %u bit %u already set (0x%x), the peer edges on change",
                 host, bit, updated);
    }

    Smem::WriteWord(valueAddress, updated);

    if (bit == Smem::SMP2P_READY_BIT && resetSink) resetSink(resetSinkContext, host);

    if (!Peripherals::SignalAp(ipccClient, ipccSignal))
    {
        LOG_WARN(Log::Category::Device, "smem: no ipcc route for client %u signal %u", ipccClient, ipccSignal);
        return false;
    }

    return true;
}

bool Smem::Smp2pAdspSetBit(Types::U32 bit)
{
    return Smem::Smp2pSetBit(Smem::HOST_ADSP, Smem::SMP2P_ADSP_IN_ITEM, Smem::ADSP_IPCC_CLIENT, Smem::ADSP_SMP2P_SIGNAL, bit);
}

bool Smem::Smp2pCdspSetBit(Types::U32 bit)
{
    return Smem::Smp2pSetBit(Smem::HOST_CDSP, Smem::SMP2P_CDSP_IN_ITEM, Smem::CDSP_IPCC_CLIENT, Smem::CDSP_SMP2P_SIGNAL, bit);
}

static bool Smp2pClearBit(Types::U16 host, Types::U16 item, Types::U32 bit)
{
    if (bit >= 32u) return false;

    const Types::GuestPhys partition = Smem::HostPartition(host);

    if (partition == 0) return false;

    Smem::Entry entry = {};

    if (!Smem::FindItem(partition, item, entry)) return false;
    if (Smem::ReadWord(entry.dataAddress) != Smem::SMP2P_MAGIC) return false;

    const Types::GuestPhys valueAddress = entry.dataAddress + Smem::SMP2P_HEADER_BYTES + Smem::SMP2P_ENTRY_NAME_BYTES;

    Smem::WriteWord(valueAddress, Smem::ReadWord(valueAddress) & ~(1u << bit));

    return true;
}

void Smem::PasEvent(Types::U32 pasId, bool start)
{
    if (!initialised) return;
    Types::U16 host = 0;
    Types::U16 item = 0;
    Types::U32 client = 0;
    Types::U32 signal = 0;
    const char* name = nullptr;
    switch (pasId)
    {
    case Smem::ADSP_PAS_ID:
        host = Smem::HOST_ADSP;
        item = Smem::SMP2P_ADSP_IN_ITEM;
        client = Smem::ADSP_IPCC_CLIENT;
        signal = Smem::ADSP_SMP2P_SIGNAL;
        name = "adsp";
        break;
    case Smem::CDSP_PAS_ID:
        host = Smem::HOST_CDSP;
        item = Smem::SMP2P_CDSP_IN_ITEM;
        client = Smem::CDSP_IPCC_CLIENT;
        signal = Smem::CDSP_SMP2P_SIGNAL;
        name = "cdsp";
        break;
    case Smem::MODEM_PAS_ID:
        host = Smem::HOST_MODEM;
        item = Smem::SMP2P_MODEM_IN_ITEM;
        client = Smem::MODEM_IPCC_CLIENT;
        signal = Smem::MODEM_SMP2P_SIGNAL;
        name = "modem";
        break;
    default:
        return;
    }

    if (!start)
    {
        Smp2pClearBit(host, item, Smem::SMP2P_READY_BIT);

        LOG_INFO(Log::Category::Device, "smem: %s stopped, smp2p ready bit cleared", name);

        return;
    }

    const bool signalled = Smem::Smp2pSetBit(host, item, client, signal, Smem::SMP2P_READY_BIT);

    if (!signalled)
    {
        LOG_ERROR(Log::Category::Device, "smem: %s authenticated but the smp2p ready bit could not be signalled",
                  name);

        return;
    }

    LOG_INFO(Log::Category::Device, "smem: %s authenticated, smp2p ready bit signalled", name);
}

Types::U32 Smem::PartitionFullEvents()
{
    return partitionFullEvents;
}

Types::U32 Smem::RedundantDoorbellEvents()
{
    return redundantDoorbellEvents;
}

void Smem::SaveState(Smem::SavedState& saved)
{
    saved.base = activeConfig.base;
    saved.size = activeConfig.size;
    saved.partitionFullEvents = partitionFullEvents;
    saved.redundantDoorbellEvents = redundantDoorbellEvents;
    saved.initialised = initialised ? 1u : 0u;
    saved.reserved = 0;
}

bool Smem::RestoreState(const Smem::SavedState& saved)
{
    if (saved.base != activeConfig.base) return false;
    if (saved.size != activeConfig.size) return false;
    if ((saved.initialised != 0) != initialised) return false;

    partitionFullEvents = saved.partitionFullEvents;
    redundantDoorbellEvents = saved.redundantDoorbellEvents;

    return true;
}
