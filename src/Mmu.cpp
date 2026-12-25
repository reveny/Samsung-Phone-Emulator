#include "Mmu.hpp"
#include "Memory.hpp"
#include "Mmio.hpp"

#include <atomic>
#include <cstddef>
#include <cstring>
#include <mutex>

static constexpr Types::U8 START_LEVEL = 1;
static constexpr Types::U8 FINAL_LEVEL = 3;
static constexpr Types::U32 INDEX_BITS = 9;
static constexpr Types::U64 INDEX_MASK = 0x1FF;
static constexpr Types::U64 PHYSICAL_ADDRESS_MASK = (Types::U64(1) << Types::PA_BITS) - 1;
static constexpr Types::U64 OUTPUT_ADDRESS_MASK = 0x0000FFFFFFFFF000ull;
static constexpr Types::U64 TAG_MASK = 0x00FFFFFFFFFFFFFFull;
static constexpr Types::U64 TAG_FILL = 0xFF00000000000000ull;
static constexpr Types::U64 TAG_SIGN_BIT = Types::U64(1) << 55;

static constexpr Types::U64 DESCRIPTOR_VALID = Types::U64(1) << 0;
static constexpr Types::U64 DESCRIPTOR_TABLE = Types::U64(1) << 1;
static constexpr Types::U64 DESCRIPTOR_ACCESS_FLAG = Types::U64(1) << 10;
static constexpr Types::U64 DESCRIPTOR_NOT_GLOBAL = Types::U64(1) << 11;
static constexpr Types::U64 DESCRIPTOR_READ_ONLY = Types::U64(1) << 7;
static constexpr Types::U64 DESCRIPTOR_DIRTY_MODIFIER = Types::U64(1) << 51;
static constexpr Types::U64 DESCRIPTOR_PRIVILEGED_EXECUTE_NEVER = Types::U64(1) << 53;
static constexpr Types::U64 DESCRIPTOR_USER_EXECUTE_NEVER = Types::U64(1) << 54;
static constexpr Types::U32 DESCRIPTOR_ACCESS_SHIFT = 6;
static constexpr Types::U32 DESCRIPTOR_ATTRIBUTE_SHIFT = 2;

static constexpr Types::U64 TABLE_NO_USER_ACCESS = Types::U64(1) << 61;
static constexpr Types::U64 TABLE_READ_ONLY = Types::U64(1) << 62;
static constexpr Types::U64 TABLE_PRIVILEGED_EXECUTE_NEVER = Types::U64(1) << 59;
static constexpr Types::U64 TABLE_USER_EXECUTE_NEVER = Types::U64(1) << 60;

static constexpr Types::U64 TCR_DISABLE_LOW = Types::U64(1) << 7;
static constexpr Types::U64 TCR_DISABLE_HIGH = Types::U64(1) << 23;
static constexpr Types::U64 TCR_TAG_IGNORE_LOW = Types::U64(1) << 37;
static constexpr Types::U64 TCR_TAG_IGNORE_HIGH = Types::U64(1) << 38;
static constexpr Types::U64 TCR_HARDWARE_ACCESS = Types::U64(1) << 39;
static constexpr Types::U64 TCR_HARDWARE_DIRTY = Types::U64(1) << 40;
static constexpr Types::U64 TCR_SINGLE_TAG_IGNORE = Types::U64(1) << 20;
static constexpr Types::U64 TCR_SINGLE_HARDWARE_ACCESS = Types::U64(1) << 21;
static constexpr Types::U64 TCR_SINGLE_HARDWARE_DIRTY = Types::U64(1) << 22;
static constexpr Types::U32 TCR_T1SZ_SHIFT = 16;
static constexpr Types::U64 TCR_SIZE_MASK = 0x3F;
static constexpr Types::U32 TCR_TG0_SHIFT = 14;
static constexpr Types::U32 TCR_TG1_SHIFT = 30;
static constexpr Types::U64 TCR_GRANULE_MASK = 3;
static constexpr Types::U64 TCR_TG0_4K = 0;
static constexpr Types::U64 TCR_TG1_4K = 2;
static constexpr Types::U32 MIN_REGION_SIZE_OFFSET = 16;
static constexpr Types::U32 MAX_REGION_SIZE_OFFSET = 39;
static constexpr Types::U32 PAGE_OFFSET_BITS = 12;

static constexpr Types::U64 SCTLR_ALIGNMENT_CHECK = Types::U64(1) << 1;
static constexpr Types::U64 SCTLR_WRITE_EXECUTE_NEVER = Types::U64(1) << 19;
static constexpr Types::U64 SCTLR_ENHANCED_PAN = Types::U64(1) << 57;

static constexpr Types::U64 TTBR_COMMON_NOT_PRIVATE = Types::U64(1) << 0;

static constexpr Types::U32 DFSC_TRANSLATION_BASE = 0x04;
static constexpr Types::U32 DFSC_ACCESS_FLAG_BASE = 0x08;
static constexpr Types::U32 DFSC_PERMISSION_BASE = 0x0C;

static constexpr Types::U32 TLBI_CRM_RANGE_INNER = 2;
static constexpr Types::U32 TLBI_CRM_RANGE_OUTER = 5;
static constexpr Types::U32 TLBI_CRM_RANGE_LOCAL = 6;
static constexpr Types::U32 TLBI_OP2_ASID = 2;
static constexpr Types::U32 TLBI_OP2_VA = 1;
static constexpr Types::U32 TLBI_OP2_VAA = 3;
static constexpr Types::U32 TLBI_OP2_VAL = 5;
static constexpr Types::U32 TLBI_OP2_VAAL = 7;
static constexpr Types::U32 TLBI_ASID_SHIFT = 48;
static constexpr Types::U64 TLBI_OPERAND_ADDRESS_MASK = (Types::U64(1) << 44) - 1;
static constexpr Types::U64 TLBI_RANGE_BASE_MASK = (Types::U64(1) << 37) - 1;
static constexpr Types::U32 TLBI_RANGE_SCALE_SHIFT = 44;
static constexpr Types::U64 TLBI_RANGE_SCALE_MASK = 0x3;
static constexpr Types::U32 TLBI_RANGE_NUMBER_SHIFT = 39;
static constexpr Types::U64 TLBI_RANGE_NUMBER_MASK = 0x1F;

static constexpr Types::U32 TLB_SETS = 512;
static constexpr Types::U32 TLB_WAYS = 4;
static constexpr Types::U16 SHARED_OWNER = 0xFFFF;

struct CacheGuard
{
    const Types::U64* leaf;
    const Types::U64* parent;
    Types::U64 leafValue;
    Types::U64 parentValue;
};

struct TlbEntry
{
    Types::U64 virtualPage;
    Types::GuestPhys physicalPage;
    Types::GuestPhys descriptorAddress;
    Types::GuestPhys tableBase;
    Types::U16 asid;
    Types::U16 owner;
    Types::U8 accessPermission;
    Types::U8 level;
    Types::U8 memoryAttributes;
    bool userExecuteNever;
    bool privilegedExecuteNever;
    bool dirtyBitModifier;
    bool global;
    bool device;
    bool valid;
    bool secure;
    Types::U32 generation;
    CacheGuard guard;
};

static Types::Status TranslateAccess(CpuState::Core& core, Types::GuestVirt address, Types::AccessType accessType, bool unprivileged,
                                     Mmu::TranslationResult& result, Mmu::FaultInfo& fault);
static Types::U64 ReadAccess(CpuState::Core& core, Types::GuestVirt address, Types::AccessSize size, bool unprivileged,
                             Types::Status& status);
static void WriteAccess(CpuState::Core& core, Types::GuestVirt address, Types::U64 value, Types::AccessSize size, bool unprivileged,
                        Types::Status& status);

static Mmu::Context contexts[Types::NUM_CORES];
static Mmu::FaultInfo lastFaults[Types::NUM_CORES];
static Mmu::FaultInfo emptyFault;
static Mmu::Context emptyContext;
static Mmu::Context monitorContexts[Types::NUM_CORES];
static bool monitorContextValid[Types::NUM_CORES];
static std::mutex descriptorMutex;

static constexpr Types::U64 FAST_GENERATION_MASK = 0xFFFFull;
static constexpr Types::U32 FAST_GENERATION_SHIFT = 24;
static constexpr Types::U32 FAST_ASID_SHIFT = 8;
static constexpr Types::U32 FAST_KIND_SHIFT = 2;
static constexpr Types::U32 FAST_CORE_SHIFT = 5;
static constexpr Types::U64 FAST_NO_HOST = Types::U64(1) << 56;
static constexpr Types::U64 PACKED_PAGE_MASK = (Types::U64(1) << 36) - 1;
static constexpr Types::U32 PACKED_ATTRIBUTE_SHIFT = 36;
static constexpr Types::U64 PACKED_WRITABLE = Types::U64(1) << 44;
static constexpr Types::U64 PACKED_EXECUTABLE = Types::U64(1) << 45;
static constexpr Types::U64 PACKED_DEVICE = Types::U64(1) << 46;
static constexpr Types::U64 PACKED_HAS_HOST = Types::U64(1) << 47;

static_assert(offsetof(CpuState::Core, spSel) == offsetof(CpuState::Core, currentEl) + 1, "core state bytes must be contiguous");
static_assert(offsetof(CpuState::Core, pan) == offsetof(CpuState::Core, currentEl) + 5, "pan must sit at byte five");
static_assert(offsetof(CpuState::Core, uao) == offsetof(CpuState::Core, currentEl) + 6, "uao must sit at byte six");
static_assert(offsetof(CpuState::Core, ssbs) == offsetof(CpuState::Core, currentEl) + 7, "core state word must be eight bytes");
struct ThreadCache
{
    Mmu::FastTable fastTable;
    Mmu::FastEntry fetchMemo;
    Types::U64 fastGeneration;
    CacheGuard fastGuards[Mmu::FAST_KIND_COUNT][Mmu::FAST_SLOTS];
    CacheGuard fetchGuard;
    TlbEntry tlb[TLB_SETS][TLB_WAYS];
    Types::U8 tlbVictim[TLB_SETS];
    Types::U32 tlbGeneration;
};

alignas(64) static thread_local ThreadCache threadCache;
static std::atomic<bool> validatedCaching{false};
static thread_local std::mutex* threadDeviceLock = nullptr;
static thread_local bool threadAccessSecure = true;

__attribute__((always_inline)) static inline bool GuardHolds(const CacheGuard& guard)
{
    if (!validatedCaching.load(std::memory_order_acquire)) return true;
    if (guard.leaf == nullptr) return false;
    if (__atomic_load_n(guard.leaf, __ATOMIC_RELAXED) != guard.leafValue) return false;
    if (guard.parent == nullptr) return true;

    return __atomic_load_n(guard.parent, __ATOMIC_RELAXED) == guard.parentValue;
}

static const Types::U64* HostDescriptor(Types::GuestPhys descriptorAddress)
{
    return static_cast<const Types::U64*>(Memory::ResolveHost(descriptorAddress, sizeof(Types::U64)));
}

static Types::U64 DeviceRead(Types::GuestPhys address, Types::AccessSize size, Types::Status& status)
{
    if (threadDeviceLock == nullptr) return Mmio::Read(address, size, status);

    std::lock_guard<std::mutex> guard(*threadDeviceLock);

    return Mmio::Read(address, size, status);
}

static void DeviceWrite(Types::GuestPhys address, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    if (threadDeviceLock == nullptr)
    {
        Mmio::Write(address, value, size, status);
        return;
    }

    std::lock_guard<std::mutex> guard(*threadDeviceLock);

    Mmio::Write(address, value, size, status);
}

static void RefreshCoreWords()
{
    const Types::U64 generation = (threadCache.fastGeneration & FAST_GENERATION_MASK) << FAST_GENERATION_SHIFT;

    for (Types::U32 kind = 0; kind < Mmu::FAST_KIND_COUNT; ++kind)
    {
        for (Types::U32 core = 0; core < Types::NUM_CORES; ++core)
        {
            threadCache.fastTable.coreWords[kind][core] = generation | (Types::U64(contexts[core].asid) << FAST_ASID_SHIFT)
                                              | (Types::U64(core) << FAST_CORE_SHIFT) | (Types::U64(kind) << FAST_KIND_SHIFT);
        }
    }
}

static void FastInvalidate()
{
    threadCache.fastGeneration = threadCache.fastGeneration + 1;

    if ((threadCache.fastGeneration & FAST_GENERATION_MASK) == 0)
    {
        threadCache.fastGeneration = threadCache.fastGeneration + 1;
        std::memset(threadCache.fastTable.entries, 0, sizeof(threadCache.fastTable.entries));
    }

    threadCache.fetchMemo.context = 0;
    RefreshCoreWords();
}

__attribute__((always_inline)) static inline Types::U32 FastSlot(Types::U64 page)
{
    return static_cast<Types::U32>((page ^ (page >> Mmu::FAST_HASH_SHIFT)) & Mmu::FAST_SLOT_MASK);
}

static void FastInvalidatePage(Types::U64 page)
{
    const Types::U32 slot = FastSlot(page);

    for (Types::U32 kind = 0; kind < Mmu::FAST_KIND_COUNT; ++kind)
    {
        if (threadCache.fastTable.entries[kind][slot].page != page) continue;

        threadCache.fastTable.entries[kind][slot].context = 0;
    }

    if (threadCache.fetchMemo.page == page) threadCache.fetchMemo.context = 0;
}

__attribute__((always_inline)) static inline Types::U32 KindIndexOf(Types::AccessType accessType, bool unprivileged)
{
    return static_cast<Types::U32>(accessType) * 2u + (unprivileged ? 1u : 0u);
}

__attribute__((always_inline)) static inline Types::U64 FastContext(const CpuState::Core& core, Types::U32 coreIndex, Types::U32 kind)
{
    Types::U64 stateWord = 0;

    __builtin_memcpy(&stateWord, &core.currentEl, sizeof(stateWord));

    return (stateWord & Mmu::FAST_CONTEXT_STATE_MASK) | threadCache.fastTable.coreWords[kind][coreIndex];
}

__attribute__((always_inline)) static inline void FillTranslation(Mmu::TranslationResult& result, const Mmu::FastEntry& entry,
                                                                 Types::GuestVirt stripped)
{
    const Types::U64 packed = entry.packed;

    result.physicalAddress = ((packed & PACKED_PAGE_MASK) << Types::PAGE_SHIFT) | (stripped & Types::PAGE_MASK);
    result.writable = (packed & PACKED_WRITABLE) != 0;
    result.executable = (packed & PACKED_EXECUTABLE) != 0;
    result.device = (packed & PACKED_DEVICE) != 0;
    result.memoryAttributes = static_cast<Types::U8>((packed >> PACKED_ATTRIBUTE_SHIFT) & 0xFF);

    if ((packed & PACKED_HAS_HOST) == 0)
    {
        result.host = nullptr;
        return;
    }

    result.host = reinterpret_cast<Types::HostPtr>(entry.hostDelta + stripped);
}

__attribute__((always_inline)) static inline const Mmu::FastEntry* FastFind(const CpuState::Core& core, const Mmu::Context& context,
                                                                           Types::U32 coreIndex, Types::U64 page,
                                                                           Types::AccessType accessType, bool unprivileged)
{
    if (!context.enabled) return nullptr;

    const Types::U32 kind = KindIndexOf(accessType, unprivileged);
    const Types::U32 slot = FastSlot(page);
    const Mmu::FastEntry& entry = threadCache.fastTable.entries[kind][slot];

    if (entry.page != page) return nullptr;
    if (entry.context != FastContext(core, coreIndex, kind)) return nullptr;
    if (!GuardHolds(threadCache.fastGuards[kind][slot])) return nullptr;

    return &entry;
}

__attribute__((always_inline)) static inline Types::U64 LoadSized(const Types::U8* source, Types::U64 length)
{
    if (length == 8)
    {
        Types::U64 value = 0;
        __builtin_memcpy(&value, source, 8);
        return value;
    }

    if (length == 4)
    {
        Types::U32 value = 0;
        __builtin_memcpy(&value, source, 4);
        return value;
    }

    if (length == 2)
    {
        Types::U16 value = 0;
        __builtin_memcpy(&value, source, 2);
        return value;
    }

    return *source;
}

__attribute__((always_inline)) static inline void StoreSized(Types::U8* target, Types::U64 value, Types::U64 length)
{
    if (length == 8)
    {
        __builtin_memcpy(target, &value, 8);
        return;
    }

    if (length == 4)
    {
        const Types::U32 narrow = static_cast<Types::U32>(value);
        __builtin_memcpy(target, &narrow, 4);
        return;
    }

    if (length == 2)
    {
        const Types::U16 narrow = static_cast<Types::U16>(value);
        __builtin_memcpy(target, &narrow, 2);
        return;
    }

    *target = static_cast<Types::U8>(value);
}

static bool IsNativeLength(Types::U64 length)
{
    return length == 1 || length == 2 || length == 4 || length == 8;
}

static Types::U32 TlbIndex(Types::U64 virtualPage)
{
    Types::U64 mixed = virtualPage ^ (virtualPage >> 9) ^ (virtualPage >> 18);
    return static_cast<Types::U32>(mixed & (TLB_SETS - 1));
}

static bool TlbLive(const TlbEntry& entry)
{
    return entry.valid && entry.generation == threadCache.tlbGeneration;
}

static TlbEntry* TlbLookup(Types::U64 virtualPage, Types::U16 asid, Types::U16 owner, Types::GuestPhys tableBase, bool secure)
{
    Types::U32 set = TlbIndex(virtualPage);

    for (Types::U32 way = 0; way < TLB_WAYS; ++way)
    {
        TlbEntry& entry = threadCache.tlb[set][way];
        if (!TlbLive(entry)) continue;
        if (entry.virtualPage != virtualPage) continue;
        if (entry.tableBase != tableBase) continue;
        if (entry.secure != secure) continue;
        if (entry.owner != owner && entry.owner != SHARED_OWNER) continue;
        if (!entry.global && entry.asid != asid) continue;

        if (!GuardHolds(entry.guard))
        {
            entry.valid = false;
            continue;
        }

        return &entry;
    }

    return nullptr;
}

static TlbEntry* TlbInsert(const TlbEntry& source)
{
    Types::U32 set = TlbIndex(source.virtualPage);

    for (Types::U32 way = 0; way < TLB_WAYS; ++way)
    {
        if (TlbLive(threadCache.tlb[set][way])) continue;

        threadCache.tlb[set][way] = source;
        threadCache.tlb[set][way].generation = threadCache.tlbGeneration;
        return &threadCache.tlb[set][way];
    }

    Types::U32 victim = threadCache.tlbVictim[set] % TLB_WAYS;
    threadCache.tlbVictim[set] = static_cast<Types::U8>(victim + 1);
    threadCache.tlb[set][victim] = source;
    threadCache.tlb[set][victim].generation = threadCache.tlbGeneration;
    return &threadCache.tlb[set][victim];
}

static void TlbInvalidatePage(Types::U64 virtualPage)
{
    FastInvalidatePage(virtualPage);

    Types::U32 set = TlbIndex(virtualPage);

    for (Types::U32 way = 0; way < TLB_WAYS; ++way)
    {
        if (!TlbLive(threadCache.tlb[set][way])) continue;
        if (threadCache.tlb[set][way].virtualPage != virtualPage) continue;

        threadCache.tlb[set][way].valid = false;
    }
}

static void TlbInvalidateRegime(Types::U16 owner, Types::GuestPhys lowBase, Types::GuestPhys highBase)
{
    FastInvalidate();

    for (Types::U32 set = 0; set < TLB_SETS; ++set)
    {
        for (Types::U32 way = 0; way < TLB_WAYS; ++way)
        {
            TlbEntry& entry = threadCache.tlb[set][way];
            if (!TlbLive(entry)) continue;

            if (entry.owner == owner)
            {
                entry.valid = false;
                continue;
            }

            if (entry.owner != SHARED_OWNER) continue;
            if (entry.tableBase != lowBase && entry.tableBase != highBase) continue;

            entry.valid = false;
        }
    }
}

static bool UpdateDescriptor(Types::GuestPhys descriptorAddress, Types::U64 setBits, Types::U64 clearBits, Types::U64& descriptor)
{
    if (!validatedCaching.load(std::memory_order_acquire)) FastInvalidate();

    Types::U64* host = static_cast<Types::U64*>(Memory::ResolveHost(descriptorAddress, sizeof(Types::U64)));

    if (host == nullptr)
    {
        std::lock_guard<std::mutex> guard(descriptorMutex);

        Types::Status status = Types::Status::Ok;
        Types::U64 current = Memory::ReadPhys(descriptorAddress, Types::AccessSize::Doubleword, status);
        if (!Types::IsOk(status)) return false;

        Types::U64 updated = (current | setBits) & ~clearBits;

        if (updated != current)
        {
            Memory::WritePhys(descriptorAddress, updated, Types::AccessSize::Doubleword, status);
            if (!Types::IsOk(status)) return false;
        }

        descriptor = updated;
        return true;
    }

    Types::U64 current = __atomic_load_n(host, __ATOMIC_ACQUIRE);

    while (true)
    {
        if ((current & DESCRIPTOR_VALID) == 0) return false;

        const Types::U64 updated = (current | setBits) & ~clearBits;

        if (updated == current || __atomic_compare_exchange_n(host, &current, updated, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        {
            descriptor = updated;
            return true;
        }
    }
}

static Types::Status RecordFault(Types::U32 coreIndex, Types::GuestVirt address, Types::AccessType accessType, Types::U32 code,
                                 Types::U8 level, Mmu::FaultInfo& fault, Types::Status status)
{
    fault.address = address;
    fault.faultStatusCode = code;
    fault.accessType = accessType;
    fault.level = level;

    if (coreIndex < Types::NUM_CORES) lastFaults[coreIndex] = fault;

    return status;
}

static bool HardwareAccessFlag(const Mmu::Context& context)
{
    if (context.regime == Mmu::REGIME_SINGLE_RANGE) return (context.tcr & TCR_SINGLE_HARDWARE_ACCESS) != 0;

    return (context.tcr & TCR_HARDWARE_ACCESS) != 0;
}

static bool HardwareDirtyState(const Mmu::Context& context)
{
    if (context.regime == Mmu::REGIME_SINGLE_RANGE) return (context.tcr & TCR_SINGLE_HARDWARE_DIRTY) != 0;

    return (context.tcr & TCR_HARDWARE_DIRTY) != 0;
}

static Types::U32 RangeVaBits(const Mmu::Context& context, bool high)
{
    if (context.regime == Mmu::REGIME_LEGACY) return Types::VA_BITS;

    Types::U32 sizeOffset = static_cast<Types::U32>((high ? (context.tcr >> TCR_T1SZ_SHIFT) : context.tcr) & TCR_SIZE_MASK);

    if (sizeOffset < MIN_REGION_SIZE_OFFSET) sizeOffset = MIN_REGION_SIZE_OFFSET;
    if (sizeOffset > MAX_REGION_SIZE_OFFSET) sizeOffset = MAX_REGION_SIZE_OFFSET;

    return 64 - sizeOffset;
}

static bool RangeUsesFourKilobyteGranule(const Mmu::Context& context, bool high)
{
    if (context.regime == Mmu::REGIME_LEGACY) return true;
    if (high) return ((context.tcr >> TCR_TG1_SHIFT) & TCR_GRANULE_MASK) == TCR_TG1_4K;

    return ((context.tcr >> TCR_TG0_SHIFT) & TCR_GRANULE_MASK) == TCR_TG0_4K;
}

static Types::U8 StartLevelFor(Types::U32 vaBits)
{
    if (vaBits > PAGE_OFFSET_BITS + 3 * INDEX_BITS) return 0;
    if (vaBits > PAGE_OFFSET_BITS + 2 * INDEX_BITS) return 1;
    if (vaBits > PAGE_OFFSET_BITS + INDEX_BITS) return 2;

    return 3;
}

static Types::U32 LevelShift(Types::U8 level)
{
    return PAGE_OFFSET_BITS + INDEX_BITS * static_cast<Types::U32>(FINAL_LEVEL - level);
}

static bool WalkTables(const Mmu::Context& context, Types::U64 tableRegister, Types::GuestVirt address, Types::U32 vaBits,
                       TlbEntry& entry, Types::U32& code, Types::U8& level)
{
    Types::GuestPhys tableBase = tableRegister & OUTPUT_ADDRESS_MASK;
    const Types::U8 startLevel = StartLevelFor(vaBits);
    bool tableReadOnly = false;
    bool tableNoUserAccess = false;
    bool tableUserExecuteNever = false;
    bool tablePrivilegedExecuteNever = false;
    Types::GuestPhys parentAddress = 0;
    Types::U64 parentDescriptor = 0;

    for (Types::U8 currentLevel = startLevel; currentLevel <= FINAL_LEVEL; ++currentLevel)
    {
        level = currentLevel;

        Types::U32 shift = LevelShift(currentLevel);
        Types::U64 indexMask = currentLevel == startLevel ? ((Types::U64(1) << (vaBits - shift)) - 1) : INDEX_MASK;
        Types::U64 index = (address >> shift) & indexMask;
        Types::GuestPhys descriptorAddress = tableBase + index * 8;

        code = DFSC_TRANSLATION_BASE + currentLevel;

        Types::Status status = Types::Status::Ok;
        Types::U64 descriptor = Memory::ReadPhys(descriptorAddress, Types::AccessSize::Doubleword, status);
        if (!Types::IsOk(status)) return false;
        if ((descriptor & DESCRIPTOR_VALID) == 0) return false;

        bool isTable = (descriptor & DESCRIPTOR_TABLE) != 0;

        if (isTable && currentLevel < FINAL_LEVEL)
        {
            if ((descriptor & TABLE_NO_USER_ACCESS) != 0) tableNoUserAccess = true;
            if ((descriptor & TABLE_READ_ONLY) != 0) tableReadOnly = true;
            if ((descriptor & TABLE_PRIVILEGED_EXECUTE_NEVER) != 0) tablePrivilegedExecuteNever = true;
            if ((descriptor & TABLE_USER_EXECUTE_NEVER) != 0) tableUserExecuteNever = true;

            tableBase = descriptor & OUTPUT_ADDRESS_MASK;
            parentAddress = descriptorAddress;
            parentDescriptor = descriptor;
            continue;
        }

        if (!isTable && currentLevel == FINAL_LEVEL) return false;

        if (!isTable && currentLevel == 0) return false;

        if ((descriptor & DESCRIPTOR_ACCESS_FLAG) == 0)
        {
            if (!HardwareAccessFlag(context))
            {
                code = DFSC_ACCESS_FLAG_BASE + currentLevel;
                return false;
            }

            if (!UpdateDescriptor(descriptorAddress, DESCRIPTOR_ACCESS_FLAG, 0, descriptor))
            {
                code = DFSC_ACCESS_FLAG_BASE + currentLevel;
                return false;
            }
        }

        Types::U64 blockSize = Types::U64(1) << shift;
        Types::U8 accessPermission = static_cast<Types::U8>((descriptor >> DESCRIPTOR_ACCESS_SHIFT) & 3);
        if (tableReadOnly) accessPermission = static_cast<Types::U8>(accessPermission | 2);
        if (tableNoUserAccess) accessPermission = static_cast<Types::U8>(accessPermission & ~Types::U8(1));

        Types::U8 attributeIndex = static_cast<Types::U8>((descriptor >> DESCRIPTOR_ATTRIBUTE_SHIFT) & 7);
        Types::U8 memoryAttributes = static_cast<Types::U8>((context.mair >> (attributeIndex * 8)) & 0xFF);
        Types::GuestPhys blockBase = (descriptor & OUTPUT_ADDRESS_MASK) & ~(blockSize - 1);

        entry.physicalPage = (blockBase + (address & (blockSize - 1))) & ~Types::PAGE_MASK;
        entry.descriptorAddress = descriptorAddress;
        entry.accessPermission = accessPermission;
        entry.level = currentLevel;
        entry.memoryAttributes = memoryAttributes;
        entry.userExecuteNever = ((descriptor & DESCRIPTOR_USER_EXECUTE_NEVER) != 0) || tableUserExecuteNever;
        entry.privilegedExecuteNever = ((descriptor & DESCRIPTOR_PRIVILEGED_EXECUTE_NEVER) != 0) || tablePrivilegedExecuteNever;
        entry.dirtyBitModifier = ((descriptor & DESCRIPTOR_DIRTY_MODIFIER) != 0) && !tableReadOnly;
        entry.global = (descriptor & DESCRIPTOR_NOT_GLOBAL) == 0;
        entry.device = (memoryAttributes & 0xF0) == 0;
        entry.guard.leaf = HostDescriptor(descriptorAddress);
        entry.guard.leafValue = descriptor;
        entry.guard.parent = parentAddress != 0 ? HostDescriptor(parentAddress) : nullptr;
        entry.guard.parentValue = parentDescriptor;
        entry.valid = true;
        return true;
    }

    code = DFSC_TRANSLATION_BASE + FINAL_LEVEL;
    level = FINAL_LEVEL;
    return false;
}

static bool IsDirtyBitManaged(const Mmu::Context& context, const TlbEntry& entry)
{
    if (!HardwareDirtyState(context)) return false;

    return entry.dirtyBitModifier;
}

static bool ApplyDirtyBitModifier(const Mmu::Context& context, TlbEntry& entry)
{
    if (!IsDirtyBitManaged(context, entry)) return false;

    Types::U64 descriptor = 0;
    if (!UpdateDescriptor(entry.descriptorAddress, 0, DESCRIPTOR_READ_ONLY, descriptor)) return false;

    entry.accessPermission = static_cast<Types::U8>(entry.accessPermission & ~Types::U8(2));
    entry.guard.leafValue = descriptor;
    return true;
}

static bool CheckPermissions(const CpuState::Core& core, const Mmu::Context& context, TlbEntry& entry, Types::AccessType accessType,
                             bool unprivileged, bool& writable, bool& executable, Types::U32& code)
{
    code = DFSC_PERMISSION_BASE + entry.level;

    bool readOnly = (entry.accessPermission & 2) != 0;
    bool userAccessible = (entry.accessPermission & 1) != 0;
    bool writeExecuteNever = (context.sctlr & SCTLR_WRITE_EXECUTE_NEVER) != 0;
    bool enhancedPan = (context.sctlr & SCTLR_ENHANCED_PAN) != 0;
    bool unprivilegedCheck = unprivileged && core.currentEl != 0 && core.uao == 0;
    bool usesUserPermissions = core.currentEl == 0 || unprivilegedCheck;
    bool privilegedAccessNever = core.pan != 0 && !usesUserPermissions;
    bool isWrite = accessType == Types::AccessType::Write;
    bool isExecute = accessType == Types::AccessType::Execute;
    bool writeBlocked = readOnly && !IsDirtyBitManaged(context, entry);

    if (usesUserPermissions)
    {
        if (!userAccessible) return false;
        if (isWrite && writeBlocked) return false;
        if (isExecute && entry.userExecuteNever) return false;
        if (isExecute && writeExecuteNever && !readOnly) return false;
        if (isWrite && readOnly && !ApplyDirtyBitModifier(context, entry)) return false;

        readOnly = (entry.accessPermission & 2) != 0;
        writable = !readOnly;
        executable = !entry.userExecuteNever && !(writeExecuteNever && !readOnly);
        return true;
    }

    bool panBlocked = privilegedAccessNever && userAccessible;

    if (panBlocked && !isExecute) return false;
    if (panBlocked && enhancedPan && isExecute) return false;
    if (isWrite && writeBlocked) return false;
    if (isExecute && entry.privilegedExecuteNever) return false;
    if (isExecute && writeExecuteNever && !readOnly) return false;
    if (isWrite && readOnly && !ApplyDirtyBitModifier(context, entry)) return false;

    readOnly = (entry.accessPermission & 2) != 0;
    writable = !readOnly && !panBlocked;
    executable = !entry.privilegedExecuteNever && !(writeExecuteNever && !readOnly) && !(panBlocked && enhancedPan);
    return true;
}

static Types::GuestVirt ApplyTagPolicy(const Mmu::Context& context, Types::GuestVirt address)
{
    if (context.regime == Mmu::REGIME_SINGLE_RANGE)
    {
        if ((context.tcr & TCR_SINGLE_TAG_IGNORE) == 0) return address;

        return address & TAG_MASK;
    }

    Types::U64 ignoreBit = (address & TAG_SIGN_BIT) != 0 ? TCR_TAG_IGNORE_HIGH : TCR_TAG_IGNORE_LOW;

    if ((context.tcr & ignoreBit) == 0) return address;

    return Mmu::StripTag(address);
}

static bool IsAccessAligned(const Mmu::Context& context, Types::GuestVirt address, Types::U64 length)
{
    if ((context.sctlr & SCTLR_ALIGNMENT_CHECK) == 0) return true;
    if (length == 0) return true;

    return (address & (length - 1)) == 0;
}

static Types::U64 ReadAcrossPages(CpuState::Core& core, Types::GuestVirt address, Types::U64 length, bool unprivileged,
                                  Types::Status& status)
{
    if (length > 8)
    {
        status = Types::Status::Unsupported;
        return 0;
    }

    Types::U64 value = 0;

    for (Types::U64 offset = 0; offset < length; ++offset)
    {
        Types::Status byteStatus = Types::Status::Ok;
        Types::U64 byte = ReadAccess(core, address + offset, Types::AccessSize::Byte, unprivileged, byteStatus);
        if (!Types::IsOk(byteStatus))
        {
            status = byteStatus;
            return 0;
        }

        value |= (byte & 0xFF) << (offset * 8);
    }

    status = Types::Status::Ok;
    return value;
}

static void WriteAcrossPages(CpuState::Core& core, Types::GuestVirt address, Types::U64 value, Types::U64 length, bool unprivileged,
                             Types::Status& status)
{
    if (length > 8)
    {
        status = Types::Status::Unsupported;
        return;
    }

    Types::GuestPhys targets[8] = {};

    for (Types::U64 offset = 0; offset < length; ++offset)
    {
        Mmu::TranslationResult translation = {};
        Mmu::FaultInfo fault = {};
        Types::Status translateStatus = TranslateAccess(core, address + offset, Types::AccessType::Write, unprivileged, translation,
                                                        fault);
        if (!Types::IsOk(translateStatus))
        {
            status = translateStatus;
            return;
        }

        targets[offset] = translation.physicalAddress;
    }

    for (Types::U64 offset = 0; offset < length; ++offset)
    {
        Types::Status byteStatus = Types::Status::Ok;
        Types::U64 byte = (value >> (offset * 8)) & 0xFF;

        if (Memory::IsRam(targets[offset]))
        {
            Memory::WritePhys(targets[offset], byte, Types::AccessSize::Byte, byteStatus);
        }
        else
        {
            DeviceWrite(targets[offset], byte, Types::AccessSize::Byte, byteStatus);
        }

        if (!Types::IsOk(byteStatus))
        {
            status = byteStatus;
            return;
        }
    }

    status = Types::Status::Ok;
}

Types::Status Mmu::Initialise()
{
    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        contexts[index] = emptyContext;
        monitorContexts[index] = emptyContext;
        monitorContextValid[index] = false;
        lastFaults[index] = emptyFault;
    }

    threadCache.fastGeneration = 1;

    std::memset(threadCache.fastTable.entries, 0, sizeof(threadCache.fastTable.entries));

    threadCache.fetchMemo.page = 0;
    threadCache.fetchMemo.context = 0;

    std::memset(threadCache.tlb, 0, sizeof(threadCache.tlb));
    threadCache.tlbGeneration = 1;

    Mmu::InvalidateAll();
    return Types::Status::Ok;
}

void Mmu::SetValidatedCaching(bool enabled)
{
    validatedCaching.store(enabled, std::memory_order_release);

    Mmu::InvalidateAll();
}

bool Mmu::ValidatedCaching()
{
    return validatedCaching.load(std::memory_order_acquire);
}

void Mmu::SetThreadDeviceLock(std::mutex* deviceLock)
{
    threadDeviceLock = deviceLock;
}

bool Mmu::ThreadAccessSecure()
{
    return threadAccessSecure;
}

bool Mmu::OpenFetchWindow(CpuState::Core& core, Types::GuestVirt address, Mmu::FetchWindow& window, Mmu::FaultInfo& fault)
{
    window.valid = false;

    Mmu::TranslationResult result = {};

    if (!Types::IsOk(TranslateAccess(core, address, Types::AccessType::Execute, false, result, fault))) return false;
    if (result.host == nullptr || result.device) return true;

    window.page = address >> Types::PAGE_SHIFT;
    window.physicalPage = result.physicalAddress & ~Types::PAGE_MASK;
    window.host = static_cast<const Types::U8*>(result.host) - (address & Types::PAGE_MASK);
    window.leaf = threadCache.fetchGuard.leaf;
    window.parent = threadCache.fetchGuard.parent;
    window.leafValue = threadCache.fetchGuard.leafValue;
    window.parentValue = threadCache.fetchGuard.parentValue;

    if (!contexts[core.coreIndex & (Types::NUM_CORES - 1)].enabled)
    {
        window.leaf = nullptr;
        window.parent = nullptr;
    }

    window.valid = true;

    return true;
}

void Mmu::PrepareThread()
{
    threadCache.fastGeneration = 1;

    std::memset(threadCache.fastTable.entries, 0, sizeof(threadCache.fastTable.entries));
    std::memset(threadCache.fastGuards, 0, sizeof(threadCache.fastGuards));
    std::memset(&threadCache.fetchGuard, 0, sizeof(threadCache.fetchGuard));
    std::memset(threadCache.tlb, 0, sizeof(threadCache.tlb));
    std::memset(threadCache.tlbVictim, 0, sizeof(threadCache.tlbVictim));

    threadCache.fetchMemo.page = 0;
    threadCache.fetchMemo.context = 0;
    threadCache.tlbGeneration = 1;

    Mmu::InvalidateAll();
}

void Mmu::Shutdown()
{
    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        contexts[index] = emptyContext;
        monitorContexts[index] = emptyContext;
        monitorContextValid[index] = false;
        lastFaults[index] = emptyFault;
    }

    validatedCaching.store(false, std::memory_order_release);
    Mmu::InvalidateAll();
}

void Mmu::SetContext(Types::U32 coreIndex, const Mmu::Context& context)
{
    if (coreIndex >= Types::NUM_CORES) return;

    const Mmu::Context& previous = contexts[coreIndex];
    Types::GuestPhys lowBase = context.ttbr0 & OUTPUT_ADDRESS_MASK;
    Types::GuestPhys highBase = context.ttbr1 & OUTPUT_ADDRESS_MASK;
    bool regimeChanged = (previous.ttbr0 & OUTPUT_ADDRESS_MASK) != lowBase ||
                         (previous.ttbr1 & OUTPUT_ADDRESS_MASK) != highBase || previous.enabled != context.enabled ||
                         previous.regime != context.regime || previous.secure != context.secure;

    contexts[coreIndex] = context;
    FastInvalidate();

    if (regimeChanged) TlbInvalidateRegime(static_cast<Types::U16>(coreIndex), lowBase, highBase);
}

const Mmu::Context& Mmu::GetContext(Types::U32 coreIndex)
{
    if (coreIndex >= Types::NUM_CORES) return emptyContext;

    return contexts[coreIndex];
}

Types::GuestVirt Mmu::StripTag(Types::GuestVirt address)
{
    if ((address & TAG_SIGN_BIT) != 0) return address | TAG_FILL;

    return address & TAG_MASK;
}

static void FlatTranslation(Types::GuestVirt address, Mmu::TranslationResult& result)
{
    result.physicalAddress = address & PHYSICAL_ADDRESS_MASK;
    result.writable = true;
    result.executable = true;

    Types::U8* flatHost = static_cast<Types::U8*>(Memory::ResolveHost(result.physicalAddress & ~Types::PAGE_MASK, Types::PAGE_SIZE));

    result.device = flatHost == nullptr;
    result.memoryAttributes = result.device ? 0x00 : 0xFF;
    result.host = flatHost != nullptr ? flatHost + (result.physicalAddress & Types::PAGE_MASK) : nullptr;
}

static void ClearTranslation(Mmu::TranslationResult& result)
{
    result.physicalAddress = 0;
    result.writable = false;
    result.executable = false;
    result.device = false;
    result.memoryAttributes = 0;
    result.host = nullptr;
}

static bool SelectTableRegister(const Mmu::Context& context, Types::GuestVirt stripped, Types::U64& tableRegister, Types::U32& vaBits)
{
    bool high = (stripped >> 63) != 0;

    if (context.regime == Mmu::REGIME_SINGLE_RANGE)
    {
        vaBits = RangeVaBits(context, false);

        if ((stripped >> vaBits) != 0) return false;
        if (!RangeUsesFourKilobyteGranule(context, false)) return false;

        tableRegister = context.ttbr0;
        return true;
    }

    vaBits = RangeVaBits(context, high);

    Types::U64 topBits = stripped >> vaBits;
    Types::U64 expectedTop = high ? (~Types::U64(0) >> vaBits) : Types::U64(0);

    if (topBits != expectedTop) return false;

    Types::U64 disableBit = high ? TCR_DISABLE_HIGH : TCR_DISABLE_LOW;

    if ((context.tcr & disableBit) != 0) return false;
    if (!RangeUsesFourKilobyteGranule(context, high)) return false;

    tableRegister = high ? context.ttbr1 : context.ttbr0;
    return true;
}

static Types::Status TranslateAccess(CpuState::Core& core, Types::GuestVirt address, Types::AccessType accessType, bool unprivileged,
                                     Mmu::TranslationResult& result, Mmu::FaultInfo& fault)
{
    Types::U32 coreIndex = core.coreIndex & (Types::NUM_CORES - 1);
    const Mmu::Context& context = contexts[coreIndex];

    threadAccessSecure = context.secure;

    if (!context.enabled)
    {
        FlatTranslation(address, result);
        return Types::Status::Ok;
    }

    Types::GuestVirt stripped = ApplyTagPolicy(context, address);
    const Types::U64 cachedPage = stripped >> Types::PAGE_SHIFT;
    const Types::U32 kind = KindIndexOf(accessType, unprivileged);
    const Types::U64 cachedContext = FastContext(core, coreIndex, kind);
    const bool isFetch = accessType == Types::AccessType::Execute;

    if (isFetch && threadCache.fetchMemo.page == cachedPage && (threadCache.fetchMemo.context & ~FAST_NO_HOST) == cachedContext && GuardHolds(threadCache.fetchGuard))
    {
        FillTranslation(result, threadCache.fetchMemo, stripped);
        return Types::Status::Ok;
    }

    const Types::U32 slot = FastSlot(cachedPage);
    Mmu::FastEntry& fast = threadCache.fastTable.entries[kind][slot];
    CacheGuard& fastGuard = threadCache.fastGuards[kind][slot];

    if (fast.page == cachedPage && (fast.context & ~FAST_NO_HOST) == cachedContext && GuardHolds(fastGuard))
    {
        FillTranslation(result, fast, stripped);

        if (isFetch)
        {
            threadCache.fetchMemo = fast;
            threadCache.fetchGuard = fastGuard;
        }

        return Types::Status::Ok;
    }

    ClearTranslation(result);

    Types::U64 tableRegister = 0;
    Types::U32 vaBits = Types::VA_BITS;

    if (!SelectTableRegister(context, stripped, tableRegister, vaBits))
    {
        Types::U32 code = DFSC_TRANSLATION_BASE + START_LEVEL;
        return RecordFault(coreIndex, address, accessType, code, START_LEVEL, fault, Types::Status::Fault);
    }

    Types::GuestPhys tableBase = tableRegister & OUTPUT_ADDRESS_MASK;
    Types::U16 owner = (tableRegister & TTBR_COMMON_NOT_PRIVATE) != 0 ? SHARED_OWNER : static_cast<Types::U16>(coreIndex);
    Types::U64 virtualPage = stripped >> Types::PAGE_SHIFT;
    TlbEntry* entry = TlbLookup(virtualPage, context.asid, owner, tableBase, context.secure);

    if (entry == nullptr)
    {
        TlbEntry filled = {};
        Types::U32 code = 0;
        Types::U8 level = START_LEVEL;

        if (!WalkTables(context, tableRegister, stripped, vaBits, filled, code, level))
        {
            return RecordFault(coreIndex, address, accessType, code, level, fault, Types::Status::Fault);
        }

        filled.virtualPage = virtualPage;
        filled.asid = context.asid;
        filled.owner = owner;
        filled.tableBase = tableBase;
        filled.secure = context.secure;
        entry = TlbInsert(filled);
    }

    bool writable = false;
    bool executable = false;
    Types::U32 permissionCode = 0;

    if (!CheckPermissions(core, context, *entry, accessType, unprivileged, writable, executable, permissionCode))
    {
        return RecordFault(coreIndex, address, accessType, permissionCode, entry->level, fault, Types::Status::Permission);
    }

    result.physicalAddress = entry->physicalPage | (stripped & Types::PAGE_MASK);
    result.writable = writable;
    result.executable = executable;
    result.device = entry->device;
    result.memoryAttributes = entry->memoryAttributes;

    Types::U8* host = static_cast<Types::U8*>(Memory::ResolveHost(entry->physicalPage, Types::PAGE_SIZE));

    result.host = host != nullptr ? host + (stripped & Types::PAGE_MASK) : nullptr;

    fast.page = cachedPage;
    fast.hostDelta = host != nullptr ? reinterpret_cast<Types::U64>(host) - (cachedPage << Types::PAGE_SHIFT) : 0;
    fast.packed = (entry->physicalPage >> Types::PAGE_SHIFT) | (Types::U64(entry->memoryAttributes) << PACKED_ATTRIBUTE_SHIFT)
                  | (writable ? PACKED_WRITABLE : 0) | (executable ? PACKED_EXECUTABLE : 0) | (entry->device ? PACKED_DEVICE : 0)
                  | (host != nullptr ? PACKED_HAS_HOST : 0);
    fast.context = host != nullptr ? cachedContext : (cachedContext | FAST_NO_HOST);
    fastGuard = entry->guard;

    if (isFetch)
    {
        threadCache.fetchMemo = fast;
        threadCache.fetchGuard = fastGuard;
    }

    return Types::Status::Ok;
}

static Types::U64 ReadAccess(CpuState::Core& core, Types::GuestVirt address, Types::AccessSize size, bool unprivileged,
                             Types::Status& status)
{
    Types::U32 coreIndex = core.coreIndex & (Types::NUM_CORES - 1);
    const Mmu::Context& context = contexts[coreIndex];
    Types::U64 length = static_cast<Types::U64>(size);
    Types::GuestVirt effective = ApplyTagPolicy(context, address);

    if (!IsAccessAligned(context, effective, length))
    {
        status = Types::Status::Unaligned;
        return 0;
    }

    if ((effective & Types::PAGE_MASK) + length > Types::PAGE_SIZE) return ReadAcrossPages(core, address, length, unprivileged, status);

    if (IsNativeLength(length))
    {
        const Mmu::FastEntry* cached = FastFind(core, context, coreIndex, effective >> Types::PAGE_SHIFT, Types::AccessType::Read,
                                                unprivileged);

        if (cached != nullptr)
        {
            status = Types::Status::Ok;
            return LoadSized(reinterpret_cast<const Types::U8*>(cached->hostDelta + effective), length);
        }
    }

    Mmu::TranslationResult translation = {};
    Mmu::FaultInfo fault = {};
    status = TranslateAccess(core, address, Types::AccessType::Read, unprivileged, translation, fault);
    if (!Types::IsOk(status)) return 0;

    if (translation.host != nullptr)
    {
        if (IsNativeLength(length))
        {
            status = Types::Status::Ok;
            return LoadSized(static_cast<const Types::U8*>(translation.host), length);
        }

        return Memory::ReadPhys(translation.physicalAddress, size, status);
    }

    return DeviceRead(translation.physicalAddress, size, status);
}

static void WriteAccess(CpuState::Core& core, Types::GuestVirt address, Types::U64 value, Types::AccessSize size, bool unprivileged,
                        Types::Status& status)
{
    Types::U32 coreIndex = core.coreIndex & (Types::NUM_CORES - 1);
    const Mmu::Context& context = contexts[coreIndex];
    Types::U64 length = static_cast<Types::U64>(size);
    Types::GuestVirt effective = ApplyTagPolicy(context, address);

    if (!IsAccessAligned(context, effective, length))
    {
        status = Types::Status::Unaligned;
        return;
    }

    if ((effective & Types::PAGE_MASK) + length > Types::PAGE_SIZE)
    {
        WriteAcrossPages(core, address, value, length, unprivileged, status);
        return;
    }

    if (IsNativeLength(length))
    {
        const Mmu::FastEntry* cached = FastFind(core, context, coreIndex, effective >> Types::PAGE_SHIFT, Types::AccessType::Write,
                                                unprivileged);

        if (cached != nullptr)
        {
            StoreSized(reinterpret_cast<Types::U8*>(cached->hostDelta + effective), value, length);
            status = Types::Status::Ok;
            return;
        }
    }

    Mmu::TranslationResult translation = {};
    Mmu::FaultInfo fault = {};
    status = TranslateAccess(core, address, Types::AccessType::Write, unprivileged, translation, fault);
    if (!Types::IsOk(status)) return;

    if (translation.host == nullptr)
    {
        DeviceWrite(translation.physicalAddress, value, size, status);
        return;
    }

    if (IsNativeLength(length))
    {
        StoreSized(static_cast<Types::U8*>(translation.host), value, length);
        status = Types::Status::Ok;
    }
    else
    {
        Memory::WritePhys(translation.physicalAddress, value, size, status);
    }
}

Types::Status Mmu::Translate(CpuState::Core& core, Types::GuestVirt address, Types::AccessType accessType, Mmu::TranslationResult& result,
                             Mmu::FaultInfo& fault)
{
    return TranslateAccess(core, address, accessType, false, result, fault);
}

Types::Status Mmu::TranslateCoherent(CpuState::Core& core, Types::GuestVirt address, Types::AccessType accessType,
                                     Mmu::TranslationResult& result, Mmu::FaultInfo& fault)
{
    Types::U32 coreIndex = core.coreIndex & (Types::NUM_CORES - 1);
    const Mmu::Context& context = monitorContextValid[coreIndex] ? monitorContexts[coreIndex] : contexts[coreIndex];

    if (!context.enabled)
    {
        FlatTranslation(address, result);
        return Types::Status::Ok;
    }

    ClearTranslation(result);

    Types::GuestVirt stripped = ApplyTagPolicy(context, address);
    Types::U64 tableRegister = 0;
    Types::U32 vaBits = Types::VA_BITS;

    if (!SelectTableRegister(context, stripped, tableRegister, vaBits))
    {
        Types::U32 code = DFSC_TRANSLATION_BASE + START_LEVEL;
        return RecordFault(coreIndex, address, accessType, code, START_LEVEL, fault, Types::Status::Fault);
    }

    TlbEntry walked = {};
    Types::U32 code = 0;
    Types::U8 level = START_LEVEL;

    if (!WalkTables(context, tableRegister, stripped, vaBits, walked, code, level))
    {
        return RecordFault(coreIndex, address, accessType, code, level, fault, Types::Status::Fault);
    }

    bool writable = false;
    bool executable = false;

    if (!CheckPermissions(core, context, walked, accessType, false, writable, executable, code))
    {
        return RecordFault(coreIndex, address, accessType, code, walked.level, fault, Types::Status::Permission);
    }

    result.physicalAddress = walked.physicalPage | (stripped & Types::PAGE_MASK);
    result.writable = writable;
    result.executable = executable;
    result.device = walked.device;
    result.memoryAttributes = walked.memoryAttributes;

    Types::U8* host = static_cast<Types::U8*>(Memory::ResolveHost(walked.physicalPage, Types::PAGE_SIZE));

    result.host = host != nullptr ? host + (stripped & Types::PAGE_MASK) : nullptr;
    return Types::Status::Ok;
}

void Mmu::SetMonitorContext(Types::U32 coreIndex, const Mmu::Context& context)
{
    if (coreIndex >= Types::NUM_CORES) return;

    monitorContexts[coreIndex] = context;
    monitorContextValid[coreIndex] = true;
}

Types::Status Mmu::TranslateUnprivileged(CpuState::Core& core, Types::GuestVirt address, Types::AccessType accessType,
                                         Mmu::TranslationResult& result, Mmu::FaultInfo& fault)
{
    return TranslateAccess(core, address, accessType, true, result, fault);
}

Types::U64 Mmu::Read(CpuState::Core& core, Types::GuestVirt address, Types::AccessSize size, Types::Status& status)
{
    return ReadAccess(core, address, size, false, status);
}

Types::U64 Mmu::ReadUnprivileged(CpuState::Core& core, Types::GuestVirt address, Types::AccessSize size, Types::Status& status)
{
    return ReadAccess(core, address, size, true, status);
}

void Mmu::Write(CpuState::Core& core, Types::GuestVirt address, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    WriteAccess(core, address, value, size, false, status);
}

void Mmu::WriteUnprivileged(CpuState::Core& core, Types::GuestVirt address, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    WriteAccess(core, address, value, size, true, status);
}

void Mmu::InvalidateAll()
{
    FastInvalidate();

    std::memset(threadCache.tlbVictim, 0, sizeof(threadCache.tlbVictim));
    threadCache.tlbGeneration = threadCache.tlbGeneration + 1;
    if (threadCache.tlbGeneration != 0) return;

    for (Types::U32 set = 0; set < TLB_SETS; ++set)
    {
        for (Types::U32 way = 0; way < TLB_WAYS; ++way)
        {
            threadCache.tlb[set][way].valid = false;
        }
    }

    threadCache.tlbGeneration = 1;
}

void Mmu::InvalidateAsid(Types::U16 asid)
{
    FastInvalidate();

    for (Types::U32 set = 0; set < TLB_SETS; ++set)
    {
        for (Types::U32 way = 0; way < TLB_WAYS; ++way)
        {
            TlbEntry& entry = threadCache.tlb[set][way];
            if (!TlbLive(entry)) continue;
            if (entry.global) continue;
            if (entry.asid != asid) continue;

            entry.valid = false;
        }
    }
}

void Mmu::InvalidateVa(Types::GuestVirt address)
{
    TlbInvalidatePage(Mmu::StripTag(address) >> Types::PAGE_SHIFT);
}

bool Mmu::IsRangeMaintenance(Types::U32 crm)
{
    return crm == TLBI_CRM_RANGE_INNER || crm == TLBI_CRM_RANGE_OUTER || crm == TLBI_CRM_RANGE_LOCAL;
}

Types::GuestVirt Mmu::AddressFromOperand(Types::U64 operand)
{
    const Types::GuestVirt address = (operand & TLBI_OPERAND_ADDRESS_MASK) << Types::PAGE_SHIFT;

    if ((address & TAG_SIGN_BIT) == 0) return address;

    return address | TAG_FILL;
}

Types::U64 Mmu::PageCountFromRangeOperand(Types::U64 operand)
{
    const Types::U32 scale = static_cast<Types::U32>((operand >> TLBI_RANGE_SCALE_SHIFT) & TLBI_RANGE_SCALE_MASK);
    const Types::U64 number = (operand >> TLBI_RANGE_NUMBER_SHIFT) & TLBI_RANGE_NUMBER_MASK;

    return (number + 1) << ((5 * scale) + 1);
}

void Mmu::InvalidateByOperand(Types::U32 crm, Types::U32 op2, Types::U64 operand)
{
    if (Mmu::IsRangeMaintenance(crm))
    {
        const Types::GuestVirt base = Mmu::AddressFromOperand(operand & TLBI_RANGE_BASE_MASK);
        const Types::U64 pages = Mmu::PageCountFromRangeOperand(operand);

        Mmu::InvalidateRange(base, pages << Types::PAGE_SHIFT);
        return;
    }

    if (op2 == TLBI_OP2_ASID)
    {
        Mmu::InvalidateAsid(static_cast<Types::U16>(operand >> TLBI_ASID_SHIFT));
        return;
    }

    if (op2 == TLBI_OP2_VA || op2 == TLBI_OP2_VAA || op2 == TLBI_OP2_VAL || op2 == TLBI_OP2_VAAL)
    {
        Mmu::InvalidateVa(Mmu::AddressFromOperand(operand));
        return;
    }

    Mmu::InvalidateAll();
}

void Mmu::InvalidateRange(Types::GuestVirt start, Types::U64 length)
{
    if (length == 0) return;

    Types::GuestVirt stripped = Mmu::StripTag(start);
    const Types::U64 firstPage = stripped >> Types::PAGE_SHIFT;
    const Types::U64 endOffset = length - 1;
    const Types::U64 lastAddress = stripped > ~Types::U64(0) - endOffset ? ~Types::U64(0) : stripped + endOffset;
    const Types::U64 lastPage = lastAddress >> Types::PAGE_SHIFT;

    Types::U64 pageCount = lastPage - firstPage + 1;

    if (pageCount <= TLB_SETS)
    {
        for (Types::U64 page = firstPage; page <= lastPage; ++page)
        {
            TlbInvalidatePage(page);
        }

        return;
    }

    FastInvalidate();

    for (Types::U32 set = 0; set < TLB_SETS; ++set)
    {
        for (Types::U32 way = 0; way < TLB_WAYS; ++way)
        {
            TlbEntry& entry = threadCache.tlb[set][way];
            if (!TlbLive(entry)) continue;
            if (entry.virtualPage < firstPage) continue;
            if (entry.virtualPage > lastPage) continue;

            entry.valid = false;
        }
    }
}

const Mmu::FaultInfo& Mmu::LastFault(Types::U32 coreIndex)
{
    if (coreIndex >= Types::NUM_CORES) return emptyFault;

    return lastFaults[coreIndex];
}
