#include "Smmu.hpp"

#include "Log.hpp"
#include "Memory.hpp"
#include "Mmio.hpp"
#include "SocMap.hpp"

#include <atomic>

static std::atomic<Types::U32> registerFile[Smmu::REGISTER_WORDS];

static std::atomic<bool> registered{false};

static std::atomic<Types::U64> translationsResolved{0u};
static std::atomic<Types::U64> translationsFaulted{0u};
static std::atomic<Types::U64> translationsUnattached{0u};

static constexpr Types::U32 ID0_VALUE = Smmu::ID0_S1TS | Smmu::ID0_S2TS | Smmu::ID0_NTS | Smmu::ID0_SMS |
                                        Smmu::ID0_ATOSNS | Smmu::ID0_PTFS_NO_AARCH32 | Smmu::ID0_CTTW |
                                        (Smmu::ID0_NUMSIDB << Smmu::ID0_NUMSIDB_SHIFT) | Smmu::STREAM_MAP_GROUPS;

static constexpr Types::U32 ID1_VALUE = (Smmu::NUMPAGENDXB << 28) | (Smmu::STAGE2_CONTEXT_BANK_COUNT << 16) |
                                        Smmu::CONTEXT_BANK_COUNT;

static constexpr Types::U32 ID2_VALUE = Smmu::ID2_VMID16 | Smmu::ID2_PTFS_64K | Smmu::ID2_PTFS_16K |
                                        Smmu::ID2_PTFS_4K | (Smmu::ID2_SIZE_48_BIT << 8) |
                                        (Smmu::ID2_SIZE_48_BIT << 4) | Smmu::ID2_SIZE_48_BIT;

static_assert(Smmu::CONTEXT_BANK_COUNT <= 96u, "the devicetree supplies 96 context interrupts");
static_assert(2ull * Smmu::NUMPAGE * Smmu::PAGE_BYTES == SocMap::APPS_SMMU_SIZE,
              "NUMPAGENDXB must describe the mapped region size or the driver warns");
static_assert(Smmu::CONTEXT_BANK_PAGE + Smmu::CONTEXT_BANK_COUNT <= SocMap::APPS_SMMU_SIZE / Smmu::PAGE_BYTES,
              "every context bank page must fall inside the mapped region");
static_assert(Smmu::STAGE2_CONTEXT_BANK_COUNT <= Smmu::CONTEXT_BANK_COUNT,
              "a stage-2 bank count above the total is rejected at probe");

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

static bool IsContextBankPage(Types::U64 page)
{
    if (page < Smmu::CONTEXT_BANK_PAGE) return false;

    return page - Smmu::CONTEXT_BANK_PAGE < Smmu::CONTEXT_BANK_COUNT;
}

static Types::U32 ComposedWord(Types::U64 offset)
{
    const Types::U64 page = offset >> Smmu::PAGE_SHIFT;
    const Types::U64 inPage = offset & (Smmu::PAGE_BYTES - 1ull);

    if (page == Smmu::GR0_PAGE)
    {
        if (inPage == Smmu::GR0_ID0) return ID0_VALUE;
        if (inPage == Smmu::GR0_ID1) return ID1_VALUE;
        if (inPage == Smmu::GR0_ID2) return ID2_VALUE;
        if (inPage == Smmu::GR0_sGFSR) return 0u;
        if (inPage == Smmu::GR0_sGFSYNR0) return 0u;
        if (inPage == Smmu::GR0_sGFSYNR1) return 0u;
        if (inPage == Smmu::GR0_sGFSYNR2) return 0u;
        if (inPage == Smmu::GR0_sTLBGSTATUS) return 0u;
    }

    if (IsContextBankPage(page))
    {
        if (inPage == Smmu::CB_FSR) return 0u;
        if (inPage == Smmu::CB_TLBSTATUS) return 0u;
    }

    return registerFile[offset / 4ull].load(std::memory_order_relaxed);
}

static bool WordIsNeverStored(Types::U64 offset)
{
    const Types::U64 page = offset >> Smmu::PAGE_SHIFT;
    const Types::U64 inPage = offset & (Smmu::PAGE_BYTES - 1ull);

    if (page == Smmu::GR0_PAGE && inPage == Smmu::GR0_sGFSR) return true;
    if (IsContextBankPage(page) && inPage == Smmu::CB_FSR) return true;
    if (IsContextBankPage(page) && inPage == Smmu::CB_FSRRESTORE) return true;

    return false;
}

static Types::U64 RegisterRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    const Types::U64 width = AccessWidth(size);

    if (offset > SocMap::APPS_SMMU_SIZE || width > SocMap::APPS_SMMU_SIZE - offset)
    {
        status = Types::Status::Unaligned;

        return 0ull;
    }

    const Types::U64 aligned = offset & ~3ull;
    const Types::U64 shift = (offset & 3ull) * 8ull;

    Types::U64 value = static_cast<Types::U64>(ComposedWord(aligned));

    if (shift + width * 8ull > 32ull && aligned + 4ull < SocMap::APPS_SMMU_SIZE)
    {
        value |= static_cast<Types::U64>(ComposedWord(aligned + 4ull)) << 32ull;
    }

    return MaskToWidth(value >> shift, width);
}

static void RegisterWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size,
                          Types::Status& status)
{
    const Types::U64 width = AccessWidth(size);

    if (offset > SocMap::APPS_SMMU_SIZE || width > SocMap::APPS_SMMU_SIZE - offset)
    {
        status = Types::Status::Unaligned;

        return;
    }

    Types::U64 remaining = width;
    Types::U64 cursor = offset;
    Types::U64 payload = MaskToWidth(value, width);

    while (remaining != 0ull)
    {
        const Types::U64 aligned = cursor & ~3ull;
        const Types::U64 byteInWord = cursor & 3ull;
        const Types::U64 bytes = (4ull - byteInWord) < remaining ? (4ull - byteInWord) : remaining;

        if (!WordIsNeverStored(aligned))
        {
            std::atomic<Types::U32>& word = registerFile[aligned / 4ull];
            if (bytes == 4ull)
            {
                word.store(static_cast<Types::U32>(payload), std::memory_order_relaxed);
            }
            else
            {
                const Types::U64 lowMask = (1ull << (bytes * 8ull)) - 1ull;
                const Types::U64 fieldMask = lowMask << (byteInWord * 8ull);
                const Types::U64 inserted = (payload & lowMask) << (byteInWord * 8ull);
                Types::U32 current = word.load(std::memory_order_relaxed);
                Types::U32 next = 0;
                do
                {
                    next = static_cast<Types::U32>((static_cast<Types::U64>(current) & ~fieldMask) | inserted);
                } while (!word.compare_exchange_weak(current, next, std::memory_order_relaxed));
            }
        }

        payload = payload >> (bytes * 8ull);
        cursor = cursor + bytes;
        remaining = remaining - bytes;
    }
}

static Types::U64 ContextBankOffset(Types::U32 bank, Types::U64 inPage)
{
    return (Smmu::CONTEXT_BANK_PAGE + static_cast<Types::U64>(bank)) * Smmu::PAGE_BYTES + inPage;
}

static Types::U32 BankWord(Types::U32 bank, Types::U64 inPage)
{
    return registerFile[ContextBankOffset(bank, inPage) / 4ull].load(std::memory_order_relaxed);
}

static Types::U64 BankDoubleWord(Types::U32 bank, Types::U64 inPage)
{
    const Types::U64 low = static_cast<Types::U64>(BankWord(bank, inPage));
    const Types::U64 high = static_cast<Types::U64>(BankWord(bank, inPage + 4ull));

    return low | (high << 32ull);
}

static bool ReadDescriptor(Types::U64 address, Types::U64& descriptor)
{
    descriptor = 0;

    if (address > ~Types::U64(0) - 7ull || !Memory::IsRam(address) || !Memory::IsRam(address + 7ull)) return false;

    Types::Status status = Types::Status::Ok;

    descriptor = Memory::ReadPhys(address, Types::AccessSize::Doubleword, status);

    return Types::IsOk(status);
}

static Types::U32 StartLevel(Types::U32 addressBits)
{
    if (addressBits <= Smmu::PAGE_SHIFT) return Smmu::MAX_WALK_LEVELS;

    const Types::U32 resolved = addressBits - Smmu::PAGE_SHIFT;
    const Types::U32 levels = (resolved + Smmu::LEVEL_INDEX_BITS - 1u) / Smmu::LEVEL_INDEX_BITS;

    if (levels == 0u || levels > Smmu::MAX_WALK_LEVELS) return Smmu::MAX_WALK_LEVELS;

    return Smmu::MAX_WALK_LEVELS - levels;
}

Smmu::Mapping Smmu::WalkTable(Types::U64 ttbr, Types::U32 sizeField, Types::U64 iova, Types::GuestPhys& physical)
{
    physical = 0;

    if (sizeField >= 64u) return Smmu::Mapping::Faulted;

    const Types::U32 addressBits = 64u - sizeField;

    if (addressBits <= Smmu::PAGE_SHIFT || addressBits > 48u) return Smmu::Mapping::Faulted;

    Types::U32 level = StartLevel(addressBits);

    if (level >= Smmu::MAX_WALK_LEVELS) return Smmu::Mapping::Faulted;

    Types::U64 table = ttbr & Smmu::DESCRIPTOR_ADDRESS_MASK;

    while (level <= Smmu::LAST_LEVEL)
    {
        const Types::U32 shift = Smmu::PAGE_SHIFT + Smmu::LEVEL_INDEX_BITS * (Smmu::LAST_LEVEL - level);
        const Types::U64 index = (iova >> shift) & Smmu::LEVEL_INDEX_MASK;

        Types::U64 descriptor = 0;

        if (!ReadDescriptor(table + index * 8ull, descriptor)) return Smmu::Mapping::Faulted;
        if ((descriptor & Smmu::DESCRIPTOR_VALID) == 0ull) return Smmu::Mapping::Faulted;

        const Types::U32 kind = static_cast<Types::U32>(descriptor & Smmu::DESCRIPTOR_KIND_MASK);

        if (level == Smmu::LAST_LEVEL)
        {
            if (kind != Smmu::DESCRIPTOR_TABLE) return Smmu::Mapping::Faulted;

            physical = (descriptor & Smmu::DESCRIPTOR_ADDRESS_MASK) | (iova & (Smmu::PAGE_BYTES - 1ull));

            return Smmu::Mapping::Translated;
        }

        if (kind != Smmu::DESCRIPTOR_TABLE)
        {
            if (level == 0u) return Smmu::Mapping::Faulted;

            const Types::U64 blockMask = (1ull << shift) - 1ull;

            physical = ((descriptor & Smmu::DESCRIPTOR_ADDRESS_MASK) & ~blockMask) | (iova & blockMask);

            return Smmu::Mapping::Translated;
        }

        table = descriptor & Smmu::DESCRIPTOR_ADDRESS_MASK;
        level = level + 1u;
    }

    return Smmu::Mapping::Faulted;
}

static Smmu::Mapping WalkStageOne(Types::U64 ttbr, Types::U32 tcr, Types::U64 iova, Types::GuestPhys& physical)
{
    physical = 0;

    if (((tcr >> Smmu::TCR_TG0_SHIFT) & Smmu::TCR_TG0_FIELD) != Smmu::TCR_TG0_4K) return Smmu::Mapping::Faulted;
    if ((tcr & Smmu::TCR_EPD0) != 0u) return Smmu::Mapping::Faulted;

    const Types::U32 t0sz = tcr & Smmu::TCR_T0SZ_FIELD;

    if (t0sz >= 64u) return Smmu::Mapping::Faulted;

    const Types::U32 addressBits = 64u - t0sz;

    if (addressBits <= Smmu::PAGE_SHIFT || addressBits > 48u) return Smmu::Mapping::Faulted;
    if (iova >= (1ull << addressBits)) return Smmu::Mapping::Faulted;

    return Smmu::WalkTable(ttbr, t0sz, iova, physical);
}

static void ResetState()
{
    for (Types::U64 index = 0; index < Smmu::REGISTER_WORDS; ++index) registerFile[index].store(0, std::memory_order_relaxed);

    translationsResolved = 0;
    translationsFaulted = 0;
    translationsUnattached = 0;
}

Types::Status Smmu::RegisterAll()
{
    if (registered.load(std::memory_order_acquire)) return Types::Status::Ok;

    ResetState();

    Mmio::Region region;
    region.base = SocMap::APPS_SMMU_BASE;
    region.size = SocMap::APPS_SMMU_SIZE;
    region.read = RegisterRead;
    region.write = RegisterWrite;
    region.context = nullptr;
    region.name = "apps-smmu";

    const Types::Status status = Mmio::Register(region);
    if (!Types::IsOk(status)) return status;

    registered.store(true, std::memory_order_release);

    LOG_INFO(Log::Category::Device, "smmu: apps-smmu registered at 0x%llx+0x%llx with %u context banks",
             static_cast<unsigned long long>(SocMap::APPS_SMMU_BASE),
             static_cast<unsigned long long>(SocMap::APPS_SMMU_SIZE), Smmu::CONTEXT_BANK_COUNT);

    return Types::Status::Ok;
}

void Smmu::Shutdown()
{
    ResetState();

    registered.store(false, std::memory_order_release);
}

bool Smmu::IsRegistered()
{
    return registered.load(std::memory_order_acquire);
}

Types::U32 Smmu::RegionCount()
{
    return registered.load(std::memory_order_acquire) ? Smmu::REGION_COUNT : 0u;
}

const char* Smmu::RegionName(Types::U32 index)
{
    if (index >= Smmu::RegionCount()) return "";

    return "apps-smmu";
}

bool Smmu::RegionExtent(Types::U32 index, Types::GuestPhys& base, Types::U64& size)
{
    if (index >= Smmu::RegionCount()) return false;

    base = SocMap::APPS_SMMU_BASE;
    size = SocMap::APPS_SMMU_SIZE;

    return true;
}

bool Smmu::ClientPortEnabled()
{
    if (!registered.load(std::memory_order_acquire)) return false;

    return (registerFile[Smmu::GR0_sCR0 / 4ull].load(std::memory_order_relaxed) & 1u) == 0u;
}

Types::U32 Smmu::FindContextBank(Types::U32 streamId)
{
    if (!registered.load(std::memory_order_acquire)) return Smmu::INVALID_BANK;

    for (Types::U32 group = 0; group < Smmu::STREAM_MAP_GROUPS; ++group)
    {
        const Types::U32 smr = registerFile[(Smmu::GR0_SMR_BASE + group * 4ull) / 4ull].load(std::memory_order_relaxed);

        if ((smr & Smmu::SMR_VALID) == 0u) continue;

        const Types::U32 mask = (smr >> Smmu::SMR_MASK_SHIFT) & Smmu::SMR_MASK_FIELD;
        const Types::U32 identifier = smr & Smmu::SMR_ID_FIELD;

        if (((identifier ^ streamId) & ~mask & Smmu::SMR_ID_FIELD) != 0u) continue;

        const Types::U32 s2cr = registerFile[(Smmu::GR0_S2CR_BASE + group * 4ull) / 4ull].load(std::memory_order_relaxed);

        if (((s2cr >> Smmu::S2CR_TYPE_SHIFT) & Smmu::S2CR_TYPE_FIELD) != Smmu::S2CR_TYPE_TRANS) continue;

        const Types::U32 bank = s2cr & Smmu::S2CR_CBNDX_FIELD;

        if (bank >= Smmu::CONTEXT_BANK_COUNT) continue;

        return bank;
    }

    return Smmu::INVALID_BANK;
}

Smmu::Mapping Smmu::TranslateBank(Types::U32 bank, Types::U64 iova, Types::GuestPhys& physical)
{
    physical = 0;

    if (!registered.load(std::memory_order_acquire)) return Smmu::Mapping::NotAttached;
    if (bank >= Smmu::CONTEXT_BANK_COUNT) return Smmu::Mapping::NotAttached;

    const Types::U32 sctlr = BankWord(bank, Smmu::CB_SCTLR);

    if ((sctlr & Smmu::SCTLR_M) == 0u)
    {
        ++translationsUnattached;

        return Smmu::Mapping::NotAttached;
    }

    const Types::U32 cbar = registerFile[(Smmu::GR1_PAGE * Smmu::PAGE_BYTES + Smmu::GR1_CBAR_BASE + bank * 4ull) / 4ull].load(std::memory_order_relaxed);

    if (((cbar >> Smmu::CBAR_TYPE_SHIFT) & Smmu::CBAR_TYPE_FIELD) == Smmu::CBAR_TYPE_S2_TRANS)
    {
        ++translationsFaulted;

        return Smmu::Mapping::Faulted;
    }

    const Types::U64 ttbr = BankDoubleWord(bank, Smmu::CB_TTBR0);
    const Types::U32 tcr = BankWord(bank, Smmu::CB_TCR);

    if ((ttbr & Smmu::DESCRIPTOR_ADDRESS_MASK) == 0ull)
    {
        ++translationsUnattached;

        return Smmu::Mapping::NotAttached;
    }

    const Smmu::Mapping result = WalkStageOne(ttbr, tcr, iova, physical);

    if (result == Smmu::Mapping::Translated) ++translationsResolved;
    else ++translationsFaulted;

    return result;
}

Smmu::Mapping Smmu::TranslateStream(Types::U32 streamId, Types::U64 iova, Types::GuestPhys& physical)
{
    physical = 0;

    if (!registered.load(std::memory_order_acquire)) return Smmu::Mapping::NotAttached;
    if (!Smmu::ClientPortEnabled()) return Smmu::Mapping::NotAttached;

    const Types::U32 bank = Smmu::FindContextBank(streamId);

    if (bank == Smmu::INVALID_BANK)
    {
        ++translationsUnattached;

        return Smmu::Mapping::NotAttached;
    }

    return Smmu::TranslateBank(bank, iova, physical);
}

Types::U64 Smmu::ContextBankTtbr0(Types::U32 bank)
{
    if (bank >= Smmu::CONTEXT_BANK_COUNT) return 0ull;

    return BankDoubleWord(bank, Smmu::CB_TTBR0);
}

Types::U32 Smmu::ContextBankTcr(Types::U32 bank)
{
    if (bank >= Smmu::CONTEXT_BANK_COUNT) return 0u;

    return BankWord(bank, Smmu::CB_TCR);
}

Types::U32 Smmu::ContextBankSctlr(Types::U32 bank)
{
    if (bank >= Smmu::CONTEXT_BANK_COUNT) return 0u;

    return BankWord(bank, Smmu::CB_SCTLR);
}

Types::U64 Smmu::TranslationsResolved()
{
    return translationsResolved;
}

Types::U64 Smmu::TranslationsFaulted()
{
    return translationsFaulted;
}

Types::U64 Smmu::TranslationsUnattached()
{
    return translationsUnattached;
}

void Smmu::SaveState(Smmu::SavedState& saved)
{
    saved.translationsResolved = translationsResolved;
    saved.translationsFaulted = translationsFaulted;
    saved.translationsUnattached = translationsUnattached;

    for (Types::U64 index = 0; index < Smmu::REGISTER_WORDS; ++index)
        saved.registerFile[index] = registerFile[index].load(std::memory_order_relaxed);
}

bool Smmu::RestoreState(const Smmu::SavedState& saved)
{
    translationsResolved = saved.translationsResolved;
    translationsFaulted = saved.translationsFaulted;
    translationsUnattached = saved.translationsUnattached;

    for (Types::U64 index = 0; index < Smmu::REGISTER_WORDS; ++index)
        registerFile[index].store(saved.registerFile[index], std::memory_order_relaxed);

    return true;
}
