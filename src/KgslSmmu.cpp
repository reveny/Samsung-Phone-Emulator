#include "KgslSmmu.hpp"

#include "Log.hpp"
#include "Memory.hpp"
#include "Mmio.hpp"
#include "SocMap.hpp"

#include <atomic>
#include <mutex>
#include <shared_mutex>

static std::shared_mutex stateMutex;
static Types::U32 registerFile[KgslSmmu::REGISTER_WORDS];

static bool registered;

static std::atomic<Types::U64> translationsResolved{0u};
static std::atomic<Types::U64> translationsFaulted{0u};
static std::atomic<Types::U64> translationsUnattached{0u};

static constexpr Types::U32 ID0_VALUE = Smmu::ID0_S1TS | Smmu::ID0_S2TS | Smmu::ID0_NTS | Smmu::ID0_SMS |
                                        Smmu::ID0_ATOSNS | Smmu::ID0_PTFS_NO_AARCH32 | Smmu::ID0_CTTW |
                                        (Smmu::ID0_NUMSIDB << Smmu::ID0_NUMSIDB_SHIFT) | Smmu::STREAM_MAP_GROUPS;

static constexpr Types::U32 ID1_VALUE = (KgslSmmu::NUMPAGENDXB << 28) | (KgslSmmu::STAGE2_CONTEXT_BANK_COUNT << 16) |
                                        KgslSmmu::CONTEXT_BANK_COUNT;

static constexpr Types::U32 ID2_VALUE = Smmu::ID2_VMID16 | Smmu::ID2_PTFS_64K | Smmu::ID2_PTFS_16K |
                                        Smmu::ID2_PTFS_4K | (Smmu::ID2_SIZE_48_BIT << 8) |
                                        (Smmu::ID2_SIZE_48_BIT << 4) | Smmu::ID2_SIZE_48_BIT;

static_assert(KgslSmmu::CONTEXT_BANK_COUNT <= 25u,
              "msm-arm-smmu-kalama.dtsi supplies 26 interrupts with one global, so 25 context interrupts; "
              "arm_smmu_device_probe refuses to continue when NUMCB exceeds the context interrupt count");
static_assert(2ull * KgslSmmu::NUMPAGE * Smmu::PAGE_BYTES == SocMap::KGSL_SMMU_SIZE,
              "NUMPAGENDXB must describe the mapped region size or the driver warns about the address space size");
static_assert(KgslSmmu::CONTEXT_BANK_PAGE + KgslSmmu::CONTEXT_BANK_COUNT <= SocMap::KGSL_SMMU_SIZE / Smmu::PAGE_BYTES,
              "every context bank page must fall inside the mapped region");
static_assert(KgslSmmu::REGISTER_WORDS * 4ull == SocMap::KGSL_SMMU_SIZE,
              "the shadow must cover exactly the mapped aperture");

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
    if (page < KgslSmmu::CONTEXT_BANK_PAGE) return false;

    return page - KgslSmmu::CONTEXT_BANK_PAGE < KgslSmmu::CONTEXT_BANK_COUNT;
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

    return registerFile[offset / 4ull];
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

    if (offset + width > SocMap::KGSL_SMMU_SIZE)
    {
        status = Types::Status::Unaligned;

        return 0ull;
    }

    const Types::U64 aligned = offset & ~3ull;
    const Types::U64 shift = (offset & 3ull) * 8ull;

    std::shared_lock<std::shared_mutex> lock(stateMutex);

    Types::U64 value = static_cast<Types::U64>(ComposedWord(aligned));

    if (shift + width * 8ull > 32ull && aligned + 4ull < SocMap::KGSL_SMMU_SIZE)
    {
        value |= static_cast<Types::U64>(ComposedWord(aligned + 4ull)) << 32ull;
    }

    return MaskToWidth(value >> shift, width);
}

static void RegisterWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size,
                          Types::Status& status)
{
    const Types::U64 width = AccessWidth(size);

    if (offset + width > SocMap::KGSL_SMMU_SIZE)
    {
        status = Types::Status::Unaligned;

        return;
    }

    std::unique_lock<std::shared_mutex> lock(stateMutex);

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
            const Types::U64 lowMask = (1ull << (bytes * 8ull)) - 1ull;
            const Types::U64 fieldMask = lowMask << (byteInWord * 8ull);
            const Types::U64 current = static_cast<Types::U64>(registerFile[aligned / 4ull]);
            const Types::U64 inserted = (payload & lowMask) << (byteInWord * 8ull);

            registerFile[aligned / 4ull] = static_cast<Types::U32>((current & ~fieldMask) | inserted);
        }

        payload = payload >> (bytes * 8ull);
        cursor = cursor + bytes;
        remaining = remaining - bytes;
    }
}

static Types::U64 ContextBankOffset(Types::U32 bank, Types::U64 inPage)
{
    return (KgslSmmu::CONTEXT_BANK_PAGE + static_cast<Types::U64>(bank)) * Smmu::PAGE_BYTES + inPage;
}

static Types::U32 BankWord(Types::U32 bank, Types::U64 inPage)
{
    return registerFile[ContextBankOffset(bank, inPage) / 4ull];
}

static Types::U64 BankDoubleWord(Types::U32 bank, Types::U64 inPage)
{
    const Types::U64 low = static_cast<Types::U64>(BankWord(bank, inPage));
    const Types::U64 high = static_cast<Types::U64>(BankWord(bank, inPage + 4ull));

    return low | (high << 32ull);
}

static void ResetState()
{
    std::unique_lock<std::shared_mutex> lock(stateMutex);

    for (Types::U64 index = 0; index < KgslSmmu::REGISTER_WORDS; ++index) registerFile[index] = 0;

    translationsResolved.store(0u);
    translationsFaulted.store(0u);
    translationsUnattached.store(0u);
}

Types::Status KgslSmmu::RegisterAll()
{
    if (registered) return Types::Status::Ok;

    ResetState();

    Mmio::Region region;
    region.base = SocMap::KGSL_SMMU_BASE;
    region.size = SocMap::KGSL_SMMU_SIZE;
    region.read = RegisterRead;
    region.write = RegisterWrite;
    region.context = nullptr;
    region.name = "kgsl-smmu";

    const Types::Status status = Mmio::Register(region);
    if (!Types::IsOk(status)) return status;

    registered = true;

    LOG_INFO(Log::Category::Device, "kgsl-smmu: registered at 0x%llx+0x%llx with %u context banks",
             static_cast<unsigned long long>(SocMap::KGSL_SMMU_BASE),
             static_cast<unsigned long long>(SocMap::KGSL_SMMU_SIZE), KgslSmmu::CONTEXT_BANK_COUNT);

    return Types::Status::Ok;
}

void KgslSmmu::Shutdown()
{
    ResetState();

    registered = false;
}

bool KgslSmmu::IsRegistered()
{
    return registered;
}

Types::U32 KgslSmmu::RegionCount()
{
    return registered ? KgslSmmu::REGION_COUNT : 0u;
}

const char* KgslSmmu::RegionName(Types::U32 index)
{
    if (index >= KgslSmmu::RegionCount()) return "";

    return "kgsl-smmu";
}

bool KgslSmmu::RegionExtent(Types::U32 index, Types::GuestPhys& base, Types::U64& size)
{
    if (index >= KgslSmmu::RegionCount()) return false;

    base = SocMap::KGSL_SMMU_BASE;
    size = SocMap::KGSL_SMMU_SIZE;

    return true;
}

static bool ClientPortEnabledLocked()
{
    return (registerFile[Smmu::GR0_sCR0 / 4ull] & 1u) == 0u;
}

bool KgslSmmu::ClientPortEnabled()
{
    if (!registered) return false;

    std::shared_lock<std::shared_mutex> lock(stateMutex);

    return ClientPortEnabledLocked();
}

static Types::U32 FindContextBankLocked(Types::U32 streamId)
{
    for (Types::U32 group = 0; group < Smmu::STREAM_MAP_GROUPS; ++group)
    {
        const Types::U32 smr = registerFile[(Smmu::GR0_SMR_BASE + group * 4ull) / 4ull];

        if ((smr & Smmu::SMR_VALID) == 0u) continue;

        const Types::U32 mask = (smr >> Smmu::SMR_MASK_SHIFT) & Smmu::SMR_MASK_FIELD;
        const Types::U32 identifier = smr & Smmu::SMR_ID_FIELD;

        if (((identifier ^ streamId) & ~mask & Smmu::SMR_ID_FIELD) != 0u) continue;

        const Types::U32 s2cr = registerFile[(Smmu::GR0_S2CR_BASE + group * 4ull) / 4ull];

        if (((s2cr >> Smmu::S2CR_TYPE_SHIFT) & Smmu::S2CR_TYPE_FIELD) != Smmu::S2CR_TYPE_TRANS) continue;

        const Types::U32 bank = s2cr & Smmu::S2CR_CBNDX_FIELD;

        if (bank >= KgslSmmu::CONTEXT_BANK_COUNT) continue;

        return bank;
    }

    return Smmu::INVALID_BANK;
}

Types::U32 KgslSmmu::FindContextBank(Types::U32 streamId)
{
    if (!registered) return Smmu::INVALID_BANK;

    std::shared_lock<std::shared_mutex> lock(stateMutex);

    return FindContextBankLocked(streamId);
}

static Types::U32 BankWordLocked(Types::U32 bank, Types::U64 inPage)
{
    return BankWord(bank, inPage);
}

static Types::U64 BankDoubleWordLocked(Types::U32 bank, Types::U64 inPage)
{
    return BankDoubleWord(bank, inPage);
}

Types::U64 KgslSmmu::ContextBankTtbr0(Types::U32 bank)
{
    if (!registered || bank >= KgslSmmu::CONTEXT_BANK_COUNT) return 0ull;

    std::shared_lock<std::shared_mutex> lock(stateMutex);

    return BankDoubleWordLocked(bank, Smmu::CB_TTBR0);
}

Types::U64 KgslSmmu::ContextBankTtbr1(Types::U32 bank)
{
    if (!registered || bank >= KgslSmmu::CONTEXT_BANK_COUNT) return 0ull;

    std::shared_lock<std::shared_mutex> lock(stateMutex);

    return BankDoubleWordLocked(bank, Smmu::CB_TTBR1);
}

Types::U32 KgslSmmu::ContextBankTcr(Types::U32 bank)
{
    if (!registered || bank >= KgslSmmu::CONTEXT_BANK_COUNT) return 0u;

    std::shared_lock<std::shared_mutex> lock(stateMutex);

    return BankWordLocked(bank, Smmu::CB_TCR);
}

Types::U32 KgslSmmu::ContextBankSctlr(Types::U32 bank)
{
    if (!registered || bank >= KgslSmmu::CONTEXT_BANK_COUNT) return 0u;

    std::shared_lock<std::shared_mutex> lock(stateMutex);

    return BankWordLocked(bank, Smmu::CB_SCTLR);
}

Smmu::Mapping KgslSmmu::TranslateStream(Types::U32 streamId, Types::U64 iova, Types::GuestPhys& physical)
{
    physical = 0;

    if (!registered) return Smmu::Mapping::NotAttached;

    Types::U64 ttbr = 0ull;
    Types::U32 sizeField = 0u;

    {
        std::shared_lock<std::shared_mutex> lock(stateMutex);

        if (!ClientPortEnabledLocked()) return Smmu::Mapping::NotAttached;

        const Types::U32 bank = FindContextBankLocked(streamId);

        if (bank == Smmu::INVALID_BANK || bank >= KgslSmmu::CONTEXT_BANK_COUNT)
        {
            translationsUnattached.fetch_add(1u);

            return Smmu::Mapping::NotAttached;
        }

        if ((BankWordLocked(bank, Smmu::CB_SCTLR) & Smmu::SCTLR_M) == 0u)
        {
            translationsUnattached.fetch_add(1u);

            return Smmu::Mapping::NotAttached;
        }

        const Types::U32 tcr = BankWordLocked(bank, Smmu::CB_TCR);
        const bool upper = iova >= KgslSmmu::SPLIT_TABLE_BASE;

        ttbr = upper ? BankDoubleWordLocked(bank, Smmu::CB_TTBR1) : BankDoubleWordLocked(bank, Smmu::CB_TTBR0);
        sizeField = upper ? ((tcr >> KgslSmmu::TCR_T1SZ_SHIFT) & Smmu::TCR_T0SZ_FIELD)
                          : (tcr & Smmu::TCR_T0SZ_FIELD);
    }

    if ((ttbr & KgslSmmu::TTBR_ADDRESS_MASK) == 0ull)
    {
        translationsUnattached.fetch_add(1u);

        return Smmu::Mapping::NotAttached;
    }

    const Smmu::Mapping result = Smmu::WalkTable(ttbr, sizeField, iova, physical);

    if (result == Smmu::Mapping::Translated) translationsResolved.fetch_add(1u);
    else translationsFaulted.fetch_add(1u);

    return result;
}

Smmu::Mapping KgslSmmu::TranslatePageTable(Types::U64 ttbr0, Types::U64 iova, Types::GuestPhys& physical)
{
    physical = 0;

    if (!registered) return Smmu::Mapping::NotAttached;

    if (iova >= KgslSmmu::SPLIT_TABLE_BASE)
    {
        return KgslSmmu::TranslateStream(KgslSmmu::STREAM_GFX3D_USER, iova, physical);
    }

    if ((ttbr0 & KgslSmmu::TTBR_ADDRESS_MASK) == 0ull)
    {
        translationsUnattached.fetch_add(1u);

        return Smmu::Mapping::NotAttached;
    }

    Types::U32 sizeField = KgslSmmu::DEFAULT_T0SZ;

    {
        std::shared_lock<std::shared_mutex> lock(stateMutex);

        const Types::U32 bank = FindContextBankLocked(KgslSmmu::STREAM_GFX3D_USER);

        if (bank != Smmu::INVALID_BANK)
        {
            const Types::U32 programmed = BankWordLocked(bank, Smmu::CB_TCR) & Smmu::TCR_T0SZ_FIELD;

            if (programmed != 0u) sizeField = programmed;
        }
    }

    const Smmu::Mapping result = Smmu::WalkTable(ttbr0, sizeField, iova, physical);

    if (result == Smmu::Mapping::Translated) translationsResolved.fetch_add(1u);
    else translationsFaulted.fetch_add(1u);

    return result;
}

Types::U64 KgslSmmu::TranslationsResolved()
{
    return translationsResolved.load();
}

Types::U64 KgslSmmu::TranslationsFaulted()
{
    return translationsFaulted.load();
}

Types::U64 KgslSmmu::TranslationsUnattached()
{
    return translationsUnattached.load();
}

void KgslSmmu::SaveState(KgslSmmu::SavedState& saved)
{
    saved.translationsResolved = translationsResolved.load();
    saved.translationsFaulted = translationsFaulted.load();
    saved.translationsUnattached = translationsUnattached.load();

    std::shared_lock<std::shared_mutex> lock(stateMutex);

    for (Types::U64 index = 0; index < KgslSmmu::REGISTER_WORDS; ++index) saved.registerFile[index] = registerFile[index];
}

bool KgslSmmu::RestoreState(const KgslSmmu::SavedState& saved)
{
    std::unique_lock<std::shared_mutex> lock(stateMutex);

    translationsResolved.store(saved.translationsResolved);
    translationsFaulted.store(saved.translationsFaulted);
    translationsUnattached.store(saved.translationsUnattached);

    for (Types::U64 index = 0; index < KgslSmmu::REGISTER_WORDS; ++index) registerFile[index] = saved.registerFile[index];

    return true;
}
