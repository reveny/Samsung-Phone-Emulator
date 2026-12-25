#include "Psci.hpp"

#include "Gic.hpp"
#include "Log.hpp"
#include "Machine.hpp"

#include <atomic>

static constexpr Types::U64 TRNG_UUID_WORD_0 = 0x0D21E000ULL;
static constexpr Types::U64 TRNG_UUID_WORD_1 = 0x438411EBULL;
static constexpr Types::U64 TRNG_UUID_WORD_2 = 0x80705244ULL;
static constexpr Types::U64 TRNG_UUID_WORD_3 = 0x554E5A4CULL;

static constexpr Types::U64 RANDOM_SEED = 0x9E3779B97F4A7C15ULL;
static constexpr Types::U64 RANDOM_MULTIPLIER = 0x2545F4914F6CDD1DULL;

static constexpr Types::U32 TRNG_WORDS = 3;
static constexpr Types::U32 BITS_PER_WORD = 64;

static std::atomic<Types::U64> gRandomState{RANDOM_SEED};
static std::atomic<Types::U64> gCallCount{0};
static std::atomic<Types::U64> gLastFunctionId{0};
static std::atomic<bool> gResetRequested{false};

static Types::U64 NextRandom()
{
    Types::U64 current = gRandomState.load(std::memory_order_relaxed);

    while (true)
    {
        Types::U64 value = current != 0 ? current : RANDOM_SEED;

        value ^= value >> 12;
        value ^= value << 25;
        value ^= value >> 27;

        if (gRandomState.compare_exchange_weak(current, value, std::memory_order_relaxed))
        {
            return value * RANDOM_MULTIPLIER;
        }
    }
}

static Types::U64 SignExtendResult(Types::I32 value)
{
    return static_cast<Types::U64>(static_cast<Types::I64>(value));
}

static void SetResult(CpuState::Core& core, Types::I32 value)
{
    core.x[0] = SignExtendResult(value);
}

static void SetResultWide(CpuState::Core& core, Types::U64 x0, Types::U64 x1, Types::U64 x2, Types::U64 x3)
{
    core.x[0] = x0;
    core.x[1] = x1;
    core.x[2] = x2;
    core.x[3] = x3;
}

static bool IsTrngFunction(Types::U64 functionId)
{
    if (functionId == Psci::FN_TRNG_VERSION) return true;
    if (functionId == Psci::FN_TRNG_FEATURES) return true;
    if (functionId == Psci::FN_TRNG_GET_UUID) return true;
    if (functionId == Psci::FN_TRNG_RND_32) return true;
    if (functionId == Psci::FN_TRNG_RND_64) return true;

    return false;
}

static bool ServiceTrng(CpuState::Core& core, Types::U64 functionId, Types::U64 argument1)
{
    if (functionId == Psci::FN_TRNG_VERSION)
    {
        SetResult(core, static_cast<Types::I32>(Psci::TRNG_VERSION_1_0));
        return true;
    }

    if (functionId == Psci::FN_TRNG_FEATURES)
    {
        SetResult(core, IsTrngFunction(argument1) ? Psci::RET_SUCCESS : Psci::RET_NOT_SUPPORTED);
        return true;
    }

    if (functionId == Psci::FN_TRNG_GET_UUID)
    {
        SetResultWide(core, TRNG_UUID_WORD_0, TRNG_UUID_WORD_1, TRNG_UUID_WORD_2, TRNG_UUID_WORD_3);
        return true;
    }

    if (functionId != Psci::FN_TRNG_RND_32 && functionId != Psci::FN_TRNG_RND_64) return false;

    const bool is32 = (functionId == Psci::FN_TRNG_RND_32);
    const Types::U64 bitsPerWord = is32 ? 32u : BITS_PER_WORD;
    const Types::U64 maxBits = TRNG_WORDS * bitsPerWord;
    const Types::U64 bitCount = is32 ? (argument1 & 0xFFFFFFFFULL) : argument1;

    if (bitCount == 0 || bitCount > maxBits)
    {
        SetResult(core, Psci::RET_INVALID_PARAMETERS);
        return true;
    }

    Types::U64 bits[TRNG_WORDS];

    for (Types::U32 index = 0; index < TRNG_WORDS; ++index)
    {
        bits[index] = is32 ? (NextRandom() & 0xFFFFFFFFULL) : NextRandom();
    }

    if (bitCount < maxBits)
    {
        const Types::U32 partial = static_cast<Types::U32>(bitCount % bitsPerWord);
        const Types::U32 whole = static_cast<Types::U32>(bitCount / bitsPerWord);

        for (Types::U32 index = whole + (partial != 0 ? 1u : 0u); index < TRNG_WORDS; ++index)
        {
            bits[index] = 0;
        }

        if (partial != 0) bits[whole] &= (Types::U64(1) << partial) - 1;
    }

    SetResultWide(core, static_cast<Types::U64>(Psci::RET_SUCCESS), bits[2], bits[1], bits[0]);

    return true;
}

static void ServiceCpuOn(CpuState::Core& core, Types::U64 mpidr, Types::U64 entryPoint, Types::U64 contextId)
{
    const Types::U32 target = Psci::CoreIndexOfMpidr(mpidr);

    if (target == Psci::NO_CORE)
    {
        LOG_WARN(Log::Category::Smc, "psci: CPU_ON for mpidr 0x%llx matches no core", static_cast<unsigned long long>(mpidr));
        SetResult(core, Psci::RET_INVALID_PARAMETERS);
        return;
    }

    if (target == core.coreIndex || Machine::CorePowered(target))
    {
        SetResult(core, Psci::RET_ALREADY_ON);
        return;
    }

    const Types::Status status = Machine::PowerOnCore(target, entryPoint, contextId);

    if (Types::IsOk(status))
    {
        LOG_INFO(Log::Category::Smc, "psci: CPU_ON started core %u at 0x%llx context 0x%llx", target,
                 static_cast<unsigned long long>(entryPoint), static_cast<unsigned long long>(contextId));
        SetResult(core, Psci::RET_SUCCESS);
        return;
    }

    if (status == Types::Status::InvalidArgument)
    {
        SetResult(core, Psci::RET_INVALID_PARAMETERS);
        return;
    }

    SetResult(core, Psci::RET_INTERNAL_FAILURE);
}

static void ServiceAffinityInfo(CpuState::Core& core, Types::U64 mpidr, Types::U64 affinityLevel)
{
    if (affinityLevel != 0)
    {
        SetResult(core, Psci::AFFINITY_ON);
        return;
    }

    const Types::U32 target = Psci::CoreIndexOfMpidr(mpidr);

    if (target == Psci::NO_CORE)
    {
        SetResult(core, Psci::RET_INVALID_PARAMETERS);
        return;
    }

    SetResult(core, Machine::CorePowered(target) ? Psci::AFFINITY_ON : Psci::AFFINITY_OFF);
}

static void ServiceStop(CpuState::Core& core, const char* name)
{
    LOG_INFO(Log::Category::Smc, "psci: %s from core %u", name, core.coreIndex);

    Machine::PowerOffCore(core.coreIndex);

    SetResult(core, Psci::RET_SUCCESS);

    core.exitRequest |= Types::EXIT_HALT;
}

Types::Status Psci::Initialise()
{
    gRandomState.store(RANDOM_SEED, std::memory_order_relaxed);
    gCallCount.store(0, std::memory_order_relaxed);
    gLastFunctionId.store(0, std::memory_order_relaxed);
    gResetRequested.store(false, std::memory_order_relaxed);

    return Types::Status::Ok;
}

void Psci::Shutdown()
{
    gRandomState.store(RANDOM_SEED, std::memory_order_relaxed);
    gCallCount.store(0, std::memory_order_relaxed);
    gLastFunctionId.store(0, std::memory_order_relaxed);
    gResetRequested.store(false, std::memory_order_relaxed);
}

bool Psci::Owns(Types::U64 functionId)
{
    if ((functionId >> 32) != 0) return false;
    if ((functionId & Psci::CALL_TYPE_BIT) == 0) return false;

    const Types::U64 owner = (functionId >> Psci::OWNER_SHIFT) & Psci::OWNER_MASK;

    return owner == Psci::OWNER_ARCHITECTURE || owner == Psci::OWNER_STANDARD_SECURE;
}

bool Psci::Implements(Types::U64 functionId)
{
    switch (functionId)
    {
        case Psci::FN_SMCCC_VERSION:
        case Psci::FN_PSCI_VERSION:
        case Psci::FN_CPU_SUSPEND_32:
        case Psci::FN_CPU_SUSPEND_64:
        case Psci::FN_CPU_OFF:
        case Psci::FN_CPU_ON_32:
        case Psci::FN_CPU_ON_64:
        case Psci::FN_AFFINITY_INFO_32:
        case Psci::FN_AFFINITY_INFO_64:
        case Psci::FN_MIGRATE_INFO_TYPE:
        case Psci::FN_SYSTEM_OFF:
        case Psci::FN_SYSTEM_RESET:
        case Psci::FN_PSCI_FEATURES:
        case Psci::FN_TRNG_VERSION:
        case Psci::FN_TRNG_FEATURES:
        case Psci::FN_TRNG_GET_UUID:
        case Psci::FN_TRNG_RND_32:
        case Psci::FN_TRNG_RND_64:
            return true;
        default:
            return false;
    }
}

Types::U32 Psci::CoreIndexOfMpidr(Types::U64 mpidr)
{
    const Types::U64 wanted = mpidr & Psci::MPIDR_AFFINITY_MASK;
    const Types::U32 count = Machine::CoreCount();

    for (Types::U32 index = 0; index < count; ++index)
    {
        if ((Gic::CoreMpidr(index) & Psci::MPIDR_AFFINITY_MASK) == wanted) return index;
    }

    return Psci::NO_CORE;
}

bool Psci::Service(CpuState::Core& core)
{
    const Types::U64 functionId = core.x[0];

    if (!Psci::Owns(functionId)) return false;

    const Types::U64 argument1 = core.x[1];
    const Types::U64 argument2 = core.x[2];
    const Types::U64 argument3 = core.x[3];

    gCallCount.fetch_add(1, std::memory_order_relaxed);
    gLastFunctionId.store(functionId, std::memory_order_relaxed);

    LOG_DEBUG(Log::Category::Smc, "psci: core %u call 0x%08llx args 0x%llx 0x%llx 0x%llx", core.coreIndex,
              static_cast<unsigned long long>(functionId), static_cast<unsigned long long>(argument1),
              static_cast<unsigned long long>(argument2), static_cast<unsigned long long>(argument3));

    if (IsTrngFunction(functionId)) return ServiceTrng(core, functionId, argument1);

    switch (functionId)
    {
        case Psci::FN_SMCCC_VERSION:
            SetResult(core, static_cast<Types::I32>(Psci::SMCCC_VERSION_1_1));
            return true;

        case Psci::FN_PSCI_VERSION:
            SetResult(core, static_cast<Types::I32>(Psci::VERSION_1_1));
            return true;

        case Psci::FN_MIGRATE_INFO_TYPE:
            SetResult(core, Psci::MIGRATE_TYPE_MP);
            return true;

        case Psci::FN_PSCI_FEATURES:
            SetResult(core, Psci::Implements(argument1) ? Psci::RET_SUCCESS : Psci::RET_NOT_SUPPORTED);
            return true;

        case Psci::FN_AFFINITY_INFO_32:
        case Psci::FN_AFFINITY_INFO_64:
            ServiceAffinityInfo(core, argument1, argument2);
            return true;

        case Psci::FN_CPU_ON_32:
        case Psci::FN_CPU_ON_64:
            ServiceCpuOn(core, argument1, argument2, argument3);
            return true;

        case Psci::FN_CPU_OFF:
            ServiceStop(core, "CPU_OFF");
            return true;

        case Psci::FN_SYSTEM_OFF:
            ServiceStop(core, "SYSTEM_OFF");
            return true;

        case Psci::FN_SYSTEM_RESET:
            gResetRequested.store(true);
            ServiceStop(core, "SYSTEM_RESET");
            return true;

        case Psci::FN_CPU_SUSPEND_32:
        case Psci::FN_CPU_SUSPEND_64:
            if ((argument1 & ~Types::U64(Psci::EXT_POWER_STATE_VALID)) != 0)
            {
                SetResult(core, Psci::RET_INVALID_PARAMETERS);
                return true;
            }

            SetResult(core, Psci::RET_SUCCESS);
            core.exitRequest |= Types::EXIT_WFI;
            return true;

        default:
            LOG_DEBUG(Log::Category::Smc, "psci: core %u unsupported function 0x%08llx", core.coreIndex,
                      static_cast<unsigned long long>(functionId));
            SetResult(core, Psci::RET_NOT_SUPPORTED);
            return true;
    }
}

Types::U64 Psci::CallCount()
{
    return gCallCount.load(std::memory_order_relaxed);
}

Types::U64 Psci::LastFunctionId()
{
    return gLastFunctionId.load(std::memory_order_relaxed);
}

bool Psci::ResetRequested()
{
    return gResetRequested.load();
}

void Psci::ClearResetRequest()
{
    gResetRequested.store(false);
}

void Psci::SaveState(Psci::SavedState& state)
{
    state.randomState = gRandomState.load(std::memory_order_relaxed);
    state.callCount = gCallCount.load(std::memory_order_relaxed);
    state.lastFunctionId = gLastFunctionId.load(std::memory_order_relaxed);
}

void Psci::RestoreState(const Psci::SavedState& state)
{
    gRandomState.store(state.randomState != 0 ? state.randomState : RANDOM_SEED, std::memory_order_relaxed);
    gCallCount.store(state.callCount, std::memory_order_relaxed);
    gLastFunctionId.store(state.lastFunctionId, std::memory_order_relaxed);
}
