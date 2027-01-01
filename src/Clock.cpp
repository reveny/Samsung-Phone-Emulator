#include "Clock.hpp"

#include <atomic>
#include <ctime>
#include <mutex>

namespace
{
    constexpr Types::U64 NANOS_PER_SECOND = 1000000000;
    constexpr Types::U64 COUNTER_NUMERATOR = 12;
    constexpr Types::U64 COUNTER_DENOMINATOR = 625;
    constexpr Types::U64 DEFAULT_VIRTUAL_CPU_HZ = 3000000000;
    constexpr Types::U64 U64_MAX_VALUE = ~Types::U64(0);
    constexpr Types::U32 SKIP_ROUNDING_ATTEMPTS = 8;

    struct StateSnapshot
    {
        Clock::Mode mode;
        Types::U64 nanosNumerator;
        Types::U64 nanosDenominator;
        Types::U64 counterNumerator;
        Types::U64 counterDenominator;
        Types::U64 hostOriginNanos;
        bool initialised;
    };

    std::atomic<Types::U64> gInstructionsRetired{0};
    std::atomic<Types::U64> gSkippedNanos{0};
    std::atomic<Types::U64> gStateSequence{0};
    std::atomic<Clock::Mode> gMode{Clock::Mode::InstructionDriven};
    std::atomic<Types::U64> gNanosNumerator{1};
    std::atomic<Types::U64> gNanosDenominator{3};
    std::atomic<Types::U64> gCounterNumerator{4};
    std::atomic<Types::U64> gCounterDenominator{625};
    std::atomic<Types::U64> gHostOriginNanos{0};
    std::atomic<bool> gInitialised{false};
    std::atomic<Clock::CounterSource> gCounterSource{nullptr};
    std::atomic<Types::U64> gCorePosition[Types::NUM_CORES];
    std::atomic<Types::U64> gConcurrentFloor{0};
    std::atomic<Types::U32> gActiveCore{0};
    std::mutex gStateMutex;

    Types::U64 ElapsedRetired()
    {
        const Types::U64 active = gInstructionsRetired.load(std::memory_order_relaxed);
        const Types::U64 floor = gConcurrentFloor.load(std::memory_order_relaxed);

        return active > floor ? active : floor;
    }

    Types::U64 HighestOtherPosition(Types::U32 exclude)
    {
        Types::U64 highest = 0;

        for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
        {
            if (index == exclude) continue;

            const Types::U64 position = gCorePosition[index].load(std::memory_order_relaxed);

            if (position > highest) highest = position;
        }

        return highest;
    }

    void ResetCorePositions(Types::U64 position)
    {
        for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
        {
            gCorePosition[index].store(position, std::memory_order_relaxed);
        }

        gConcurrentFloor.store(0, std::memory_order_relaxed);
        gActiveCore.store(0, std::memory_order_relaxed);
    }

    void PublishState(const StateSnapshot& state)
    {
        std::lock_guard<std::mutex> guard(gStateMutex);
        Types::U64 sequence = gStateSequence.load(std::memory_order_relaxed);
        gStateSequence.store(sequence + 1, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_release);

        gMode.store(state.mode, std::memory_order_relaxed);
        gNanosNumerator.store(state.nanosNumerator, std::memory_order_relaxed);
        gNanosDenominator.store(state.nanosDenominator, std::memory_order_relaxed);
        gCounterNumerator.store(state.counterNumerator, std::memory_order_relaxed);
        gCounterDenominator.store(state.counterDenominator, std::memory_order_relaxed);
        gHostOriginNanos.store(state.hostOriginNanos, std::memory_order_relaxed);
        gInitialised.store(state.initialised, std::memory_order_relaxed);

        gStateSequence.store(sequence + 2, std::memory_order_release);
    }

    StateSnapshot LoadState()
    {
        while (true)
        {
            Types::U64 before = gStateSequence.load(std::memory_order_acquire);
            if ((before & 1) != 0) continue;

            StateSnapshot state;
            state.mode = gMode.load(std::memory_order_relaxed);
            state.nanosNumerator = gNanosNumerator.load(std::memory_order_relaxed);
            state.nanosDenominator = gNanosDenominator.load(std::memory_order_relaxed);
            state.counterNumerator = gCounterNumerator.load(std::memory_order_relaxed);
            state.counterDenominator = gCounterDenominator.load(std::memory_order_relaxed);
            state.hostOriginNanos = gHostOriginNanos.load(std::memory_order_relaxed);
            state.initialised = gInitialised.load(std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_acquire);

            if (gStateSequence.load(std::memory_order_relaxed) == before) return state;
        }
    }

    Types::U64 GreatestCommonDivisor(Types::U64 first, Types::U64 second)
    {
        while (second != 0)
        {
            Types::U64 remainder = first % second;
            first = second;
            second = remainder;
        }

        return first;
    }

    bool MultiplyChecked(Types::U64 first, Types::U64 second, Types::U64& product)
    {
        if (first == 0 || second == 0)
        {
            product = 0;
            return true;
        }

        if (first > U64_MAX_VALUE / second) return false;

        product = first * second;
        return true;
    }

    bool RaiseRetiredTo(Types::U64 target)
    {
        Types::U64 seen = gInstructionsRetired.load(std::memory_order_relaxed);

        while (seen < target)
        {
            if (gInstructionsRetired.compare_exchange_weak(seen, target, std::memory_order_relaxed)) return true;
        }

        return false;
    }

    Types::U64 ScaleRational(Types::U64 value, Types::U64 numerator, Types::U64 denominator)
    {
        if (denominator == 0) return 0;
        if (value == 0) return 0;
        if (numerator == 1) return value / denominator;
        if (value <= U64_MAX_VALUE / numerator) return (value * numerator) / denominator;

        unsigned __int128 wide = static_cast<unsigned __int128>(value) * numerator;
        unsigned __int128 scaled = wide / denominator;
        if (scaled > static_cast<unsigned __int128>(U64_MAX_VALUE)) return U64_MAX_VALUE;

        return static_cast<Types::U64>(scaled);
    }
}

Clock::Config Clock::DefaultConfig()
{
    Clock::Config config;
    config.mode = Clock::Mode::InstructionDriven;
    config.virtualCpuHz = DEFAULT_VIRTUAL_CPU_HZ;
    config.ipcNumerator = 1;
    config.ipcDenominator = 1;
    return config;
}

Types::Status Clock::Initialise(const Clock::Config& config)
{
    if (config.virtualCpuHz == 0) return Types::Status::InvalidArgument;
    if (config.ipcNumerator == 0) return Types::Status::InvalidArgument;
    if (config.ipcDenominator == 0) return Types::Status::InvalidArgument;

    Types::U64 numerator = 0;
    Types::U64 denominator = 0;
    if (!MultiplyChecked(static_cast<Types::U64>(config.ipcDenominator), NANOS_PER_SECOND, numerator)) return Types::Status::InvalidArgument;
    if (!MultiplyChecked(static_cast<Types::U64>(config.ipcNumerator), config.virtualCpuHz, denominator)) return Types::Status::InvalidArgument;

    Types::U64 divisor = GreatestCommonDivisor(numerator, denominator);

    Clock::Shutdown();

    StateSnapshot state;
    state.mode = config.mode;
    state.nanosNumerator = numerator / divisor;
    state.nanosDenominator = denominator / divisor;
    state.counterNumerator = 0;
    state.counterDenominator = 0;
    state.hostOriginNanos = Clock::HostNanos();
    state.initialised = true;

    Types::U64 counterNumerator = 0;
    Types::U64 counterDenominator = 0;
    bool combined = MultiplyChecked(state.nanosNumerator, COUNTER_NUMERATOR, counterNumerator);
    combined = combined && MultiplyChecked(state.nanosDenominator, COUNTER_DENOMINATOR, counterDenominator);

    if (combined)
    {
        Types::U64 counterDivisor = GreatestCommonDivisor(counterNumerator, counterDenominator);
        state.counterNumerator = counterNumerator / counterDivisor;
        state.counterDenominator = counterDenominator / counterDivisor;
    }

    PublishState(state);

    return Types::Status::Ok;
}

void Clock::Shutdown()
{
    gInstructionsRetired.store(0, std::memory_order_relaxed);
    gSkippedNanos.store(0, std::memory_order_relaxed);
    ResetCorePositions(0);

    StateSnapshot state;
    state.mode = Clock::Mode::InstructionDriven;
    state.nanosNumerator = 1;
    state.nanosDenominator = 3;
    state.counterNumerator = 4;
    state.counterDenominator = 625;
    state.hostOriginNanos = 0;
    state.initialised = false;
    PublishState(state);
}

Types::U64 Clock::GuestNanos()
{
    StateSnapshot state = LoadState();
    if (!state.initialised) return 0;

    if (state.mode == Clock::Mode::WallClock)
    {
        Types::U64 now = Clock::HostNanos();
        if (now <= state.hostOriginNanos) return 0;
        return now - state.hostOriginNanos;
    }

    return ScaleRational(ElapsedRetired(), state.nanosNumerator, state.nanosDenominator);
}

void Clock::SetCounterSource(Clock::CounterSource source)
{
    gCounterSource.store(source, std::memory_order_release);
}

Types::U64 Clock::CounterValue()
{
    const Clock::CounterSource source = gCounterSource.load(std::memory_order_acquire);
    if (source) return source();

    StateSnapshot state = LoadState();
    if (!state.initialised) return 0;
    if (state.mode == Clock::Mode::WallClock) return ScaleRational(Clock::GuestNanos(), COUNTER_NUMERATOR, COUNTER_DENOMINATOR);

    if (state.counterDenominator == 0) return ScaleRational(Clock::GuestNanos(), COUNTER_NUMERATOR, COUNTER_DENOMINATOR);

    return ScaleRational(ElapsedRetired(), state.counterNumerator, state.counterDenominator);
}

void Clock::AdvanceInstructions(Types::U64 retired)
{
    if (retired == 0) return;
    gInstructionsRetired.fetch_add(retired, std::memory_order_relaxed);
}

Types::U64 Clock::SkipTo(Types::U64 targetNanos)
{
    StateSnapshot state = LoadState();
    if (!state.initialised) return 0;
    if (state.mode == Clock::Mode::WallClock) return 0;
    if (state.nanosNumerator == 0) return 0;

    const Types::U64 current = Clock::GuestNanos();
    if (targetNanos <= current) return 0;
    if (targetNanos - current > Clock::MAX_SKIP_NANOS) return 0;

    Types::U64 required = ScaleRational(targetNanos, state.nanosDenominator, state.nanosNumerator);

    if (!RaiseRetiredTo(required)) return 0;

    Types::U64 reached = Clock::GuestNanos();

    for (Types::U32 attempt = 0; attempt < SKIP_ROUNDING_ATTEMPTS && reached < targetNanos; ++attempt)
    {
        if (required == U64_MAX_VALUE) break;
        required = required + 1;
        RaiseRetiredTo(required);
        reached = Clock::GuestNanos();
    }

    if (reached <= current) return 0;

    const Types::U64 skipped = reached - current;
    gSkippedNanos.fetch_add(skipped, std::memory_order_relaxed);

    return skipped;
}

Types::U64 Clock::SkippedNanos()
{
    return gSkippedNanos.load(std::memory_order_relaxed);
}

Types::U64* Clock::RetiredCounterStorage()
{
    return reinterpret_cast<Types::U64*>(&gInstructionsRetired);
}

void Clock::SelectCore(Types::U32 coreIndex)
{
    if (coreIndex >= Types::NUM_CORES) return;

    const Types::U32 active = gActiveCore.load(std::memory_order_relaxed);

    gCorePosition[active].store(gInstructionsRetired.load(std::memory_order_relaxed), std::memory_order_relaxed);

    if (coreIndex == active)
    {
        gConcurrentFloor.store(HighestOtherPosition(active), std::memory_order_relaxed);
        return;
    }

    const Types::U64 elapsed = ElapsedRetired();

    gConcurrentFloor.store(elapsed, std::memory_order_relaxed);
    gInstructionsRetired.store(gCorePosition[coreIndex].load(std::memory_order_relaxed), std::memory_order_relaxed);
    gActiveCore.store(coreIndex, std::memory_order_relaxed);
    gConcurrentFloor.store(HighestOtherPosition(coreIndex), std::memory_order_relaxed);
}

void Clock::ParkCore(Types::U32 coreIndex)
{
    if (coreIndex >= Types::NUM_CORES) return;

    const Types::U64 elapsed = ElapsedRetired();
    const Types::U32 active = gActiveCore.load(std::memory_order_relaxed);

    if (coreIndex == active)
    {
        if (gInstructionsRetired.load(std::memory_order_relaxed) < elapsed)
        {
            gInstructionsRetired.store(elapsed, std::memory_order_relaxed);
        }

        gCorePosition[coreIndex].store(gInstructionsRetired.load(std::memory_order_relaxed), std::memory_order_relaxed);
        return;
    }

    if (gCorePosition[coreIndex].load(std::memory_order_relaxed) < elapsed)
    {
        gCorePosition[coreIndex].store(elapsed, std::memory_order_relaxed);
        gConcurrentFloor.store(HighestOtherPosition(active), std::memory_order_relaxed);
    }
}

Types::U32 Clock::ActiveCore()
{
    return gActiveCore.load(std::memory_order_relaxed);
}

Types::U64 Clock::CorePosition(Types::U32 coreIndex)
{
    if (coreIndex >= Types::NUM_CORES) return 0;

    if (coreIndex == gActiveCore.load(std::memory_order_relaxed)) return gInstructionsRetired.load(std::memory_order_relaxed);

    return gCorePosition[coreIndex].load(std::memory_order_relaxed);
}

Types::U64 Clock::ElapsedInstructions()
{
    return ElapsedRetired();
}

Types::U64 Clock::HostNanos()
{
    struct timespec now = {};
    clock_gettime(CLOCK_MONOTONIC_RAW, &now);
    return static_cast<Types::U64>(now.tv_sec) * 1000000000ull + now.tv_nsec;
}

Types::U32 Clock::AchievedRatioPerMille()
{
    StateSnapshot state = LoadState();
    if (!state.initialised) return 0;

    Types::U64 guestElapsed = Clock::GuestNanos();
    Types::U64 hostNow = Clock::HostNanos();
    if (hostNow <= state.hostOriginNanos) return 0;

    Types::U64 hostElapsed = hostNow - state.hostOriginNanos;
    Types::U64 ratio = ScaleRational(guestElapsed, 1000, hostElapsed);
    if (ratio > 0xFFFFFFFFull) return ~Types::U32(0);

    return static_cast<Types::U32>(ratio);
}

Clock::Mode Clock::CurrentMode()
{
    return gMode.load(std::memory_order_relaxed);
}

bool Clock::SaveState(Clock::SavedState& state)
{
    const StateSnapshot current = LoadState();

    state = {};

    if (!current.initialised) return false;

    state.mode = static_cast<Types::U32>(current.mode);

    if (current.mode != Clock::Mode::InstructionDriven) return true;

    state.instructionsRetired = ElapsedRetired();
    state.skippedNanos = gSkippedNanos.load(std::memory_order_relaxed);
    state.nanosNumerator = current.nanosNumerator;
    state.nanosDenominator = current.nanosDenominator;
    state.counterNumerator = current.counterNumerator;
    state.counterDenominator = current.counterDenominator;
    state.mode = static_cast<Types::U32>(current.mode);
    state.reserved = 0;

    return true;
}

bool Clock::RestoreState(const Clock::SavedState& state)
{
    const StateSnapshot current = LoadState();

    if (!current.initialised) return false;
    if (state.mode != static_cast<Types::U32>(current.mode)) return false;
    if (current.mode != Clock::Mode::InstructionDriven) return true;
    if (state.nanosNumerator != current.nanosNumerator) return false;
    if (state.nanosDenominator != current.nanosDenominator) return false;
    if (state.counterNumerator != current.counterNumerator) return false;
    if (state.counterDenominator != current.counterDenominator) return false;

    ResetCorePositions(state.instructionsRetired);
    gInstructionsRetired.store(state.instructionsRetired, std::memory_order_relaxed);
    gSkippedNanos.store(state.skippedNanos, std::memory_order_relaxed);

    return true;
}
