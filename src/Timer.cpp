#include "Timer.hpp"

#include <atomic>

static constexpr Types::U64 NANOS_PER_SECOND = 1000000000;
static constexpr Types::U32 TIMER_COUNT = static_cast<Types::U32>(Timer::Id::Count);

enum class RegisterKind : Types::U8
{
    Frequency,
    PhysicalCount,
    VirtualCount,
    KernelControl,
    HypervisorControl,
    VirtualOffset,
    Control,
    Compare,
    TimerValue
};

struct RegisterDescriptor
{
    SysReg::Encoding encoding;
    RegisterKind kind;
    Timer::Id id;
    const char* name;
};

static const RegisterDescriptor REGISTER_DESCRIPTORS[] = {
    {{3, 3, 14, 0, 0}, RegisterKind::Frequency, Timer::Id::Physical, "CNTFRQ_EL0"},
    {{3, 3, 14, 0, 1}, RegisterKind::PhysicalCount, Timer::Id::Physical, "CNTPCT_EL0"},
    {{3, 3, 14, 0, 2}, RegisterKind::VirtualCount, Timer::Id::Virtual, "CNTVCT_EL0"},
    {{3, 0, 14, 1, 0}, RegisterKind::KernelControl, Timer::Id::Physical, "CNTKCTL_EL1"},
    {{3, 3, 14, 2, 0}, RegisterKind::TimerValue, Timer::Id::Physical, "CNTP_TVAL_EL0"},
    {{3, 3, 14, 2, 1}, RegisterKind::Control, Timer::Id::Physical, "CNTP_CTL_EL0"},
    {{3, 3, 14, 2, 2}, RegisterKind::Compare, Timer::Id::Physical, "CNTP_CVAL_EL0"},
    {{3, 3, 14, 3, 0}, RegisterKind::TimerValue, Timer::Id::Virtual, "CNTV_TVAL_EL0"},
    {{3, 3, 14, 3, 1}, RegisterKind::Control, Timer::Id::Virtual, "CNTV_CTL_EL0"},
    {{3, 3, 14, 3, 2}, RegisterKind::Compare, Timer::Id::Virtual, "CNTV_CVAL_EL0"},
    {{3, 4, 14, 0, 3}, RegisterKind::VirtualOffset, Timer::Id::Virtual, "CNTVOFF_EL2"},
    {{3, 4, 14, 1, 0}, RegisterKind::HypervisorControl, Timer::Id::HypPhysical, "CNTHCTL_EL2"},
    {{3, 4, 14, 2, 0}, RegisterKind::TimerValue, Timer::Id::HypPhysical, "CNTHP_TVAL_EL2"},
    {{3, 4, 14, 2, 1}, RegisterKind::Control, Timer::Id::HypPhysical, "CNTHP_CTL_EL2"},
    {{3, 4, 14, 2, 2}, RegisterKind::Compare, Timer::Id::HypPhysical, "CNTHP_CVAL_EL2"},
    {{3, 7, 14, 2, 0}, RegisterKind::TimerValue, Timer::Id::SecurePhysical, "CNTPS_TVAL_EL1"},
    {{3, 7, 14, 2, 1}, RegisterKind::Control, Timer::Id::SecurePhysical, "CNTPS_CTL_EL1"},
    {{3, 7, 14, 2, 2}, RegisterKind::Compare, Timer::Id::SecurePhysical, "CNTPS_CVAL_EL1"},
    {{3, 4, 14, 3, 0}, RegisterKind::TimerValue, Timer::Id::HypVirtual, "CNTHV_TVAL_EL2"},
    {{3, 4, 14, 3, 1}, RegisterKind::Control, Timer::Id::HypVirtual, "CNTHV_CTL_EL2"},
    {{3, 4, 14, 3, 2}, RegisterKind::Compare, Timer::Id::HypVirtual, "CNTHV_CVAL_EL2"}
};

static constexpr Types::U32 DESCRIPTOR_COUNT = Types::U32(sizeof(REGISTER_DESCRIPTORS) / sizeof(REGISTER_DESCRIPTORS[0]));

struct TimerChannel
{
    std::atomic<Types::U64> ctl;
    std::atomic<Types::U64> cval;
    std::atomic<Irq::Line> line;
    std::atomic<bool> output;
};

struct CoreTimers
{
    TimerChannel channels[TIMER_COUNT];
    std::atomic<Types::U64> cntkctl;
    std::atomic<Types::U64> cnthctl;
    std::atomic<Types::U64> cntvoff;
};

static CoreTimers coreTimers[Types::NUM_CORES];
static std::atomic<bool> timerInitialised{false};
static std::atomic<Types::U32> reportedFrequency{static_cast<Types::U32>(Timer::CNTFRQ_HZ)};

static const char* ChannelName(Timer::Id id)
{
    if (id == Timer::Id::Physical) return "cntp";
    if (id == Timer::Id::Virtual) return "cntv";
    if (id == Timer::Id::SecurePhysical) return "cntps";
    if (id == Timer::Id::HypVirtual) return "cnthv";

    return "cnthp";
}

static Types::U32 PpiOf(Timer::Id id)
{
    if (id == Timer::Id::Physical) return Timer::PHYSICAL_PPI;
    if (id == Timer::Id::Virtual) return Timer::VIRTUAL_PPI;
    if (id == Timer::Id::SecurePhysical) return Timer::SECURE_PHYSICAL_PPI;
    if (id == Timer::Id::HypVirtual) return Timer::HYP_VIRTUAL_PPI;

    return Timer::HYP_PHYSICAL_PPI;
}

static bool IsValidCore(Types::U32 coreIndex)
{
    return coreIndex < Types::NUM_CORES;
}

static bool IsValidChannel(Types::U32 coreIndex, Timer::Id id)
{
    if (!IsValidCore(coreIndex)) return false;

    return static_cast<Types::U32>(id) < TIMER_COUNT;
}

static TimerChannel& ChannelOf(Types::U32 coreIndex, Timer::Id id)
{
    return coreTimers[coreIndex].channels[static_cast<Types::U32>(id)];
}

static Types::U64 OffsetOf(Types::U32 coreIndex)
{
    return coreTimers[coreIndex].cntvoff.load(std::memory_order_relaxed);
}

static Types::U64 CountOf(Types::U32 coreIndex, Timer::Id id)
{
    if (id == Timer::Id::Virtual || id == Timer::Id::HypVirtual) return Clock::CounterValue() - OffsetOf(coreIndex);

    return Clock::CounterValue();
}

static bool ChannelPending(Types::U32 coreIndex, Timer::Id id)
{
    const TimerChannel& channel = ChannelOf(coreIndex, id);
    if ((channel.ctl.load(std::memory_order_acquire) & Timer::CTL_ENABLE) == 0) return false;

    return CountOf(coreIndex, id) >= channel.cval.load(std::memory_order_acquire);
}

static const RegisterDescriptor* FindDescriptor(Types::U32 packedEncoding)
{
    for (Types::U32 index = 0; index < DESCRIPTOR_COUNT; ++index)
    {
        const RegisterDescriptor& descriptor = REGISTER_DESCRIPTORS[index];
        if (SysReg::PackEncoding(descriptor.encoding) == packedEncoding) return &descriptor;
    }

    return nullptr;
}

Types::Status Timer::Initialise()
{
    reportedFrequency.store(static_cast<Types::U32>(Timer::CNTFRQ_HZ), std::memory_order_relaxed);

    for (Types::U32 coreIndex = 0; coreIndex < Types::NUM_CORES; ++coreIndex)
    {
        coreTimers[coreIndex].cntkctl.store(0, std::memory_order_relaxed);
        coreTimers[coreIndex].cnthctl.store(0, std::memory_order_relaxed);
        coreTimers[coreIndex].cntvoff.store(0, std::memory_order_relaxed);

        for (Types::U32 slot = 0; slot < TIMER_COUNT; ++slot)
        {
            const Timer::Id id = static_cast<Timer::Id>(slot);
            TimerChannel& channel = coreTimers[coreIndex].channels[slot];
            const Irq::Line line = Irq::AllocatePrivate(coreIndex, PpiOf(id), ChannelName(id));
            if (line == Irq::INVALID_LINE) return Types::Status::OutOfMemory;

            channel.ctl.store(0, std::memory_order_relaxed);
            channel.cval.store(0, std::memory_order_relaxed);
            channel.output.store(false, std::memory_order_relaxed);
            channel.line.store(line, std::memory_order_relaxed);
        }
    }

    for (Types::U32 index = 0; index < DESCRIPTOR_COUNT; ++index)
    {
        const RegisterDescriptor& descriptor = REGISTER_DESCRIPTORS[index];
        const Types::U32 packedEncoding = SysReg::PackEncoding(descriptor.encoding);
        const Types::Status status =
            SysReg::RegisterHandler(packedEncoding, &Timer::ReadRegister, &Timer::WriteRegister, descriptor.name);

        if (!Types::IsOk(status)) return status;
    }

    timerInitialised.store(true, std::memory_order_release);

    return Types::Status::Ok;
}

void Timer::Shutdown()
{
    timerInitialised.store(false, std::memory_order_release);
    reportedFrequency.store(static_cast<Types::U32>(Timer::CNTFRQ_HZ), std::memory_order_relaxed);

    for (Types::U32 coreIndex = 0; coreIndex < Types::NUM_CORES; ++coreIndex)
    {
        coreTimers[coreIndex].cntkctl.store(0, std::memory_order_relaxed);
        coreTimers[coreIndex].cnthctl.store(0, std::memory_order_relaxed);
        coreTimers[coreIndex].cntvoff.store(0, std::memory_order_relaxed);

        for (Types::U32 slot = 0; slot < TIMER_COUNT; ++slot)
        {
            TimerChannel& channel = coreTimers[coreIndex].channels[slot];
            const Irq::Line line = channel.line.exchange(Irq::INVALID_LINE, std::memory_order_relaxed);

            channel.ctl.store(0, std::memory_order_relaxed);
            channel.cval.store(0, std::memory_order_relaxed);
            channel.output.store(false, std::memory_order_relaxed);

            if (line != Irq::INVALID_LINE) Irq::SetLevel(line, false);
        }
    }
}

Types::U64 Timer::Frequency()
{
    return reportedFrequency.load(std::memory_order_relaxed);
}

Types::U64 Timer::PhysicalCount()
{
    return Clock::CounterValue();
}

Types::U64 Timer::VirtualCount(Types::U32 coreIndex)
{
    if (!IsValidCore(coreIndex)) return 0;

    return Clock::CounterValue() - OffsetOf(coreIndex);
}

Types::U64 Timer::VirtualOffset(Types::U32 coreIndex)
{
    if (!IsValidCore(coreIndex)) return 0;

    return OffsetOf(coreIndex);
}

bool Timer::SetVirtualOffset(Types::U32 coreIndex, Types::U64 value)
{
    if (!IsValidCore(coreIndex)) return false;

    coreTimers[coreIndex].cntvoff.store(value, std::memory_order_relaxed);
    Timer::UpdateCore(coreIndex);

    return true;
}

Types::U64 Timer::TicksToNanos(Types::U64 ticks)
{
    unsigned __int128 wide = static_cast<unsigned __int128>(ticks) * NANOS_PER_SECOND;
    unsigned __int128 rounded = (wide + (Timer::CNTFRQ_HZ - 1)) / Timer::CNTFRQ_HZ;

    if (rounded >= static_cast<unsigned __int128>(Timer::NO_DEADLINE)) return Timer::NO_DEADLINE;
    return static_cast<Types::U64>(rounded);
}

Types::U64 Timer::NanosToTicks(Types::U64 nanos)
{
    unsigned __int128 wide = static_cast<unsigned __int128>(nanos) * Timer::CNTFRQ_HZ;

    return static_cast<Types::U64>(wide / NANOS_PER_SECOND);
}

void Timer::UpdateCore(Types::U32 coreIndex)
{
    if (!timerInitialised.load(std::memory_order_acquire)) return;
    if (!IsValidCore(coreIndex)) return;

    for (Types::U32 slot = 0; slot < TIMER_COUNT; ++slot)
    {
        const Timer::Id id = static_cast<Timer::Id>(slot);
        TimerChannel& channel = coreTimers[coreIndex].channels[slot];
        const bool masked = (channel.ctl.load(std::memory_order_acquire) & Timer::CTL_IMASK) != 0;
        const bool level = ChannelPending(coreIndex, id) && !masked;

        channel.output.store(level, std::memory_order_relaxed);
        Irq::SetLevel(channel.line.load(std::memory_order_relaxed), level);
    }
}

void Timer::Update()
{
    for (Types::U32 coreIndex = 0; coreIndex < Types::NUM_CORES; ++coreIndex)
    {
        Timer::UpdateCore(coreIndex);
    }
}

Types::U64 Timer::NextDeadlineNanos()
{
    Types::U64 earliest = Timer::NO_DEADLINE;
    if (!timerInitialised.load(std::memory_order_acquire)) return earliest;

    for (Types::U32 coreIndex = 0; coreIndex < Types::NUM_CORES; ++coreIndex)
    {
        for (Types::U32 slot = 0; slot < TIMER_COUNT; ++slot)
        {
            const Timer::Id id = static_cast<Timer::Id>(slot);
            const TimerChannel& channel = coreTimers[coreIndex].channels[slot];
            const Types::U64 control = channel.ctl.load(std::memory_order_acquire);

            if ((control & Timer::CTL_ENABLE) == 0) continue;
            if ((control & Timer::CTL_IMASK) != 0) continue;

            if (ChannelPending(coreIndex, id)) return Clock::GuestNanos();

            const Types::U64 compare = channel.cval.load(std::memory_order_acquire);
            Types::U64 physicalTarget = compare;
            if (id == Timer::Id::Virtual || id == Timer::Id::HypVirtual)
            {
                const Types::U64 physicalNow = Clock::CounterValue();
                const Types::U64 virtualNow = physicalNow - OffsetOf(coreIndex);
                if (virtualNow >= compare) return Clock::GuestNanos();
                const Types::U64 delta = compare - virtualNow;
                if (delta > ~Types::U64(0) - physicalNow) continue;
                physicalTarget = physicalNow + delta;
            }

            const Types::U64 deadline = Timer::TicksToNanos(physicalTarget);
            if (deadline < earliest) earliest = deadline;
        }
    }

    return earliest;
}

Types::U64 Timer::NextFutureDeadlineNanos()
{
    Types::U64 earliest = Timer::NO_DEADLINE;
    if (!timerInitialised.load(std::memory_order_acquire)) return earliest;

    const Types::U64 now = Clock::GuestNanos();

    for (Types::U32 coreIndex = 0; coreIndex < Types::NUM_CORES; ++coreIndex)
    {
        for (Types::U32 slot = 0; slot < TIMER_COUNT; ++slot)
        {
            const Timer::Id id = static_cast<Timer::Id>(slot);
            const TimerChannel& channel = coreTimers[coreIndex].channels[slot];
            const Types::U64 control = channel.ctl.load(std::memory_order_acquire);

            if ((control & Timer::CTL_ENABLE) == 0) continue;
            if ((control & Timer::CTL_IMASK) != 0) continue;
            if (ChannelPending(coreIndex, id)) continue;

            const Types::U64 compare = channel.cval.load(std::memory_order_acquire);
            Types::U64 physicalTarget = compare;
            if (id == Timer::Id::Virtual || id == Timer::Id::HypVirtual)
            {
                const Types::U64 physicalNow = Clock::CounterValue();
                const Types::U64 virtualNow = physicalNow - OffsetOf(coreIndex);
                if (virtualNow >= compare) continue;
                const Types::U64 delta = compare - virtualNow;
                if (delta > ~Types::U64(0) - physicalNow) continue;
                physicalTarget = physicalNow + delta;
            }

            const Types::U64 deadline = Timer::TicksToNanos(physicalTarget);

            if (deadline == Timer::NO_DEADLINE || deadline <= now) continue;
            if (deadline < earliest) earliest = deadline;
        }
    }

    return earliest;
}

bool Timer::OutputLevel(Types::U32 coreIndex, Timer::Id id)
{
    if (!IsValidChannel(coreIndex, id)) return false;

    return ChannelOf(coreIndex, id).output.load(std::memory_order_relaxed);
}

bool Timer::Pending(Types::U32 coreIndex, Timer::Id id)
{
    if (!IsValidChannel(coreIndex, id)) return false;

    return ChannelPending(coreIndex, id);
}

Irq::Line Timer::LineFor(Types::U32 coreIndex, Timer::Id id)
{
    if (!IsValidChannel(coreIndex, id)) return Irq::INVALID_LINE;

    return ChannelOf(coreIndex, id).line.load(std::memory_order_relaxed);
}

Types::U64 Timer::ReadControl(Types::U32 coreIndex, Timer::Id id)
{
    if (!IsValidChannel(coreIndex, id)) return 0;

    Types::U64 value = ChannelOf(coreIndex, id).ctl.load(std::memory_order_relaxed) & Timer::CTL_WRITE_MASK;
    if (ChannelPending(coreIndex, id)) value |= Timer::CTL_ISTATUS;

    return value;
}

Types::U64 Timer::ReadCompare(Types::U32 coreIndex, Timer::Id id)
{
    if (!IsValidChannel(coreIndex, id)) return 0;

    return ChannelOf(coreIndex, id).cval.load(std::memory_order_relaxed);
}

void Timer::WriteControl(Types::U32 coreIndex, Timer::Id id, Types::U64 value)
{
    if (!IsValidChannel(coreIndex, id)) return;

    ChannelOf(coreIndex, id).ctl.store(value & Timer::CTL_WRITE_MASK, std::memory_order_release);
    Timer::UpdateCore(coreIndex);
}

void Timer::WriteCompare(Types::U32 coreIndex, Timer::Id id, Types::U64 value)
{
    if (!IsValidChannel(coreIndex, id)) return;

    ChannelOf(coreIndex, id).cval.store(value, std::memory_order_release);
    Timer::UpdateCore(coreIndex);
}

Types::I32 Timer::ReadTimerValue(Types::U32 coreIndex, Timer::Id id)
{
    if (!IsValidChannel(coreIndex, id)) return 0;

    const Types::U64 delta = ChannelOf(coreIndex, id).cval.load(std::memory_order_relaxed) - CountOf(coreIndex, id);

    return static_cast<Types::I32>(static_cast<Types::U32>(delta));
}

void Timer::WriteTimerValue(Types::U32 coreIndex, Timer::Id id, Types::I32 value)
{
    if (!IsValidChannel(coreIndex, id)) return;

    const Types::U64 offset = static_cast<Types::U64>(static_cast<Types::I64>(value));
    ChannelOf(coreIndex, id).cval.store(CountOf(coreIndex, id) + offset, std::memory_order_release);
    Timer::UpdateCore(coreIndex);
}

bool Timer::Handles(Types::U32 packedEncoding)
{
    return FindDescriptor(packedEncoding) != nullptr;
}

Types::U64 Timer::ReadRegister(CpuState::Core& core, Types::U32 packedEncoding, Types::Status& status)
{
    const Types::U32 coreIndex = core.coreIndex;
    if (!IsValidCore(coreIndex))
    {
        status = Types::Status::InvalidArgument;
        return 0;
    }

    const RegisterDescriptor* descriptor = FindDescriptor(packedEncoding);
    if (!descriptor)
    {
        status = Types::Status::NotFound;
        return 0;
    }

    status = Types::Status::Ok;

    switch (descriptor->kind)
    {
        case RegisterKind::Frequency:
            return reportedFrequency.load(std::memory_order_relaxed);
        case RegisterKind::PhysicalCount:
            return Clock::CounterValue();
        case RegisterKind::VirtualCount:
            return Timer::VirtualCount(coreIndex);
        case RegisterKind::KernelControl:
            return coreTimers[coreIndex].cntkctl.load(std::memory_order_relaxed);
        case RegisterKind::HypervisorControl:
            return coreTimers[coreIndex].cnthctl.load(std::memory_order_relaxed);
        case RegisterKind::VirtualOffset:
            return OffsetOf(coreIndex);
        case RegisterKind::Control:
            return Timer::ReadControl(coreIndex, descriptor->id);
        case RegisterKind::Compare:
            return Timer::ReadCompare(coreIndex, descriptor->id);
        case RegisterKind::TimerValue:
            return static_cast<Types::U32>(Timer::ReadTimerValue(coreIndex, descriptor->id));
    }

    status = Types::Status::NotFound;

    return 0;
}

void Timer::WriteRegister(CpuState::Core& core, Types::U32 packedEncoding, Types::U64 value, Types::Status& status)
{
    const Types::U32 coreIndex = core.coreIndex;
    if (!IsValidCore(coreIndex))
    {
        status = Types::Status::InvalidArgument;
        return;
    }

    const RegisterDescriptor* descriptor = FindDescriptor(packedEncoding);
    if (!descriptor)
    {
        status = Types::Status::NotFound;
        return;
    }

    status = Types::Status::Ok;

    const Types::I32 timerValue = static_cast<Types::I32>(static_cast<Types::U32>(value));

    switch (descriptor->kind)
    {
        case RegisterKind::Frequency:
            if (core.currentEl != 3)
            {
                status = Types::Status::Permission;
                return;
            }

            reportedFrequency.store(static_cast<Types::U32>(value), std::memory_order_relaxed);
            return;
        case RegisterKind::PhysicalCount:
        case RegisterKind::VirtualCount:
            status = Types::Status::Permission;
            return;
        case RegisterKind::KernelControl:
            coreTimers[coreIndex].cntkctl.store(value, std::memory_order_relaxed);
            return;
        case RegisterKind::HypervisorControl:
            coreTimers[coreIndex].cnthctl.store(value, std::memory_order_relaxed);
            return;
        case RegisterKind::VirtualOffset:
            coreTimers[coreIndex].cntvoff.store(value, std::memory_order_relaxed);
            Timer::UpdateCore(coreIndex);
            return;
        case RegisterKind::Control:
            Timer::WriteControl(coreIndex, descriptor->id, value);
            return;
        case RegisterKind::Compare:
            Timer::WriteCompare(coreIndex, descriptor->id, value);
            return;
        case RegisterKind::TimerValue:
            Timer::WriteTimerValue(coreIndex, descriptor->id, timerValue);
            return;
    }

    status = Types::Status::NotFound;
}
