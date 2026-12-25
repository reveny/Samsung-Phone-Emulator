#include "Spmi.hpp"

#include "Gic.hpp"

#include "Clock.hpp"
#include "Log.hpp"
#include "Mmio.hpp"
#include "PmicCatalog.hpp"
#include "PmicPbs.hpp"
#include "SocMap.hpp"

#include <atomic>
#include <ctime>

struct SpmiChannel
{
    Types::U32 cmd;
    Types::U32 config;
    Types::U32 status;
    Types::U32 wdata[2];
    Types::U32 rdata[2];
};

struct SpmiState
{
    Types::U32 version;
    Types::U32 features;
    Types::U32 features1;
    SpmiChannel channels[Spmi::MAX_CHANNELS];
    Types::U32 mappingTable[Spmi::MAPPING_TABLE_SIZE];
    Types::U32 picAccEnable[Spmi::MAX_CHANNELS];
    Types::U32 picIrqStatus[Spmi::MAX_CHANNELS];
    Types::U32 ownerAccStatus[Spmi::ACC_STATUS_WORDS];
    Types::U16 apidPpid[Spmi::MAX_CHANNELS];
    Types::U16 ppidApid[Spmi::PPID_COUNT];
    Types::U32 apidMap[Spmi::MAX_CHANNELS];
    Types::U32 apidOwner[Spmi::MAX_CHANNELS];
    Types::U8 pmicRegs[Spmi::MAX_SLAVES][Spmi::MAX_PERIPHS][Spmi::PERIPH_SIZE];
    bool irqAsserted;
};

struct SpmiPeriphRange
{
    Types::U8 first;
    Types::U8 last;
};

static constexpr Types::U16 BOARD_PPIDS[] = {
    0x0013, 0x0061, 0x0070, 0x0071, 0x0074, 0x0075, 0x007C, 0x007D, 0x0084,
    0x0085, 0x0090, 0x0098, 0x009A, 0x009D, 0x00B8,
    0x0062, 0x0091,
    0x010A, 0x0147, 0x0188, 0x01E8, 0x01EB, 0x01EE, 0x01EF,
    0x020A, 0x0288,
    0x030A, 0x0388,
    0x040A, 0x0488,
    0x050A, 0x0588,
    0x060A, 0x0688,
    0x070A, 0x070C, 0x0747, 0x0788, 0x07F0, 0x07FD,
    0x0A0A, 0x0A88,
    0x0B0A, 0x0B88,
    0x0C24, 0x0D24
};

static constexpr Types::U32 BOARD_PPID_COUNT = sizeof(BOARD_PPIDS) / sizeof(BOARD_PPIDS[0]);

static constexpr SpmiPeriphRange WALKED_RANGES[] = {
    { 0x88, 0x93 },
    { 0xB8, 0xBF },
    { 0xE8, 0xEF }
};

static constexpr Types::U32 WALKED_RANGE_COUNT = sizeof(WALKED_RANGES) / sizeof(WALKED_RANGES[0]);

static constexpr Types::U8 SDAM_PERIPHS[] = {
    0x70, 0x71, 0x74, 0x75, 0x7C, 0x7D, 0x84, 0x85, 0x98, 0x9A, 0x9D
};

static constexpr Types::U32 SDAM_PERIPH_COUNT = sizeof(SDAM_PERIPHS) / sizeof(SDAM_PERIPHS[0]);
static constexpr Types::U32 SLAVE_MODEL_COUNT = sizeof(Spmi::SLAVE_MODELS) / sizeof(Spmi::SLAVE_MODELS[0]);

static Types::U8 SlaveSubtype(Types::U32 sid)
{
    for (Types::U32 index = 0; index < SLAVE_MODEL_COUNT; ++index)
    {
        if (Spmi::SLAVE_MODELS[index].sid == sid) return Spmi::SLAVE_MODELS[index].subtype;
    }

    return 0;
}

static SpmiState state;
static Spmi::Config activeConfig;
static Irq::Line interruptLine = Irq::INVALID_LINE;
static std::atomic<bool> stateGuard{false};

static void AcquireGuard()
{
    while (stateGuard.exchange(true, std::memory_order_acquire))
    {
        while (stateGuard.load(std::memory_order_relaxed))
        {
        }
    }
}

static void ReleaseGuard()
{
    stateGuard.store(false, std::memory_order_release);
}

static void BuildApidMapLocked()
{
    Types::U32 apid = 0;

    for (Types::U32 index = 0; index < Spmi::PPID_COUNT; ++index)
    {
        state.ppidApid[index] = Spmi::APID_INVALID;
    }

    for (Types::U32 index = 0; index < Spmi::MAX_CHANNELS; ++index)
    {
        state.apidPpid[index] = 0;
    }

    for (Types::U32 index = 0; index < BOARD_PPID_COUNT && apid < Spmi::MAX_CHANNELS; ++index)
    {
        state.apidPpid[apid] = BOARD_PPIDS[index];
        ++apid;
    }

    for (Types::U32 index = 0; index < BOARD_PPID_COUNT && apid < Spmi::MAX_CHANNELS; ++index)
    {
        const Types::U32 sid = static_cast<Types::U32>(BOARD_PPIDS[index] >> 8);

        for (Types::U32 range = 0; range < WALKED_RANGE_COUNT && apid < Spmi::MAX_CHANNELS; ++range)
        {
            for (Types::U32 periph = WALKED_RANGES[range].first;
                 periph <= static_cast<Types::U32>(WALKED_RANGES[range].last) && apid < Spmi::MAX_CHANNELS; ++periph)
            {
                const Types::U16 ppid = Spmi::MakePpid(sid, periph);
                bool taken = false;

                for (Types::U32 scan = 0; scan < apid; ++scan)
                {
                    if (state.apidPpid[scan] != ppid) continue;

                    taken = true;
                    break;
                }

                if (taken) continue;

                state.apidPpid[apid] = ppid;
                ++apid;
            }
        }
    }

    for (Types::U32 periph = 0; periph < Spmi::MAX_PERIPHS && apid < Spmi::MAX_CHANNELS; ++periph)
    {
        for (Types::U32 sid = 0; sid < Spmi::MAX_SLAVES && apid < Spmi::MAX_CHANNELS; ++sid)
        {
            const Types::U16 ppid = Spmi::MakePpid(sid, periph);
            bool taken = false;

            for (Types::U32 scan = 0; scan < apid; ++scan)
            {
                if (state.apidPpid[scan] != ppid) continue;

                taken = true;
                break;
            }

            if (taken) continue;

            state.apidPpid[apid] = ppid;
            ++apid;
        }
    }

    for (Types::U32 index = 0; index < apid; ++index)
    {
        state.ppidApid[state.apidPpid[index]] = static_cast<Types::U16>(index);
    }

    for (Types::U32 index = 0; index < Spmi::MAX_CHANNELS; ++index)
    {
        state.apidMap[index] = (static_cast<Types::U32>(state.apidPpid[index]) << Spmi::APID_MAP_PPID_SHIFT) | Spmi::APID_MAP_IRQ_OWNER;
        state.apidOwner[index] = 0;
    }
}

static Types::U16 ApidToPpidLocked(Types::U32 apid)
{
    if (apid >= Spmi::MAX_CHANNELS) return 0;

    return state.apidPpid[apid];
}

static Types::U16 PpidToApidLocked(Types::U16 ppid)
{
    if (ppid >= Spmi::PPID_COUNT) return Spmi::APID_INVALID;

    return state.ppidApid[ppid];
}

static void RebuildPpidLookupLocked()
{
    for (Types::U32 index = 0; index < Spmi::PPID_COUNT; ++index)
    {
        state.ppidApid[index] = Spmi::APID_INVALID;
    }

    for (Types::U32 apid = 0; apid < Spmi::MAX_CHANNELS; ++apid)
    {
        if (state.apidMap[apid] == 0) continue;

        const Types::U16 ppid = state.apidPpid[apid];
        if (ppid >= Spmi::PPID_COUNT) continue;
        if (state.ppidApid[ppid] == Spmi::APID_INVALID) state.ppidApid[ppid] = static_cast<Types::U16>(apid);
    }
}

static void UpdateInterruptLocked()
{
    bool pending = false;

    for (Types::U32 apid = 0; apid < Spmi::MAX_CHANNELS; ++apid)
    {
        const Types::U32 word = apid / 32;
        const Types::U32 bit = 1u << (apid % 32);

        if ((state.ownerAccStatus[word] & bit) == 0) continue;
        if ((state.picAccEnable[apid] & Spmi::PIC_ACC_ENABLE_BIT) == 0) continue;

        pending = true;
        break;
    }

    if (pending == state.irqAsserted) return;

    state.irqAsserted = pending;

    if (interruptLine != Irq::INVALID_LINE) Irq::SetLevel(interruptLine, pending);
}

static void LatchPeriphIrqLocked(Types::U32 sid, Types::U32 periph, Types::U32 irqId)
{
    Types::U8* regs = state.pmicRegs[sid][periph];
    const Types::U8 mask = static_cast<Types::U8>(1u << irqId);

    if ((regs[Spmi::QPNPINT_EN_SET] & mask) == 0) return;

    regs[Spmi::QPNPINT_LATCHED_STS] = static_cast<Types::U8>(regs[Spmi::QPNPINT_LATCHED_STS] | mask);

    const Types::U16 apid = PpidToApidLocked(Spmi::MakePpid(sid, periph));
    if (apid == Spmi::APID_INVALID || apid >= Spmi::MAX_CHANNELS) return;

    state.picIrqStatus[apid] |= 1u << irqId;
    state.ownerAccStatus[apid / 32] |= 1u << (apid % 32);

    UpdateInterruptLocked();
}

static void RaisePeriphIrqLocked(Types::U32 sid, Types::U32 periph, Types::U32 irqId)
{
    if (sid >= Spmi::MAX_SLAVES || periph >= Spmi::MAX_PERIPHS || irqId >= 8) return;

    Types::U8* regs = state.pmicRegs[sid][periph];
    const Types::U8 mask = static_cast<Types::U8>(1u << irqId);

    regs[Spmi::QPNPINT_RT_STS] = static_cast<Types::U8>(regs[Spmi::QPNPINT_RT_STS] | mask);

    LatchPeriphIrqLocked(sid, periph, irqId);
}

static void LowerPeriphIrqLocked(Types::U32 sid, Types::U32 periph, Types::U32 irqId)
{
    if (sid >= Spmi::MAX_SLAVES || periph >= Spmi::MAX_PERIPHS || irqId >= 8) return;

    const Types::U8 mask = static_cast<Types::U8>(1u << irqId);
    Types::U8* regs = state.pmicRegs[sid][periph];
    const bool wasHigh = (regs[Spmi::QPNPINT_RT_STS] & mask) != 0;

    regs[Spmi::QPNPINT_RT_STS] = static_cast<Types::U8>(regs[Spmi::QPNPINT_RT_STS] & ~mask);

    const bool fallingEdge = (regs[Spmi::QPNPINT_SET_TYPE] & mask) != 0 && (regs[Spmi::QPNPINT_POLARITY_LOW] & mask) != 0;
    if (wasHigh && fallingEdge) LatchPeriphIrqLocked(sid, periph, irqId);
}

static void RefreshRtcLocked(Types::U32 sid, Types::U32 periph)
{
    if (periph != Spmi::RTC_PERIPH) return;
    if (sid >= Spmi::MAX_SLAVES) return;

    const Types::U64 now = activeConfig.rtcEpochSeconds + Clock::GuestNanos() / 1000000000ull;

    for (Types::U32 index = 0; index < 4; ++index)
    {
        state.pmicRegs[sid][Spmi::RTC_PERIPH][Spmi::RTC_READ + index] = static_cast<Types::U8>((now >> (index * 8)) & 0xFFull);
    }
}

static bool IsAdcPeripheral(Types::U32 sid, Types::U32 periph)
{
    if (sid != 0) return false;

    return periph == Spmi::ADC_SDAM0 || periph == Spmi::ADC_SDAM1;
}

static Types::U16 AdcCodeForChannel(Types::U8 channelSid, Types::U8 channel)
{
    for (Types::U32 index = 0; index < Spmi::ADC_CHANNEL_COUNT; ++index)
    {
        const Spmi::AdcChannel& entry = Spmi::ADC_CHANNELS[index];

        if (entry.sid == channelSid && entry.channel == channel) return entry.code;
    }

    return Spmi::ADC_INVALID_CODE;
}

static void AdcConversionRequestLocked(Types::U32 sid, Types::U32 periph)
{
    Types::U8* regs = state.pmicRegs[sid][periph];

    if ((regs[Spmi::ADC_PERPH_CH] & Spmi::ADC_CHAN_CONV_REQ) != 0)
    {
        const Types::U8 channelSid = static_cast<Types::U8>(regs[Spmi::ADC_SID] & Spmi::ADC_SID_MASK);
        const Types::U16 code = AdcCodeForChannel(channelSid, regs[Spmi::ADC_CH_SEL_CTL]);

        regs[Spmi::ADC_CH0_DATA0] = static_cast<Types::U8>(code & 0xFFu);
        regs[Spmi::ADC_CH0_DATA1] = static_cast<Types::U8>(code >> 8);
        regs[Spmi::ADC_EOC_STS] = static_cast<Types::U8>(regs[Spmi::ADC_EOC_STS] | Spmi::ADC_EOC_CHAN_0);
        regs[Spmi::ADC_STATUS1] = static_cast<Types::U8>(regs[Spmi::ADC_STATUS1] | Spmi::ADC_STATUS1_EOC);

        RaisePeriphIrqLocked(sid, periph, Spmi::ADC_IRQ_EOC);
    }

    regs[Spmi::ADC_CONV_REQ] = 0;
    regs[Spmi::ADC_HS] = Spmi::ADC_HS_READY;
}

static void AdcWriteRegisterLocked(Types::U32 sid, Types::U32 periph, Types::U8 reg, Types::U8 value)
{
    Types::U8* regs = state.pmicRegs[sid][periph];

    if (reg == Spmi::ADC_CONV_REQ)
    {
        if ((value & Spmi::ADC_CONV_REQ_REQ) != 0) AdcConversionRequestLocked(sid, periph);

        return;
    }

    if (reg == Spmi::ADC_EOC_CLR)
    {
        regs[Spmi::ADC_EOC_STS] = static_cast<Types::U8>(regs[Spmi::ADC_EOC_STS] & ~value);

        if ((regs[Spmi::ADC_EOC_STS] & Spmi::ADC_EOC_CHAN_0) == 0)
        {
            regs[Spmi::ADC_STATUS1] = static_cast<Types::U8>(regs[Spmi::ADC_STATUS1] & ~Spmi::ADC_STATUS1_EOC);
            LowerPeriphIrqLocked(sid, periph, Spmi::ADC_IRQ_EOC);
        }

        return;
    }

    regs[reg] = value;
}

static void PeriphWriteRegisterLocked(Types::U32 sid, Types::U32 periph, Types::U8 reg, Types::U8 value)
{
    if (sid >= Spmi::MAX_SLAVES || periph >= Spmi::MAX_PERIPHS) return;

    Types::U8* regs = state.pmicRegs[sid][periph];

    if (PmicPbs::Write(sid, periph, reg, value)) return;
    if (PmicCatalog::Write(sid, periph, reg, value, regs)) return;

    if (IsAdcPeripheral(sid, periph) && reg >= Spmi::ADC_HS)
    {
        AdcWriteRegisterLocked(sid, periph, reg, value);
        return;
    }

    if (reg == Spmi::QPNPINT_EN_SET)
    {
        regs[Spmi::QPNPINT_EN_SET] = static_cast<Types::U8>(regs[Spmi::QPNPINT_EN_SET] | value);
        return;
    }

    if (reg == Spmi::QPNPINT_EN_CLR)
    {
        regs[Spmi::QPNPINT_EN_SET] = static_cast<Types::U8>(regs[Spmi::QPNPINT_EN_SET] & ~value);
        return;
    }

    if (reg == Spmi::QPNPINT_LATCHED_CLR)
    {
        regs[Spmi::QPNPINT_LATCHED_STS] = static_cast<Types::U8>(regs[Spmi::QPNPINT_LATCHED_STS] & ~value);
        return;
    }

    if (reg == Spmi::QPNPINT_LATCHED_STS) return;
    if (reg == Spmi::QPNPINT_RT_STS) return;

    regs[reg] = value;
}

static void GatherReadLocked(Types::U32 sid, Types::U32 periph, Types::U32 regAddr, Types::U32 byteCount,
                             Types::U32& rdata0, Types::U32& rdata1)
{
    rdata0 = 0;
    rdata1 = 0;

    if (sid >= Spmi::MAX_SLAVES || periph >= Spmi::MAX_PERIPHS) return;

    RefreshRtcLocked(sid, periph);

    for (Types::U32 index = 0; index <= byteCount && index < 8; ++index)
    {
        const Types::U8 reg = static_cast<Types::U8>((regAddr + index) & 0xFFu);
        Types::U8 value = state.pmicRegs[sid][periph][reg];

        PmicPbs::Read(sid, periph, reg, value);

        if (index < 4) rdata0 |= static_cast<Types::U32>(value) << (index * 8);
        else rdata1 |= static_cast<Types::U32>(value) << ((index - 4) * 8);
    }
}

static void ScatterWriteLocked(Types::U32 sid, Types::U32 periph, Types::U32 regAddr, Types::U32 byteCount,
                               Types::U32 wdata0, Types::U32 wdata1)
{
    for (Types::U32 index = 0; index <= byteCount && index < 8; ++index)
    {
        Types::U8 value = 0;

        if (index < 4) value = static_cast<Types::U8>((wdata0 >> (index * 8)) & 0xFFu);
        else value = static_cast<Types::U8>((wdata1 >> ((index - 4) * 8)) & 0xFFu);

        PeriphWriteRegisterLocked(sid, periph, static_cast<Types::U8>((regAddr + index) & 0xFFu), value);
    }
}

static void LegacyPmicReadLocked(Types::U32 cmd, Types::U32& rdata0, Types::U32& rdata1)
{
    const Types::U32 sid = (cmd >> Spmi::CMD_SID_SHIFT) & 0xFu;
    const Types::U32 addr = (cmd >> Spmi::CMD_ADDR_SHIFT) & 0xFFFFu;
    const Types::U32 periph = (addr >> 8) & 0xFFu;
    const Types::U32 regAddr = addr & 0xFFu;
    const Types::U32 byteCount = (cmd >> Spmi::CMD_BC_SHIFT) & Spmi::CMD_BC_MASK;

    GatherReadLocked(sid, periph, regAddr, byteCount, rdata0, rdata1);
}

static void LegacyPmicWriteLocked(Types::U32 cmd, Types::U32 wdata0, Types::U32 wdata1)
{
    const Types::U32 sid = (cmd >> Spmi::CMD_SID_SHIFT) & 0xFu;
    const Types::U32 addr = (cmd >> Spmi::CMD_ADDR_SHIFT) & 0xFFFFu;
    const Types::U32 periph = (addr >> 8) & 0xFFu;
    const Types::U32 regAddr = addr & 0xFFu;
    const Types::U32 byteCount = (cmd >> Spmi::CMD_BC_SHIFT) & Spmi::CMD_BC_MASK;

    ScatterWriteLocked(sid, periph, regAddr, byteCount, wdata0, wdata1);
}

static void PmicReadV7Locked(Types::U32 apid, Types::U32 cmd, Types::U32& rdata0, Types::U32& rdata1)
{
    const Types::U16 ppid = ApidToPpidLocked(apid);
    const Types::U32 sid = (ppid >> 8) & 0xFu;
    const Types::U32 periph = ppid & 0xFFu;
    const Types::U32 regAddr = (cmd >> Spmi::CMD_ADDR_SHIFT) & 0xFFu;
    const Types::U32 byteCount = (cmd >> Spmi::CMD_BC_SHIFT) & Spmi::CMD_BC_MASK;

    GatherReadLocked(sid, periph, regAddr, byteCount, rdata0, rdata1);
}

static void PmicWriteV7Locked(Types::U32 apid, Types::U32 cmd, Types::U32 wdata0, Types::U32 wdata1)
{
    const Types::U16 ppid = ApidToPpidLocked(apid);
    const Types::U32 sid = (ppid >> 8) & 0xFu;
    const Types::U32 periph = ppid & 0xFFu;
    const Types::U32 regAddr = (cmd >> Spmi::CMD_ADDR_SHIFT) & 0xFFu;
    const Types::U32 byteCount = (cmd >> Spmi::CMD_BC_SHIFT) & Spmi::CMD_BC_MASK;

    ScatterWriteLocked(sid, periph, regAddr, byteCount, wdata0, wdata1);
}

static void InitPmicDefaultsLocked()
{
    for (Types::U32 sid = 0; sid < Spmi::MAX_SLAVES; ++sid)
    {
        if (!Spmi::SlaveIsPopulated(sid))
        {
            for (Types::U32 periph = 0; periph < Spmi::MAX_PERIPHS; ++periph)
            {
                for (Types::U32 reg = 0; reg < Spmi::PERIPH_SIZE; ++reg)
                {
                    state.pmicRegs[sid][periph][reg] = 0;
                }
            }

            continue;
        }

        for (Types::U32 periph = 0; periph < Spmi::MAX_PERIPHS; ++periph)
        {
            if (Spmi::PeripheralIsDeclared(sid, periph))
            {
                state.pmicRegs[sid][periph][0x04] = static_cast<Types::U8>(periph);
                state.pmicRegs[sid][periph][0x05] = 0x01;
            }
            else
            {
                state.pmicRegs[sid][periph][0x04] = 0x00;
                state.pmicRegs[sid][periph][0x05] = 0x00;
            }

            state.pmicRegs[sid][periph][0x00] = 0x00;
            state.pmicRegs[sid][periph][0x01] = 0x02;
            state.pmicRegs[sid][periph][0x02] = 0x02;
            state.pmicRegs[sid][periph][0x03] = 0x00;
        }

        state.pmicRegs[sid][Spmi::REVID_PERIPH][0x01] = 0x00;
        state.pmicRegs[sid][Spmi::REVID_PERIPH][0x02] = 0x01;
        state.pmicRegs[sid][Spmi::REVID_PERIPH][0x03] = 0x02;
        state.pmicRegs[sid][Spmi::REVID_PERIPH][0x04] = Spmi::PMIC_TYPE_VALUE;
        state.pmicRegs[sid][Spmi::REVID_PERIPH][Spmi::REVID_SUBTYPE] = SlaveSubtype(sid);
        state.pmicRegs[sid][Spmi::REVID_PERIPH][Spmi::REVID_SLAVE_COUNT] = Spmi::PMIC_SLAVES_PER_DEVICE;

        for (Types::U32 bank = 0; bank < Spmi::GPIO_BANK_COUNT; ++bank)
        {
            const Types::U32 low = Spmi::GPIO_BANK_BASE_LOW + bank;
            const Types::U32 high = Spmi::GPIO_BANK_BASE_HIGH + bank;

            state.pmicRegs[sid][low][0x04] = Spmi::GPIO_TYPE_VALUE;
            state.pmicRegs[sid][low][0x05] = Spmi::GPIO_SUBTYPE_VALUE;
            state.pmicRegs[sid][low][Spmi::GPIO_STATUS] = Spmi::GPIO_STATUS_VAL;
            state.pmicRegs[sid][high][0x04] = Spmi::GPIO_TYPE_VALUE;
            state.pmicRegs[sid][high][0x05] = Spmi::GPIO_SUBTYPE_VALUE;
            state.pmicRegs[sid][high][Spmi::GPIO_STATUS] = Spmi::GPIO_STATUS_VAL;
        }

        state.pmicRegs[sid][0x0A][0x04] = 0x09;
        state.pmicRegs[sid][0x0A][0x05] = 0x09;
        state.pmicRegs[sid][0x0A][0x01] = 0x01;
        state.pmicRegs[sid][0x24][0x04] = 0x09;
        state.pmicRegs[sid][0x24][0x05] = 0x09;
        state.pmicRegs[sid][0x24][0x01] = 0x01;
        state.pmicRegs[sid][0x0C][0x04] = 0x09;
        state.pmicRegs[sid][0x0C][0x05] = 0xC0;

        state.pmicRegs[sid][Spmi::RTC_PERIPH][Spmi::RTC_CTRL] = Spmi::RTC_ENABLE;

        for (Types::U32 index = 0; index < SDAM_PERIPH_COUNT; ++index)
        {
            Types::U8* sdam = state.pmicRegs[sid][SDAM_PERIPHS[index]];

            sdam[Spmi::SDAM_REG_SIZE] = Spmi::SDAM_SIZE_BLOCKS;
            sdam[Spmi::SDAM_REG_PUSH_PTR] = Spmi::SDAM_FIFO_DATA_START;
        }

        state.pmicRegs[sid][Spmi::ADC_SDAM0][Spmi::ADC_HS] = Spmi::ADC_HS_READY;
        state.pmicRegs[sid][Spmi::ADC_SDAM1][Spmi::ADC_HS] = Spmi::ADC_HS_READY;

        state.pmicRegs[sid][0x09][0x04] = 0x09;
        state.pmicRegs[sid][0x09][0x05] = 0x01;
    }

    state.pmicRegs[Spmi::PON_SID][Spmi::PON_PERIPH][Spmi::PERIPH_TYPE] = Spmi::PON_TYPE_VALUE;
    state.pmicRegs[Spmi::PON_SID][Spmi::PON_PERIPH][Spmi::PERIPH_SUBTYPE] = Spmi::PON_SUBTYPE_GEN3_HLOS;
    state.pmicRegs[Spmi::PON_SID][Spmi::PON_PERIPH][0x08] = 0x20;
    state.pmicRegs[Spmi::PON_SID][Spmi::PON_PBS_PERIPH][Spmi::PERIPH_TYPE] = Spmi::PON_TYPE_VALUE;
    state.pmicRegs[Spmi::PON_SID][Spmi::PON_PBS_PERIPH][Spmi::PERIPH_SUBTYPE] = Spmi::PON_SUBTYPE_GEN3_PBS;
    state.pmicRegs[Spmi::PON_SID][Spmi::PON_PBS_PERIPH][Spmi::PON_PBS_SEQUENCE_STATUS] = Spmi::PON_SEQUENCE_COMPLETE;

    state.pmicRegs[7][0xFD][0x08] = 0x80;

    state.pmicRegs[1][0xEF][0x04] = 0x19;
    state.pmicRegs[1][0xEF][0x05] = 0x02;
    state.pmicRegs[1][0xEF][Spmi::PERIPH_DIG_MINOR] = Spmi::TRILED_DIG_MINOR;
    state.pmicRegs[1][0xEF][Spmi::PERIPH_DIG_MAJOR] = Spmi::TRILED_DIG_MAJOR;

    for (Types::U32 sid = 0; sid < Spmi::MAX_SLAVES; ++sid)
    {
        if (!Spmi::SlaveIsPopulated(sid)) continue;

        for (Types::U32 periph = 0; periph < Spmi::MAX_PERIPHS; ++periph)
        {
            PmicCatalog::Apply(sid, periph, state.pmicRegs[sid][periph]);
            PmicPbs::SeedRegisters(sid, periph, state.pmicRegs[sid][periph]);
        }
    }
}

static Types::U64 ReadLocked(Types::U64 offset)
{
    if (offset < Spmi::CORE_WINDOW_END)
    {
        if (offset == Spmi::REG_VERSION) return state.version;
        if (offset == Spmi::REG_FEATURES) return state.features;
        if (offset == Spmi::REG_FEATURES1) return state.features1;

        if (offset >= Spmi::MAPPING_TABLE_BASE && offset < Spmi::MAPPING_TABLE_END)
        {
            const Types::U64 index = (offset - Spmi::MAPPING_TABLE_BASE) / 4ull;
            if (index >= Spmi::MAPPING_TABLE_SIZE) return 0;

            return state.mappingTable[index];
        }

        return 0;
    }

    if (offset >= Spmi::APID_MAP_BASE && offset < Spmi::APID_MAP_END) return state.apidMap[(offset - Spmi::APID_MAP_BASE) / 4ull];

    if (offset >= Spmi::APID_OWNER_BASE && offset < Spmi::APID_OWNER_END) return state.apidOwner[(offset - Spmi::APID_OWNER_BASE) / 4ull];

    if (offset >= Spmi::INTR_BASE && offset < Spmi::INTR_END)
    {
        const Types::U64 executionEnvironment = (offset - Spmi::INTR_BASE) / Spmi::INTR_EE_STRIDE;
        const Types::U64 word = ((offset - Spmi::INTR_BASE) % Spmi::INTR_EE_STRIDE) / 4ull;

        if (executionEnvironment != 0) return 0;
        if (word >= Spmi::ACC_STATUS_WORDS) return 0;

        return state.ownerAccStatus[word];
    }

    if (offset >= Spmi::OBSERVER_BASE && offset < Spmi::OBSERVER_BASE + Spmi::OBSERVER_SIZE)
    {
        const Types::U64 windowOffset = offset - Spmi::OBSERVER_BASE;
        const Types::U64 apid = windowOffset / Spmi::OBSERVER_STRIDE;
        const Types::U64 channelOffset = windowOffset % Spmi::OBSERVER_STRIDE;

        if (apid >= Spmi::MAX_CHANNELS) return 0;
        if (channelOffset == Spmi::CHNL_CMD) return state.channels[apid].cmd;
        if (channelOffset == Spmi::CHNL_STATUS) return Spmi::STATUS_DONE;
        if (channelOffset == Spmi::CHNL_RDATA0) return state.channels[apid].rdata[0];
        if (channelOffset == Spmi::CHNL_RDATA1) return state.channels[apid].rdata[1];

        return 0;
    }

    if (offset >= Spmi::CHANNEL_BASE && offset < Spmi::CHANNEL_BASE + Spmi::CHANNEL_WINDOW_SIZE)
    {
        const Types::U64 windowOffset = offset - Spmi::CHANNEL_BASE;
        const Types::U64 apid = windowOffset / Spmi::CHANNEL_STRIDE;
        const Types::U64 channelOffset = windowOffset % Spmi::CHANNEL_STRIDE;

        if (apid >= Spmi::MAX_CHANNELS) return 0;
        if (channelOffset == Spmi::CHNL_CMD) return state.channels[apid].cmd;
        if (channelOffset == Spmi::CHNL_STATUS) return Spmi::STATUS_DONE;
        if (channelOffset == Spmi::CHNL_WDATA0) return state.channels[apid].wdata[0];
        if (channelOffset == Spmi::CHNL_WDATA1) return state.channels[apid].wdata[1];
        if (channelOffset == Spmi::CHNL_RDATA0) return state.channels[apid].rdata[0];
        if (channelOffset == Spmi::CHNL_RDATA1) return state.channels[apid].rdata[1];
        if (channelOffset == Spmi::PIC_ACC_ENABLE) return state.picAccEnable[apid];
        if (channelOffset == Spmi::PIC_IRQ_STATUS) return state.picIrqStatus[apid];

        return 0;
    }

    if (state.version < Spmi::VERSION_V7 && offset >= Spmi::LEGACY_BASE && offset < Spmi::LEGACY_BASE + Spmi::LEGACY_SIZE)
    {
        const Types::U64 windowOffset = offset - Spmi::LEGACY_BASE;
        const Types::U64 channel = windowOffset / Spmi::LEGACY_STRIDE;
        const Types::U64 channelOffset = windowOffset % Spmi::LEGACY_STRIDE;

        if (channel >= Spmi::MAX_CHANNELS) return 0;
        if (channelOffset == Spmi::CHNL_CMD) return state.channels[channel].cmd;
        if (channelOffset == Spmi::CHNL_CONFIG) return state.channels[channel].config;
        if (channelOffset == Spmi::CHNL_STATUS) return Spmi::STATUS_DONE;
        if (channelOffset == Spmi::CHNL_WDATA0) return state.channels[channel].wdata[0];
        if (channelOffset == Spmi::CHNL_WDATA1) return state.channels[channel].wdata[1];
        if (channelOffset == Spmi::CHNL_RDATA0) return state.channels[channel].rdata[0];
        if (channelOffset == Spmi::CHNL_RDATA1) return state.channels[channel].rdata[1];
    }

    return 0;
}

static void WriteLocked(Types::U64 offset, Types::U32 value)
{
    if (offset >= Spmi::MAPPING_TABLE_BASE && offset < Spmi::MAPPING_TABLE_END)
    {
        const Types::U64 index = (offset - Spmi::MAPPING_TABLE_BASE) / 4ull;
        if (index >= Spmi::MAPPING_TABLE_SIZE) return;

        state.mappingTable[index] = value;

        return;
    }

    if (offset >= Spmi::APID_MAP_BASE && offset < Spmi::APID_MAP_END)
    {
        const Types::U64 apid = (offset - Spmi::APID_MAP_BASE) / 4ull;

        state.apidMap[apid] = value;
        state.apidPpid[apid] = static_cast<Types::U16>((value >> Spmi::APID_MAP_PPID_SHIFT) & Spmi::APID_MAP_PPID_MASK);
        RebuildPpidLookupLocked();

        return;
    }

    if (offset >= Spmi::APID_OWNER_BASE && offset < Spmi::APID_OWNER_END)
    {
        state.apidOwner[(offset - Spmi::APID_OWNER_BASE) / 4ull] = value;
        return;
    }

    if (offset >= Spmi::OBSERVER_BASE && offset < Spmi::OBSERVER_BASE + Spmi::OBSERVER_SIZE)
    {
        const Types::U64 windowOffset = offset - Spmi::OBSERVER_BASE;
        const Types::U64 apid = windowOffset / Spmi::OBSERVER_STRIDE;
        const Types::U64 channelOffset = windowOffset % Spmi::OBSERVER_STRIDE;

        if (apid >= Spmi::MAX_CHANNELS) return;
        if (channelOffset != Spmi::CHNL_CMD) return;

        state.channels[apid].cmd = value;

        const Types::U32 opcode = (value >> Spmi::CMD_OPCODE_SHIFT) & Spmi::CMD_OPCODE_MASK;

        if (opcode == Spmi::OP_READ || opcode == Spmi::OP_EXT_READL || opcode == Spmi::OP_EXT_READ)
        {
            PmicReadV7Locked(static_cast<Types::U32>(apid), value, state.channels[apid].rdata[0],
                             state.channels[apid].rdata[1]);
        }

        state.channels[apid].status = Spmi::STATUS_DONE;

        return;
    }

    if (offset >= Spmi::CHANNEL_BASE && offset < Spmi::CHANNEL_BASE + Spmi::CHANNEL_WINDOW_SIZE)
    {
        const Types::U64 windowOffset = offset - Spmi::CHANNEL_BASE;
        const Types::U64 apid = windowOffset / Spmi::CHANNEL_STRIDE;
        const Types::U64 channelOffset = windowOffset % Spmi::CHANNEL_STRIDE;

        if (apid >= Spmi::MAX_CHANNELS) return;

        if (channelOffset == Spmi::CHNL_CMD)
        {
            state.channels[apid].cmd = value;

            const Types::U32 opcode = (value >> Spmi::CMD_OPCODE_SHIFT) & Spmi::CMD_OPCODE_MASK;

            if (opcode == Spmi::OP_WRITE || opcode == Spmi::OP_EXT_WRITEL || opcode == Spmi::OP_EXT_WRITE ||
                opcode == Spmi::OP_ZERO_WRITE)
            {
                PmicWriteV7Locked(static_cast<Types::U32>(apid), value, state.channels[apid].wdata[0],
                                  state.channels[apid].wdata[1]);
            }

            state.channels[apid].status = Spmi::STATUS_DONE;

            return;
        }

        if (channelOffset == Spmi::CHNL_WDATA0)
        {
            state.channels[apid].wdata[0] = value;
            return;
        }

        if (channelOffset == Spmi::CHNL_WDATA1)
        {
            state.channels[apid].wdata[1] = value;
            return;
        }

        if (channelOffset == Spmi::PIC_ACC_ENABLE)
        {
            state.picAccEnable[apid] = value;
            UpdateInterruptLocked();
            return;
        }

        if (channelOffset == Spmi::PIC_IRQ_CLEAR)
        {
            state.picIrqStatus[apid] &= ~value;

            if (state.picIrqStatus[apid] == 0) state.ownerAccStatus[apid / 32] &= ~(1u << (apid % 32));

            UpdateInterruptLocked();
        }

        return;
    }

    if (state.version < Spmi::VERSION_V7 && offset >= Spmi::LEGACY_BASE && offset < Spmi::LEGACY_BASE + Spmi::LEGACY_SIZE)
    {
        const Types::U64 windowOffset = offset - Spmi::LEGACY_BASE;
        const Types::U64 channel = windowOffset / Spmi::LEGACY_STRIDE;
        const Types::U64 channelOffset = windowOffset % Spmi::LEGACY_STRIDE;

        if (channel >= Spmi::MAX_CHANNELS) return;

        if (channelOffset == Spmi::CHNL_CMD)
        {
            state.channels[channel].cmd = value;

            const Types::U32 opcode = (value >> Spmi::CMD_OPCODE_SHIFT) & Spmi::CMD_OPCODE_MASK;

            if (opcode == Spmi::OP_READ || opcode == Spmi::OP_EXT_READL)
            {
                LegacyPmicReadLocked(value, state.channels[channel].rdata[0], state.channels[channel].rdata[1]);
            }
            else if (opcode == Spmi::OP_WRITE || opcode == Spmi::OP_EXT_WRITEL || opcode == Spmi::OP_EXT_WRITE)
            {
                LegacyPmicWriteLocked(value, state.channels[channel].wdata[0], state.channels[channel].wdata[1]);
            }

            state.channels[channel].status = Spmi::STATUS_DONE;

            return;
        }

        if (channelOffset == Spmi::CHNL_CONFIG)
        {
            state.channels[channel].config = value;
            return;
        }

        if (channelOffset == Spmi::CHNL_WDATA0)
        {
            state.channels[channel].wdata[0] = value;
            return;
        }

        if (channelOffset == Spmi::CHNL_WDATA1) state.channels[channel].wdata[1] = value;

        return;
    }

    LOG_DEBUG(Log::Category::Device, "spmi: unmodelled write @ 0x%llx = 0x%x", static_cast<unsigned long long>(offset), value);
}

static Types::U64 MmioRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    return Spmi::Read(offset, size, status);
}

static void MmioWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    Spmi::Write(offset, value, size, status);
}

Spmi::Config Spmi::DefaultConfig()
{
    Spmi::Config config;

    config.base = SocMap::SPMI_BASE;
    config.size = SocMap::SPMI_SIZE;
    config.interruptId = static_cast<Types::U32>(SocMap::SPMI_IRQ);
    config.registerMmio = true;

    const std::time_t wallClock = std::time(nullptr);
    const Types::U64 wallSeconds = wallClock > 0 ? static_cast<Types::U64>(wallClock) : 0ull;
    config.rtcEpochSeconds = wallSeconds > Spmi::RTC_POWER_ON_EPOCH ? wallSeconds - Spmi::RTC_POWER_ON_EPOCH : 0ull;

    return config;
}

Types::Status Spmi::Initialise(const Spmi::Config& config)
{
    activeConfig = config;

    AcquireGuard();
    BuildApidMapLocked();
    ReleaseGuard();

    interruptLine = Irq::Allocate(Gic::SPI_BASE + config.interruptId, "spmi");
    if (interruptLine == Irq::INVALID_LINE) LOG_WARN(Log::Category::Device, "spmi: no interrupt line available");

    Spmi::Reset();

    if (config.registerMmio)
    {
        Mmio::Region region;
        region.base = config.base;
        region.size = config.size;
        region.read = MmioRead;
        region.write = MmioWrite;
        region.context = nullptr;
        region.name = "spmi";

        const Types::Status status = Mmio::Register(region);
        if (!Types::IsOk(status))
        {
            LOG_ERROR(Log::Category::Device, "spmi: mmio registration failed (%s)", Types::StatusName(status));
            return status;
        }
    }

    LOG_INFO(Log::Category::Device, "spmi: pmic arbiter v7 at 0x%llx irq %u", static_cast<unsigned long long>(config.base),
             config.interruptId);

    return Types::Status::Ok;
}

void Spmi::Shutdown()
{
    AcquireGuard();

    state.irqAsserted = false;

    for (Types::U32 apid = 0; apid < Spmi::MAX_CHANNELS; ++apid)
    {
        state.picAccEnable[apid] = 0;
        state.picIrqStatus[apid] = 0;
    }

    for (Types::U32 word = 0; word < Spmi::ACC_STATUS_WORDS; ++word)
    {
        state.ownerAccStatus[word] = 0;
    }

    ReleaseGuard();

    interruptLine = Irq::INVALID_LINE;
}

void Spmi::Reset()
{
    AcquireGuard();

    state.version = Spmi::VERSION_V7;
    state.features = Spmi::MAX_CHANNELS;
    state.features1 = 0;

    for (Types::U32 apid = 0; apid < Spmi::MAX_CHANNELS; ++apid)
    {
        state.channels[apid].cmd = 0;
        state.channels[apid].config = 0;
        state.channels[apid].status = Spmi::STATUS_DONE;
        state.channels[apid].wdata[0] = 0;
        state.channels[apid].wdata[1] = 0;
        state.channels[apid].rdata[0] = 0;
        state.channels[apid].rdata[1] = 0;
        state.picAccEnable[apid] = 0;
        state.picIrqStatus[apid] = 0;
    }

    for (Types::U32 word = 0; word < Spmi::ACC_STATUS_WORDS; ++word)
    {
        state.ownerAccStatus[word] = 0;
    }

    for (Types::U32 index = 0; index < Spmi::MAPPING_TABLE_SIZE; ++index)
    {
        state.mappingTable[index] = index;
    }

    state.irqAsserted = false;

    PmicPbs::Reset();
    InitPmicDefaultsLocked();

    ReleaseGuard();

    if (interruptLine != Irq::INVALID_LINE) Irq::SetLevel(interruptLine, false);
}

Irq::Line Spmi::InterruptLine()
{
    return interruptLine;
}

bool Spmi::InterruptPending()
{
    AcquireGuard();
    const bool pending = state.irqAsserted;
    ReleaseGuard();

    return pending;
}

Types::U64 Spmi::Read(Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    if (offset >= activeConfig.size)
    {
        status = Types::Status::Unmapped;
        return 0;
    }

    const Types::U64 alignedOffset = offset & ~static_cast<Types::U64>(3);

    AcquireGuard();
    const Types::U64 value = ReadLocked(alignedOffset);
    ReleaseGuard();

    return value;
}

void Spmi::Write(Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    if (offset >= activeConfig.size)
    {
        status = Types::Status::Unmapped;
        return;
    }

    const Types::U64 alignedOffset = offset & ~static_cast<Types::U64>(3);

    AcquireGuard();
    WriteLocked(alignedOffset, static_cast<Types::U32>(value & 0xFFFFFFFFull));
    ReleaseGuard();
}

Types::U16 Spmi::MakePpid(Types::U32 sid, Types::U32 periph)
{
    return static_cast<Types::U16>(((sid & 0xFu) << 8) | (periph & 0xFFu));
}

Types::U16 Spmi::ApidToPpid(Types::U32 apid)
{
    if (apid >= Spmi::MAX_CHANNELS) return 0;

    AcquireGuard();
    const Types::U16 ppid = ApidToPpidLocked(apid);
    ReleaseGuard();

    return ppid;
}

Types::U16 Spmi::PpidToApid(Types::U16 ppid)
{
    if (ppid >= Spmi::PPID_COUNT) return Spmi::APID_INVALID;

    AcquireGuard();
    const Types::U16 apid = PpidToApidLocked(ppid);
    ReleaseGuard();

    return apid;
}

Types::U8 Spmi::PeripheralRegister(Types::U32 sid, Types::U32 periph, Types::U32 reg)
{
    if (sid >= Spmi::MAX_SLAVES || periph >= Spmi::MAX_PERIPHS || reg >= Spmi::PERIPH_SIZE) return 0;

    AcquireGuard();
    const Types::U8 value = state.pmicRegs[sid][periph][reg];
    ReleaseGuard();

    return value;
}

bool Spmi::SetPeripheralRegister(Types::U32 sid, Types::U32 periph, Types::U32 reg, Types::U8 value)
{
    if (sid >= Spmi::MAX_SLAVES || periph >= Spmi::MAX_PERIPHS || reg >= Spmi::PERIPH_SIZE) return false;

    AcquireGuard();
    state.pmicRegs[sid][periph][reg] = value;
    ReleaseGuard();

    return true;
}

bool Spmi::RaisePeripheralInterrupt(Types::U32 sid, Types::U32 periph, Types::U32 irqId)
{
    if (sid >= Spmi::MAX_SLAVES || periph >= Spmi::MAX_PERIPHS || irqId >= 8) return false;

    AcquireGuard();
    RaisePeriphIrqLocked(sid, periph, irqId);
    ReleaseGuard();

    return true;
}

bool Spmi::LowerPeripheralInterrupt(Types::U32 sid, Types::U32 periph, Types::U32 irqId)
{
    if (sid >= Spmi::MAX_SLAVES || periph >= Spmi::MAX_PERIPHS || irqId >= 8) return false;

    AcquireGuard();
    LowerPeriphIrqLocked(sid, periph, irqId);
    ReleaseGuard();

    return true;
}

void Spmi::SetPowerKey(bool pressed)
{
    if (pressed) Spmi::RaisePeripheralInterrupt(Spmi::PON_SID, Spmi::PON_PERIPH, Spmi::PON_KPDPWR_IRQ);
    else Spmi::LowerPeripheralInterrupt(Spmi::PON_SID, Spmi::PON_PERIPH, Spmi::PON_KPDPWR_IRQ);
}

void Spmi::SetVolumeDownKey(bool pressed)
{
    if (pressed) Spmi::RaisePeripheralInterrupt(Spmi::PON_SID, Spmi::PON_PERIPH, Spmi::PON_RESIN_IRQ);
    else Spmi::LowerPeripheralInterrupt(Spmi::PON_SID, Spmi::PON_PERIPH, Spmi::PON_RESIN_IRQ);
}

void Spmi::SetVolumeUpKey(bool pressed)
{
    if (pressed) Spmi::LowerPeripheralInterrupt(Spmi::VOLUME_UP_SID, Spmi::VOLUME_UP_PERIPH, Spmi::GPIO_INPUT_IRQ);
    else Spmi::RaisePeripheralInterrupt(Spmi::VOLUME_UP_SID, Spmi::VOLUME_UP_PERIPH, Spmi::GPIO_INPUT_IRQ);
}

Types::U32 Spmi::AccumulatorEnable(Types::U32 apid)
{
    if (apid >= Spmi::MAX_CHANNELS) return 0;

    AcquireGuard();
    const Types::U32 value = state.picAccEnable[apid];
    ReleaseGuard();

    return value;
}

Types::U32 Spmi::AccumulatorStatus(Types::U32 apid)
{
    if (apid >= Spmi::MAX_CHANNELS) return 0;

    AcquireGuard();
    const Types::U32 value = state.picIrqStatus[apid];
    ReleaseGuard();

    return value;
}

Types::U32 Spmi::OwnerAccumulator(Types::U32 word)
{
    if (word >= Spmi::ACC_STATUS_WORDS) return 0;

    AcquireGuard();
    const Types::U32 value = state.ownerAccStatus[word];
    ReleaseGuard();

    return value;
}

bool Spmi::SlaveIsPopulated(Types::U32 sid)
{
    for (Types::U32 index = 0; index < BOARD_PPID_COUNT; ++index)
    {
        if (static_cast<Types::U32>(BOARD_PPIDS[index] >> 8) == sid) return true;
    }

    return false;
}

bool Spmi::PeripheralIsDeclared(Types::U32 sid, Types::U32 periph)
{
    bool sidPresent = false;

    for (Types::U32 index = 0; index < BOARD_PPID_COUNT; ++index)
    {
        if (BOARD_PPIDS[index] == Spmi::MakePpid(sid, periph)) return true;
        if (static_cast<Types::U32>(BOARD_PPIDS[index] >> 8) == sid) sidPresent = true;
    }

    if (!sidPresent) return false;

    for (Types::U32 index = 0; index < WALKED_RANGE_COUNT; ++index)
    {
        const Types::U32 first = WALKED_RANGES[index].first;
        const Types::U32 last = WALKED_RANGES[index].last;

        if (periph >= first && periph <= last) return true;
    }

    return false;
}

void Spmi::SaveState(Spmi::SavedState& saved)
{
    AcquireGuard();

    saved.rtcEpochSeconds = activeConfig.rtcEpochSeconds;
    saved.version = state.version;
    saved.features = state.features;
    saved.features1 = state.features1;
    saved.irqAsserted = state.irqAsserted ? 1u : 0u;

    for (Types::U32 index = 0; index < Spmi::MAX_CHANNELS; ++index)
    {
        saved.channels[index].cmd = state.channels[index].cmd;
        saved.channels[index].config = state.channels[index].config;
        saved.channels[index].status = state.channels[index].status;
        saved.channels[index].wdata[0] = state.channels[index].wdata[0];
        saved.channels[index].wdata[1] = state.channels[index].wdata[1];
        saved.channels[index].rdata[0] = state.channels[index].rdata[0];
        saved.channels[index].rdata[1] = state.channels[index].rdata[1];

        saved.picAccEnable[index] = state.picAccEnable[index];
        saved.picIrqStatus[index] = state.picIrqStatus[index];
        saved.apidPpid[index] = state.apidPpid[index];
        saved.apidMap[index] = state.apidMap[index];
        saved.apidOwner[index] = state.apidOwner[index];
    }

    PmicPbs::SaveState(saved.pbs);

    for (Types::U32 index = 0; index < Spmi::MAPPING_TABLE_SIZE; ++index) saved.mappingTable[index] = state.mappingTable[index];

    for (Types::U32 index = 0; index < Spmi::ACC_STATUS_WORDS; ++index) saved.ownerAccStatus[index] = state.ownerAccStatus[index];

    for (Types::U32 index = 0; index < Spmi::PPID_COUNT; ++index) saved.ppidApid[index] = state.ppidApid[index];

    for (Types::U32 sid = 0; sid < Spmi::MAX_SLAVES; ++sid)
    {
        for (Types::U32 periph = 0; periph < Spmi::MAX_PERIPHS; ++periph)
        {
            for (Types::U32 reg = 0; reg < Spmi::PERIPH_SIZE; ++reg)
            {
                saved.pmicRegs[sid][periph][reg] = state.pmicRegs[sid][periph][reg];
            }
        }
    }

    ReleaseGuard();
}

bool Spmi::RestoreState(const Spmi::SavedState& saved)
{
    AcquireGuard();

    for (Types::U32 index = 0; index < Spmi::MAX_CHANNELS; ++index)
    {
        if (saved.apidPpid[index] >= Spmi::PPID_COUNT)
        {
            ReleaseGuard();
            return false;
        }
    }

    for (Types::U32 index = 0; index < Spmi::PPID_COUNT; ++index)
    {
        if (saved.ppidApid[index] != Spmi::APID_INVALID && saved.ppidApid[index] >= Spmi::MAX_CHANNELS)
        {
            ReleaseGuard();
            return false;
        }
    }

    activeConfig.rtcEpochSeconds = saved.rtcEpochSeconds;

    if (activeConfig.rtcEpochSeconds > Spmi::RTC_POWER_ON_EPOCH) activeConfig.rtcEpochSeconds -= Spmi::RTC_POWER_ON_EPOCH;

    state.version = saved.version;
    state.features = saved.features;
    state.features1 = saved.features1;
    state.irqAsserted = saved.irqAsserted != 0;

    for (Types::U32 index = 0; index < Spmi::MAX_CHANNELS; ++index)
    {
        state.channels[index].cmd = saved.channels[index].cmd;
        state.channels[index].config = saved.channels[index].config;
        state.channels[index].status = saved.channels[index].status;
        state.channels[index].wdata[0] = saved.channels[index].wdata[0];
        state.channels[index].wdata[1] = saved.channels[index].wdata[1];
        state.channels[index].rdata[0] = saved.channels[index].rdata[0];
        state.channels[index].rdata[1] = saved.channels[index].rdata[1];

        state.picAccEnable[index] = saved.picAccEnable[index];
        state.picIrqStatus[index] = saved.picIrqStatus[index];
        state.apidPpid[index] = saved.apidPpid[index];
        state.apidMap[index] = saved.apidMap[index];
        state.apidOwner[index] = saved.apidOwner[index];
    }

    PmicPbs::RestoreState(saved.pbs);

    for (Types::U32 index = 0; index < Spmi::MAPPING_TABLE_SIZE; ++index) state.mappingTable[index] = saved.mappingTable[index];

    for (Types::U32 index = 0; index < Spmi::ACC_STATUS_WORDS; ++index) state.ownerAccStatus[index] = saved.ownerAccStatus[index];

    for (Types::U32 index = 0; index < Spmi::PPID_COUNT; ++index) state.ppidApid[index] = saved.ppidApid[index];

    for (Types::U32 sid = 0; sid < Spmi::MAX_SLAVES; ++sid)
    {
        for (Types::U32 periph = 0; periph < Spmi::MAX_PERIPHS; ++periph)
        {
            for (Types::U32 reg = 0; reg < Spmi::PERIPH_SIZE; ++reg)
            {
                state.pmicRegs[sid][periph][reg] = saved.pmicRegs[sid][periph][reg];
            }
        }
    }

    ReleaseGuard();

    return true;
}
