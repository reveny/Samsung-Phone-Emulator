#include "Gic.hpp"

#include "Exception.hpp"
#include "Irq.hpp"
#include "Log.hpp"
#include "Memory.hpp"
#include "Mmio.hpp"

#include <atomic>
#include <mutex>

static constexpr Types::U32 GICD_CTLR_ENABLE_GRP0 = 1u << 0;
static constexpr Types::U32 GICD_CTLR_ENABLE_GRP1 = 1u << 1;
static constexpr Types::U32 GICD_CTLR_ARE = 1u << 4;
static constexpr Types::U32 GICD_CTLR_DS = 1u << 6;
static constexpr Types::U32 GICD_CTLR_WRITABLE = GICD_CTLR_ENABLE_GRP0 | GICD_CTLR_ENABLE_GRP1 | GICD_CTLR_ARE;
static constexpr Types::U32 GICD_IIDR_VALUE = 0x0100043Bu;
static constexpr Types::U32 GICR_IIDR_VALUE = 0x0100043Bu;
static constexpr Types::U32 GITS_IIDR_VALUE = 0x0100043Bu;

static constexpr Types::U64 GICD_CTLR = 0x0000;
static constexpr Types::U64 GICD_TYPER = 0x0004;
static constexpr Types::U64 GICD_IIDR = 0x0008;
static constexpr Types::U64 GICD_TYPER2 = 0x000C;
static constexpr Types::U64 GICD_STATUSR = 0x0010;
static constexpr Types::U64 GICD_SETSPI_NSR = 0x0040;
static constexpr Types::U64 GICD_CLRSPI_NSR = 0x0048;
static constexpr Types::U64 GICD_IGROUPR = 0x0080;
static constexpr Types::U64 GICD_ISENABLER = 0x0100;
static constexpr Types::U64 GICD_ICENABLER = 0x0180;
static constexpr Types::U64 GICD_ISPENDR = 0x0200;
static constexpr Types::U64 GICD_ICPENDR = 0x0280;
static constexpr Types::U64 GICD_ISACTIVER = 0x0300;
static constexpr Types::U64 GICD_ICACTIVER = 0x0380;
static constexpr Types::U64 GICD_IPRIORITYR = 0x0400;
static constexpr Types::U64 GICD_ITARGETSR = 0x0800;
static constexpr Types::U64 GICD_ICFGR = 0x0C00;
static constexpr Types::U64 GICD_IGRPMODR = 0x0D00;
static constexpr Types::U64 GICD_NSACR = 0x0E00;
static constexpr Types::U64 GICD_SGIR = 0x0F00;
static constexpr Types::U64 GICD_IROUTER = 0x6000;
static constexpr Types::U64 GICD_IROUTER_END = 0x8000;
static constexpr Types::U64 GICD_PIDR2 = 0xFFE8;

static constexpr Types::U64 GICR_CTLR = 0x0000;
static constexpr Types::U64 GICR_IIDR = 0x0004;
static constexpr Types::U64 GICR_TYPER = 0x0008;
static constexpr Types::U64 GICR_STATUSR = 0x0010;
static constexpr Types::U64 GICR_WAKER = 0x0014;
static constexpr Types::U64 GICR_SETLPIR = 0x0040;
static constexpr Types::U64 GICR_CLRLPIR = 0x0048;
static constexpr Types::U64 GICR_PROPBASER = 0x0070;
static constexpr Types::U64 GICR_PENDBASER = 0x0078;
static constexpr Types::U64 GICR_INVLPIR = 0x00A0;
static constexpr Types::U64 GICR_INVALLR = 0x00B0;
static constexpr Types::U64 GICR_SYNCR = 0x00C0;
static constexpr Types::U64 GICR_PIDR2 = 0xFFE8;

static constexpr Types::U64 GICR_IGROUPR0 = 0x0080;
static constexpr Types::U64 GICR_ISENABLER0 = 0x0100;
static constexpr Types::U64 GICR_ICENABLER0 = 0x0180;
static constexpr Types::U64 GICR_ISPENDR0 = 0x0200;
static constexpr Types::U64 GICR_ICPENDR0 = 0x0280;
static constexpr Types::U64 GICR_ISACTIVER0 = 0x0300;
static constexpr Types::U64 GICR_ICACTIVER0 = 0x0380;
static constexpr Types::U64 GICR_IPRIORITYR = 0x0400;
static constexpr Types::U64 GICR_ICFGR0 = 0x0C00;
static constexpr Types::U64 GICR_ICFGR1 = 0x0C04;
static constexpr Types::U64 GICR_IGRPMODR0 = 0x0D00;

static constexpr Types::U64 GITS_CTLR = 0x0000;
static constexpr Types::U64 GITS_IIDR = 0x0004;
static constexpr Types::U64 GITS_TYPER = 0x0008;
static constexpr Types::U64 GITS_CBASER = 0x0080;
static constexpr Types::U64 GITS_CWRITER = 0x0088;
static constexpr Types::U64 GITS_CREADR = 0x0090;
static constexpr Types::U64 GITS_BASER = 0x0100;
static constexpr Types::U64 GITS_PIDR2 = 0xFFE8;

static constexpr Types::U32 GITS_CMD_MOVI = 0x01;
static constexpr Types::U32 GITS_CMD_INT = 0x03;
static constexpr Types::U32 GITS_CMD_CLEAR = 0x04;
static constexpr Types::U32 GITS_CMD_SYNC = 0x05;
static constexpr Types::U32 GITS_CMD_MAPD = 0x08;
static constexpr Types::U32 GITS_CMD_MAPC = 0x09;
static constexpr Types::U32 GITS_CMD_MAPTI = 0x0A;
static constexpr Types::U32 GITS_CMD_MAPI = 0x0B;
static constexpr Types::U32 GITS_CMD_INV = 0x0C;
static constexpr Types::U32 GITS_CMD_INVALL = 0x0D;
static constexpr Types::U32 GITS_CMD_DISCARD = 0x0F;

static constexpr Types::U32 ICC_CTLR_CBPR = 1u << 0;
static constexpr Types::U32 ICC_CTLR_EOIMODE = 1u << 1;
static constexpr Types::U32 ICC_CTLR_WRITABLE = ICC_CTLR_CBPR | ICC_CTLR_EOIMODE;
static constexpr Types::U32 ICC_CTLR_EL3_WRITABLE = 0x0002007Fu;
static constexpr Types::U32 ICC_SRE_SRE = 1u << 0;
static constexpr Types::U32 ICC_SRE_DFB = 1u << 1;
static constexpr Types::U32 ICC_SRE_DIB = 1u << 2;
static constexpr Types::U32 ICC_SRE_ENABLE = 1u << 3;
static constexpr Types::U32 ICC_SRE_EL1_MASK = ICC_SRE_SRE | ICC_SRE_DFB | ICC_SRE_DIB;
static constexpr Types::U32 ICC_SRE_EL2_MASK = ICC_SRE_EL1_MASK | ICC_SRE_ENABLE;
static constexpr Types::U32 ICC_SRE_EL3_VALUE = ICC_SRE_EL2_MASK;
static constexpr Types::U32 ICH_LIST_REGISTER_COUNT = 4;
static constexpr Types::U32 ICH_PRIORITY_BITS = 5;
static constexpr Types::U32 ICH_PREEMPTION_BITS = 5;
static constexpr Types::U32 ICH_ID_BITS_FIELD = 1;
static constexpr Types::U32 ICH_ACTIVE_PRIORITY_COUNT = 1u << (ICH_PREEMPTION_BITS - 5);
static constexpr Types::U32 ICH_VTR_TDS = 1u << 19;
static constexpr Types::U32 ICH_VTR_A3V = 1u << 21;
static constexpr Types::U32 ICH_VTR_IDBITS_SHIFT = 23;
static constexpr Types::U32 ICH_VTR_PREBITS_SHIFT = 26;
static constexpr Types::U32 ICH_VTR_PRIBITS_SHIFT = 29;
static constexpr Types::U32 ICH_VTR_VALUE = (ICH_LIST_REGISTER_COUNT - 1) | ICH_VTR_TDS | ICH_VTR_A3V
    | (ICH_ID_BITS_FIELD << ICH_VTR_IDBITS_SHIFT) | ((ICH_PREEMPTION_BITS - 1) << ICH_VTR_PREBITS_SHIFT)
    | ((ICH_PRIORITY_BITS - 1) << ICH_VTR_PRIBITS_SHIFT);
static constexpr Types::U32 ICH_HCR_WRITABLE = 0xFFu | (0x1Fu << 10) | (0x1Fu << 27);
static constexpr Types::U32 ICH_VMCR_VFIQEN = 1u << 3;
static constexpr Types::U32 ICH_VMCR_WRITABLE = 0x3u | (1u << 4) | (1u << 9) | (0x7u << 18) | (0x7u << 21) | (0xFFu << 24);
static constexpr Types::U64 ICH_LR_STATE_MASK = Types::U64(3) << 62;
static constexpr Types::U64 ICH_LR_HW = Types::U64(1) << 61;
static constexpr Types::U64 ICH_LR_EOI = Types::U64(1) << 41;
static constexpr Types::U8 EXCEPTION_LEVEL_MASK = 3;
static constexpr Types::U32 GICR_CTLR_ENABLE_LPIS = 1u << 0;
static constexpr Types::U32 GITS_CTLR_ENABLED = 1u << 0;
static constexpr Types::U32 GITS_CTLR_QUIESCENT = 1u << 31;
static constexpr Types::U64 GITS_BASER_READ_ONLY = 0x07FF000000000000ull;
static constexpr Types::U32 ID_AA64PFR0_GIC_SHIFT = 24;
static constexpr Types::U64 ID_AA64PFR0_GIC_MASK = Types::U64(0xF) << ID_AA64PFR0_GIC_SHIFT;
static constexpr Types::U64 ID_AA64PFR0_GIC_SYSREG = 1;
static constexpr Types::U32 PRIORITY_BIT_SHIFT = 3;
static constexpr Types::U32 PIDR2_ARCH_GICV3 = 0x30;

static constexpr Types::U32 SYSREG_SLOT_COUNT = 40;

struct SysRegSlot
{
    SysReg::Encoding encoding;
    Types::U32 packed;
    const char* name;
};

struct CoreState
{
    Types::U64 mpidr;

    bool enabled[Gic::PRIVATE_LIMIT];
    bool pending[Gic::PRIVATE_LIMIT];
    bool active[Gic::PRIVATE_LIMIT];
    bool level[Gic::PRIVATE_LIMIT];
    bool group1[Gic::PRIVATE_LIMIT];
    bool edge[Gic::PRIVATE_LIMIT];
    Types::U8 priority[Gic::PRIVATE_LIMIT];

    Types::U32 pmr;
    Types::U32 bpr0;
    Types::U32 bpr1;
    Types::U32 iccCtlr;
    Types::U32 iccCtlrEl3;
    Types::U32 sre;
    Types::U32 sreEl2;
    Types::U32 sreEl3;
    Types::U32 ichHcr;
    Types::U32 ichVmcr;
    Types::U32 ichAp0r[ICH_ACTIVE_PRIORITY_COUNT];
    Types::U32 ichAp1r[ICH_ACTIVE_PRIORITY_COUNT];
    Types::U64 ichLr[ICH_LIST_REGISTER_COUNT];
    bool grpEnable0;
    bool grpEnable1;

    Types::U32 activePriority[Gic::MAX_ACTIVE_DEPTH];
    Types::U32 activeGroup[Gic::MAX_ACTIVE_DEPTH];
    Types::U32 activeDepth;

    Types::U32 rdCtlr;
    Types::U32 waker;
    Types::U64 propBaser;
    Types::U64 pendBaser;

    std::atomic<Types::U32> hintGroup0;
    std::atomic<Types::U32> hintGroup1;
    std::atomic<bool> irqAsserted;
    std::atomic<bool> fiqAsserted;
};

struct ItsDevice
{
    Types::U32 deviceId;
    Types::U64 ittAddress;
    Types::U32 eventBits;
    bool valid;
};

struct ItsCollection
{
    Types::U32 targetCore;
    bool valid;
};

struct ItsMapping
{
    Types::U32 deviceId;
    Types::U32 eventId;
    Types::U32 interruptId;
    Types::U32 collectionId;
    bool valid;
    bool occupied;
};

static std::mutex gicLock;

static Gic::Config activeConfig;
static bool initialised = false;
static Types::U32 coreCount = 0;

static Types::U32 gicdCtlr = 0;

static bool sharedEnabled[Gic::SHARED_ID_COUNT];
static bool sharedPending[Gic::SHARED_ID_COUNT];
static bool sharedActive[Gic::SHARED_ID_COUNT];
static bool sharedLevel[Gic::SHARED_ID_COUNT];
static bool sharedGroup1[Gic::SHARED_ID_COUNT];
static bool sharedEdge[Gic::SHARED_ID_COUNT];
static Types::U8 sharedPriority[Gic::SHARED_ID_COUNT];
static Types::U64 sharedRouter[Gic::SHARED_ID_COUNT];
static Types::U32 sharedTarget[Gic::SHARED_ID_COUNT];

static CoreState cores[Gic::MAX_CORES];

static bool lpiEnabled[Gic::LPI_COUNT];
static bool lpiPending[Gic::LPI_COUNT];
static Types::U8 lpiPriority[Gic::LPI_COUNT];
static Types::U8 lpiTarget[Gic::LPI_COUNT];
static Types::U32 lpiPendingCount = 0;

static Types::U32 itsCtlr = 0;
static Types::U64 itsCbaser = 0;
static Types::U64 itsCwriter = 0;
static Types::U64 itsCreadr = 0;
static Types::U64 itsBaser[Gic::ITS_BASER_COUNT];
static ItsDevice itsDevices[Gic::ITS_DEVICE_SLOTS];
static ItsCollection itsCollections[Gic::ITS_COLLECTION_SLOTS];
static ItsMapping itsMappings[Gic::ITS_MAPPING_SLOTS];

static SysRegSlot sysRegSlots[SYSREG_SLOT_COUNT];
static Types::U32 sysRegCount = 0;
static Types::U64 idAa64pfr0Base = 0;

static Types::U64 BuildGicdTyper()
{
    Types::U64 value = 31;

    value |= Types::U64(7) << 5;
    value |= Types::U64(1) << 17;
    value |= Types::U64(13) << 19;
    value |= Types::U64(1) << 24;

    return value;
}

static Types::U64 BuildGitsTyper()
{
    Types::U64 value = 1;

    value |= Types::U64(3) << 4;
    value |= Types::U64(31) << 8;
    value |= Types::U64(15) << 13;
    value |= Types::U64(15) << 24;

    return value;
}

static Types::U32 MaskPriority(Types::U32 value)
{
    return value & Gic::PRIORITY_MASK;
}

static bool IsSharedId(Types::U32 interruptId)
{
    return interruptId >= Gic::SPI_BASE && interruptId < Gic::SPI_LIMIT;
}

static bool IsPrivateId(Types::U32 interruptId)
{
    return interruptId < Gic::PRIVATE_LIMIT;
}

static bool IsLpiId(Types::U32 interruptId)
{
    return interruptId >= Gic::LPI_BASE && interruptId < Gic::LPI_LIMIT;
}

static Types::U64 AffinityOfMpidr(Types::U64 mpidr)
{
    const Types::U64 aff0 = mpidr & 0xFF;
    const Types::U64 aff1 = (mpidr >> 8) & 0xFF;
    const Types::U64 aff2 = (mpidr >> 16) & 0xFF;
    const Types::U64 aff3 = (mpidr >> 32) & 0xFF;

    return aff0 | (aff1 << 8) | (aff2 << 16) | (aff3 << 32);
}

static Types::U64 PackedAffinity(Types::U64 mpidr)
{
    const Types::U64 aff0 = mpidr & 0xFF;
    const Types::U64 aff1 = (mpidr >> 8) & 0xFF;
    const Types::U64 aff2 = (mpidr >> 16) & 0xFF;
    const Types::U64 aff3 = (mpidr >> 32) & 0xFF;

    return aff0 | (aff1 << 8) | (aff2 << 16) | (aff3 << 24);
}

static Types::U32 ResolveRoute(Types::U64 router)
{
    if ((router & (Types::U64(1) << 31)) != 0) return 0;

    const Types::U64 wanted = router & 0x000000FF00FFFFFFull;

    for (Types::U32 index = 0; index < coreCount; ++index)
    {
        if (AffinityOfMpidr(cores[index].mpidr) == wanted) return index;
    }

    return Gic::MAX_CORES;
}

static void RefreshRouting()
{
    for (Types::U32 id = Gic::SPI_BASE; id < Gic::SPI_LIMIT; ++id)
    {
        sharedTarget[id] = ResolveRoute(sharedRouter[id]);
    }
}

static Types::U32 GroupPriorityMask(Types::U32 binaryPoint)
{
    const Types::U32 shift = (binaryPoint + 1) & 7;

    return (0xFFu << shift) & 0xFFu;
}

static Types::U32 RunningPriority(const CoreState& core)
{
    if (core.activeDepth == 0) return Gic::IDLE_PRIORITY;

    return core.activePriority[core.activeDepth - 1];
}

static Types::U32 BinaryPointFor(const CoreState& core, bool group1)
{
    if (!group1) return core.bpr0;
    if ((core.iccCtlr & ICC_CTLR_CBPR) != 0) return core.bpr0;

    return core.bpr1;
}

static bool Preempts(const CoreState& core, Types::U32 priority, bool group1)
{
    const Types::U32 running = RunningPriority(core);
    if (running == Gic::IDLE_PRIORITY) return true;

    const Types::U32 mask = GroupPriorityMask(BinaryPointFor(core, group1));

    return (priority & mask) < (running & mask);
}

static Types::U32 PriorityOfId(Types::U32 coreIndex, Types::U32 interruptId)
{
    if (IsPrivateId(interruptId)) return MaskPriority(cores[coreIndex].priority[interruptId]);
    if (IsSharedId(interruptId)) return MaskPriority(sharedPriority[interruptId]);
    if (IsLpiId(interruptId)) return MaskPriority(lpiPriority[interruptId - Gic::LPI_BASE]);

    return Gic::IDLE_PRIORITY;
}

static void ConsiderCandidate(Types::U32 candidateId, Types::U32 candidatePriority, Types::U32& bestId, Types::U32& bestPriority)
{
    if (candidatePriority > bestPriority) return;
    if (candidatePriority == bestPriority && candidateId >= bestId) return;

    bestId = candidateId;
    bestPriority = candidatePriority;
}

static Types::U32 SelectCandidate(Types::U32 coreIndex, bool group1, Types::U32& outPriority)
{
    CoreState& core = cores[coreIndex];
    Types::U32 bestId = Gic::SPURIOUS_ID;
    Types::U32 bestPriority = Gic::IDLE_PRIORITY;

    for (Types::U32 id = 0; id < Gic::PRIVATE_LIMIT; ++id)
    {
        if (!core.pending[id]) continue;
        if (!core.enabled[id]) continue;
        if (core.active[id]) continue;
        if (core.group1[id] != group1) continue;

        ConsiderCandidate(id, MaskPriority(core.priority[id]), bestId, bestPriority);
    }

    const bool sharedGroupEnabled = group1 ? ((gicdCtlr & GICD_CTLR_ENABLE_GRP1) != 0) : ((gicdCtlr & GICD_CTLR_ENABLE_GRP0) != 0);

    if (sharedGroupEnabled)
    {
        for (Types::U32 id = Gic::SPI_BASE; id < Gic::SPI_LIMIT; ++id)
        {
            if (!sharedPending[id]) continue;
            if (!sharedEnabled[id]) continue;
            if (sharedActive[id]) continue;
            if (sharedGroup1[id] != group1) continue;
            if (sharedTarget[id] != coreIndex) continue;

            ConsiderCandidate(id, MaskPriority(sharedPriority[id]), bestId, bestPriority);
        }
    }

    if (group1 && sharedGroupEnabled && lpiPendingCount != 0 && (core.rdCtlr & GICR_CTLR_ENABLE_LPIS) != 0)
    {
        for (Types::U32 index = 0; index < Gic::LPI_COUNT; ++index)
        {
            if (!lpiPending[index]) continue;
            if (!lpiEnabled[index]) continue;
            if (lpiTarget[index] != coreIndex) continue;

            ConsiderCandidate(Gic::LPI_BASE + index, MaskPriority(lpiPriority[index]), bestId, bestPriority);
        }
    }

    outPriority = bestPriority;

    return bestId;
}

static void RecomputeCore(Types::U32 coreIndex)
{
    CoreState& core = cores[coreIndex];

    Types::U32 priority0 = Gic::IDLE_PRIORITY;
    Types::U32 priority1 = Gic::IDLE_PRIORITY;
    const Types::U32 candidate0 = SelectCandidate(coreIndex, false, priority0);
    const Types::U32 candidate1 = SelectCandidate(coreIndex, true, priority1);

    bool signal0 = candidate0 != Gic::SPURIOUS_ID && core.grpEnable0;
    bool signal1 = candidate1 != Gic::SPURIOUS_ID && core.grpEnable1;

    if (signal0 && priority0 >= MaskPriority(core.pmr)) signal0 = false;
    if (signal1 && priority1 >= MaskPriority(core.pmr)) signal1 = false;
    if (signal0 && !Preempts(core, priority0, false)) signal0 = false;
    if (signal1 && !Preempts(core, priority1, true)) signal1 = false;

    core.hintGroup0.store(signal0 ? candidate0 : Gic::SPURIOUS_ID, std::memory_order_release);
    core.hintGroup1.store(signal1 ? candidate1 : Gic::SPURIOUS_ID, std::memory_order_release);

    const bool previousFiq = core.fiqAsserted.exchange(signal0, std::memory_order_acq_rel);
    const bool previousIrq = core.irqAsserted.exchange(signal1, std::memory_order_acq_rel);

    if (previousFiq != signal0) Exception::SetPendingFiq(coreIndex, signal0);
    if (previousIrq != signal1) Exception::SetPendingIrq(coreIndex, signal1);
}

static void RecomputeAll()
{
    for (Types::U32 index = 0; index < coreCount; ++index)
    {
        RecomputeCore(index);
    }
}

static void SetSharedLevelLocked(Types::U32 interruptId, bool level)
{
    if (!IsSharedId(interruptId)) return;

    sharedLevel[interruptId] = level;

    if (sharedEdge[interruptId])
    {
        if (level) sharedPending[interruptId] = true;
    }
    else
    {
        sharedPending[interruptId] = level;
    }
}

static void SetPrivateLevelLocked(Types::U32 coreIndex, Types::U32 interruptId, bool level)
{
    CoreState& core = cores[coreIndex];
    core.level[interruptId] = level;

    if (core.edge[interruptId])
    {
        if (level) core.pending[interruptId] = true;
    }
    else
    {
        core.pending[interruptId] = level;
    }
}

static void PushActivePriority(CoreState& core, Types::U32 priority, bool group1)
{
    if (core.activeDepth >= Gic::MAX_ACTIVE_DEPTH) return;

    core.activePriority[core.activeDepth] = priority;
    core.activeGroup[core.activeDepth] = group1 ? 1u : 0u;
    ++core.activeDepth;
}

static bool PopActivePriority(CoreState& core, bool group1)
{
    if (core.activeDepth == 0) return false;
    if (core.activeGroup[core.activeDepth - 1] != (group1 ? 1u : 0u)) return false;

    --core.activeDepth;

    return true;
}

static Types::U32 ActivePriorityBits(const CoreState& core, bool group1)
{
    Types::U32 value = 0;

    for (Types::U32 index = 0; index < core.activeDepth; ++index)
    {
        if (core.activeGroup[index] != (group1 ? 1u : 0u)) continue;

        value |= 1u << (MaskPriority(core.activePriority[index]) >> PRIORITY_BIT_SHIFT);
    }

    return value;
}

static bool IsActiveLocked(Types::U32 coreIndex, Types::U32 interruptId)
{
    if (IsPrivateId(interruptId)) return cores[coreIndex].active[interruptId];
    if (IsSharedId(interruptId)) return sharedActive[interruptId];

    return IsLpiId(interruptId);
}

static bool EndOfInterruptMatchesTop(Types::U32 coreIndex, Types::U32 interruptId)
{
    const CoreState& core = cores[coreIndex];
    if (core.activeDepth == 0) return false;
    if (!IsActiveLocked(coreIndex, interruptId)) return false;

    return PriorityOfId(coreIndex, interruptId) == core.activePriority[core.activeDepth - 1];
}

static Types::U32 HighestPendingLocked(Types::U32 coreIndex, bool group1)
{
    const CoreState& core = cores[coreIndex];
    if (group1 && !core.grpEnable1) return Gic::SPURIOUS_ID;
    if (!group1 && !core.grpEnable0) return Gic::SPURIOUS_ID;

    Types::U32 priority = Gic::IDLE_PRIORITY;
    const Types::U32 candidate = SelectCandidate(coreIndex, group1, priority);
    if (candidate == Gic::SPURIOUS_ID) return Gic::SPURIOUS_ID;
    if (priority >= MaskPriority(core.pmr)) return Gic::SPURIOUS_ID;

    return candidate;
}

static Types::U32 AcknowledgeLocked(Types::U32 coreIndex, bool group1)
{
    CoreState& core = cores[coreIndex];
    const Types::U32 hint = (group1 ? core.hintGroup1 : core.hintGroup0).load(std::memory_order_acquire);
    if (hint == Gic::SPURIOUS_ID) return Gic::SPURIOUS_ID;

    Types::U32 priority = Gic::IDLE_PRIORITY;
    const Types::U32 candidate = SelectCandidate(coreIndex, group1, priority);
    if (candidate == Gic::SPURIOUS_ID) return Gic::SPURIOUS_ID;
    if (priority >= MaskPriority(core.pmr)) return Gic::SPURIOUS_ID;
    if (!Preempts(core, priority, group1)) return Gic::SPURIOUS_ID;

    if (IsPrivateId(candidate))
    {
        core.active[candidate] = true;
        core.pending[candidate] = core.edge[candidate] ? false : core.level[candidate];
    }
    else if (IsSharedId(candidate))
    {
        sharedActive[candidate] = true;
        sharedPending[candidate] = sharedEdge[candidate] ? false : sharedLevel[candidate];
    }
    else
    {
        const Types::U32 index = candidate - Gic::LPI_BASE;
        if (lpiPending[index] && lpiPendingCount != 0) --lpiPendingCount;
        lpiPending[index] = false;
    }

    PushActivePriority(core, priority, group1);
    RecomputeCore(coreIndex);

    return candidate;
}

static void DeactivateLocked(Types::U32 coreIndex, Types::U32 interruptId)
{
    if (IsPrivateId(interruptId))
    {
        cores[coreIndex].active[interruptId] = false;
        return;
    }

    if (IsSharedId(interruptId)) sharedActive[interruptId] = false;
}

static void ResetCoreState(Types::U32 coreIndex)
{
    CoreState& core = cores[coreIndex];

    core.mpidr = coreIndex;

    for (Types::U32 id = 0; id < Gic::PRIVATE_LIMIT; ++id)
    {
        core.enabled[id] = false;
        core.pending[id] = false;
        core.active[id] = false;
        core.level[id] = false;
        core.group1[id] = false;
        core.edge[id] = id < Gic::SGI_LIMIT;
        core.priority[id] = Types::U8(Gic::DEFAULT_PRIORITY);
    }

    core.pmr = 0;
    core.bpr0 = 2;
    core.bpr1 = 3;
    core.iccCtlr = 0;
    core.iccCtlrEl3 = 0;
    core.sre = ICC_SRE_EL1_MASK;
    core.sreEl2 = ICC_SRE_SRE;
    core.sreEl3 = ICC_SRE_EL3_VALUE;
    core.ichHcr = 0;
    core.ichVmcr = ICH_VMCR_VFIQEN;

    for (Types::U32 index = 0; index < ICH_ACTIVE_PRIORITY_COUNT; ++index)
    {
        core.ichAp0r[index] = 0;
        core.ichAp1r[index] = 0;
    }

    for (Types::U32 index = 0; index < ICH_LIST_REGISTER_COUNT; ++index)
    {
        core.ichLr[index] = 0;
    }

    core.grpEnable0 = false;
    core.grpEnable1 = false;
    core.activeDepth = 0;
    core.rdCtlr = 0;
    core.waker = (1u << 1) | (1u << 2);
    core.propBaser = 0;
    core.pendBaser = 0;

    core.hintGroup0.store(Gic::SPURIOUS_ID, std::memory_order_relaxed);
    core.hintGroup1.store(Gic::SPURIOUS_ID, std::memory_order_relaxed);
    core.irqAsserted.store(false, std::memory_order_relaxed);
    core.fiqAsserted.store(false, std::memory_order_relaxed);
}

static void ResetItsState()
{
    itsCtlr = GITS_CTLR_QUIESCENT;
    itsCbaser = 0;
    itsCwriter = 0;
    itsCreadr = 0;

    for (Types::U32 index = 0; index < Gic::ITS_BASER_COUNT; ++index)
    {
        itsBaser[index] = 0;
    }

    itsBaser[0] = (Types::U64(1) << 56) | (Types::U64(7) << 48);
    itsBaser[1] = (Types::U64(4) << 56) | (Types::U64(7) << 48);

    for (Types::U32 index = 0; index < Gic::ITS_DEVICE_SLOTS; ++index)
    {
        itsDevices[index].valid = false;
        itsDevices[index].deviceId = 0;
        itsDevices[index].ittAddress = 0;
        itsDevices[index].eventBits = 0;
    }

    for (Types::U32 index = 0; index < Gic::ITS_COLLECTION_SLOTS; ++index)
    {
        itsCollections[index].valid = false;
        itsCollections[index].targetCore = 0;
    }

    for (Types::U32 index = 0; index < Gic::ITS_MAPPING_SLOTS; ++index)
    {
        itsMappings[index].valid = false;
        itsMappings[index].occupied = false;
        itsMappings[index].deviceId = 0;
        itsMappings[index].eventId = 0;
        itsMappings[index].interruptId = 0;
        itsMappings[index].collectionId = 0;
    }
}

static ItsDevice* FindItsDevice(Types::U32 deviceId, bool allocate)
{
    ItsDevice* free = nullptr;

    for (Types::U32 index = 0; index < Gic::ITS_DEVICE_SLOTS; ++index)
    {
        if (itsDevices[index].valid && itsDevices[index].deviceId == deviceId) return &itsDevices[index];
        if (!itsDevices[index].valid && !free) free = &itsDevices[index];
    }

    if (!allocate) return nullptr;

    return free;
}

static Types::U32 MappingSlotFor(Types::U32 deviceId, Types::U32 eventId)
{
    Types::U64 hash = (Types::U64(deviceId) << 20) ^ Types::U64(eventId);
    hash *= 0x9E3779B97F4A7C15ull;

    return Types::U32(hash >> 52) & (Gic::ITS_MAPPING_SLOTS - 1);
}

static ItsMapping* FindItsMapping(Types::U32 deviceId, Types::U32 eventId, bool allocate)
{
    Types::U32 slot = MappingSlotFor(deviceId, eventId);
    ItsMapping* free = nullptr;

    for (Types::U32 probe = 0; probe < Gic::ITS_MAPPING_SLOTS; ++probe)
    {
        ItsMapping& entry = itsMappings[slot];
        if (entry.valid && entry.deviceId == deviceId && entry.eventId == eventId) return &entry;

        if (!entry.occupied)
        {
            if (!free) free = &entry;
            break;
        }

        if (!entry.valid && !free) free = &entry;

        slot = (slot + 1) & (Gic::ITS_MAPPING_SLOTS - 1);
    }

    if (!allocate) return nullptr;

    return free;
}

static void RefreshLpiConfig(Types::U32 coreIndex, Types::U32 interruptId)
{
    if (coreIndex >= coreCount) return;
    if (!IsLpiId(interruptId)) return;

    const Types::U32 index = interruptId - Gic::LPI_BASE;
    const Types::U64 propBase = cores[coreIndex].propBaser & 0x0000FFFFFFFFF000ull;
    if (propBase == 0) return;

    Types::Status status = Types::Status::Ok;
    const Types::U64 entry = Memory::ReadPhys(propBase + index, Types::AccessSize::Byte, status);
    if (!Types::IsOk(status)) return;

    lpiEnabled[index] = (entry & 1u) != 0;
    lpiPriority[index] = Types::U8(entry & 0xFC);
}

static void RefreshLpiConfigAll(Types::U32 coreIndex)
{
    if (coreIndex >= coreCount) return;

    const Types::U64 propBase = cores[coreIndex].propBaser & 0x0000FFFFFFFFF000ull;
    if (propBase == 0) return;

    const Types::U64 count = Types::U64(1) << ((cores[coreIndex].propBaser & 0x1F) + 1);
    const Types::U64 limit = count > Gic::LPI_BASE ? (count - Gic::LPI_BASE) : 0;

    for (Types::U64 index = 0; index < limit && index < Gic::LPI_COUNT; ++index)
    {
        if (lpiTarget[index] != coreIndex) continue;

        RefreshLpiConfig(coreIndex, Gic::LPI_BASE + static_cast<Types::U32>(index));
    }
}

static void MarkLpiPendingLocked(Types::U32 interruptId, Types::U32 targetCore)
{
    if (!IsLpiId(interruptId)) return;
    if (targetCore >= coreCount) return;

    const Types::U32 index = interruptId - Gic::LPI_BASE;
    lpiTarget[index] = Types::U8(targetCore);

    if (!lpiPending[index])
    {
        lpiPending[index] = true;
        ++lpiPendingCount;
    }
}

static void TranslateLpiLocked(Types::U32 deviceId, Types::U32 eventId)
{
    const ItsDevice* device = FindItsDevice(deviceId, false);
    if (!device) return;

    const ItsMapping* mapping = FindItsMapping(deviceId, eventId, false);
    if (!mapping) return;
    if (!mapping->valid) return;
    if (mapping->collectionId >= Gic::ITS_COLLECTION_SLOTS) return;

    const ItsCollection& collection = itsCollections[mapping->collectionId];
    if (!collection.valid || collection.targetCore >= coreCount) return;

    MarkLpiPendingLocked(mapping->interruptId, collection.targetCore);
    RecomputeCore(collection.targetCore);
}

static void ExecuteItsCommand(const Types::U64* command)
{
    const Types::U32 opcode = Types::U32(command[0] & 0xFF);
    const Types::U32 deviceId = Types::U32(command[0] >> 32);

    if (opcode == GITS_CMD_MAPD)
    {
        const bool valid = (command[2] & (Types::U64(1) << 63)) != 0;
        ItsDevice* device = FindItsDevice(deviceId, valid);
        if (!device) return;

        if (!valid)
        {
            device->valid = false;
            return;
        }

        device->valid = true;
        device->deviceId = deviceId;
        device->eventBits = Types::U32(command[1] & 0x1F) + 1;
        device->ittAddress = command[2] & 0x000FFFFFFFFFFF00ull;

        return;
    }

    if (opcode == GITS_CMD_MAPC)
    {
        const Types::U32 collectionId = Types::U32(command[2] & 0xFFFF);
        if (collectionId >= Gic::ITS_COLLECTION_SLOTS) return;

        const bool valid = (command[2] & (Types::U64(1) << 63)) != 0;
        const Types::U32 target = Types::U32((command[2] >> 16) & 0xFFFF);

        if (!valid)
        {
            itsCollections[collectionId].valid = false;
            return;
        }

        if (target >= coreCount)
        {
            LOG_WARN(Log::Category::Gic, "MAPC target %u out of range", target);
            return;
        }

        itsCollections[collectionId].valid = true;
        itsCollections[collectionId].targetCore = target;

        return;
    }

    if (opcode == GITS_CMD_MAPTI || opcode == GITS_CMD_MAPI)
    {
        const Types::U32 eventId = Types::U32(command[1] & 0xFFFFFFFFull);
        const Types::U32 interruptId = opcode == GITS_CMD_MAPTI ? Types::U32(command[1] >> 32) : Gic::LPI_BASE + eventId;
        const Types::U32 collectionId = Types::U32(command[2] & 0xFFFF);
        if (!IsLpiId(interruptId)) return;
        if (collectionId >= Gic::ITS_COLLECTION_SLOTS) return;
        if (!FindItsDevice(deviceId, false)) return;

        ItsMapping* mapping = FindItsMapping(deviceId, eventId, true);
        if (!mapping) return;

        mapping->valid = true;
        mapping->occupied = true;
        mapping->deviceId = deviceId;
        mapping->eventId = eventId;
        mapping->interruptId = interruptId;
        mapping->collectionId = collectionId;

        const Types::U32 index = interruptId - Gic::LPI_BASE;
        if (collectionId < Gic::ITS_COLLECTION_SLOTS && itsCollections[collectionId].valid)
        {
            lpiTarget[index] = Types::U8(itsCollections[collectionId].targetCore);
            RefreshLpiConfig(itsCollections[collectionId].targetCore, interruptId);
        }

        return;
    }

    if (opcode == GITS_CMD_MOVI)
    {
        const Types::U32 eventId = Types::U32(command[1] & 0xFFFFFFFFull);
        const Types::U32 collectionId = Types::U32(command[2] & 0xFFFF);
        ItsMapping* mapping = FindItsMapping(deviceId, eventId, false);
        if (!mapping || !IsLpiId(mapping->interruptId)) return;
        if (collectionId >= Gic::ITS_COLLECTION_SLOTS) return;

        mapping->collectionId = collectionId;
        if (itsCollections[collectionId].valid) lpiTarget[mapping->interruptId - Gic::LPI_BASE] = Types::U8(itsCollections[collectionId].targetCore);

        return;
    }

    if (opcode == GITS_CMD_DISCARD)
    {
        const Types::U32 eventId = Types::U32(command[1] & 0xFFFFFFFFull);
        ItsMapping* mapping = FindItsMapping(deviceId, eventId, false);
        if (!mapping || !IsLpiId(mapping->interruptId)) return;

        const Types::U32 index = mapping->interruptId - Gic::LPI_BASE;
        if (lpiPending[index] && lpiPendingCount != 0) --lpiPendingCount;
        lpiPending[index] = false;
        mapping->valid = false;

        return;
    }

    if (opcode == GITS_CMD_INT)
    {
        TranslateLpiLocked(deviceId, Types::U32(command[1] & 0xFFFFFFFFull));
        return;
    }

    if (opcode == GITS_CMD_CLEAR)
    {
        const Types::U32 eventId = Types::U32(command[1] & 0xFFFFFFFFull);
        const ItsMapping* mapping = FindItsMapping(deviceId, eventId, false);
        if (!mapping || !IsLpiId(mapping->interruptId)) return;

        const Types::U32 index = mapping->interruptId - Gic::LPI_BASE;
        if (lpiPending[index] && lpiPendingCount != 0) --lpiPendingCount;
        lpiPending[index] = false;
        RecomputeAll();

        return;
    }

    if (opcode == GITS_CMD_INV)
    {
        const Types::U32 eventId = Types::U32(command[1] & 0xFFFFFFFFull);
        const ItsMapping* mapping = FindItsMapping(deviceId, eventId, false);
        if (!mapping || !IsLpiId(mapping->interruptId)) return;

        const Types::U32 target = lpiTarget[mapping->interruptId - Gic::LPI_BASE];
        if (target >= coreCount) return;

        RefreshLpiConfig(target, mapping->interruptId);
        RecomputeAll();

        return;
    }

    if (opcode == GITS_CMD_INVALL)
    {
        const Types::U32 collectionId = Types::U32(command[2] & 0xFFFF);
        if (collectionId >= Gic::ITS_COLLECTION_SLOTS) return;
        if (!itsCollections[collectionId].valid) return;
        if (itsCollections[collectionId].targetCore >= coreCount) return;

        RefreshLpiConfigAll(itsCollections[collectionId].targetCore);
        RecomputeAll();

        return;
    }

    if (opcode == GITS_CMD_SYNC) return;

    LOG_WARN(Log::Category::Gic, "ITS command 0x%02x not implemented", opcode);
}

static void DrainItsQueue()
{
    if ((itsCtlr & 1u) == 0) return;
    if ((itsCbaser & (Types::U64(1) << 63)) == 0) return;

    const Types::U64 base = itsCbaser & 0x0000FFFFFFFFF000ull;
    const Types::U64 size = ((itsCbaser & 0xFF) + 1) * 4096;
    if (size == 0) return;

    const Types::U64 writer = itsCwriter & ~Types::U64(0x1F);
    if (writer >= size) return;
    if (itsCreadr >= size || (itsCreadr & 0x1F) != 0) itsCreadr = 0;

    Types::U32 guard = 0;

    while (itsCreadr != writer && guard < 4096)
    {
        Types::U64 command[4] = { 0, 0, 0, 0 };
        const Types::Status status = Memory::ReadBlock(base + itsCreadr, command, sizeof(command));
        if (!Types::IsOk(status)) return;

        ExecuteItsCommand(command);

        itsCreadr += Gic::ITS_COMMAND_BYTES;
        if (itsCreadr >= size) itsCreadr = 0;

        ++guard;
    }
}

static void IrqSinkHandler(void* context, Types::U32 coreIndex, Types::U32 interruptId, bool level)
{
    if (coreIndex == Irq::SHARED_CORE)
    {
        Gic::SetLevel(interruptId, level);
        return;
    }

    Gic::SetPrivateLevel(coreIndex, interruptId, level);
}

static Types::U64 MmioReadDistributor(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    return Gic::ReadDistributor(offset, size, status);
}

static void MmioWriteDistributor(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    Gic::WriteDistributor(offset, value, size, status);
}

static Types::U64 MmioReadRedistributor(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    return Gic::ReadRedistributor(offset, size, status);
}

static void MmioWriteRedistributor(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    Gic::WriteRedistributor(offset, value, size, status);
}

static Types::U64 MmioReadIts(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    return Gic::ReadIts(offset, size, status);
}

static void MmioWriteIts(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    Gic::WriteIts(offset, value, size, status);
}

static void AddSysReg(Types::U8 op0, Types::U8 op1, Types::U8 crn, Types::U8 crm, Types::U8 op2, const char* name)
{
    if (sysRegCount >= SYSREG_SLOT_COUNT) return;

    SysRegSlot& slot = sysRegSlots[sysRegCount];
    slot.encoding.op0 = op0;
    slot.encoding.op1 = op1;
    slot.encoding.crn = crn;
    slot.encoding.crm = crm;
    slot.encoding.op2 = op2;
    slot.packed = SysReg::PackEncoding(slot.encoding);
    slot.name = name;

    ++sysRegCount;
}

static Types::U64 GicSysRegRead(CpuState::Core& core, Types::U32 packedEncoding, Types::Status& status)
{
    return Gic::ReadSystemRegister(core, packedEncoding, status);
}

static void GicSysRegWrite(CpuState::Core& core, Types::U32 packedEncoding, Types::U64 value, Types::Status& status)
{
    Gic::WriteSystemRegister(core, packedEncoding, value, status);
}

static Types::U64 IdAa64pfr0Read(CpuState::Core& core, Types::U32 packedEncoding, Types::Status& status)
{
    status = Types::Status::Ok;

    return (idAa64pfr0Base & ~ID_AA64PFR0_GIC_MASK) | (ID_AA64PFR0_GIC_SYSREG << ID_AA64PFR0_GIC_SHIFT);
}

static void RegisterIdRegisterHandler()
{
    const Types::U32 packed = SysReg::PackEncoding(3, 0, 0, 4, 0);

    CpuState::Core probe;
    CpuState::Reset(probe, 0);

    Types::Status status = Types::Status::Ok;
    const Types::U64 base = SysReg::Read(probe, packed, status);
    if (!Types::IsOk(status))
    {
        LOG_WARN(Log::Category::Gic, "ID_AA64PFR0_EL1 unreadable (%s), GIC field left alone", Types::StatusName(status));
        return;
    }

    idAa64pfr0Base = base;

    status = SysReg::RegisterHandler(packed, IdAa64pfr0Read, nullptr, "ID_AA64PFR0_EL1");
    if (Types::IsOk(status)) return;

    LOG_WARN(Log::Category::Gic, "failed to claim ID_AA64PFR0_EL1 (%s)", Types::StatusName(status));
}

static void BuildSysRegTable()
{
    sysRegCount = 0;

    AddSysReg(3, 0, 4, 6, 0, "ICC_PMR_EL1");
    AddSysReg(3, 0, 12, 8, 0, "ICC_IAR0_EL1");
    AddSysReg(3, 0, 12, 8, 1, "ICC_EOIR0_EL1");
    AddSysReg(3, 0, 12, 8, 2, "ICC_HPPIR0_EL1");
    AddSysReg(3, 0, 12, 8, 3, "ICC_BPR0_EL1");
    AddSysReg(3, 0, 12, 8, 4, "ICC_AP0R0_EL1");
    AddSysReg(3, 0, 12, 9, 0, "ICC_AP1R0_EL1");
    AddSysReg(3, 0, 12, 11, 1, "ICC_DIR_EL1");
    AddSysReg(3, 0, 12, 11, 3, "ICC_RPR_EL1");
    AddSysReg(3, 0, 12, 11, 5, "ICC_SGI1R_EL1");
    AddSysReg(3, 0, 12, 11, 6, "ICC_ASGI1R_EL1");
    AddSysReg(3, 0, 12, 11, 7, "ICC_SGI0R_EL1");
    AddSysReg(3, 0, 12, 12, 0, "ICC_IAR1_EL1");
    AddSysReg(3, 0, 12, 12, 1, "ICC_EOIR1_EL1");
    AddSysReg(3, 0, 12, 12, 2, "ICC_HPPIR1_EL1");
    AddSysReg(3, 0, 12, 12, 3, "ICC_BPR1_EL1");
    AddSysReg(3, 0, 12, 12, 4, "ICC_CTLR_EL1");
    AddSysReg(3, 0, 12, 12, 5, "ICC_SRE_EL1");
    AddSysReg(3, 0, 12, 12, 6, "ICC_IGRPEN0_EL1");
    AddSysReg(3, 0, 12, 12, 7, "ICC_IGRPEN1_EL1");

    AddSysReg(3, 4, 12, 8, 0, "ICH_AP0R0_EL2");
    AddSysReg(3, 4, 12, 9, 0, "ICH_AP1R0_EL2");
    AddSysReg(3, 4, 12, 9, 5, "ICC_SRE_EL2");
    AddSysReg(3, 4, 12, 11, 0, "ICH_HCR_EL2");
    AddSysReg(3, 4, 12, 11, 1, "ICH_VTR_EL2");
    AddSysReg(3, 4, 12, 11, 2, "ICH_MISR_EL2");
    AddSysReg(3, 4, 12, 11, 3, "ICH_EISR_EL2");
    AddSysReg(3, 4, 12, 11, 5, "ICH_ELRSR_EL2");
    AddSysReg(3, 4, 12, 11, 7, "ICH_VMCR_EL2");
    AddSysReg(3, 4, 12, 12, 0, "ICH_LR0_EL2");
    AddSysReg(3, 4, 12, 12, 1, "ICH_LR1_EL2");
    AddSysReg(3, 4, 12, 12, 2, "ICH_LR2_EL2");
    AddSysReg(3, 4, 12, 12, 3, "ICH_LR3_EL2");
    AddSysReg(3, 6, 12, 12, 4, "ICC_CTLR_EL3");
    AddSysReg(3, 6, 12, 12, 5, "ICC_SRE_EL3");
}

static void RegisterSysRegHandlers()
{
    for (Types::U32 index = 0; index < sysRegCount; ++index)
    {
        const SysRegSlot& slot = sysRegSlots[index];
        const Types::Status status = SysReg::RegisterHandler(slot.packed, GicSysRegRead, GicSysRegWrite, slot.name);
        if (Types::IsOk(status)) continue;

        LOG_WARN(Log::Category::Gic, "failed to register %s with SysReg (%s)", slot.name, Types::StatusName(status));
    }
}

static const SysRegSlot* FindSysReg(Types::U32 packedEncoding)
{
    for (Types::U32 index = 0; index < sysRegCount; ++index)
    {
        if (sysRegSlots[index].packed == packedEncoding) return &sysRegSlots[index];
    }

    return nullptr;
}

static Types::U32 GatherBits(const bool* bits, Types::U32 firstId, Types::U32 limit)
{
    Types::U32 value = 0;

    for (Types::U32 index = 0; index < 32; ++index)
    {
        const Types::U32 id = firstId + index;
        if (id >= limit) break;
        if (bits[id]) value |= (1u << index);
    }

    return value;
}

static Types::U32 GatherShared(const bool* bits, Types::U64 registerOffset)
{
    return GatherBits(bits, Types::U32(registerOffset / 4) * 32, Gic::SPI_LIMIT);
}

static Types::U32 ReadDistributorWord(Types::U64 offset)
{
    if (offset == GICD_CTLR) return gicdCtlr | GICD_CTLR_DS;
    if (offset == GICD_TYPER) return Types::U32(BuildGicdTyper());
    if (offset == GICD_IIDR) return GICD_IIDR_VALUE;
    if (offset == GICD_TYPER2) return 0;
    if (offset == GICD_STATUSR) return 0;
    if (offset == GICD_PIDR2) return PIDR2_ARCH_GICV3;

    if (offset >= GICD_IGROUPR && offset < GICD_IGROUPR + 0x80) return GatherShared(sharedGroup1, offset - GICD_IGROUPR);
    if (offset >= GICD_ISENABLER && offset < GICD_ISENABLER + 0x80) return GatherShared(sharedEnabled, offset - GICD_ISENABLER);
    if (offset >= GICD_ICENABLER && offset < GICD_ICENABLER + 0x80) return GatherShared(sharedEnabled, offset - GICD_ICENABLER);
    if (offset >= GICD_ISPENDR && offset < GICD_ISPENDR + 0x80) return GatherShared(sharedPending, offset - GICD_ISPENDR);
    if (offset >= GICD_ICPENDR && offset < GICD_ICPENDR + 0x80) return GatherShared(sharedPending, offset - GICD_ICPENDR);
    if (offset >= GICD_ISACTIVER && offset < GICD_ISACTIVER + 0x80) return GatherShared(sharedActive, offset - GICD_ISACTIVER);
    if (offset >= GICD_ICACTIVER && offset < GICD_ICACTIVER + 0x80) return GatherShared(sharedActive, offset - GICD_ICACTIVER);

    if (offset >= GICD_IPRIORITYR && offset < GICD_IPRIORITYR + Gic::SHARED_ID_COUNT)
    {
        Types::U32 value = 0;
        const Types::U32 firstId = Types::U32(offset - GICD_IPRIORITYR);

        for (Types::U32 index = 0; index < 4; ++index)
        {
            const Types::U32 id = firstId + index;
            if (id >= Gic::SPI_LIMIT) break;
            if (id < Gic::SPI_BASE) continue;

            value |= Types::U32(sharedPriority[id]) << (index * 8);
        }

        return value;
    }

    if (offset >= GICD_ITARGETSR && offset < GICD_ITARGETSR + Gic::SHARED_ID_COUNT) return 0;
    if (offset >= GICD_NSACR && offset < GICD_NSACR + 0x100) return 0;
    if (offset == GICD_SGIR) return 0;

    if (offset >= GICD_IGRPMODR && offset < GICD_IGRPMODR + 0x80) return 0;

    if (offset >= GICD_ICFGR && offset < GICD_ICFGR + 0x100)
    {
        Types::U32 value = 0;
        const Types::U32 firstId = Types::U32((offset - GICD_ICFGR) / 4) * 16;

        for (Types::U32 index = 0; index < 16; ++index)
        {
            const Types::U32 id = firstId + index;
            if (id >= Gic::SPI_LIMIT) break;
            if (id < Gic::SPI_BASE) continue;
            if (sharedEdge[id]) value |= (2u << (index * 2));
        }

        return value;
    }

    return 0;
}

static void WriteDistributorWord(Types::U64 offset, Types::U32 value)
{
    if (offset == GICD_CTLR)
    {
        gicdCtlr = value & GICD_CTLR_WRITABLE;
        RecomputeAll();
        return;
    }

    if (offset == GICD_SETSPI_NSR || offset == GICD_CLRSPI_NSR)
    {
        const Types::U32 id = value & 0x3FF;
        if (!IsSharedId(id)) return;

        sharedPending[id] = offset == GICD_SETSPI_NSR;
        RecomputeAll();
        return;
    }

    if (offset >= GICD_IGROUPR && offset < GICD_IGROUPR + 0x80)
    {
        const Types::U32 firstId = Types::U32((offset - GICD_IGROUPR) / 4) * 32;

        for (Types::U32 index = 0; index < 32; ++index)
        {
            const Types::U32 id = firstId + index;
            if (id >= Gic::SPI_LIMIT) break;
            if (id < Gic::SPI_BASE) continue;

            sharedGroup1[id] = (value & (1u << index)) != 0;
        }

        RecomputeAll();
        return;
    }

    if (offset >= GICD_ISENABLER && offset < GICD_ISENABLER + 0x80)
    {
        const Types::U32 firstId = Types::U32((offset - GICD_ISENABLER) / 4) * 32;

        for (Types::U32 index = 0; index < 32; ++index)
        {
            const Types::U32 id = firstId + index;
            if (id >= Gic::SPI_LIMIT) break;
            if (id < Gic::SPI_BASE) continue;
            if ((value & (1u << index)) != 0) sharedEnabled[id] = true;
        }

        RecomputeAll();
        return;
    }

    if (offset >= GICD_ICENABLER && offset < GICD_ICENABLER + 0x80)
    {
        const Types::U32 firstId = Types::U32((offset - GICD_ICENABLER) / 4) * 32;

        for (Types::U32 index = 0; index < 32; ++index)
        {
            const Types::U32 id = firstId + index;
            if (id >= Gic::SPI_LIMIT) break;
            if (id < Gic::SPI_BASE) continue;
            if ((value & (1u << index)) != 0) sharedEnabled[id] = false;
        }

        RecomputeAll();
        return;
    }

    if (offset >= GICD_ISPENDR && offset < GICD_ISPENDR + 0x80)
    {
        const Types::U32 firstId = Types::U32((offset - GICD_ISPENDR) / 4) * 32;

        for (Types::U32 index = 0; index < 32; ++index)
        {
            const Types::U32 id = firstId + index;
            if (id >= Gic::SPI_LIMIT) break;
            if (id < Gic::SPI_BASE) continue;
            if ((value & (1u << index)) != 0) sharedPending[id] = true;
        }

        RecomputeAll();
        return;
    }

    if (offset >= GICD_ICPENDR && offset < GICD_ICPENDR + 0x80)
    {
        const Types::U32 firstId = Types::U32((offset - GICD_ICPENDR) / 4) * 32;

        for (Types::U32 index = 0; index < 32; ++index)
        {
            const Types::U32 id = firstId + index;
            if (id >= Gic::SPI_LIMIT) break;
            if (id < Gic::SPI_BASE) continue;
            if ((value & (1u << index)) != 0) sharedPending[id] = false;
        }

        RecomputeAll();
        return;
    }

    if (offset >= GICD_ISACTIVER && offset < GICD_ISACTIVER + 0x80)
    {
        const Types::U32 firstId = Types::U32((offset - GICD_ISACTIVER) / 4) * 32;

        for (Types::U32 index = 0; index < 32; ++index)
        {
            const Types::U32 id = firstId + index;
            if (id >= Gic::SPI_LIMIT) break;
            if (id < Gic::SPI_BASE) continue;
            if ((value & (1u << index)) != 0) sharedActive[id] = true;
        }

        RecomputeAll();
        return;
    }

    if (offset >= GICD_ICACTIVER && offset < GICD_ICACTIVER + 0x80)
    {
        const Types::U32 firstId = Types::U32((offset - GICD_ICACTIVER) / 4) * 32;

        for (Types::U32 index = 0; index < 32; ++index)
        {
            const Types::U32 id = firstId + index;
            if (id >= Gic::SPI_LIMIT) break;
            if (id < Gic::SPI_BASE) continue;
            if ((value & (1u << index)) != 0) sharedActive[id] = false;
        }

        RecomputeAll();
        return;
    }

    if (offset >= GICD_ICFGR && offset < GICD_ICFGR + 0x100)
    {
        const Types::U32 firstId = Types::U32((offset - GICD_ICFGR) / 4) * 16;

        for (Types::U32 index = 0; index < 16; ++index)
        {
            const Types::U32 id = firstId + index;
            if (id >= Gic::SPI_LIMIT) break;
            if (id < Gic::SPI_BASE) continue;

            sharedEdge[id] = ((value >> (index * 2)) & 2u) != 0;
        }

        RecomputeAll();
        return;
    }
}

static void WriteDistributorByte(Types::U64 offset, Types::U8 value)
{
    if (offset >= GICD_IPRIORITYR && offset < GICD_IPRIORITYR + Gic::SHARED_ID_COUNT)
    {
        const Types::U32 id = Types::U32(offset - GICD_IPRIORITYR);
        if (!IsSharedId(id)) return;

        sharedPriority[id] = value;
        RecomputeAll();
    }
}

static bool IsDistributorByteRegion(Types::U64 offset)
{
    if (offset >= GICD_IPRIORITYR && offset < GICD_IPRIORITYR + Gic::SHARED_ID_COUNT) return true;
    if (offset >= GICD_ITARGETSR && offset < GICD_ITARGETSR + Gic::SHARED_ID_COUNT) return true;

    return false;
}

static Types::U32 ReadRedistributorWord(Types::U32 coreIndex, Types::U64 offset)
{
    const CoreState& core = cores[coreIndex];

    if (offset < Gic::GICR_SGI_OFFSET)
    {
        if (offset == GICR_CTLR) return core.rdCtlr;
        if (offset == GICR_IIDR) return GICR_IIDR_VALUE;
        if (offset == GICR_STATUSR) return 0;
        if (offset == GICR_WAKER) return core.waker;
        if (offset == GICR_PIDR2) return PIDR2_ARCH_GICV3;
        if (offset == GICR_SYNCR) return 0;

        return 0;
    }

    const Types::U64 sgiOffset = offset - Gic::GICR_SGI_OFFSET;

    if (sgiOffset == GICR_IGROUPR0) return GatherBits(core.group1, 0, Gic::PRIVATE_LIMIT);
    if (sgiOffset == GICR_ISENABLER0 || sgiOffset == GICR_ICENABLER0) return GatherBits(core.enabled, 0, Gic::PRIVATE_LIMIT);
    if (sgiOffset == GICR_ISPENDR0 || sgiOffset == GICR_ICPENDR0) return GatherBits(core.pending, 0, Gic::PRIVATE_LIMIT);
    if (sgiOffset == GICR_ISACTIVER0 || sgiOffset == GICR_ICACTIVER0) return GatherBits(core.active, 0, Gic::PRIVATE_LIMIT);
    if (sgiOffset == GICR_IGRPMODR0) return 0;

    if (sgiOffset >= GICR_IPRIORITYR && sgiOffset < GICR_IPRIORITYR + Gic::PRIVATE_LIMIT)
    {
        Types::U32 value = 0;
        const Types::U32 firstId = Types::U32(sgiOffset - GICR_IPRIORITYR);

        for (Types::U32 index = 0; index < 4; ++index)
        {
            const Types::U32 id = firstId + index;
            if (id >= Gic::PRIVATE_LIMIT) break;

            value |= Types::U32(core.priority[id]) << (index * 8);
        }

        return value;
    }

    if (sgiOffset == GICR_ICFGR0 || sgiOffset == GICR_ICFGR1)
    {
        Types::U32 value = 0;
        const Types::U32 firstId = sgiOffset == GICR_ICFGR0 ? 0u : 16u;

        for (Types::U32 index = 0; index < 16; ++index)
        {
            if (core.edge[firstId + index]) value |= (2u << (index * 2));
        }

        return value;
    }

    return 0;
}

static void WriteRedistributorWord(Types::U32 coreIndex, Types::U64 offset, Types::U32 value)
{
    CoreState& core = cores[coreIndex];

    if (offset < Gic::GICR_SGI_OFFSET)
    {
        if (offset == GICR_CTLR)
        {
            core.rdCtlr = value & GICR_CTLR_ENABLE_LPIS;
            RecomputeCore(coreIndex);
            return;
        }

        if (offset == GICR_WAKER)
        {
            const bool sleep = (value & (1u << 1)) != 0;
            core.waker = sleep ? ((1u << 1) | (1u << 2)) : 0u;
            return;
        }

        return;
    }

    const Types::U64 sgiOffset = offset - Gic::GICR_SGI_OFFSET;

    if (sgiOffset == GICR_IGROUPR0)
    {
        for (Types::U32 id = 0; id < Gic::PRIVATE_LIMIT; ++id)
        {
            core.group1[id] = (value & (1u << id)) != 0;
        }

        RecomputeCore(coreIndex);
        return;
    }

    if (sgiOffset == GICR_ISENABLER0 || sgiOffset == GICR_ICENABLER0)
    {
        const bool set = sgiOffset == GICR_ISENABLER0;

        for (Types::U32 id = 0; id < Gic::PRIVATE_LIMIT; ++id)
        {
            if ((value & (1u << id)) == 0) continue;

            core.enabled[id] = set;
        }

        RecomputeCore(coreIndex);
        return;
    }

    if (sgiOffset == GICR_ISPENDR0 || sgiOffset == GICR_ICPENDR0)
    {
        const bool set = sgiOffset == GICR_ISPENDR0;

        for (Types::U32 id = 0; id < Gic::PRIVATE_LIMIT; ++id)
        {
            if ((value & (1u << id)) == 0) continue;

            core.pending[id] = set;
        }

        RecomputeCore(coreIndex);
        return;
    }

    if (sgiOffset == GICR_ISACTIVER0 || sgiOffset == GICR_ICACTIVER0)
    {
        const bool set = sgiOffset == GICR_ISACTIVER0;

        for (Types::U32 id = 0; id < Gic::PRIVATE_LIMIT; ++id)
        {
            if ((value & (1u << id)) == 0) continue;

            core.active[id] = set;
        }

        RecomputeCore(coreIndex);
        return;
    }

    if (sgiOffset == GICR_ICFGR1)
    {
        for (Types::U32 index = 0; index < 16; ++index)
        {
            core.edge[16 + index] = ((value >> (index * 2)) & 2u) != 0;
        }

        RecomputeCore(coreIndex);
        return;
    }
}

static void WriteRedistributorByte(Types::U32 coreIndex, Types::U64 offset, Types::U8 value)
{
    if (offset < Gic::GICR_SGI_OFFSET) return;

    const Types::U64 sgiOffset = offset - Gic::GICR_SGI_OFFSET;
    if (sgiOffset < GICR_IPRIORITYR) return;
    if (sgiOffset >= GICR_IPRIORITYR + Gic::PRIVATE_LIMIT) return;

    cores[coreIndex].priority[sgiOffset - GICR_IPRIORITYR] = value;
    RecomputeCore(coreIndex);
}

static bool IsRedistributorByteRegion(Types::U64 offset)
{
    if (offset < Gic::GICR_SGI_OFFSET) return false;

    const Types::U64 sgiOffset = offset - Gic::GICR_SGI_OFFSET;

    return sgiOffset >= GICR_IPRIORITYR && sgiOffset < GICR_IPRIORITYR + Gic::PRIVATE_LIMIT;
}

static void SendSgiLocked(Types::U32 sourceCore, Types::U64 value, bool group1)
{
    const Types::U32 interruptId = Types::U32((value >> 24) & 0xF);
    const bool routingMode = (value & (Types::U64(1) << 40)) != 0;
    const Types::U64 targetList = value & 0xFFFF;
    const Types::U64 aff1 = (value >> 16) & 0xFF;
    const Types::U64 aff2 = (value >> 32) & 0xFF;
    const Types::U64 aff3 = (value >> 48) & 0xFF;

    for (Types::U32 index = 0; index < coreCount; ++index)
    {
        const Types::U64 affinity = AffinityOfMpidr(cores[index].mpidr);

        if (routingMode)
        {
            if (index == sourceCore) continue;
        }
        else
        {
            if (((affinity >> 8) & 0xFF) != aff1) continue;
            if (((affinity >> 16) & 0xFF) != aff2) continue;
            if (((affinity >> 32) & 0xFF) != aff3) continue;

            const Types::U64 aff0 = affinity & 0xFF;
            if (aff0 >= 16) continue;
            if ((targetList & (Types::U64(1) << aff0)) == 0) continue;
        }

        if (cores[index].group1[interruptId] != group1) continue;

        cores[index].pending[interruptId] = true;
        RecomputeCore(index);
    }
}

Gic::Config Gic::DefaultConfig()
{
    Gic::Config config;
    config.distributorBase = Gic::SM8550_GICD_BASE;
    config.redistributorBase = Gic::SM8550_GICR_BASE;
    config.itsBase = Gic::SM8550_GITS_BASE;
    config.coreCount = Types::NUM_CORES;
    config.itsEnabled = true;
    config.registerMmio = true;
    config.installIrqSink = true;

    return config;
}

Types::Status Gic::Initialise(const Gic::Config& config)
{
    if (config.coreCount == 0) return Types::Status::InvalidArgument;
    if (config.coreCount > Gic::MAX_CORES) return Types::Status::InvalidArgument;

    std::unique_lock<std::mutex> guard(gicLock);

    activeConfig = config;
    coreCount = config.coreCount;
    gicdCtlr = 0;

    for (Types::U32 id = 0; id < Gic::SHARED_ID_COUNT; ++id)
    {
        sharedEnabled[id] = false;
        sharedPending[id] = false;
        sharedActive[id] = false;
        sharedLevel[id] = false;
        sharedGroup1[id] = false;
        sharedEdge[id] = false;
        sharedPriority[id] = Types::U8(Gic::DEFAULT_PRIORITY);
        sharedRouter[id] = 0;
        sharedTarget[id] = 0;
    }

    for (Types::U32 index = 0; index < Gic::MAX_CORES; ++index)
    {
        ResetCoreState(index);
    }

    for (Types::U32 index = 0; index < Gic::LPI_COUNT; ++index)
    {
        lpiEnabled[index] = false;
        lpiPending[index] = false;
        lpiPriority[index] = Types::U8(Gic::DEFAULT_PRIORITY);
        lpiTarget[index] = 0;
    }

    lpiPendingCount = 0;

    ResetItsState();
    RefreshRouting();
    BuildSysRegTable();
    RegisterSysRegHandlers();
    RegisterIdRegisterHandler();

    if (config.registerMmio)
    {
        Mmio::Region distributor;
        distributor.base = config.distributorBase;
        distributor.size = Gic::GICD_FRAME_SIZE;
        distributor.read = MmioReadDistributor;
        distributor.write = MmioWriteDistributor;
        distributor.context = nullptr;
        distributor.name = "gicd";

        Types::Status status = Mmio::Register(distributor);
        if (!Types::IsOk(status)) return status;

        Mmio::Region redistributor;
        redistributor.base = config.redistributorBase;
        redistributor.size = Gic::GICR_STRIDE * coreCount;
        redistributor.read = MmioReadRedistributor;
        redistributor.write = MmioWriteRedistributor;
        redistributor.context = nullptr;
        redistributor.name = "gicr";

        status = Mmio::Register(redistributor);
        if (!Types::IsOk(status)) return status;

        if (config.itsEnabled)
        {
            Mmio::Region its;
            its.base = config.itsBase;
            its.size = Gic::GITS_FRAME_SIZE;
            its.read = MmioReadIts;
            its.write = MmioWriteIts;
            its.context = nullptr;
            its.name = "gits";

            status = Mmio::Register(its);
            if (!Types::IsOk(status)) return status;
        }
    }

    initialised = true;
    guard.unlock();

    if (config.installIrqSink)
    {
        const Types::Status status = Irq::SetSink(IrqSinkHandler, nullptr);
        if (!Types::IsOk(status)) LOG_WARN(Log::Category::Gic, "Irq sink already installed");
    }

    LOG_INFO(Log::Category::Gic, "GICv3 ready with %u cores, GICD 0x%llx GICR 0x%llx", coreCount,
             static_cast<unsigned long long>(config.distributorBase), static_cast<unsigned long long>(config.redistributorBase));

    return Types::Status::Ok;
}

void Gic::Shutdown()
{
    std::lock_guard<std::mutex> guard(gicLock);

    initialised = false;
    coreCount = 0;
    gicdCtlr = 0;
    sysRegCount = 0;
    lpiPendingCount = 0;
}

Types::U32 Gic::CoreCount()
{
    std::lock_guard<std::mutex> guard(gicLock);

    return coreCount;
}

Types::Status Gic::SetCoreMpidr(Types::U32 coreIndex, Types::U64 mpidr)
{
    if (coreIndex >= Gic::MAX_CORES) return Types::Status::InvalidArgument;

    std::lock_guard<std::mutex> guard(gicLock);

    cores[coreIndex].mpidr = mpidr;
    RefreshRouting();
    RecomputeAll();

    return Types::Status::Ok;
}

Types::U64 Gic::CoreMpidr(Types::U32 coreIndex)
{
    if (coreIndex >= Gic::MAX_CORES) return 0;

    std::lock_guard<std::mutex> guard(gicLock);

    return cores[coreIndex].mpidr;
}

void Gic::SetLevel(Types::U32 interruptId, bool level)
{
    if (!IsSharedId(interruptId)) return;

    std::lock_guard<std::mutex> guard(gicLock);

    SetSharedLevelLocked(interruptId, level);

    const Types::U32 target = sharedTarget[interruptId];
    if (target >= coreCount) return;

    RecomputeCore(target);
}

void Gic::SetPrivateLevel(Types::U32 coreIndex, Types::U32 interruptId, bool level)
{
    if (coreIndex >= Gic::MAX_CORES) return;
    if (!IsPrivateId(interruptId)) return;

    std::lock_guard<std::mutex> guard(gicLock);

    if (coreIndex >= coreCount) return;

    SetPrivateLevelLocked(coreIndex, interruptId, level);
    RecomputeCore(coreIndex);
}

void Gic::Pulse(Types::U32 interruptId)
{
    Gic::SetLevel(interruptId, true);
    Gic::SetLevel(interruptId, false);
}

void Gic::SendSgi(Types::U32 sourceCore, Types::U64 sgi1rValue, Gic::Group group)
{
    std::lock_guard<std::mutex> guard(gicLock);

    SendSgiLocked(sourceCore, sgi1rValue, group == Gic::Group::Group1);
}

void Gic::TranslateLpi(Types::U32 deviceId, Types::U32 eventId)
{
    std::lock_guard<std::mutex> guard(gicLock);

    TranslateLpiLocked(deviceId, eventId);
}

Types::U32 Gic::Acknowledge(Types::U32 coreIndex, Gic::Group group)
{
    if (coreIndex >= Gic::MAX_CORES) return Gic::SPURIOUS_ID;

    const bool group1 = group == Gic::Group::Group1;
    const std::atomic<Types::U32>& hint = group1 ? cores[coreIndex].hintGroup1 : cores[coreIndex].hintGroup0;
    if (hint.load(std::memory_order_acquire) == Gic::SPURIOUS_ID) return Gic::SPURIOUS_ID;

    std::lock_guard<std::mutex> guard(gicLock);

    if (coreIndex >= coreCount) return Gic::SPURIOUS_ID;

    return AcknowledgeLocked(coreIndex, group1);
}

Types::U32 Gic::HighestPendingId(Types::U32 coreIndex, Gic::Group group)
{
    if (coreIndex >= Gic::MAX_CORES) return Gic::SPURIOUS_ID;

    const bool group1 = group == Gic::Group::Group1;

    return (group1 ? cores[coreIndex].hintGroup1 : cores[coreIndex].hintGroup0).load(std::memory_order_acquire);
}

void Gic::EndOfInterrupt(Types::U32 coreIndex, Types::U32 interruptId, Gic::Group group)
{
    if (coreIndex >= Gic::MAX_CORES) return;
    if (interruptId == Gic::SPURIOUS_ID) return;

    std::lock_guard<std::mutex> guard(gicLock);

    if (coreIndex >= coreCount) return;

    CoreState& core = cores[coreIndex];
    const bool group1 = group == Gic::Group::Group1;

    if (!EndOfInterruptMatchesTop(coreIndex, interruptId)) return;
    if (!PopActivePriority(core, group1)) return;

    if ((core.iccCtlr & ICC_CTLR_EOIMODE) == 0) DeactivateLocked(coreIndex, interruptId);

    RecomputeAll();
}

void Gic::Deactivate(Types::U32 coreIndex, Types::U32 interruptId)
{
    if (coreIndex >= Gic::MAX_CORES) return;

    std::lock_guard<std::mutex> guard(gicLock);

    if (coreIndex >= coreCount) return;
    if ((cores[coreIndex].iccCtlr & ICC_CTLR_EOIMODE) == 0) return;

    DeactivateLocked(coreIndex, interruptId);
    RecomputeAll();
}

bool Gic::IrqAsserted(Types::U32 coreIndex)
{
    if (coreIndex >= Gic::MAX_CORES) return false;

    return cores[coreIndex].irqAsserted.load(std::memory_order_acquire);
}

bool Gic::FiqAsserted(Types::U32 coreIndex)
{
    if (coreIndex >= Gic::MAX_CORES) return false;

    return cores[coreIndex].fiqAsserted.load(std::memory_order_acquire);
}

bool Gic::HandlesSystemRegister(Types::U32 packedEncoding)
{
    return FindSysReg(packedEncoding) != nullptr;
}

Types::U32 Gic::SystemRegisterCount()
{
    return sysRegCount;
}

SysReg::Encoding Gic::SystemRegisterEncodingAt(Types::U32 index)
{
    if (index < sysRegCount) return sysRegSlots[index].encoding;

    SysReg::Encoding empty;
    empty.op0 = 0;
    empty.op1 = 0;
    empty.crn = 0;
    empty.crm = 0;
    empty.op2 = 0;

    return empty;
}

const char* Gic::SystemRegisterNameAt(Types::U32 index)
{
    if (index >= sysRegCount) return nullptr;

    return sysRegSlots[index].name;
}

static bool IsHypervisorSysReg(const SysReg::Encoding& encoding)
{
    return encoding.op1 != 0;
}

static bool IsSreEl1Encoding(const SysReg::Encoding& encoding)
{
    return encoding.crn == 12 && encoding.crm == 12 && encoding.op2 == 5;
}

static Types::U32 ListRegisterIndex(const SysReg::Encoding& encoding)
{
    return Types::U32(encoding.op2) + ((Types::U32(encoding.crm) & 1u) << 3);
}

static Types::U32 EmptyListRegisters(const CoreState& state)
{
    Types::U32 value = 0;

    for (Types::U32 index = 0; index < ICH_LIST_REGISTER_COUNT; ++index)
    {
        const Types::U64 entry = state.ichLr[index];
        if ((entry & ICH_LR_STATE_MASK) != 0) continue;
        if ((entry & ICH_LR_HW) == 0 && (entry & ICH_LR_EOI) != 0) continue;

        value |= 1u << index;
    }

    return value;
}

static bool SreEl1TrapsFromEl1(const CpuState::Core& core, const SysReg::Encoding& encoding, Types::U32 coreIndex)
{
    if (!IsSreEl1Encoding(encoding)) return false;
    if ((core.currentEl & EXCEPTION_LEVEL_MASK) != 1) return false;
    if (Exception::IsSecure(core)) return false;

    std::lock_guard<std::mutex> guard(gicLock);

    if (coreIndex >= coreCount) return false;

    return (cores[coreIndex].sreEl2 & ICC_SRE_ENABLE) == 0;
}

static Types::U64 ReadHypervisorSysReg(Types::U32 coreIndex, const SysReg::Encoding& encoding, Types::Status& status)
{
    std::lock_guard<std::mutex> guard(gicLock);

    if (coreIndex >= coreCount) return 0;

    const CoreState& state = cores[coreIndex];

    if (encoding.op1 == 6)
    {
        if (encoding.crm == 12 && encoding.op2 == 4) return state.iccCtlrEl3 | (4u << 8) | (1u << 11);
        if (encoding.crm == 12 && encoding.op2 == 5) return state.sreEl3 | ICC_SRE_SRE;
        status = Types::Status::Unsupported;
        return 0;
    }
    if (encoding.crm == 9 && encoding.op2 == 5) return state.sreEl2 | ICC_SRE_SRE;
    if (encoding.crm == 8) return state.ichAp0r[0];
    if (encoding.crm == 9) return state.ichAp1r[0];

    if (encoding.crm == 11)
    {
        if (encoding.op2 == 0) return state.ichHcr;
        if (encoding.op2 == 1) return ICH_VTR_VALUE;
        if (encoding.op2 == 2) return 0;
        if (encoding.op2 == 3) return 0;
        if (encoding.op2 == 5) return EmptyListRegisters(state);
        if (encoding.op2 == 7) return state.ichVmcr;

        status = Types::Status::Unsupported;

        return 0;
    }

    const Types::U32 index = ListRegisterIndex(encoding);
    if (index < ICH_LIST_REGISTER_COUNT) return state.ichLr[index];

    status = Types::Status::Unsupported;

    return 0;
}

static void WriteHypervisorSysReg(Types::U32 coreIndex, const SysReg::Encoding& encoding, Types::U64 value, Types::Status& status)
{
    std::lock_guard<std::mutex> guard(gicLock);

    if (coreIndex >= coreCount) return;

    CoreState& state = cores[coreIndex];

    if (encoding.op1 == 6)
    {
        if (encoding.crm == 12 && encoding.op2 == 4)
        {
            state.iccCtlrEl3 = Types::U32(value) & ICC_CTLR_EL3_WRITABLE;
            RecomputeCore(coreIndex);
            return;
        }
        if (encoding.crm == 12 && encoding.op2 == 5)
        {
            state.sreEl3 = (Types::U32(value) & ICC_SRE_EL2_MASK) | ICC_SRE_SRE;
            return;
        }
        status = Types::Status::Unsupported;
        return;
    }

    if (encoding.crm == 9 && encoding.op2 == 5)
    {
        state.sreEl2 = (Types::U32(value) & ICC_SRE_EL2_MASK) | ICC_SRE_SRE;
        return;
    }

    if (encoding.crm == 8)
    {
        state.ichAp0r[0] = Types::U32(value);
        return;
    }

    if (encoding.crm == 9)
    {
        state.ichAp1r[0] = Types::U32(value);
        return;
    }

    if (encoding.crm == 11)
    {
        if (encoding.op2 == 0)
        {
            state.ichHcr = Types::U32(value) & ICH_HCR_WRITABLE;
            return;
        }

        if (encoding.op2 == 7)
        {
            state.ichVmcr = (Types::U32(value) & ICH_VMCR_WRITABLE) | ICH_VMCR_VFIQEN;
            return;
        }

        status = Types::Status::Permission;

        return;
    }

    const Types::U32 index = ListRegisterIndex(encoding);
    if (index < ICH_LIST_REGISTER_COUNT)
    {
        state.ichLr[index] = value;
        return;
    }

    status = Types::Status::Unsupported;
}

Types::U64 Gic::ReadSystemRegister(CpuState::Core& core, Types::U32 packedEncoding, Types::Status& status)
{
    const SysRegSlot* slot = FindSysReg(packedEncoding);
    if (!slot)
    {
        status = Types::Status::NotFound;
        return 0;
    }

    status = Types::Status::Ok;

    const Types::U32 coreIndex = core.coreIndex;
    if (coreIndex >= Gic::MAX_CORES) return 0;

    const SysReg::Encoding& encoding = slot->encoding;

    if (IsHypervisorSysReg(encoding)) return ReadHypervisorSysReg(coreIndex, encoding, status);

    if (SreEl1TrapsFromEl1(core, encoding, coreIndex))
    {
        status = Types::Status::Permission;
        return 0;
    }

    CoreState& state = cores[coreIndex];

    if (encoding.crm == 12 && encoding.op2 == 0) return Gic::Acknowledge(coreIndex, Gic::Group::Group1);
    if (encoding.crm == 8 && encoding.op2 == 0) return Gic::Acknowledge(coreIndex, Gic::Group::Group0);

    std::lock_guard<std::mutex> guard(gicLock);

    if (coreIndex >= coreCount) return 0;
    if (encoding.crm == 12 && encoding.op2 == 2) return HighestPendingLocked(coreIndex, true);
    if (encoding.crm == 8 && encoding.op2 == 2) return HighestPendingLocked(coreIndex, false);

    if (encoding.crn == 4) return MaskPriority(state.pmr);
    if (encoding.crm == 12 && encoding.op2 == 3) return state.bpr1;
    if (encoding.crm == 8 && encoding.op2 == 3) return state.bpr0;
    if (encoding.crm == 12 && encoding.op2 == 4) return state.iccCtlr | (4u << 8) | (1u << 11);
    if (encoding.crm == 12 && encoding.op2 == 5) return state.sre | ICC_SRE_SRE;
    if (encoding.crm == 12 && encoding.op2 == 6) return state.grpEnable0 ? 1u : 0u;
    if (encoding.crm == 12 && encoding.op2 == 7) return state.grpEnable1 ? 1u : 0u;
    if (encoding.crm == 11 && encoding.op2 == 3) return RunningPriority(state) == Gic::IDLE_PRIORITY ? 0xFFu : RunningPriority(state);
    if (encoding.crm == 8 && encoding.op2 == 4) return ActivePriorityBits(state, false);
    if (encoding.crm == 9 && encoding.op2 == 0) return ActivePriorityBits(state, true);

    return 0;
}

void Gic::WriteSystemRegister(CpuState::Core& core, Types::U32 packedEncoding, Types::U64 value, Types::Status& status)
{
    const SysRegSlot* slot = FindSysReg(packedEncoding);
    if (!slot)
    {
        status = Types::Status::NotFound;
        return;
    }

    status = Types::Status::Ok;

    const Types::U32 coreIndex = core.coreIndex;
    if (coreIndex >= Gic::MAX_CORES) return;

    const SysReg::Encoding& encoding = slot->encoding;

    if (IsHypervisorSysReg(encoding))
    {
        WriteHypervisorSysReg(coreIndex, encoding, value, status);
        return;
    }

    if (SreEl1TrapsFromEl1(core, encoding, coreIndex))
    {
        status = Types::Status::Permission;
        return;
    }

    if (encoding.crm == 12 && encoding.op2 == 1)
    {
        Gic::EndOfInterrupt(coreIndex, Types::U32(value & 0xFFFFFF), Gic::Group::Group1);
        return;
    }

    if (encoding.crm == 8 && encoding.op2 == 1)
    {
        Gic::EndOfInterrupt(coreIndex, Types::U32(value & 0xFFFFFF), Gic::Group::Group0);
        return;
    }

    if (encoding.crm == 11 && encoding.op2 == 1)
    {
        Gic::Deactivate(coreIndex, Types::U32(value & 0xFFFFFF));
        return;
    }

    if (encoding.crm == 11 && encoding.op2 == 5)
    {
        Gic::SendSgi(coreIndex, value, Gic::Group::Group1);
        return;
    }

    if (encoding.crm == 11 && encoding.op2 == 6)
    {
        Gic::SendSgi(coreIndex, value, Gic::Group::Group1);
        return;
    }

    if (encoding.crm == 11 && encoding.op2 == 7)
    {
        Gic::SendSgi(coreIndex, value, Gic::Group::Group0);
        return;
    }

    std::lock_guard<std::mutex> guard(gicLock);

    if (coreIndex >= coreCount) return;

    CoreState& state = cores[coreIndex];

    if (encoding.crn == 4)
    {
        state.pmr = Types::U32(value & 0xFF);
        RecomputeCore(coreIndex);
        return;
    }

    if (encoding.crm == 12 && encoding.op2 == 3)
    {
        state.bpr1 = Types::U32(value & 0x7);
        RecomputeCore(coreIndex);
        return;
    }

    if (encoding.crm == 8 && encoding.op2 == 3)
    {
        state.bpr0 = Types::U32(value & 0x7);
        RecomputeCore(coreIndex);
        return;
    }

    if (encoding.crm == 12 && encoding.op2 == 4)
    {
        state.iccCtlr = Types::U32(value) & ICC_CTLR_WRITABLE;
        RecomputeCore(coreIndex);
        return;
    }

    if (encoding.crm == 12 && encoding.op2 == 5)
    {
        state.sre = (Types::U32(value) & ICC_SRE_EL1_MASK) | ICC_SRE_SRE;
        return;
    }

    if (encoding.crm == 12 && encoding.op2 == 6)
    {
        state.grpEnable0 = (value & 1u) != 0;
        RecomputeCore(coreIndex);
        return;
    }

    if (encoding.crm == 12 && encoding.op2 == 7)
    {
        state.grpEnable1 = (value & 1u) != 0;
        RecomputeCore(coreIndex);
        return;
    }
}

Types::U64 Gic::ReadDistributor(Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    std::lock_guard<std::mutex> guard(gicLock);

    if (offset >= GICD_IROUTER && offset < GICD_IROUTER_END)
    {
        const Types::U32 id = Types::U32((offset - GICD_IROUTER) / 8);
        if (!IsSharedId(id)) return 0;
        if (size == Types::AccessSize::Doubleword) return sharedRouter[id];

        const bool high = ((offset - GICD_IROUTER) & 4) != 0;

        return high ? (sharedRouter[id] >> 32) : (sharedRouter[id] & 0xFFFFFFFFull);
    }

    if (IsDistributorByteRegion(offset))
    {
        Types::U64 value = 0;
        const Types::U32 count = Types::U32(size);

        for (Types::U32 index = 0; index < count; ++index)
        {
            const Types::U64 wordOffset = (offset + index) & ~Types::U64(3);
            const Types::U32 shift = Types::U32((offset + index) & 3) * 8;
            const Types::U32 word = ReadDistributorWord(wordOffset);
            value |= Types::U64((word >> shift) & 0xFF) << (index * 8);
        }

        return value;
    }

    if (size == Types::AccessSize::Doubleword)
    {
        const Types::U64 low = ReadDistributorWord(offset);
        const Types::U64 high = ReadDistributorWord(offset + 4);

        return low | (high << 32);
    }

    const Types::U32 word = ReadDistributorWord(offset & ~Types::U64(3));
    const Types::U32 shift = Types::U32(offset & 3) * 8;

    if (size == Types::AccessSize::Byte) return (word >> shift) & 0xFF;
    if (size == Types::AccessSize::Half) return (word >> shift) & 0xFFFF;

    return word;
}

void Gic::WriteDistributor(Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    std::lock_guard<std::mutex> guard(gicLock);

    if (offset >= GICD_IROUTER && offset < GICD_IROUTER_END)
    {
        const Types::U32 id = Types::U32((offset - GICD_IROUTER) / 8);
        if (!IsSharedId(id)) return;

        if (size == Types::AccessSize::Doubleword)
        {
            sharedRouter[id] = value;
        }
        else
        {
            const bool high = ((offset - GICD_IROUTER) & 4) != 0;
            const Types::U64 kept = high ? (sharedRouter[id] & 0xFFFFFFFFull) : (sharedRouter[id] & 0xFFFFFFFF00000000ull);
            sharedRouter[id] = high ? (kept | ((value & 0xFFFFFFFFull) << 32)) : (kept | (value & 0xFFFFFFFFull));
        }

        sharedTarget[id] = ResolveRoute(sharedRouter[id]);
        RecomputeAll();

        return;
    }

    if (IsDistributorByteRegion(offset))
    {
        const Types::U32 count = Types::U32(size);

        for (Types::U32 index = 0; index < count; ++index)
        {
            WriteDistributorByte(offset + index, Types::U8((value >> (index * 8)) & 0xFF));
        }

        return;
    }

    if (size == Types::AccessSize::Doubleword)
    {
        WriteDistributorWord(offset, Types::U32(value & 0xFFFFFFFFull));
        WriteDistributorWord(offset + 4, Types::U32(value >> 32));

        return;
    }

    WriteDistributorWord(offset & ~Types::U64(3), Types::U32(value & 0xFFFFFFFFull));
}

Types::U64 Gic::ReadRedistributor(Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    const Types::U64 coreIndex64 = offset / Gic::GICR_STRIDE;
    if (coreIndex64 >= Gic::MAX_CORES) return 0;
    const Types::U32 coreIndex = static_cast<Types::U32>(coreIndex64);

    const Types::U64 local = offset % Gic::GICR_STRIDE;

    std::lock_guard<std::mutex> guard(gicLock);

    if (coreIndex >= coreCount) return 0;

    const CoreState& core = cores[coreIndex];

    if (local == GICR_TYPER)
    {
        Types::U64 value = 1;
        value |= Types::U64(coreIndex) << 8;
        if (coreIndex + 1 == coreCount) value |= Types::U64(1) << 4;
        value |= PackedAffinity(core.mpidr) << 32;

        if (size == Types::AccessSize::Doubleword) return value;

        return value & 0xFFFFFFFFull;
    }

    if (local == GICR_TYPER + 4) return Types::U32(PackedAffinity(core.mpidr));
    if (local == GICR_PROPBASER) return size == Types::AccessSize::Doubleword ? core.propBaser : (core.propBaser & 0xFFFFFFFFull);
    if (local == GICR_PROPBASER + 4) return core.propBaser >> 32;
    if (local == GICR_PENDBASER) return size == Types::AccessSize::Doubleword ? core.pendBaser : (core.pendBaser & 0xFFFFFFFFull);
    if (local == GICR_PENDBASER + 4) return core.pendBaser >> 32;

    if (IsRedistributorByteRegion(local))
    {
        Types::U64 value = 0;
        const Types::U32 count = Types::U32(size);

        for (Types::U32 index = 0; index < count; ++index)
        {
            const Types::U64 wordOffset = (local + index) & ~Types::U64(3);
            const Types::U32 shift = Types::U32((local + index) & 3) * 8;
            const Types::U32 word = ReadRedistributorWord(coreIndex, wordOffset);
            value |= Types::U64((word >> shift) & 0xFF) << (index * 8);
        }

        return value;
    }

    if (size == Types::AccessSize::Doubleword)
    {
        const Types::U64 low = ReadRedistributorWord(coreIndex, local);
        const Types::U64 high = ReadRedistributorWord(coreIndex, local + 4);

        return low | (high << 32);
    }

    const Types::U32 word = ReadRedistributorWord(coreIndex, local & ~Types::U64(3));
    const Types::U32 shift = Types::U32(local & 3) * 8;

    if (size == Types::AccessSize::Byte) return (word >> shift) & 0xFF;
    if (size == Types::AccessSize::Half) return (word >> shift) & 0xFFFF;

    return word;
}

void Gic::WriteRedistributor(Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    const Types::U64 coreIndex64 = offset / Gic::GICR_STRIDE;
    if (coreIndex64 >= Gic::MAX_CORES) return;
    const Types::U32 coreIndex = static_cast<Types::U32>(coreIndex64);

    const Types::U64 local = offset % Gic::GICR_STRIDE;

    std::lock_guard<std::mutex> guard(gicLock);

    if (coreIndex >= coreCount) return;

    CoreState& core = cores[coreIndex];

    if (local == GICR_PROPBASER)
    {
        core.propBaser = size == Types::AccessSize::Doubleword ? value : ((core.propBaser & 0xFFFFFFFF00000000ull) | (value & 0xFFFFFFFFull));
        return;
    }

    if (local == GICR_PROPBASER + 4)
    {
        core.propBaser = (core.propBaser & 0xFFFFFFFFull) | ((value & 0xFFFFFFFFull) << 32);
        return;
    }

    if (local == GICR_PENDBASER)
    {
        core.pendBaser = size == Types::AccessSize::Doubleword ? value : ((core.pendBaser & 0xFFFFFFFF00000000ull) | (value & 0xFFFFFFFFull));
        return;
    }

    if (local == GICR_PENDBASER + 4)
    {
        core.pendBaser = (core.pendBaser & 0xFFFFFFFFull) | ((value & 0xFFFFFFFFull) << 32);
        return;
    }

    if (local == GICR_SETLPIR || local == GICR_CLRLPIR)
    {
        const Types::U32 interruptId = Types::U32(value & 0xFFFFFFFFull);
        if (!IsLpiId(interruptId)) return;

        const Types::U32 index = interruptId - Gic::LPI_BASE;

        if (local == GICR_SETLPIR)
        {
            MarkLpiPendingLocked(interruptId, coreIndex);
        }
        else if (lpiPending[index])
        {
            lpiPending[index] = false;
            if (lpiPendingCount != 0) --lpiPendingCount;
        }

        RecomputeCore(coreIndex);
        return;
    }

    if (local == GICR_INVLPIR)
    {
        RefreshLpiConfig(coreIndex, Types::U32(value & 0xFFFFFFFFull));
        RecomputeCore(coreIndex);
        return;
    }

    if (local == GICR_INVALLR)
    {
        RefreshLpiConfigAll(coreIndex);
        RecomputeCore(coreIndex);
        return;
    }

    if (IsRedistributorByteRegion(local))
    {
        const Types::U32 count = Types::U32(size);

        for (Types::U32 index = 0; index < count; ++index)
        {
            WriteRedistributorByte(coreIndex, local + index, Types::U8((value >> (index * 8)) & 0xFF));
        }

        return;
    }

    if (size == Types::AccessSize::Doubleword)
    {
        WriteRedistributorWord(coreIndex, local, Types::U32(value & 0xFFFFFFFFull));
        WriteRedistributorWord(coreIndex, local + 4, Types::U32(value >> 32));

        return;
    }

    WriteRedistributorWord(coreIndex, local & ~Types::U64(3), Types::U32(value & 0xFFFFFFFFull));
}

Types::U64 Gic::ReadIts(Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    std::lock_guard<std::mutex> guard(gicLock);

    if (offset == GITS_CTLR) return itsCtlr;
    if (offset == GITS_IIDR) return GITS_IIDR_VALUE;
    if (offset == GITS_TYPER) return size == Types::AccessSize::Doubleword ? BuildGitsTyper() : (BuildGitsTyper() & 0xFFFFFFFFull);
    if (offset == GITS_TYPER + 4) return BuildGitsTyper() >> 32;
    if (offset == GITS_CBASER) return size == Types::AccessSize::Doubleword ? itsCbaser : (itsCbaser & 0xFFFFFFFFull);
    if (offset == GITS_CBASER + 4) return itsCbaser >> 32;
    if (offset == GITS_CWRITER) return size == Types::AccessSize::Doubleword ? itsCwriter : (itsCwriter & 0xFFFFFFFFull);
    if (offset == GITS_CWRITER + 4) return itsCwriter >> 32;
    if (offset == GITS_CREADR) return size == Types::AccessSize::Doubleword ? itsCreadr : (itsCreadr & 0xFFFFFFFFull);
    if (offset == GITS_CREADR + 4) return itsCreadr >> 32;
    if (offset == GITS_PIDR2) return PIDR2_ARCH_GICV3;

    if (offset >= GITS_BASER && offset < GITS_BASER + Gic::ITS_BASER_COUNT * 8)
    {
        const Types::U32 index = Types::U32((offset - GITS_BASER) / 8);
        if (size == Types::AccessSize::Doubleword) return itsBaser[index];

        const bool high = ((offset - GITS_BASER) & 4) != 0;

        return high ? (itsBaser[index] >> 32) : (itsBaser[index] & 0xFFFFFFFFull);
    }

    return 0;
}

void Gic::WriteIts(Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    std::lock_guard<std::mutex> guard(gicLock);

    if (offset == Gic::GITS_TRANSLATER_OFFSET)
    {
        const Types::U32 eventId = Types::U32(value & 0xFFFFFFFFull);
        const Types::U32 deviceId = size == Types::AccessSize::Doubleword ? Types::U32(value >> 32) : 0;

        TranslateLpiLocked(deviceId, eventId);
        return;
    }

    if (offset == GITS_CTLR)
    {
        itsCtlr = Types::U32(value) & GITS_CTLR_ENABLED;
        if ((itsCtlr & GITS_CTLR_ENABLED) == 0) itsCtlr |= GITS_CTLR_QUIESCENT;

        DrainItsQueue();
        return;
    }

    if (offset == GITS_CBASER)
    {
        itsCbaser = size == Types::AccessSize::Doubleword ? value : ((itsCbaser & 0xFFFFFFFF00000000ull) | (value & 0xFFFFFFFFull));
        itsCreadr = 0;
        return;
    }

    if (offset == GITS_CBASER + 4)
    {
        itsCbaser = (itsCbaser & 0xFFFFFFFFull) | ((value & 0xFFFFFFFFull) << 32);
        itsCreadr = 0;
        return;
    }

    if (offset == GITS_CWRITER)
    {
        itsCwriter = size == Types::AccessSize::Doubleword ? value : ((itsCwriter & 0xFFFFFFFF00000000ull) | (value & 0xFFFFFFFFull));
        DrainItsQueue();
        return;
    }

    if (offset == GITS_CWRITER + 4)
    {
        itsCwriter = (itsCwriter & 0xFFFFFFFFull) | ((value & 0xFFFFFFFFull) << 32);
        DrainItsQueue();
        return;
    }

    if (offset >= GITS_BASER && offset < GITS_BASER + Gic::ITS_BASER_COUNT * 8)
    {
        const Types::U32 index = Types::U32((offset - GITS_BASER) / 8);
        const Types::U64 readOnly = itsBaser[index] & GITS_BASER_READ_ONLY;

        if (size == Types::AccessSize::Doubleword)
        {
            itsBaser[index] = readOnly | (value & ~GITS_BASER_READ_ONLY);
            return;
        }

        const bool high = ((offset - GITS_BASER) & 4) != 0;
        const Types::U64 merged = high ? ((itsBaser[index] & 0xFFFFFFFFull) | ((value & 0xFFFFFFFFull) << 32))
                                       : ((itsBaser[index] & 0xFFFFFFFF00000000ull) | (value & 0xFFFFFFFFull));

        itsBaser[index] = readOnly | (merged & ~GITS_BASER_READ_ONLY);

        return;
    }
}

bool Gic::IsPending(Types::U32 coreIndex, Types::U32 interruptId)
{
    if (coreIndex >= Gic::MAX_CORES) return false;

    std::lock_guard<std::mutex> guard(gicLock);

    if (IsPrivateId(interruptId)) return cores[coreIndex].pending[interruptId];
    if (IsSharedId(interruptId)) return sharedPending[interruptId];
    if (IsLpiId(interruptId)) return lpiPending[interruptId - Gic::LPI_BASE];

    return false;
}

bool Gic::IsActive(Types::U32 coreIndex, Types::U32 interruptId)
{
    if (coreIndex >= Gic::MAX_CORES) return false;

    std::lock_guard<std::mutex> guard(gicLock);

    if (IsPrivateId(interruptId)) return cores[coreIndex].active[interruptId];
    if (IsSharedId(interruptId)) return sharedActive[interruptId];

    return false;
}

bool Gic::IsEnabled(Types::U32 coreIndex, Types::U32 interruptId)
{
    if (coreIndex >= Gic::MAX_CORES) return false;

    std::lock_guard<std::mutex> guard(gicLock);

    if (IsPrivateId(interruptId)) return cores[coreIndex].enabled[interruptId];
    if (IsSharedId(interruptId)) return sharedEnabled[interruptId];
    if (IsLpiId(interruptId)) return lpiEnabled[interruptId - Gic::LPI_BASE];

    return false;
}

Types::U32 Gic::PriorityOf(Types::U32 coreIndex, Types::U32 interruptId)
{
    if (coreIndex >= Gic::MAX_CORES) return Gic::IDLE_PRIORITY;

    std::lock_guard<std::mutex> guard(gicLock);

    return PriorityOfId(coreIndex, interruptId);
}

Types::U32 Gic::PriorityMaskOf(Types::U32 coreIndex)
{
    if (coreIndex >= Gic::MAX_CORES) return 0;

    std::lock_guard<std::mutex> guard(gicLock);

    return MaskPriority(cores[coreIndex].pmr);
}

Types::U32 Gic::RunningPriorityOf(Types::U32 coreIndex)
{
    if (coreIndex >= Gic::MAX_CORES) return Gic::IDLE_PRIORITY;

    std::lock_guard<std::mutex> guard(gicLock);

    return RunningPriority(cores[coreIndex]);
}

Types::U32 Gic::RoutedCoreOf(Types::U32 interruptId)
{
    if (!IsSharedId(interruptId)) return Gic::MAX_CORES;

    std::lock_guard<std::mutex> guard(gicLock);

    return sharedTarget[interruptId];
}

static_assert(Gic::SNAPSHOT_ICH_AP_COUNT == ICH_ACTIVE_PRIORITY_COUNT,
    "Gic::SavedState mirrors the ICH active-priority registers, so a change to ICH_PREEMPTION_BITS must bump the Gic "
    "snapshot module version and this constant together, otherwise an old snapshot restores a short register file");

static_assert(Gic::SNAPSHOT_ICH_LR_COUNT == ICH_LIST_REGISTER_COUNT,
    "Gic::SavedState mirrors the ICH list registers, so a change to ICH_LIST_REGISTER_COUNT must bump the Gic snapshot "
    "module version and this constant together");

bool Gic::SaveState(Gic::SavedState& state)
{
    std::lock_guard<std::mutex> guard(gicLock);

    if (!initialised) return false;

    state.gicdCtlr = gicdCtlr;
    state.coreCount = coreCount;
    state.itsCtlr = itsCtlr;
    state.itsCbaser = itsCbaser;
    state.itsCwriter = itsCwriter;
    state.itsCreadr = itsCreadr;
    state.lpiPendingCount = lpiPendingCount;

    for (Types::U32 index = 0; index < Gic::ITS_BASER_COUNT; ++index) state.itsBaser[index] = itsBaser[index];

    for (Types::U32 id = 0; id < Gic::SHARED_ID_COUNT; ++id)
    {
        state.sharedRouter[id] = sharedRouter[id];
        state.sharedEnabled[id] = sharedEnabled[id] ? 1u : 0u;
        state.sharedPending[id] = sharedPending[id] ? 1u : 0u;
        state.sharedActive[id] = sharedActive[id] ? 1u : 0u;
        state.sharedLevel[id] = sharedLevel[id] ? 1u : 0u;
        state.sharedGroup1[id] = sharedGroup1[id] ? 1u : 0u;
        state.sharedEdge[id] = sharedEdge[id] ? 1u : 0u;
        state.sharedPriority[id] = sharedPriority[id];
    }

    for (Types::U32 index = 0; index < Gic::MAX_CORES; ++index)
    {
        const CoreState& core = cores[index];
        Gic::SavedCore& saved = state.cores[index];

        saved.mpidr = core.mpidr;
        saved.propBaser = core.propBaser;
        saved.pendBaser = core.pendBaser;

        for (Types::U32 slot = 0; slot < ICH_LIST_REGISTER_COUNT; ++slot) saved.ichLr[slot] = core.ichLr[slot];

        saved.pmr = core.pmr;
        saved.bpr0 = core.bpr0;
        saved.bpr1 = core.bpr1;
        saved.iccCtlr = core.iccCtlr;
        saved.iccCtlrEl3 = core.iccCtlrEl3;
        saved.sre = core.sre;
        saved.sreEl2 = core.sreEl2;
        saved.sreEl3 = core.sreEl3;
        saved.ichHcr = core.ichHcr;
        saved.ichVmcr = core.ichVmcr;

        for (Types::U32 slot = 0; slot < ICH_ACTIVE_PRIORITY_COUNT; ++slot)
        {
            saved.ichAp0r[slot] = core.ichAp0r[slot];
            saved.ichAp1r[slot] = core.ichAp1r[slot];
        }

        for (Types::U32 slot = 0; slot < Gic::MAX_ACTIVE_DEPTH; ++slot)
        {
            saved.activePriority[slot] = core.activePriority[slot];
            saved.activeGroup[slot] = core.activeGroup[slot];
        }

        saved.activeDepth = core.activeDepth;
        saved.rdCtlr = core.rdCtlr;
        saved.waker = core.waker;
        saved.grpEnable0 = core.grpEnable0 ? 1u : 0u;
        saved.grpEnable1 = core.grpEnable1 ? 1u : 0u;
        saved.hintGroup0 = core.hintGroup0.load(std::memory_order_relaxed);
        saved.hintGroup1 = core.hintGroup1.load(std::memory_order_relaxed);
        saved.irqAsserted = core.irqAsserted.load(std::memory_order_relaxed) ? 1u : 0u;
        saved.fiqAsserted = core.fiqAsserted.load(std::memory_order_relaxed) ? 1u : 0u;

        for (Types::U32 id = 0; id < Gic::PRIVATE_LIMIT; ++id)
        {
            saved.enabled[id] = core.enabled[id] ? 1u : 0u;
            saved.pending[id] = core.pending[id] ? 1u : 0u;
            saved.active[id] = core.active[id] ? 1u : 0u;
            saved.level[id] = core.level[id] ? 1u : 0u;
            saved.group1[id] = core.group1[id] ? 1u : 0u;
            saved.edge[id] = core.edge[id] ? 1u : 0u;
            saved.priority[id] = core.priority[id];
        }
    }

    for (Types::U32 index = 0; index < Gic::LPI_COUNT; ++index)
    {
        state.lpiEnabled[index] = lpiEnabled[index] ? 1u : 0u;
        state.lpiPending[index] = lpiPending[index] ? 1u : 0u;
        state.lpiPriority[index] = lpiPriority[index];
        state.lpiTarget[index] = lpiTarget[index];
    }

    for (Types::U32 index = 0; index < Gic::ITS_DEVICE_SLOTS; ++index)
    {
        state.itsDevices[index].ittAddress = itsDevices[index].ittAddress;
        state.itsDevices[index].deviceId = itsDevices[index].deviceId;
        state.itsDevices[index].eventBits = itsDevices[index].eventBits;
        state.itsDevices[index].valid = itsDevices[index].valid ? 1u : 0u;
        state.itsDevices[index].reserved = 0;
    }

    for (Types::U32 index = 0; index < Gic::ITS_COLLECTION_SLOTS; ++index)
    {
        state.itsCollections[index].targetCore = itsCollections[index].targetCore;
        state.itsCollections[index].valid = itsCollections[index].valid ? 1u : 0u;
    }

    for (Types::U32 index = 0; index < Gic::ITS_MAPPING_SLOTS; ++index)
    {
        state.itsMappings[index].deviceId = itsMappings[index].deviceId;
        state.itsMappings[index].eventId = itsMappings[index].eventId;
        state.itsMappings[index].interruptId = itsMappings[index].interruptId;
        state.itsMappings[index].collectionId = itsMappings[index].collectionId;
        state.itsMappings[index].valid = itsMappings[index].valid ? 1u : 0u;
        state.itsMappings[index].occupied = itsMappings[index].occupied ? 1u : 0u;
    }

    return true;
}

bool Gic::RestoreState(const Gic::SavedState& state)
{
    {
        std::lock_guard<std::mutex> guard(gicLock);

        if (!initialised) return false;
        if (state.coreCount != coreCount) return false;

        for (Types::U32 index = 0; index < Gic::MAX_CORES; ++index)
        {
            if (state.cores[index].activeDepth > Gic::MAX_ACTIVE_DEPTH) return false;
        }

        for (Types::U32 index = 0; index < Gic::LPI_COUNT; ++index)
        {
            if (state.lpiTarget[index] >= Gic::MAX_CORES) return false;
            if ((state.lpiEnabled[index] != 0 || state.lpiPending[index] != 0) && state.lpiTarget[index] >= coreCount) return false;
        }

        for (Types::U32 index = 0; index < Gic::ITS_COLLECTION_SLOTS; ++index)
        {
            if (state.itsCollections[index].valid != 0 && state.itsCollections[index].targetCore >= coreCount) return false;
        }

        for (Types::U32 index = 0; index < Gic::ITS_MAPPING_SLOTS; ++index)
        {
            if (state.itsMappings[index].valid != 0)
            {
                if (!IsLpiId(state.itsMappings[index].interruptId)) return false;
                if (state.itsMappings[index].collectionId >= Gic::ITS_COLLECTION_SLOTS) return false;
            }
        }

        gicdCtlr = state.gicdCtlr;
        itsCtlr = state.itsCtlr;
        itsCbaser = state.itsCbaser;
        itsCwriter = state.itsCwriter;
        itsCreadr = state.itsCreadr;

        for (Types::U32 index = 0; index < Gic::ITS_BASER_COUNT; ++index) itsBaser[index] = state.itsBaser[index];

        for (Types::U32 id = 0; id < Gic::SHARED_ID_COUNT; ++id)
        {
            sharedRouter[id] = state.sharedRouter[id];
            sharedEnabled[id] = state.sharedEnabled[id] != 0;
            sharedPending[id] = state.sharedPending[id] != 0;
            sharedActive[id] = state.sharedActive[id] != 0;
            sharedLevel[id] = state.sharedLevel[id] != 0;
            sharedGroup1[id] = state.sharedGroup1[id] != 0;
            sharedEdge[id] = state.sharedEdge[id] != 0;
            sharedPriority[id] = state.sharedPriority[id];
        }

        for (Types::U32 index = 0; index < Gic::MAX_CORES; ++index)
        {
            CoreState& core = cores[index];
            const Gic::SavedCore& saved = state.cores[index];

            core.mpidr = saved.mpidr;
            core.propBaser = saved.propBaser;
            core.pendBaser = saved.pendBaser;

            for (Types::U32 slot = 0; slot < ICH_LIST_REGISTER_COUNT; ++slot) core.ichLr[slot] = saved.ichLr[slot];

            core.pmr = saved.pmr;
            core.bpr0 = saved.bpr0;
            core.bpr1 = saved.bpr1;
            core.iccCtlr = saved.iccCtlr;
            core.iccCtlrEl3 = saved.iccCtlrEl3;
            core.sre = saved.sre;
            core.sreEl2 = saved.sreEl2;
            core.sreEl3 = saved.sreEl3;
            core.ichHcr = saved.ichHcr;
            core.ichVmcr = saved.ichVmcr;

            for (Types::U32 slot = 0; slot < ICH_ACTIVE_PRIORITY_COUNT; ++slot)
            {
                core.ichAp0r[slot] = saved.ichAp0r[slot];
                core.ichAp1r[slot] = saved.ichAp1r[slot];
            }

            for (Types::U32 slot = 0; slot < Gic::MAX_ACTIVE_DEPTH; ++slot)
            {
                core.activePriority[slot] = saved.activePriority[slot];
                core.activeGroup[slot] = saved.activeGroup[slot];
            }

            core.activeDepth = saved.activeDepth;
            core.rdCtlr = saved.rdCtlr;
            core.waker = saved.waker;
            core.grpEnable0 = saved.grpEnable0 != 0;
            core.grpEnable1 = saved.grpEnable1 != 0;
            core.hintGroup0.store(saved.hintGroup0, std::memory_order_relaxed);
            core.hintGroup1.store(saved.hintGroup1, std::memory_order_relaxed);
            core.irqAsserted.store(saved.irqAsserted != 0, std::memory_order_relaxed);
            core.fiqAsserted.store(saved.fiqAsserted != 0, std::memory_order_relaxed);

            for (Types::U32 id = 0; id < Gic::PRIVATE_LIMIT; ++id)
            {
                core.enabled[id] = saved.enabled[id] != 0;
                core.pending[id] = saved.pending[id] != 0;
                core.active[id] = saved.active[id] != 0;
                core.level[id] = saved.level[id] != 0;
                core.group1[id] = saved.group1[id] != 0;
                core.edge[id] = saved.edge[id] != 0;
                core.priority[id] = saved.priority[id];
            }
        }

        Types::U32 pendingCount = 0;
        for (Types::U32 index = 0; index < Gic::LPI_COUNT; ++index)
        {
            lpiEnabled[index] = state.lpiEnabled[index] != 0;
            lpiPending[index] = state.lpiPending[index] != 0;
            lpiPriority[index] = state.lpiPriority[index];
            lpiTarget[index] = state.lpiTarget[index];
            if (lpiPending[index]) ++pendingCount;
        }
        lpiPendingCount = pendingCount;

        for (Types::U32 index = 0; index < Gic::ITS_DEVICE_SLOTS; ++index)
        {
            itsDevices[index].ittAddress = state.itsDevices[index].ittAddress;
            itsDevices[index].deviceId = state.itsDevices[index].deviceId;
            itsDevices[index].eventBits = state.itsDevices[index].eventBits;
            itsDevices[index].valid = state.itsDevices[index].valid != 0;
        }

        for (Types::U32 index = 0; index < Gic::ITS_COLLECTION_SLOTS; ++index)
        {
            itsCollections[index].targetCore = state.itsCollections[index].targetCore;
            itsCollections[index].valid = state.itsCollections[index].valid != 0;
        }

        for (Types::U32 index = 0; index < Gic::ITS_MAPPING_SLOTS; ++index)
        {
            itsMappings[index].deviceId = state.itsMappings[index].deviceId;
            itsMappings[index].eventId = state.itsMappings[index].eventId;
            itsMappings[index].interruptId = state.itsMappings[index].interruptId;
            itsMappings[index].collectionId = state.itsMappings[index].collectionId;
            itsMappings[index].valid = state.itsMappings[index].valid != 0;
            itsMappings[index].occupied = state.itsMappings[index].occupied != 0;
        }

        RefreshRouting();
        RecomputeAll();
    }

    return true;
}
