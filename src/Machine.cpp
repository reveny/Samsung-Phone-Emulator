#include "Machine.hpp"
#include "Hvf.hpp"

#include "AdbPipe.hpp"
#include "BootChain.hpp"
#include "Clock.hpp"
#include "Decoder.hpp"
#include "DeviceIds.hpp"
#include "Exception.hpp"
#include "Gic.hpp"
#include "Interpreter.hpp"
#include "Irq.hpp"
#include "Memory.hpp"
#include "Mmio.hpp"
#include "Mmu.hpp"
#include "Pbl.hpp"
#include "WorldSwitch.hpp"
#include "GicBridge.hpp"
#include "Psci.hpp"
#include "Rkp.hpp"
#include "Kdp.hpp"
#include "Snapshot.hpp"
#include "SysReg.hpp"
#include "Timer.hpp"
#include "Devices.hpp"
#include "Scm.hpp"
#include "Spmi.hpp"
#include "ResetGate.hpp"
#include "HwVault.hpp"
#include "K250a.hpp"
#include "Uart.hpp"
#include "VerifiedBoot.hpp"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

struct TraceEntry
{
    Types::U64 pc;
    Types::U64 retired;
    Types::U32 raw;
    Types::U8 exceptionLevel;
    const char* name;
};

struct DeviceTreeEdit
{
    Types::U32 insertOffset;
    Types::U32 dropStart;
    Types::U32 dropEnd;
    Types::U32 memoryNameStart;
    Types::U32 memoryNameEnd;
    Types::U32 memoryRegStart;
    Types::U32 memoryRegEnd;
    Types::U32 gicRegStart;
    Types::U32 gicRegEnd;
    Types::U32 gicStrideStart;
    Types::U32 gicStrideEnd;
    Types::U32 gicAddressCells;
    Types::U32 gicSizeCells;
    Types::U32 pathDeleteStart[Machine::PATH_DELETION_COUNT];
    Types::U32 pathDeleteEnd[Machine::PATH_DELETION_COUNT];
    Types::U32 additionInsert[Machine::NODE_ADDITION_COUNT];
    Types::U32 referenceStart[Machine::NODE_ADDITION_COUNT];
    Types::U32 referenceEnd[Machine::NODE_ADDITION_COUNT];
    Types::U32 maxPhandle;
    Types::U32 initrdStartStart;
    Types::U32 initrdStartEnd;
    Types::U32 initrdEndStart;
    Types::U32 initrdEndEnd;
    Types::U32 addressCells;
    Types::U32 sizeCells;
    Types::U32 adbParentInsert;
    Types::U32 aliasesInsert;
    Types::U32 adbClockValueStart;
    Types::U32 adbClockValueLength;
    bool adbParentPresent;
    bool aliasesPresent;
    bool adbClockPresent;
    bool initrdStartPresent;
    bool initrdEndPresent;
    bool chosenPresent;
    bool memoryPresent;
    bool memoryNamed;
    bool gicPresent;
    bool gicStridePresent;
    bool pathDeletePresent[Machine::PATH_DELETION_COUNT];
    bool additionParentPresent[Machine::NODE_ADDITION_COUNT];
    bool referencePresent[Machine::NODE_ADDITION_COUNT];
    Types::U32 linkInsert[Machine::PROPERTY_LINK_COUNT];
    Types::U32 linkPhandle[Machine::PROPERTY_LINK_COUNT];
    bool linkSourcePresent[Machine::PROPERTY_LINK_COUNT];
    bool linkTargetPresent[Machine::PROPERTY_LINK_COUNT];
};

enum class PropertyKind
{
    Text,
    Cell
};

struct NodeProperty
{
    const char* name;
    const char* text;
    Types::U32 cell;
    PropertyKind kind;
};

struct NodeAddition
{
    const char* parentPath;
    const char* name;
    const char* referencePath;
    const char* referenceProperty;
    NodeProperty properties[Machine::MAX_ADDED_PROPERTIES];
    Types::U32 propertyCount;
};

struct PathDeletion
{
    const char* path;
    const char* property;
};

struct PropertyLink
{
    const char* path;
    const char* property;
    const char* targetPath;
};

struct MemoryBank
{
    Types::U64 base;
    Types::U64 size;
};

struct BlobSplice
{
    Types::U32 start;
    Types::U32 end;
    Types::U32 length;
    const Types::U8* bytes;
};

struct MmuMirror
{
    Types::U64 sctlr;
    Types::U64 ttbr0;
    Types::U64 ttbr1;
    Types::U64 tcr;
    Types::U64 mair;
    bool valid;
};

static const PathDeletion PATH_DELETIONS[Machine::PATH_DELETION_COUNT] = {
    { Machine::TIMER_NODE_PATH, Machine::COMPATIBLE_PROPERTY },
    { Machine::APPS_RSC_NODE_PATH, Machine::POWER_DOMAINS_PROPERTY },
    { Machine::UFS_NODE_PATH, Machine::IOMMUS_PROPERTY },
    { Machine::UFS_NODE_PATH, Machine::IOMMU_MAP_PROPERTY },
    { Machine::UFS_NODE_PATH, Machine::INTERCONNECTS_PROPERTY },
    { Machine::UFS_NODE_PATH, Machine::INTERCONNECT_NAMES_PROPERTY },
    { Machine::UFS_NODE_PATH, Machine::RESETS_PROPERTY },
    { Machine::UFS_NODE_PATH, Machine::RESET_NAMES_PROPERTY },
    { Machine::UFS_PHY_NODE_PATH, Machine::RESETS_PROPERTY },
    { Machine::UFS_PHY_NODE_PATH, Machine::RESET_NAMES_PROPERTY },
    { Machine::UFS_PHY_NODE_PATH, Machine::POWER_DOMAINS_PROPERTY },
    { Machine::HS_UART_NODE_PATH, Machine::COMPATIBLE_PROPERTY },
    { Machine::SCMI_NODE_PATH, Machine::COMPATIBLE_PROPERTY },
    { "/soc/qcedev@1de0000", Machine::IOMMUS_PROPERTY },
    { "/soc/qcedev@1de0000/qcom_cedev_ns_cb", Machine::IOMMUS_PROPERTY },
    { "/soc/qcedev@1de0000/qcom_cedev_s_cb", Machine::IOMMUS_PROPERTY },
    { "/soc/sdhci@8804000", Machine::IOMMUS_PROPERTY },
    { "/soc/iommu_test_device/usecase0_apps", Machine::IOMMUS_PROPERTY },
    { "/soc/iommu_test_device/usecase1_apps_fastmap", Machine::IOMMUS_PROPERTY },
    { "/soc/iommu_test_device/usecase2_apps_atomic", Machine::IOMMUS_PROPERTY },
    { "/soc/iommu_test_device/usecase3_apps_dma", Machine::IOMMUS_PROPERTY },
    { "/soc/iommu_test_device/usecase4_apps_secure", Machine::IOMMUS_PROPERTY },
    { "/soc/tmc@10048000", Machine::IOMMUS_PROPERTY },
    { "/soc/tmc@1004f000", Machine::IOMMUS_PROPERTY },
    { "/soc/qcom,gpi-dma@a00000", Machine::IOMMUS_PROPERTY },
    { "/soc/qcom,qupv3_1_geni_se@ac0000", Machine::IOMMUS_PROPERTY },
    { "/soc/qcom,gpi-dma@800000", Machine::IOMMUS_PROPERTY },
    { "/soc/usb_audio_qmi_dev", Machine::IOMMUS_PROPERTY },
    { "/soc/qcom,pcie@1c00000", Machine::IOMMU_MAP_PROPERTY },
    { "/soc/qcom,pcie@1c00000", "msi-map" },
    { "/soc/qcom,pcie@1c00000/pcie0_rp/cnss_pci0", "qcom,iommu-group" },
    { "/soc/qcom,pcie@1c08000", Machine::IOMMU_MAP_PROPERTY },
    { "/soc/qcom,pcie@0x40000000", Machine::IOMMUS_PROPERTY },
    { "/soc/qcom,ipa@3e00000/ipa_smmu_ap", Machine::COMPATIBLE_PROPERTY },
    { "/soc/qcom,ipa@3e00000/ipa_smmu_wlan", Machine::COMPATIBLE_PROPERTY },
    { "/soc/qcom,ipa@3e00000/ipa_smmu_uc", Machine::COMPATIBLE_PROPERTY },
    { "/soc/qcom,ipa@3e00000/ipa_smmu_11ad", Machine::COMPATIBLE_PROPERTY }
};

static const NodeAddition NODE_ADDITIONS[Machine::NODE_ADDITION_COUNT] = {
    {
        Machine::ROOT_NODE_PATH,
        Machine::VDD_HBA_REGULATOR_NODE,
        Machine::UFS_NODE_PATH,
        Machine::VDD_HBA_SUPPLY_PROPERTY,
        { { Machine::COMPATIBLE_PROPERTY, Machine::REGULATOR_FIXED_COMPATIBLE, 0, PropertyKind::Text },
          { Machine::REGULATOR_NAME_PROPERTY, Machine::VDD_HBA_REGULATOR_LABEL, 0, PropertyKind::Text } },
        2
    },
    {
        Machine::ROOT_NODE_PATH,
        Machine::VDDA_PHY_REGULATOR_NODE,
        Machine::UFS_PHY_NODE_PATH,
        Machine::VDDA_PHY_SUPPLY_PROPERTY,
        { { Machine::COMPATIBLE_PROPERTY, Machine::REGULATOR_FIXED_COMPATIBLE, 0, PropertyKind::Text },
          { Machine::REGULATOR_NAME_PROPERTY, Machine::VDDA_PHY_REGULATOR_LABEL, 0, PropertyKind::Text },
          { Machine::REGULATOR_MIN_MICROVOLT_PROPERTY, nullptr, Machine::VDDA_PHY_MICROVOLT, PropertyKind::Cell },
          { Machine::REGULATOR_MAX_MICROVOLT_PROPERTY, nullptr, Machine::VDDA_PHY_MICROVOLT, PropertyKind::Cell } },
        4
    },
    {
        Machine::ROOT_NODE_PATH,
        Machine::VDDA_PLL_REGULATOR_NODE,
        Machine::UFS_PHY_NODE_PATH,
        Machine::VDDA_PLL_SUPPLY_PROPERTY,
        { { Machine::COMPATIBLE_PROPERTY, Machine::REGULATOR_FIXED_COMPATIBLE, 0, PropertyKind::Text },
          { Machine::REGULATOR_NAME_PROPERTY, Machine::VDDA_PLL_REGULATOR_LABEL, 0, PropertyKind::Text },
          { Machine::REGULATOR_MIN_MICROVOLT_PROPERTY, nullptr, Machine::VDDA_PLL_MICROVOLT, PropertyKind::Cell },
          { Machine::REGULATOR_MAX_MICROVOLT_PROPERTY, nullptr, Machine::VDDA_PLL_MICROVOLT, PropertyKind::Cell } },
        4
    }
};

static const PropertyLink PROPERTY_LINKS[Machine::PROPERTY_LINK_COUNT] = {
    { "/soc/qcom,pcie@1c00000", "msi-parent", "/soc/qcom,pcie0_msi@0x17110040" }
};

struct SerialAddition
{
    const char* name;
    const char* path;
    const char* alias;
    Types::U32 base;
    Types::U32 interrupt;
};

static const SerialAddition ADB_SERIALS[Machine::ADB_SERIAL_COUNT] = {
    { "serial@a900000", "/soc/qcom,qupv3_1_geni_se@ac0000/serial@a900000", "serial1",
      static_cast<Types::U32>(AdbPipe::PORT0_BASE), AdbPipe::PORT0_INTERRUPT },
    { "serial@a904000", "/soc/qcom,qupv3_1_geni_se@ac0000/serial@a904000", "serial2",
      static_cast<Types::U32>(AdbPipe::PORT1_BASE), AdbPipe::PORT1_INTERRUPT }
};

static_assert(Machine::MAX_SPLICES >= 7 + Machine::PATH_DELETION_COUNT + 2 * Machine::NODE_ADDITION_COUNT +
                                          Machine::PROPERTY_LINK_COUNT + Machine::ADB_SERIAL_SPLICES,
              "the splice table must hold every devicetree edit");

static_assert(Machine::ADB_SERIAL_COUNT == AdbPipe::PORT_COUNT,
              "one devicetree serial engine is added per adb pipe port");

static Machine::Config gConfig = {};
static Machine::BootInfo gBoot = {};
static Machine::Stage gStage = Machine::Stage::None;
static Machine::Stage gFailedStage = Machine::Stage::None;
static const char* gFailureReason = "";

struct CoreRunState
{
    Types::U64 exceptionRun;
    Types::U64 exceptionsLogged;
    Types::U64 retiredAtLastException;
    Types::U64 barrenIdles;
    bool halted;
    bool haltedOnEvent;
};

static CpuState::Core gCores[Types::NUM_CORES];
static std::atomic<bool> gPowered[Types::NUM_CORES];
static Types::U64 gFurthestPc[Types::NUM_CORES];
static MmuMirror gMirror[Types::NUM_CORES];
static CoreRunState gRunState[Types::NUM_CORES];

static TraceEntry gRing[Machine::TRACE_RING_DEPTH];
static Types::U32 gRingCount = 0;
static Types::U32 gRingNext = 0;

static constexpr Types::U32 CPU_GAP_ESR_EC_SHIFT = 26;
static constexpr Types::U64 CPU_GAP_ESR_IL_BIT = Types::U64(1) << 25;
static constexpr Types::U32 CPU_GAP_SPSR_EL_SHIFT = 2;

static Machine::CpuGap gCpuGaps[Machine::CPU_GAP_CAPACITY];
static Types::U32 gCpuGapCount = 0;
static Types::U64 gCpuGapEvents = 0;
static Types::U64 gCpuGapsDropped = 0;

static bool gTraceInstructions = false;
static bool gTraceRing = false;
static Types::U64 gBreakArrivals = 0;
static Types::U64 gIdleReports = 0;
static bool gReady = false;
static bool gWarmBoot = false;
static Machine::BootMode gBootMode = Machine::BootMode::Normal;
static Types::U32 gWarmResets = 0;

static Machine::SliceHook gSliceHook = nullptr;
static void* gSliceContext = nullptr;

static constexpr Types::U32 CPU_SNAPSHOT_VERSION = 1;

static const Types::U32 ENC_SCTLR_EL1 = SysReg::PackEncoding(3, 0, 1, 0, 0);
static const Types::U32 ENC_TTBR0_EL1 = SysReg::PackEncoding(3, 0, 2, 0, 0);
static const Types::U32 ENC_TTBR1_EL1 = SysReg::PackEncoding(3, 0, 2, 0, 1);
static const Types::U32 ENC_TCR_EL1 = SysReg::PackEncoding(3, 0, 2, 0, 2);
static const Types::U32 ENC_MAIR_EL1 = SysReg::PackEncoding(3, 0, 10, 2, 0);
static const Types::U32 ENC_SCTLR_EL2 = SysReg::PackEncoding(3, 4, 1, 0, 0);
static const Types::U32 ENC_HCR_EL2 = SysReg::PackEncoding(3, 4, 1, 1, 0);
static const Types::U32 ENC_TTBR0_EL2 = SysReg::PackEncoding(3, 4, 2, 0, 0);
static const Types::U32 ENC_TTBR1_EL2 = SysReg::PackEncoding(3, 4, 2, 0, 1);
static const Types::U32 ENC_TCR_EL2 = SysReg::PackEncoding(3, 4, 2, 0, 2);
static const Types::U32 ENC_MAIR_EL2 = SysReg::PackEncoding(3, 4, 10, 2, 0);
static const Types::U32 ENC_SCTLR_EL3 = SysReg::PackEncoding(3, 6, 1, 0, 0);
static const Types::U32 ENC_TTBR0_EL3 = SysReg::PackEncoding(3, 6, 2, 0, 0);
static const Types::U32 ENC_TCR_EL3 = SysReg::PackEncoding(3, 6, 2, 0, 2);
static const Types::U32 ENC_MAIR_EL3 = SysReg::PackEncoding(3, 6, 10, 2, 0);

static constexpr Types::U64 SCTLR_M_BIT = 1;
static constexpr Types::U64 HCR_E2H_BIT = 1ULL << 34;
static constexpr Types::U64 ASID_SHIFT = 48;
static constexpr Types::U64 TCR_A1_BIT = 1ULL << 22;
static constexpr Types::U64 VECTOR_SPAN = 0x800;
static constexpr Types::U64 BREAK_DUMP_BYTES = 128;
static constexpr Types::U32 EXCEPTION_LOG_LIMIT = 16;
static constexpr Types::U64 IDLE_REPORT_LIMIT = 24;
static constexpr Types::U64 IDLE_BARREN_LIMIT = 1u << 20;
static constexpr Types::U64 SECURE_COLD_BOOT_MAX_STEPS = 50000000ULL;
static constexpr Types::U64 SECURE_COLD_BOOT_SETTLE_STEPS = 4000000ULL;
static constexpr Types::U64 EXCEPTION_STORM_WINDOW = 1u << 16;
static constexpr Types::U32 RESUMABLE_EXITS =
    Types::EXIT_INTERRUPT | Types::EXIT_ERET | Types::EXIT_FAULT | Types::EXIT_SMC | Types::EXIT_WORLD;

static bool RangesOverlap(Types::U64 firstStart, Types::U64 firstBytes, Types::U64 secondStart, Types::U64 secondBytes)
{
    if (firstBytes == 0 || secondBytes == 0) return false;

    const Types::U64 firstLast = firstBytes - 1 > ~Types::U64(0) - firstStart ? ~Types::U64(0) : firstStart + (firstBytes - 1);
    const Types::U64 secondLast = secondBytes - 1 > ~Types::U64(0) - secondStart ? ~Types::U64(0) : secondStart + (secondBytes - 1);

    return firstStart <= secondLast && secondStart <= firstLast;
}

static Types::U64 AlignUp(Types::U64 value, Types::U64 alignment)
{
    if (alignment == 0) return value;

    return (value + alignment - 1) & ~(alignment - 1);
}

static Types::U64 ReadLittle64(const Types::U8* bytes)
{
    Types::U64 value = 0;

    for (Types::U32 index = 0; index < 8; ++index)
    {
        value |= Types::U64(bytes[index]) << (index * 8);
    }

    return value;
}

static Types::U32 ReadLittle32(const Types::U8* bytes)
{
    return Types::U32(bytes[0]) | (Types::U32(bytes[1]) << 8) | (Types::U32(bytes[2]) << 16) | (Types::U32(bytes[3]) << 24);
}

static Types::U64 BootconfigBlockBytes(const char* path, Types::U64 fileBytes)
{
    if (fileBytes < Machine::BOOTCONFIG_TRAILER_BYTES) return 0;

    std::FILE* file = std::fopen(path, "rb");
    if (!file) return 0;

    Types::U8 trailer[Machine::BOOTCONFIG_TRAILER_BYTES];
    const bool read = std::fseek(file, static_cast<long>(fileBytes - Machine::BOOTCONFIG_TRAILER_BYTES), SEEK_SET) == 0 &&
                      std::fread(trailer, 1, sizeof(trailer), file) == sizeof(trailer);
    std::fclose(file);

    if (!read) return 0;
    if (std::memcmp(trailer + 8, Machine::BOOTCONFIG_MAGIC, Machine::BOOTCONFIG_MAGIC_BYTES) != 0) return 0;

    const Types::U64 blockBytes = Types::U64(ReadLittle32(trailer)) + Machine::BOOTCONFIG_TRAILER_BYTES;

    if (blockBytes > fileBytes || blockBytes > Machine::BOOTCONFIG_MAX_BYTES) return 0;

    return blockBytes;
}

static Types::U32 ReadBig32(const Types::U8* bytes)
{
    return (Types::U32(bytes[0]) << 24) | (Types::U32(bytes[1]) << 16) | (Types::U32(bytes[2]) << 8) | Types::U32(bytes[3]);
}

static void WriteBig32(Types::U8* bytes, Types::U32 value)
{
    bytes[0] = static_cast<Types::U8>(value >> 24);
    bytes[1] = static_cast<Types::U8>(value >> 16);
    bytes[2] = static_cast<Types::U8>(value >> 8);
    bytes[3] = static_cast<Types::U8>(value);
}

static Types::U32 AlignUp32(Types::U32 value, Types::U32 alignment)
{
    return (value + alignment - 1) & ~(alignment - 1);
}

static bool NameEquals(const Types::U8* block, Types::U32 offset, Types::U32 limit, const char* text)
{
    if (offset >= limit) return false;

    const Types::U32 available = limit - offset;
    Types::U32 index = 0;

    while (index < available)
    {
        const Types::U8 current = block[offset + index];

        if (current != static_cast<Types::U8>(text[index])) return false;
        if (current == 0) return true;

        index = index + 1;
    }

    return false;
}

static bool NameIsMemory(const Types::U8* block, Types::U32 offset, Types::U32 limit)
{
    if (NameEquals(block, offset, limit, Machine::MEMORY_NODE_NAME)) return true;

    const Types::U32 span = static_cast<Types::U32>(std::strlen(Machine::MEMORY_NODE_NAME));

    if (offset >= limit || span >= limit - offset) return false;

    for (Types::U32 index = 0; index < span; ++index)
    {
        if (block[offset + index] != static_cast<Types::U8>(Machine::MEMORY_NODE_NAME[index])) return false;
    }

    return block[offset + span] == static_cast<Types::U8>('@');
}

static bool NameMatchesSpan(const Types::U8* block, Types::U32 offset, Types::U32 limit, const char* text, Types::U32 span)
{
    if (offset >= limit || span >= limit - offset) return false;

    for (Types::U32 index = 0; index < span; ++index)
    {
        if (block[offset + index] != static_cast<Types::U8>(text[index])) return false;
    }

    return block[offset + span] == 0;
}

static bool NodePathEquals(const Types::U8* block, Types::U32 limit, const Types::U32* nameStart, Types::U32 depth, const char* path)
{
    if (!path || path[0] != '/') return false;
    if (depth == 0 || depth >= Machine::MAX_TREE_DEPTH) return false;

    Types::U32 cursor = 1;
    Types::U32 level = 2;

    while (path[cursor] != 0)
    {
        if (level > depth) return false;

        Types::U32 span = 0;

        while (path[cursor + span] != 0 && path[cursor + span] != '/') span = span + 1;

        if (span == 0) return false;
        if (!NameMatchesSpan(block, nameStart[level], limit, path + cursor, span)) return false;

        cursor = cursor + span;

        if (path[cursor] == '/') cursor = cursor + 1;

        level = level + 1;
    }

    return level == depth + 1;
}

static bool StringListContains(const Types::U8* block, Types::U32 offset, Types::U32 valueLength, Types::U32 limit, const char* text)
{
    if (offset > limit || valueLength > limit - offset) return false;

    Types::U32 cursor = 0;

    while (cursor < valueLength)
    {
        if (NameEquals(block, offset + cursor, offset + valueLength, text)) return true;

        while (cursor < valueLength && block[offset + cursor] != 0) cursor = cursor + 1;

        cursor = cursor + 1;
    }

    return false;
}

static Types::U32 ClampCells(Types::U32 cells)
{
    if (cells == 0) return Machine::DEFAULT_ADDRESS_CELLS;
    if (cells > Machine::MAX_CELLS) return Machine::MAX_CELLS;

    return cells;
}

static Types::U32 EncodeCells(Types::U8* destination, Types::U32 cells, Types::U64 value)
{
    for (Types::U32 index = 0; index < cells; ++index)
    {
        const Types::U32 shift = (cells - 1 - index) * 32;
        const Types::U64 part = shift >= 64 ? 0 : value >> shift;

        WriteBig32(destination + index * 4, static_cast<Types::U32>(part));
    }

    return cells * 4;
}

static bool FitsInCells(Types::U32 cells, Types::U64 value)
{
    if (cells >= 2) return true;

    return (value >> 32) == 0;
}

static void SortSplices(BlobSplice* splices, Types::U32 count)
{
    for (Types::U32 index = 1; index < count; ++index)
    {
        const BlobSplice current = splices[index];
        Types::U32 position = index;

        while (position > 0 && splices[position - 1].start > current.start)
        {
            splices[position] = splices[position - 1];
            position = position - 1;
        }

        splices[position] = current;
    }
}

static bool FindStringOffset(const Types::U8* strings, Types::U32 size, const char* text, Types::U32& result)
{
    Types::U32 offset = 0;

    while (offset < size)
    {
        if (NameEquals(strings, offset, size, text))
        {
            result = offset;
            return true;
        }

        while (offset < size && strings[offset] != 0) offset = offset + 1;

        offset = offset + 1;
    }

    return false;
}

static Types::U32 ResolvedNameOffset(const char* const* names, const Types::U32* offsets, Types::U32 count, const char* wanted)
{
    for (Types::U32 index = 0; index < count; ++index)
    {
        if (std::strcmp(names[index], wanted) == 0) return offsets[index];
    }

    return 0;
}

static Types::Status ScanDeviceTree(const Types::U8* base, const Machine::DeviceTreeHeader& header, DeviceTreeEdit& edit)
{
    const Types::U8* structure = base + header.structOffset;
    const Types::U8* strings = base + header.stringsOffset;
    const Types::U32 limit = header.structSize;

    edit = {};

    Types::U32 nodeAddressCells[Machine::MAX_TREE_DEPTH];
    Types::U32 nodeSizeCells[Machine::MAX_TREE_DEPTH];
    Types::U32 candidateRegStart[Machine::MAX_TREE_DEPTH];
    Types::U32 candidateRegEnd[Machine::MAX_TREE_DEPTH];
    Types::U32 candidateStrideStart[Machine::MAX_TREE_DEPTH];
    Types::U32 candidateStrideEnd[Machine::MAX_TREE_DEPTH];
    Types::U32 nameStart[Machine::MAX_TREE_DEPTH];
    bool candidateMatched[Machine::MAX_TREE_DEPTH];
    bool candidateStride[Machine::MAX_TREE_DEPTH];

    for (Types::U32 index = 0; index < Machine::MAX_TREE_DEPTH; ++index)
    {
        nameStart[index] = 0;
        nodeAddressCells[index] = Machine::DEFAULT_ADDRESS_CELLS;
        nodeSizeCells[index] = Machine::DEFAULT_SIZE_CELLS;
        candidateRegStart[index] = 0;
        candidateRegEnd[index] = 0;
        candidateStrideStart[index] = 0;
        candidateStrideEnd[index] = 0;
        candidateMatched[index] = false;
        candidateStride[index] = false;
    }

    Types::U32 offset = 0;
    Types::U32 depth = 0;
    Types::U32 rootEnd = 0;
    bool insideChosen = false;
    bool insideMemory = false;
    bool bootargsFound = false;
    bool regFound = false;
    bool insideAdbClockNode = false;
    Types::U32 adbClockDepth = 0;
    Types::U32 pathDepth[Machine::PATH_DELETION_COUNT];
    bool insidePath[Machine::PATH_DELETION_COUNT];
    Types::U32 referenceDepth[Machine::NODE_ADDITION_COUNT];
    bool insideReference[Machine::NODE_ADDITION_COUNT];
    Types::U32 linkTargetDepth[Machine::PROPERTY_LINK_COUNT];
    bool insideLinkTarget[Machine::PROPERTY_LINK_COUNT];

    for (Types::U32 link = 0; link < Machine::PROPERTY_LINK_COUNT; ++link)
    {
        linkTargetDepth[link] = 0;
        insideLinkTarget[link] = false;
    }

    for (Types::U32 target = 0; target < Machine::PATH_DELETION_COUNT; ++target)
    {
        pathDepth[target] = 0;
        insidePath[target] = false;
    }

    for (Types::U32 addition = 0; addition < Machine::NODE_ADDITION_COUNT; ++addition)
    {
        referenceDepth[addition] = 0;
        insideReference[addition] = false;
    }
    bool rootClosed = false;
    bool sawEnd = false;

    while (offset <= limit && limit - offset >= 4)
    {
        const Types::U32 token = ReadBig32(structure + offset);

        if (token == Machine::FDT_NOP)
        {
            offset = offset + 4;
            continue;
        }

        if (token == Machine::FDT_END)
        {
            sawEnd = true;
            break;
        }

        if (token == Machine::FDT_BEGIN_NODE)
        {
            Types::U32 scan = offset + 4;

            while (scan < limit && structure[scan] != 0) scan = scan + 1;

            if (scan >= limit) return Types::Status::InvalidArgument;

            const Types::U64 next64 = AlignUp(static_cast<Types::U64>(scan) + 1, 4);

            if (next64 > limit) return Types::Status::InvalidArgument;
            const Types::U32 next = static_cast<Types::U32>(next64);

            if (depth == 1 && !edit.chosenPresent && NameEquals(structure, offset + 4, limit, Machine::CHOSEN_NODE_NAME))
            {
                edit.chosenPresent = true;
                edit.insertOffset = next;
                insideChosen = true;
            }

            if (depth == 1 && !edit.memoryPresent && NameIsMemory(structure, offset + 4, limit))
            {
                edit.memoryPresent = true;
                edit.memoryNamed = NameEquals(structure, offset + 4, limit, Machine::MEMORY_NODE_NAME);
                edit.memoryNameStart = offset + 4;
                edit.memoryNameEnd = next;
                edit.memoryRegStart = next;
                edit.memoryRegEnd = next;
                insideMemory = true;
            }

            depth = depth + 1;

            if (depth < Machine::MAX_TREE_DEPTH)
            {
                nameStart[depth] = offset + 4;
                nodeAddressCells[depth] = Machine::DEFAULT_ADDRESS_CELLS;
                nodeSizeCells[depth] = Machine::DEFAULT_SIZE_CELLS;
                candidateRegStart[depth] = next;
                candidateRegEnd[depth] = next;
                candidateStrideStart[depth] = next;
                candidateStrideEnd[depth] = next;
                candidateMatched[depth] = false;
                candidateStride[depth] = false;

                for (Types::U32 target = 0; target < Machine::PATH_DELETION_COUNT; ++target)
                {
                    if (insidePath[target] || edit.pathDeletePresent[target]) continue;
                    if (!NodePathEquals(structure, limit, nameStart, depth, PATH_DELETIONS[target].path)) continue;

                    insidePath[target] = true;
                    pathDepth[target] = depth;
                }

                for (Types::U32 addition = 0; addition < Machine::NODE_ADDITION_COUNT; ++addition)
                {
                    if (edit.referencePresent[addition]) continue;
                    if (!NodePathEquals(structure, limit, nameStart, depth, NODE_ADDITIONS[addition].referencePath)) continue;

                    edit.referencePresent[addition] = true;
                    edit.referenceStart[addition] = next;
                    edit.referenceEnd[addition] = next;
                    referenceDepth[addition] = depth;
                    insideReference[addition] = true;
                }

                for (Types::U32 link = 0; link < Machine::PROPERTY_LINK_COUNT; ++link)
                {
                    if (!edit.linkSourcePresent[link] && NodePathEquals(structure, limit, nameStart, depth, PROPERTY_LINKS[link].path))
                    {
                        edit.linkSourcePresent[link] = true;
                        edit.linkInsert[link] = next;
                    }

                    if (edit.linkTargetPresent[link] || insideLinkTarget[link]) continue;
                    if (!NodePathEquals(structure, limit, nameStart, depth, PROPERTY_LINKS[link].targetPath)) continue;

                    insideLinkTarget[link] = true;
                    linkTargetDepth[link] = depth;
                }

                if (!edit.aliasesPresent && NodePathEquals(structure, limit, nameStart, depth, Machine::ALIASES_NODE_PATH))
                {
                    edit.aliasesPresent = true;
                    edit.aliasesInsert = next;
                }

                if (!edit.adbClockPresent && !insideAdbClockNode &&
                    NodePathEquals(structure, limit, nameStart, depth, Machine::ADB_SERIAL_CLOCK_PATH))
                {
                    insideAdbClockNode = true;
                    adbClockDepth = depth;
                }
            }

            offset = next;
            continue;
        }

        if (token == Machine::FDT_END_NODE)
        {
            if (depth == 0) return Types::Status::InvalidArgument;

            for (Types::U32 addition = 0; addition < Machine::NODE_ADDITION_COUNT; ++addition)
            {
                if (edit.additionParentPresent[addition]) continue;
                if (!NodePathEquals(structure, limit, nameStart, depth, NODE_ADDITIONS[addition].parentPath)) continue;

                edit.additionParentPresent[addition] = true;
                edit.additionInsert[addition] = offset;
            }

            if (!edit.adbParentPresent && NodePathEquals(structure, limit, nameStart, depth, Machine::ADB_SERIAL_PARENT_PATH))
            {
                edit.adbParentPresent = true;
                edit.adbParentInsert = offset;
            }

            if (!edit.gicPresent && depth < Machine::MAX_TREE_DEPTH && candidateMatched[depth])
            {
                edit.gicPresent = true;
                edit.gicRegStart = candidateRegStart[depth];
                edit.gicRegEnd = candidateRegEnd[depth];
                edit.gicStridePresent = candidateStride[depth];
                edit.gicStrideStart = candidateStrideStart[depth];
                edit.gicStrideEnd = candidateStrideEnd[depth];
                edit.gicAddressCells = ClampCells(nodeAddressCells[depth - 1]);
                edit.gicSizeCells = ClampCells(nodeSizeCells[depth - 1]);
            }

            depth = depth - 1;

            if (insideChosen && depth == 1) insideChosen = false;
            if (insideMemory && depth == 1) insideMemory = false;
            for (Types::U32 target = 0; target < Machine::PATH_DELETION_COUNT; ++target)
            {
                if (insidePath[target] && depth < pathDepth[target]) insidePath[target] = false;
            }

            for (Types::U32 addition = 0; addition < Machine::NODE_ADDITION_COUNT; ++addition)
            {
                if (insideReference[addition] && depth < referenceDepth[addition]) insideReference[addition] = false;
            }

            for (Types::U32 link = 0; link < Machine::PROPERTY_LINK_COUNT; ++link)
            {
                if (insideLinkTarget[link] && depth < linkTargetDepth[link]) insideLinkTarget[link] = false;
            }

            if (insideAdbClockNode && depth < adbClockDepth) insideAdbClockNode = false;

            if (depth == 0 && !rootClosed)
            {
                rootEnd = offset;
                rootClosed = true;
            }

            offset = offset + 4;
            continue;
        }

        if (token != Machine::FDT_PROP) return Types::Status::InvalidArgument;
        if (limit - offset < 12) return Types::Status::InvalidArgument;

        const Types::U32 valueLength = ReadBig32(structure + offset + 4);
        const Types::U32 nameOffset = ReadBig32(structure + offset + 8);

        if (valueLength > limit - offset - 12) return Types::Status::InvalidArgument;
        if (nameOffset >= header.stringsSize) return Types::Status::InvalidArgument;

        const Types::U64 next64 = AlignUp(static_cast<Types::U64>(offset) + 12 + valueLength, 4);

        if (next64 > limit) return Types::Status::InvalidArgument;
        const Types::U32 next = static_cast<Types::U32>(next64);

        if (insideChosen && depth == 2 && !bootargsFound &&
            NameEquals(strings, nameOffset, header.stringsSize, Machine::BOOTARGS_PROPERTY))
        {
            edit.dropStart = offset;
            edit.dropEnd = next;
            bootargsFound = true;
        }

        if (insideChosen && depth == 2 && !edit.initrdStartPresent &&
            NameEquals(strings, nameOffset, header.stringsSize, Machine::INITRD_START_PROPERTY))
        {
            edit.initrdStartPresent = true;
            edit.initrdStartStart = offset;
            edit.initrdStartEnd = next;
        }

        if (insideChosen && depth == 2 && !edit.initrdEndPresent &&
            NameEquals(strings, nameOffset, header.stringsSize, Machine::INITRD_END_PROPERTY))
        {
            edit.initrdEndPresent = true;
            edit.initrdEndStart = offset;
            edit.initrdEndEnd = next;
        }

        if (insideMemory && depth == 2 && !regFound && NameEquals(strings, nameOffset, header.stringsSize, Machine::REG_PROPERTY))
        {
            edit.memoryRegStart = offset;
            edit.memoryRegEnd = next;
            regFound = true;
        }

        if (depth == 1 && valueLength >= 4 && NameEquals(strings, nameOffset, header.stringsSize, Machine::ADDRESS_CELLS_PROPERTY))
        {
            edit.addressCells = ReadBig32(structure + offset + 12);
        }

        if (depth == 1 && valueLength >= 4 && NameEquals(strings, nameOffset, header.stringsSize, Machine::SIZE_CELLS_PROPERTY))
        {
            edit.sizeCells = ReadBig32(structure + offset + 12);
        }

        if (depth >= 1 && depth < Machine::MAX_TREE_DEPTH)
        {
            if (NameEquals(strings, nameOffset, header.stringsSize, Machine::COMPATIBLE_PROPERTY) &&
                StringListContains(structure, offset + 12, valueLength, limit, Machine::GIC_V3_COMPATIBLE))
            {
                candidateMatched[depth] = true;
            }

            if (NameEquals(strings, nameOffset, header.stringsSize, Machine::REG_PROPERTY))
            {
                candidateRegStart[depth] = offset;
                candidateRegEnd[depth] = next;
            }

            if (insideAdbClockNode && depth == adbClockDepth && !edit.adbClockPresent && valueLength != 0 &&
                valueLength <= Machine::ADB_CLOCK_MAX_BYTES &&
                NameEquals(strings, nameOffset, header.stringsSize, Machine::CLOCKS_PROPERTY))
            {
                edit.adbClockPresent = true;
                edit.adbClockValueStart = offset + 12;
                edit.adbClockValueLength = valueLength;
            }

            for (Types::U32 addition = 0; addition < Machine::NODE_ADDITION_COUNT; ++addition)
            {
                if (!insideReference[addition] || depth != referenceDepth[addition]) continue;
                if (!NameEquals(strings, nameOffset, header.stringsSize, NODE_ADDITIONS[addition].referenceProperty)) continue;

                edit.referenceStart[addition] = offset;
                edit.referenceEnd[addition] = next;
            }

            if (valueLength >= 4 && (NameEquals(strings, nameOffset, header.stringsSize, Machine::PHANDLE_PROPERTY) ||
                                     NameEquals(strings, nameOffset, header.stringsSize, Machine::LEGACY_PHANDLE_PROPERTY)))
            {
                const Types::U32 value = ReadBig32(structure + offset + 12);

                if (value > edit.maxPhandle) edit.maxPhandle = value;

                for (Types::U32 link = 0; link < Machine::PROPERTY_LINK_COUNT; ++link)
                {
                    if (!insideLinkTarget[link] || depth != linkTargetDepth[link]) continue;

                    edit.linkTargetPresent[link] = true;
                    edit.linkPhandle[link] = value;
                }
            }

            for (Types::U32 target = 0; target < Machine::PATH_DELETION_COUNT; ++target)
            {
                if (!insidePath[target] || depth != pathDepth[target]) continue;
                if (edit.pathDeletePresent[target]) continue;
                if (!NameEquals(strings, nameOffset, header.stringsSize, PATH_DELETIONS[target].property)) continue;

                edit.pathDeletePresent[target] = true;
                edit.pathDeleteStart[target] = offset;
                edit.pathDeleteEnd[target] = next;
            }

            if (NameEquals(strings, nameOffset, header.stringsSize, Machine::REDISTRIBUTOR_STRIDE_PROPERTY))
            {
                candidateStride[depth] = true;
                candidateStrideStart[depth] = offset;
                candidateStrideEnd[depth] = next;
            }

            if (valueLength >= 4 && NameEquals(strings, nameOffset, header.stringsSize, Machine::ADDRESS_CELLS_PROPERTY))
            {
                nodeAddressCells[depth] = ReadBig32(structure + offset + 12);
            }

            if (valueLength >= 4 && NameEquals(strings, nameOffset, header.stringsSize, Machine::SIZE_CELLS_PROPERTY))
            {
                nodeSizeCells[depth] = ReadBig32(structure + offset + 12);
            }
        }

        offset = next;
    }

    if (!sawEnd) return Types::Status::InvalidArgument;
    if (depth != 0) return Types::Status::InvalidArgument;
    if (!rootClosed) return Types::Status::InvalidArgument;

    if (!edit.chosenPresent) edit.insertOffset = rootEnd;

    edit.addressCells = ClampCells(edit.addressCells);
    edit.sizeCells = ClampCells(edit.sizeCells);

    if (!bootargsFound)
    {
        edit.dropStart = edit.insertOffset;
        edit.dropEnd = edit.insertOffset;
    }

    return Types::Status::Ok;
}

static Types::Status FileSize(const char* path, Types::U64& size)
{
    struct stat information = {};

    if (stat(path, &information) != 0) return Types::Status::NotFound;
    if (!S_ISREG(information.st_mode)) return Types::Status::InvalidArgument;

    size = static_cast<Types::U64>(information.st_size);

    return Types::Status::Ok;
}

static bool ReadAt(int descriptor, Types::U64 offset, void* destination, Types::U64 length)
{
    Types::U8* cursor = static_cast<Types::U8*>(destination);
    Types::U64 done = 0;

    while (done < length)
    {
        const ssize_t got = pread(descriptor, cursor + done, static_cast<std::size_t>(length - done), static_cast<off_t>(offset + done));
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;
        done += static_cast<Types::U64>(got);
    }

    return true;
}

static bool FindPartition(int descriptor, const char* wanted, Types::U64& offset, Types::U64& bytes)
{
    Types::U8 header[Machine::GPT_HEADER_BYTES];
    if (!ReadAt(descriptor, Machine::DISK_BLOCK_BYTES, header, sizeof(header)) || std::memcmp(header, "EFI PART", 8) != 0) return false;

    Types::U64 entriesLba = 0;
    Types::U32 entryCount = 0;
    Types::U32 entryBytes = 0;
    std::memcpy(&entriesLba, header + 72, sizeof(entriesLba));
    std::memcpy(&entryCount, header + 80, sizeof(entryCount));
    std::memcpy(&entryBytes, header + 84, sizeof(entryBytes));
    if (entryBytes < Machine::GPT_NAME_OFFSET + Machine::GPT_NAME_BYTES || entryBytes > 4096 || entryCount > Machine::GPT_MAX_ENTRIES)
    {
        return false;
    }
    if (entriesLba > ~Types::U64(0) / Machine::DISK_BLOCK_BYTES) return false;

    std::vector<Types::U8> entries(static_cast<std::size_t>(entryCount) * entryBytes);
    if (!ReadAt(descriptor, entriesLba * Machine::DISK_BLOCK_BYTES, entries.data(), entries.size())) return false;

    for (Types::U32 index = 0; index < entryCount; ++index)
    {
        const Types::U8* entry = entries.data() + static_cast<std::size_t>(index) * entryBytes;
        char name[Machine::GPT_NAME_BYTES / 2 + 1] = {};

        for (Types::U32 unit = 0; unit < Machine::GPT_NAME_BYTES / 2; ++unit)
        {
            const Types::U8 low = entry[Machine::GPT_NAME_OFFSET + unit * 2];
            if (low == 0 && entry[Machine::GPT_NAME_OFFSET + unit * 2 + 1] == 0) break;
            name[unit] = static_cast<char>(low);
        }

        if (std::strcmp(name, wanted) != 0) continue;

        Types::U64 first = 0;
        Types::U64 last = 0;
        std::memcpy(&first, entry + 32, sizeof(first));
        std::memcpy(&last, entry + 40, sizeof(last));
        if (last < first) return false;
        if (first > ~Types::U64(0) / Machine::DISK_BLOCK_BYTES || last - first >= ~Types::U64(0) / Machine::DISK_BLOCK_BYTES)
        {
            return false;
        }

        offset = first * Machine::DISK_BLOCK_BYTES;
        bytes = (last - first + 1) * Machine::DISK_BLOCK_BYTES;
        return true;
    }

    return false;
}

static bool ReadRecoveryImage(const char* diskPath, std::vector<Types::U8>& kernel, std::vector<Types::U8>& ramdisk)
{
    const int descriptor = diskPath ? open(diskPath, O_RDONLY | O_CLOEXEC) : -1;
    if (descriptor < 0) return false;

    Types::U64 offset = 0;
    Types::U64 bytes = 0;
    Types::U8 header[Machine::BOOT_IMAGE_HEADER_BYTES];
    bool loaded = FindPartition(descriptor, Machine::RECOVERY_PARTITION, offset, bytes) && bytes >= sizeof(header) &&
                  ReadAt(descriptor, offset, header, sizeof(header)) && std::memcmp(header, "ANDROID!", 8) == 0;

    if (loaded)
    {
        Types::U32 kernelBytes = 0;
        Types::U32 ramdiskBytes = 0;
        Types::U32 pageBytes = 0;
        std::memcpy(&kernelBytes, header + 8, sizeof(kernelBytes));
        std::memcpy(&ramdiskBytes, header + 16, sizeof(ramdiskBytes));
        std::memcpy(&pageBytes, header + 36, sizeof(pageBytes));

        const bool pageValid = pageBytes >= Machine::BOOT_IMAGE_HEADER_BYTES && (pageBytes & (pageBytes - 1u)) == 0;
        const Types::U64 kernelOffset = pageBytes;
        const Types::U64 alignedKernel = pageValid ? AlignUp(kernelBytes, pageBytes) : 0;
        const Types::U64 ramdiskOffset = alignedKernel > ~Types::U64(0) - kernelOffset ? ~Types::U64(0) : kernelOffset + alignedKernel;

        loaded = pageValid && kernelBytes != 0 && ramdiskBytes != 0 && ramdiskOffset <= bytes &&
                 ramdiskBytes <= bytes - ramdiskOffset && offset <= ~Types::U64(0) - ramdiskOffset;

        if (loaded)
        {
            kernel.resize(kernelBytes);
            ramdisk.resize(ramdiskBytes);
            loaded = ReadAt(descriptor, offset + kernelOffset, kernel.data(), kernel.size()) &&
                     ReadAt(descriptor, offset + ramdiskOffset, ramdisk.data(), ramdisk.size());
        }
    }

    close(descriptor);
    return loaded;
}

static void RemoveCommandLineToken(char* commandLine, const char* token)
{
    const std::size_t tokenLength = std::strlen(token);
    char* found = std::strstr(commandLine, token);

    while (found)
    {
        const bool starts = found == commandLine || found[-1] == ' ';
        const bool ends = found[tokenLength] == ' ' || found[tokenLength] == '\0';

        if (starts && ends)
        {
            char* tail = found + tokenLength;
            if (*tail == ' ') ++tail;
            std::memmove(found, tail, std::strlen(tail) + 1);
            continue;
        }

        found = std::strstr(found + 1, token);
    }
}

static Types::Status ReadHead(const char* path, void* destination, Types::U64 length)
{
    const int descriptor = open(path, O_RDONLY | O_CLOEXEC);

    if (descriptor < 0) return Types::Status::NotFound;

    Types::U8* cursor = static_cast<Types::U8*>(destination);
    Types::U64 remaining = length;

    while (remaining > 0)
    {
        const ssize_t taken = read(descriptor, cursor, remaining);

        if (taken < 0 && errno == EINTR) continue;
        if (taken <= 0)
        {
            close(descriptor);
            return Types::Status::Fault;
        }

        cursor += taken;
        remaining -= static_cast<Types::U64>(taken);
    }

    close(descriptor);

    return Types::Status::Ok;
}

static bool AppendCommandLine(char* buffer, const char*& commandLine, const char* extra)
{
    const Types::U64 baseLength = std::strlen(commandLine);
    const Types::U64 extraLength = std::strlen(extra);

    if (baseLength + extraLength + 2 > Machine::COMMAND_LINE_MAX) return false;

    if (commandLine != buffer) std::memcpy(buffer, commandLine, baseLength);
    buffer[baseLength] = ' ';
    std::memcpy(buffer + baseLength + 1, extra, extraLength + 1);
    commandLine = buffer;

    return true;
}

static Types::Status Fail(Machine::Stage stage, const char* reason)
{
    gFailedStage = stage;
    gFailureReason = reason;
    LOG_ERROR(Log::Category::General, "machine: bring-up failed at stage %s: %s", Machine::StageName(stage), reason);

    return Types::Status::Fault;
}

static Types::Status FailStatus(Machine::Stage stage, const char* reason, Types::Status status)
{
    gFailedStage = stage;
    gFailureReason = reason;
    LOG_ERROR(Log::Category::General, "machine: bring-up failed at stage %s: %s (%s)", Machine::StageName(stage), reason,
              Types::StatusName(status));

    return status;
}

static void ResetDiagnostics()
{
    gRingCount = 0;
    gRingNext = 0;
    gBreakArrivals = 0;
    gIdleReports = 0;

    Machine::ResetCpuGaps();

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        gFurthestPc[index] = 0;
        gMirror[index] = {};
        gRunState[index] = {};
    }
}

static void ReadRegimeContext(CpuState::Core& core, Types::U32 coreIndex, Mmu::Context& context)
{
    const Types::U8 level = core.currentEl & 3;
    const bool hostExtension = level == 2 && (SysReg::ReadStored(coreIndex, ENC_HCR_EL2) & HCR_E2H_BIT) != 0;

    context.secure = Exception::IsSecure(core);

    if (level == 3)
    {
        context.regime = Mmu::REGIME_SINGLE_RANGE;
        context.sctlr = SysReg::ReadStored(coreIndex, ENC_SCTLR_EL3);
        context.ttbr0 = SysReg::ReadStored(coreIndex, ENC_TTBR0_EL3);
        context.tcr = SysReg::ReadStored(coreIndex, ENC_TCR_EL3);
        context.mair = SysReg::ReadStored(coreIndex, ENC_MAIR_EL3);
        return;
    }

    if (level == 2)
    {
        context.regime = hostExtension ? Mmu::REGIME_TWO_RANGES : Mmu::REGIME_SINGLE_RANGE;
        context.sctlr = SysReg::ReadStored(coreIndex, ENC_SCTLR_EL2);
        context.ttbr0 = SysReg::ReadStored(coreIndex, ENC_TTBR0_EL2);
        context.ttbr1 = hostExtension ? SysReg::ReadStored(coreIndex, ENC_TTBR1_EL2) : 0;
        context.tcr = SysReg::ReadStored(coreIndex, ENC_TCR_EL2);
        context.mair = SysReg::ReadStored(coreIndex, ENC_MAIR_EL2);
        return;
    }

    context.regime = Mmu::REGIME_TWO_RANGES;
    context.sctlr = SysReg::ReadStored(coreIndex, ENC_SCTLR_EL1);
    context.ttbr0 = SysReg::ReadStored(coreIndex, ENC_TTBR0_EL1);
    context.ttbr1 = SysReg::ReadStored(coreIndex, ENC_TTBR1_EL1);
    context.tcr = SysReg::ReadStored(coreIndex, ENC_TCR_EL1);
    context.mair = SysReg::ReadStored(coreIndex, ENC_MAIR_EL1);
}

static void SyncRegimeMmuContext(CpuState::Core& core, Types::U32 coreIndex)
{
    Mmu::Context context = {};
    ReadRegimeContext(core, coreIndex, context);

    const Mmu::Context& current = Mmu::GetContext(coreIndex);

    if (current.regime == context.regime && current.secure == context.secure && current.sctlr == context.sctlr &&
        current.ttbr0 == context.ttbr0 && current.ttbr1 == context.ttbr1 && current.tcr == context.tcr && current.mair == context.mair)
    {
        return;
    }

    const bool singleRange = context.regime == Mmu::REGIME_SINGLE_RANGE;
    const Types::U64 asidSource = !singleRange && (context.tcr & TCR_A1_BIT) != 0 ? context.ttbr1 : context.ttbr0;

    context.asid = singleRange && (core.currentEl & 3) == 3 ? 0 : static_cast<Types::U16>(asidSource >> ASID_SHIFT);
    context.enabled = (context.sctlr & SCTLR_M_BIT) != 0;

    if (current.enabled != context.enabled || current.regime != context.regime || current.secure != context.secure)
    {
        LOG_INFO(Log::Category::Mmu, "machine: core %u EL%u%s MMU %s ttbr0=0x%016llx ttbr1=0x%016llx tcr=0x%016llx", coreIndex,
                 core.currentEl & 3, context.secure ? " secure" : "", context.enabled ? "enabled" : "disabled",
                 static_cast<unsigned long long>(context.ttbr0), static_cast<unsigned long long>(context.ttbr1),
                 static_cast<unsigned long long>(context.tcr));
    }

    Mmu::SetContext(coreIndex, context);
}

static void SyncMmuContext(CpuState::Core& core)
{
    const Types::U32 coreIndex = core.coreIndex < Types::NUM_CORES ? core.coreIndex : 0;

    if (Exception::El3Implemented())
    {
        SyncRegimeMmuContext(core, coreIndex);
        return;
    }

    Types::Status status = Types::Status::Ok;
    const Types::U64 hcr = SysReg::Read(core, ENC_HCR_EL2, status);
    const bool hostExtension = Types::IsOk(status) && (hcr & HCR_E2H_BIT) != 0;
    const bool useEl2 = core.currentEl == static_cast<Types::U8>(Types::ExceptionLevel::El2) && !hostExtension;

    Mmu::Context context = {};
    Types::Status readStatus = Types::Status::Ok;

    context.sctlr = SysReg::Read(core, useEl2 ? ENC_SCTLR_EL2 : ENC_SCTLR_EL1, readStatus);
    if (!Types::IsOk(readStatus)) return;

    context.ttbr0 = SysReg::Read(core, useEl2 ? ENC_TTBR0_EL2 : ENC_TTBR0_EL1, status);
    context.ttbr1 = SysReg::Read(core, useEl2 ? ENC_TTBR1_EL2 : ENC_TTBR1_EL1, status);
    context.tcr = SysReg::Read(core, useEl2 ? ENC_TCR_EL2 : ENC_TCR_EL1, status);
    context.mair = SysReg::Read(core, useEl2 ? ENC_MAIR_EL2 : ENC_MAIR_EL1, status);

    MmuMirror& mirror = gMirror[coreIndex];

    if (mirror.valid && mirror.sctlr == context.sctlr && mirror.ttbr0 == context.ttbr0 && mirror.ttbr1 == context.ttbr1 &&
        mirror.tcr == context.tcr && mirror.mair == context.mair)
    {
        return;
    }

    const Types::U64 asidSource = (context.tcr & TCR_A1_BIT) != 0 ? context.ttbr1 : context.ttbr0;

    context.asid = static_cast<Types::U16>(asidSource >> ASID_SHIFT);
    context.enabled = (context.sctlr & SCTLR_M_BIT) != 0;

    Mmu::SetContext(coreIndex, context);

    if (mirror.valid && ((mirror.sctlr ^ context.sctlr) & SCTLR_M_BIT) != 0)
    {
        LOG_INFO(Log::Category::Mmu, "machine: core %u MMU %s ttbr0=0x%016llx ttbr1=0x%016llx tcr=0x%016llx", coreIndex,
                 context.enabled ? "enabled" : "disabled", static_cast<unsigned long long>(context.ttbr0),
                 static_cast<unsigned long long>(context.ttbr1), static_cast<unsigned long long>(context.tcr));
    }

    mirror.sctlr = context.sctlr;
    mirror.ttbr0 = context.ttbr0;
    mirror.ttbr1 = context.ttbr1;
    mirror.tcr = context.tcr;
    mirror.mair = context.mair;
    mirror.valid = true;
}

static Types::Status ColdBootSecure(CpuState::Core& core, Types::U64 maxSteps, Types::U64 settleSteps)
{
    Types::U64 syncedSequence = ~Types::U64(0);
    Types::U64 furthest = 0;
    Types::U64 sinceProgress = 0;

    for (Types::U64 step = 0; step < maxSteps; ++step)
    {
        const Types::U64 sequence = Interpreter::SystemSequence();
        if (syncedSequence != sequence)
        {
            SyncMmuContext(core);
            syncedSequence = sequence;
        }

        core.exitRequest = Types::EXIT_NONE;

        const Types::Status status = Interpreter::Step(core);
        if (!Types::IsOk(status))
        {
            LOG_ERROR(Log::Category::Machine, "machine: secure cold boot faulted at pc 0x%llx after %llu steps (%s)",
                      static_cast<unsigned long long>(core.pc), static_cast<unsigned long long>(step), Types::StatusName(status));
            return status;
        }

        if (core.pc > furthest)
        {
            furthest = core.pc;
            sinceProgress = 0;
        }
        else if (++sinceProgress >= settleSteps)
        {
            LOG_INFO(Log::Category::Machine, "machine: secure cold boot settled at pc 0x%llx (furthest 0x%llx) after %llu steps",
                     static_cast<unsigned long long>(core.pc), static_cast<unsigned long long>(furthest),
                     static_cast<unsigned long long>(step));
            return Types::Status::Ok;
        }
    }

    LOG_INFO(Log::Category::Machine, "machine: secure cold boot ran the full budget, pc 0x%llx furthest 0x%llx vbar_el3 0x%llx",
             static_cast<unsigned long long>(core.pc), static_cast<unsigned long long>(furthest),
             static_cast<unsigned long long>(core.vbar[3]));
    return Types::Status::Ok;
}

static void DumpBreakMemory(CpuState::Core& core)
{
    const bool byRegister = gConfig.breakDumpRegister >= 0 && gConfig.breakDumpRegister <= 30;

    if (!byRegister && gConfig.breakDumpAddress == 0) return;

    const Types::U64 base = byRegister ? core.x[gConfig.breakDumpRegister] : gConfig.breakDumpAddress;
    const Types::U64 total = gConfig.breakDumpBytes != 0 ? gConfig.breakDumpBytes : BREAK_DUMP_BYTES;

    for (Types::U64 row = 0; row < total;)
    {
        Types::U8 bytes[16] = {};

        for (Types::U64 column = 0; column < 16; ++column)
        {
            Types::Status status = Types::Status::Ok;
            bytes[column] = static_cast<Types::U8>(Mmu::Read(core, base + row + column, Types::AccessSize::Byte, status));
        }

        LOG_ERROR(Log::Category::Cpu, "  0x%010llx: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
                  static_cast<unsigned long long>(base + row), bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                  bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);

        if (total - row <= 16) break;
        row += 16;
    }
}

static bool FetchWord(CpuState::Core& core, Types::U64 address, Types::U32& word)
{
    Types::Status status = Types::Status::Ok;
    const Types::U64 value = Mmu::Read(core, address, Types::AccessSize::Word, status);

    if (!Types::IsOk(status)) return false;

    word = static_cast<Types::U32>(value);

    return true;
}

static const char* MnemonicOf(Types::U32 word)
{
    Decoder::Instruction instruction = {};

    if (!Types::IsOk(Decoder::Decode(word, instruction))) return "undefined";

    return Decoder::OpName(instruction.op);
}

static bool IsWaitForEventEncoding(Types::U32 word)
{
    Decoder::Instruction instruction = {};

    if (!Types::IsOk(Decoder::Decode(word, instruction))) return false;

    return instruction.op == Decoder::Op::Wfe;
}

static bool IsUndecodable(Types::U32 word)
{
    Decoder::Instruction instruction = {};

    if (!Types::IsOk(Decoder::Decode(word, instruction))) return true;

    return instruction.op == Decoder::Op::Unknown;
}

static void RecordCpuGap(const CpuState::Core& core, Types::U64 pc, Types::U32 encoding, Types::U8 exceptionLevel, bool refused)
{
    gCpuGapEvents = gCpuGapEvents + 1;

    for (Types::U32 index = 0; index < gCpuGapCount; ++index)
    {
        if (gCpuGaps[index].encoding != encoding) continue;

        gCpuGaps[index].count = gCpuGaps[index].count + 1;

        return;
    }

    if (gCpuGapCount >= Machine::CPU_GAP_CAPACITY)
    {
        gCpuGapsDropped = gCpuGapsDropped + 1;

        return;
    }

    const Types::U32 coreIndex = core.coreIndex < Types::NUM_CORES ? core.coreIndex : 0;

    Machine::CpuGap& gap = gCpuGaps[gCpuGapCount];

    gap.count = 1;
    gap.firstPc = pc;
    gap.firstGuestNanos = Clock::GuestNanos();
    gap.firstTtbr0 = gMirror[coreIndex].ttbr0;
    gap.firstRetired = core.instructionsRetired;
    gap.encoding = encoding;
    gap.exceptionLevel = exceptionLevel;
    gap.refused = refused;

    gCpuGapCount = gCpuGapCount + 1;

    LOG_WARN(Log::Category::Cpu, "cpu-gap: %s 0x%08x %s at 0x%016llx el%u ttbr0=0x%016llx guest=%lluns", refused ? "refused" : "undecodable",
             encoding, MnemonicOf(encoding), static_cast<unsigned long long>(pc), exceptionLevel,
             static_cast<unsigned long long>(gap.firstTtbr0), static_cast<unsigned long long>(gap.firstGuestNanos));
}

static void SurveyUndecodable(CpuState::Core& core, Types::U64 pc)
{
    const Types::U8 level = core.currentEl < 4 ? core.currentEl : 0;
    const Types::U64 esr = core.esr[level];

    if ((esr >> CPU_GAP_ESR_EC_SHIFT) != 0) return;
    if ((esr & CPU_GAP_ESR_IL_BIT) == 0) return;

    Types::U32 word = 0;

    if (!FetchWord(core, pc, word)) return;
    if (!IsUndecodable(word)) return;

    const Types::U8 sourceEl = static_cast<Types::U8>((core.spsr[level] >> CPU_GAP_SPSR_EL_SHIFT) & 3);

    RecordCpuGap(core, pc, word, sourceEl, false);
}

static void RecordInstruction(CpuState::Core& core, Types::U64 pc)
{
    Types::U32 word = 0;
    const bool fetched = FetchWord(core, pc, word);
    const char* name = fetched ? MnemonicOf(word) : "unfetchable";

    if (gTraceRing)
    {
        TraceEntry& entry = gRing[gRingNext];
        entry.pc = pc;
        entry.retired = core.instructionsRetired;
        entry.raw = word;
        entry.exceptionLevel = core.currentEl;
        entry.name = name;

        gRingNext = (gRingNext + 1) % Machine::TRACE_RING_DEPTH;
        if (gRingCount < Machine::TRACE_RING_DEPTH) gRingCount = gRingCount + 1;
    }

    if (!gTraceInstructions) return;

    LOG_DEBUG(Machine::TRACE_CATEGORY, "trace core%u el%u pc=0x%016llx raw=0x%08x %s", core.coreIndex, core.currentEl,
              static_cast<unsigned long long>(pc), word, name);
}

static bool TookException(const CpuState::Core& core, Types::U64 pcBefore)
{
    if (core.pc == pcBefore + 4) return false;

    const Types::U8 level = core.currentEl < 4 ? core.currentEl : 0;
    const Types::U64 vbar = core.vbar[level];

    if (vbar != 0 && core.pc >= vbar && core.pc < vbar + VECTOR_SPAN) return true;

    for (Types::U32 index = 1; index < 4; ++index)
    {
        if (core.elr[index] == pcBefore && core.esr[index] != 0) return true;
    }

    return false;
}

static Types::U32 ClassifyExit(Types::U32 exitRequest, const char*& reason)
{
    if ((exitRequest & Types::EXIT_SMC) != 0)
    {
        reason = "SMC: host must service the secure monitor call";
        return Types::EXIT_SMC;
    }

    if ((exitRequest & Types::EXIT_HALT) != 0)
    {
        reason = "HLT";
        return Types::EXIT_HALT;
    }

    if ((exitRequest & Types::EXIT_WFI) != 0)
    {
        reason = "WFI with no wake-up source";
        return Types::EXIT_WFI;
    }

    if ((exitRequest & Types::EXIT_WORLD) != 0)
    {
        reason = "ERET from the secure world into the normal world";
        return Types::EXIT_WORLD;
    }

    if ((exitRequest & Types::EXIT_ERET) != 0)
    {
        reason = "ERET";
        return Types::EXIT_ERET;
    }

    if ((exitRequest & Types::EXIT_FAULT) != 0)
    {
        reason = "the guest took a synchronous exception";
        return Types::EXIT_FAULT;
    }

    reason = "external exit request";

    return Types::EXIT_INTERRUPT;
}

static void ServiceSecureMonitorCall(CpuState::Core& core)
{
    if (Psci::Service(core)) return;
    if (Scm::Service(core)) return;

    LOG_DEBUG(Log::Category::Smc, "machine: core %u issued an unclaimed smc 0x%016llx x1=0x%llx x2=0x%llx x3=0x%llx",
              core.coreIndex, static_cast<unsigned long long>(core.x[0]), static_cast<unsigned long long>(core.x[1]),
              static_cast<unsigned long long>(core.x[2]), static_cast<unsigned long long>(core.x[3]));

    core.x[0] = static_cast<Types::U64>(static_cast<Types::I64>(Psci::RET_NOT_SUPPORTED));
}

static void ReportIdle(const CpuState::Core& core, const char* outcome, Types::U64 deadline, Types::U64 now)
{
    if (gIdleReports >= IDLE_REPORT_LIMIT) return;

    gIdleReports = gIdleReports + 1;

    LOG_INFO(Log::Category::Machine,
             "machine: idle %llu %s pc=0x%016llx daif=0x%02x irq=%u fiq=%u deadline=%lld now=%llu",
             static_cast<unsigned long long>(gIdleReports), outcome, static_cast<unsigned long long>(core.pc),
             static_cast<unsigned>(core.daif), Gic::IrqAsserted(core.coreIndex) ? 1u : 0u,
             Gic::FiqAsserted(core.coreIndex) ? 1u : 0u,
             deadline == Timer::NO_DEADLINE ? -1LL : static_cast<long long>(deadline),
             static_cast<unsigned long long>(now));

    for (Types::U32 slot = 0; slot < static_cast<Types::U32>(Timer::Id::Count); ++slot)
    {
        const Timer::Id id = static_cast<Timer::Id>(slot);
        const Types::U32 intid = Irq::InterruptIdOf(Timer::LineFor(core.coreIndex, id));

        LOG_INFO(Log::Category::Machine,
                 "machine: idle %llu ppi %u ctl=0x%llx cval=%llu count=%llu out=%u enabled=%u pending=%u active=%u prio=%u mask=%u running=%u",
                 static_cast<unsigned long long>(gIdleReports), intid,
                 static_cast<unsigned long long>(Timer::ReadControl(core.coreIndex, id)),
                 static_cast<unsigned long long>(Timer::ReadCompare(core.coreIndex, id)),
                 static_cast<unsigned long long>(Timer::PhysicalCount()),
                 Timer::OutputLevel(core.coreIndex, id) ? 1u : 0u,
                 Gic::IsEnabled(core.coreIndex, intid) ? 1u : 0u, Gic::IsPending(core.coreIndex, intid) ? 1u : 0u,
                 Gic::IsActive(core.coreIndex, intid) ? 1u : 0u, Gic::PriorityOf(core.coreIndex, intid),
                 Gic::PriorityMaskOf(core.coreIndex), Gic::RunningPriorityOf(core.coreIndex));
    }
}

static bool IdleUntilWakeUp(CpuState::Core& core)
{
    const Types::U32 coreIndex = core.coreIndex;

    Timer::Update();

    const Types::U64 deadline = Timer::NextFutureDeadlineNanos();
    const Types::U64 now = Clock::GuestNanos();

    if (Gic::IrqAsserted(coreIndex) || Gic::FiqAsserted(coreIndex))
    {
        ReportIdle(core, "asserted", deadline, now);
        return true;
    }

    if (deadline == Timer::NO_DEADLINE)
    {
        ReportIdle(core, "nosource", deadline, now);
        return false;
    }

    if (deadline > now)
    {
        const Types::U64 reach = deadline - now > Clock::MAX_SKIP_NANOS ? now + Clock::MAX_SKIP_NANOS : deadline;
        const Types::U64 skipped = Clock::SkipTo(reach);
        ReportIdle(core, skipped != 0 ? "skipped" : "noskip", deadline, now);
    }
    else
    {
        ReportIdle(core, "stale", deadline, now);
    }

    Timer::Update();

    return true;
}

static bool IdleMakesProgress(CpuState::Core& core, Types::U64& barren)
{
    const Types::U64 before = Clock::SkippedNanos();

    if (!IdleUntilWakeUp(core)) return false;

    const bool progressed = Clock::SkippedNanos() != before || Exception::HasPendingInterrupt(core) ||
                            Clock::CurrentMode() == Clock::Mode::WallClock;

    barren = progressed ? 0 : barren + 1;

    return barren < IDLE_BARREN_LIMIT;
}

static constexpr Types::U64 CPU_SNAPSHOT_BYTES = 16 + Types::U64(Types::NUM_CORES) * (sizeof(CpuState::Core) + 1 + 8);

static bool SaveCpuState(Snapshot::Writer& writer)
{
    if (!writer.WriteU64(Types::NUM_CORES)) return false;
    if (!writer.WriteU64(sizeof(CpuState::Core))) return false;

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        if (!writer.WriteBytes(&gCores[index], sizeof(CpuState::Core))) return false;
    }

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        const Types::U8 powered = gPowered[index].load(std::memory_order_acquire) ? 1 : 0;

        if (!writer.WriteBytes(&powered, 1)) return false;
    }

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        if (!writer.WriteU64(gFurthestPc[index])) return false;
    }

    return true;
}

static bool LoadCpuState(Snapshot::Reader& reader)
{
    Types::U64 coreCount = 0;
    Types::U64 stateBytes = 0;

    if (!reader.ReadU64(coreCount) || !reader.ReadU64(stateBytes)) return false;
    if (coreCount != Types::NUM_CORES) return false;
    if (stateBytes != sizeof(CpuState::Core)) return false;

    std::vector<CpuState::Core> loadedCores(Types::NUM_CORES);
    Types::U8 loadedPowered[Types::NUM_CORES] = {};
    Types::U64 loadedFurthest[Types::NUM_CORES] = {};

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        if (!reader.ReadBytes(&loadedCores[index], sizeof(CpuState::Core))) return false;
    }

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        if (!reader.ReadBytes(&loadedPowered[index], 1)) return false;
    }

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        if (!reader.ReadU64(loadedFurthest[index])) return false;
    }

    Machine::InvalidateMmuMirror();
    ResetDiagnostics();

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        gCores[index] = loadedCores[index];
        gPowered[index].store(loadedPowered[index] != 0, std::memory_order_release);
        gFurthestPc[index] = loadedFurthest[index];
    }

    return true;
}

Types::Status Machine::SetSliceHook(Machine::SliceHook hook, void* context)
{
    if (!hook) return Types::Status::InvalidArgument;

    gSliceHook = hook;
    gSliceContext = context;

    return Types::Status::Ok;
}

void Machine::ClearSliceHook()
{
    gSliceHook = nullptr;
    gSliceContext = nullptr;
}

bool Machine::SliceHookInstalled()
{
    return gSliceHook != nullptr;
}

void Machine::SetCorePowered(Types::U32 coreIndex, bool powered)
{
    if (coreIndex >= Types::NUM_CORES) return;

    gPowered[coreIndex].store(powered, std::memory_order_release);
    gRunState[coreIndex].halted = false;
    gRunState[coreIndex].haltedOnEvent = false;
    gRunState[coreIndex].barrenIdles = 0;
}

void Machine::InvalidateMmuMirror()
{
    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        gMirror[index].valid = false;
    }
}

Machine::Config Machine::DefaultConfig()
{
    Machine::Config config = {};

    config.kernelPath = nullptr;
    config.dtbPath = nullptr;
    config.initrdPath = nullptr;
    config.diskPath = nullptr;
    config.diskReadOnly = false;
    config.commandLine = Machine::DEFAULT_COMMAND_LINE;
    config.ramBase = Machine::SM8550_RAM_BASE;
    config.ramSize = Machine::DEFAULT_RAM_SIZE;
    config.dtbAddress = 0;
    config.coreCount = Machine::DEFAULT_CORE_COUNT;
    config.instructionsPerSlice = Machine::DEFAULT_SLICE;
    config.exceptionLimit = Machine::DEFAULT_EXCEPTION_LIMIT;
    config.stallLimit = Machine::DEFAULT_STALL_LIMIT;
    config.logLevel = Log::Level::Info;
    config.traceInstructions = false;
    config.traceRing = false;
    config.dumpOnStop = false;
    config.adbTransport = false;
    config.surveyCpuGaps = false;
    config.bootChain = false;
    config.bootTz = false;
    config.bootloaderUnlocked = false;
    config.breakPc = 0;
    config.breakHit = 1;
    config.breakRegister = -1;
    config.breakRegisterValue = 0;
    config.traceFromPc = 0;
    config.watchAddress = 0;
    config.breakDumpRegister = -1;
    config.breakDumpAddress = 0;
    config.breakDumpBytes = 0;

    return config;
}

const char* Machine::StageName(Machine::Stage stage)
{
    switch (stage)
    {
        case Machine::Stage::None: return "none";
        case Machine::Stage::Log: return "log";
        case Machine::Stage::Clock: return "clock";
        case Machine::Stage::Memory: return "memory";
        case Machine::Stage::Mmio: return "mmio";
        case Machine::Stage::Irq: return "irq";
        case Machine::Stage::SysReg: return "sysreg";
        case Machine::Stage::Exception: return "exception";
        case Machine::Stage::Mmu: return "mmu";
        case Machine::Stage::Gic: return "gic";
        case Machine::Stage::Timer: return "timer";
        case Machine::Stage::Freeze: return "mmio-freeze";
        case Machine::Stage::Cores: return "cores";
        case Machine::Stage::Image: return "image";
        case Machine::Stage::Ready: return "ready";
    }

    return "unknown";
}

Types::Status Machine::ParseImageHeader(const void* bytes, Types::U64 length, Machine::ImageHeader& header)
{
    if (!bytes) return Types::Status::InvalidArgument;
    if (length < Machine::IMAGE_HEADER_BYTES) return Types::Status::InvalidArgument;

    const Types::U8* raw = static_cast<const Types::U8*>(bytes);

    header.code0 = ReadLittle32(raw + 0);
    header.code1 = ReadLittle32(raw + 4);
    header.textOffset = ReadLittle64(raw + 8);
    header.imageSize = ReadLittle64(raw + 16);
    header.flags = ReadLittle64(raw + 24);
    header.magic = ReadLittle32(raw + 56);

    if (header.magic != Machine::IMAGE_MAGIC) return Types::Status::InvalidArgument;

    return Types::Status::Ok;
}

Types::Status Machine::ParseDeviceTreeHeader(const void* bytes, Types::U64 length, Machine::DeviceTreeHeader& header)
{
    header = {};

    if (!bytes) return Types::Status::InvalidArgument;
    if (length < Machine::FDT_HEADER_BYTES) return Types::Status::InvalidArgument;

    const Types::U8* raw = static_cast<const Types::U8*>(bytes);

    header.magic = ReadBig32(raw + 0);
    header.totalSize = ReadBig32(raw + 4);
    header.structOffset = ReadBig32(raw + 8);
    header.stringsOffset = ReadBig32(raw + 12);
    header.reserveMapOffset = ReadBig32(raw + 16);
    header.version = ReadBig32(raw + 20);
    header.lastCompatibleVersion = ReadBig32(raw + 24);
    header.bootCpu = ReadBig32(raw + 28);
    header.stringsSize = ReadBig32(raw + 32);
    header.structSize = ReadBig32(raw + 36);

    if (header.magic != static_cast<Types::U32>(Machine::DTB_MAGIC)) return Types::Status::InvalidArgument;
    if (header.version < Machine::FDT_SUPPORTED_VERSION) return Types::Status::Unsupported;
    if (header.lastCompatibleVersion > Machine::FDT_SUPPORTED_VERSION) return Types::Status::Unsupported;
    if (header.totalSize < Machine::FDT_HEADER_BYTES) return Types::Status::InvalidArgument;
    if (header.totalSize > length) return Types::Status::InvalidArgument;
    if (header.reserveMapOffset < Machine::FDT_HEADER_BYTES) return Types::Status::InvalidArgument;
    if ((header.reserveMapOffset & 7) != 0) return Types::Status::InvalidArgument;
    if ((header.structOffset & 3) != 0) return Types::Status::InvalidArgument;
    if ((header.structSize & 3) != 0) return Types::Status::InvalidArgument;
    if (header.structSize == 0) return Types::Status::InvalidArgument;
    if (header.structOffset < header.reserveMapOffset) return Types::Status::InvalidArgument;
    if (header.structOffset > header.totalSize) return Types::Status::InvalidArgument;
    if (header.structSize > header.totalSize - header.structOffset) return Types::Status::InvalidArgument;
    if (header.stringsOffset > header.totalSize) return Types::Status::InvalidArgument;
    if (header.stringsSize > header.totalSize - header.stringsOffset) return Types::Status::InvalidArgument;

    return Types::Status::Ok;
}

Types::Status Machine::ValidateDeviceTree(const void* bytes, Types::U64 length)
{
    Machine::DeviceTreeHeader header = {};

    const Types::Status status = Machine::ParseDeviceTreeHeader(bytes, length, header);

    if (!Types::IsOk(status)) return status;

    DeviceTreeEdit edit = {};

    return ScanDeviceTree(static_cast<const Types::U8*>(bytes), header, edit);
}

const char* Machine::FindBootArguments(const void* bytes, Types::U64 length)
{
    Machine::DeviceTreeHeader header = {};

    if (!Types::IsOk(Machine::ParseDeviceTreeHeader(bytes, length, header))) return nullptr;

    const Types::U8* base = static_cast<const Types::U8*>(bytes);
    DeviceTreeEdit edit = {};

    if (!Types::IsOk(ScanDeviceTree(base, header, edit))) return nullptr;
    if (!edit.chosenPresent) return nullptr;
    if (edit.dropEnd == edit.dropStart) return nullptr;

    const Types::U8* property = base + header.structOffset + edit.dropStart;
    const Types::U32 valueLength = ReadBig32(property + 4);

    if (valueLength == 0) return nullptr;
    if (property[12 + valueLength - 1] != 0) return nullptr;

    return reinterpret_cast<const char*>(property + 12);
}

Types::Status Machine::BuildDeviceTree(const void* source, Types::U64 sourceLength, const char* commandLine, Types::U64 ramBase,
                                       Types::U64 ramSize, Types::U32 coreCount, void* destination, Types::U64 destinationCapacity,
                                       Types::U64& destinationLength, Types::U64 initrdStart, Types::U64 initrdEnd,
                                       bool adbSerialPorts, Types::U64 protectedStart, Types::U64 protectedSize)
{
    destinationLength = 0;

    if (!source || !destination || !commandLine) return Types::Status::InvalidArgument;
    if (coreCount == 0 || coreCount > Types::NUM_CORES) return Types::Status::InvalidArgument;

    const bool initrdRequested = initrdStart != 0 || initrdEnd != 0;

    if (initrdRequested && initrdEnd <= initrdStart) return Types::Status::InvalidArgument;
    if (protectedSize && (protectedSize > ~Types::U64(0) - protectedStart || protectedStart < ramBase || protectedStart - ramBase >= ramSize ||
        protectedSize > ramSize - (protectedStart - ramBase))) return Types::Status::InvalidArgument;

    const Types::U64 textLength = std::strlen(commandLine);

    if (textLength + 1 > Machine::COMMAND_LINE_MAX) return Types::Status::InvalidArgument;

    Machine::DeviceTreeHeader header = {};
    Types::Status status = Machine::ParseDeviceTreeHeader(source, sourceLength, header);

    if (!Types::IsOk(status)) return status;

    const Types::U8* base = static_cast<const Types::U8*>(source);
    DeviceTreeEdit edit = {};

    status = ScanDeviceTree(base, header, edit);

    if (!Types::IsOk(status)) return status;

    const Types::U32 valueLength = static_cast<Types::U32>(textLength) + 1;
    const Types::U32 valueSpan = AlignUp32(valueLength, 4);
    const Types::U32 bootargsNameSpan = static_cast<Types::U32>(std::strlen(Machine::BOOTARGS_PROPERTY)) + 1;
    const Types::U32 initrdStartNameSpan = static_cast<Types::U32>(std::strlen(Machine::INITRD_START_PROPERTY)) + 1;
    const Types::U32 initrdEndNameSpan = static_cast<Types::U32>(std::strlen(Machine::INITRD_END_PROPERTY)) + 1;
    const Types::U32 regNameSpan = static_cast<Types::U32>(std::strlen(Machine::REG_PROPERTY)) + 1;
    const Types::U32 ddrTypeNameSpan = static_cast<Types::U32>(std::strlen(Machine::DDR_DEVICE_TYPE_PROPERTY)) + 1;
    const Types::U32 chosenNameSpan = AlignUp32(static_cast<Types::U32>(std::strlen(Machine::CHOSEN_NODE_NAME)) + 1, 4);
    const Types::U32 memoryNameSpan = AlignUp32(static_cast<Types::U32>(std::strlen(Machine::MEMORY_NODE_NAME)) + 1, 4);

    const Types::U8* strings = base + header.stringsOffset;
    Types::U32 appended = 0;
    Types::U32 bootargsNameOffset = 0;
    bool bootargsAppended = false;

    if (!FindStringOffset(strings, header.stringsSize, Machine::BOOTARGS_PROPERTY, bootargsNameOffset))
    {
        bootargsNameOffset = header.stringsSize + appended;
        appended = appended + bootargsNameSpan;
        bootargsAppended = true;
    }

    Types::U32 initrdStartNameOffset = 0;
    bool initrdStartAppended = false;

    if (initrdRequested && !FindStringOffset(strings, header.stringsSize, Machine::INITRD_START_PROPERTY, initrdStartNameOffset))
    {
        initrdStartNameOffset = header.stringsSize + appended;
        appended = appended + initrdStartNameSpan;
        initrdStartAppended = true;
    }

    Types::U32 initrdEndNameOffset = 0;
    bool initrdEndAppended = false;

    if (initrdRequested && !FindStringOffset(strings, header.stringsSize, Machine::INITRD_END_PROPERTY, initrdEndNameOffset))
    {
        initrdEndNameOffset = header.stringsSize + appended;
        appended = appended + initrdEndNameSpan;
        initrdEndAppended = true;
    }

    Types::U32 regNameOffset = 0;
    bool regAppended = false;

    if ((edit.memoryPresent || edit.gicPresent) && !FindStringOffset(strings, header.stringsSize, Machine::REG_PROPERTY, regNameOffset))
    {
        regNameOffset = header.stringsSize + appended;
        appended = appended + regNameSpan;
        regAppended = true;
    }

    Types::U32 ddrTypeNameOffset = 0;
    bool ddrTypeAppended = false;

    if (edit.memoryPresent && !FindStringOffset(strings, header.stringsSize, Machine::DDR_DEVICE_TYPE_PROPERTY, ddrTypeNameOffset))
    {
        ddrTypeNameOffset = header.stringsSize + appended;
        appended = appended + ddrTypeNameSpan;
        ddrTypeAppended = true;
    }

    const bool phandleSpaceAvailable = edit.maxPhandle < Machine::PHANDLE_CEILING - Machine::NODE_ADDITION_COUNT;

    const char* additionNames[Machine::MAX_ADDITION_NAMES];
    Types::U32 additionNameOffset[Machine::MAX_ADDITION_NAMES];
    bool additionNameAppended[Machine::MAX_ADDITION_NAMES];
    Types::U32 additionNameCount = 0;
    bool additionEnabled[Machine::NODE_ADDITION_COUNT];

    for (Types::U32 addition = 0; addition < Machine::NODE_ADDITION_COUNT; ++addition)
    {
        additionEnabled[addition] = phandleSpaceAvailable && edit.additionParentPresent[addition] && edit.referencePresent[addition];

        if (!additionEnabled[addition])
        {
            LOG_WARN(Log::Category::Machine, "machine: devicetree node \"%s\" not added, \"%s\" was not found in the blob",
                     NODE_ADDITIONS[addition].name, NODE_ADDITIONS[addition].referencePath);
            continue;
        }

        for (Types::U32 index = 0; index < NODE_ADDITIONS[addition].propertyCount + 2; ++index)
        {
            const char* wanted = Machine::PHANDLE_PROPERTY;

            if (index < NODE_ADDITIONS[addition].propertyCount) wanted = NODE_ADDITIONS[addition].properties[index].name;
            if (index == NODE_ADDITIONS[addition].propertyCount + 1) wanted = NODE_ADDITIONS[addition].referenceProperty;

            bool known = false;

            for (Types::U32 seen = 0; seen < additionNameCount; ++seen)
            {
                if (std::strcmp(additionNames[seen], wanted) == 0) known = true;
            }

            if (known) continue;

            if (additionNameCount >= Machine::MAX_ADDITION_NAMES) return Types::Status::OutOfMemory;

            additionNames[additionNameCount] = wanted;
            additionNameAppended[additionNameCount] = false;
            additionNameOffset[additionNameCount] = 0;

            if (!FindStringOffset(strings, header.stringsSize, wanted, additionNameOffset[additionNameCount]))
            {
                additionNameOffset[additionNameCount] = header.stringsSize + appended;
                appended = appended + static_cast<Types::U32>(std::strlen(wanted)) + 1;
                additionNameAppended[additionNameCount] = true;
            }

            additionNameCount = additionNameCount + 1;
        }
    }

    bool linkEnabled[Machine::PROPERTY_LINK_COUNT];

    for (Types::U32 link = 0; link < Machine::PROPERTY_LINK_COUNT; ++link)
    {
        linkEnabled[link] = edit.linkSourcePresent[link] && edit.linkTargetPresent[link];

        if (!linkEnabled[link])
        {
            LOG_WARN(Log::Category::Machine, "machine: devicetree property \"%s\" not linked, \"%s\" or \"%s\" was not found",
                     PROPERTY_LINKS[link].property, PROPERTY_LINKS[link].path, PROPERTY_LINKS[link].targetPath);
            continue;
        }

        bool known = false;

        for (Types::U32 seen = 0; seen < additionNameCount; ++seen)
        {
            if (std::strcmp(additionNames[seen], PROPERTY_LINKS[link].property) == 0) known = true;
        }

        if (known) continue;

        if (additionNameCount >= Machine::MAX_ADDITION_NAMES) return Types::Status::OutOfMemory;

        additionNames[additionNameCount] = PROPERTY_LINKS[link].property;
        additionNameAppended[additionNameCount] = false;
        additionNameOffset[additionNameCount] = 0;

        if (!FindStringOffset(strings, header.stringsSize, PROPERTY_LINKS[link].property, additionNameOffset[additionNameCount]))
        {
            additionNameOffset[additionNameCount] = header.stringsSize + appended;
            appended = appended + static_cast<Types::U32>(std::strlen(PROPERTY_LINKS[link].property)) + 1;
            additionNameAppended[additionNameCount] = true;
        }

        additionNameCount = additionNameCount + 1;
    }

    const bool adbEnabled = adbSerialPorts && edit.adbParentPresent && edit.aliasesPresent && edit.adbClockPresent;

    if (adbSerialPorts && !adbEnabled)
    {
        LOG_WARN(Log::Category::Machine,
                 "machine: the adb serial engines were not added, \"%s\", \"%s\" or its \"%s\" property is missing",
                 Machine::ADB_SERIAL_PARENT_PATH, Machine::ALIASES_NODE_PATH, Machine::CLOCKS_PROPERTY);
    }

    const char* adbNames[Machine::ADB_SERIAL_NAME_COUNT];
    Types::U32 adbNameOffset[Machine::ADB_SERIAL_NAME_COUNT];
    bool adbNameAppended[Machine::ADB_SERIAL_NAME_COUNT];
    Types::U32 adbNameCount = 0;

    if (adbEnabled)
    {
        const char* wanted[Machine::ADB_SERIAL_NAME_COUNT] = {
            Machine::COMPATIBLE_PROPERTY, Machine::REG_PROPERTY,         Machine::INTERRUPTS_PROPERTY,
            Machine::CLOCKS_PROPERTY,     Machine::CLOCK_NAMES_PROPERTY, Machine::STATUS_PROPERTY,
            ADB_SERIALS[0].alias,         ADB_SERIALS[1].alias
        };

        for (Types::U32 index = 0; index < Machine::ADB_SERIAL_NAME_COUNT; ++index)
        {
            adbNames[adbNameCount] = wanted[index];
            adbNameAppended[adbNameCount] = false;
            adbNameOffset[adbNameCount] = 0;

            if (!FindStringOffset(strings, header.stringsSize, wanted[index], adbNameOffset[adbNameCount]))
            {
                adbNameOffset[adbNameCount] = header.stringsSize + appended;
                appended = appended + static_cast<Types::U32>(std::strlen(wanted[index])) + 1;
                adbNameAppended[adbNameCount] = true;
            }

            adbNameCount = adbNameCount + 1;
        }
    }

    MemoryBank banks[Machine::MAX_MEMORY_BANKS];
    Types::U32 bankCount = 0;

    banks[bankCount].base = ramBase;
    banks[bankCount].size = ramSize;
    bankCount = bankCount + 1;

    if (FitsInCells(edit.addressCells, Machine::SEC_DEBUG_RAM_BASE) && FitsInCells(edit.sizeCells, Machine::SEC_DEBUG_RAM_SIZE))
    {
        banks[bankCount].base = Machine::SEC_DEBUG_RAM_BASE;
        banks[bankCount].size = Machine::SEC_DEBUG_RAM_SIZE;
        bankCount = bankCount + 1;
    }

    if (initrdRequested && (!FitsInCells(edit.addressCells, initrdStart) || !FitsInCells(edit.addressCells, initrdEnd)))
    {
        return Types::Status::InvalidArgument;
    }

    Types::U8 bootargsPayload[Machine::COMMAND_LINE_MAX + 128];
    Types::U8 memoryNamePayload[16];
    Types::U8 regPayload[12 + Machine::MAX_MEMORY_BANKS * Machine::MAX_CELLS * 2 * 4 + 16];
    Types::U8 gicRegPayload[12 + 2 * Machine::MAX_CELLS * 2 * 4];

    std::memset(bootargsPayload, 0, sizeof(bootargsPayload));
    std::memset(memoryNamePayload, 0, sizeof(memoryNamePayload));
    std::memset(regPayload, 0, sizeof(regPayload));
    std::memset(gicRegPayload, 0, sizeof(gicRegPayload));

    Types::U32 bootargsLength = 0;

    if (!edit.chosenPresent)
    {
        WriteBig32(bootargsPayload + bootargsLength, Machine::FDT_BEGIN_NODE);
        std::memcpy(bootargsPayload + bootargsLength + 4, Machine::CHOSEN_NODE_NAME, std::strlen(Machine::CHOSEN_NODE_NAME) + 1);
        bootargsLength = bootargsLength + 4 + chosenNameSpan;
    }

    WriteBig32(bootargsPayload + bootargsLength, Machine::FDT_PROP);
    WriteBig32(bootargsPayload + bootargsLength + 4, valueLength);
    WriteBig32(bootargsPayload + bootargsLength + 8, bootargsNameOffset);
    std::memcpy(bootargsPayload + bootargsLength + 12, commandLine, valueLength);
    bootargsLength = bootargsLength + 12 + valueSpan;

    if (initrdRequested)
    {
        const Types::U32 cellSpan = edit.addressCells * 4;

        WriteBig32(bootargsPayload + bootargsLength, Machine::FDT_PROP);
        WriteBig32(bootargsPayload + bootargsLength + 4, cellSpan);
        WriteBig32(bootargsPayload + bootargsLength + 8, initrdStartNameOffset);
        EncodeCells(bootargsPayload + bootargsLength + 12, edit.addressCells, initrdStart);
        bootargsLength = bootargsLength + 12 + cellSpan;

        WriteBig32(bootargsPayload + bootargsLength, Machine::FDT_PROP);
        WriteBig32(bootargsPayload + bootargsLength + 4, cellSpan);
        WriteBig32(bootargsPayload + bootargsLength + 8, initrdEndNameOffset);
        EncodeCells(bootargsPayload + bootargsLength + 12, edit.addressCells, initrdEnd);
        bootargsLength = bootargsLength + 12 + cellSpan;
    }

    if (!edit.chosenPresent)
    {
        WriteBig32(bootargsPayload + bootargsLength, Machine::FDT_END_NODE);
        bootargsLength = bootargsLength + 4;
    }

    Types::U8 additionPayload[Machine::NODE_ADDITION_COUNT][Machine::ADDED_NODE_PAYLOAD_BYTES];
    Types::U8 referencePayload[Machine::NODE_ADDITION_COUNT][16];
    Types::U32 additionPayloadLength[Machine::NODE_ADDITION_COUNT];

    for (Types::U32 addition = 0; addition < Machine::NODE_ADDITION_COUNT; ++addition)
    {
        std::memset(additionPayload[addition], 0, Machine::ADDED_NODE_PAYLOAD_BYTES);
        std::memset(referencePayload[addition], 0, sizeof(referencePayload[addition]));
        additionPayloadLength[addition] = 0;

        if (!additionEnabled[addition]) continue;

        const NodeAddition& item = NODE_ADDITIONS[addition];
        const Types::U32 phandle = edit.maxPhandle + 1 + addition;
        const Types::U32 nameSpan = static_cast<Types::U32>(std::strlen(item.name)) + 1;
        Types::U32 required = 4 + AlignUp32(nameSpan, 4) + 16 + 4;

        for (Types::U32 index = 0; index < item.propertyCount; ++index)
        {
            if (item.properties[index].kind == PropertyKind::Cell)
            {
                required = required + 16;
                continue;
            }

            required = required + 12 + AlignUp32(static_cast<Types::U32>(std::strlen(item.properties[index].text)) + 1, 4);
        }

        if (required > Machine::ADDED_NODE_PAYLOAD_BYTES) return Types::Status::OutOfMemory;

        Types::U8* target = additionPayload[addition];
        Types::U32 length = 0;

        WriteBig32(target + length, Machine::FDT_BEGIN_NODE);
        std::memcpy(target + length + 4, item.name, nameSpan);
        length = length + 4 + AlignUp32(nameSpan, 4);

        for (Types::U32 index = 0; index < item.propertyCount; ++index)
        {
            if (item.properties[index].kind == PropertyKind::Cell)
            {
                WriteBig32(target + length, Machine::FDT_PROP);
                WriteBig32(target + length + 4, 4);
                WriteBig32(target + length + 8,
                           ResolvedNameOffset(additionNames, additionNameOffset, additionNameCount,
                                              item.properties[index].name));
                WriteBig32(target + length + 12, item.properties[index].cell);
                length = length + 16;
                continue;
            }

            const Types::U32 textSpan = static_cast<Types::U32>(std::strlen(item.properties[index].text)) + 1;

            WriteBig32(target + length, Machine::FDT_PROP);
            WriteBig32(target + length + 4, textSpan);
            WriteBig32(target + length + 8,
                       ResolvedNameOffset(additionNames, additionNameOffset, additionNameCount, item.properties[index].name));
            std::memcpy(target + length + 12, item.properties[index].text, textSpan);
            length = length + 12 + AlignUp32(textSpan, 4);
        }

        WriteBig32(target + length, Machine::FDT_PROP);
        WriteBig32(target + length + 4, 4);
        WriteBig32(target + length + 8,
                   ResolvedNameOffset(additionNames, additionNameOffset, additionNameCount, Machine::PHANDLE_PROPERTY));
        WriteBig32(target + length + 12, phandle);
        length = length + 16;

        WriteBig32(target + length, Machine::FDT_END_NODE);
        length = length + 4;

        additionPayloadLength[addition] = length;

        WriteBig32(referencePayload[addition], Machine::FDT_PROP);
        WriteBig32(referencePayload[addition] + 4, 4);
        WriteBig32(referencePayload[addition] + 8,
                   ResolvedNameOffset(additionNames, additionNameOffset, additionNameCount, item.referenceProperty));
        WriteBig32(referencePayload[addition] + 12, phandle);
    }

    Types::U8 linkPayload[Machine::PROPERTY_LINK_COUNT][16];

    for (Types::U32 link = 0; link < Machine::PROPERTY_LINK_COUNT; ++link)
    {
        std::memset(linkPayload[link], 0, sizeof(linkPayload[link]));

        if (!linkEnabled[link]) continue;

        WriteBig32(linkPayload[link], Machine::FDT_PROP);
        WriteBig32(linkPayload[link] + 4, 4);
        WriteBig32(linkPayload[link] + 8,
                   ResolvedNameOffset(additionNames, additionNameOffset, additionNameCount, PROPERTY_LINKS[link].property));
        WriteBig32(linkPayload[link] + 12, edit.linkPhandle[link]);
    }

    Types::U8 adbSerialPayload[Machine::ADB_SERIAL_PAYLOAD_BYTES];
    Types::U8 adbAliasPayload[Machine::ADB_ALIAS_PAYLOAD_BYTES];
    Types::U32 adbSerialLength = 0;
    Types::U32 adbAliasLength = 0;

    std::memset(adbSerialPayload, 0, sizeof(adbSerialPayload));
    std::memset(adbAliasPayload, 0, sizeof(adbAliasPayload));

    if (adbEnabled)
    {
        const Types::U8* clockValue = base + header.structOffset + edit.adbClockValueStart;
        const Types::U32 clockLength = edit.adbClockValueLength;
        const Types::U32 clockSpan = AlignUp32(clockLength, 4);
        const Types::U32 compatibleSpan = static_cast<Types::U32>(std::strlen(Machine::GENI_UART_COMPATIBLE)) + 1;
        const Types::U32 clockNameSpan = static_cast<Types::U32>(std::strlen(Machine::GENI_SERIAL_CLOCK_NAME)) + 1;
        const Types::U32 statusSpan = static_cast<Types::U32>(std::strlen(Machine::NODE_STATUS_OK)) + 1;

        for (Types::U32 index = 0; index < Machine::ADB_SERIAL_COUNT; ++index)
        {
            const SerialAddition& item = ADB_SERIALS[index];
            const Types::U32 nameSpan = static_cast<Types::U32>(std::strlen(item.name)) + 1;
            const Types::U32 required = 4 + AlignUp32(nameSpan, 4) + 12 + AlignUp32(compatibleSpan, 4) + 12 + 8 + 12 + 12 +
                                        12 + clockSpan + 12 + AlignUp32(clockNameSpan, 4) + 12 + AlignUp32(statusSpan, 4) + 4;

            if (adbSerialLength + required > Machine::ADB_SERIAL_PAYLOAD_BYTES) return Types::Status::OutOfMemory;

            Types::U8* target = adbSerialPayload + adbSerialLength;
            Types::U32 length = 0;

            WriteBig32(target + length, Machine::FDT_BEGIN_NODE);
            std::memcpy(target + length + 4, item.name, nameSpan);
            length = length + 4 + AlignUp32(nameSpan, 4);

            WriteBig32(target + length, Machine::FDT_PROP);
            WriteBig32(target + length + 4, compatibleSpan);
            WriteBig32(target + length + 8,
                       ResolvedNameOffset(adbNames, adbNameOffset, adbNameCount, Machine::COMPATIBLE_PROPERTY));
            std::memcpy(target + length + 12, Machine::GENI_UART_COMPATIBLE, compatibleSpan);
            length = length + 12 + AlignUp32(compatibleSpan, 4);

            WriteBig32(target + length, Machine::FDT_PROP);
            WriteBig32(target + length + 4, 8);
            WriteBig32(target + length + 8, ResolvedNameOffset(adbNames, adbNameOffset, adbNameCount, Machine::REG_PROPERTY));
            WriteBig32(target + length + 12, item.base);
            WriteBig32(target + length + 16, static_cast<Types::U32>(AdbPipe::REGION_SIZE));
            length = length + 20;

            WriteBig32(target + length, Machine::FDT_PROP);
            WriteBig32(target + length + 4, 12);
            WriteBig32(target + length + 8,
                       ResolvedNameOffset(adbNames, adbNameOffset, adbNameCount, Machine::INTERRUPTS_PROPERTY));
            WriteBig32(target + length + 12, Machine::GIC_SPI_INTERRUPT_TYPE);
            WriteBig32(target + length + 16, item.interrupt);
            WriteBig32(target + length + 20, Machine::GIC_LEVEL_HIGH_TRIGGER);
            length = length + 24;

            WriteBig32(target + length, Machine::FDT_PROP);
            WriteBig32(target + length + 4, clockLength);
            WriteBig32(target + length + 8, ResolvedNameOffset(adbNames, adbNameOffset, adbNameCount, Machine::CLOCKS_PROPERTY));
            std::memcpy(target + length + 12, clockValue, clockLength);
            length = length + 12 + clockSpan;

            WriteBig32(target + length, Machine::FDT_PROP);
            WriteBig32(target + length + 4, clockNameSpan);
            WriteBig32(target + length + 8,
                       ResolvedNameOffset(adbNames, adbNameOffset, adbNameCount, Machine::CLOCK_NAMES_PROPERTY));
            std::memcpy(target + length + 12, Machine::GENI_SERIAL_CLOCK_NAME, clockNameSpan);
            length = length + 12 + AlignUp32(clockNameSpan, 4);

            WriteBig32(target + length, Machine::FDT_PROP);
            WriteBig32(target + length + 4, statusSpan);
            WriteBig32(target + length + 8, ResolvedNameOffset(adbNames, adbNameOffset, adbNameCount, Machine::STATUS_PROPERTY));
            std::memcpy(target + length + 12, Machine::NODE_STATUS_OK, statusSpan);
            length = length + 12 + AlignUp32(statusSpan, 4);

            WriteBig32(target + length, Machine::FDT_END_NODE);
            length = length + 4;

            adbSerialLength = adbSerialLength + length;

            const Types::U32 pathSpan = static_cast<Types::U32>(std::strlen(item.path)) + 1;

            if (adbAliasLength + 12 + AlignUp32(pathSpan, 4) > Machine::ADB_ALIAS_PAYLOAD_BYTES) return Types::Status::OutOfMemory;

            WriteBig32(adbAliasPayload + adbAliasLength, Machine::FDT_PROP);
            WriteBig32(adbAliasPayload + adbAliasLength + 4, pathSpan);
            WriteBig32(adbAliasPayload + adbAliasLength + 8, ResolvedNameOffset(adbNames, adbNameOffset, adbNameCount, item.alias));
            std::memcpy(adbAliasPayload + adbAliasLength + 12, item.path, pathSpan);
            adbAliasLength = adbAliasLength + 12 + AlignUp32(pathSpan, 4);
        }
    }

    BlobSplice splices[Machine::MAX_SPLICES];
    Types::U32 spliceCount = 0;

    splices[spliceCount].start = edit.dropStart;
    splices[spliceCount].end = edit.dropEnd;
    splices[spliceCount].length = bootargsLength;
    splices[spliceCount].bytes = bootargsPayload;
    spliceCount = spliceCount + 1;

    if (initrdRequested && edit.initrdStartPresent)
    {
        splices[spliceCount].start = edit.initrdStartStart;
        splices[spliceCount].end = edit.initrdStartEnd;
        splices[spliceCount].length = 0;
        splices[spliceCount].bytes = memoryNamePayload;
        spliceCount = spliceCount + 1;
    }

    if (initrdRequested && edit.initrdEndPresent)
    {
        splices[spliceCount].start = edit.initrdEndStart;
        splices[spliceCount].end = edit.initrdEndEnd;
        splices[spliceCount].length = 0;
        splices[spliceCount].bytes = memoryNamePayload;
        spliceCount = spliceCount + 1;
    }

    if (edit.memoryPresent && !edit.memoryNamed)
    {
        std::memcpy(memoryNamePayload, Machine::MEMORY_NODE_NAME, std::strlen(Machine::MEMORY_NODE_NAME) + 1);

        splices[spliceCount].start = edit.memoryNameStart;
        splices[spliceCount].end = edit.memoryNameEnd;
        splices[spliceCount].length = memoryNameSpan;
        splices[spliceCount].bytes = memoryNamePayload;
        spliceCount = spliceCount + 1;
    }

    if (edit.memoryPresent)
    {
        Types::U32 regLength = 12;

        for (Types::U32 index = 0; index < bankCount; ++index)
        {
            regLength = regLength + EncodeCells(regPayload + regLength, edit.addressCells, banks[index].base);
            regLength = regLength + EncodeCells(regPayload + regLength, edit.sizeCells, banks[index].size);
        }

        WriteBig32(regPayload, Machine::FDT_PROP);
        WriteBig32(regPayload + 4, regLength - 12);
        WriteBig32(regPayload + 8, regNameOffset);

        WriteBig32(regPayload + regLength, Machine::FDT_PROP);
        WriteBig32(regPayload + regLength + 4, 4);
        WriteBig32(regPayload + regLength + 8, ddrTypeNameOffset);
        WriteBig32(regPayload + regLength + 12, Machine::DDR_TYPE_LPDDR5X);
        regLength = regLength + 16;

        splices[spliceCount].start = edit.memoryRegStart;
        splices[spliceCount].end = edit.memoryRegEnd;
        splices[spliceCount].length = regLength;
        splices[spliceCount].bytes = regPayload;
        spliceCount = spliceCount + 1;
    }

    const Types::U64 redistributorBase = gConfig.useHvf ? Hvf::RedistributorBase() : Gic::SM8550_GICR_BASE;
    const Types::U64 redistributorSize = static_cast<Types::U64>(coreCount) * Gic::GICR_STRIDE;
    const bool gicRegFits = edit.gicPresent && FitsInCells(edit.gicAddressCells, Gic::SM8550_GICD_BASE) &&
                            FitsInCells(edit.gicAddressCells, redistributorBase) &&
                            FitsInCells(edit.gicSizeCells, Gic::GICD_FRAME_SIZE) &&
                            FitsInCells(edit.gicSizeCells, redistributorSize);

    if (gicRegFits)
    {
        Types::U32 gicRegLength = 12;

        gicRegLength = gicRegLength + EncodeCells(gicRegPayload + gicRegLength, edit.gicAddressCells, Gic::SM8550_GICD_BASE);
        gicRegLength = gicRegLength + EncodeCells(gicRegPayload + gicRegLength, edit.gicSizeCells, Gic::GICD_FRAME_SIZE);
        gicRegLength = gicRegLength + EncodeCells(gicRegPayload + gicRegLength, edit.gicAddressCells, redistributorBase);
        gicRegLength = gicRegLength + EncodeCells(gicRegPayload + gicRegLength, edit.gicSizeCells, redistributorSize);

        WriteBig32(gicRegPayload, Machine::FDT_PROP);
        WriteBig32(gicRegPayload + 4, gicRegLength - 12);
        WriteBig32(gicRegPayload + 8, regNameOffset);

        splices[spliceCount].start = edit.gicRegStart;
        splices[spliceCount].end = edit.gicRegEnd;
        splices[spliceCount].length = gicRegLength;
        splices[spliceCount].bytes = gicRegPayload;
        spliceCount = spliceCount + 1;

        if (edit.gicStridePresent)
        {
            splices[spliceCount].start = edit.gicStrideStart;
            splices[spliceCount].end = edit.gicStrideEnd;
            splices[spliceCount].length = 0;
            splices[spliceCount].bytes = gicRegPayload;
            spliceCount = spliceCount + 1;
        }
    }

    for (Types::U32 addition = 0; addition < Machine::NODE_ADDITION_COUNT; ++addition)
    {
        if (!additionEnabled[addition]) continue;

        splices[spliceCount].start = edit.referenceStart[addition];
        splices[spliceCount].end = edit.referenceEnd[addition];
        splices[spliceCount].length = 16;
        splices[spliceCount].bytes = referencePayload[addition];
        spliceCount = spliceCount + 1;

        splices[spliceCount].start = edit.additionInsert[addition];
        splices[spliceCount].end = edit.additionInsert[addition];
        splices[spliceCount].length = additionPayloadLength[addition];
        splices[spliceCount].bytes = additionPayload[addition];
        spliceCount = spliceCount + 1;
    }

    for (Types::U32 link = 0; link < Machine::PROPERTY_LINK_COUNT; ++link)
    {
        if (!linkEnabled[link]) continue;

        splices[spliceCount].start = edit.linkInsert[link];
        splices[spliceCount].end = edit.linkInsert[link];
        splices[spliceCount].length = 16;
        splices[spliceCount].bytes = linkPayload[link];
        spliceCount = spliceCount + 1;
    }

    for (Types::U32 target = 0; target < Machine::PATH_DELETION_COUNT; ++target)
    {
        if (!edit.pathDeletePresent[target]) continue;

        splices[spliceCount].start = edit.pathDeleteStart[target];
        splices[spliceCount].end = edit.pathDeleteEnd[target];
        splices[spliceCount].length = 0;
        splices[spliceCount].bytes = gicRegPayload;
        spliceCount = spliceCount + 1;
    }

    if (adbEnabled)
    {
        splices[spliceCount].start = edit.aliasesInsert;
        splices[spliceCount].end = edit.aliasesInsert;
        splices[spliceCount].length = adbAliasLength;
        splices[spliceCount].bytes = adbAliasPayload;
        spliceCount = spliceCount + 1;

        splices[spliceCount].start = edit.adbParentInsert;
        splices[spliceCount].end = edit.adbParentInsert;
        splices[spliceCount].length = adbSerialLength;
        splices[spliceCount].bytes = adbSerialPayload;
        spliceCount = spliceCount + 1;
    }

    SortSplices(splices, spliceCount);

    Types::U64 newStructSize64 = header.structSize;

    for (Types::U32 index = 0; index < spliceCount; ++index)
    {
        if (splices[index].end < splices[index].start || splices[index].end > header.structSize)
        {
            return Types::Status::InvalidArgument;
        }

        const Types::U64 removed = splices[index].end - splices[index].start;
        if (removed > newStructSize64) return Types::Status::InvalidArgument;
        newStructSize64 -= removed;
        if (splices[index].length > 0xFFFFFFFFull - newStructSize64) return Types::Status::OutOfMemory;
        newStructSize64 += splices[index].length;
    }

    if (appended > 0xFFFFFFFFull - header.stringsSize) return Types::Status::OutOfMemory;
    const Types::U64 newStringsSize64 = static_cast<Types::U64>(header.stringsSize) + appended;
    const Types::U32 reserveSize = header.structOffset - header.reserveMapOffset;
    Types::U32 reserveEnd = 0;
    if (protectedSize)
    {
        while (reserveEnd + 16 <= reserveSize)
        {
            const Types::U8* entry = base + header.reserveMapOffset + reserveEnd;
            if (!ReadBig32(entry) && !ReadBig32(entry + 4) && !ReadBig32(entry + 8) && !ReadBig32(entry + 12)) break;
            const Types::U64 start = (Types::U64(ReadBig32(entry)) << 32) | ReadBig32(entry + 4);
            const Types::U64 size = (Types::U64(ReadBig32(entry + 8)) << 32) | ReadBig32(entry + 12);
            if (size > ~Types::U64(0) - start) return Types::Status::InvalidArgument;
            if (start < protectedStart + protectedSize && protectedStart < start + size) return Types::Status::InvalidArgument;
            reserveEnd += 16;
        }
        if (reserveEnd + 16 > reserveSize) return Types::Status::InvalidArgument;
    }
    const Types::U32 newReserveOffset = Machine::FDT_HEADER_BYTES;
    const Types::U64 newStructOffset64 = AlignUp(static_cast<Types::U64>(newReserveOffset) + reserveSize + (protectedSize ? 16ull : 0ull), 8);
    if (newStructOffset64 > 0xFFFFFFFFull || newStructSize64 > 0xFFFFFFFFull - newStructOffset64) return Types::Status::OutOfMemory;
    const Types::U64 newStringsOffset64 = newStructOffset64 + newStructSize64;
    if (newStringsSize64 > 0xFFFFFFFFull - newStringsOffset64) return Types::Status::OutOfMemory;
    const Types::U64 newTotalSize64 = newStringsOffset64 + newStringsSize64;

    if (newTotalSize64 > 0xFFFFFFFFull || newTotalSize64 > destinationCapacity) return Types::Status::OutOfMemory;

    const Types::U32 newStructSize = static_cast<Types::U32>(newStructSize64);
    const Types::U32 newStringsSize = static_cast<Types::U32>(newStringsSize64);
    const Types::U32 newStructOffset = static_cast<Types::U32>(newStructOffset64);
    const Types::U32 newStringsOffset = static_cast<Types::U32>(newStringsOffset64);
    const Types::U32 newTotalSize = static_cast<Types::U32>(newTotalSize64);

    Types::U8* out = static_cast<Types::U8*>(destination);

    std::memset(out, 0, newTotalSize);

    WriteBig32(out + 0, static_cast<Types::U32>(Machine::DTB_MAGIC));
    WriteBig32(out + 4, newTotalSize);
    WriteBig32(out + 8, newStructOffset);
    WriteBig32(out + 12, newStringsOffset);
    WriteBig32(out + 16, newReserveOffset);
    WriteBig32(out + 20, header.version);
    WriteBig32(out + 24, header.lastCompatibleVersion);
    WriteBig32(out + 28, header.bootCpu);
    WriteBig32(out + 32, newStringsSize);
    WriteBig32(out + 36, newStructSize);

    std::memcpy(out + newReserveOffset, base + header.reserveMapOffset, reserveSize);
    if (protectedSize)
    {
        Types::U8* entry = out + newReserveOffset + reserveEnd;
        std::memmove(entry + 16, entry, reserveSize - reserveEnd);
        WriteBig32(entry, static_cast<Types::U32>(protectedStart >> 32));
        WriteBig32(entry + 4, static_cast<Types::U32>(protectedStart));
        WriteBig32(entry + 8, static_cast<Types::U32>(protectedSize >> 32));
        WriteBig32(entry + 12, static_cast<Types::U32>(protectedSize));
    }

    const Types::U8* sourceStructure = base + header.structOffset;
    Types::U8* structure = out + newStructOffset;
    Types::U32 written = 0;
    Types::U32 cursor = 0;

    for (Types::U32 index = 0; index < spliceCount; ++index)
    {
        if (splices[index].start < cursor) return Types::Status::Fault;

        const Types::U32 gap = splices[index].start - cursor;

        std::memcpy(structure + written, sourceStructure + cursor, gap);
        written = written + gap;
        std::memcpy(structure + written, splices[index].bytes, splices[index].length);
        written = written + splices[index].length;
        cursor = splices[index].end;
    }

    const Types::U32 tail = header.structSize - cursor;

    std::memcpy(structure + written, sourceStructure + cursor, tail);
    written = written + tail;

    std::memcpy(out + newStringsOffset, strings, header.stringsSize);

    if (bootargsAppended) std::memcpy(out + newStringsOffset + bootargsNameOffset, Machine::BOOTARGS_PROPERTY, bootargsNameSpan);

    if (regAppended) std::memcpy(out + newStringsOffset + regNameOffset, Machine::REG_PROPERTY, regNameSpan);

    if (ddrTypeAppended)
    {
        std::memcpy(out + newStringsOffset + ddrTypeNameOffset, Machine::DDR_DEVICE_TYPE_PROPERTY, ddrTypeNameSpan);
    }

    if (initrdStartAppended)
    {
        std::memcpy(out + newStringsOffset + initrdStartNameOffset, Machine::INITRD_START_PROPERTY, initrdStartNameSpan);
    }

    if (initrdEndAppended) std::memcpy(out + newStringsOffset + initrdEndNameOffset, Machine::INITRD_END_PROPERTY, initrdEndNameSpan);

    for (Types::U32 index = 0; index < additionNameCount; ++index)
    {
        if (!additionNameAppended[index]) continue;

        std::memcpy(out + newStringsOffset + additionNameOffset[index], additionNames[index],
                    std::strlen(additionNames[index]) + 1);
    }

    for (Types::U32 index = 0; index < adbNameCount; ++index)
    {
        if (!adbNameAppended[index]) continue;

        std::memcpy(out + newStringsOffset + adbNameOffset[index], adbNames[index], std::strlen(adbNames[index]) + 1);
    }

    if (written != newStructSize) return Types::Status::Fault;

    destinationLength = newTotalSize;

    return Types::Status::Ok;
}

Types::U64 Machine::PlacementAddress(Types::U64 ramBase, const Machine::ImageHeader& header)
{
    return AlignUp(ramBase, Machine::IMAGE_ALIGNMENT) + header.textOffset;
}

Types::U64 Machine::InitrdPlacementAddress(Types::U64 ramBase, Types::U64 kernelEnd, Types::U64 dtbEnd)
{
    Types::U64 floor = ramBase;

    if (kernelEnd > floor) floor = kernelEnd;
    if (dtbEnd > floor) floor = dtbEnd;

    return AlignUp(floor, Machine::INITRD_ALIGNMENT);
}

bool Machine::InitrdPlacementFits(Types::U64 ramBase, Types::U64 ramSize, Types::U64 initrdStart, Types::U64 initrdBytes,
                                  Types::U64 kernelStart, Types::U64 kernelBytes, Types::U64 dtbStart, Types::U64 dtbBytes)
{
    if (initrdBytes == 0) return false;
    if (initrdStart < ramBase) return false;
    if (initrdStart + initrdBytes < initrdStart) return false;
    if (initrdStart - ramBase > ramSize || initrdBytes > ramSize - (initrdStart - ramBase)) return false;
    if (RangesOverlap(initrdStart, initrdBytes, kernelStart, kernelBytes)) return false;
    if (RangesOverlap(initrdStart, initrdBytes, dtbStart, dtbBytes)) return false;

    return true;
}

void Machine::SetupBootRegisters(CpuState::Core& core, Types::U64 entryPoint, Types::U64 dtbAddress)
{
    CpuState::Reset(core, core.coreIndex);

    core.x[0] = dtbAddress;
    core.x[1] = 0;
    core.x[2] = 0;
    core.x[3] = 0;
    core.pc = entryPoint;
}

Types::Status Machine::Initialise(const Machine::Config& config)
{
    Machine::Shutdown();

    gConfig = config;

    if (config.useHvf && !Hvf::Available()) return Fail(Stage::None, Hvf::LastError());
    if (config.interpretArm32 && (!config.useHvf || !config.samsungRkp))
        return Fail(Machine::Stage::None, "ARM32 interpretation requires a native backend with Samsung RKP");

    if (config.samsungRkp && (!config.useHvf || !config.dtbPath || config.ramSize < 2 * Rkp::POOL_BYTES))
        return Fail(Stage::None, "Samsung RKP requires a native backend, a device tree and at least 128 MiB of RAM");

    if (config.bootChain && !config.diskPath) return Fail(Stage::None, "the boot chain needs a disk image holding the firmware partitions");
    if (config.bootChain && (config.kernelPath || config.dtbPath || config.initrdPath))
        return Fail(Stage::None, "the boot chain loads the kernel through the firmware, so --kernel, --dtb and --initrd do not apply");
    if (config.bootChain && (config.samsungRkp || config.interpretArm32 || config.adbTransport))
        return Fail(Stage::None, "the boot chain does not use the RKP, ARM32 or adb ramdisk shortcuts");
    if (config.bootChain && config.ramSize < BootChain::MIN_RAM_SIZE) return Fail(Stage::None, "the boot chain needs at least 2 GiB of RAM");

    BootChain::SetEnabled(config.bootChain);
    gFailedStage = Machine::Stage::None;
    gFailureReason = "";

    AdbPipe::SetHostTransport(config.adbTransport);

    if (config.coreCount == 0 || config.coreCount > Types::NUM_CORES) return Fail(Machine::Stage::None, "core count out of range");

    Log::Config logConfig = Log::DefaultConfig();
    logConfig.maxLevel = config.logLevel;

    if ((config.traceInstructions || config.dumpOnStop || config.traceFromPc != 0) && static_cast<Types::U8>(logConfig.maxLevel) < static_cast<Types::U8>(Log::Level::Debug))
    {
        logConfig.maxLevel = Log::Level::Debug;
    }

    logConfig.enabledCategories = (Types::U32(1) << static_cast<Types::U32>(Log::Category::General)) |
                                  (Types::U32(1) << static_cast<Types::U32>(Log::Category::Cpu)) |
                                  (Types::U32(1) << static_cast<Types::U32>(Log::Category::Mmu)) |
                                  (Types::U32(1) << static_cast<Types::U32>(Log::Category::Mmio)) |
                                  (Types::U32(1) << static_cast<Types::U32>(Log::Category::Smc)) |
                                  (Types::U32(1) << static_cast<Types::U32>(Log::Category::Device)) |
                                  (Types::U32(1) << static_cast<Types::U32>(Log::Category::Machine));

    Types::Status status = Log::Initialise(logConfig);
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Log, "log initialisation refused the configuration", status);
    gStage = Machine::Stage::Log;

    gTraceInstructions = config.traceInstructions;
    gTraceRing = config.traceRing || config.dumpOnStop;
    Interpreter::SetWriteWatch(config.watchAddress);
    Memory::SetWriteWatch(config.watchAddress);
    ResetDiagnostics();

    Clock::Config clockConfig = Clock::DefaultConfig();
    if (config.useHvf) clockConfig.mode = Clock::Mode::WallClock;
    status = Clock::Initialise(clockConfig);
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Clock, "clock initialisation failed", status);
    gStage = Machine::Stage::Clock;

    Memory::Config memoryConfig = Memory::DefaultConfig();
    memoryConfig.ramBase = config.ramBase;
    memoryConfig.ramSize = config.ramSize;

    if (config.bootChain)
    {
        status = BootChain::ConfigureMemory(config.ramSize);
        if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Memory, "the SM8550 DDR and IMEM banks could not be allocated", status);
    }
    else if (gWarmBoot)
    {
        status = Memory::DiscardBank(config.ramBase);
        if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Memory, "main guest RAM could not be returned for the warm reset", status);
    }
    else
    {
        status = Memory::Initialise(memoryConfig);
        if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Memory, "guest RAM could not be allocated", status);

        status = Memory::AddBank(Machine::SEC_DEBUG_RAM_BASE, Machine::SEC_DEBUG_RAM_SIZE);
        if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Memory, "the secure debug RAM bank could not be allocated", status);
    }

    gStage = Machine::Stage::Memory;
    if (config.samsungRkp)
    {
        status = Rkp::Configure(config.ramBase + config.ramSize - Rkp::POOL_BYTES, Rkp::POOL_BYTES);
        if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Memory, "RKP pool could not be reserved", status);
    }

    status = Mmio::Initialise();
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Mmio, "mmio bus initialisation failed", status);
    gStage = Machine::Stage::Mmio;

    status = Irq::Initialise();
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Irq, "interrupt lines could not be initialised", status);
    gStage = Machine::Stage::Irq;

    status = SysReg::Initialise();
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::SysReg, "system register file initialisation failed", status);
    gStage = Machine::Stage::SysReg;

    status = Exception::Initialise();
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Exception, "exception module initialisation failed", status);
    Exception::SetEl3Implemented(config.bootChain);
    gStage = Machine::Stage::Exception;

    status = Mmu::Initialise();
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Mmu, "mmu initialisation failed", status);
    gStage = Machine::Stage::Mmu;

    Gic::Config gicConfig = Gic::DefaultConfig();
    gicConfig.coreCount = config.coreCount;

    if (config.useHvf)
    {
        if (config.bootChain) status = Gic::Initialise(gicConfig);
        if (Types::IsOk(status)) status = Hvf::Initialise(config.coreCount);
    }
    else
    {
        status = Gic::Initialise(gicConfig);
    }
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Gic, config.useHvf ? Hvf::LastError() : "gic initialisation failed", status);
    gStage = Machine::Stage::Gic;

    status = (config.useHvf && !config.bootChain) ? Types::Status::Ok : Timer::Initialise();
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Timer, "generic timer initialisation failed", status);
    gStage = Machine::Stage::Timer;

    status = Uart::Initialise(Uart::DefaultConfig());
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Timer, "uart initialisation failed", status);

    status = Interpreter::Initialise();
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Timer, "interpreter initialisation failed", status);

    status = Psci::Initialise();
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Timer, "psci initialisation failed", status);

    status = Devices::Initialise();
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Freeze, Devices::FailedModuleName(), status);

    char serialSource[Machine::COMMAND_LINE_MAX];

    std::snprintf(serialSource, sizeof(serialSource), "%s %s", gConfig.commandLine ? gConfig.commandLine : Machine::DEFAULT_COMMAND_LINE,
                  gConfig.adbTransport ? Machine::ADB_COMMAND_LINE_EXTRA : "");
    DeviceIds::SetCommandLine(gConfig.kernelPath ? serialSource : nullptr);

    status = Devices::AttachDisk(gConfig.diskPath, gConfig.diskReadOnly);
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Freeze, "the ufs backing image could not be opened", status);

    if (!K250a::Attach(gConfig.diskPath, gConfig.diskReadOnly))
        return FailStatus(Machine::Stage::Freeze, "the secure-element backing store could not be opened", Types::Status::InvalidArgument);

    if (!HwVault::Attach(gConfig.diskPath, gConfig.diskReadOnly))
        return FailStatus(Machine::Stage::Freeze, "the hwvault backing store could not be opened", Types::Status::InvalidArgument);

    status = Mmio::Freeze();
    if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Freeze, "mmio bus could not be frozen", status);
    gStage = Machine::Stage::Freeze;

    for (Types::U32 index = 0; index < config.coreCount; ++index)
    {
        CpuState::Reset(gCores[index], index);
        gPowered[index].store(index == 0, std::memory_order_release);
        Gic::SetCoreMpidr(index, Types::U64(index) << 8);
    }

    gStage = Machine::Stage::Cores;

    Snapshot::Initialise();
    Snapshot::RegisterModule(Snapshot::Module::Cpu, CPU_SNAPSHOT_VERSION, CPU_SNAPSHOT_BYTES, SaveCpuState, LoadCpuState);
    if (config.useHvf) Hvf::RegisterSnapshot();

    gBoot = {};
    gBoot.entryPoint = config.bootChain ? 0 : config.ramBase;
    gBoot.loadAddress = config.bootChain ? 0 : config.ramBase;
    gBoot.dtbAddress = config.bootChain ? 0 : (config.dtbAddress != 0 ? config.dtbAddress : config.ramBase + Machine::DEFAULT_DTB_OFFSET);

    const bool recovery = gBootMode == Machine::BootMode::Recovery;
    std::vector<Types::U8> recoveryKernel;
    std::vector<Types::U8> recoveryRamdisk;

    if (recovery && !ReadRecoveryImage(config.diskPath, recoveryKernel, recoveryRamdisk))
        return Fail(Machine::Stage::Image, "the recovery partition holds no bootable image");

    if (config.kernelPath)
    {
        Types::U8 headerBytes[Machine::IMAGE_HEADER_BYTES] = {};

        if (recovery && recoveryKernel.size() >= Machine::IMAGE_HEADER_BYTES) std::memcpy(headerBytes, recoveryKernel.data(), Machine::IMAGE_HEADER_BYTES);
        else status = ReadHead(config.kernelPath, headerBytes, Machine::IMAGE_HEADER_BYTES);
        if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "kernel image could not be read", status);

        status = Machine::ParseImageHeader(headerBytes, Machine::IMAGE_HEADER_BYTES, gBoot.header);
        if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "kernel image header is not an arm64 Image", status);

        if (recovery) gBoot.imageBytes = recoveryKernel.size();
        else status = FileSize(config.kernelPath, gBoot.imageBytes);
        if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "kernel image size could not be determined", status);

        gBoot.loadAddress = Machine::PlacementAddress(config.ramBase, gBoot.header);
        gBoot.entryPoint = gBoot.loadAddress;

        const Types::U64 reserved = gBoot.header.imageSize != 0 ? gBoot.header.imageSize : gBoot.imageBytes;

        if (gBoot.loadAddress < config.ramBase || gBoot.loadAddress - config.ramBase > config.ramSize ||
            reserved > config.ramSize - (gBoot.loadAddress - config.ramBase) ||
            gBoot.imageBytes > config.ramSize - (gBoot.loadAddress - config.ramBase))
        {
            return Fail(Machine::Stage::Image, "kernel image does not fit in the configured guest RAM");
        }

        if (config.samsungRkp &&
            (gBoot.loadAddress >= Rkp::PoolAddress() || reserved > Rkp::PoolAddress() - gBoot.loadAddress ||
             gBoot.imageBytes > Rkp::PoolAddress() - gBoot.loadAddress))
            return Fail(Machine::Stage::Image, "kernel image overlaps the RKP protected pool");

        status = recovery ? Memory::WriteBlock(gBoot.loadAddress, recoveryKernel.data(), recoveryKernel.size())
                          : Memory::LoadImage(config.kernelPath, gBoot.loadAddress);
        if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "kernel image could not be loaded into guest RAM", status);

        LOG_INFO(Log::Category::General, "machine: kernel %s loaded at 0x%llx (text_offset=0x%llx image_size=0x%llx flags=0x%llx file=%llu bytes)",
                 config.kernelPath, static_cast<unsigned long long>(gBoot.loadAddress),
                 static_cast<unsigned long long>(gBoot.header.textOffset), static_cast<unsigned long long>(gBoot.header.imageSize),
                 static_cast<unsigned long long>(gBoot.header.flags), static_cast<unsigned long long>(gBoot.imageBytes));

        if (gBoot.dtbAddress >= gBoot.loadAddress && gBoot.dtbAddress < gBoot.loadAddress + reserved)
        {
            return Fail(Machine::Stage::Image, "the chosen devicetree address lies inside the kernel image");
        }
    }

    Types::U64 dtbSourceBytes = 0;
    Types::U64 dtbCapacity = 0;
    char commandLineBuffer[Machine::COMMAND_LINE_MAX];
    VerifiedBoot::Measurement measurement = {};

    if (config.diskPath && config.kernelPath) VerifiedBoot::MeasureDisk(config.diskPath, measurement);

    VerifiedBoot::Configure(config.bootloaderUnlocked ? VerifiedBoot::LockState::Unlocked : VerifiedBoot::LockState::Locked, measurement);

    if (!VerifiedBoot::ComposeCommandLine(config.commandLine ? config.commandLine : Machine::DEFAULT_COMMAND_LINE, commandLineBuffer,
                                          Machine::COMMAND_LINE_MAX))
    {
        return Fail(Machine::Stage::Image, "the command line has no room for the verified boot arguments");
    }

    const char* commandLine = commandLineBuffer;

    if (config.adbTransport && !AppendCommandLine(commandLineBuffer, commandLine, Machine::ADB_COMMAND_LINE_EXTRA))
    {
        return Fail(Machine::Stage::Image, "the command line has no room for the adb transport arguments");
    }

    if (config.samsungRkp && !AppendCommandLine(commandLineBuffer, commandLine, Machine::SAMSUNG_BOOTLOADER_COMMAND_LINE_EXTRA))
    {
        return Fail(Machine::Stage::Image, "the command line has no room for the samsung bootloader arguments");
    }

    if (gWarmBoot && !AppendCommandLine(commandLineBuffer, commandLine, Machine::WARM_RESET_COMMAND_LINE_EXTRA))
    {
        return Fail(Machine::Stage::Image, "the command line has no room for the warm reset boot reason");
    }

    if (recovery)
    {
        if (commandLine != commandLineBuffer)
        {
            std::snprintf(commandLineBuffer, Machine::COMMAND_LINE_MAX, "%s", commandLine);
            commandLine = commandLineBuffer;
        }

        RemoveCommandLineToken(commandLineBuffer, Machine::NORMAL_BOOT_TOKEN);
        LOG_INFO(Log::Category::General, "machine: booting the recovery partition's boot image (%zu byte kernel, %zu byte ramdisk)",
                 recoveryKernel.size(), recoveryRamdisk.size());
    }

    if (config.dtbPath)
    {
        status = FileSize(config.dtbPath, dtbSourceBytes);
        if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "devicetree blob could not be read", status);

        if (dtbSourceBytes < Machine::FDT_HEADER_BYTES)
        {
            return Fail(Machine::Stage::Image, "devicetree blob is too short to hold a header");
        }

        if (dtbSourceBytes > 64ull * 1024ull * 1024ull)
        {
            return Fail(Machine::Stage::Image, "devicetree blob exceeds the 64 MiB limit");
        }

        dtbCapacity = dtbSourceBytes + std::strlen(commandLine) + Machine::FDT_GROWTH_SLACK;

        if (config.adbTransport) dtbCapacity = dtbCapacity + Machine::ADB_DEVICETREE_SLACK;
        if (config.samsungRkp && (gBoot.dtbAddress >= Rkp::PoolAddress() || dtbCapacity > Rkp::PoolAddress() - gBoot.dtbAddress))
            return Fail(Machine::Stage::Image, "devicetree overlaps the RKP protected pool");
    }

    if (config.initrdPath)
    {
        if (recovery) gBoot.initrdBytes = recoveryRamdisk.size();
        else status = FileSize(config.initrdPath, gBoot.initrdBytes);

        if (!Types::IsOk(status))
        {
            gBoot.initrdBytes = 0;

            return FailStatus(Machine::Stage::Image, "initrd image could not be read", status);
        }

        if (gBoot.initrdBytes == 0) return Fail(Machine::Stage::Image, "initrd image is empty");

        Types::U8 overlay[AdbPipe::RAMDISK_OVERLAY_MAX_BYTES];
        Types::U32 overlayBytes = 0;
        Types::U64 overlayStart = 0;
        const Types::U64 fileBytes = gBoot.initrdBytes;
        const Types::U64 bootconfigBytes = recovery ? 0 : BootconfigBlockBytes(config.initrdPath, fileBytes);

        if (config.adbTransport && !recovery)
        {
            overlayBytes = AdbPipe::BuildRamdiskOverlay(overlay, AdbPipe::RAMDISK_OVERLAY_MAX_BYTES);

            if (overlayBytes == 0) return Fail(Machine::Stage::Image, "the adb ramdisk overlay could not be generated");

            overlayStart = AlignUp(fileBytes - bootconfigBytes, 4);
            gBoot.initrdBytes = overlayStart + overlayBytes + bootconfigBytes;
        }

        const Types::U64 kernelBytes =
            config.kernelPath ? (gBoot.header.imageSize != 0 ? gBoot.header.imageSize : gBoot.imageBytes) : 0;
        const Types::U64 kernelEnd = config.kernelPath ? gBoot.loadAddress + kernelBytes : 0;
        const Types::U64 dtbStart = config.dtbPath ? gBoot.dtbAddress : 0;
        const Types::U64 dtbEnd = config.dtbPath ? gBoot.dtbAddress + dtbCapacity : 0;

        gBoot.initrdAddress = Machine::InitrdPlacementAddress(config.ramBase, kernelEnd, dtbEnd);

        if (!Machine::InitrdPlacementFits(config.ramBase, config.ramSize, gBoot.initrdAddress, gBoot.initrdBytes,
                                          config.kernelPath ? gBoot.loadAddress : 0, kernelBytes, dtbStart, dtbCapacity))
        {
            gBoot.initrdAddress = 0;
            gBoot.initrdBytes = 0;

            return Fail(Machine::Stage::Image, "the initrd does not fit in guest RAM clear of the kernel and the devicetree");
        }

        if (config.samsungRkp &&
            (gBoot.initrdAddress >= Rkp::PoolAddress() || gBoot.initrdBytes > Rkp::PoolAddress() - gBoot.initrdAddress))
            return Fail(Machine::Stage::Image, "initrd overlaps the RKP protected pool");

        status = recovery ? Memory::WriteBlock(gBoot.initrdAddress, recoveryRamdisk.data(), recoveryRamdisk.size())
                          : Memory::LoadImage(config.initrdPath, gBoot.initrdAddress);

        if (!Types::IsOk(status))
        {
            return FailStatus(Machine::Stage::Image, "initrd image could not be loaded into guest RAM", status);
        }

        Types::U8 bootconfig[Machine::BOOTCONFIG_MAX_BYTES];

        if (bootconfigBytes != 0)
        {
            status = Memory::ReadBlock(gBoot.initrdAddress + fileBytes - bootconfigBytes, bootconfig, bootconfigBytes);
            if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "the initrd bootconfig block could not be read", status);

            VerifiedBoot::FilterBootconfig(bootconfig, static_cast<Types::U32>(bootconfigBytes));
        }

        if (overlayBytes != 0)
        {
            status = Memory::WriteBlock(gBoot.initrdAddress + overlayStart, overlay, overlayBytes);

            if (!Types::IsOk(status))
            {
                return FailStatus(Machine::Stage::Image, "the adb ramdisk overlay could not be appended to the initrd", status);
            }

            LOG_INFO(Log::Category::General,
                     "machine: adb ramdisk overlay of %u bytes appended to the initramfs at offset %llu, debug instrument only",
                     overlayBytes, static_cast<unsigned long long>(overlayStart));
        }

        if (bootconfigBytes != 0)
        {
            status = Memory::WriteBlock(gBoot.initrdAddress + gBoot.initrdBytes - bootconfigBytes, bootconfig, bootconfigBytes);
            if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "the initrd bootconfig block could not be moved", status);

            LOG_INFO(Log::Category::General, "machine: initrd bootconfig block of %llu bytes kept at the end of the initrd",
                     static_cast<unsigned long long>(bootconfigBytes));
        }

        LOG_INFO(Log::Category::General, "machine: initrd %s loaded at 0x%llx (%llu bytes, end 0x%llx)", config.initrdPath,
                 static_cast<unsigned long long>(gBoot.initrdAddress), static_cast<unsigned long long>(gBoot.initrdBytes),
                 static_cast<unsigned long long>(gBoot.initrdAddress + gBoot.initrdBytes));
    }

    if (config.dtbPath)
    {
        const Types::U64 sourceBytes = dtbSourceBytes;
        const Types::U64 capacity = dtbCapacity;

        Types::U8* sourceBuffer = static_cast<Types::U8*>(std::malloc(sourceBytes));
        Types::U8* targetBuffer = static_cast<Types::U8*>(std::malloc(capacity));

        if (!sourceBuffer || !targetBuffer)
        {
            std::free(sourceBuffer);
            std::free(targetBuffer);

            return Fail(Machine::Stage::Image, "devicetree working buffers could not be allocated");
        }

        status = ReadHead(config.dtbPath, sourceBuffer, sourceBytes);

        if (Types::IsOk(status))
        {
            status = Machine::BuildDeviceTree(sourceBuffer, sourceBytes, commandLine, config.ramBase, config.ramSize,
                                              config.coreCount, targetBuffer, capacity, gBoot.dtbBytes, gBoot.initrdAddress,
                                              gBoot.initrdBytes != 0 ? gBoot.initrdAddress + gBoot.initrdBytes : 0,
                                              config.adbTransport, Rkp::PoolAddress(), Rkp::PoolSize());
        }

        if (!Types::IsOk(status))
        {
            std::free(sourceBuffer);
            std::free(targetBuffer);

            return FailStatus(Machine::Stage::Image, "devicetree blob is malformed or the command line could not be injected", status);
        }

        if (config.useHvf && !Hvf::PatchDeviceTree(targetBuffer, gBoot.dtbBytes))
        {
            std::free(sourceBuffer);
            std::free(targetBuffer);
            return Fail(Stage::Image, "native timer devicetree fixup failed");
        }
        status = Memory::WriteBlock(gBoot.dtbAddress, targetBuffer, gBoot.dtbBytes);

        std::free(sourceBuffer);
        std::free(targetBuffer);

        if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "devicetree blob could not be loaded into guest RAM", status);

        LOG_INFO(Log::Category::General, "machine: devicetree %s loaded at 0x%llx (%llu bytes) bootargs \"%s\"", config.dtbPath,
                 static_cast<unsigned long long>(gBoot.dtbAddress), static_cast<unsigned long long>(gBoot.dtbBytes), commandLine);
    }

    if (config.bootChain)
    {
        if (config.bootTz)
        {
            status = WorldSwitch::Initialise(config.coreCount);
            if (Types::IsOk(status)) status = GicBridge::Initialise();
            if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "the world-switch subsystems could not be initialised", status);

            if (config.useHvf)
            {
                WorldSwitch::SetMmuSync(SyncMmuContext);

                status = Pbl::BootTz(config.diskPath, WorldSwitch::SecureState(0));
                if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "the trustzone image could not be loaded from the disk", status);

                status = ColdBootSecure(WorldSwitch::SecureState(0), SECURE_COLD_BOOT_MAX_STEPS, SECURE_COLD_BOOT_SETTLE_STEPS);
                if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "the trustzone image could not complete its cold boot", status);

                status = Pbl::LoadHyp(config.diskPath);
                if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "the gunyah hypervisor image could not be loaded from the disk", status);

                gBoot.entryPoint = Pbl::HypEntry();
                CpuState::Reset(gCores[0], 0);
                gCores[0].pc = Pbl::HypEntry();
                WorldSwitch::SetWorld(0, WorldSwitch::World::NonSecure);
            }
            else
            {
                status = Pbl::BootTz(config.diskPath, gCores[0]);
                if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "the trustzone image could not be loaded from the disk", status);

                gBoot.entryPoint = Pbl::TzEntry();
                WorldSwitch::BindSecureCore(0, &gCores[0]);
                WorldSwitch::SetWorld(0, WorldSwitch::World::Secure);
            }
        }
        else
        {
            status = Pbl::Boot(config.diskPath, gCores[0]);
            if (!Types::IsOk(status)) return FailStatus(Machine::Stage::Image, "the boot rom stage could not load XBL_SC from the disk", status);

            gBoot.entryPoint = Pbl::XblEntry();
        }
    }

    gStage = Machine::Stage::Image;

    if (!config.bootChain) Machine::SetupBootRegisters(gCores[0], gBoot.entryPoint, gBoot.dtbAddress);

    for (Types::U32 index = 0; index < config.coreCount; ++index)
    {
        SyncMmuContext(gCores[index]);
    }

    gStage = Machine::Stage::Ready;
    gReady = true;

    if (gBoot.initrdBytes != 0)
    {
        LOG_INFO(Log::Category::General, "machine: initramfs spans 0x%llx-0x%llx in /chosen",
                 static_cast<unsigned long long>(gBoot.initrdAddress),
                 static_cast<unsigned long long>(gBoot.initrdAddress + gBoot.initrdBytes));
    }

    LOG_INFO(Log::Category::General, "machine: ready, %u cores, ram 0x%llx+0x%llx, debug ram 0x%llx+0x%llx, entry 0x%llx, dtb 0x%llx",
             config.coreCount, static_cast<unsigned long long>(config.ramBase), static_cast<unsigned long long>(config.ramSize),
             static_cast<unsigned long long>(Machine::SEC_DEBUG_RAM_BASE),
             static_cast<unsigned long long>(Machine::SEC_DEBUG_RAM_SIZE), static_cast<unsigned long long>(gBoot.entryPoint),
             static_cast<unsigned long long>(gBoot.dtbAddress));

    return Types::Status::Ok;
}

void Machine::Shutdown()
{
    if (gStage == Machine::Stage::None)
    {
        Rkp::Reset();
        Kdp::Reset();
        BootChain::SetEnabled(false);
        gReady = false;
        return;
    }

    gReady = false;
    BootChain::SetEnabled(false);

    Machine::ClearSliceHook();
    Hvf::Shutdown();
    Rkp::Reset();
    Kdp::Reset();
    WorldSwitch::Shutdown();
    GicBridge::Shutdown();
    Devices::Shutdown();
    Snapshot::Shutdown();

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        gPowered[index].store(false, std::memory_order_release);
        CpuState::Reset(gCores[index], index);
    }

    Psci::Shutdown();
    Interpreter::Shutdown();
    Timer::Shutdown();
    Gic::Shutdown();
    Mmu::Shutdown();
    Exception::Shutdown();
    SysReg::Shutdown();
    Irq::Shutdown();
    Mmio::Shutdown();
    if (!gWarmBoot) Memory::Shutdown();
    Clock::Shutdown();
    Log::Flush();
    if (!gWarmBoot) Log::Shutdown();

    ResetDiagnostics();

    gBoot = {};
    gStage = Machine::Stage::None;
}

Types::Status Machine::WarmReset()
{
    if (!gReady || gConfig.bootChain) return Types::Status::Unsupported;

    std::vector<Types::U8> retained;
    const Types::U32 periphs[] = { Machine::PMIC_PON_PBS_PERIPH, Machine::PMIC_PON_HLOS_PERIPH };

    for (Types::U32 periph : periphs)
    {
        for (Types::U32 reg = 0; reg < Spmi::PERIPH_SIZE; ++reg) retained.push_back(Spmi::PeripheralRegister(Machine::PMIC_RETAINED_SID, periph, reg));
    }

    for (Types::U32 periph = Machine::PMIC_SDAM_FIRST_PERIPH; periph <= Machine::PMIC_SDAM_LAST_PERIPH; ++periph)
    {
        for (Types::U32 reg = 0; reg < Spmi::PERIPH_SIZE; ++reg) retained.push_back(Spmi::PeripheralRegister(Machine::PMIC_RETAINED_SID, periph, reg));
    }

    std::vector<Types::U32> imem(Machine::IMEM_RETAINED_BYTES / 4u);

    for (Types::U64 index = 0; index < imem.size(); ++index)
    {
        Types::Status read = Types::Status::Ok;
        imem[index] = static_cast<Types::U32>(Mmio::Read(Machine::IMEM_RETAINED_BASE + index * 4u, Types::AccessSize::Word, read));
    }

    const Types::U32 restartCell = (Spmi::PeripheralRegister(Machine::PMIC_RETAINED_SID, Machine::PMIC_RESTART_SDAM_PERIPH,
                                                             Machine::PMIC_RESTART_SDAM_OFFSET) >> Machine::PMIC_RESTART_SHIFT) &
                                   Machine::PMIC_RESTART_MASK;

    const Machine::SliceHook hook = gSliceHook;
    void* const context = gSliceContext;
    const Machine::Config config = gConfig;

    LOG_INFO(Log::Category::General,
             "machine: warm reset %u, restart reason pmic 0x%02x imem 0x%08x upload cause 0x%08x; the debug RAM bank, IMEM and the PMIC PON and SDAM registers are kept",
             gWarmResets + 1, restartCell, imem[Machine::IMEM_RESTART_REASON_OFFSET / 4u], imem[Machine::IMEM_UPLOAD_CAUSE_OFFSET / 4u]);

    const Types::U32 imemReason = imem[Machine::IMEM_RESTART_REASON_OFFSET / 4u];
    Machine::BootMode mode = Machine::BootMode::Normal;
    if (imemReason == Machine::IMEM_RESTART_RECOVERY) mode = Machine::BootMode::Recovery;
    if (imemReason == Machine::IMEM_RESTART_BOOTLOADER) mode = Machine::BootMode::Bootloader;

    if (mode == Machine::BootMode::Bootloader)
    {
        LOG_ERROR(Log::Category::General, "machine: the guest rebooted into fastboot mode, which is not emulated; the machine stops here");
        return Types::Status::Unsupported;
    }

    ResetGate::Close();
    gWarmBoot = true;
    gBootMode = mode;
    const Types::Status status = Machine::Initialise(config);
    gWarmBoot = false;
    gBootMode = Machine::BootMode::Normal;

    if (!Types::IsOk(status))
    {
        ResetGate::Open();
        return status;
    }

    Types::U64 cursor = 0;

    for (Types::U32 periph : periphs)
    {
        for (Types::U32 reg = 0; reg < Spmi::PERIPH_SIZE; ++reg)
            Spmi::SetPeripheralRegister(Machine::PMIC_RETAINED_SID, periph, reg, retained[cursor++]);
    }

    for (Types::U32 periph = Machine::PMIC_SDAM_FIRST_PERIPH; periph <= Machine::PMIC_SDAM_LAST_PERIPH; ++periph)
    {
        for (Types::U32 reg = 0; reg < Spmi::PERIPH_SIZE; ++reg)
            Spmi::SetPeripheralRegister(Machine::PMIC_RETAINED_SID, periph, reg, retained[cursor++]);
    }

    for (Types::U64 index = 0; index < imem.size(); ++index)
    {
        Types::Status written = Types::Status::Ok;
        Mmio::Write(Machine::IMEM_RETAINED_BASE + index * 4u, imem[index], Types::AccessSize::Word, written);
    }

    if (hook) Machine::SetSliceHook(hook, context);

    ++gWarmResets;
    ResetGate::Open();

    return Types::Status::Ok;
}

Types::U32 Machine::WarmResetCount()
{
    return gWarmResets;
}

bool Machine::WarmResetInProgress()
{
    return gWarmBoot;
}

bool Machine::IsReady()
{
    return gReady;
}

Machine::Stage Machine::CurrentStage()
{
    return gStage;
}

Machine::Stage Machine::FailedStage()
{
    return gFailedStage;
}

const char* Machine::FailureReason()
{
    return gFailureReason;
}

const Machine::Config& Machine::ActiveConfig()
{
    return gConfig;
}

const Machine::BootInfo& Machine::Boot()
{
    return gBoot;
}

Types::U32 Machine::CoreCount()
{
    return gConfig.coreCount;
}

bool Machine::CorePowered(Types::U32 coreIndex)
{
    if (coreIndex >= Types::NUM_CORES) return false;

    return gPowered[coreIndex].load(std::memory_order_acquire);
}

CpuState::Core& Machine::CoreAt(Types::U32 coreIndex)
{
    if (coreIndex >= Types::NUM_CORES) return gCores[0];

    return gCores[coreIndex];
}

Types::Status Machine::PowerOnCore(Types::U32 coreIndex, Types::U64 entryPoint, Types::U64 contextId)
{
    if (coreIndex >= Types::NUM_CORES || coreIndex >= gConfig.coreCount) return Types::Status::InvalidArgument;

    if (gPowered[coreIndex].load(std::memory_order_acquire)) return Types::Status::Unsupported;

    CpuState::Core& core = gCores[coreIndex];

    CpuState::Reset(core, coreIndex);

    core.pc = entryPoint;
    core.x[0] = contextId;

    gRunState[coreIndex] = {};
    gFurthestPc[coreIndex] = entryPoint;
    gMirror[coreIndex] = {};

    Clock::ParkCore(coreIndex);

    gPowered[coreIndex].store(true, std::memory_order_release);

    SyncMmuContext(core);

    LOG_INFO(Log::Category::Cpu, "machine: core %u started at 0x%016llx context 0x%016llx", coreIndex,
             static_cast<unsigned long long>(entryPoint), static_cast<unsigned long long>(contextId));

    return Types::Status::Ok;
}

Types::Status Machine::PowerOffCore(Types::U32 coreIndex)
{
    if (coreIndex >= Types::NUM_CORES) return Types::Status::InvalidArgument;

    gPowered[coreIndex].store(false, std::memory_order_release);
    gRunState[coreIndex].halted = false;
    gRunState[coreIndex].haltedOnEvent = false;
    gRunState[coreIndex].barrenIdles = 0;

    Clock::ParkCore(coreIndex);

    return Types::Status::Ok;
}

Types::U64 Machine::FurthestPc(Types::U32 coreIndex)
{
    if (coreIndex >= Types::NUM_CORES) return 0;

    return gFurthestPc[coreIndex];
}

const char* Machine::ExitReasonName(Types::U32 exitReason)
{
    if (exitReason == Types::EXIT_NONE) return "none";
    if ((exitReason & Types::EXIT_FAULT) != 0) return "fault";
    if ((exitReason & Types::EXIT_SMC) != 0) return "smc";
    if ((exitReason & Types::EXIT_HALT) != 0) return "halt";
    if ((exitReason & Types::EXIT_WFI) != 0) return "wfi";
    if ((exitReason & Types::EXIT_WORLD) != 0) return "world";
    if ((exitReason & Types::EXIT_ERET) != 0) return "eret";
    if ((exitReason & Types::EXIT_INTERRUPT) != 0) return "interrupt";

    return "unknown";
}

void Machine::SetTracing(bool traceInstructions, bool traceRing)
{
    gTraceInstructions = traceInstructions;
    gTraceRing = traceRing;
}

bool Machine::SurveyingCpuGaps()
{
    return gConfig.surveyCpuGaps;
}

Types::U32 Machine::CpuGapCount()
{
    return gCpuGapCount;
}

const Machine::CpuGap& Machine::CpuGapAt(Types::U32 index)
{
    static const Machine::CpuGap EMPTY = {};

    if (index >= gCpuGapCount) return EMPTY;

    return gCpuGaps[index];
}

Types::U64 Machine::CpuGapEvents()
{
    return gCpuGapEvents;
}

Types::U64 Machine::CpuGapsDropped()
{
    return gCpuGapsDropped;
}

const char* Machine::CpuGapMnemonic(Types::U32 encoding)
{
    return MnemonicOf(encoding);
}

void Machine::ResetCpuGaps()
{
    for (Types::U32 index = 0; index < Machine::CPU_GAP_CAPACITY; ++index)
    {
        gCpuGaps[index] = {};
    }

    gCpuGapCount = 0;
    gCpuGapEvents = 0;
    gCpuGapsDropped = 0;
}

void Machine::DumpTrace()
{
    if (gRingCount == 0)
    {
        LOG_ERROR(Log::Category::Cpu, "trace ring empty");
        return;
    }

    Types::U32 index = (gRingNext + Machine::TRACE_RING_DEPTH - gRingCount) % Machine::TRACE_RING_DEPTH;

    for (Types::U32 taken = 0; taken < gRingCount; ++taken)
    {
        const TraceEntry& entry = gRing[index];

        LOG_ERROR(Log::Category::Cpu, "  [%llu] el%u pc=0x%016llx raw=0x%08x %s", static_cast<unsigned long long>(entry.retired),
                  entry.exceptionLevel, static_cast<unsigned long long>(entry.pc), entry.raw, entry.name ? entry.name : "?");

        index = (index + 1) % Machine::TRACE_RING_DEPTH;
    }
}

void Machine::DumpCore(Types::U32 coreIndex)
{
    if (coreIndex >= Types::NUM_CORES) return;

    CpuState::Core& core = gCores[coreIndex];
    const Types::U8 level = core.currentEl < 4 ? core.currentEl : 0;

    LOG_ERROR(Log::Category::Cpu, "core %u state: pc=0x%016llx el%u sp=0x%016llx daif=0x%02x nzcv=0x%x retired=%llu", coreIndex,
              static_cast<unsigned long long>(core.pc), core.currentEl, static_cast<unsigned long long>(CpuState::ReadCurrentSp(core)),
              core.daif, CpuState::PackNzcv(core), static_cast<unsigned long long>(core.instructionsRetired));

    LOG_ERROR(Log::Category::Cpu, "  esr=0x%016llx elr=0x%016llx far=0x%016llx vbar=0x%016llx spsr=0x%016llx",
              static_cast<unsigned long long>(core.esr[level]), static_cast<unsigned long long>(core.elr[level]),
              static_cast<unsigned long long>(core.far[level]), static_cast<unsigned long long>(core.vbar[level]),
              static_cast<unsigned long long>(core.spsr[level]));

    for (Types::U32 index = 0; index < 31; index += 4)
    {
        LOG_ERROR(Log::Category::Cpu, "  x%-2u=0x%016llx x%-2u=0x%016llx x%-2u=0x%016llx x%-2u=0x%016llx", index,
                  static_cast<unsigned long long>(core.x[index]), index + 1,
                  static_cast<unsigned long long>(index + 1 < 31 ? core.x[index + 1] : 0), index + 2,
                  static_cast<unsigned long long>(index + 2 < 31 ? core.x[index + 2] : 0), index + 3,
                  static_cast<unsigned long long>(index + 3 < 31 ? core.x[index + 3] : 0));
    }

    const Mmu::FaultInfo& fault = Mmu::LastFault(coreIndex);

    LOG_ERROR(Log::Category::Cpu, "  last mmu fault: address=0x%016llx fsc=0x%02x level=%u",
              static_cast<unsigned long long>(fault.address), fault.faultStatusCode, fault.level);

    Machine::DumpTrace();
}

static Machine::RunResult ExecuteCore(Types::U32 coreIndex, Types::U64 maxInstructions, bool yieldOnHalt)
{
    Machine::RunResult result = {};

    result.status = Types::Status::Ok;
    result.exitReason = Types::EXIT_NONE;
    result.stopReason = "instruction budget exhausted";
    result.stoppedCore = coreIndex;

    if (!gReady)
    {
        result.status = Types::Status::NotFound;
        result.stopReason = "machine is not initialised";
        return result;
    }

    if (coreIndex >= gConfig.coreCount)
    {
        result.status = Types::Status::InvalidArgument;
        result.stopReason = "core index out of range";
        return result;
    }

    if (!gPowered[coreIndex].load(std::memory_order_acquire))
    {
        result.status = Types::Status::Ok;
        result.exitReason = Types::EXIT_HALT;
        result.stopReason = "core is powered off";
        return result;
    }

    CpuState::Core& core = gCores[coreIndex];
    CoreRunState& runState = gRunState[coreIndex];
    const Types::U64 startRetired = core.instructionsRetired;
    const Types::U64 startSkipped = Clock::SkippedNanos();
    const Types::U32 slice = gConfig.instructionsPerSlice != 0 ? gConfig.instructionsPerSlice : Machine::DEFAULT_SLICE;

    Types::U64 steps = 0;
    Types::U64 previousPc = ~Types::U64(0);
    Types::U32 sameCount = 0;
    Types::U64 exceptions = 0;
    Types::U64 exceptionRun = runState.exceptionRun;
    Types::U64 retiredAtLastException = runState.retiredAtLastException;
    Types::U64 idleEvents = 0;
    Types::U64 barrenIdles = runState.barrenIdles;
    bool running = true;

    runState.halted = false;
    runState.haltedOnEvent = false;

    bool tracing = gTraceInstructions || gTraceRing;
    Types::U64 furthestPc = gFurthestPc[coreIndex];

    core.exitRequest = Types::EXIT_NONE;

    Types::U64 syncedSequence = ~Types::U64(0);

    while (running)
    {
        if (gSliceHook != nullptr && !gSliceHook(gSliceContext, coreIndex))
        {
            result.exitReason = Types::EXIT_NONE;
            result.stopReason = "a slice hook requested a stop";
            result.hookStopped = true;
            break;
        }

        Timer::Update();

        const Types::U64 updateNanos = Clock::GuestNanos();
        const Types::U64 nextDeadline = Timer::NextFutureDeadlineNanos();
        const bool deadlineAhead = nextDeadline != Timer::NO_DEADLINE && nextDeadline > updateNanos;
        const Types::U64 deadline = deadlineAhead ? nextDeadline : Timer::NO_DEADLINE;
        const Types::U64 sliceSequence = Interpreter::SystemSequence();
        Types::U64 sequenceSeen = sliceSequence;

        for (Types::U32 inSlice = 0; inSlice < slice;)
        {
            if (maxInstructions != 0 && steps >= maxInstructions)
            {
                running = false;
                break;
            }

            const Types::U64 pc = core.pc;

            if (pc > furthestPc) furthestPc = pc;

            const bool breakRegisterMatches = gConfig.breakRegister < 0 ||
                (gConfig.breakRegister <= 30 && core.x[gConfig.breakRegister] == gConfig.breakRegisterValue);

            if (gConfig.breakPc != 0 && pc == gConfig.breakPc && breakRegisterMatches && ++gBreakArrivals >= gConfig.breakHit)
            {
                result.exitReason = Types::EXIT_HALT;
                result.stopReason = "breakpoint";
                running = false;
                break;
            }

            if (gConfig.traceFromPc != 0 && pc == gConfig.traceFromPc && !gTraceInstructions)
            {
                LOG_INFO(Log::Category::Machine, "machine: instruction trace starts at 0x%llx", static_cast<unsigned long long>(pc));
                gTraceInstructions = true;
                tracing = true;
            }

            if (tracing) RecordInstruction(core, pc);

            if (syncedSequence != sequenceSeen)
            {
                SyncMmuContext(core);
                syncedSequence = sequenceSeen;
            }

            Types::Status status = Interpreter::Step(core);

            sequenceSeen = Interpreter::SystemSequence();

            steps = steps + 1;
            inSlice = inSlice + 1;
            result.lastPc = pc;

            bool refusalSurveyed = false;

            if (status == Types::Status::Unsupported && gConfig.surveyCpuGaps)
            {
                Types::U32 refused = 0;

                if (FetchWord(core, pc, refused))
                {
                    RecordCpuGap(core, pc, refused, core.currentEl, true);
                    Exception::RaiseUndefined(core);

                    status = Types::Status::Ok;
                    refusalSurveyed = true;
                }
            }

            if (!Types::IsOk(status))
            {
                result.status = status;
                result.exitReason = Types::EXIT_FAULT;
                result.stopReason = "interpreter refused the instruction";
                running = false;
                break;
            }

            if (core.exitRequest != Types::EXIT_NONE)
            {
                const char* reason = "external exit request";
                Types::U32 classified = ClassifyExit(core.exitRequest, reason);

                core.exitRequest = Types::EXIT_NONE;

                if (classified == Types::EXIT_SMC)
                {
                    ServiceSecureMonitorCall(core);
                    syncedSequence = ~Types::U64(0);

                    if (core.exitRequest != Types::EXIT_NONE)
                    {
                        classified = ClassifyExit(core.exitRequest, reason);
                        core.exitRequest = Types::EXIT_NONE;
                    }
                }

                if (classified == Types::EXIT_WFI && yieldOnHalt)
                {
                    Types::U32 waitEncoding = 0;
                    const bool waitsForEvent = FetchWord(core, result.lastPc, waitEncoding) && IsWaitForEventEncoding(waitEncoding);

                    idleEvents = idleEvents + 1;
                    runState.halted = true;
                    runState.haltedOnEvent = waitsForEvent;

                    if (!waitsForEvent)
                    {
                        const bool progressed = Exception::HasPendingInterrupt(core);

                        barrenIdles = progressed ? 0 : barrenIdles + 1;
                    }

                    result.halted = true;
                    result.exitReason = Types::EXIT_NONE;
                    result.stopReason = waitsForEvent ? "core is waiting for an event" : "core is waiting for an interrupt";
                    running = false;
                    break;
                }

                if (classified == Types::EXIT_WFI && IdleMakesProgress(core, barrenIdles))
                {
                    idleEvents = idleEvents + 1;
                    break;
                }

                if (classified == Types::EXIT_WFI && barrenIdles >= IDLE_BARREN_LIMIT)
                {
                    reason = "WFI with a wake-up source that never fires";
                }

                const bool resumable = (classified & RESUMABLE_EXITS) != 0;

                if (!resumable)
                {
                    result.exitReason = classified;
                    result.stopReason = reason;
                    running = false;
                    break;
                }
            }

            const bool exceptionTaken = TookException(core, pc);

            if (exceptionTaken && gConfig.surveyCpuGaps && !refusalSurveyed) SurveyUndecodable(core, pc);

            if (exceptionTaken)
            {
                exceptions = exceptions + 1;

                if (core.instructionsRetired - retiredAtLastException > EXCEPTION_STORM_WINDOW) exceptionRun = 0;

                exceptionRun = exceptionRun + 1;
                retiredAtLastException = core.instructionsRetired;

                runState.exceptionsLogged = runState.exceptionsLogged + 1;

                if (runState.exceptionsLogged <= EXCEPTION_LOG_LIMIT)
                {
                    const Types::U8 level = core.currentEl < 4 ? core.currentEl : 0;

                    LOG_DEBUG(Log::Category::Cpu, "machine: core %u took exception %llu to 0x%016llx esr=0x%016llx elr=0x%016llx far=0x%016llx",
                              coreIndex, static_cast<unsigned long long>(runState.exceptionsLogged), static_cast<unsigned long long>(core.pc),
                              static_cast<unsigned long long>(core.esr[level]), static_cast<unsigned long long>(core.elr[level]),
                              static_cast<unsigned long long>(core.far[level]));
                }

                if (gConfig.exceptionLimit != 0 && exceptionRun >= gConfig.exceptionLimit)
                {
                    result.exitReason = Types::EXIT_FAULT;
                    result.stopReason = "exception storm: the guest is in a fault loop";
                    running = false;
                    break;
                }
            }

            if (core.pc == previousPc)
            {
                sameCount = sameCount + 1;

                if (gConfig.stallLimit != 0 && sameCount >= gConfig.stallLimit)
                {
                    Types::U32 stalledWord = 0;
                    Types::U32 startedWord = 0;

                    FetchWord(core, core.pc, stalledWord);
                    FetchWord(core, pc, startedWord);

                    LOG_ERROR(Log::Category::Cpu,
                              "machine: core %u stalled at 0x%016llx raw=0x%08x %s, started 0x%016llx raw=0x%08x %s, "
                              "exception=%u el%u daif=0x%02x",
                              coreIndex, static_cast<unsigned long long>(core.pc), stalledWord, MnemonicOf(stalledWord),
                              static_cast<unsigned long long>(pc), startedWord, MnemonicOf(startedWord), exceptionTaken ? 1u : 0u,
                              core.currentEl, static_cast<unsigned>(core.daif));

                    result.exitReason = exceptionTaken ? Types::EXIT_FAULT : Types::EXIT_HALT;
                    result.stopReason = exceptionTaken ? "fault loop: the same pc keeps faulting" : "branch-to-self stall";
                    running = false;
                    break;
                }
            }
            else
            {
                sameCount = 0;
                previousPc = core.pc;
            }

            if (sequenceSeen != sliceSequence) break;

            if (deadline != Timer::NO_DEADLINE && Clock::GuestNanos() >= deadline) break;
        }
    }

    gFurthestPc[coreIndex] = furthestPc;

    runState.exceptionRun = exceptionRun;
    runState.retiredAtLastException = retiredAtLastException;
    runState.barrenIdles = barrenIdles;

    Timer::Update();

    result.coreSlices = 1;
    result.instructionsRetired = core.instructionsRetired - startRetired;
    result.stepsExecuted = steps;
    result.guestNanos = Clock::GuestNanos();
    result.furthestPc = gFurthestPc[coreIndex];
    result.exceptionsTaken = exceptions;
    result.idleEvents = idleEvents;
    result.idleNanos = Clock::SkippedNanos() - startSkipped;

    Types::U32 word = 0;
    if (FetchWord(core, result.lastPc, word)) result.lastEncoding = word;

    const bool unexpected = result.exitReason == Types::EXIT_FAULT || result.exitReason == Types::EXIT_HALT ||
                            result.exitReason == Types::EXIT_WFI;

    if (unexpected)
    {
        LOG_ERROR(Log::Category::Cpu, "machine: core %u stopped at 0x%016llx raw=0x%08x %s (%s)", coreIndex,
                  static_cast<unsigned long long>(result.lastPc), result.lastEncoding, MnemonicOf(result.lastEncoding),
                  result.stopReason);

        if (gConfig.dumpOnStop) Machine::DumpCore(coreIndex);
        if (result.stopReason && std::strcmp(result.stopReason, "breakpoint") == 0) DumpBreakMemory(core);
    }

    return result;
}

Machine::RunResult Machine::RunCore(Types::U32 coreIndex, Types::U64 maxInstructions)
{
    return ExecuteCore(coreIndex, maxInstructions, false);
}

bool Machine::CoreHalted(Types::U32 coreIndex)
{
    if (coreIndex >= Types::NUM_CORES) return false;

    return gRunState[coreIndex].halted;
}

Types::U32 Machine::PoweredCoreCount()
{
    Types::U32 count = 0;

    for (Types::U32 index = 0; index < gConfig.coreCount && index < Types::NUM_CORES; ++index)
    {
        if (gPowered[index].load(std::memory_order_acquire)) count = count + 1;
    }

    return count;
}

static bool CoreIsWakeable(Types::U32 coreIndex, Types::U32 ranMask)
{
    const CoreRunState& runState = gRunState[coreIndex];

    if (!runState.halted) return true;

    if (Exception::HasPendingInterrupt(gCores[coreIndex])) return true;

    if ((Gic::IrqAsserted(coreIndex) || Gic::FiqAsserted(coreIndex)) && runState.barrenIdles < IDLE_BARREN_LIMIT) return true;

    if (runState.haltedOnEvent && (ranMask & ~(Types::U32(1) << coreIndex)) != 0) return true;

    return false;
}

static void AccumulateSlice(Machine::RunResult& total, const Machine::RunResult& slice)
{
    total.instructionsRetired = total.instructionsRetired + slice.instructionsRetired;
    total.stepsExecuted = total.stepsExecuted + slice.stepsExecuted;
    total.exceptionsTaken = total.exceptionsTaken + slice.exceptionsTaken;
    total.idleEvents = total.idleEvents + slice.idleEvents;
    total.coreSlices = total.coreSlices + slice.coreSlices;
    total.lastPc = slice.lastPc;
    total.lastEncoding = slice.lastEncoding;
}

static bool SystemIdle(Machine::RunResult& result, Types::U64& barrenRounds)
{
    Timer::Update();

    const Types::U64 deadline = Timer::NextFutureDeadlineNanos();
    const Types::U64 now = Clock::GuestNanos();

    if (deadline == Timer::NO_DEADLINE)
    {
        result.exitReason = Types::EXIT_HALT;
        result.stopReason = "every core is halted and no timer deadline can wake one";
        return false;
    }

    Types::U64 skipped = 0;

    if (deadline > now)
    {
        const Types::U64 reach = deadline - now > Clock::MAX_SKIP_NANOS ? now + Clock::MAX_SKIP_NANOS : deadline;

        skipped = Clock::SkipTo(reach);
    }

    ReportIdle(gCores[0], skipped != 0 ? "skipped" : "stale", deadline, now);

    Timer::Update();

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        Clock::ParkCore(index);
    }

    result.idleEvents = result.idleEvents + 1;
    barrenRounds = skipped != 0 ? 0 : barrenRounds + 1;

    if (barrenRounds < IDLE_BARREN_LIMIT) return true;

    result.exitReason = Types::EXIT_HALT;
    result.stopReason = "every core is halted and the wake-up deadline never arrives";

    return false;
}

Machine::RunResult Machine::RunSystem(Types::U64 maxInstructions)
{
    if (gConfig.useHvf)
    {
        Psci::ClearResetRequest();

        while (true)
        {
            const Machine::RunResult hvfResult = Hvf::Run(maxInstructions, gSliceHook, gSliceContext);

            if (!Psci::ResetRequested() || hvfResult.hookStopped || !Types::IsOk(hvfResult.status)) return hvfResult;

            Psci::ClearResetRequest();

            const Types::Status reset = Machine::WarmReset();

            if (!Types::IsOk(reset))
            {
                Machine::RunResult failed = hvfResult;
                failed.status = reset;
                failed.stopReason = reset == Types::Status::Unsupported ? "the guest rebooted into fastboot mode, which is not emulated"
                                                                        : "the warm reset could not bring the machine back up";
                return failed;
            }
        }
    }

    Machine::RunResult result = {};

    result.status = Types::Status::Ok;
    result.exitReason = Types::EXIT_NONE;
    result.stopReason = "instruction budget exhausted";

    if (!gReady)
    {
        result.status = Types::Status::NotFound;
        result.stopReason = "machine is not initialised";
        return result;
    }

    const Types::U64 startSkipped = Clock::SkippedNanos();
    const Types::U32 slice = gConfig.instructionsPerSlice != 0 ? gConfig.instructionsPerSlice : Machine::DEFAULT_SLICE;
    const Types::U32 coreCount = gConfig.coreCount <= Types::NUM_CORES ? gConfig.coreCount : Types::NUM_CORES;

    Types::U64 executed = 0;
    Types::U64 barrenRounds = 0;
    Types::U32 ranMask = 0;
    bool running = true;

    while (running)
    {
        const Types::U32 previousRanMask = ranMask;
        bool allHalted = true;

        ranMask = 0;
        result.schedulerRounds = result.schedulerRounds + 1;

        for (Types::U32 index = 0; index < coreCount; ++index)
        {
            if (!gPowered[index].load(std::memory_order_acquire))
            {
                Clock::ParkCore(index);
                continue;
            }

            if (!CoreIsWakeable(index, previousRanMask))
            {
                Clock::ParkCore(index);
                continue;
            }

            Types::U64 budget = slice;

            if (maxInstructions != 0)
            {
                if (executed >= maxInstructions)
                {
                    running = false;
                    break;
                }

                const Types::U64 remaining = maxInstructions - executed;

                if (remaining < budget) budget = remaining;
            }

            Clock::SelectCore(index);

            const Machine::RunResult sliceResult = ExecuteCore(index, budget, true);

            AccumulateSlice(result, sliceResult);

            executed = executed + sliceResult.instructionsRetired;

            const bool madeProgress = sliceResult.halted ? sliceResult.instructionsRetired > 1 : sliceResult.instructionsRetired != 0;

            if (madeProgress) ranMask = ranMask | (Types::U32(1) << index);

            if (!gRunState[index].halted) allHalted = false;

            if (sliceResult.hookStopped)
            {
                result.hookStopped = true;
                result.stopReason = sliceResult.stopReason;
                result.stoppedCore = index;
                running = false;
                break;
            }

            if (!Types::IsOk(sliceResult.status))
            {
                result.status = sliceResult.status;
                result.exitReason = sliceResult.exitReason;
                result.stopReason = sliceResult.stopReason;
                result.stoppedCore = index;
                running = false;
                break;
            }

            if (sliceResult.exitReason == Types::EXIT_NONE) continue;

            if (sliceResult.exitReason == Types::EXIT_HALT && !gPowered[index].load(std::memory_order_acquire))
            {
                LOG_INFO(Log::Category::Cpu, "machine: core %u powered off at 0x%016llx", index,
                         static_cast<unsigned long long>(sliceResult.lastPc));
                continue;
            }

            result.exitReason = sliceResult.exitReason;
            result.stopReason = sliceResult.stopReason;
            result.stoppedCore = index;
            running = false;
            break;
        }

        if (!running) break;

        if (ranMask != 0)
        {
            barrenRounds = 0;
            continue;
        }

        if (Machine::PoweredCoreCount() == 0)
        {
            result.exitReason = Types::EXIT_HALT;
            result.stopReason = "every core is powered off";
            break;
        }

        if (!allHalted)
        {
            barrenRounds = barrenRounds + 1;

            if (barrenRounds < IDLE_BARREN_LIMIT) continue;

            result.exitReason = Types::EXIT_HALT;
            result.stopReason = "no powered core makes progress";
            break;
        }

        if (!SystemIdle(result, barrenRounds)) break;
    }

    result.guestNanos = Clock::GuestNanos();
    result.idleNanos = Clock::SkippedNanos() - startSkipped;
    result.furthestPc = gFurthestPc[result.stoppedCore < Types::NUM_CORES ? result.stoppedCore : 0];
    result.poweredCores = Machine::PoweredCoreCount();

    if (gConfig.dumpOnStop && result.exitReason == Types::EXIT_NONE && result.stoppedCore < Types::NUM_CORES) Machine::DumpCore(result.stoppedCore);

    return result;
}
