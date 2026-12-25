#include "GpuExec.hpp"

#include "Clock.hpp"
#include "GpuBlit.hpp"
#include "GpuDraw.hpp"
#include "GpuMetal.hpp"
#include "GpuResolve.hpp"
#include "Log.hpp"

#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

static constexpr Types::U32 MAX_IB_CHAINS = 1024u;
static constexpr Types::U32 MAX_SUBMISSION_PACKETS = 1u << 22;

struct Walker
{
    GpuExec::Context* context;
    const GpuMemory::Space* space;
    GpuExec::Result* result;
    Types::U32 marker;
    Types::U32 mask;
    Types::U32 threadMask;
    Types::U32 submission;
    Types::U32 ordinal;
    Types::U32 predicate;
    Types::U32 predicateKnown;
    Types::U32 pass;
    Types::U32 bin;
    Types::U32 bins;
    Types::U32 binOrdinal;
};

static constexpr Types::U32 STATE_TYPE_CONSTANTS = 1u;
static constexpr Types::U32 STATE_TYPE_UBO = 2u;
static constexpr Types::U32 OP_NOP = 0x10u;
static constexpr Types::U32 OP_THREAD_CONTROL = 0x17u;
static constexpr Types::U32 OP_DRAW_INDX = 0x22u;
static constexpr Types::U32 OP_DRAW_AUTO = 0x24u;
static constexpr Types::U32 OP_DRAW_INDIRECT = 0x28u;
static constexpr Types::U32 OP_DRAW_INDX_INDIRECT = 0x29u;
static constexpr Types::U32 OP_DRAW_INDIRECT_MULTI = 0x2Au;
static constexpr Types::U32 OP_BLIT = 0x2Cu;
static constexpr Types::U32 OP_LOAD_STATE6_GEOM = 0x32u;
static constexpr Types::U32 OP_EXEC_CS = 0x33u;
static constexpr Types::U32 OP_LOAD_STATE6_FRAG = 0x34u;
static constexpr Types::U32 OP_LOAD_STATE6 = 0x36u;
static constexpr Types::U32 OP_INDIRECT_BUFFER_PFD = 0x37u;
static constexpr Types::U32 OP_DRAW_INDX_OFFSET = 0x38u;
static constexpr Types::U32 OP_INDIRECT_BUFFER = 0x3Fu;
static constexpr Types::U32 OP_EXEC_CS_INDIRECT = 0x41u;
static constexpr Types::U32 OP_SET_DRAW_STATE = 0x43u;
static constexpr Types::U32 OP_EVENT_WRITE7 = 0x46u;
static constexpr Types::U32 OP_START_BIN = 0x50u;
static constexpr Types::U32 OP_END_BIN = 0x51u;
static constexpr Types::U32 OP_SET_AMBLE = 0x55u;
static constexpr Types::U32 OP_INDIRECT_BUFFER_CHAIN = 0x57u;
static constexpr Types::U32 OP_CONTEXT_REG_BUNCH = 0x5Cu;
static constexpr Types::U32 OP_NON_CONTEXT_REG_BUNCH = 0x5Du;
static constexpr Types::U32 OP_SET_MARKER = 0x65u;
static constexpr Types::U32 OP_FIXED_STRIDE_DRAW_TABLE = 0x7Fu;

static constexpr Types::U32 INDIRECT_OP_NORMAL = 0x2u;
static constexpr Types::U32 INDIRECT_OP_INDEXED = 0x4u;
static constexpr Types::U32 INDIRECT_OP_INDIRECT_COUNT = 0x6u;
static constexpr Types::U32 INDIRECT_OP_INDIRECT_COUNT_INDEXED = 0x7u;

static constexpr Types::U32 KNOWN_NO_OPS[] = {
    OP_NOP, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x18u, 0x19u, 0x1Au, 0x1Bu, 0x1Cu, 0x1Du, 0x1Fu, 0x23u, 0x25u,
    0x26u, 0x27u, 0x2Du, 0x2Eu, 0x2Fu, 0x31u, 0x35u, 0x3Au, 0x3Bu, 0x40u, 0x48u, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x52u,
    0x53u, 0x54u, 0x56u, 0x5Eu, 0x5Fu, 0x62u, 0x63u, 0x64u, 0x66u, 0x6Bu, 0x6Cu,
};

static const char* const ISSUE_NAMES[GpuExec::ISSUE_COUNT] = {
    "unknown opcode", "unsupported draw", "more than one bin", "ib depth overflow", "unreadable buffer",
    "malformed packet", "unsupported load state", "unsupported event write", "unsupported condition",
    "unmodelled register read", "memory fault", "unsupported compute", "register out of range",
};

static std::mutex contextMutex;
static std::shared_ptr<GpuExec::Context> contexts[GpuExec::CONTEXT_SLOTS];
static std::unique_ptr<Types::U8[]> gmem;
static GpuExec::Handlers observer;
static bool pipelineEnabled = true;
static bool asyncCompletion;
static GpuExec::Result totals;
static Types::U32 issueLog[GpuExec::ISSUE_COUNT];

static Types::U64 Join(Types::U32 low, Types::U32 high)
{
    return static_cast<Types::U64>(low) | (static_cast<Types::U64>(high) << 32);
}

static void Report(Walker& walker, GpuExec::Issue issue, Types::U32 detail)
{
    const Types::U32 index = static_cast<Types::U32>(issue);

    ++walker.result->issues[index];

    if (issueLog[index] >= 8u) return;

    ++issueLog[index];

    LOG_WARN(Log::Category::Device, "gpu: submission %u: %s (0x%x) - not executed", walker.submission, ISSUE_NAMES[index],
             detail);
}

static bool Active(const Walker& walker)
{
    return (walker.threadMask & GpuExec::THREAD_BR) != 0u;
}

static void WriteRegister(Walker& walker, Types::U32 reg, Types::U32 value)
{
    if (reg >= GpuExec::REGISTER_COUNT)
    {
        Report(walker, GpuExec::Issue::RegisterOutOfRange, reg);

        return;
    }

    walker.context->regs[reg] = value;
}

static Types::U32 ReadRegister(Walker& walker, Types::U32 reg)
{
    if (reg >= GpuExec::CP_ALWAYS_ON_COUNTER_LO && reg <= GpuExec::CP_ALWAYS_ON_CONTEXT_HI)
    {
        const Types::U64 counter = Clock::CounterValue();

        return ((reg - GpuExec::CP_ALWAYS_ON_COUNTER_LO) & 1u) != 0u ? static_cast<Types::U32>(counter >> 32)
                                                                     : static_cast<Types::U32>(counter);
    }

    if (reg >= GpuExec::REGISTER_COUNT)
    {
        Report(walker, GpuExec::Issue::RegisterOutOfRange, reg);

        return 0u;
    }

    return walker.context->regs[reg];
}

static void RunBuffer(Walker& walker, Types::U64 iova, Types::U32 dwords, Types::U32 depth);
static bool RunWords(Walker& walker, const Types::U32* words, Types::U32 dwords, Types::U32 depth,
                     Types::U64* chainIova = nullptr, Types::U32* chainDwords = nullptr);

static void RunGroups(Walker& walker, Types::U32 depth)
{
    for (Types::U32 group = 0; group < GpuExec::GROUP_COUNT; ++group)
    {
        const GpuExec::DrawGroup entry = walker.context->groups[group];

        if ((entry.mask & walker.mask) == 0u || entry.dwords == 0u || entry.iova == 0ull) continue;

        RunBuffer(walker, entry.iova, entry.dwords, depth + 1u);
    }
}

static void SetDrawState(Walker& walker, const Types::U32* words, Types::U32 count)
{
    for (Types::U32 index = 0; index + 2u < count; index += 3u)
    {
        const Types::U32 control = words[index];
        const Types::U32 group = (control >> 24) & 0x3Fu;
        const Types::U32 flags = (control >> 16) & 0xFu;

        if ((flags & 0x4u) != 0u)
        {
            for (Types::U32 slot = 0; slot < GpuExec::GROUP_COUNT; ++slot) walker.context->groups[slot] = {};

            continue;
        }

        if ((flags & 0x2u) != 0u)
        {
            walker.context->groups[group] = {};

            continue;
        }

        GpuExec::DrawGroup& entry = walker.context->groups[group];
        entry.iova = Join(words[index + 1u], words[index + 2u]);
        entry.dwords = control & 0xFFFFu;
        entry.mask = (control >> 20) & 0x7u;
    }
}

static void SetMarker(Walker& walker, Types::U32 value)
{
    if ((value & 0x100u) != 0u) return;

    const Types::U32 mode = value & 0xFu;

    walker.marker = mode;

    if (mode == GpuExec::MARKER_BIN_VISIBILITY) walker.mask = GpuExec::MODE_BINNING;
    else if (mode == GpuExec::MARKER_DIRECT_RENDER) walker.mask = GpuExec::MODE_SYSMEM;
    else if ((mode >= 3u && mode <= 7u) || mode == 15u) walker.mask = GpuExec::MODE_GMEM;
}

static bool EvaluateCondition(Walker& walker, const Types::U32* words, Types::U32 count, Types::U32& skip)
{
    const Types::U32 mode = words[0] >> 28;

    skip = 0u;

    if (mode == 1u)
    {
        skip = count > 1u ? (words[1] & 0xFFFFFFu) : 0u;

        const Types::U32 bit = (words[0] >> 18) & 0x1Fu;

        if (((walker.predicateKnown >> bit) & 1u) == 0u)
        {
            ++walker.result->unsetPredicateTests;

            return true;
        }

        return ((walker.predicate >> bit) & 1u) != 0u;
    }

    if (mode == 2u || mode == 4u)
    {
        skip = count > 2u ? (words[2] & 0xFFFFFFu) : 0u;

        const Types::U32 left = ReadRegister(walker, words[0] & 0x3FFFFu);
        const Types::U32 right = mode == 2u ? ReadRegister(walker, words[1] & 0x3FFFFu) : words[1];

        return left == right;
    }

    if (mode == 3u)
    {
        skip = count > 1u ? (words[1] & 0xFFFFFFu) : 0u;

        const Types::U32 want = (((words[0] >> 25) & 1u) != 0u ? GpuExec::MODE_BINNING : 0u) |
                                (((words[0] >> 26) & 1u) != 0u ? GpuExec::MODE_GMEM : 0u) |
                                (((words[0] >> 27) & 1u) != 0u ? GpuExec::MODE_SYSMEM : 0u);

        return (want & walker.mask) != 0u;
    }

    if (mode == 5u)
    {
        skip = count > 1u ? (words[1] & 0xFFFFFFu) : 0u;

        return ((words[0] >> 26) & 1u) != 0u;
    }

    Report(walker, GpuExec::Issue::UnsupportedCondition, words[0]);

    return true;
}

static void RegisterTest(Walker& walker, const Types::U32* words, Types::U32 count)
{
    if ((words[0] & 0x80000000u) != 0u)
    {
        if (count < 3u)
        {
            Report(walker, GpuExec::Issue::MalformedPacket, GpuExec::CP_REG_TEST);

            return;
        }

        walker.predicate = (walker.predicate & ~words[1]) | (words[2] & words[1]);
        walker.predicateKnown |= words[1];

        return;
    }

    const Types::U32 bit = (words[0] >> 26) & 0x1Fu;
    Types::U32 value = 1u;

    if (((words[0] >> 18) & 1u) == 0u)
    {
        value = (ReadRegister(walker, words[0] & 0x3FFFFu) >> ((words[0] >> 20) & 0x1Fu)) & 1u;
    }

    walker.predicate = (walker.predicate & ~(1u << bit)) | (value << bit);
    walker.predicateKnown |= 1u << bit;
}

static void LoadUbos(Walker& walker, const Types::U32* words, Types::U32 count, Types::U32 stage, Types::U32 first, Types::U32 units,
                     Types::U32 source)
{
    if (first + units > GpuExec::UBO_SLOTS)
    {
        Report(walker, GpuExec::Issue::UnsupportedLoadState, words[0]);

        return;
    }

    Types::U32 descriptors[GpuExec::UBO_SLOTS * 2u] = {};

    if (source == 0u)
    {
        if (count < 3u + units * 2u)
        {
            Report(walker, GpuExec::Issue::MalformedPacket, words[0]);

            return;
        }

        std::memcpy(descriptors, words + 3u, units * 8u);
    }
    else if (source == 2u)
    {
        if (count < 3u)
        {
            Report(walker, GpuExec::Issue::MalformedPacket, words[0]);

            return;
        }

        const Types::U64 address = Join(words[1] & ~3u, words[2]);

        if (!GpuMetal::Read(*walker.space, address, descriptors, static_cast<Types::U64>(units) * 8ull))
        {
            Report(walker, GpuExec::Issue::MemoryFault, static_cast<Types::U32>(address));

            return;
        }
    }
    else
    {
        Report(walker, GpuExec::Issue::UnsupportedLoadState, words[0]);

        return;
    }

    for (Types::U32 index = 0; index < units; ++index)
    {
        walker.context->ubos[stage][first + index] = Join(descriptors[index * 2u], descriptors[index * 2u + 1u]);
    }
}

static void LoadState(Walker& walker, const Types::U32* words, Types::U32 count)
{
    const Types::U32 control = words[0];
    const Types::U32 offset = control & 0x3FFFu;
    const Types::U32 type = (control >> 14) & 3u;
    const Types::U32 source = (control >> 16) & 3u;
    const Types::U32 block = (control >> 18) & 0xFu;
    const Types::U32 units = (control >> 22) & 0x3FFu;

    if (block < 8u || block > 13u) return;
    if (type == STATE_TYPE_UBO)
    {
        LoadUbos(walker, words, count, block - 8u, offset, units, source);

        return;
    }
    if (type != STATE_TYPE_CONSTANTS) return;

    const Types::U32 stage = block - 8u;
    const Types::U32 dwords = units * 4u;

    if (offset * 4u + dwords > GpuExec::CONST_DWORDS)
    {
        Report(walker, GpuExec::Issue::UnsupportedLoadState, control);

        return;
    }

    Types::U32* destination = walker.context->consts[stage] + offset * 4u;

    if (source == 0u)
    {
        if (count < 3u + dwords)
        {
            Report(walker, GpuExec::Issue::MalformedPacket, control);

            return;
        }

        std::memcpy(destination, words + 3u, dwords * 4u);

        return;
    }

    if (source == 2u)
    {
        if (count < 3u)
        {
            Report(walker, GpuExec::Issue::MalformedPacket, control);

            return;
        }

        const Types::U64 address = Join(words[1] & ~3u, words[2]);

        if (!GpuMetal::Read(*walker.space, address, destination, static_cast<Types::U64>(dwords) * 4ull))
        {
            Report(walker, GpuExec::Issue::MemoryFault, static_cast<Types::U32>(address));
        }

        return;
    }

    Report(walker, GpuExec::Issue::UnsupportedLoadState, control);
}

static Types::U64 CounterValue()
{
    return Clock::CounterValue();
}

static bool OrderedWrite(Walker& walker, Types::U64 address, const void* data, Types::U64 bytes)
{
    if (asyncCompletion && GpuMetal::DeferWrite(*walker.space, address, data, bytes)) return true;

    GpuMetal::Flush();

    return GpuMemory::Write(*walker.space, address, data, bytes);
}

static void EventWrite(Walker& walker, const Types::U32* words, Types::U32 count)
{
    const Types::U32 control = words[0];
    const Types::U32 event = control & 0xFFu;

    if (event == GpuExec::EVENT_CCU_RESOLVE && walker.mask != GpuExec::MODE_BINNING)
    {
        ++walker.result->resolves;

        if (observer.event != nullptr)
        {
            GpuExec::Event record = { GpuExec::EVENT_KIND_RESOLVE, event, walker.marker, walker.mask, words, count };
            observer.event(observer.opaque, *walker.context, *walker.space, record);
        }

        if (pipelineEnabled) GpuResolve::Execute(*walker.context, *walker.space, walker.marker, walker.mask);
    }

    if ((control & (1u << 12)) != 0u || (control & (1u << 14)) != 0u)
    {
        Report(walker, GpuExec::Issue::UnsupportedEventWrite, control);

        return;
    }

    if ((control & (1u << 27)) == 0u) return;
    if ((control & (1u << 24)) != 0u) return;

    if (count < 3u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, control);

        return;
    }

    const Types::U64 address = Join(words[1], words[2]);
    const Types::U32 source = (control >> 20) & 7u;
    std::vector<Types::U32> values;

    if (source == 0u && count >= 4u) values.push_back(words[3]);
    else if (source == 1u && count >= 5u) values.assign(words + 3, words + 5);
    else if (source == 2u || source == 3u)
    {
        const Types::U64 counter = CounterValue();

        values.push_back(static_cast<Types::U32>(counter));
        values.push_back(static_cast<Types::U32>(counter >> 32));
    }
    else if (source == 4u && count >= 5u)
    {
        if (words[4] > GpuExec::REGISTER_COUNT)
        {
            Report(walker, GpuExec::Issue::MalformedPacket, control);

            return;
        }

        values.reserve(words[4]);

        for (Types::U32 index = 0; index < words[4]; ++index) values.push_back(ReadRegister(walker, words[3] + index));
    }
    else
    {
        Report(walker, GpuExec::Issue::UnsupportedEventWrite, control);

        return;
    }

    const bool written = values.empty() || OrderedWrite(walker, address, values.data(), values.size() * 4ull);

    if (!written)
    {
        Report(walker, GpuExec::Issue::MemoryFault, static_cast<Types::U32>(address));

        return;
    }

    ++walker.result->memoryWrites;
}

static void MemoryWrite(Walker& walker, const Types::U32* words, Types::U32 count)
{
    if (count < 3u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, GpuExec::CP_MEM_WRITE);

        return;
    }

    const Types::U64 address = Join(words[0], words[1]);

    if (!OrderedWrite(walker, address, words + 2, static_cast<Types::U64>(count - 2u) * 4ull))
    {
        Report(walker, GpuExec::Issue::MemoryFault, static_cast<Types::U32>(address));

        return;
    }

    ++walker.result->memoryWrites;
}

static void RegisterToMemory(Walker& walker, const Types::U32* words, Types::U32 count)
{
    if (count < 3u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, GpuExec::CP_REG_TO_MEM);

        return;
    }

    const Types::U32 reg = words[0] & 0x3FFFFu;
    Types::U32 registers = (words[0] >> 18) & 0xFFFu;
    const Types::U64 address = Join(words[1], words[2]);

    if (registers == 0u) registers = 1u;
    if ((words[0] & (1u << 30)) != 0u) registers = (registers + 15u) & ~15u;

    const bool accumulate = (words[0] & (1u << 31)) != 0u;
    std::vector<Types::U32> values(registers);

    for (Types::U32 index = 0; index < registers; ++index)
    {
        values[index] = ReadRegister(walker, reg + index);

        if (!accumulate) continue;

        Types::U32 previous = 0;

        if (!GpuMetal::Read(*walker.space, address + index * 4ull, &previous, 4ull))
        {
            Report(walker, GpuExec::Issue::MemoryFault, static_cast<Types::U32>(address));

            return;
        }

        values[index] += previous;
    }

    if (!OrderedWrite(walker, address, values.data(), registers * 4ull))
    {
        Report(walker, GpuExec::Issue::MemoryFault, static_cast<Types::U32>(address));

        return;
    }

    ++walker.result->memoryWrites;
}

static void MemoryToMemory(Walker& walker, const Types::U32* words, Types::U32 count)
{
    if (count < 5u || ((count - 3u) & 1u) != 0u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, GpuExec::CP_MEM_TO_MEM);

        return;
    }

    const bool wide = (words[0] & (1u << 29)) != 0u;
    const Types::U64 destination = Join(words[1], words[2]);
    Types::U64 sum = 0;

    for (Types::U32 source = 0; 3u + source * 2u + 1u < count; ++source)
    {
        const Types::U64 address = Join(words[3u + source * 2u], words[4u + source * 2u]);
        Types::U64 value = 0;

        if (!GpuMetal::Read(*walker.space, address, &value, wide ? 8ull : 4ull))
        {
            Report(walker, GpuExec::Issue::MemoryFault, static_cast<Types::U32>(address));

            return;
        }

        if (source < 3u && ((words[0] >> source) & 1u) != 0u) value = ~value + 1ull;

        sum += value;
    }

    const Types::U32 narrow = static_cast<Types::U32>(sum);
    const bool written = wide ? OrderedWrite(walker, destination, &sum, 8ull) : OrderedWrite(walker, destination, &narrow, 4ull);

    if (!written)
    {
        Report(walker, GpuExec::Issue::MemoryFault, static_cast<Types::U32>(destination));

        return;
    }

    ++walker.result->memoryWrites;
}

static bool Compare(Types::U32 function, Types::U32 value, Types::U32 reference, bool isSigned)
{
    const Types::I64 left = isSigned ? static_cast<Types::I64>(static_cast<Types::I32>(value)) : static_cast<Types::I64>(value);
    const Types::I64 right = isSigned ? static_cast<Types::I64>(static_cast<Types::I32>(reference))
                                      : static_cast<Types::I64>(reference);

    if (function == 0u) return true;
    if (function == 1u) return left < right;
    if (function == 2u) return left <= right;
    if (function == 3u) return left == right;
    if (function == 4u) return left != right;
    if (function == 5u) return left >= right;
    if (function == 6u) return left > right;

    return false;
}

static void ConditionalWrite(Walker& walker, const Types::U32* words, Types::U32 count)
{
    if (count < 8u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, GpuExec::CP_COND_WRITE5);

        return;
    }

    const Types::U32 function = words[0] & 7u;
    const Types::U32 poll = (words[0] >> 4) & 7u;
    Types::U32 value = 0;

    if (poll == 0u) value = ReadRegister(walker, words[1] & 0x3FFFFu);
    else if (poll == 1u)
    {
        if (!GpuMetal::Read(*walker.space, Join(words[1], words[2]), &value, 4ull))
        {
            Report(walker, GpuExec::Issue::MemoryFault, words[1]);

            return;
        }
    }
    else
    {
        Report(walker, GpuExec::Issue::UnsupportedCondition, words[0]);

        return;
    }

    if ((words[0] & (1u << 8)) == 0u) return;
    if (!Compare(function, value & words[4], words[3], (words[0] & 8u) != 0u)) return;

    if (!OrderedWrite(walker, Join(words[5], words[6]), &words[7], 4ull))
    {
        Report(walker, GpuExec::Issue::MemoryFault, words[5]);

        return;
    }

    ++walker.result->memoryWrites;
}

static bool ConditionalExecute(Walker& walker, const Types::U32* words, Types::U32 count, Types::U32& skip)
{
    skip = count > 5u ? words[5] : 0u;

    if (count < 6u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, GpuExec::CP_COND_EXEC);

        return true;
    }

    Types::U32 flag = 0;
    Types::U32 stamp = 0;

    if (!GpuMetal::Read(*walker.space, Join(words[0], words[1]), &flag, 4ull) ||
        !GpuMetal::Read(*walker.space, Join(words[2], words[3]), &stamp, 4ull))
    {
        Report(walker, GpuExec::Issue::MemoryFault, words[0]);

        return true;
    }

    return flag != 0u && (words[4] - stamp) < 0x80000000u;
}

static void MemoryToOnChip(Walker& walker, const Types::U32* words, Types::U32 count)
{
    if (count < 4u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, GpuExec::CP_MEM_TO_OC_MEM);

        return;
    }

    Types::U32 dwords = words[0] & 0x3Fu;
    const Types::U32 offset = words[1] & 0x3Fu;

    if (dwords == 0u) dwords = 1u;
    if (offset + dwords > GpuExec::OC_MEM_DWORDS) dwords = GpuExec::OC_MEM_DWORDS - offset;

    if (!GpuMetal::Read(*walker.space, Join(words[2], words[3]), walker.context->ocMem + offset, dwords * 4ull))
    {
        Report(walker, GpuExec::Issue::MemoryFault, words[2]);
    }
}

static void RegisterReadModifyWrite(Walker& walker, const Types::U32* words, Types::U32 count)
{
    if (count < 3u || (words[0] & (1u << 19)) != 0u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, GpuExec::CP_REG_RMW);

        return;
    }

    const Types::U32 destination = words[0] & 0x3FFFFu;
    const Types::U32 rotate = (words[0] >> 24) & 0x1Fu;
    const Types::U32 source0 = (words[0] & (1u << 31)) != 0u ? ReadRegister(walker, words[1] & 0x3FFFFu) : words[1];
    const Types::U32 source1 = (words[0] & (1u << 30)) != 0u ? ReadRegister(walker, words[2] & 0x3FFFFu) : words[2];
    Types::U32 value = ReadRegister(walker, destination) & source0;

    if (rotate != 0u) value = (value << rotate) | (value >> (32u - rotate));

    value = (words[0] & (1u << 29)) != 0u ? value + source1 : value | source1;

    WriteRegister(walker, destination, value);
}

static void MemoryToRegister(Walker& walker, const Types::U32* words, Types::U32 count)
{
    if (count < 3u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, GpuExec::CP_MEM_TO_REG);

        return;
    }

    const Types::U32 reg = words[0] & 0x3FFFFu;
    const bool single = (words[0] & (1u << 18)) != 0u;
    const bool shift = (words[0] & (1u << 30)) != 0u;
    Types::U32 registers = (words[0] >> 19) & 0x7FFu;
    const Types::U64 address = Join(words[1], words[2]);

    if (registers == 0u) registers = 1u;

    for (Types::U32 index = 0; index < registers; ++index)
    {
        Types::U32 value = 0;

        if (!GpuMetal::Read(*walker.space, address + index * 4ull, &value, 4ull))
        {
            Report(walker, GpuExec::Issue::MemoryFault, static_cast<Types::U32>(address));

            return;
        }

        WriteRegister(walker, single ? reg : reg + index, shift ? value << 2 : value);
    }
}

static bool ReadWords(Walker& walker, Types::U64 iova, Types::U32* out, Types::U32 dwords)
{
    if (GpuMetal::Read(*walker.space, iova, out, dwords * 4ull)) return true;

    Report(walker, GpuExec::Issue::UnreadableBuffer, static_cast<Types::U32>(iova));

    return false;
}

static Types::U32 IndexBytes(Types::U32 initiator)
{
    const Types::U32 size = (initiator >> 10) & 3u;

    return size == 0u ? 1u : (size == 1u ? 2u : 4u);
}

static void SubmitDraw(Walker& walker, GpuExec::Draw& draw)
{
    draw.marker = walker.marker;
    draw.mask = walker.mask;
    draw.submission = walker.submission;
    draw.ordinal = walker.ordinal++;
    draw.pass = walker.pass;
    draw.bin = walker.bin;
    draw.bins = walker.bins;
    draw.binOrdinal = walker.binOrdinal++;

    ++walker.result->draws;

    if (observer.draw != nullptr) observer.draw(observer.opaque, *walker.context, *walker.space, draw);

    if (pipelineEnabled) GpuDraw::Execute(*walker.context, *walker.space, draw);
}

static void DirectDraw(Walker& walker, Types::U32 opcode, const Types::U32* words, Types::U32 count)
{
    if (count < 3u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, opcode);

        return;
    }

    GpuExec::Draw draw = {};
    draw.opcode = opcode;
    draw.initiator = words[0];
    draw.instances = words[1];
    draw.indices = words[2];
    draw.firstIndex = count > 3u ? words[3] : 0u;
    draw.indexBase = count > 5u ? Join(words[4], words[5]) : 0ull;
    draw.maxIndices = count > 6u ? words[6] : 0u;

    SubmitDraw(walker, draw);
}

static void LegacyIndexedDraw(Walker& walker, Types::U32 opcode, const Types::U32* words, Types::U32 count)
{
    if (count < 3u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, opcode);

        return;
    }

    GpuExec::Draw draw = {};
    draw.opcode = opcode;
    draw.initiator = words[1];
    draw.instances = 1u;
    draw.indices = words[2];
    draw.indexBase = count > 3u ? words[3] : 0u;
    draw.maxIndices = count > 4u ? words[4] / IndexBytes(words[1]) : 0u;

    SubmitDraw(walker, draw);
}

static void AutoDraw(Walker& walker, Types::U32 opcode, const Types::U32* words, Types::U32 count)
{
    if (count < 6u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, opcode);

        return;
    }

    Types::U32 counter = 0;

    if (!ReadWords(walker, Join(words[2], words[3]), &counter, 1u)) return;

    const Types::U32 stride = words[5] & 0x7FFu;
    const Types::U32 filled = counter / 4u;
    const Types::U32 skipped = words[4] / 4u;

    if (stride == 0u || filled <= skipped) return;

    GpuExec::Draw draw = {};
    draw.opcode = opcode;
    draw.initiator = words[0];
    draw.instances = words[1];
    draw.indices = (filled - skipped) / stride;

    if (draw.indices != 0u) SubmitDraw(walker, draw);
}

static void IndirectDraw(Walker& walker, Types::U32 opcode, Types::U32 initiator, bool indexed, Types::U64 indexBase,
                         Types::U32 maxIndices, Types::U64 record, Types::U32 drawIndex, Types::U32 constOffset)
{
    Types::U32 words[5] = {};

    if (!ReadWords(walker, record, words, indexed ? 5u : 4u)) return;

    GpuExec::Draw draw = {};
    draw.opcode = opcode;
    draw.initiator = initiator;
    draw.indices = words[0];
    draw.instances = words[1];
    draw.firstIndex = indexed ? words[2] : 0u;
    draw.indexBase = indexBase;
    draw.maxIndices = maxIndices;
    draw.offsetsFromPacket = true;
    draw.vertexOffset = indexed ? words[3] : words[2];
    draw.firstInstance = indexed ? words[4] : words[3];
    draw.drawIndex = drawIndex;
    draw.indirectIova = record;

    if (constOffset != 0u && constOffset * 4u + 4u <= GpuExec::CONST_DWORDS)
    {
        Types::U32* slot = walker.context->consts[GpuExec::STAGE_VS] + constOffset * 4u;

        slot[0] = drawIndex;
        slot[1] = draw.vertexOffset;
        slot[2] = draw.firstInstance;
        slot[3] = 0u;
    }

    if (draw.indices != 0u && draw.instances != 0u) SubmitDraw(walker, draw);
}

static void MultiDraw(Walker& walker, Types::U32 opcode, const Types::U32* words, Types::U32 count)
{
    if (count < 6u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, opcode);

        return;
    }

    const Types::U32 mode = words[1] & 0xFu;
    const Types::U32 constOffset = (words[1] >> 8) & 0x3FFFu;
    Types::U32 draws = words[2];
    bool indexed = false;
    Types::U64 indexBase = 0;
    Types::U32 maxIndices = 0;
    Types::U64 record = 0;
    Types::U64 countIova = 0;
    Types::U32 stride = 0;
    Types::U32 needed = 6u;

    if (mode == INDIRECT_OP_NORMAL)
    {
        record = Join(words[3], words[4]);
        stride = words[5];
    }
    else if (mode == INDIRECT_OP_INDEXED)
    {
        needed = 9u;
        indexed = true;
    }
    else if (mode == INDIRECT_OP_INDIRECT_COUNT)
    {
        needed = 8u;
    }
    else if (mode == INDIRECT_OP_INDIRECT_COUNT_INDEXED)
    {
        needed = 11u;
        indexed = true;
    }
    else
    {
        Report(walker, GpuExec::Issue::UnsupportedDraw, opcode);

        return;
    }

    if (count < needed)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, opcode);

        return;
    }

    if (mode == INDIRECT_OP_INDEXED || mode == INDIRECT_OP_INDIRECT_COUNT_INDEXED)
    {
        indexBase = Join(words[3], words[4]);
        maxIndices = words[5];
        record = Join(words[6], words[7]);
        countIova = mode == INDIRECT_OP_INDIRECT_COUNT_INDEXED ? Join(words[8], words[9]) : 0ull;
        stride = mode == INDIRECT_OP_INDIRECT_COUNT_INDEXED ? words[10] : words[8];
    }
    else if (mode == INDIRECT_OP_INDIRECT_COUNT)
    {
        record = Join(words[3], words[4]);
        countIova = Join(words[5], words[6]);
        stride = words[7];
    }

    if (countIova != 0ull)
    {
        Types::U32 written = 0;

        if (!ReadWords(walker, countIova, &written, 1u)) return;

        draws = written < draws ? written : draws;
    }

    if (draws > GpuExec::MAX_MULTI_DRAWS)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, opcode);

        return;
    }

    for (Types::U32 index = 0; index < draws; ++index)
    {
        IndirectDraw(walker, opcode, words[0], indexed, indexBase, maxIndices, record + static_cast<Types::U64>(index) * stride, index,
                     constOffset);
    }
}

static void IssueDraw(Walker& walker, Types::U32 opcode, const Types::U32* words, Types::U32 count, Types::U32 depth)
{
    RunGroups(walker, depth);

    if (walker.mask == GpuExec::MODE_BINNING)
    {
        ++walker.result->binningDrawsSkipped;

        return;
    }

    if (opcode == OP_DRAW_INDX_OFFSET)
    {
        DirectDraw(walker, opcode, words, count);

        return;
    }

    if (opcode == OP_DRAW_INDX)
    {
        LegacyIndexedDraw(walker, opcode, words, count);

        return;
    }

    if (opcode == OP_DRAW_AUTO)
    {
        AutoDraw(walker, opcode, words, count);

        return;
    }

    if (opcode == OP_DRAW_INDIRECT)
    {
        if (count < 3u)
        {
            Report(walker, GpuExec::Issue::MalformedPacket, opcode);

            return;
        }

        IndirectDraw(walker, opcode, words[0], false, 0ull, 0u, Join(words[1], words[2]), 0u, 0u);

        return;
    }

    if (opcode == OP_DRAW_INDX_INDIRECT)
    {
        if (count < 6u)
        {
            Report(walker, GpuExec::Issue::MalformedPacket, opcode);

            return;
        }

        IndirectDraw(walker, opcode, words[0], true, Join(words[1], words[2]), words[3], Join(words[4], words[5]), 0u, 0u);

        return;
    }

    if (opcode == OP_DRAW_INDIRECT_MULTI)
    {
        MultiDraw(walker, opcode, words, count);

        return;
    }

    Report(walker, GpuExec::Issue::UnsupportedDraw, opcode);
}

static void IssueDispatch(Walker& walker, Types::U32 opcode, const Types::U32* words, Types::U32 count, Types::U32 depth)
{
    RunGroups(walker, depth);

    if (count < 4u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, opcode);

        return;
    }

    GpuExec::Dispatch dispatch = {};
    dispatch.opcode = opcode;

    if (opcode == OP_EXEC_CS)
    {
        dispatch.groups[0] = words[1];
        dispatch.groups[1] = words[2];
        dispatch.groups[2] = words[3];
    }
    else
    {
        dispatch.indirectIova = Join(words[1], words[2]);

        if (!ReadWords(walker, dispatch.indirectIova, dispatch.groups, 3u)) return;
    }

    dispatch.marker = walker.marker;
    dispatch.mask = walker.mask;
    dispatch.submission = walker.submission;
    dispatch.ordinal = walker.ordinal++;

    ++walker.result->dispatches;

    if (observer.dispatch != nullptr) observer.dispatch(observer.opaque, *walker.context, *walker.space, dispatch);
    if (pipelineEnabled && !GpuDraw::Dispatch(*walker.context, *walker.space, dispatch)) Report(walker, GpuExec::Issue::UnsupportedCompute, opcode);
}

static void RunDrawTable(Walker& walker, const Types::U32* words, Types::U32 count, Types::U32 depth)
{
    if (count < 4u)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, OP_FIXED_STRIDE_DRAW_TABLE);

        return;
    }

    const Types::U64 base = Join(words[0], words[1]);
    const Types::U32 stride = (words[2] >> 20) & 0xFFFu;
    const Types::U32 entries = words[3];

    if (stride == 0u || entries == 0u) return;

    if (entries > GpuExec::MAX_DRAW_TABLE_ENTRIES)
    {
        Report(walker, GpuExec::Issue::MalformedPacket, OP_FIXED_STRIDE_DRAW_TABLE);

        return;
    }

    if (depth >= GpuExec::MAX_DEPTH)
    {
        Report(walker, GpuExec::Issue::DepthOverflow, depth + 1u);

        return;
    }

    for (Types::U32 entry = 0; entry < entries; ++entry)
    {
        if (walker.result->packets >= MAX_SUBMISSION_PACKETS)
        {
            Report(walker, GpuExec::Issue::DepthOverflow, walker.result->packets);

            break;
        }

        RunBuffer(walker, base + static_cast<Types::U64>(entry) * stride * 4u, stride, depth + 1u);
    }
}

static void IssueBlit(Walker& walker, const Types::U32* words, Types::U32 count)
{
    ++walker.result->blits;

    if (observer.event != nullptr)
    {
        GpuExec::Event record = { GpuExec::EVENT_KIND_BLIT, count > 0u ? words[0] : 0u, walker.marker, walker.mask, words, count };
        observer.event(observer.opaque, *walker.context, *walker.space, record);
    }

    if (!pipelineEnabled) return;

    GpuBlit::Execute(*walker.context, *walker.space, words, count);
}

static bool KnownNoOp(Types::U32 opcode)
{
    for (Types::U32 entry : KNOWN_NO_OPS)
    {
        if (entry == opcode) return true;
    }

    return false;
}

static void RunBuffer(Walker& walker, Types::U64 iova, Types::U32 dwords, Types::U32 depth)
{
    if (iova == 0ull || dwords == 0u) return;

    if (depth > GpuExec::MAX_DEPTH)
    {
        Report(walker, GpuExec::Issue::DepthOverflow, depth);

        return;
    }

    Types::U32 chains = 0u;

    while (iova != 0ull && dwords != 0u)
    {
        if (walker.result->packets >= MAX_SUBMISSION_PACKETS)
        {
            Report(walker, GpuExec::Issue::DepthOverflow, walker.result->packets);

            return;
        }

        if (chains >= MAX_IB_CHAINS)
        {
            Report(walker, GpuExec::Issue::DepthOverflow, chains);

            return;
        }

        if (dwords > GpuExec::MAX_IB_DWORDS) dwords = GpuExec::MAX_IB_DWORDS;

        std::vector<Types::U32> words(dwords);

        if (!GpuMemory::Read(*walker.space, iova, words.data(), static_cast<Types::U64>(dwords) * 4ull))
        {
            Report(walker, GpuExec::Issue::UnreadableBuffer, static_cast<Types::U32>(iova));

            return;
        }

        if (depth > walker.result->maxDepth) walker.result->maxDepth = depth;

        Types::U64 nextIova = 0ull;
        Types::U32 nextDwords = 0u;

        if (!RunWords(walker, words.data(), dwords, depth, &nextIova, &nextDwords)) return;

        iova = nextIova;
        dwords = nextDwords;
        ++chains;
    }
}

static Types::U32 BodyUntilEndBin(const Types::U32* body, Types::U32 available)
{
    Types::U32 cursor = 0;

    while (cursor < available)
    {
        const Types::U32 header = body[cursor];

        if ((header >> 28) == Pm4::TYPE4_HEADER)
        {
            cursor += 1u + (header & Pm4::TYPE4_COUNT_MASK);
            continue;
        }

        if ((header >> 28) != Pm4::TYPE7_HEADER) return available;
        if (((header >> 16) & Pm4::TYPE7_OPCODE_MASK) == OP_END_BIN) return cursor;

        cursor += 1u + (header & Pm4::TYPE7_COUNT_MASK);
    }

    return available;
}

static bool RunBins(Walker& walker, const Types::U32* payload, Types::U32 count, const Types::U32* body, Types::U32 available,
                    Types::U32 depth, Types::U32& consumed, Types::U64* chainIova, Types::U32* chainDwords)
{
    const Types::U32 bins = payload[0];
    const Types::U64 prefix = Join(payload[1], payload[2]);
    const Types::U32 prefixDwords = payload[3];

    consumed = 0u;

    if (bins == 0u) return false;

    if (bins == 1u)
    {
        RunBuffer(walker, prefix, prefixDwords, depth + 1u);

        return false;
    }

    if (count < 5u || bins > GpuExec::MAX_BINS)
    {
        Report(walker, GpuExec::Issue::MultipleBins, bins);
        RunBuffer(walker, prefix, prefixDwords, depth + 1u);

        return false;
    }

    consumed = payload[4] < available ? payload[4] : available;

    if (payload[4] == 0u) consumed = BodyUntilEndBin(body, available);

    if (depth >= GpuExec::MAX_DEPTH)
    {
        Report(walker, GpuExec::Issue::DepthOverflow, depth + 1u);

        return false;
    }

    if (consumed != 0u && depth + 1u > walker.result->maxDepth) walker.result->maxDepth = depth + 1u;

    walker.result->bins += bins;

    static Types::U32 passSequence = 0u;
    bool stopped = false;

    walker.pass = ++passSequence;
    walker.bins = bins;

    for (Types::U32 bin = 0; bin < bins && !stopped; ++bin)
    {
        if (walker.result->packets >= MAX_SUBMISSION_PACKETS)
        {
            Report(walker, GpuExec::Issue::DepthOverflow, walker.result->packets);

            break;
        }

        RunBuffer(walker, prefix + static_cast<Types::U64>(bin) * prefixDwords * 4ull, prefixDwords, depth + 1u);
        walker.bin = bin;
        walker.binOrdinal = 0u;
        stopped = RunWords(walker, body, consumed, depth + 1u, chainIova, chainDwords);

        if (asyncCompletion) GpuMetal::Kick();
    }

    walker.bin = 0u;
    walker.bins = 0u;

    return stopped;
}

static bool RunWords(Walker& walker, const Types::U32* words, Types::U32 dwords, Types::U32 depth,
                     Types::U64* chainIova, Types::U32* chainDwords)
{
    Types::U32 cursor = 0;

    while (cursor < dwords)
    {
        if (walker.result->packets >= MAX_SUBMISSION_PACKETS)
        {
            Report(walker, GpuExec::Issue::DepthOverflow, walker.result->packets);

            return false;
        }

        const Types::U32 header = words[cursor];
        const Types::U32 remaining = dwords - cursor - 1u;

        if ((header >> 28) == Pm4::TYPE4_HEADER)
        {
            const Types::U32 count = header & Pm4::TYPE4_COUNT_MASK;
            const Types::U32 reg = (header >> 8) & Pm4::TYPE4_REGISTER_MASK;

            if (count > remaining)
            {
                Report(walker, GpuExec::Issue::MalformedPacket, header);

                return false;
            }

            ++walker.result->packets;

            if (Active(walker))
            {
                for (Types::U32 index = 0; index < count; ++index) WriteRegister(walker, reg + index, words[cursor + 1u + index]);
            }

            cursor += 1u + count;

            continue;
        }

        if ((header >> 28) != Pm4::TYPE7_HEADER)
        {
            Report(walker, GpuExec::Issue::MalformedPacket, header);

            return false;
        }

        const Types::U32 count = header & Pm4::TYPE7_COUNT_MASK;
        const Types::U32 opcode = (header >> 16) & Pm4::TYPE7_OPCODE_MASK;
        const Types::U32* payload = words + cursor + 1u;

        if (count > remaining)
        {
            Report(walker, GpuExec::Issue::MalformedPacket, header);

            return false;
        }

        ++walker.result->packets;
        cursor += 1u + count;

        if (opcode == OP_THREAD_CONTROL)
        {
            if (count >= 1u) walker.threadMask = payload[0] & 3u;

            continue;
        }

        if (opcode == GpuExec::CP_COND_REG_EXEC)
        {
            if (count < 2u)
            {
                Report(walker, GpuExec::Issue::MalformedPacket, header);

                continue;
            }

            Types::U32 skip = 0;

            if (!EvaluateCondition(walker, payload, count, skip))
            {
                ++walker.result->skippedByPredicate;
                cursor += skip < dwords - cursor ? skip : dwords - cursor;
            }

            continue;
        }

        if (!Active(walker)) continue;

        if (count == 0u && opcode != OP_NOP && opcode != OP_END_BIN && !KnownNoOp(opcode))
        {
            Report(walker, GpuExec::Issue::MalformedPacket, header);

            continue;
        }

        switch (opcode)
        {
            case OP_INDIRECT_BUFFER:
            case OP_INDIRECT_BUFFER_PFD:
                if (count >= 3u) RunBuffer(walker, Join(payload[0], payload[1]), payload[2] & 0xFFFFFu, depth + 1u);
                break;
            case OP_INDIRECT_BUFFER_CHAIN:
                if (count < 3u)
                {
                    Report(walker, GpuExec::Issue::MalformedPacket, header);
                    return true;
                }
                if (chainIova != nullptr && chainDwords != nullptr)
                {
                    *chainIova = Join(payload[0], payload[1]);
                    *chainDwords = payload[2] & 0xFFFFFu;
                }
                else
                {
                    RunBuffer(walker, Join(payload[0], payload[1]), payload[2] & 0xFFFFFu, depth + 1u);
                }
                return true;
            case OP_SET_AMBLE:
                if (count >= 3u) RunBuffer(walker, Join(payload[0], payload[1]), payload[2] & 0xFFFFFu, depth + 1u);
                break;
            case OP_START_BIN:
                if (count < 4u)
                {
                    Report(walker, GpuExec::Issue::MalformedPacket, header);
                    break;
                }
            {
                Types::U32 consumed = 0;

                if (RunBins(walker, payload, count, words + cursor, dwords - cursor, depth, consumed, chainIova, chainDwords)) return true;

                cursor += consumed;
                break;
            }
            case OP_END_BIN:
                break;
            case OP_SET_DRAW_STATE:
                SetDrawState(walker, payload, count);
                break;
            case OP_CONTEXT_REG_BUNCH:
            case OP_NON_CONTEXT_REG_BUNCH:
                for (Types::U32 index = opcode == OP_NON_CONTEXT_REG_BUNCH ? 2u : 0u; index + 1u < count; index += 2u)
                {
                    WriteRegister(walker, payload[index], payload[index + 1u]);
                }
                break;
            case OP_SET_MARKER:
                SetMarker(walker, payload[0]);
                break;
            case GpuExec::CP_REG_TEST:
                RegisterTest(walker, payload, count);
                break;
            case OP_LOAD_STATE6_GEOM:
            case OP_LOAD_STATE6_FRAG:
            case OP_LOAD_STATE6:
                LoadState(walker, payload, count);
                break;
            case OP_DRAW_INDX_OFFSET:
            case OP_DRAW_INDX:
            case OP_DRAW_AUTO:
            case OP_DRAW_INDIRECT:
            case OP_DRAW_INDX_INDIRECT:
            case OP_DRAW_INDIRECT_MULTI:
                IssueDraw(walker, opcode, payload, count, depth);
                break;
            case OP_EXEC_CS:
            case OP_EXEC_CS_INDIRECT:
                IssueDispatch(walker, opcode, payload, count, depth);
                break;
            case OP_FIXED_STRIDE_DRAW_TABLE:
                RunDrawTable(walker, payload, count, depth);
                break;
            case OP_BLIT:
                IssueBlit(walker, payload, count);
                break;
            case OP_EVENT_WRITE7:
                EventWrite(walker, payload, count);
                break;
            case GpuExec::CP_MEM_WRITE:
                MemoryWrite(walker, payload, count);
                break;
            case GpuExec::CP_REG_TO_MEM:
                RegisterToMemory(walker, payload, count);
                break;
            case GpuExec::CP_MEM_TO_MEM:
                MemoryToMemory(walker, payload, count);
                break;
            case GpuExec::CP_COND_WRITE5:
                ConditionalWrite(walker, payload, count);
                break;
            case GpuExec::CP_COND_EXEC:
            {
                Types::U32 skip = 0;

                if (!ConditionalExecute(walker, payload, count, skip))
                {
                    ++walker.result->skippedByPredicate;
                    cursor += skip < dwords - cursor ? skip : dwords - cursor;
                }

                break;
            }
            case GpuExec::CP_MEM_TO_OC_MEM:
                MemoryToOnChip(walker, payload, count);
                break;
            case GpuExec::CP_REG_RMW:
                RegisterReadModifyWrite(walker, payload, count);
                break;
            case GpuExec::CP_MEM_TO_REG:
                MemoryToRegister(walker, payload, count);
                break;
            default:
                if (!KnownNoOp(opcode)) Report(walker, GpuExec::Issue::UnknownOpcode, opcode);
                break;
        }
    }

    return false;
}

static std::shared_ptr<GpuExec::Context> AcquireContext(Types::U32 context)
{
    if (context >= GpuExec::CONTEXT_SLOTS) return {};

    std::lock_guard<std::mutex> lock(contextMutex);

    if (!contexts[context])
    {
        std::shared_ptr<GpuExec::Context> created(new GpuExec::Context());
        std::memset(created.get(), 0, sizeof(GpuExec::Context));
        contexts[context] = std::move(created);
    }

    return contexts[context];
}

GpuExec::Context* GpuExec::ContextFor(Types::U32 context)
{
    return AcquireContext(context).get();
}

void GpuExec::ResetContext(Types::U32 context)
{
    if (context >= GpuExec::CONTEXT_SLOTS) return;

    std::shared_ptr<GpuExec::Context> dropped;

    {
        std::lock_guard<std::mutex> lock(contextMutex);
        dropped = std::move(contexts[context]);
    }
}

void GpuExec::ResetAll()
{
    GpuMetal::Flush();

    std::shared_ptr<GpuExec::Context> dropped[GpuExec::CONTEXT_SLOTS];

    {
        std::lock_guard<std::mutex> lock(contextMutex);

        for (Types::U32 index = 0; index < GpuExec::CONTEXT_SLOTS; ++index) dropped[index] = std::move(contexts[index]);
    }

    if (gmem) std::memset(gmem.get(), 0, GpuExec::GMEM_BYTES);
    if (GpuMetal::Enabled()) std::memset(GpuExec::Gmem(), 0, GpuExec::GMEM_BYTES);
}

Types::U8* GpuExec::Gmem()
{
    if (GpuMetal::Enabled())
    {
        Types::U8* shared = GpuMetal::GmemStorage(GpuExec::GMEM_BYTES);

        if (shared != nullptr) return shared;
    }

    if (!gmem)
    {
        gmem.reset(new Types::U8[GpuExec::GMEM_BYTES]);
        std::memset(gmem.get(), 0, GpuExec::GMEM_BYTES);
    }

    return gmem.get();
}

void GpuExec::SetObserver(const GpuExec::Handlers& handlers)
{
    observer = handlers;
}

void GpuExec::ClearObserver()
{
    observer = {};
}

void GpuExec::SetPipelineEnabled(bool enabled)
{
    pipelineEnabled = enabled;
}

void GpuExec::SetAsyncCompletion(bool enabled)
{
    asyncCompletion = enabled;
}

static void Accumulate(const GpuExec::Result& result)
{
    totals.packets += result.packets;
    totals.draws += result.draws;
    totals.dispatches += result.dispatches;
    totals.binningDrawsSkipped += result.binningDrawsSkipped;
    totals.resolves += result.resolves;
    totals.blits += result.blits;
    totals.memoryWrites += result.memoryWrites;
    totals.skippedByPredicate += result.skippedByPredicate;
    totals.unsetPredicateTests += result.unsetPredicateTests;
    totals.bins += result.bins;

    if (result.maxDepth > totals.maxDepth) totals.maxDepth = result.maxDepth;

    for (Types::U32 index = 0; index < GpuExec::ISSUE_COUNT; ++index) totals.issues[index] += result.issues[index];
}

GpuExec::Result GpuExec::Execute(Types::U32 context, const GpuMemory::Space& space, const Pm4::IbEntry* ibs,
                                 Types::U32 count, Types::U32 submission)
{
    GpuExec::Result result = {};
    std::shared_ptr<GpuExec::Context> state = AcquireContext(context);

    if (!state) return result;

    state->used = true;
    GpuDraw::TrimPrograms();

    GpuMemory::Overlay overlay;
    overlay.base = &space;
    overlay.iova = GpuExec::GMEM_IOVA;
    overlay.bytes = GpuExec::Gmem();
    overlay.length = GpuExec::GMEM_BYTES;

    const GpuMemory::Space combined = GpuMemory::OverlaySpace(&overlay);

    Walker walker;
    walker.context = state.get();
    walker.space = &combined;
    walker.result = &result;
    walker.marker = 0u;
    walker.mask = GpuExec::MODE_BINNING | GpuExec::MODE_GMEM | GpuExec::MODE_SYSMEM;
    walker.threadMask = 3u;
    walker.submission = submission;
    walker.ordinal = 0u;
    walker.predicate = 0u;
    walker.predicateKnown = 0u;
    walker.pass = 0u;
    walker.bin = 0u;
    walker.bins = 0u;
    walker.binOrdinal = 0u;

    for (Types::U32 index = 0; index < count; ++index) RunBuffer(walker, ibs[index].iova, ibs[index].bytes / 4u, 1u);

    if (!asyncCompletion) GpuMetal::Flush();

    Accumulate(result);

    return result;
}

const GpuExec::Result& GpuExec::Totals()
{
    return totals;
}

void GpuExec::ResetTotals()
{
    totals = {};

    for (Types::U32 index = 0; index < GpuExec::ISSUE_COUNT; ++index) issueLog[index] = 0u;
}

const char* GpuExec::IssueName(GpuExec::Issue issue)
{
    const Types::U32 index = static_cast<Types::U32>(issue);

    if (index >= GpuExec::ISSUE_COUNT) return "unknown";

    return ISSUE_NAMES[index];
}
