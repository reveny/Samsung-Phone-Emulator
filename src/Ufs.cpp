#include "Ufs.hpp"

#include "Clock.hpp"
#include "EfsOverlay.hpp"
#include "Gic.hpp"
#include "Log.hpp"
#include "Memory.hpp"
#include "Mmio.hpp"
#include "SocMap.hpp"
#include "Scm.hpp"
#include "UfsLayout.hpp"

#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

#include <fcntl.h>
#ifdef __linux__
#include <linux/falloc.h>
#endif
#include <pthread.h>
#include <unistd.h>

struct UfsLogicalUnit
{
    Types::U64 sizeBytes;
    Types::U64 blockCount;
    Types::U32 blockSize;
    bool present;
};

struct UfsState
{
    Types::U32 hcs;
    Types::U32 hce;
    Types::U32 hceShadow;
    bool hcePending;
    Types::U64 hceReadyNanos;
    Types::U32 is;
    Types::U32 ie;
    Types::U32 ahit;
    Types::U64 utrlba;
    Types::U32 utrldbr;
    Types::U32 utrlrsr;
    Types::U32 utrlcnr;
    Types::U64 utmrlba;
    Types::U32 utmrldbr;
    Types::U32 utmrlrsr;
    Types::U32 uiccmd;
    Types::U32 uiccmdarg1;
    Types::U32 uiccmdarg2;
    Types::U32 uiccmdarg3;
    Types::U32 sys1clk1us;
    Types::U32 cfg0;
    Types::U32 cfg1;
    Types::U32 cfg2;
    Types::U32 uniproCfg;
    UfsLogicalUnit lus[Ufs::MAX_LUNS];
    Types::U64 transfersCompleted;
    Types::U64 bytesRead;
    Types::U64 bytesWritten;
    Types::U32 iceCryptoCfg[Ufs::KEYSLOT_COUNT];
    Ufs::MibEntry mib[Ufs::MIB_STORE_SLOTS];
    Types::U32 inflight;
};

struct UfsTransfer
{
    Types::U32 slot;
    Types::GuestPhys utrdAddress;
    Types::U8 utrd[Ufs::UTRD_SIZE];
    bool fetched;
    bool counted;
    Types::U32 cryptoConfig;
    bool keyActive;
    Scm::IceKeySlot key;
    Types::U64 bytesRead;
    Types::U64 bytesWritten;
};

static UfsState state;
static std::mutex gQueueMutex;
static std::condition_variable gQueueWake;
static std::condition_variable gQueueIdle;
static std::deque<UfsTransfer> gQueue;
static std::thread gWorker;
static std::atomic<bool> gWorkerRunning{false};
static bool gWorkerStop;
static bool gWorkerBusy;
static std::atomic<Types::U64> gAsyncTransfers{0};
static std::atomic<Types::U64> gWorkerNanos{0};
static std::atomic<Types::U32> gQueuePeak{0};
static constexpr Types::U32 USAGE_PARTITIONS = 6;
static constexpr Types::U32 STALE_UIC_REPORT_LIMIT = 16;
static constexpr Types::U32 UNKNOWN_MIB_SLOTS = 64;
static Types::U32 gUnknownMibs[UNKNOWN_MIB_SLOTS];
static Types::U32 gUnknownMibCount = 0;
static Types::U32 gStaleUicReports = 0;
static Types::U32 gMaskedUicReports = 0;
static Types::U32 gLateUccsReports = 0;
static constexpr Types::U64 LATE_UCCS_NANOS = 100000000ull;
static std::atomic<Types::U64> gUicCommands{0};
static std::atomic<Types::U64> gPowerModeChanges{0};
static Types::U64 gUccsRaisedNanos = 0;
static Types::U32 gUccsCommand = 0;
static constexpr Types::U64 ZERO_PUNCH_BYTES = 16 * Ufs::DISCARD_ALIGNMENT;
static std::atomic<Types::U64> gDiscardedBytes{0};
static std::atomic<Types::U64> gPunchedBytes{0};
static std::atomic<Types::U64> gUnmapCommands{0};
static std::atomic<Types::U64> gUnsupportedCommands{0};
static Ufs::Config activeConfig;
static Irq::Line interruptLine = Irq::INVALID_LINE;
static std::atomic<bool> stateGuard{false};

static int backingFd = -1;
static bool backingReadOnly = false;
static char backingPathStorage[512];

static constexpr Types::U64 MAX_TRANSFER_BYTES = 8ull * 1024ull * 1024ull;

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

static Types::U32 LoadLe32(const Types::U8* bytes)
{
    return static_cast<Types::U32>(bytes[0]) | (static_cast<Types::U32>(bytes[1]) << 8) |
           (static_cast<Types::U32>(bytes[2]) << 16) | (static_cast<Types::U32>(bytes[3]) << 24);
}

static Types::U16 LoadLe16(const Types::U8* bytes)
{
    return static_cast<Types::U16>(static_cast<Types::U32>(bytes[0]) | (static_cast<Types::U32>(bytes[1]) << 8));
}

static void StoreLe32(Types::U8* bytes, Types::U32 value)
{
    bytes[0] = static_cast<Types::U8>(value & 0xFFu);
    bytes[1] = static_cast<Types::U8>((value >> 8) & 0xFFu);
    bytes[2] = static_cast<Types::U8>((value >> 16) & 0xFFu);
    bytes[3] = static_cast<Types::U8>((value >> 24) & 0xFFu);
}

static void StoreBe16(Types::U8* bytes, Types::U32 value)
{
    bytes[0] = static_cast<Types::U8>((value >> 8) & 0xFFu);
    bytes[1] = static_cast<Types::U8>(value & 0xFFu);
}

static void StoreBe32(Types::U8* bytes, Types::U32 value)
{
    bytes[0] = static_cast<Types::U8>((value >> 24) & 0xFFu);
    bytes[1] = static_cast<Types::U8>((value >> 16) & 0xFFu);
    bytes[2] = static_cast<Types::U8>((value >> 8) & 0xFFu);
    bytes[3] = static_cast<Types::U8>(value & 0xFFu);
}

static void StoreBe64(Types::U8* bytes, Types::U64 value)
{
    for (Types::U32 index = 0; index < 8; ++index)
    {
        bytes[index] = static_cast<Types::U8>((value >> ((7 - index) * 8)) & 0xFFull);
    }
}

static bool DmaRead(Types::GuestPhys address, void* destination, Types::U64 length)
{
    return Types::IsOk(Memory::ReadBlock(address, destination, length));
}

static bool DmaWrite(Types::GuestPhys address, const void* source, Types::U64 length)
{
    return Types::IsOk(Memory::WriteBlock(address, source, length));
}

static void UpdateIrq()
{
    if (interruptLine == Irq::INVALID_LINE) return;

    Irq::SetLevel(interruptLine, (state.is & state.ie) != 0);
}

static void MaybeCompleteHce()
{
    if (!state.hcePending) return;
    if (Clock::GuestNanos() < state.hceReadyNanos) return;

    state.hcePending = false;
    state.hce = state.hceShadow;
    state.hcs |= Ufs::HCS_DP | Ufs::HCS_UCRDY | Ufs::HCS_UTRLRDY | Ufs::HCS_UTMRLRDY;
}

static Types::U32 DmeGetAttribute(Types::U32 attribute)
{
    if (attribute == 0x1560) return 2;
    if (attribute == 0x1580) return 2;
    if (attribute == 0x1561) return 2;
    if (attribute == 0x1581) return 2;
    if (attribute == 0x1567) return 4;
    if (attribute == 0x1568) return 0;
    if (attribute == 0x1520) return 0;
    if (attribute == 0x1583) return 1;
    if (attribute == 0x1584) return 0;
    if (attribute == 0x1585) return 0;
    if (attribute == 0x1586) return 4;
    if (attribute == 0x1587) return 4;
    if (attribute == Ufs::MIB_PA_PWRMODE) return 4u | (4u << 4);
    if (attribute == 0x15AA) return 6;
    if (attribute == 0x15A8) return 10;
    if (attribute == 0x15A4) return 200;
    if (attribute == 0x0041) return 1;
    if (attribute == 0xD041) return 0;

    bool reported = false;
    for (Types::U32 index = 0; index < gUnknownMibCount && !reported; ++index) reported = gUnknownMibs[index] == attribute;
    if (!reported && gUnknownMibCount < UNKNOWN_MIB_SLOTS)
    {
        gUnknownMibs[gUnknownMibCount++] = attribute;
        LOG_INFO(Log::Category::Device, "ufs: DME_GET of unmodelled MIB 0x%04x answered 0", attribute);
    }

    return 0;
}

static Types::U32 MibKey(Types::U32 command, Types::U32 attribute, Types::U32 selector)
{
    const bool peer = command == Ufs::UIC_DME_PEER_GET || command == Ufs::UIC_DME_PEER_SET;

    return (peer ? Ufs::MIB_PEER_FLAG : 0u) | (selector << Ufs::MIB_SELECTOR_SHIFT) | attribute;
}

static Ufs::MibEntry* FindMib(Types::U32 key)
{
    for (Types::U32 slot = 0; slot < Ufs::MIB_STORE_SLOTS; ++slot)
    {
        if (state.mib[slot].used != 0 && state.mib[slot].key == key) return &state.mib[slot];
    }

    return nullptr;
}

static Types::U32 DmeGet(Types::U32 key, Types::U32 attribute)
{
    const Ufs::MibEntry* entry = FindMib(key);

    return entry != nullptr ? entry->value : DmeGetAttribute(attribute);
}

static void DmeSet(Types::U32 key, Types::U32 value)
{
    Ufs::MibEntry* entry = FindMib(key);

    for (Types::U32 slot = 0; entry == nullptr && slot < Ufs::MIB_STORE_SLOTS; ++slot)
    {
        if (state.mib[slot].used == 0) entry = &state.mib[slot];
    }

    if (entry == nullptr)
    {
        LOG_WARN(Log::Category::Device, "ufs: MIB store full, attribute key 0x%08x dropped", key);
        return;
    }

    entry->key = key;
    entry->value = value;
    entry->used = 1;
}

static void ProcessUicCommand()
{
    const Types::U32 command = state.uiccmd & 0xFFu;
    const Types::U32 attribute = (state.uiccmdarg1 >> 16) & 0xFFFFu;
    const Types::U32 selector = state.uiccmdarg1 & 0xFFFFu;
    const Types::U32 key = MibKey(command, attribute, selector);

    if ((state.is & state.ie & Ufs::IS_UCCS) != 0 && gStaleUicReports < STALE_UIC_REPORT_LIMIT)
    {
        ++gStaleUicReports;
        LOG_WARN(Log::Category::Device,
                 "ufs: uic command 0x%02x attr 0x%04x issued while the previous completion was never acknowledged "
                 "(raised %llu us ago by command 0x%02x) is=0x%08x ie=0x%08x line=%u",
                 command, attribute, static_cast<unsigned long long>((Clock::GuestNanos() - gUccsRaisedNanos) / 1000ull),
                 gUccsCommand, state.is, state.ie, (state.is & state.ie) != 0 ? 1u : 0u);
    }

    switch (command)
    {
        case Ufs::UIC_DME_GET:
        case Ufs::UIC_DME_PEER_GET:
            state.uiccmdarg2 = 0;
            state.uiccmdarg3 = DmeGet(key, attribute);
            break;
        case Ufs::UIC_DME_SET:
        case Ufs::UIC_DME_PEER_SET:
            state.uiccmdarg2 = 0;
            DmeSet(key, state.uiccmdarg3);
            if (attribute == Ufs::MIB_PA_PWRMODE)
            {
                gPowerModeChanges.fetch_add(1, std::memory_order_relaxed);
                state.is |= Ufs::IS_UPMS;
                state.hcs = (state.hcs & ~Ufs::HCS_UPMCRS_MASK) | Ufs::HCS_UPMCRS_PWR_LOCAL;
            }
            break;
        case Ufs::UIC_DME_POWERON:
        case Ufs::UIC_DME_POWEROFF:
        case Ufs::UIC_DME_ENABLE:
        case Ufs::UIC_DME_RESET:
        case Ufs::UIC_DME_ENDPOINTRESET:
            state.uiccmdarg2 = 0;
            break;
        case Ufs::UIC_DME_LINKSTARTUP:
            state.hcs |= Ufs::HCS_DP;
            state.is |= Ufs::IS_ULSS;
            state.uiccmdarg2 = 0;
            break;
        case Ufs::UIC_DME_HIBERNATE_ENTER:
            state.is |= Ufs::IS_UHES;
            state.uiccmdarg2 = 0;
            state.hcs = (state.hcs & ~Ufs::HCS_UPMCRS_MASK) | Ufs::HCS_UPMCRS_PWR_LOCAL;
            break;
        case Ufs::UIC_DME_HIBERNATE_EXIT:
            state.is |= Ufs::IS_UHXS;
            state.uiccmdarg2 = 0;
            state.hcs = (state.hcs & ~Ufs::HCS_UPMCRS_MASK) | Ufs::HCS_UPMCRS_PWR_LOCAL;
            break;
        default:
            LOG_WARN(Log::Category::Device, "ufs: unimplemented UIC command 0x%02x", command);
            break;
    }

    const bool powerControl = command == Ufs::UIC_DME_HIBERNATE_ENTER || command == Ufs::UIC_DME_HIBERNATE_EXIT ||
                              (command == Ufs::UIC_DME_SET && attribute == Ufs::MIB_PA_PWRMODE);
    if (!powerControl && (state.ie & Ufs::IS_UCCS) == 0 && gMaskedUicReports < STALE_UIC_REPORT_LIMIT)
    {
        ++gMaskedUicReports;
        LOG_WARN(Log::Category::Device, "ufs: uic command 0x%02x attr 0x%04x issued with its completion interrupt disabled is=0x%08x ie=0x%08x",
                 command, attribute, state.is, state.ie);
    }

    state.is |= Ufs::IS_UCCS;
    gUicCommands.fetch_add(1, std::memory_order_relaxed);
    gUccsRaisedNanos = Clock::GuestNanos();
    gUccsCommand = command;

    UpdateIrq();
}

static void SetSense(Types::U8* response, Types::U32& responseLength, Types::U32 senseKey, Types::U32 asc, Types::U32 ascq)
{
    Types::U8* sense = &response[34];

    response[7] = 0x02;
    response[10] = 0;
    response[11] = 18;
    response[32] = 0;
    response[33] = 18;

    std::memset(sense, 0, 18);
    sense[0] = 0x70;
    sense[2] = static_cast<Types::U8>(senseKey);
    sense[7] = 10;
    sense[12] = static_cast<Types::U8>(asc);
    sense[13] = static_cast<Types::U8>(ascq);

    responseLength = 52;
}

static bool IsWellKnownLun(Types::U32 lun)
{
    return lun == Ufs::WLUN_BOOT || lun == Ufs::WLUN_RPMB || lun == Ufs::WLUN_DEVICE || lun == Ufs::WLUN_REPORT_LUNS;
}

static bool ImageRead(Types::U64 offset, void* destination, Types::U64 length)
{
    if (backingFd < 0) return false;

    Types::U8* cursor = static_cast<Types::U8*>(destination);
    Types::U64 done = 0;

    while (done < length)
    {
        const ssize_t got = pread(backingFd, cursor + done, static_cast<std::size_t>(length - done),
                                  static_cast<off_t>(offset + done));
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) return false;
        if (got == 0)
        {
            std::memset(cursor + done, 0, static_cast<std::size_t>(length - done));
            return true;
        }

        done += static_cast<Types::U64>(got);
    }

    return true;
}

static bool BackingRead(Types::U64 offset, void* destination, Types::U64 length)
{
    if (!ImageRead(offset, destination, length)) return false;

    EfsOverlay::Patch(offset, destination, length);

    return true;
}

static bool OverlaySplit(Types::U64 offset, Types::U64 length, Types::U64& start, Types::U64& inside)
{
    if (!EfsOverlay::Active()) return false;

    const Types::U64 low = EfsOverlay::Offset();
    const Types::U64 high = low + EfsOverlay::Length();
    const Types::U64 reqEnd = length > ~Types::U64(0) - offset ? ~Types::U64(0) : offset + length;

    start = offset > low ? offset : low;

    const Types::U64 end = reqEnd < high ? reqEnd : high;

    if (end <= start) return false;

    inside = end - start;

    return true;
}

static bool HostWrite(Types::U64 offset, const void* source, Types::U64 length)
{
    const Types::U8* cursor = static_cast<const Types::U8*>(source);
    Types::U64 done = 0;

    while (done < length)
    {
        const ssize_t put = pwrite(backingFd, cursor + done, static_cast<std::size_t>(length - done),
                                   static_cast<off_t>(offset + done));
        if (put < 0 && errno == EINTR) continue;
        if (put <= 0)
        {
            LOG_ERROR(Log::Category::Device, "ufs: host write of %llu bytes at %llu failed (%s)",
                      static_cast<unsigned long long>(length - done), static_cast<unsigned long long>(offset + done),
                      put < 0 ? std::strerror(errno) : "no progress");
            return false;
        }

        done += static_cast<Types::U64>(put);
    }

    return true;
}

static bool PunchHole(Types::U64 offset, Types::U64 length)
{
#ifdef __APPLE__
    fpunchhole_t hole = {};
    hole.fp_offset = static_cast<off_t>(offset);
    hole.fp_length = static_cast<off_t>(length);

    return ::fcntl(backingFd, F_PUNCHHOLE, &hole) == 0;
#else
    return ::fallocate(backingFd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                       static_cast<off_t>(offset), static_cast<off_t>(length)) == 0;
#endif
}

static bool ZeroFill(Types::U64 offset, Types::U64 length)
{
    if (offset % Ufs::DISCARD_ALIGNMENT == 0 && length % Ufs::DISCARD_ALIGNMENT == 0 && PunchHole(offset, length)) return true;

    static const Types::U8 zeros[65536] = {};

    while (length)
    {
        const Types::U64 bytes = length < sizeof(zeros) ? length : sizeof(zeros);

        if (!HostWrite(offset, zeros, bytes)) return false;

        offset += bytes;
        length -= bytes;
    }

    return true;
}

static bool ImageWrite(Types::U64 offset, const void* source, Types::U64 length)
{
    const Types::U8* data = static_cast<const Types::U8*>(source);

    if (offset % Ufs::DISCARD_ALIGNMENT != 0 || length % Ufs::DISCARD_ALIGNMENT != 0)
    {
        if (!HostWrite(offset, data, length)) return false;
        UfsLayout::RecordWrite(offset, data, length);
        return true;
    }

    Types::U64 done = 0;

    while (done < length)
    {
        Types::U64 run = 0;
        const bool zero = UfsLayout::ZeroBlock(data + done);
        while (done + run < length && UfsLayout::ZeroBlock(data + done + run) == zero) run += Ufs::DISCARD_ALIGNMENT;

        const bool punch = zero && run >= ZERO_PUNCH_BYTES && PunchHole(offset + done, run);
        if (!punch && !HostWrite(offset + done, data + done, run)) return false;
        if (punch) gPunchedBytes.fetch_add(run, std::memory_order_relaxed);

        done += run;
    }

    UfsLayout::RecordWrite(offset, data, length);
    return true;
}

static bool BackingWrite(Types::U64 offset, const void* source, Types::U64 length)
{
    if (backingFd < 0) return false;
    if (backingReadOnly) return false;

    const Types::U8* data = static_cast<const Types::U8*>(source);
    Types::U64 start = 0;
    Types::U64 inside = 0;

    if (!OverlaySplit(offset, length, start, inside)) return ImageWrite(offset, data, length);

    const Types::U64 before = start - offset;
    const Types::U64 after = length - before - inside;

    if (before != 0 && !ImageWrite(offset, data, before)) return false;
    if (!EfsOverlay::Write(start, data + before, inside)) return false;

    UfsLayout::RecordWrite(start, data + before, inside);

    return after == 0 || ImageWrite(start + inside, data + before + inside, after);
}

static bool ImageDiscard(Types::U64 offset, Types::U64 length)
{
    if (length == 0) return true;
    if (!ZeroFill(offset, length)) return false;

    UfsLayout::RecordDiscard(offset, length);
    return true;
}

static bool BackingDiscard(Types::U64 offset, Types::U64 length)
{
    if (backingFd < 0 || backingReadOnly) return false;
    if (length == 0) return true;

    Types::U64 start = 0;
    Types::U64 inside = 0;

    if (!OverlaySplit(offset, length, start, inside)) return ImageDiscard(offset, length);

    const Types::U64 before = start - offset;

    if (!ImageDiscard(offset, before)) return false;
    if (!EfsOverlay::Discard(start, inside)) return false;

    UfsLayout::RecordDiscard(start, inside);

    return ImageDiscard(start + inside, length - before - inside);
}

static Types::U64 GatherFromPrdt(Types::GuestPhys ucdAddress, const Types::U8* utrd, Types::U8* buffer, Types::U64 byteLength)
{
    const Types::U16 prdtLength = LoadLe16(&utrd[28]);
    const Types::GuestPhys prdtBase = ucdAddress + static_cast<Types::U64>(LoadLe16(&utrd[30])) * 4ull;
    Types::U64 transferred = 0;

    for (Types::U32 entry = 0; entry < prdtLength && transferred < byteLength; ++entry)
    {
        Types::U8 descriptor[Ufs::PRDT_ENTRY_SIZE];
        if (!DmaRead(prdtBase + static_cast<Types::U64>(entry) * Ufs::PRDT_ENTRY_SIZE, descriptor, sizeof(descriptor))) break;

        const Types::GuestPhys address = (static_cast<Types::U64>(LoadLe32(&descriptor[4])) << 32) | LoadLe32(&descriptor[0]);
        const Types::U64 segment = static_cast<Types::U64>(LoadLe32(&descriptor[12]) & Ufs::PRDT_SIZE_MASK) + 1ull;
        const Types::U64 chunk = segment < byteLength - transferred ? segment : byteLength - transferred;

        if (!DmaRead(address, buffer + transferred, chunk)) break;

        transferred += chunk;
    }

    return transferred;
}

static Types::U64 ScatterToPrdt(Types::GuestPhys ucdAddress, const Types::U8* utrd, const Types::U8* buffer, Types::U64 byteLength)
{
    const Types::U16 prdtLength = LoadLe16(&utrd[28]);
    const Types::GuestPhys prdtBase = ucdAddress + static_cast<Types::U64>(LoadLe16(&utrd[30])) * 4ull;
    Types::U64 transferred = 0;

    for (Types::U32 entry = 0; entry < prdtLength && transferred < byteLength; ++entry)
    {
        Types::U8 descriptor[Ufs::PRDT_ENTRY_SIZE];
        if (!DmaRead(prdtBase + static_cast<Types::U64>(entry) * Ufs::PRDT_ENTRY_SIZE, descriptor, sizeof(descriptor))) break;

        const Types::GuestPhys address = (static_cast<Types::U64>(LoadLe32(&descriptor[4])) << 32) | LoadLe32(&descriptor[0]);
        const Types::U64 segment = static_cast<Types::U64>(LoadLe32(&descriptor[12]) & Ufs::PRDT_SIZE_MASK) + 1ull;
        const Types::U64 chunk = segment < byteLength - transferred ? segment : byteLength - transferred;

        if (!DmaWrite(address, buffer + transferred, chunk)) break;

        transferred += chunk;
    }

    return transferred;
}

static void BuildInquiryStandard(Types::U8* data)
{
    data[0] = 0x00;
    data[1] = 0x00;
    data[2] = 0x06;
    data[3] = 0x02;
    data[4] = 91;
    data[5] = 0x00;
    data[6] = 0x00;
    data[7] = 0x02;

    std::memcpy(&data[8], "SAMSUNG ", 8);
    std::memcpy(&data[16], "KLUDG4UHDC-B0E1 ", 16);
    std::memcpy(&data[32], "0100", 4);
}

static Types::U32 BuildInquiry(const Types::U8* cdb, Types::U8* data)
{
    const Types::U32 evpd = cdb[1] & 0x01u;
    const Types::U32 page = cdb[2];
    const Types::U32 allocation = (static_cast<Types::U32>(cdb[3]) << 8) | cdb[4];

    if (!evpd)
    {
        BuildInquiryStandard(data);

        return allocation < 96u ? allocation : 96u;
    }

    if (page == 0x00)
    {
        data[3] = 5;
        data[4] = 0x00;
        data[5] = 0x80;
        data[6] = 0x83;
        data[7] = 0xB0;
        data[8] = 0xB2;

        return allocation < 9u ? allocation : 9u;
    }

    if (page == 0x80)
    {
        data[1] = 0x80;
        data[3] = 16;
        std::memcpy(&data[4], "S5CZNG0X123456  ", 16);

        return allocation < 20u ? allocation : 20u;
    }

    if (page == 0x83)
    {
        data[1] = 0x83;
        data[3] = 12;
        data[4] = 0x02;
        data[5] = 0x01;
        data[7] = 8;
        std::memcpy(&data[8], "QEMUUFS0", 8);

        return allocation < 16u ? allocation : 16u;
    }

    if (page == 0xB0)
    {
        data[1] = 0xB0;
        data[3] = 60;
        data[10] = 0x01;
        StoreBe32(&data[20], 2048);
        StoreBe32(&data[24], 31);
        StoreBe32(&data[28], 1);

        return allocation < 64u ? allocation : 64u;
    }

    if (page == 0xB2)
    {
        data[1] = 0xB2;
        data[3] = 4;
        data[5] = 0x84;
        data[6] = 2;
        return allocation < 8u ? allocation : 8u;
    }

    return 0;
}

static bool Unmap(Types::GuestPhys ucdAddress, const Types::U8* utrd, const Types::U8* cdb, const UfsLogicalUnit& unit, Types::U32 lun)
{
    const Types::U32 length = (Types::U32(cdb[7]) << 8) | cdb[8];
    if (backingFd < 0 || backingReadOnly || cdb[1]) return false;
    if (!length) return true;
    Types::U8 parameters[512];
    if (length < 8 || length > sizeof(parameters) || GatherFromPrdt(ucdAddress, utrd, parameters, length) != length) return false;
    const Types::U32 dataLength = (Types::U32(parameters[0]) << 8) | parameters[1];
    const Types::U32 descriptorBytes = (Types::U32(parameters[2]) << 8) | parameters[3];
    if (descriptorBytes % 16 || descriptorBytes > length - 8 || dataLength + 2 != length || descriptorBytes + 8 != length)
        return false;
    Types::U64 starts[31];
    Types::U64 counts[31];
    Types::U64 total = 0;
    const Types::U32 descriptors = descriptorBytes / 16;
    for (Types::U32 index = 0; index < descriptors; ++index)
    {
        const Types::U8* descriptor = parameters + 8 + index * 16;
        Types::U64 start = 0;
        Types::U64 count = 0;
        for (Types::U32 byte = 0; byte < 8; ++byte) start = (start << 8) | descriptor[byte];
        for (Types::U32 byte = 8; byte < 12; ++byte) count = (count << 8) | descriptor[byte];
        if (unit.blockSize == 0 || start > unit.blockCount || count > unit.blockCount - start ||
            start > ~Types::U64(0) / unit.blockSize || count > ~Types::U64(0) / unit.blockSize || count > 2048 - total)
            return false;
        total += count;
        starts[index] = start;
        counts[index] = count;
    }
    for (Types::U32 index = 0; index < descriptors; ++index)
    {
        const bool discarded = UfsLayout::Active() ? UfsLayout::Discard(lun, starts[index], counts[index], BackingDiscard)
                                                   : BackingDiscard(starts[index] * unit.blockSize, counts[index] * unit.blockSize);
        if (!discarded) return false;
        gDiscardedBytes.fetch_add(counts[index] * unit.blockSize, std::memory_order_relaxed);
    }
    gUnmapCommands.fetch_add(1, std::memory_order_relaxed);
    return true;
}

static Types::U8* TransferBuffer(Types::U64 bytes)
{
    thread_local std::vector<Types::U8> buffer;

    if (buffer.size() < bytes) buffer.resize(static_cast<std::size_t>(bytes));

    return buffer.data();
}

static bool TransformTransfer(const UfsTransfer& transfer, Types::U8* data, Types::U64 length, bool encrypt)
{
    const Types::U8* utrd = transfer.utrd;
    const Types::U32 header = LoadLe32(utrd);

    if ((header & Ufs::UTRD_CRYPTO_ENABLE) == 0) return true;

    const Types::U32 slot = header & Ufs::UTRD_CRYPTO_SLOT_MASK;

    if (slot >= Ufs::KEYSLOT_COUNT) return false;

    const Types::U32 config = transfer.cryptoConfig;
    const Types::U32 dataUnitBytes = (config & 0xFF) * 512;
    const Types::U64 dataUnit = LoadLe32(utrd + 4) | (Types::U64(LoadLe32(utrd + 12)) << 32);

    if ((config & 0x80000000) == 0 || (config & 0x7FFFFF00) != 0) return false;
    if (!transfer.keyActive) return false;

    return Scm::IceTransformKey(transfer.key, dataUnit, dataUnitBytes, data, length, encrypt);
}

static void HandleScsiCommand(UfsTransfer& transfer, Types::GuestPhys ucdAddress, const Types::U8* upiu)
{
    Types::U8* utrd = transfer.utrd;
    const Types::U32 addressedLun = upiu[2];
    const Types::U32 lun = (addressedLun == Ufs::WLUN_BOOT && UfsLayout::Active()) ? UfsLayout::BOOT_LUN : addressedLun;
    const Types::U8 taskTag = upiu[3];
    const Types::U8* cdb = &upiu[16];
    const Types::U32 command = cdb[0];

    Types::U8 response[256];
    Types::U8 data[512];
    Types::U32 responseLength = 32;
    Types::U32 dataLength = 0;
    bool handledTransfer = false;

    std::memset(response, 0, sizeof(response));
    std::memset(data, 0, sizeof(data));

    response[0] = static_cast<Types::U8>(Ufs::UPIU_RESPONSE);
    response[2] = static_cast<Types::U8>(addressedLun);
    response[3] = taskTag;

    const bool wellKnown = IsWellKnownLun(lun);

    if (!wellKnown && (lun >= Ufs::NUM_LUNS || !state.lus[lun].present))
    {
        SetSense(response, responseLength, Ufs::SENSE_KEY_ILLEGAL_REQUEST, Ufs::ASC_LU_NOT_SUPPORTED, 0x00);
    }
    else
    {
        const UfsLogicalUnit& unit = wellKnown ? state.lus[0] : state.lus[lun];

        switch (command)
        {
            case Ufs::SCSI_TEST_UNIT_READY:
            case Ufs::SCSI_START_STOP:
            case Ufs::SCSI_SYNCHRONIZE_CACHE:
                break;
            case Ufs::SCSI_UNMAP:
                if (wellKnown || !Unmap(ucdAddress, utrd, cdb, unit, lun))
                    SetSense(response, responseLength, Ufs::SENSE_KEY_ILLEGAL_REQUEST, Ufs::ASC_INVALID_FIELD_IN_CDB, 0x00);
                break;
            case Ufs::SCSI_INQUIRY:
                dataLength = BuildInquiry(cdb, data);
                if (dataLength == 0)
                {
                    SetSense(response, responseLength, Ufs::SENSE_KEY_ILLEGAL_REQUEST, Ufs::ASC_INVALID_FIELD_IN_CDB, 0x00);
                }
                break;
            case Ufs::SCSI_REQUEST_SENSE:
                data[0] = 0x70;
                data[7] = 10;
                dataLength = cdb[4] < 18u ? cdb[4] : 18u;
                break;
            case Ufs::SCSI_READ_CAPACITY_10:
            {
                const Types::U64 lastBlock = unit.blockCount > 0 ? unit.blockCount - 1ull : 0ull;
                const Types::U32 reported = lastBlock > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<Types::U32>(lastBlock);

                StoreBe32(&data[0], reported);
                StoreBe32(&data[4], unit.blockSize);
                dataLength = 8;
                break;
            }
            case Ufs::SCSI_READ_CAPACITY_16:
            {
                const Types::U64 lastBlock = unit.blockCount > 0 ? unit.blockCount - 1ull : 0ull;
                const Types::U32 allocation = (static_cast<Types::U32>(cdb[10]) << 24) | (static_cast<Types::U32>(cdb[11]) << 16) |
                                              (static_cast<Types::U32>(cdb[12]) << 8) | cdb[13];

                StoreBe64(&data[0], lastBlock);
                StoreBe32(&data[8], unit.blockSize);
                data[14] = 0xC0;
                dataLength = allocation < 32u ? allocation : 32u;
                break;
            }
            case Ufs::SCSI_MODE_SENSE_6:
                data[0] = 3;
                dataLength = cdb[4] < 4u ? cdb[4] : 4u;
                break;
            case Ufs::SCSI_MODE_SENSE_10:
            {
                const Types::U32 allocation = (static_cast<Types::U32>(cdb[7]) << 8) | cdb[8];

                data[1] = 6;
                dataLength = allocation < 8u ? allocation : 8u;
                break;
            }
            case Ufs::SCSI_REPORT_LUNS:
            {
                const Types::U32 allocation = (static_cast<Types::U32>(cdb[6]) << 24) | (static_cast<Types::U32>(cdb[7]) << 16) |
                                              (static_cast<Types::U32>(cdb[8]) << 8) | cdb[9];
                Types::U32 present = 0;

                for (Types::U32 index = 0; index < Ufs::NUM_LUNS; ++index)
                {
                    if (!state.lus[index].present) continue;

                    data[8 + present * 8] = 0;
                    data[8 + present * 8 + 1] = static_cast<Types::U8>(index);
                    ++present;
                }

                const Types::U32 listLength = present * 8;

                StoreBe32(&data[0], listLength);
                dataLength = (8u + listLength) < allocation ? (8u + listLength) : allocation;
                break;
            }
            case Ufs::SCSI_READ_10:
            case Ufs::SCSI_READ_16:
            case Ufs::SCSI_WRITE_10:
            case Ufs::SCSI_WRITE_16:
            {
                const bool isWrite = command == Ufs::SCSI_WRITE_10 || command == Ufs::SCSI_WRITE_16;
                const bool isSixteen = command == Ufs::SCSI_READ_16 || command == Ufs::SCSI_WRITE_16;

                if (wellKnown)
                {
                    LOG_WARN(Log::Category::Device, "ufs: %s rejected on well-known lun 0x%02x", isWrite ? "write" : "read", lun);
                    SetSense(response, responseLength, Ufs::SENSE_KEY_ILLEGAL_REQUEST, Ufs::ASC_INVALID_OPCODE, 0x00);
                    break;
                }

                Types::U64 lba = 0;
                Types::U64 transferBlocks = 0;

                if (isSixteen)
                {
                    for (Types::U32 index = 0; index < 8; ++index)
                    {
                        lba = (lba << 8) | cdb[2 + index];
                    }

                    transferBlocks = (static_cast<Types::U32>(cdb[10]) << 24) | (static_cast<Types::U32>(cdb[11]) << 16) |
                                     (static_cast<Types::U32>(cdb[12]) << 8) | cdb[13];
                }
                else
                {
                    lba = (static_cast<Types::U32>(cdb[2]) << 24) | (static_cast<Types::U32>(cdb[3]) << 16) |
                          (static_cast<Types::U32>(cdb[4]) << 8) | cdb[5];
                    transferBlocks = (static_cast<Types::U32>(cdb[7]) << 8) | cdb[8];
                }

                if (backingFd < 0)
                {
                    SetSense(response, responseLength, Ufs::SENSE_KEY_ILLEGAL_REQUEST, Ufs::ASC_LU_NOT_SUPPORTED, 0x00);
                    break;
                }

                if (unit.blockSize == 0 || lba > unit.blockCount || transferBlocks > unit.blockCount - lba ||
                    lba > ~Types::U64(0) / unit.blockSize || transferBlocks > ~Types::U64(0) / unit.blockSize)
                {
                    LOG_WARN(Log::Category::Device, "ufs: %s out of range lba=%llu len=%llu blocks=%llu",
                             isWrite ? "write" : "read", static_cast<unsigned long long>(lba),
                             static_cast<unsigned long long>(transferBlocks),
                             static_cast<unsigned long long>(unit.blockCount));
                    SetSense(response, responseLength, Ufs::SENSE_KEY_ILLEGAL_REQUEST, Ufs::ASC_LBA_OUT_OF_RANGE, 0x00);
                    break;
                }

                const Types::U64 byteOffset = lba * unit.blockSize;
                const Types::U64 byteLength = transferBlocks * unit.blockSize;

                handledTransfer = true;

                if (byteLength == 0) break;

                if (byteLength > MAX_TRANSFER_BYTES)
                {
                    LOG_ERROR(Log::Category::Device, "ufs: transfer of %llu bytes exceeds the model limit",
                              static_cast<unsigned long long>(byteLength));
                    SetSense(response, responseLength, Ufs::SENSE_KEY_ILLEGAL_REQUEST, Ufs::ASC_INVALID_FIELD_IN_CDB, 0x00);
                    break;
                }

                Types::U8* buffer = TransferBuffer(byteLength);

                if (isWrite)
                {
                    const Types::U64 gathered = GatherFromPrdt(ucdAddress, utrd, buffer, byteLength);

                    if (gathered != byteLength)
                    {
                        LOG_ERROR(Log::Category::Device, "ufs: write prdt supplied %llu of %llu bytes, refusing the transfer",
                                  static_cast<unsigned long long>(gathered), static_cast<unsigned long long>(byteLength));
                        SetSense(response, responseLength, Ufs::SENSE_KEY_ILLEGAL_REQUEST, Ufs::ASC_INVALID_FIELD_IN_CDB, 0x00);
                        break;
                    }

                    const bool transformed = TransformTransfer(transfer, buffer, byteLength, true);
                    const bool stored = transformed && (UfsLayout::Active() ? UfsLayout::Write(lun, lba, transferBlocks, buffer, BackingWrite)
                                                                            : BackingWrite(byteOffset, buffer, byteLength));

                    if (!stored)
                    {
                        SetSense(response, responseLength, Ufs::SENSE_KEY_MEDIUM_ERROR, Ufs::ASC_WRITE_FAULT, 0x00);
                        break;
                    }

                    transfer.bytesWritten += byteLength;
                }
                else
                {
                    const bool loaded = UfsLayout::Active() ? UfsLayout::Read(lun, lba, transferBlocks, buffer, BackingRead)
                                                            : BackingRead(byteOffset, buffer, byteLength);

                    if (!loaded)
                    {
                        SetSense(response, responseLength, Ufs::SENSE_KEY_MEDIUM_ERROR, Ufs::ASC_UNRECOVERED_READ_ERROR, 0x00);
                        break;
                    }

                    if (!TransformTransfer(transfer, buffer, byteLength, false))
                    {
                        SetSense(response, responseLength, Ufs::SENSE_KEY_MEDIUM_ERROR, Ufs::ASC_UNRECOVERED_READ_ERROR, 0x00);
                        break;
                    }

                    const Types::U64 scattered = ScatterToPrdt(ucdAddress, utrd, buffer, byteLength);

                    if (scattered != byteLength)
                    {
                        LOG_WARN(Log::Category::Device, "ufs: read prdt accepted %llu of %llu bytes",
                                 static_cast<unsigned long long>(scattered), static_cast<unsigned long long>(byteLength));
                    }

                    transfer.bytesRead += scattered;
                }

                break;
            }
            default:
                LOG_WARN(Log::Category::Device, "ufs: unimplemented scsi command 0x%02x on lun %u", command, lun);
                gUnsupportedCommands.fetch_add(1, std::memory_order_relaxed);
                SetSense(response, responseLength, Ufs::SENSE_KEY_ILLEGAL_REQUEST, Ufs::ASC_INVALID_OPCODE, 0x00);
                break;
        }
    }

    DmaWrite(ucdAddress + static_cast<Types::U64>(LoadLe16(&utrd[26])) * 4ull, response, responseLength);

    if (!handledTransfer && dataLength > 0 && LoadLe16(&utrd[28]) > 0)
    {
        ScatterToPrdt(ucdAddress, utrd, data, dataLength);
    }

    StoreLe32(&utrd[8], Ufs::OCS_SUCCESS);
}

static Types::U32 BuildDeviceDescriptor(Types::U8* descriptor)
{
    descriptor[0] = static_cast<Types::U8>(Ufs::DESC_LEN_DEVICE);
    descriptor[1] = static_cast<Types::U8>(Ufs::DESC_IDN_DEVICE);
    descriptor[2] = 0x10;
    descriptor[3] = 0x03;
    descriptor[6] = static_cast<Types::U8>(Ufs::NUM_LUNS);
    if (UfsLayout::Active()) descriptor[Ufs::DEVICE_BOOT_ENABLE_OFFSET] = 0x01;
    StoreBe16(&descriptor[Ufs::DEVICE_SPEC_VERSION_OFFSET], Ufs::SPEC_VERSION_UFS_4_0);
    descriptor[19] = 0x01;
    descriptor[24] = 0x01;
    descriptor[25] = 0xCE;
    descriptor[Ufs::DEVICE_UD0_BASE_OFFSET_OFFSET] = static_cast<Types::U8>(Ufs::CONFIG_HEADER_BYTES);
    descriptor[Ufs::DEVICE_UD_CONFIG_LENGTH_OFFSET] = static_cast<Types::U8>(Ufs::CONFIG_UNIT_BYTES);
    descriptor[32] = 0x08;
    descriptor[35] = 0x01;
    StoreBe32(&descriptor[Ufs::DEVICE_EXT_FEATURES_OFFSET], Ufs::EXT_FEATURE_WRITE_BOOSTER);
    descriptor[Ufs::DEVICE_WB_PRESERVE_USER_SPACE_OFFSET] = 0x01;
    descriptor[Ufs::DEVICE_WB_BUFFER_TYPE_OFFSET] = static_cast<Types::U8>(Ufs::WB_BUFFER_TYPE_SHARED);
    StoreBe32(&descriptor[Ufs::DEVICE_WB_SHARED_ALLOC_UNITS_OFFSET], Ufs::WB_ALLOC_UNITS);

    return Ufs::DESC_LEN_DEVICE;
}

static Types::U32 BuildGeometryDescriptor(Types::U8* descriptor)
{
    descriptor[0] = static_cast<Types::U8>(Ufs::DESC_LEN_GEOMETRY);
    descriptor[1] = static_cast<Types::U8>(Ufs::DESC_IDN_GEOMETRY);

    Types::U64 rawUnits = 0;

    for (Types::U32 index = 0; index < Ufs::NUM_LUNS; ++index)
    {
        if (state.lus[index].present) rawUnits += state.lus[index].blockCount * (Ufs::BLOCK_SIZE / Ufs::RAW_CAPACITY_UNIT_BYTES);
    }

    StoreBe64(&descriptor[Ufs::GEOMETRY_RAW_CAPACITY_OFFSET], rawUnits);
    descriptor[Ufs::GEOMETRY_MAX_NUM_LU_OFFSET] = static_cast<Types::U8>(Ufs::GEOMETRY_MAX_NUM_LU_EIGHT);
    descriptor[15] = 0x10;
    descriptor[17] = 0x01;
    descriptor[Ufs::GEOMETRY_MIN_ADDR_BLOCK_SIZE_OFFSET] = static_cast<Types::U8>(Ufs::BLOCK_SIZE / Ufs::RAW_CAPACITY_UNIT_BYTES);
    descriptor[23] = 0x01;
    descriptor[26] = 0x01;
    descriptor[29] = 0x03;
    descriptor[31] = 0x8F;
    descriptor[35] = 0x20;
    descriptor[36] = 0x01;
    descriptor[41] = 0x20;
    descriptor[42] = 0x01;
    StoreBe32(&descriptor[Ufs::GEOMETRY_WB_MAX_ALLOC_UNITS_OFFSET], Ufs::WB_ALLOC_UNITS);
    descriptor[Ufs::GEOMETRY_WB_MAX_LUS_OFFSET] = 0x01;
    descriptor[Ufs::GEOMETRY_WB_CAP_ADJ_FACTOR_OFFSET] = static_cast<Types::U8>(Ufs::WB_CAP_ADJ_FACTOR);
    descriptor[Ufs::GEOMETRY_WB_REDUCTION_TYPES_OFFSET] = 0x01;
    descriptor[Ufs::GEOMETRY_WB_BUFFER_TYPES_OFFSET] = static_cast<Types::U8>(Ufs::WB_BUFFER_TYPE_SHARED);

    return Ufs::DESC_LEN_GEOMETRY;
}

static Types::U32 BuildUnitDescriptor(Types::U8* descriptor, Types::U32 index)
{
    descriptor[0] = static_cast<Types::U8>(Ufs::DESC_LEN_UNIT);
    descriptor[1] = static_cast<Types::U8>(Ufs::DESC_IDN_UNIT);
    descriptor[2] = static_cast<Types::U8>(index);
    descriptor[3] = 0x01;
    descriptor[5] = 0x02;
    descriptor[10] = 0x0C;
    descriptor[21] = 0x10;
    descriptor[31] = 0x01;

    if (index < Ufs::NUM_LUNS)
    {
        if (!state.lus[index].present) descriptor[3] = 0x00;

        StoreBe64(&descriptor[11], state.lus[index].blockCount);
    }

    if (UfsLayout::Active() && (index == Ufs::BOOT_LUN_A || index == Ufs::BOOT_LUN_B))
    {
        descriptor[Ufs::UNIT_BOOT_LUN_ID_OFFSET] = static_cast<Types::U8>(index);
    }

    return Ufs::DESC_LEN_UNIT;
}

static Types::U32 BuildConfigurationDescriptor(Types::U8* descriptor)
{
    descriptor[0] = static_cast<Types::U8>(Ufs::DESC_LEN_CONFIGURATION);
    descriptor[1] = static_cast<Types::U8>(Ufs::DESC_IDN_CONFIGURATION);
    descriptor[Ufs::CONFIG_BOOT_ENABLE_OFFSET] = 0x01;

    for (Types::U32 index = 0; index < Ufs::CONFIG_UNIT_COUNT && index < Ufs::NUM_LUNS; ++index)
    {
        if (!state.lus[index].present) continue;

        Types::U8* unit = &descriptor[Ufs::CONFIG_HEADER_BYTES + index * Ufs::CONFIG_UNIT_BYTES];
        const Types::U64 bytes = state.lus[index].blockCount * Ufs::BLOCK_SIZE;
        const Types::U64 units = (bytes + Ufs::ALLOCATION_UNIT_BYTES - 1) / Ufs::ALLOCATION_UNIT_BYTES;

        unit[Ufs::CONFIG_UNIT_LU_ENABLE] = 0x01;
        StoreBe32(&unit[Ufs::CONFIG_UNIT_ALLOC_UNITS], static_cast<Types::U32>(units));
        unit[Ufs::CONFIG_UNIT_LOGICAL_BLOCK_SIZE] = static_cast<Types::U8>(Ufs::LOGICAL_BLOCK_SIZE_4K);

        if (UfsLayout::Active() && (index == Ufs::BOOT_LUN_A || index == Ufs::BOOT_LUN_B))
        {
            unit[Ufs::CONFIG_UNIT_BOOT_LUN_ID] = static_cast<Types::U8>(index);
        }
    }

    return Ufs::DESC_LEN_CONFIGURATION;
}

static Types::U32 BuildDescriptor(Types::U32 idn, Types::U32 index, Types::U8* descriptor)
{
    if (idn == Ufs::DESC_IDN_DEVICE) return BuildDeviceDescriptor(descriptor);
    if (idn == Ufs::DESC_IDN_GEOMETRY) return BuildGeometryDescriptor(descriptor);
    if (idn == Ufs::DESC_IDN_UNIT) return BuildUnitDescriptor(descriptor, index);

    if (idn == Ufs::DESC_IDN_CONFIGURATION) return BuildConfigurationDescriptor(descriptor);

    if (idn == Ufs::DESC_IDN_POWER)
    {
        descriptor[0] = static_cast<Types::U8>(Ufs::DESC_LEN_POWER);
        descriptor[1] = static_cast<Types::U8>(Ufs::DESC_IDN_POWER);

        return Ufs::DESC_LEN_POWER;
    }

    if (idn == Ufs::DESC_IDN_HEALTH)
    {
        descriptor[0] = static_cast<Types::U8>(Ufs::DESC_LEN_HEALTH);
        descriptor[1] = static_cast<Types::U8>(Ufs::DESC_IDN_HEALTH);
        descriptor[3] = 0x01;
        descriptor[4] = 0x01;

        return Ufs::DESC_LEN_HEALTH;
    }

    if (idn == Ufs::DESC_IDN_STRING)
    {
        descriptor[0] = static_cast<Types::U8>(Ufs::DESC_LEN_STRING);
        descriptor[1] = static_cast<Types::U8>(Ufs::DESC_IDN_STRING);

        return Ufs::DESC_LEN_STRING;
    }

    LOG_WARN(Log::Category::Device, "ufs: unknown descriptor idn 0x%02x", idn);

    descriptor[0] = 2;
    descriptor[1] = static_cast<Types::U8>(idn);

    return 2;
}

static Types::U32 ReadAttribute(Types::U32 idn)
{
    if (idn == Ufs::ATTR_WB_AVAILABLE_BUFFER) return Ufs::WB_AVAILABLE_FULL;
    if (idn == Ufs::ATTR_WB_LIFETIME_ESTIMATE) return Ufs::WB_LIFETIME_NEW;
    if (idn == Ufs::ATTR_WB_CURRENT_BUFFER) return Ufs::WB_ALLOC_UNITS;
    if (idn == Ufs::ATTR_BOOT_LUN_ENABLE && UfsLayout::Active()) return UfsLayout::BOOT_LUN;

    return 0;
}

static void HandleQuery(Types::U8* utrd, Types::GuestPhys ucdAddress, const Types::U8* upiu)
{
    const Types::U8 taskTag = upiu[3];
    const Types::U32 opcode = upiu[12];
    const Types::U32 idn = upiu[13];
    const Types::U32 index = upiu[14];
    const Types::U32 selector = upiu[15];
    const Types::U32 requested = (static_cast<Types::U32>(upiu[18]) << 8) | upiu[19];

    Types::U8 response[512];
    Types::U32 responseLength = 32;

    std::memset(response, 0, sizeof(response));

    response[0] = static_cast<Types::U8>(Ufs::UPIU_QUERY_RSP);
    response[3] = taskTag;
    response[12] = static_cast<Types::U8>(opcode);
    response[13] = static_cast<Types::U8>(idn);
    response[14] = static_cast<Types::U8>(index);
    response[15] = static_cast<Types::U8>(selector);

    switch (opcode)
    {
        case Ufs::QUERY_NOP:
        case Ufs::QUERY_WRITE_DESC:
        case Ufs::QUERY_WRITE_ATTR:
        case Ufs::QUERY_SET_FLAG:
        case Ufs::QUERY_CLEAR_FLAG:
        case Ufs::QUERY_TOGGLE_FLAG:
            break;
        case Ufs::QUERY_READ_DESC:
        {
            const Types::U32 length = BuildDescriptor(idn, index, &response[32]);
            const Types::U32 maxPayload = static_cast<Types::U32>(sizeof(response) - 32);
            const Types::U32 bounded = length <= maxPayload ? length : maxPayload;
            const Types::U32 reported = (requested > 0 && requested < bounded) ? requested : bounded;

            responseLength = 32 + reported;
            StoreBe16(&response[18], reported);
            StoreBe16(&response[10], reported);
            break;
        }
        case Ufs::QUERY_READ_ATTR:
            StoreBe32(&response[20], ReadAttribute(idn));
            break;
        case Ufs::QUERY_READ_FLAG:
            response[23] = 0;
            break;
        default:
            LOG_WARN(Log::Category::Device, "ufs: unknown query opcode 0x%02x", opcode);
            response[8] = 0x01;
            break;
    }

    DmaWrite(ucdAddress + static_cast<Types::U64>(LoadLe16(&utrd[26])) * 4ull, response, responseLength);

    StoreLe32(&utrd[8], Ufs::OCS_SUCCESS);
}

static void HandleNopOut(Types::U8* utrd, Types::GuestPhys ucdAddress, const Types::U8* upiu)
{
    Types::U8 response[32];

    std::memset(response, 0, sizeof(response));
    response[0] = static_cast<Types::U8>(Ufs::UPIU_NOP_IN);
    response[3] = upiu[3];

    DmaWrite(ucdAddress + static_cast<Types::U64>(LoadLe16(&utrd[26])) * 4ull, response, sizeof(response));

    StoreLe32(&utrd[8], Ufs::OCS_SUCCESS);
}

static void PrepareTransfer(Types::U32 slot, UfsTransfer& transfer)
{
    std::memset(&transfer, 0, sizeof(transfer));
    transfer.slot = slot;
    transfer.utrdAddress = state.utrlba + static_cast<Types::U64>(slot) * Ufs::UTRD_SIZE;
    transfer.fetched = DmaRead(transfer.utrdAddress, transfer.utrd, sizeof(transfer.utrd));

    if (!transfer.fetched) return;

    const Types::U32 header = LoadLe32(transfer.utrd);
    const Types::U32 keyslot = header & Ufs::UTRD_CRYPTO_SLOT_MASK;

    if ((header & Ufs::UTRD_CRYPTO_ENABLE) == 0 || keyslot >= Ufs::KEYSLOT_COUNT) return;

    transfer.cryptoConfig = state.iceCryptoCfg[keyslot];
    transfer.keyActive = Scm::ReadIceSlot(Scm::IceMapSlot(keyslot), transfer.key);
}

static void ExecuteTransfer(UfsTransfer& transfer)
{
    Types::U8 upiu[Ufs::UPIU_BUFFER_SIZE];
    Types::U8* utrd = transfer.utrd;

    if (!transfer.fetched)
    {
        LOG_ERROR(Log::Category::Device, "ufs: utrd fetch failed for slot %u", transfer.slot);
        return;
    }

    const Types::GuestPhys ucdAddress = (static_cast<Types::U64>(LoadLe32(&utrd[20])) << 32) | LoadLe32(&utrd[16]);

    std::memset(upiu, 0, sizeof(upiu));

    if (!DmaRead(ucdAddress, upiu, sizeof(upiu)))
    {
        LOG_ERROR(Log::Category::Device, "ufs: command descriptor fetch failed for slot %u", transfer.slot);
        StoreLe32(&utrd[8], Ufs::OCS_INVALID_CMD_TABLE_ATTR);
        DmaWrite(transfer.utrdAddress, utrd, sizeof(transfer.utrd));
        return;
    }

    switch (upiu[0])
    {
        case Ufs::UPIU_NOP_OUT:
            HandleNopOut(utrd, ucdAddress, upiu);
            break;
        case Ufs::UPIU_COMMAND:
            HandleScsiCommand(transfer, ucdAddress, upiu);
            break;
        case Ufs::UPIU_QUERY_REQ:
            HandleQuery(utrd, ucdAddress, upiu);
            break;
        default:
            LOG_WARN(Log::Category::Device, "ufs: unimplemented upiu transaction 0x%02x", upiu[0]);
            StoreLe32(&utrd[8], Ufs::OCS_INVALID_CMD_TABLE_ATTR);
            break;
    }

    DmaWrite(transfer.utrdAddress, utrd, sizeof(transfer.utrd));
    transfer.counted = true;
}

static void CompleteTransfer(const UfsTransfer& transfer)
{
    const Types::U32 bit = 1u << transfer.slot;

    state.utrldbr &= ~bit;
    state.inflight &= ~bit;
    state.utrlcnr |= bit;
    state.is |= Ufs::IS_UTRCS;
    state.bytesRead += transfer.bytesRead;
    state.bytesWritten += transfer.bytesWritten;
    if (transfer.counted) ++state.transfersCompleted;

    UpdateIrq();
}

static void Enqueue(const UfsTransfer& transfer)
{
    {
        std::lock_guard<std::mutex> lock(gQueueMutex);
        gQueue.push_back(transfer);
        const Types::U32 depth = static_cast<Types::U32>(gQueue.size());
        if (depth > gQueuePeak.load(std::memory_order_relaxed)) gQueuePeak.store(depth, std::memory_order_relaxed);
    }
    gQueueWake.notify_one();
}

static void ProcessDoorbell()
{
    Types::U32 pending = state.utrldbr & ~state.inflight;
    const bool queued = gWorkerRunning.load(std::memory_order_acquire);

    for (Types::U32 slot = 0; slot < Ufs::MAX_SLOTS && pending != 0; ++slot)
    {
        if ((pending & (1u << slot)) == 0) continue;

        pending &= ~(1u << slot);

        UfsTransfer transfer;
        PrepareTransfer(slot, transfer);

        if (queued)
        {
            state.inflight |= 1u << slot;
            Enqueue(transfer);
            continue;
        }

        ExecuteTransfer(transfer);
        CompleteTransfer(transfer);
    }
}

static Types::U64 MonotonicNanos()
{
    struct timespec now = {};
    clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<Types::U64>(now.tv_sec) * 1000000000ull + now.tv_nsec;
}

static void WorkerLoop()
{
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
#endif
#ifdef __APPLE__
    pthread_setname_np("ufs-io");
#else
    pthread_setname_np(pthread_self(), "ufs-io");
#endif

    std::unique_lock<std::mutex> lock(gQueueMutex);

    while (true)
    {
        gQueueWake.wait(lock, []() { return gWorkerStop || !gQueue.empty(); });

        if (gQueue.empty()) break;

        UfsTransfer transfer = gQueue.front();
        gQueue.pop_front();
        gWorkerBusy = true;
        lock.unlock();

        const Types::U64 started = MonotonicNanos();
        ExecuteTransfer(transfer);
        AcquireGuard();
        CompleteTransfer(transfer);
        ReleaseGuard();
        gWorkerNanos.fetch_add(MonotonicNanos() - started, std::memory_order_relaxed);
        gAsyncTransfers.fetch_add(1, std::memory_order_relaxed);

        lock.lock();
        gWorkerBusy = false;
        if (gQueue.empty()) gQueueIdle.notify_all();
    }

    gWorkerBusy = false;
    gQueueIdle.notify_all();
}

static bool DrainsQueue(Types::U64 offset)
{
    return offset == Ufs::REG_UTRLCLR || offset == Ufs::REG_UTRLRSR || offset == Ufs::REG_HCE;
}

static void ProcessTaskRequest(Types::U32 slot)
{
    Types::U8 utmrd[Ufs::UTMRD_SIZE];

    const Types::GuestPhys address = state.utmrlba + static_cast<Types::U64>(slot) * Ufs::UTMRD_SIZE;

    if (!DmaRead(address, utmrd, sizeof(utmrd))) return;

    std::memcpy(&utmrd[48], &utmrd[16], 32);
    utmrd[48] = static_cast<Types::U8>(Ufs::UPIU_TASK_MGMT_RSP);
    std::memset(&utmrd[48 + 12], 0, 4);
    std::memset(&utmrd[48 + 16], 0, 4);
    StoreLe32(&utmrd[8], Ufs::OCS_SUCCESS);

    DmaWrite(address, utmrd, sizeof(utmrd));
}

static Types::U64 ReadLocked(Types::U64 offset)
{
    switch (offset)
    {
        case Ufs::REG_CAP: return Ufs::CAP_VALUE;
        case Ufs::REG_VER: return Ufs::VER_VALUE;
        case Ufs::REG_HCPID: return Ufs::HCPID_VALUE;
        case Ufs::REG_HCMID: return Ufs::HCMID_VALUE;
        case Ufs::REG_AHIT: return state.ahit;
        case Ufs::REG_IS: return state.is;
        case Ufs::REG_IE: return state.ie;
        case Ufs::REG_HCS:
        {
            MaybeCompleteHce();

            Types::U32 value = state.hcs;
            if ((state.hce & Ufs::HCE_ENABLE) != 0) value |= Ufs::HCS_UCRDY | Ufs::HCS_UTRLRDY | Ufs::HCS_UTMRLRDY;

            return value;
        }
        case Ufs::REG_HCE:
            MaybeCompleteHce();
            if (state.hcePending) return state.hceShadow & ~Ufs::HCE_ENABLE;
            return state.hceShadow;
        case Ufs::REG_UECPA:
        case Ufs::REG_UECDL:
        case Ufs::REG_UECN:
        case Ufs::REG_UECT:
        case Ufs::REG_UECDME:
        case Ufs::REG_UTRIACR: return 0;
        case Ufs::REG_UTRLCNR: return state.utrlcnr;
        case Ufs::REG_UTRLBA: return state.utrlba & 0xFFFFFFFFull;
        case Ufs::REG_UTRLBAU: return state.utrlba >> 32;
        case Ufs::REG_UTRLDBR: return state.utrldbr;
        case Ufs::REG_UTRLRSR: return state.utrlrsr;
        case Ufs::REG_UTMRLBA: return state.utmrlba & 0xFFFFFFFFull;
        case Ufs::REG_UTMRLBAU: return state.utmrlba >> 32;
        case Ufs::REG_UTMRLDBR: return state.utmrldbr;
        case Ufs::REG_UTMRLRSR: return state.utmrlrsr;
        case Ufs::REG_UICCMD: return state.uiccmd;
        case Ufs::REG_UICCMDARG1: return state.uiccmdarg1;
        case Ufs::REG_UICCMDARG2: return state.uiccmdarg2;
        case Ufs::REG_UICCMDARG3: return state.uiccmdarg3;
        case Ufs::REG_SYS1CLK_1US: return state.sys1clk1us;
        case Ufs::REG_TX_SYMBOL_CLK_NS_US: return Ufs::TX_SYMBOL_CLK_VALUE;
        case Ufs::REG_PA_ERR_CODE: return 0;
        case Ufs::REG_PARAM0: return Ufs::PARAM0_VALUE;
        case Ufs::REG_CFG0: return state.cfg0;
        case Ufs::REG_CFG1: return state.cfg1;
        case Ufs::REG_CFG2: return state.cfg2;
        case Ufs::REG_HW_VERSION: return Ufs::HW_VERSION_VALUE;
        case Ufs::REG_TEST_BUS:
        case Ufs::REG_TEST_BUS_CTRL_0:
        case Ufs::REG_TEST_BUS_CTRL_1:
        case Ufs::REG_TEST_BUS_CTRL_2: return 0;
        case Ufs::REG_UNIPRO_CFG: return state.uniproCfg;
        case Ufs::REG_CCAP: return Ufs::CCAP_VALUE;
        case Ufs::REG_CRYPTOCAP_BASE: return Ufs::CRYPTOCAP_VALUE;
        case Ufs::REG_QCOM_CAP: return Ufs::QCOM_CAP_VALUE;
        default: break;
    }

    if (offset >= Ufs::REG_CRYPTOCFG_BASE && offset < Ufs::REG_CRYPTOCFG_BASE + Ufs::KEYSLOT_COUNT * Ufs::REG_CRYPTOCFG_SIZE)
    {
        return 0;
    }

    LOG_DEBUG(Log::Category::Device, "ufs: unimplemented read at offset 0x%llx", static_cast<unsigned long long>(offset));

    return 0;
}

static void WriteLocked(Types::U64 offset, Types::U32 value)
{
    switch (offset)
    {
        case Ufs::REG_AHIT:
            state.ahit = value;
            return;
        case Ufs::REG_IS:
            if ((value & state.is & state.ie & Ufs::IS_UCCS) != 0 && Clock::GuestNanos() - gUccsRaisedNanos > LATE_UCCS_NANOS &&
                gLateUccsReports < STALE_UIC_REPORT_LIMIT)
            {
                ++gLateUccsReports;
                LOG_WARN(Log::Category::Device, "ufs: completion of uic command 0x%02x acknowledged %llu us after it was raised",
                         gUccsCommand, static_cast<unsigned long long>((Clock::GuestNanos() - gUccsRaisedNanos) / 1000ull));
            }
            state.is &= ~value;
            UpdateIrq();
            return;
        case Ufs::REG_IE:
            state.ie = value & Ufs::IE_WRITABLE_MASK;
            UpdateIrq();
            return;
        case Ufs::REG_HCE:
            state.hceShadow = value;
            state.hce = 0;
            state.hcs &= ~(Ufs::HCS_UCRDY | Ufs::HCS_UTRLRDY | Ufs::HCS_UTMRLRDY);
            if ((value & Ufs::HCE_ENABLE) != 0)
            {
                state.hcePending = true;
                state.hceReadyNanos = Clock::GuestNanos() + Ufs::HCE_READY_NANOS;
                return;
            }
            state.hcePending = false;
            return;
        case Ufs::REG_UTRLBA:
            state.utrlba = (state.utrlba & 0xFFFFFFFF00000000ull) | value;
            return;
        case Ufs::REG_UTRLBAU:
            state.utrlba = (state.utrlba & 0xFFFFFFFFull) | (static_cast<Types::U64>(value) << 32);
            return;
        case Ufs::REG_UTRLDBR:
            state.utrldbr |= value;
            if ((state.utrlrsr & 1u) != 0) ProcessDoorbell();
            return;
        case Ufs::REG_UTRLCLR:
            state.utrldbr &= value;
            return;
        case Ufs::REG_UTRLCNR:
            state.utrlcnr &= ~value;
            return;
        case Ufs::REG_UTRLRSR:
            state.utrlrsr = value;
            if ((value & 1u) != 0) ProcessDoorbell();
            return;
        case Ufs::REG_UTMRLBA:
            state.utmrlba = (state.utmrlba & 0xFFFFFFFF00000000ull) | value;
            return;
        case Ufs::REG_UTMRLBAU:
            state.utmrlba = (state.utmrlba & 0xFFFFFFFFull) | (static_cast<Types::U64>(value) << 32);
            return;
        case Ufs::REG_UTMRLDBR:
            state.utmrldbr |= value;
            for (Types::U32 slot = 0; slot < Ufs::MAX_TM_SLOTS; ++slot)
            {
                if ((state.utmrldbr & (1u << slot)) == 0) continue;
                if (state.utmrlba != 0) ProcessTaskRequest(slot);

                state.utmrldbr &= ~(1u << slot);
            }
            state.utmrldbr &= ~value;
            state.is |= Ufs::IS_UTMRCS;
            UpdateIrq();
            return;
        case Ufs::REG_UTMRLCLR:
            state.utmrldbr &= value;
            return;
        case Ufs::REG_UTMRLRSR:
            state.utmrlrsr = value;
            return;
        case Ufs::REG_UICCMD:
            state.uiccmd = value;
            ProcessUicCommand();
            return;
        case Ufs::REG_UICCMDARG1:
            state.uiccmdarg1 = value;
            return;
        case Ufs::REG_UICCMDARG2:
            state.uiccmdarg2 = value;
            return;
        case Ufs::REG_UICCMDARG3:
            state.uiccmdarg3 = value;
            return;
        case Ufs::REG_SYS1CLK_1US:
            state.sys1clk1us = value;
            return;
        case Ufs::REG_CFG0:
            state.cfg0 = value;
            return;
        case Ufs::REG_CFG1:
            state.cfg1 = value;
            return;
        case Ufs::REG_CFG2:
            state.cfg2 = value;
            return;
        case Ufs::REG_UNIPRO_CFG:
            state.uniproCfg = value;
            return;
        case Ufs::REG_TX_SYMBOL_CLK_NS_US:
        case Ufs::REG_PA_ERR_CODE:
        case Ufs::REG_PARAM0:
        case Ufs::REG_TEST_BUS:
        case Ufs::REG_TEST_BUS_CTRL_0:
        case Ufs::REG_TEST_BUS_CTRL_1:
        case Ufs::REG_TEST_BUS_CTRL_2:
            return;
        default:
            break;
    }

    if (offset >= Ufs::REG_CRYPTOCFG_BASE && offset < Ufs::REG_CRYPTOCFG_BASE + Ufs::KEYSLOT_COUNT * Ufs::REG_CRYPTOCFG_SIZE)
    {
        return;
    }

    LOG_DEBUG(Log::Category::Device, "ufs: unimplemented write at offset 0x%llx value 0x%08x",
              static_cast<unsigned long long>(offset), value);
}

static Types::U64 MmioRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    const Types::U64 value = Ufs::Read(offset, size, status);

    LOG_DEBUG(Log::Category::Device, "ufs: read +0x%llx -> 0x%llx", static_cast<unsigned long long>(offset),
              static_cast<unsigned long long>(value));

    return value;
}

static void MmioWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    LOG_DEBUG(Log::Category::Device, "ufs: write +0x%llx = 0x%llx", static_cast<unsigned long long>(offset),
              static_cast<unsigned long long>(value));

    Ufs::Write(offset, value, size, status);
}

static bool IceKeyslotIndex(Types::U64 offset, Types::U32& slot)
{
    if (offset < Ufs::ICE_REG_LUT_CRYPTOCFG_BASE) return false;

    const Types::U64 relative = offset - Ufs::ICE_REG_LUT_CRYPTOCFG_BASE;
    if (relative >= Ufs::KEYSLOT_COUNT * Ufs::ICE_REG_LUT_CRYPTOCFG_STRIDE) return false;
    if ((relative % Ufs::ICE_REG_LUT_CRYPTOCFG_STRIDE) != 0) return false;

    slot = static_cast<Types::U32>(relative / Ufs::ICE_REG_LUT_CRYPTOCFG_STRIDE);

    return true;
}

static Types::U32 IceReadLocked(Types::U64 offset)
{
    switch (offset)
    {
        case Ufs::ICE_REG_CONTROL: return 0;
        case Ufs::ICE_REG_RESET: return 0;
        case Ufs::ICE_REG_VERSION: return Ufs::ICE_VERSION_VALUE;
        case Ufs::ICE_REG_FUSE_SETTING: return 0;
        case Ufs::ICE_REG_PARAMETERS_1: return Ufs::KEYSLOT_COUNT;
        case Ufs::ICE_REG_PARAMETERS_2:
        case Ufs::ICE_REG_PARAMETERS_3:
        case Ufs::ICE_REG_PARAMETERS_4:
        case Ufs::ICE_REG_PARAMETERS_5: return 0;
        case Ufs::ICE_REG_BIST_STATUS: return 0;
        case Ufs::ICE_REG_ADVANCED_CONTROL: return 0;
        case Ufs::ICE_REG_ENDIAN_SWAP: return 0;
        default: break;
    }

    Types::U32 slot = 0;
    if (IceKeyslotIndex(offset, slot)) return state.iceCryptoCfg[slot];

    return 0;
}

static void IceWriteLocked(Types::U64 offset, Types::U32 value)
{
    Types::U32 slot = 0;
    if (IceKeyslotIndex(offset, slot)) state.iceCryptoCfg[slot] = value;
}

static Types::U64 IceMmioRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    return Ufs::IceRead(offset, size, status);
}

static void IceMmioWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    Ufs::IceWrite(offset, value, size, status);
}

static void ClearStateLocked()
{
    state.hcs = Ufs::HCS_DP;
    state.hce = 0;
    state.hceShadow = 0;
    state.hcePending = false;
    state.hceReadyNanos = 0;
    state.is = 0;
    state.ie = 0;
    state.ahit = 0;
    state.utrlba = 0;
    state.utrldbr = 0;
    state.utrlrsr = 0;
    state.utrlcnr = 0;
    state.inflight = 0;
    state.utmrlba = 0;
    state.utmrldbr = 0;
    state.utmrlrsr = 0;
    state.uiccmd = 0;
    state.uiccmdarg1 = 0;
    state.uiccmdarg2 = 0;
    state.uiccmdarg3 = 0;
    state.sys1clk1us = 0;
    state.cfg0 = 0;
    state.cfg1 = 0;
    state.cfg2 = 0;
    state.uniproCfg = 0;
    std::memset(state.mib, 0, sizeof(state.mib));
    state.transfersCompleted = 0;
    state.bytesRead = 0;
    state.bytesWritten = 0;
    std::memset(state.iceCryptoCfg, 0, sizeof(state.iceCryptoCfg));
}

static void RefreshLunsLocked()
{
    for (Types::U32 index = 0; index < Ufs::MAX_LUNS; ++index)
    {
        state.lus[index].blockSize = Ufs::BLOCK_SIZE;
        state.lus[index].sizeBytes = 0;
        state.lus[index].blockCount = 0;
        state.lus[index].present = false;
    }

    if (backingFd < 0) return;

    if (UfsLayout::Active())
    {
        for (Types::U32 index = 0; index < UfsLayout::LunCount() && index < Ufs::MAX_LUNS; ++index)
        {
            state.lus[index].blockCount = UfsLayout::BlockCount(index);
            state.lus[index].sizeBytes = state.lus[index].blockCount * Ufs::BLOCK_SIZE;
            state.lus[index].present = state.lus[index].blockCount > 0;
        }

        return;
    }

    const off_t length = lseek(backingFd, 0, SEEK_END);
    if (length <= 0) return;

    state.lus[0].sizeBytes = static_cast<Types::U64>(length);
    state.lus[0].blockCount = state.lus[0].sizeBytes / Ufs::BLOCK_SIZE;
    state.lus[0].present = state.lus[0].blockCount > 0;
}

static void CloseBackingLocked()
{
    if (backingFd >= 0) close(backingFd);

    backingFd = -1;
    backingReadOnly = false;
    backingPathStorage[0] = '\0';
    EfsOverlay::Detach();
    UfsLayout::Clear();
}

static Types::Status OpenBackingLocked(const char* path, bool readOnly)
{
    CloseBackingLocked();

    if (!path || path[0] == '\0') return Types::Status::InvalidArgument;

    int fd = open(path, readOnly ? O_RDONLY : O_RDWR);
    if (fd < 0 && !readOnly)
    {
        fd = open(path, O_RDONLY);
        if (fd >= 0) readOnly = true;
    }

    if (fd < 0)
    {
        LOG_ERROR(Log::Category::Device, "ufs: could not open backing file %s", path);
        return Types::Status::NotFound;
    }

    backingFd = fd;
    backingReadOnly = readOnly;

    std::size_t copied = 0;
    while (path[copied] != '\0' && copied + 1 < sizeof(backingPathStorage))
    {
        backingPathStorage[copied] = path[copied];
        ++copied;
    }
    backingPathStorage[copied] = '\0';

    UfsLayout::MapUsage(BackingRead);

    Types::U64 efsOffset = 0;
    Types::U64 efsLength = 0;

    if (UfsLayout::FindRange(EfsOverlay::PARTITION, efsOffset, efsLength) &&
        !EfsOverlay::Attach(backingPathStorage, backingReadOnly, efsOffset, efsLength, ImageRead))
    {
        LOG_ERROR(Log::Category::Device, "ufs: the efs overlay for %s could not be opened", backingPathStorage);
        CloseBackingLocked();
        return Types::Status::Fault;
    }

    RefreshLunsLocked();

    LOG_INFO(Log::Category::Device, "ufs: lun 0 backed by %s, %llu blocks of %u bytes%s", backingPathStorage,
             static_cast<unsigned long long>(state.lus[0].blockCount), Ufs::BLOCK_SIZE, backingReadOnly ? " (read only)" : "");

    return Types::Status::Ok;
}

Ufs::Config Ufs::DefaultConfig()
{
    Ufs::Config config;

    config.base = SocMap::UFS_BASE;
    config.size = SocMap::UFS_SIZE;
    config.interruptId = static_cast<Types::U32>(SocMap::UFS_IRQ);
    config.registerMmio = true;
    config.backingPath = std::getenv(Ufs::BACKING_PATH_ENV);
    config.readOnly = false;
    config.iceBase = SocMap::UFS_ICE_BASE;
    config.iceSize = SocMap::UFS_ICE_SIZE;

    return config;
}

Types::Status Ufs::Initialise(const Ufs::Config& config)
{
    activeConfig = config;

    AcquireGuard();
    CloseBackingLocked();
    ClearStateLocked();
    RefreshLunsLocked();
    ReleaseGuard();

    interruptLine = Irq::Allocate(Gic::SPI_BASE + config.interruptId, "ufs");
    if (interruptLine == Irq::INVALID_LINE) LOG_WARN(Log::Category::Device, "ufs: no interrupt line available");

    if (config.backingPath && config.backingPath[0] != '\0')
    {
        AcquireGuard();
        const Types::Status opened = OpenBackingLocked(config.backingPath, config.readOnly);
        ReleaseGuard();

        if (!Types::IsOk(opened)) return opened;
    }

    if (config.registerMmio)
    {
        Mmio::Region region;
        region.base = config.base;
        region.size = config.size;
        region.read = MmioRead;
        region.write = MmioWrite;
        region.context = nullptr;
        region.name = "ufs";
        region.concurrent = true;

        const Types::Status status = Mmio::Register(region);
        if (!Types::IsOk(status))
        {
            LOG_ERROR(Log::Category::Device, "ufs: mmio registration failed (%s)", Types::StatusName(status));
            return status;
        }
    }

    if (config.registerMmio && config.iceSize != 0)
    {
        Mmio::Region region;
        region.base = config.iceBase;
        region.size = config.iceSize;
        region.read = IceMmioRead;
        region.write = IceMmioWrite;
        region.context = nullptr;
        region.name = "ufs-ice";
        region.concurrent = true;

        const Types::Status status = Mmio::Register(region);
        if (!Types::IsOk(status))
        {
            LOG_ERROR(Log::Category::Device, "ufs: ice mmio registration failed (%s)", Types::StatusName(status));
            return status;
        }
    }

    return Types::Status::Ok;
}

void Ufs::Shutdown()
{
    Ufs::StopWorker();
    AcquireGuard();
    CloseBackingLocked();
    ClearStateLocked();
    RefreshLunsLocked();
    ReleaseGuard();

    interruptLine = Irq::INVALID_LINE;
}

void Ufs::Reset()
{
    Ufs::Drain();
    AcquireGuard();
    ClearStateLocked();
    RefreshLunsLocked();
    UpdateIrq();
    ReleaseGuard();
}

Types::Status Ufs::AttachBacking(const char* path, bool readOnly)
{
    Ufs::Drain();
    AcquireGuard();
    const Types::Status status = OpenBackingLocked(path, readOnly);
    ReleaseGuard();

    return status;
}

void Ufs::DetachBacking()
{
    Ufs::Drain();
    AcquireGuard();
    CloseBackingLocked();
    RefreshLunsLocked();
    ReleaseGuard();
}

Types::Status Ufs::UsePartitionedLuns()
{
    Ufs::Drain();
    AcquireGuard();

    Types::Status status = Types::Status::NotFound;
    if (backingFd >= 0) status = UfsLayout::Build(BackingRead);

    RefreshLunsLocked();
    ReleaseGuard();

    return status;
}

void Ufs::SettleEnable()
{
    AcquireGuard();

    if (state.hcePending)
    {
        state.hceReadyNanos = 0;
        MaybeCompleteHce();
    }

    ReleaseGuard();
}

bool Ufs::BackingAttached()
{
    return backingFd >= 0;
}

const char* Ufs::BackingPath()
{
    return backingPathStorage;
}

Irq::Line Ufs::InterruptLine()
{
    return interruptLine;
}

bool Ufs::InterruptPending()
{
    return (state.is & state.ie) != 0;
}

Types::U64 Ufs::Read(Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    if (size != Types::AccessSize::Word)
    {
        status = Types::Status::Unsupported;
        return 0;
    }

    if ((offset & 0x3ull) != 0)
    {
        status = Types::Status::Unaligned;
        return 0;
    }

    if (offset >= activeConfig.size)
    {
        status = Types::Status::Unmapped;
        return 0;
    }

    AcquireGuard();
    const Types::U64 value = ReadLocked(offset);
    ReleaseGuard();

    status = Types::Status::Ok;

    return value;
}

void Ufs::Write(Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    if (size != Types::AccessSize::Word)
    {
        status = Types::Status::Unsupported;
        return;
    }

    if ((offset & 0x3ull) != 0)
    {
        status = Types::Status::Unaligned;
        return;
    }

    if (offset >= activeConfig.size)
    {
        status = Types::Status::Unmapped;
        return;
    }

    if (DrainsQueue(offset)) Ufs::Drain();

    AcquireGuard();
    WriteLocked(offset, static_cast<Types::U32>(value & 0xFFFFFFFFull));
    ReleaseGuard();

    status = Types::Status::Ok;
}

Types::U64 Ufs::IceRead(Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    if (size != Types::AccessSize::Word)
    {
        status = Types::Status::Unsupported;
        return 0;
    }

    if ((offset & 0x3ull) != 0)
    {
        status = Types::Status::Unaligned;
        return 0;
    }

    if (offset >= activeConfig.iceSize)
    {
        status = Types::Status::Unmapped;
        return 0;
    }

    AcquireGuard();
    const Types::U32 value = IceReadLocked(offset);
    ReleaseGuard();

    status = Types::Status::Ok;

    return value;
}

void Ufs::IceWrite(Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    if (size != Types::AccessSize::Word)
    {
        status = Types::Status::Unsupported;
        return;
    }

    if ((offset & 0x3ull) != 0)
    {
        status = Types::Status::Unaligned;
        return;
    }

    if (offset >= activeConfig.iceSize)
    {
        status = Types::Status::Unmapped;
        return;
    }

    AcquireGuard();
    IceWriteLocked(offset, static_cast<Types::U32>(value & 0xFFFFFFFFull));
    ReleaseGuard();

    status = Types::Status::Ok;
}

Types::U32 Ufs::IceVersion()
{
    return Ufs::ICE_VERSION_VALUE;
}

Types::U32 Ufs::IceKeyslotConfig(Types::U32 slot)
{
    if (slot >= Ufs::KEYSLOT_COUNT) return 0;

    AcquireGuard();
    const Types::U32 value = state.iceCryptoCfg[slot];
    ReleaseGuard();

    return value;
}

Types::U32 Ufs::InterruptStatus()
{
    return state.is;
}

Types::U32 Ufs::InterruptEnable()
{
    return state.ie;
}

Types::U32 Ufs::ControllerStatus()
{
    return state.hcs;
}

Types::U32 Ufs::DoorbellRegister()
{
    return state.utrldbr;
}

bool Ufs::LunPresent(Types::U32 lun)
{
    if (lun >= Ufs::MAX_LUNS) return false;

    return state.lus[lun].present;
}

Types::U64 Ufs::LunBlockCount(Types::U32 lun)
{
    if (lun >= Ufs::MAX_LUNS) return 0;

    return state.lus[lun].blockCount;
}

Types::U32 Ufs::KeyslotCount()
{
    return ((Ufs::CCAP_VALUE >> 8) & 0xFFu) + 1u;
}

Types::U32 Ufs::MaxHsGear()
{
    return (Ufs::PARAM0_VALUE >> Ufs::PARAM0_HS_GEAR_SHIFT) & Ufs::PARAM0_HS_GEAR_MASK;
}

Types::U32 Ufs::DescriptorLength(Types::U32 idn)
{
    Types::U8 descriptor[256];

    std::memset(descriptor, 0, sizeof(descriptor));

    return BuildDescriptor(idn, 0, descriptor);
}

Types::U64 Ufs::TransfersCompleted()
{
    return state.transfersCompleted;
}

Types::U64 Ufs::BytesRead()
{
    return state.bytesRead;
}

Types::U64 Ufs::BytesWritten()
{
    return state.bytesWritten;
}

void Ufs::StartWorker()
{
    if (gWorkerRunning.load(std::memory_order_acquire)) return;

    {
        std::lock_guard<std::mutex> lock(gQueueMutex);
        gWorkerStop = false;
        gWorkerBusy = false;
    }
    gWorker = std::thread(WorkerLoop);
    gWorkerRunning.store(true, std::memory_order_release);
}

void Ufs::StopWorker()
{
    if (!gWorkerRunning.load(std::memory_order_acquire)) return;

    gWorkerRunning.store(false, std::memory_order_release);
    Ufs::Drain();
    {
        std::lock_guard<std::mutex> lock(gQueueMutex);
        gWorkerStop = true;
    }
    gQueueWake.notify_all();
    if (gWorker.joinable()) gWorker.join();
}

void Ufs::Drain()
{
    std::unique_lock<std::mutex> lock(gQueueMutex);
    gQueueIdle.wait(lock, []() { return gQueue.empty() && !gWorkerBusy; });
}

bool Ufs::WorkerActive()
{
    return gWorkerRunning.load(std::memory_order_acquire);
}

Ufs::WorkerStats Ufs::Stats()
{
    Ufs::WorkerStats stats = {};
    stats.asyncTransfers = gAsyncTransfers.load(std::memory_order_relaxed);
    stats.workerNanos = gWorkerNanos.load(std::memory_order_relaxed);
    stats.queuePeak = gQueuePeak.load(std::memory_order_relaxed);
    stats.discardedBytes = gDiscardedBytes.load(std::memory_order_relaxed);
    stats.punchedBytes = gPunchedBytes.load(std::memory_order_relaxed);
    stats.unmapCommands = gUnmapCommands.load(std::memory_order_relaxed);
    stats.unsupportedCommands = gUnsupportedCommands.load(std::memory_order_relaxed);
    stats.uicCommands = gUicCommands.load(std::memory_order_relaxed);
    stats.powerModeChanges = gPowerModeChanges.load(std::memory_order_relaxed);
    AcquireGuard();
    stats.transfersCompleted = state.transfersCompleted;
    stats.bytesRead = state.bytesRead;
    stats.bytesWritten = state.bytesWritten;
    ReleaseGuard();
    return stats;
}

void Ufs::UsageLine(std::string& out)
{
    UfsLayout::UsageLine(out, USAGE_PARTITIONS);
}

void Ufs::SaveState(Ufs::SavedState& saved)
{
    Ufs::Drain();
    AcquireGuard();

    saved.hceReadyNanos = state.hceReadyNanos;
    saved.utrlba = state.utrlba;
    saved.utmrlba = state.utmrlba;
    saved.transfersCompleted = state.transfersCompleted;
    saved.bytesRead = state.bytesRead;
    saved.bytesWritten = state.bytesWritten;
    saved.hcs = state.hcs;
    saved.hce = state.hce;
    saved.hceShadow = state.hceShadow;
    saved.hcePending = state.hcePending ? 1u : 0u;
    saved.is = state.is;
    saved.ie = state.ie;
    saved.ahit = state.ahit;
    saved.utrldbr = state.utrldbr;
    saved.utrlrsr = state.utrlrsr;
    saved.utrlcnr = state.utrlcnr;
    saved.utmrldbr = state.utmrldbr;
    saved.utmrlrsr = state.utmrlrsr;
    saved.uiccmd = state.uiccmd;
    saved.uiccmdarg1 = state.uiccmdarg1;
    saved.uiccmdarg2 = state.uiccmdarg2;
    saved.uiccmdarg3 = state.uiccmdarg3;
    saved.sys1clk1us = state.sys1clk1us;
    saved.cfg0 = state.cfg0;
    saved.cfg1 = state.cfg1;
    saved.cfg2 = state.cfg2;
    saved.uniproCfg = state.uniproCfg;
    std::memcpy(saved.mib, state.mib, sizeof(saved.mib));

    for (Types::U32 slot = 0; slot < Ufs::KEYSLOT_COUNT; ++slot) saved.iceCryptoCfg[slot] = state.iceCryptoCfg[slot];

    for (Types::U32 lun = 0; lun < Ufs::MAX_LUNS; ++lun)
    {
        saved.lus[lun].sizeBytes = state.lus[lun].sizeBytes;
        saved.lus[lun].blockCount = state.lus[lun].blockCount;
        saved.lus[lun].blockSize = state.lus[lun].blockSize;
        saved.lus[lun].present = state.lus[lun].present ? 1u : 0u;
    }

    ReleaseGuard();
}

bool Ufs::RestoreState(const Ufs::SavedState& saved)
{
    Ufs::Drain();
    AcquireGuard();

    bool geometry = true;

    for (Types::U32 lun = 0; lun < Ufs::MAX_LUNS; ++lun)
    {
        if (state.lus[lun].sizeBytes != saved.lus[lun].sizeBytes) geometry = false;
        if (state.lus[lun].blockCount != saved.lus[lun].blockCount) geometry = false;
        if (state.lus[lun].blockSize != saved.lus[lun].blockSize) geometry = false;
        if (state.lus[lun].present != (saved.lus[lun].present != 0)) geometry = false;
    }

    const bool pending = (saved.is & saved.ie) != 0;
    const bool agreed = interruptLine == Irq::INVALID_LINE || Irq::CurrentLevel(interruptLine) == pending;

    if (!geometry || !agreed)
    {
        ReleaseGuard();
        return false;
    }

    state.inflight = 0;

    state.hceReadyNanos = saved.hceReadyNanos;
    state.utrlba = saved.utrlba;
    state.utmrlba = saved.utmrlba;
    state.transfersCompleted = saved.transfersCompleted;
    state.bytesRead = saved.bytesRead;
    state.bytesWritten = saved.bytesWritten;
    state.hcs = saved.hcs;
    state.hce = saved.hce;
    state.hceShadow = saved.hceShadow;
    state.hcePending = saved.hcePending != 0;
    state.is = saved.is;
    state.ie = saved.ie;
    state.ahit = saved.ahit;
    state.utrldbr = saved.utrldbr;
    state.utrlrsr = saved.utrlrsr;
    state.utrlcnr = saved.utrlcnr;
    state.utmrldbr = saved.utmrldbr;
    state.utmrlrsr = saved.utmrlrsr;
    state.uiccmd = saved.uiccmd;
    state.uiccmdarg1 = saved.uiccmdarg1;
    state.uiccmdarg2 = saved.uiccmdarg2;
    state.uiccmdarg3 = saved.uiccmdarg3;
    state.sys1clk1us = saved.sys1clk1us;
    state.cfg0 = saved.cfg0;
    state.cfg1 = saved.cfg1;
    state.cfg2 = saved.cfg2;
    state.uniproCfg = saved.uniproCfg;
    std::memcpy(state.mib, saved.mib, sizeof(state.mib));

    for (Types::U32 slot = 0; slot < Ufs::KEYSLOT_COUNT; ++slot) state.iceCryptoCfg[slot] = saved.iceCryptoCfg[slot];

    ReleaseGuard();

    return true;
}
