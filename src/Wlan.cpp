#include "Wlan.hpp"

#include "Log.hpp"
#include "Memory.hpp"
#include "Mhi.hpp"
#include "Pcie.hpp"
#include "Qmi.hpp"
#include "Qrtr.hpp"
#include "StateBlob.hpp"
#include "WlanCe.hpp"
#include "WlanDp.hpp"
#include "WlanFw.hpp"

#include <cstdlib>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

namespace
{
    constexpr Types::U32 WLFW_SERVICE = 0x45;
    constexpr Types::U32 WLFW_VERSION = 1;
    constexpr Types::U32 WLFW_INSTANCE = 1;
    constexpr Types::U32 SERIAL_NUMBER = 0x5EED0001;
    constexpr Types::U32 SOC_ID = 0x400C0000;
    constexpr Types::U32 HARDWARE_ID = 0x400C0000;
    constexpr Types::U32 STATE_VERSION = 2;
    constexpr Types::U32 STATE_VERSION_WITHOUT_DATAPATH = 1;
    constexpr const char* PRINT_CONTROL_NAME = "MCL_WLAN";
    constexpr Types::U32 PRINT_CONTROL_NAME_BYTES = 32;
    constexpr Types::U32 PRINT_CONTROL_BYTES = 0x178;
    constexpr Types::U32 PRINT_CONTROL_MASKS = 0x20;
    constexpr Types::U32 PRINT_CONTROL_IN_USE = 0x170;
    constexpr Types::U32 PRINT_CONTROL_CATEGORIES = 0x9F;
    constexpr Types::U64 MAX_SAVED_REGISTERS = 65536;

    struct Chip
    {
        std::unordered_map<Types::U64, Types::U32> registers;
        std::unordered_map<Types::U32, Types::U32> targetRegisters;
        std::unordered_set<Types::U64> reported;
        bool linkUp;
        bool trace;
    };

    Chip* gChip = nullptr;

    void RaiseMsi(void* context, Types::U32 vector)
    {
        Pcie::RaiseMsi(vector);
    }

    void SignalMsi(void* context, Types::U64 address, Types::U32 data)
    {
        Pcie::SignalMsi(address, data);
    }

    void CopyEngineMessage(void* context, Types::U32 ce, const Types::U8* data, Types::U32 length, Types::U32 metadata)
    {
        WlanFw::HandleCopyEngine(ce, data, length);
    }

    void QrtrTransmit(void* context, const Types::U8* packet, Types::U32 length)
    {
        Mhi::Send(Wlan::IPCR_INBOUND_CHANNEL, packet, length);
    }

    void QrtrReceive(void* context, Types::U32 port, Types::U32 sourceNode, Types::U32 sourcePort, const Types::U8* payload, Types::U32 length)
    {
        WlanFw::HandleQmi(port, sourceNode, sourcePort, payload, length);
    }

    void QrtrClientGone(void* context, Types::U32 node, Types::U32 port)
    {
        WlanFw::ClientGone(node, port);
    }

    void EnableHostDebug(const char* name, const char* description, Types::U32 mask)
    {
        if (!name || !description) return;

        Types::U8 pattern[16 + 64] = {};
        const size_t nameLength = std::strlen(name);
        const size_t descriptionLength = std::strlen(description);

        if (nameLength > 16 || descriptionLength >= 64) return;

        std::memcpy(pattern, name, nameLength);
        std::memcpy(pattern + 16, description, descriptionLength);

        const size_t patternLength = 16 + descriptionLength + 1;
        Types::U64 base = 0;
        Types::U64 size = 0;

        for (Types::U32 bank = 0; Memory::BankAt(bank, base, size); ++bank)
        {
            Types::U8* host = static_cast<Types::U8*>(Memory::ResolveHost(base, size));

            if (!host) continue;

            Types::U8* cursor = host;
            Types::U64 remaining = size;

            while (remaining > patternLength)
            {
                void* found = memmem(cursor, remaining, pattern, patternLength);

                if (!found) break;

                Types::U8* match = static_cast<Types::U8*>(found);

                if (match >= host + 8 && static_cast<size_t>((host + size) - (match - 8)) >= 0x5C + sizeof(mask))
                {
                    std::memcpy(match - 8 + 0x5C, &mask, sizeof(mask));
                    LOG_INFO(Log::Category::Device, "wlan: host debug mask for %s set at 0x%llx", name,
                             static_cast<unsigned long long>(base + (match - host) - 8));
                }

                remaining -= (match - cursor) + 1;
                cursor = match + 1;
            }
        }
    }

    void EnableHostCategories(const char* list)
    {
        if (!list) return;

        Types::U8 pattern[PRINT_CONTROL_NAME_BYTES] = {};
        std::memcpy(pattern, PRINT_CONTROL_NAME, std::strlen(PRINT_CONTROL_NAME));

        Types::U64 base = 0;
        Types::U64 size = 0;

        for (Types::U32 bank = 0; Memory::BankAt(bank, base, size); ++bank)
        {
            Types::U8* host = static_cast<Types::U8*>(Memory::ResolveHost(base, size));

            if (!host) continue;

            Types::U8* cursor = host;
            Types::U64 remaining = size;

            while (remaining > PRINT_CONTROL_BYTES)
            {
                void* found = memmem(cursor, remaining, pattern, sizeof(pattern));

                if (!found) break;

                Types::U8* entry = static_cast<Types::U8*>(found);

                remaining -= (entry - cursor) + 1;
                cursor = entry + 1;

                if (entry + PRINT_CONTROL_BYTES > host + size || entry[PRINT_CONTROL_IN_USE] != 1) continue;

                const char* item = list;

                while (*item)
                {
                    char* end = nullptr;
                    const unsigned long category = std::strtoul(item, &end, 10);

                    if (end == item) break;
                    if (category < PRINT_CONTROL_CATEGORIES)
                    {
                        const Types::U16 all = 0xFFFF;
                        std::memcpy(entry + PRINT_CONTROL_MASKS + category * 2, &all, 2);
                    }

                    item = *end == ',' ? end + 1 : end;
                }

                LOG_INFO(Log::Category::Device, "wlan: host log categories %s enabled at 0x%llx", list,
                         static_cast<unsigned long long>(base + (entry - host)));
            }
        }
    }

    void ModeChange(void* context, WlanFw::Mode mode)
    {
        if (mode != WlanFw::Mode::Mission) return;

        const char* categories = std::getenv("DM2Q_WLAN_QDF_DEBUG");

        if (categories) EnableHostCategories(categories);
        if (!std::getenv("DM2Q_WLAN_HOST_DEBUG")) return;

        EnableHostDebug("htc", "Host Target Communications", 0xFFFF);
        EnableHostDebug("hif", "PCIe Host Interface", 0xFFFF);
    }

    void ChannelData(void* context, Types::U32 channel, const Types::U8* data, Types::U32 length)
    {
        if (channel == Wlan::IPCR_OUTBOUND_CHANNEL)
        {
            Qrtr::Deliver(data, length);
            return;
        }

        LOG_INFO(Log::Category::Device, "wlan: %u bytes on mhi channel %u", length, channel);
    }

    void ChannelEvent(void* context, Types::U32 channel, bool running)
    {
        if (channel == Wlan::IPCR_INBOUND_CHANNEL && running) Qrtr::Start();
    }

    void Transition(void* context, Mhi::ExecEnv environment)
    {
    }

    Types::U32 TargetRegister(void* context, Types::U32 address)
    {
        const auto found = gChip->targetRegisters.find(address);

        return found == gChip->targetRegisters.end() ? 0 : found->second;
    }

    void ResetChip()
    {
        Mhi::Config mhi = {};
        mhi.chdbOffset = Wlan::MHI_CHDB_OFFSET;
        mhi.erdbOffset = Wlan::MHI_ERDB_OFFSET;
        mhi.bhiOffset = Wlan::MHI_BHI_OFFSET;
        mhi.bhieOffset = Wlan::MHI_BHIE_OFFSET;
        mhi.channelCount = Wlan::MHI_CHANNELS;
        mhi.eventRingCount = Wlan::MHI_EVENT_RINGS;
        mhi.serialNumber = SERIAL_NUMBER;
        mhi.socId = SOC_ID;
        mhi.hardwareId = HARDWARE_ID;
        mhi.data = ChannelData;
        mhi.channelEvent = ChannelEvent;
        mhi.raise = RaiseMsi;
        mhi.transition = Transition;
        Mhi::Reset(mhi);

        Qrtr::Config qrtr = {};
        qrtr.node = Wlan::QRTR_NODE;
        qrtr.transmit = QrtrTransmit;
        qrtr.receive = QrtrReceive;
        qrtr.clientGone = QrtrClientGone;
        qrtr.services[0] = { WLFW_SERVICE, WLFW_VERSION, WLFW_INSTANCE, WlanFw::WLFW_PORT };
        qrtr.serviceCount = 1;
        Qrtr::Reset(qrtr);
        WlanFw::Reset(ModeChange, nullptr);
        WlanCe::Reset(CopyEngineMessage, SignalMsi, nullptr);
        WlanDp::Reset(TargetRegister, SignalMsi, nullptr);

        gChip->registers.clear();
        gChip->targetRegisters.clear();
    }

    void Report(const char* kind, Types::U64 offset, Types::U64 value)
    {
        if (gChip->reported.size() > 4096) return;
        if (!gChip->reported.insert(offset | (kind[0] == 'w' ? 1ull << 63 : 0)).second) return;

        LOG_INFO(Log::Category::Device, "wlan: bar %s 0x%llx = 0x%llx", kind, static_cast<unsigned long long>(offset),
                 static_cast<unsigned long long>(value));
    }

    Types::U32 TargetRead(Types::U32 address)
    {
        if (WlanCe::Owns(address)) return WlanCe::Read(address);
        if (address == Wlan::UMAC_WAKE_ADDRESS) return Wlan::UMAC_AWAKE;

        const auto found = gChip->targetRegisters.find(address);
        const Types::U32 value = found == gChip->targetRegisters.end() ? 0 : found->second;

        Report("target read", address, value);
        return value;
    }

    void TargetWrite(Types::U32 address, Types::U32 value)
    {
        if (WlanCe::Owns(address))
        {
            WlanCe::Write(address, value);
            return;
        }

        gChip->targetRegisters[address] = value;
        Report("target write", address, value);
    }

    Types::U32 WindowAddress(Types::U64 offset)
    {
        const auto found = gChip->registers.find(Wlan::WINDOW_OFFSET);
        const Types::U32 window = found == gChip->registers.end() ? 0 : found->second & Wlan::WINDOW_MASK;

        return (window << Wlan::WINDOW_SHIFT) | static_cast<Types::U32>(offset & (Wlan::WINDOW_BYTES - 1));
    }

    bool ShadowIndex(Types::U64 offset, Types::U32& index)
    {
        if (offset < Wlan::SHADOW_OFFSET || offset >= Wlan::SHADOW_OFFSET + 4 * Wlan::SHADOW_COUNT) return false;

        index = static_cast<Types::U32>((offset - Wlan::SHADOW_OFFSET) / 4);
        return true;
    }

    Types::U64 BarRead(void* context, Types::U64 offset, Types::AccessSize size)
    {
        if (Mhi::Owns(offset)) return Mhi::Read(offset, size);
        if (offset == Wlan::SOC_HW_VERSION_OFFSET) return Wlan::SOC_HW_VERSION;
        if (offset >= Wlan::WINDOW_START && offset < Wlan::WINDOW_START + Wlan::WINDOW_BYTES) return TargetRead(WindowAddress(offset));

        const auto found = gChip->registers.find(offset);
        const Types::U64 value = found == gChip->registers.end() ? 0 : found->second;
        Types::U32 shadow = 0;

        if (!ShadowIndex(offset, shadow)) Report("read", offset, value);

        return value;
    }

    void BarWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size)
    {
        if (Mhi::Owns(offset))
        {
            Mhi::Write(offset, value, size);
            return;
        }

        if (offset >= Wlan::WINDOW_START && offset < Wlan::WINDOW_START + Wlan::WINDOW_BYTES)
        {
            TargetWrite(WindowAddress(offset), static_cast<Types::U32>(value));
            return;
        }

        gChip->registers[offset] = static_cast<Types::U32>(value);

        Types::U32 shadow = 0;

        if (ShadowIndex(offset, shadow))
        {
            const WlanFw::Config& config = WlanFw::TargetConfig();

            if (gChip->trace)
            {
                LOG_INFO(Log::Category::Device, "wlan: shadow %u = 0x%llx (target 0x%x)", shadow, static_cast<unsigned long long>(value),
                         shadow < config.shadowV2Count ? config.shadowV2[shadow] : 0);
            }

            if (shadow < config.shadowV2Count) TargetWrite(config.shadowV2[shadow], static_cast<Types::U32>(value));

            return;
        }

        Report("write", offset, value);
    }

    void LinkChange(void* context, bool up)
    {
        gChip->linkUp = up;

        if (up && Mhi::CurrentState() != Mhi::State::M3) ResetChip();
    }
}

Types::Status Wlan::Initialise()
{
    if (gChip) return Types::Status::Ok;

    const Types::Status status = Pcie::Initialise();

    if (!Types::IsOk(status)) return status;

    gChip = new Chip();
    gChip->trace = std::getenv("DM2Q_WLAN_TRACE") != nullptr;
    ResetChip();

    Pcie::Endpoint endpoint = {};
    endpoint.vendorId = VENDOR_ID;
    endpoint.deviceId = DEVICE_ID;
    endpoint.subsystemVendorId = VENDOR_ID;
    endpoint.subsystemId = DEVICE_ID;
    endpoint.revision = REVISION;
    endpoint.classCode = CLASS_CODE;
    endpoint.barBytes = BAR_BYTES;
    endpoint.read = BarRead;
    endpoint.write = BarWrite;
    endpoint.linkChange = LinkChange;
    Pcie::Attach(endpoint);
    return Types::Status::Ok;
}

void Wlan::Shutdown()
{
    WlanDp::Shutdown();
    Pcie::Shutdown();
    delete gChip;
    gChip = nullptr;
}

void Wlan::Poll()
{
    if (!gChip || !gChip->linkUp) return;

    Mhi::Service();
    WlanCe::Service();
    WlanFw::Service();
    WlanDp::Service();
}

void Wlan::SaveState(std::vector<Types::U8>& state)
{
    if (!gChip) return;

    StateBlob::PutU32(state, STATE_VERSION);
    Pcie::SaveState(state);
    Mhi::SaveState(state);
    Qrtr::SaveState(state);
    WlanFw::SaveState(state);
    StateBlob::PutU32(state, gChip->linkUp ? 1 : 0);
    StateBlob::PutU64(state, gChip->registers.size());

    for (const auto& entry : gChip->registers)
    {
        StateBlob::PutU64(state, entry.first);
        StateBlob::PutU32(state, entry.second);
    }

    StateBlob::PutU64(state, gChip->targetRegisters.size());

    for (const auto& entry : gChip->targetRegisters)
    {
        StateBlob::PutU32(state, entry.first);
        StateBlob::PutU32(state, entry.second);
    }

    WlanCe::SaveState(state);
    WlanDp::SaveState(state);
}

bool Wlan::RestoreState(const Types::U8* state, Types::U64 length)
{
    if (!gChip) return false;

    StateBlob::Cursor cursor = StateBlob::Open(state, length);

    const Types::U32 version = StateBlob::GetU32(cursor);

    if (version != STATE_VERSION && version != STATE_VERSION_WITHOUT_DATAPATH) return false;
    if (!Pcie::RestoreState(cursor) || !Mhi::RestoreState(cursor) || !Qrtr::RestoreState(cursor)) return false;
    if (!WlanFw::RestoreState(cursor)) return false;

    const bool linkUp = StateBlob::GetU32(cursor) != 0;
    const Types::U64 count = StateBlob::GetU64(cursor);

    if (cursor.failed || count > MAX_SAVED_REGISTERS || count > static_cast<Types::U64>(cursor.end - cursor.position) / 12) return false;

    std::unordered_map<Types::U64, Types::U32> registers;

    for (Types::U64 index = 0; index < count && !cursor.failed; ++index)
    {
        const Types::U64 offset = StateBlob::GetU64(cursor);
        registers[offset] = StateBlob::GetU32(cursor);
    }

    const Types::U64 targetCount = StateBlob::GetU64(cursor);

    if (cursor.failed || targetCount > MAX_SAVED_REGISTERS || targetCount > static_cast<Types::U64>(cursor.end - cursor.position) / 8)
    {
        return false;
    }

    std::unordered_map<Types::U32, Types::U32> targetRegisters;

    for (Types::U64 index = 0; index < targetCount && !cursor.failed; ++index)
    {
        const Types::U32 address = StateBlob::GetU32(cursor);
        targetRegisters[address] = StateBlob::GetU32(cursor);
    }

    if (cursor.failed || !WlanCe::RestoreState(cursor)) return false;
    if (version == STATE_VERSION && !WlanDp::RestoreState(cursor)) return false;

    gChip->linkUp = linkUp;
    gChip->registers = std::move(registers);
    gChip->targetRegisters = std::move(targetRegisters);

    if (version != STATE_VERSION) WlanDp::Reset(TargetRegister, SignalMsi, nullptr);

    return true;
}
