#include "Qca6490.hpp"

#include "Clock.hpp"
#include "Log.hpp"
#include "SocMap.hpp"
#include "Tlmm.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>

static Qca6490::State state;
static Qca6490::Config activeConfig;
static bool initialised = false;
static bool trace = false;

static void TracePacket(const char* direction, const Types::U8* packet, Types::U32 length)
{
    if (!trace) return;

    char text[3 * 24 + 1] = {};
    const Types::U32 shown = length < 24 ? length : 24;

    for (Types::U32 index = 0; index < shown; ++index) std::snprintf(text + index * 3, 4, "%02x ", packet[index]);

    LOG_INFO(Log::Category::Device, "qca6490: %s %u bytes: %s%s", direction, length, text, shown < length ? "..." : "");
}

static void RingPush(Qca6490::Ring& ring, const Types::U8* bytes, Types::U32 length)
{
    for (Types::U32 index = 0; index < length; ++index)
    {
        if (ring.count == Qca6490::OUTPUT_BYTES)
        {
            ++state.droppedBytes;
            continue;
        }

        ring.bytes[(ring.head + ring.count) % Qca6490::OUTPUT_BYTES] = bytes[index];
        ++ring.count;
    }
}

static Types::U32 RingPop(Qca6490::Ring& ring, Types::U8* bytes, Types::U32 capacity)
{
    Types::U32 taken = 0;

    while (taken < capacity && ring.count != 0)
    {
        bytes[taken] = ring.bytes[ring.head];
        ring.head = (ring.head + 1) % Qca6490::OUTPUT_BYTES;
        --ring.count;
        ++taken;
    }

    return taken;
}

static Types::U64 Now()
{
    return Clock::GuestNanos();
}

static void SendIbs(Types::U8 value)
{
    if (trace) LOG_INFO(Log::Category::Device, "qca6490: ibs out 0x%02x", value);

    RingPush(state.ready, &value, 1);
}

static void EmitToHost(void* context, const Types::U8* packet, Types::U32 length)
{
    (void)context;

    state.idleSinceNanos = Now();
    TracePacket("event", packet, length);

    if (state.ibsActive == 0 || state.txState == static_cast<Types::U32>(Qca6490::TxState::Awake))
    {
        RingPush(state.ready, packet, length);
        return;
    }

    RingPush(state.held, packet, length);

    if (state.txState != static_cast<Types::U32>(Qca6490::TxState::Asleep)) return;

    state.txState = static_cast<Types::U32>(Qca6490::TxState::WaitingForAck);
    state.wakeSentNanos = Now();
    ++state.ibsWakes;
    SendIbs(Qca6490::IBS_WAKE_IND);
}

static void SendVendorEvent(const Types::U8* parameters, Types::U32 length)
{
    Hci::SendEvent(Hci::EVENT_VENDOR, parameters, length, EmitToHost, nullptr);
}

static void PowerOnReset()
{
    std::memset(&state, 0, sizeof(state));
    state.powered = 1;
    state.txState = static_cast<Types::U32>(Qca6490::TxState::Awake);

    Hci::ResetState(state.hci, Qca6490::DEFAULT_BD_ADDR);

    std::random_device device;

    state.hci.randomState = (static_cast<Types::U64>(device()) << 32) | device() | 1ull;
}

static void PowerOff()
{
    const Types::U64 cycles = state.powerCycles;

    std::memset(&state, 0, sizeof(state));
    state.powerCycles = cycles;
}

static void Put16(Types::U8* bytes, Types::U32 value)
{
    bytes[0] = static_cast<Types::U8>(value & 0xFFu);
    bytes[1] = static_cast<Types::U8>((value >> 8) & 0xFFu);
}

static void Put32(Types::U8* bytes, Types::U32 value)
{
    Put16(bytes, value & 0xFFFFu);
    Put16(bytes + 2, value >> 16);
}

static void VendorComplete(Types::U16 opcode, const Types::U8* parameters, Types::U32 length)
{
    Hci::SendCommandComplete(opcode, parameters, length, EmitToHost, nullptr);
}

static void ApplyNvmImage()
{
    const Types::U32 total = state.tlvTotal < Qca6490::NVM_IMAGE_BYTES ? state.tlvTotal : Qca6490::NVM_IMAGE_BYTES;
    Types::U32 offset = 4;

    while (offset + Qca6490::NVM_ENTRY_HEADER_BYTES <= total)
    {
        const Types::U8* entry = state.nvmImage + offset;
        const Types::U16 tag = static_cast<Types::U16>(entry[0] | (entry[1] << 8));
        const Types::U16 tagLength = static_cast<Types::U16>(entry[2] | (entry[3] << 8));
        const Types::U8* data = entry + Qca6490::NVM_ENTRY_HEADER_BYTES;

        if (offset + Qca6490::NVM_ENTRY_HEADER_BYTES + tagLength > total) break;

        if (tag == Qca6490::NVM_TAG_BD_ADDR && tagLength >= 6) std::memcpy(state.hci.bdAddr, data, 6);
        if (tag == Qca6490::NVM_TAG_UART_BAUD && tagLength >= 2) state.nvmBaudIndex = data[1];
        if (tag == Qca6490::NVM_TAG_SIBS && tagLength >= 2) state.nvmSibs = data[1] & 1u;

        offset += Qca6490::NVM_ENTRY_HEADER_BYTES + tagLength;
    }

    state.nvmLoaded = 1;

    LOG_INFO(Log::Category::Device, "qca6490: nvm applied, bd_addr %02x:%02x:%02x:%02x:%02x:%02x, baud index 0x%x, sibs %u",
             state.hci.bdAddr[5], state.hci.bdAddr[4], state.hci.bdAddr[3], state.hci.bdAddr[2], state.hci.bdAddr[1],
             state.hci.bdAddr[0], state.nvmBaudIndex, state.nvmSibs);
}

static void TlvSegment(const Types::U8* segment, Types::U8 length)
{
    const Types::U8 ack[3] = { Hci::STATUS_SUCCESS, Qca6490::EDL_TLV_DOWNLOAD, Hci::STATUS_SUCCESS };

    if (state.tlvReceived == 0 || state.tlvReceived >= state.tlvTotal)
    {
        if (length < 4)
        {
            const Types::U8 failure[3] = { Hci::STATUS_INVALID_PARAMETERS, Qca6490::EDL_TLV_DOWNLOAD, Hci::STATUS_INVALID_PARAMETERS };

            VendorComplete(Qca6490::OPCODE_EDL_PATCH, failure, sizeof(failure));
            return;
        }

        state.tlvType = segment[0];
        state.tlvTotal = (static_cast<Types::U32>(segment[1]) | (static_cast<Types::U32>(segment[2]) << 8) |
                          (static_cast<Types::U32>(segment[3]) << 16)) + 4u;
        state.tlvReceived = 0;
        state.tlvSegments = 0;
        state.tlvSkipEvents = 0;

        if (state.tlvType == Qca6490::TLV_TYPE_PATCH && length > Qca6490::TLV_PATCH_DOWNLOAD_MODE_OFFSET)
        {
            state.tlvSkipEvents = segment[Qca6490::TLV_PATCH_DOWNLOAD_MODE_OFFSET] == Qca6490::DOWNLOAD_MODE_SKIP_EVENTS ? 1u : 0u;
        }
    }

    if (state.tlvType == Qca6490::TLV_TYPE_NVM)
    {
        for (Types::U32 index = 0; index < length; ++index)
        {
            if (state.tlvReceived < Qca6490::NVM_IMAGE_BYTES && index < Qca6490::NVM_IMAGE_BYTES - state.tlvReceived)
            {
                state.nvmImage[state.tlvReceived + index] = segment[index];
            }
        }
    }

    if (state.tlvReceived <= ~Types::U32(0) - length) state.tlvReceived += length;
    else state.tlvReceived = ~Types::U32(0);
    ++state.tlvSegments;

    const bool last = state.tlvReceived >= state.tlvTotal;

    if (last && state.tlvType == Qca6490::TLV_TYPE_PATCH)
    {
        state.rampatchLoaded = 1;
        LOG_INFO(Log::Category::Device, "qca6490: rampatch downloaded, %u bytes in %u segments", state.tlvTotal, state.tlvSegments);
    }

    if (last && state.tlvType == Qca6490::TLV_TYPE_NVM) ApplyNvmImage();

    if (state.tlvSkipEvents != 0 && !last) return;

    VendorComplete(Qca6490::OPCODE_EDL_PATCH, ack, sizeof(ack));
}

static void EdlPatchCommand(const Types::U8* parameters, Types::U8 length)
{
    Types::U8 reply[64] = {};

    if (length == 0)
    {
        reply[0] = Hci::STATUS_INVALID_PARAMETERS;
        VendorComplete(Qca6490::OPCODE_EDL_PATCH, reply, 1);
        return;
    }

    switch (parameters[0])
    {
        case Qca6490::EDL_PATCH_VERSION:
            reply[1] = Qca6490::EDL_PATCH_VERSION;
            reply[2] = 0;
            Put32(reply + 3, Qca6490::PRODUCT_ID);
            Put16(reply + 7, state.rampatchLoaded != 0 ? Qca6490::PATCHED_VERSION : 0u);
            Put16(reply + 9, Qca6490::ROM_VERSION);
            Put32(reply + 11, Qca6490::SOC_ID);
            VendorComplete(Qca6490::OPCODE_EDL_PATCH, reply, 15);
            return;
        case Qca6490::EDL_TLV_DOWNLOAD:
            if (length < 2 || parameters[1] + 2u > length)
            {
                reply[0] = Hci::STATUS_INVALID_PARAMETERS;
                reply[1] = Qca6490::EDL_TLV_DOWNLOAD;
                VendorComplete(Qca6490::OPCODE_EDL_PATCH, reply, 3);
                return;
            }
            TlvSegment(parameters + 2, parameters[1]);
            return;
        case Qca6490::EDL_BOARD_ID:
            reply[1] = Qca6490::EDL_BOARD_ID;
            reply[2] = 2;
            reply[3] = Qca6490::BOARD_ID_MSB;
            reply[4] = Qca6490::BOARD_ID_LSB;
            VendorComplete(Qca6490::OPCODE_EDL_PATCH, reply, 5);
            return;
        case Qca6490::EDL_BUILD_INFO:
            {
                size_t rawLength = std::strlen(Qca6490::BUILD_LABEL);
                if (rawLength > sizeof(reply) - 3) rawLength = sizeof(reply) - 3;
                const Types::U32 labelLength = static_cast<Types::U32>(rawLength);

                reply[1] = Qca6490::EDL_BUILD_INFO;
                reply[2] = static_cast<Types::U8>(labelLength);
                std::memcpy(reply + 3, Qca6490::BUILD_LABEL, labelLength);
                VendorComplete(Qca6490::OPCODE_EDL_PATCH, reply, 3 + labelLength);
            }
            return;
        default:
            break;
    }

    LOG_WARN(Log::Category::Device, "qca6490: unsupported edl sub-command 0x%02x", parameters[0]);
    reply[0] = Hci::STATUS_UNKNOWN_COMMAND;
    reply[1] = parameters[0];
    VendorComplete(Qca6490::OPCODE_EDL_PATCH, reply, 2);
}

static bool VendorCommand(Types::U16 opcode, const Types::U8* parameters, Types::U8 length)
{
    Types::U8 reply[32] = {};

    switch (opcode)
    {
        case Qca6490::OPCODE_EDL_PATCH:
            EdlPatchCommand(parameters, length);
            return true;
        case Qca6490::OPCODE_SET_BAUDRATE:
            {
                const Types::U8 event[2] = { Qca6490::BAUD_EVENT_SUBCODE, 0x01 };

                state.baudIndex = length != 0 ? parameters[0] : 0u;
                SendVendorEvent(event, sizeof(event));
            }
            return true;
        case Qca6490::OPCODE_ADDON_FEATURES:
            Put16(reply + 1, Qca6490::PRODUCT_ID);
            Put16(reply + 3, Qca6490::ROM_VERSION);
            VendorComplete(opcode, reply, 13);
            return true;
        case Qca6490::OPCODE_OTP_ACCESS:
            reply[1] = length != 0 ? parameters[0] : 0u;
            reply[2] = length > 1 ? parameters[1] : 0u;
            reply[3] = 0;
            VendorComplete(opcode, reply, 4);
            return true;
        case Qca6490::OPCODE_ENHANCED_LOG:
            reply[1] = length != 0 ? parameters[0] : 0u;
            VendorComplete(opcode, reply, 2);
            return true;
        case Qca6490::OPCODE_PRE_SHUTDOWN:
            VendorComplete(opcode, reply, 1);
            return true;
        default:
            break;
    }

    return false;
}

static void DispatchCommand()
{
    const Types::U16 opcode = static_cast<Types::U16>(state.packet[0] | (state.packet[1] << 8));
    const Types::U8 length = state.packet[2];
    const Types::U8* parameters = state.packet + 3;

    ++state.commandsReceived;

    if (opcode != Qca6490::OPCODE_EDL_PATCH || length == 0 || parameters[0] != Qca6490::EDL_TLV_DOWNLOAD)
    {
        TracePacket("command", state.packet, 3u + length);
    }

    if ((opcode >> 10) == 0x3F)
    {
        ++state.vendorCommandsReceived;

        if (VendorCommand(opcode, parameters, length)) return;
    }

    Hci::HandleCommand(state.hci, Now(), opcode, parameters, length, EmitToHost, nullptr);

    if (state.hci.lastUnknownOpcode == opcode && state.hci.unknownCommandCount != 0)
    {
        LOG_INFO(Log::Category::Device, "qca6490: unknown hci command 0x%04x (%u parameter bytes)", opcode, length);
    }
}

static void HostIbs(Types::U8 value)
{
    if (trace) LOG_INFO(Log::Category::Device, "qca6490: ibs in 0x%02x", value);

    state.ibsActive = 1;

    if (value == Qca6490::IBS_WAKE_IND)
    {
        SendIbs(Qca6490::IBS_WAKE_ACK);
        return;
    }

    if (value != Qca6490::IBS_WAKE_ACK) return;
    if (state.txState != static_cast<Types::U32>(Qca6490::TxState::WaitingForAck)) return;

    Types::U8 chunk[256];

    state.txState = static_cast<Types::U32>(Qca6490::TxState::Awake);
    state.idleSinceNanos = Now();

    while (state.held.count != 0)
    {
        const Types::U32 taken = RingPop(state.held, chunk, sizeof(chunk));

        RingPush(state.ready, chunk, taken);
    }
}

static Types::U32 HeaderBytesFor(Types::U8 type)
{
    if (type == Hci::PACKET_COMMAND) return 3;
    if (type == Hci::PACKET_ACL) return 4;
    if (type == Hci::PACKET_SCO) return 3;
    if (type == Hci::PACKET_ISO) return 4;

    return 0;
}

static Types::U32 PayloadBytes()
{
    const Types::U8* header = state.packet;

    if (state.packetType == Hci::PACKET_COMMAND || state.packetType == Hci::PACKET_SCO) return header[2];
    if (state.packetType == Hci::PACKET_ISO) return static_cast<Types::U32>(header[2] | (header[3] << 8)) & 0x3FFFu;

    return static_cast<Types::U32>(header[2] | (header[3] << 8));
}

static void PacketComplete()
{
    state.parseState = static_cast<Types::U32>(Qca6490::ParseState::Idle);

    if (state.packetType == Hci::PACKET_COMMAND) DispatchCommand();
}

static void ReceiveByte(Types::U8 value)
{
    const Qca6490::ParseState parse = static_cast<Qca6490::ParseState>(state.parseState);

    if (parse == Qca6490::ParseState::Idle)
    {
        if (value == Qca6490::IBS_WAKE_IND || value == Qca6490::IBS_WAKE_ACK || value == Qca6490::IBS_SLEEP_IND)
        {
            HostIbs(value);
            return;
        }

        state.headerBytes = HeaderBytesFor(value);

        if (state.headerBytes == 0)
        {
            ++state.droppedBytes;
            return;
        }

        state.packetType = value;
        state.received = 0;
        state.parseState = static_cast<Types::U32>(Qca6490::ParseState::Header);
        return;
    }

    if (parse == Qca6490::ParseState::Discard)
    {
        if (state.discardRemaining == 0 || --state.discardRemaining == 0) state.parseState = static_cast<Types::U32>(Qca6490::ParseState::Idle);
        return;
    }

    if (state.received >= Qca6490::PACKET_BYTES)
    {
        state.parseState = static_cast<Types::U32>(Qca6490::ParseState::Idle);
        state.received = 0;
        ++state.droppedBytes;
        return;
    }

    state.packet[state.received] = value;
    ++state.received;

    if (parse == Qca6490::ParseState::Header)
    {
        if (state.received < state.headerBytes) return;

        const Types::U32 payload = PayloadBytes();

        state.expected = state.headerBytes + payload;

        if (payload == 0)
        {
            PacketComplete();
            return;
        }

        if (state.expected > Qca6490::PACKET_BYTES)
        {
            state.discardRemaining = payload;
            state.parseState = static_cast<Types::U32>(Qca6490::ParseState::Discard);
            return;
        }

        state.parseState = static_cast<Types::U32>(Qca6490::ParseState::Payload);
        return;
    }

    if (state.received >= state.expected) PacketComplete();
}

static void DriveSwitchControl(bool level)
{
    if (!activeConfig.attachTlmm || activeConfig.switchControlGpio >= Tlmm::NUM_GPIOS) return;

    Tlmm::SetInputIdle(activeConfig.switchControlGpio, level);
    Tlmm::SetInput(activeConfig.switchControlGpio, level);
}

static void TlmmOutput(void* context, Types::U32 pin, bool level)
{
    (void)context;

    if (pin != activeConfig.enableGpio) return;

    Qca6490::SetPower(level && Tlmm::OutputEnabled(pin));
}

static void UartTransmit(const Types::U8* bytes, Types::U32 length)
{
    Qca6490::ReceiveFromHost(bytes, length);
}

Qca6490::Config Qca6490::DefaultConfig()
{
    Qca6490::Config config;

    config.uart = HsUart::DefaultConfig();
    config.enableGpio = SocMap::BT_EN_GPIO;
    config.switchControlGpio = SocMap::BT_SW_CTRL_GPIO;
    config.attachTlmm = true;

    return config;
}

Types::Status Qca6490::Initialise(const Qca6490::Config& config)
{
    if (initialised) Qca6490::Shutdown();

    activeConfig = config;
    trace = std::getenv("DM2Q_BT_TRACE") != nullptr;
    activeConfig.uart.transmit = UartTransmit;
    activeConfig.uart.pending = Qca6490::PendingToHost;
    activeConfig.uart.take = Qca6490::TakeToHost;

    PowerOff();

    const Types::Status status = HsUart::Initialise(activeConfig.uart);

    if (!Types::IsOk(status)) return status;

    if (config.attachTlmm)
    {
        const Types::Status sinkStatus = Tlmm::AddOutputSink(TlmmOutput, nullptr);

        if (!Types::IsOk(sinkStatus)) return sinkStatus;

        const bool powered = Tlmm::OutputEnabled(config.enableGpio) && Tlmm::DriveLevel(config.enableGpio);

        if (powered) PowerOnReset();

        DriveSwitchControl(powered);
    }

    initialised = true;

    LOG_INFO(Log::Category::Device, "qca6490: bluetooth controller on hs uart, BT_EN gpio %u", config.enableGpio);

    return Types::Status::Ok;
}

void Qca6490::Shutdown()
{
    HsUart::Shutdown();
    PowerOff();
    initialised = false;
}

bool Qca6490::IsInitialised()
{
    return initialised;
}

Types::U32 Qca6490::RegionCount()
{
    return activeConfig.uart.registerMmio ? 1u : 0u;
}

void Qca6490::SetPower(bool on)
{
    if (on == (state.powered != 0)) return;

    DriveSwitchControl(on);

    if (on)
    {
        const Types::U64 cycles = state.powerCycles + 1;

        PowerOnReset();
        state.powerCycles = cycles;
        LOG_INFO(Log::Category::Device, "qca6490: BT_EN high, controller out of reset (cycle %llu)", static_cast<unsigned long long>(cycles));
        return;
    }

    PowerOff();
    LOG_INFO(Log::Category::Device, "qca6490: BT_EN low, controller powered down");
}

bool Qca6490::Powered()
{
    return state.powered != 0;
}

void Qca6490::ReceiveFromHost(const Types::U8* bytes, Types::U32 length)
{
    if (state.powered == 0 || (!bytes && length != 0)) return;

    for (Types::U32 index = 0; index < length; ++index) ReceiveByte(bytes[index]);
}

Types::U32 Qca6490::PendingToHost()
{
    return state.ready.count;
}

Types::U32 Qca6490::TakeToHost(Types::U8* bytes, Types::U32 capacity)
{
    if (!bytes || capacity == 0) return 0;

    const Types::U32 taken = RingPop(state.ready, bytes, capacity);

    if (taken != 0) state.idleSinceNanos = Now();

    return taken;
}

void Qca6490::Poll()
{
    if (!initialised) return;

    Qca6490::PollAt(Now());
}

void Qca6490::PollAt(Types::U64 nowNanos)
{
    if (state.powered != 0)
    {
        Hci::Poll(state.hci, nowNanos, EmitToHost, nullptr);

        const bool idle = state.ready.count == 0 && state.held.count == 0;
        const Qca6490::TxState tx = static_cast<Qca6490::TxState>(state.txState);

        if (state.ibsActive != 0 && tx == Qca6490::TxState::Awake && idle && nowNanos >= state.idleSinceNanos &&
            nowNanos - state.idleSinceNanos >= Qca6490::IBS_IDLE_NANOS)
        {
            state.txState = static_cast<Types::U32>(Qca6490::TxState::Asleep);
            SendIbs(Qca6490::IBS_SLEEP_IND);
        }

        if (tx == Qca6490::TxState::WaitingForAck && state.ready.count == 0 && nowNanos >= state.wakeSentNanos &&
            nowNanos - state.wakeSentNanos >= Qca6490::IBS_WAKE_RETRANSMIT_NANOS)
        {
            state.wakeSentNanos = nowNanos;
            SendIbs(Qca6490::IBS_WAKE_IND);
        }
    }

    HsUart::Service();
}

const Qca6490::State& Qca6490::Current()
{
    return state;
}

void Qca6490::SetBdAddr(const Types::U8* address)
{
    if (!address) return;

    std::memcpy(state.hci.bdAddr, address, 6);
}

void Qca6490::SaveState(Qca6490::SavedState& saved)
{
    saved.controller = state;
    HsUart::SaveState(saved.uart);
}

bool Qca6490::RestoreState(const Qca6490::SavedState& saved)
{
    if (saved.controller.ready.head >= Qca6490::OUTPUT_BYTES || saved.controller.held.head >= Qca6490::OUTPUT_BYTES) return false;
    if (saved.controller.ready.count > Qca6490::OUTPUT_BYTES || saved.controller.held.count > Qca6490::OUTPUT_BYTES) return false;
    if (saved.controller.parseState > static_cast<Types::U32>(Qca6490::ParseState::Discard)) return false;
    if (saved.controller.txState > static_cast<Types::U32>(Qca6490::TxState::Asleep)) return false;
    if (saved.controller.received > Qca6490::PACKET_BYTES) return false;

    const Qca6490::ParseState parse = static_cast<Qca6490::ParseState>(saved.controller.parseState);

    if (parse == Qca6490::ParseState::Header &&
        (saved.controller.headerBytes == 0 || saved.controller.headerBytes > 4 || saved.controller.received >= saved.controller.headerBytes))
    {
        return false;
    }

    if (parse == Qca6490::ParseState::Payload &&
        (saved.controller.expected > Qca6490::PACKET_BYTES || saved.controller.received >= saved.controller.expected))
    {
        return false;
    }

    const Qca6490::State previous = state;
    state = saved.controller;

    if (!HsUart::RestoreState(saved.uart))
    {
        state = previous;
        return false;
    }

    return true;
}
