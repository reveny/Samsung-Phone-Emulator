#include "Glink.hpp"

#include "Clock.hpp"
#include "Fastrpc.hpp"
#include "Gpr.hpp"
#include "Log.hpp"
#include "Memory.hpp"
#include "Peripherals.hpp"
#include "Smem.hpp"

#include <atomic>
#include <cstring>
#include <mutex>

static constexpr Types::U32 EDGE_SLOTS = static_cast<Types::U32>(Glink::Edge::Count);
static constexpr Types::U32 SERVREG_NAME_LIMIT = 64u;
static constexpr Types::U32 QMI_MESSAGE_LIMIT = Ssc::MAX_MESSAGE_BYTES;
static constexpr Types::U32 QRTR_CONTROL_BYTES = 20u;
static constexpr Types::U32 SERVREG_DOMAIN_COUNT = 4u;
static constexpr Types::U32 SERVICE_COUNT = 4u;
static constexpr const char* QRTR_CHANNEL_NAME = "IPCRTR";
static constexpr const char* FASTRPC_CHANNEL_NAME = "fastrpcglink-apps-dsp";
static constexpr const char* GPR_CHANNEL_NAME = "adsp_apps";

struct ChannelState
{
    const char* name;
    Types::U16 remoteId;
    Types::U16 localId;
    Types::U32 outstanding;
};

struct IntentSlot
{
    Types::U32 channelIndex;
    Types::U32 intentId;
    Types::U32 size;
    bool used;
};

struct PendingSlot
{
    Types::U32 channelIndex;
    Types::U32 length;
    Types::U8 buffer[Glink::PENDING_PAYLOAD_BYTES];
};

struct EdgeState
{
    bool attached;
    bool versioned;
    bool announced;
    Types::GuestPhys descriptor;
    Types::GuestPhys inboundFifo;
    Types::GuestPhys outboundFifo;
    Types::U32 inboundBytes;
    Types::U32 outboundBytes;
    Types::U32 consumeTailIndex;
    Types::U32 peerHeadIndex;
    Types::U32 peerTailIndex;
    Types::U32 produceHeadIndex;
    Types::U32 ipccClient;
    Types::U32 ipccSignal;
    Types::U16 smemHost;
    Types::U32 intentDepth;
    Types::U32 intentSize;
    Types::U16 nextRemoteId;
    Types::U32 nextIntentId;
    Types::U32 channelCount;
    ChannelState channels[Glink::MAX_CHANNELS];
    IntentSlot intents[Glink::PEER_INTENT_SLOTS];
    PendingSlot pending[Glink::PENDING_SLOTS];
    Types::U32 rxFrames;
    Types::U32 txFrames;
    Types::U32 rxBytes;
    Types::U32 txBytes;
    Types::U32 desyncs;
    Types::U32 unknownCommands;
    Types::U32 unknownCommandMask;
    Types::U32 intentExhaustion;
    Types::U32 intentOverflow;
    Types::U32 droppedPackets;
    Types::U32 resets;
};

struct PdrSlot
{
    bool active;
    Types::U32 edgeIndex;
    Types::U32 channelIndex;
    Types::U32 destinationNode;
    Types::U32 destinationPort;
    Types::U32 localPort;
    char path[Glink::PDR_PATH_BYTES];
};

struct ServiceRecord
{
    Types::U32 service;
    Types::U32 instance;
    Types::U32 port;
};

struct DomainRecord
{
    const char* service;
    const char* domain;
};

static const char* const ADSP_CHANNELS[] =
{
    "adsp_apps",
    "IPCRTR",
    "fastrpcglink-apps-dsp"
};

static const char* const CDSP_CHANNELS[] =
{
    "cdsprmglink-apps-dsp"
};

static const char* const SPSS_CHANNELS[] =
{
    "sp_kernel",
    "sp_ssr",
    "cryptoapp",
    "sp_keymaster",
    "sec_nvm_sp_nvm",
    "sec_nvm_sp_keymaster"
};

static const ServiceRecord SERVICES[SERVICE_COUNT] =
{
    { Glink::SERVREG_LOCATOR_SERVICE, Glink::SERVREG_INSTANCE, 1u },
    { Glink::SERVREG_NOTIFIER_SERVICE, Glink::SERVREG_INSTANCE, 2u },
    // The ROM's pd-mapper advertises ADSP domains with instance 74 from
    // adspr/adsps/adspua.jsn. Serve that notifier as well as our locator's
    // instance 1, regardless of which locator wins discovery at boot.
    { Glink::SERVREG_NOTIFIER_SERVICE, (74u << 8) | 1u, 3u },
    { Ssc::SERVICE_ID, (Ssc::SERVICE_INSTANCE << 8) | Ssc::SERVICE_VERSION, Ssc::SERVICE_PORT }
};

static const DomainRecord DOMAINS[SERVREG_DOMAIN_COUNT] =
{
    { "avs/audio", "msm/adsp/audio_pd" },
    { "tms/servreg", "msm/adsp/charger_pd" },
    { "tms/servreg", "msm/adsp/sensor_pd" },
    { "tms/servreg", "msm/adsp/audio_pd" }
};

static std::recursive_mutex edgeLock;
static bool initialised = false;
static EdgeState edges[EDGE_SLOTS];
static PdrSlot pdrQueue[Glink::PDR_QUEUE_SLOTS];
static Types::U64 pdrNextDeadline = 0;
static Types::U32 pdrRounds = 0;
static Types::U16 pdrIndicationTxn = 1;
static Types::U32 qmiRequests = 0;
static Types::U32 qmiReplies = 0;
static Types::U32 pdrIndications = 0;
static Types::U32 qrtrPackets = 0;
static Types::U32 unroutedData = 0;
static Types::U32 gprLostReplies = 0;
static Glink::SpssReceiver spssReceiver = nullptr;
static Glink::SpssService spssService = nullptr;
static void* spssContext = nullptr;

static Types::U16 Load16(const Types::U8* bytes)
{
    return static_cast<Types::U16>(static_cast<Types::U16>(bytes[0]) | (static_cast<Types::U16>(bytes[1]) << 8));
}

static Types::U32 Load32(const Types::U8* bytes)
{
    return static_cast<Types::U32>(bytes[0]) | (static_cast<Types::U32>(bytes[1]) << 8)
        | (static_cast<Types::U32>(bytes[2]) << 16) | (static_cast<Types::U32>(bytes[3]) << 24);
}

static void Store16(Types::U8* bytes, Types::U16 value)
{
    bytes[0] = static_cast<Types::U8>(value);
    bytes[1] = static_cast<Types::U8>(value >> 8);
}

static void Store32(Types::U8* bytes, Types::U32 value)
{
    bytes[0] = static_cast<Types::U8>(value);
    bytes[1] = static_cast<Types::U8>(value >> 8);
    bytes[2] = static_cast<Types::U8>(value >> 16);
    bytes[3] = static_cast<Types::U8>(value >> 24);
}

Types::U32 Glink::AlignFrame(Types::U32 value)
{
    return (value + (Glink::FRAME_ALIGNMENT - 1u)) & ~(Glink::FRAME_ALIGNMENT - 1u);
}

Types::U32 Glink::FrameBytes(Types::U32 payloadBytes)
{
    return Glink::HEADER_BYTES + Glink::AlignFrame(payloadBytes);
}

Glink::Decode Glink::PayloadBytesFor(Types::U16 command, Types::U32 param2, const Types::U8* prologue, Types::U32 available,
                                     Types::U32& payloadBytes)
{
    payloadBytes = 0;

    if (command == Glink::CMD_OPEN)
    {
        if (param2 > Glink::MAX_PAYLOAD_BYTES) return Glink::Decode::Invalid;

        payloadBytes = param2;

        return Glink::Decode::Ok;
    }

    if (command == Glink::CMD_INTENT)
    {
        if (param2 > Glink::MAX_PAYLOAD_BYTES / Glink::INTENT_PAIR_BYTES) return Glink::Decode::Invalid;

        payloadBytes = param2 * Glink::INTENT_PAIR_BYTES;

        return Glink::Decode::Ok;
    }

    if (command == Glink::CMD_TX_DATA || command == Glink::CMD_TX_DATA_CONT)
    {
        if (!prologue) return Glink::Decode::Invalid;
        if (available < Glink::HEADER_BYTES + Glink::CHUNK_HEADER_BYTES) return Glink::Decode::Incomplete;

        const Types::U32 chunkBytes = Load32(prologue + Glink::HEADER_BYTES);

        if (chunkBytes > Glink::MAX_PAYLOAD_BYTES - Glink::CHUNK_HEADER_BYTES) return Glink::Decode::Invalid;

        payloadBytes = Glink::CHUNK_HEADER_BYTES + Glink::AlignFrame(chunkBytes);

        return Glink::Decode::Ok;
    }

    if (command >= Glink::COMMAND_LIMIT) return Glink::Decode::Invalid;

    return Glink::Decode::Ok;
}

bool Glink::EncodeFrame(Types::U16 command, Types::U16 param1, Types::U32 param2, const void* payload,
                        Types::U32 payloadBytes, Types::U8* output, Types::U32 capacity, Types::U32& produced)
{
    produced = 0;

    if (!output) return false;
    if (payloadBytes > Glink::MAX_PAYLOAD_BYTES) return false;
    if (payloadBytes != 0 && !payload) return false;

    const Types::U32 total = Glink::FrameBytes(payloadBytes);

    if (total > capacity) return false;

    std::memset(output, 0, total);
    Store16(output, command);
    Store16(output + 2, param1);
    Store32(output + 4, param2);

    if (payloadBytes != 0) std::memcpy(output + Glink::HEADER_BYTES, payload, payloadBytes);

    produced = total;

    return true;
}

Glink::Decode Glink::DecodeFrame(const Types::U8* bytes, Types::U32 available, Glink::Frame& frame)
{
    frame = {};

    if (!bytes) return Glink::Decode::Invalid;
    if (available < Glink::HEADER_BYTES) return Glink::Decode::Incomplete;

    const Types::U16 command = Load16(bytes);
    const Types::U16 param1 = Load16(bytes + 2);
    const Types::U32 param2 = Load32(bytes + 4);
    Types::U32 payloadBytes = 0;
    const Glink::Decode sized = Glink::PayloadBytesFor(command, param2, bytes, available, payloadBytes);

    if (sized != Glink::Decode::Ok) return sized;

    const Types::U32 total = Glink::FrameBytes(payloadBytes);

    if (total > available) return Glink::Decode::Incomplete;

    frame.command = command;
    frame.param1 = param1;
    frame.param2 = param2;
    frame.payloadBytes = payloadBytes;
    frame.totalBytes = total;

    return Glink::Decode::Ok;
}

static EdgeState* EdgeAt(Glink::Edge edge)
{
    const Types::U32 index = static_cast<Types::U32>(edge);

    if (index >= EDGE_SLOTS) return nullptr;

    return &edges[index];
}

static Types::U32 DescriptorWord(const EdgeState& state, Types::U32 index)
{
    Types::U8 raw[4] = {};

    if (!Types::IsOk(Memory::ReadBlock(state.descriptor + index * 4u, raw, sizeof(raw)))) return 0;

    return Load32(raw);
}

static void DescriptorWordSet(const EdgeState& state, Types::U32 index, Types::U32 value)
{
    Types::U8 raw[4];

    Store32(raw, value);
    Memory::WriteBlock(state.descriptor + index * 4u, raw, sizeof(raw));
}

static bool RingCopyOut(Types::GuestPhys fifo, Types::U32 capacity, Types::U32 start, Types::U8* destination,
                        Types::U32 length)
{
    if (length == 0) return true;
    if (capacity == 0 || length > capacity) return false;

    const Types::U32 offset = start % capacity;
    const Types::U32 first = capacity - offset < length ? capacity - offset : length;

    if (!Types::IsOk(Memory::ReadBlock(fifo + offset, destination, first))) return false;
    if (first == length) return true;

    return Types::IsOk(Memory::ReadBlock(fifo, destination + first, length - first));
}

static bool RingCopyIn(Types::GuestPhys fifo, Types::U32 capacity, Types::U32 start, const Types::U8* source,
                       Types::U32 length)
{
    if (length == 0) return true;
    if (capacity == 0 || length > capacity) return false;

    const Types::U32 offset = start % capacity;
    const Types::U32 first = capacity - offset < length ? capacity - offset : length;

    if (!Types::IsOk(Memory::WriteBlock(fifo + offset, source, first))) return false;
    if (first == length) return true;

    return Types::IsOk(Memory::WriteBlock(fifo, source + first, length - first));
}

static Types::U32 InboundAvailable(const EdgeState& state)
{
    if (!state.attached || state.inboundBytes == 0) return 0;

    const Types::U32 head = DescriptorWord(state, state.peerHeadIndex);
    const Types::U32 tail = DescriptorWord(state, state.consumeTailIndex);

    if (head >= state.inboundBytes || tail >= state.inboundBytes) return 0;

    return head >= tail ? head - tail : state.inboundBytes - tail + head;
}

static Types::U32 OutboundSpace(const EdgeState& state)
{
    if (!state.attached || state.outboundBytes < 2u) return 0;

    const Types::U32 head = DescriptorWord(state, state.produceHeadIndex);
    const Types::U32 tail = DescriptorWord(state, state.peerTailIndex);

    if (head >= state.outboundBytes || tail >= state.outboundBytes) return 0;

    return (tail > head ? tail - head : state.outboundBytes - head + tail) - 1u;
}

static Types::U32 OutboundAvailable(const EdgeState& state)
{
    if (!state.attached || state.outboundBytes == 0) return 0;

    const Types::U32 head = DescriptorWord(state, state.produceHeadIndex);
    const Types::U32 tail = DescriptorWord(state, state.peerTailIndex);

    if (head >= state.outboundBytes || tail >= state.outboundBytes) return 0;

    return head >= tail ? head - tail : state.outboundBytes - tail + head;
}

static bool EmitLocked(EdgeState& state, Types::U16 command, Types::U16 param1, Types::U32 param2, const void* payload,
                       Types::U32 payloadBytes)
{
    Types::U8 staging[Glink::MAX_FRAME_BYTES];
    Types::U32 produced = 0;

    if (!state.attached) return false;

    const Types::U32 total = Glink::FrameBytes(payloadBytes);

    if (!Glink::EncodeFrame(command, param1, param2, payload, payloadBytes, staging, sizeof(staging), produced)) return false;
    if (produced != total) return false;
    if (total > state.outboundBytes) return false;
    if (total > OutboundSpace(state)) return false;

    const Types::U32 head = DescriptorWord(state, state.produceHeadIndex);

    if (!RingCopyIn(state.outboundFifo, state.outboundBytes, head, staging, total)) return false;

    std::atomic_thread_fence(std::memory_order_release);
    DescriptorWordSet(state, state.produceHeadIndex,
                      static_cast<Types::U32>((static_cast<Types::U64>(head) + total) % state.outboundBytes));

    ++state.txFrames;
    state.txBytes += total;

    Peripherals::SignalAp(state.ipccClient, state.ipccSignal);

    return true;
}

static Types::U32 ChannelIndexById(const EdgeState& state, Types::U16 id)
{
    for (Types::U32 index = 0; index < state.channelCount; ++index)
    {
        if (state.channels[index].localId == id && state.channels[index].remoteId != 0) return index;
    }

    for (Types::U32 index = 0; index < state.channelCount; ++index)
    {
        if (state.channels[index].remoteId == id && state.channels[index].remoteId != 0) return index;
    }

    return Glink::MAX_CHANNELS;
}

static void ClearIntents(EdgeState& state)
{
    for (Types::U32 index = 0; index < Glink::PEER_INTENT_SLOTS; ++index)
    {
        state.intents[index] = {};
        state.intents[index].channelIndex = Glink::MAX_CHANNELS;
    }

    for (Types::U32 index = 0; index < Glink::PENDING_SLOTS; ++index)
    {
        state.pending[index].channelIndex = Glink::MAX_CHANNELS;
        state.pending[index].length = 0;
    }
}

static void ResetLocked(EdgeState& state)
{
    if (state.attached && state.descriptor != 0)
    {
        DescriptorWordSet(state, state.consumeTailIndex, 0);
        DescriptorWordSet(state, state.produceHeadIndex, 0);
    }

    state.versioned = false;
    state.announced = false;
    state.nextRemoteId = 0;
    state.nextIntentId = 1;

    for (Types::U32 index = 0; index < state.channelCount; ++index)
    {
        if (std::strcmp(state.channels[index].name, GPR_CHANNEL_NAME) == 0) Gpr::DropPending();

        state.channels[index].remoteId = 0;
        state.channels[index].localId = 0;
        state.channels[index].outstanding = 0;
    }

    ClearIntents(state);
    ++state.resets;
}

static void ResynchroniseLocked(EdgeState& state)
{
    if (!state.attached || state.inboundBytes == 0) return;

    const Types::U32 head = DescriptorWord(state, state.peerHeadIndex);

    if (head >= state.inboundBytes)
    {
        ResetLocked(state);
        return;
    }

    DescriptorWordSet(state, state.consumeTailIndex, head);
}

static bool PostIntentLocked(EdgeState& state, Types::U32 channelIndex, Types::U32 size)
{
    Types::U8 payload[Glink::INTENT_PAIR_BYTES];

    if (channelIndex >= state.channelCount) return false;

    Store32(payload, size);
    Store32(payload + 4, state.nextIntentId);

    if (!EmitLocked(state, Glink::CMD_INTENT, state.channels[channelIndex].remoteId, 1u, payload, sizeof(payload)))
    {
        return false;
    }

    ++state.nextIntentId;

    return true;
}

static void RefillIntentsLocked(EdgeState& state, Types::U32 channelIndex)
{
    if (channelIndex >= state.channelCount) return;

    while (state.channels[channelIndex].outstanding < state.intentDepth)
    {
        if (!PostIntentLocked(state, channelIndex, state.intentSize)) return;

        ++state.channels[channelIndex].outstanding;
    }
}

static void TopUpIntentsLocked(EdgeState& state)
{
    for (Types::U32 index = 0; index < state.channelCount; ++index)
    {
        if (state.channels[index].remoteId != 0 && state.channels[index].localId != 0) RefillIntentsLocked(state, index);
    }
}

static void NoteIntentLocked(EdgeState& state, Types::U32 channelIndex, Types::U32 size, Types::U32 intentId)
{
    Types::U32 slot = Glink::PEER_INTENT_SLOTS;

    if (intentId == 0) return;
    if (channelIndex >= Glink::MAX_CHANNELS) return;

    for (Types::U32 index = 0; index < Glink::PEER_INTENT_SLOTS; ++index)
    {
        if (state.intents[index].intentId == intentId && state.intents[index].channelIndex == channelIndex)
        {
            slot = index;
            break;
        }

        if (slot == Glink::PEER_INTENT_SLOTS && state.intents[index].intentId == 0) slot = index;
    }

    if (slot >= Glink::PEER_INTENT_SLOTS)
    {
        ++state.intentOverflow;
        LOG_WARN(Log::Category::Device, "glink: peer intent table full, dropped iid=%u size=%u", intentId, size);
        return;
    }

    state.intents[slot].channelIndex = channelIndex;
    state.intents[slot].intentId = intentId;
    state.intents[slot].size = size;
    state.intents[slot].used = false;
}

static void ReleaseIntentLocked(EdgeState& state, Types::U32 channelIndex, Types::U32 intentId, bool reuse)
{
    for (Types::U32 index = 0; index < Glink::PEER_INTENT_SLOTS; ++index)
    {
        if (state.intents[index].intentId != intentId) continue;
        if (state.intents[index].channelIndex != channelIndex) continue;

        if (reuse)
        {
            state.intents[index].used = false;
            return;
        }

        state.intents[index] = {};
        state.intents[index].channelIndex = Glink::MAX_CHANNELS;

        return;
    }
}

static Types::U32 FreeIntentLocked(const EdgeState& state, Types::U32 channelIndex, Types::U32 length)
{
    for (Types::U32 index = 0; index < Glink::PEER_INTENT_SLOTS; ++index)
    {
        if (state.intents[index].intentId == 0) continue;
        if (state.intents[index].used) continue;
        if (state.intents[index].channelIndex != channelIndex) continue;
        if (state.intents[index].size < length) continue;

        return index;
    }

    return Glink::PEER_INTENT_SLOTS;
}

static bool SendDataLocked(EdgeState& state, Types::U32 channelIndex, const Types::U8* data, Types::U32 length)
{
    Types::U8 message[Glink::PENDING_PAYLOAD_BYTES + Glink::CHUNK_HEADER_BYTES];

    if (channelIndex >= state.channelCount) return false;
    if (length == 0 || length > Glink::PENDING_PAYLOAD_BYTES) return false;

    const Types::U32 slot = FreeIntentLocked(state, channelIndex, length);

    if (slot < Glink::PEER_INTENT_SLOTS)
    {
        const Types::U32 padded = Glink::CHUNK_HEADER_BYTES + Glink::AlignFrame(length);

        std::memset(message, 0, padded);
        Store32(message, length);
        Store32(message + 4, 0);
        std::memcpy(message + Glink::CHUNK_HEADER_BYTES, data, length);

        if (!EmitLocked(state, Glink::CMD_TX_DATA, state.channels[channelIndex].remoteId, state.intents[slot].intentId,
                        message, padded))
        {
            LOG_WARN(Log::Category::Device, "glink: emit of %u bytes on '%s' failed, outbound space %u", length,
                     state.channels[channelIndex].name, OutboundSpace(state));
            return false;
        }

        state.intents[slot].used = true;

        return true;
    }

    ++state.intentExhaustion;

    for (Types::U32 index = 0; index < Glink::PENDING_SLOTS; ++index)
    {
        if (state.pending[index].length != 0) continue;

        state.pending[index].channelIndex = channelIndex;
        state.pending[index].length = length;
        std::memcpy(state.pending[index].buffer, data, length);

        EmitLocked(state, Glink::CMD_RX_INTENT_REQ, state.channels[channelIndex].remoteId, length, nullptr, 0);

        return false;
    }

    ++state.droppedPackets;
    LOG_WARN(Log::Category::Device, "glink: dropped %u bytes on channel %u, pending queue full", length, channelIndex);

    return false;
}

static void FlushPendingLocked(EdgeState& state)
{
    for (Types::U32 index = 0; index < Glink::PENDING_SLOTS; ++index)
    {
        if (state.pending[index].length == 0) continue;

        const Types::U32 channelIndex = state.pending[index].channelIndex;
        const Types::U32 length = state.pending[index].length;

        if (length > Glink::PENDING_PAYLOAD_BYTES || channelIndex >= state.channelCount)
        {
            state.pending[index].length = 0;
            state.pending[index].channelIndex = Glink::MAX_CHANNELS;
            continue;
        }

        if (FreeIntentLocked(state, channelIndex, length) >= Glink::PEER_INTENT_SLOTS) continue;

        Types::U8 copy[Glink::PENDING_PAYLOAD_BYTES];

        std::memcpy(copy, state.pending[index].buffer, length);
        state.pending[index].length = 0;
        state.pending[index].channelIndex = Glink::MAX_CHANNELS;

        SendDataLocked(state, channelIndex, copy, length);
    }
}

static void AnnounceChannelsLocked(EdgeState& state)
{
    if (state.announced) return;

    state.announced = true;

    for (Types::U32 index = 0; index < state.channelCount; ++index)
    {
        const char* name = state.channels[index].name;
        const Types::U32 length = static_cast<Types::U32>(std::strlen(name)) + 1u;

        ++state.nextRemoteId;
        state.channels[index].remoteId = state.nextRemoteId;

        EmitLocked(state, Glink::CMD_OPEN, state.channels[index].remoteId, length, name, length);
        LOG_INFO(Log::Category::Device, "glink: announced channel '%s' rcid=%u", name, state.channels[index].remoteId);
    }
}

static void QrtrSendTo(EdgeState& state, Types::U32 channelIndex, Types::U32 type, Types::U32 sourcePort,
                       Types::U32 destinationNode, Types::U32 destinationPort, const Types::U8* payload, Types::U32 length)
{
    if (length > QMI_MESSAGE_LIMIT) return;

    Types::U8 packet[Glink::QRTR_HEADER_BYTES + QMI_MESSAGE_LIMIT];

    const Types::U32 padded = (length + 3u) & ~3u;

    if (padded > QMI_MESSAGE_LIMIT) return;

    std::memset(packet, 0, Glink::QRTR_HEADER_BYTES + padded);
    Store32(packet + 0, 1u);
    Store32(packet + 4, type);
    Store32(packet + 8, Glink::QRTR_NODE_ADSP);
    Store32(packet + 12, sourcePort);
    Store32(packet + 16, 0u);
    Store32(packet + 20, length);
    Store32(packet + 24, destinationNode);
    Store32(packet + 28, destinationPort);

    if (length != 0 && payload) std::memcpy(packet + Glink::QRTR_HEADER_BYTES, payload, length);

    SendDataLocked(state, channelIndex, packet, Glink::QRTR_HEADER_BYTES + padded);
}

static void QrtrSendControl(EdgeState& state, Types::U32 channelIndex, Types::U32 type, Types::U32 destinationNode,
                            const Types::U8* payload, Types::U32 length)
{
    QrtrSendTo(state, channelIndex, type, Glink::QRTR_PORT_CTRL, destinationNode, Glink::QRTR_PORT_CTRL, payload, length);
}

static Types::U32 PutResultTlv(Types::U8* message, Types::U32 offset)
{
    message[offset] = 0x02u;
    Store16(message + offset + 1u, 4u);
    Store16(message + offset + 3u, 0u);
    Store16(message + offset + 5u, 0u);

    return offset + 7u;
}

static void QmiReplyDomainList(EdgeState& state, Types::U32 channelIndex, Types::U32 destinationNode,
                               Types::U32 destinationPort, Types::U32 localPort, Types::U16 txn, const char* service)
{
    Types::U8 message[QMI_MESSAGE_LIMIT];
    Types::U32 offset = 0;
    Types::U32 matches = 0;

    for (Types::U32 index = 0; index < SERVREG_DOMAIN_COUNT; ++index)
    {
        if (service && std::strcmp(service, DOMAINS[index].service) == 0) ++matches;
    }

    std::memset(message, 0, sizeof(message));
    message[offset++] = static_cast<Types::U8>(Glink::QMI_TYPE_RESPONSE);
    Store16(message + offset, txn);
    offset += 2u;
    Store16(message + offset, Glink::SERVREG_GET_DOMAIN_LIST_REQ);
    offset += 2u;
    offset += 2u;

    const Types::U32 body = offset;

    offset = PutResultTlv(message, offset);

    message[offset++] = 0x10u;
    Store16(message + offset, 2u);
    offset += 2u;
    Store16(message + offset, static_cast<Types::U16>(matches));
    offset += 2u;

    message[offset++] = 0x11u;
    Store16(message + offset, 2u);
    offset += 2u;
    Store16(message + offset, 1u);
    offset += 2u;

    if (matches != 0)
    {
        Types::U32 tlvLength = 1u;

        for (Types::U32 index = 0; index < SERVREG_DOMAIN_COUNT; ++index)
        {
            if (!service || std::strcmp(service, DOMAINS[index].service) != 0) continue;

            tlvLength += 1u + static_cast<Types::U32>(std::strlen(DOMAINS[index].domain)) + 4u + 1u + 4u;
        }

        message[offset++] = 0x12u;
        Store16(message + offset, static_cast<Types::U16>(tlvLength));
        offset += 2u;
        message[offset++] = static_cast<Types::U8>(matches);

        for (Types::U32 index = 0; index < SERVREG_DOMAIN_COUNT; ++index)
        {
            if (!service || std::strcmp(service, DOMAINS[index].service) != 0) continue;

            const Types::U32 nameLength = static_cast<Types::U32>(std::strlen(DOMAINS[index].domain));

            if (offset + nameLength + 10u > sizeof(message)) return;

            message[offset++] = static_cast<Types::U8>(nameLength);
            std::memcpy(message + offset, DOMAINS[index].domain, nameLength);
            offset += nameLength;
            Store32(message + offset, 1u);
            offset += 4u;
            message[offset++] = 0u;
            Store32(message + offset, 0u);
            offset += 4u;
        }
    }

    Store16(message + 5, static_cast<Types::U16>(offset - body));
    QrtrSendTo(state, channelIndex, Glink::QRTR_TYPE_DATA, localPort, destinationNode, destinationPort, message, offset);
    ++qmiReplies;
    LOG_INFO(Log::Category::Device, "glink: replied GET_DOMAIN_LIST txn=%u service='%s' with %u domain(s)", txn,
             service ? service : "?", matches);
}

static void QmiReplySimple(EdgeState& state, Types::U32 channelIndex, Types::U32 destinationNode,
                           Types::U32 destinationPort, Types::U32 localPort, Types::U16 txn, Types::U16 messageId)
{
    Types::U8 message[32];
    Types::U32 offset = 0;

    std::memset(message, 0, sizeof(message));
    message[offset++] = static_cast<Types::U8>(Glink::QMI_TYPE_RESPONSE);
    Store16(message + offset, txn);
    offset += 2u;
    Store16(message + offset, messageId);
    offset += 2u;
    offset += 2u;
    offset = PutResultTlv(message, offset);
    Store16(message + 5, static_cast<Types::U16>(offset - Glink::QMI_HEADER_BYTES));

    QrtrSendTo(state, channelIndex, Glink::QRTR_TYPE_DATA, localPort, destinationNode, destinationPort, message, offset);
    ++qmiReplies;
}

static void QmiSendStateIndication(EdgeState& state, Types::U32 channelIndex, Types::U32 destinationNode,
                                   Types::U32 destinationPort, Types::U32 localPort, const char* path)
{
    Types::U8 message[128];
    Types::U32 offset = 0;
    const Types::U32 pathLength = static_cast<Types::U32>(std::strlen(path));

    if (pathLength + 24u > sizeof(message)) return;

    std::memset(message, 0, sizeof(message));
    message[offset++] = static_cast<Types::U8>(Glink::QMI_TYPE_INDICATION);
    Store16(message + offset, pdrIndicationTxn);
    offset += 2u;
    Store16(message + offset, Glink::SERVREG_STATE_UPDATED_IND_ID);
    offset += 2u;
    offset += 2u;

    message[offset++] = 0x01u;
    Store16(message + offset, 4u);
    offset += 2u;
    Store32(message + offset, Glink::SERVREG_SERVICE_STATE_UP);
    offset += 4u;

    message[offset++] = 0x02u;
    Store16(message + offset, static_cast<Types::U16>(pathLength));
    offset += 2u;
    std::memcpy(message + offset, path, pathLength);
    offset += pathLength;

    message[offset++] = 0x03u;
    Store16(message + offset, 2u);
    offset += 2u;
    Store16(message + offset, pdrIndicationTxn);
    offset += 2u;

    Store16(message + 5, static_cast<Types::U16>(offset - Glink::QMI_HEADER_BYTES));
    ++pdrIndicationTxn;

    QrtrSendTo(state, channelIndex, Glink::QRTR_TYPE_DATA, localPort, destinationNode, destinationPort, message, offset);
    ++pdrIndications;
}

static void QmiReplyRegisterListener(EdgeState& state, Types::U32 edgeIndex, Types::U32 channelIndex,
                                     Types::U32 destinationNode, Types::U32 destinationPort, Types::U32 localPort,
                                     Types::U16 txn, const char* path)
{
    Types::U8 message[64];
    Types::U32 offset = 0;

    std::memset(message, 0, sizeof(message));
    message[offset++] = static_cast<Types::U8>(Glink::QMI_TYPE_RESPONSE);
    Store16(message + offset, txn);
    offset += 2u;
    Store16(message + offset, Glink::SERVREG_REGISTER_LISTENER_REQ);
    offset += 2u;
    offset += 2u;
    offset = PutResultTlv(message, offset);

    message[offset++] = 0x10u;
    Store16(message + offset, 4u);
    offset += 2u;
    Store32(message + offset, Glink::SERVREG_SERVICE_STATE_UP);
    offset += 4u;

    Store16(message + 5, static_cast<Types::U16>(offset - Glink::QMI_HEADER_BYTES));
    QrtrSendTo(state, channelIndex, Glink::QRTR_TYPE_DATA, localPort, destinationNode, destinationPort, message, offset);
    ++qmiReplies;
    LOG_INFO(Log::Category::Device, "glink: replied REGISTER_LISTENER txn=%u path='%s'", txn, path);

    for (Types::U32 index = 0; index < Glink::PDR_QUEUE_SLOTS; ++index)
    {
        if (pdrQueue[index].active) continue;

        pdrQueue[index].active = true;
        pdrQueue[index].edgeIndex = edgeIndex;
        pdrQueue[index].channelIndex = channelIndex;
        pdrQueue[index].destinationNode = destinationNode;
        pdrQueue[index].destinationPort = destinationPort;
        pdrQueue[index].localPort = localPort;
        const Types::U32 pathLength = static_cast<Types::U32>(std::strlen(path));
        const Types::U32 copyLength = pathLength < Glink::PDR_PATH_BYTES - 1u ? pathLength : Glink::PDR_PATH_BYTES - 1u;

        std::memset(pdrQueue[index].path, 0, sizeof(pdrQueue[index].path));
        std::memcpy(pdrQueue[index].path, path, copyLength);
        break;
    }

    pdrRounds = 0;
    pdrNextDeadline = Clock::GuestNanos() + Glink::PDR_INDICATION_DELAY_NANOS;
}

static void QrtrAnnounceServices(EdgeState& state, Types::U32 channelIndex, Types::U32 destinationNode)
{
    for (Types::U32 index = 0; index < SERVICE_COUNT; ++index)
    {
        Types::U8 record[QRTR_CONTROL_BYTES] = {};

        Store32(record + 0, Glink::QRTR_TYPE_NEW_SERVER);
        Store32(record + 4, SERVICES[index].service);
        Store32(record + 8, SERVICES[index].instance);
        Store32(record + 12, Glink::QRTR_NODE_ADSP);
        Store32(record + 16, SERVICES[index].port);
        QrtrSendControl(state, channelIndex, Glink::QRTR_TYPE_NEW_SERVER, destinationNode, record, sizeof(record));
        LOG_INFO(Log::Category::Device, "glink: announced qrtr service 0x%x instance 0x%x port %u", SERVICES[index].service,
                 SERVICES[index].instance, SERVICES[index].port);
    }
}

static void QmiHandleRequest(EdgeState& state, Types::U32 edgeIndex, Types::U32 channelIndex, const Types::U8* packet,
                             Types::U32 length)
{
    const Types::U8* body = packet + Glink::QRTR_HEADER_BYTES;
    const Types::U32 bodyLength = length - Glink::QRTR_HEADER_BYTES;
    const Types::U32 sourceNode = Load32(packet + 8);
    const Types::U32 sourcePort = Load32(packet + 12);
    const Types::U32 localPort = Load32(packet + 28);
    const Types::U16 txn = Load16(body + 1);
    const Types::U16 messageId = Load16(body + 3);

    if (localPort == Ssc::SERVICE_PORT)
    {
        ++qmiRequests;
        Ssc::HandleRequest(sourceNode, sourcePort, body, bodyLength, Clock::CounterValue());
        return;
    }

    if (body[0] != Glink::QMI_TYPE_REQUEST) return;

    ++qmiRequests;

    if (messageId == Glink::SERVREG_GET_DOMAIN_LIST_REQ)
    {
        char service[SERVREG_NAME_LIMIT] = {};

        if (bodyLength >= Glink::QMI_HEADER_BYTES + 3u && body[Glink::QMI_HEADER_BYTES] == 0x01u)
        {
            Types::U32 nameLength = Load16(body + Glink::QMI_HEADER_BYTES + 1u);

            if (nameLength > SERVREG_NAME_LIMIT - 1u) nameLength = SERVREG_NAME_LIMIT - 1u;
            if (Glink::QMI_HEADER_BYTES + 3u + nameLength <= bodyLength)
            {
                std::memcpy(service, body + Glink::QMI_HEADER_BYTES + 3u, nameLength);
            }
        }

        QmiReplyDomainList(state, channelIndex, sourceNode, sourcePort, localPort, txn, service);
        return;
    }

    if (messageId == Glink::SERVREG_REGISTER_LISTENER_REQ)
    {
        char path[Glink::PDR_PATH_BYTES] = {};
        Types::U32 offset = Glink::QMI_HEADER_BYTES;

        while (offset + 3u <= bodyLength)
        {
            const Types::U8 tag = body[offset];
            const Types::U32 tlvLength = Load16(body + offset + 1u);

            if (tag == 0x02u && offset + 3u + tlvLength <= bodyLength)
            {
                const Types::U32 copyLength = tlvLength < Glink::PDR_PATH_BYTES - 1u ? tlvLength : Glink::PDR_PATH_BYTES - 1u;

                std::memcpy(path, body + offset + 3u, copyLength);
            }

            if (tlvLength == 0 && tag == 0) break;

            offset += 3u + tlvLength;
        }

        QmiReplyRegisterListener(state, edgeIndex, channelIndex, sourceNode, sourcePort, localPort, txn, path);
        return;
    }

    if (messageId == Glink::SERVREG_SET_ACK_REQ)
    {
        QmiReplySimple(state, channelIndex, sourceNode, sourcePort, localPort, txn, Glink::SERVREG_SET_ACK_REQ);
        return;
    }
}

static void QrtrHandle(EdgeState& state, Types::U32 edgeIndex, Types::U32 channelIndex, const Types::U8* packet,
                       Types::U32 length)
{
    if (length < Glink::QRTR_HEADER_BYTES) return;

    const Types::U32 type = Load32(packet + 4);
    const Types::U32 sourceNode = Load32(packet + 8);

    ++qrtrPackets;
    LOG_DEBUG(Log::Category::Device, "glink: QRTR type=%u source=%u:%u destination=%u:%u bytes=%u",
              type, sourceNode, Load32(packet + 12), Load32(packet + 24), Load32(packet + 28), length);

    if (type == Glink::QRTR_TYPE_DATA && Load32(packet + 16) != 0)
    {
        Types::U8 resume[QRTR_CONTROL_BYTES] = {};

        Store32(resume + 0, Glink::QRTR_TYPE_RESUME_TX);
        Store32(resume + 4, Load32(packet + 24));
        Store32(resume + 8, Load32(packet + 28));
        QrtrSendControl(state, channelIndex, Glink::QRTR_TYPE_RESUME_TX, sourceNode, resume, sizeof(resume));
    }

    if (type == Glink::QRTR_TYPE_DATA && length >= Glink::QRTR_HEADER_BYTES + Glink::QMI_HEADER_BYTES)
    {
        QmiHandleRequest(state, edgeIndex, channelIndex, packet, length);
        return;
    }

    if (type == Glink::QRTR_TYPE_HELLO)
    {
        Types::U8 hello[QRTR_CONTROL_BYTES] = {};

        Store32(hello, Glink::QRTR_TYPE_HELLO);
        QrtrSendControl(state, channelIndex, Glink::QRTR_TYPE_HELLO, sourceNode, hello, sizeof(hello));
        LOG_INFO(Log::Category::Device, "glink: replied qrtr HELLO as node %u", Glink::QRTR_NODE_ADSP);
        QrtrAnnounceServices(state, channelIndex, sourceNode);
        return;
    }

    if (type == Glink::QRTR_TYPE_DEL_CLIENT && length >= Glink::QRTR_HEADER_BYTES + 12u)
    {
        Ssc::ClientGone(Load32(packet + Glink::QRTR_HEADER_BYTES + 4u), Load32(packet + Glink::QRTR_HEADER_BYTES + 8u));
        return;
    }

    if (type == Glink::QRTR_TYPE_BYE)
    {
        Ssc::NodeGone(sourceNode);
        return;
    }

    if (type != Glink::QRTR_TYPE_NEW_LOOKUP)
    {
        LOG_DEBUG(Log::Category::Device, "glink: unhandled qrtr control type %u from node %u", type, sourceNode);
    }
}

static void FastrpcInvoke(EdgeState& state, Types::U32 channelIndex, const Types::U8* data, Types::U32 length)
{
    Fastrpc::Reply replies[Fastrpc::MAX_REPLIES];
    const Types::U32 count = Fastrpc::Invoke(data, length, replies, Fastrpc::MAX_REPLIES);

    for (Types::U32 index = 0; index < count; ++index)
    {
        SendDataLocked(state, channelIndex, replies[index].bytes, Fastrpc::RESPONSE_BYTES);
    }
}

static void DeliverPayload(EdgeState& state, Types::U32 edgeIndex, Types::U32 channelIndex, const Types::U8* data,
                           Types::U32 length)
{
    if (channelIndex >= state.channelCount)
    {
        ++unroutedData;
        return;
    }

    if (std::strcmp(state.channels[channelIndex].name, QRTR_CHANNEL_NAME) == 0)
    {
        QrtrHandle(state, edgeIndex, channelIndex, data, length);
        return;
    }

    if (std::strcmp(state.channels[channelIndex].name, GPR_CHANNEL_NAME) == 0)
    {
        Gpr::Handle(data, length, Clock::GuestNanos());
        return;
    }

    if (std::strcmp(state.channels[channelIndex].name, FASTRPC_CHANNEL_NAME) == 0)
    {
        FastrpcInvoke(state, channelIndex, data, length);
        return;
    }

    if (edgeIndex == static_cast<Types::U32>(Glink::Edge::Spss) && spssReceiver)
    {
        spssReceiver(spssContext, state.channels[channelIndex].name, data, length);
        return;
    }

    ++unroutedData;
}

static void DrainSscLocked(EdgeState& state)
{
    Types::U32 channelIndex = Glink::MAX_CHANNELS;

    for (Types::U32 index = 0; index < state.channelCount; ++index)
    {
        if (std::strcmp(state.channels[index].name, QRTR_CHANNEL_NAME) != 0) continue;

        channelIndex = index;
        break;
    }

    if (channelIndex >= state.channelCount) return;
    if (state.channels[channelIndex].localId == 0) return;

    static Ssc::Outbound outbound;

    while (Ssc::NextDue(Clock::CounterValue(), outbound))
    {
        QrtrSendTo(state, channelIndex, Glink::QRTR_TYPE_DATA, Ssc::SERVICE_PORT, outbound.node, outbound.port, outbound.bytes,
                   outbound.length);
    }
}

static void DrainGprLocked(EdgeState& state)
{
    Types::U8 packet[Gpr::MAX_PACKET_BYTES];
    Types::U32 channelIndex = Glink::MAX_CHANNELS;
    Types::U32 length = 0;

    for (Types::U32 index = 0; index < state.channelCount; ++index)
    {
        if (std::strcmp(state.channels[index].name, GPR_CHANNEL_NAME) != 0) continue;

        channelIndex = index;
        break;
    }

    if (channelIndex >= state.channelCount) return;
    if (state.channels[channelIndex].localId == 0) return;

    const Types::U64 now = Clock::GuestNanos();

    while (Gpr::NextDue(now, packet, sizeof(packet), length))
    {
        const Types::U32 droppedBefore = state.droppedPackets;

        SendDataLocked(state, channelIndex, packet, length);

        if (state.droppedPackets == droppedBefore) continue;

        ++gprLostReplies;
        LOG_WARN(Log::Category::Device, "gpr: glink dropped a %u byte reply on '%s'", length, GPR_CHANNEL_NAME);
    }
}

static void DrainSpssLocked(Types::U32 edgeIndex)
{
    if (edgeIndex != static_cast<Types::U32>(Glink::Edge::Spss)) return;
    if (!spssService) return;

    spssService(spssContext);
}

static void DispatchLocked(EdgeState& state, Types::U32 edgeIndex, const Glink::Frame& frame, const Types::U8* payload)
{
    const Types::U32 channelIndex = ChannelIndexById(state, frame.param1);

    if (frame.command == Glink::CMD_VERSION)
    {
        EmitLocked(state, Glink::CMD_VERSION_ACK, frame.param1, frame.param2, nullptr, 0);

        if (!state.versioned)
        {
            state.versioned = true;
            EmitLocked(state, Glink::CMD_VERSION, static_cast<Types::U16>(Glink::VERSION_1), frame.param2, nullptr, 0);
        }

        return;
    }

    if (frame.command == Glink::CMD_VERSION_ACK)
    {
        AnnounceChannelsLocked(state);
        return;
    }

    if (frame.command == Glink::CMD_OPEN)
    {
        char name[64] = {};
        const Types::U32 copyLength = frame.payloadBytes < sizeof(name) - 1u ? frame.payloadBytes
                                                                            : static_cast<Types::U32>(sizeof(name) - 1u);

        if (payload && copyLength != 0) std::memcpy(name, payload, copyLength);

        for (Types::U32 index = 0; index < state.channelCount; ++index)
        {
            if (std::strcmp(name, state.channels[index].name) != 0) continue;

            state.channels[index].localId = frame.param1;
            state.channels[index].outstanding = 0;
            LOG_INFO(Log::Category::Device, "glink: channel '%s' open (lcid=%u rcid=%u)", state.channels[index].name,
                     frame.param1, state.channels[index].remoteId);
            EmitLocked(state, Glink::CMD_OPEN_ACK, frame.param1, 0u, nullptr, 0);
            RefillIntentsLocked(state, index);
            return;
        }

        EmitLocked(state, Glink::CMD_OPEN_ACK, frame.param1, 0u, nullptr, 0);
        return;
    }

    if (frame.command == Glink::CMD_TX_DATA || frame.command == Glink::CMD_TX_DATA_CONT)
    {
        if (payload && frame.payloadBytes > Glink::CHUNK_HEADER_BYTES)
        {
            const Types::U32 available = frame.payloadBytes - Glink::CHUNK_HEADER_BYTES;
            Types::U32 chunkBytes = Load32(payload);

            if (chunkBytes > available) chunkBytes = available;

            DeliverPayload(state, edgeIndex, channelIndex, payload + Glink::CHUNK_HEADER_BYTES, chunkBytes);
        }

        EmitLocked(state, Glink::CMD_RX_DONE, frame.param1, frame.param2, nullptr, 0);

        if (channelIndex < state.channelCount)
        {
            if (state.channels[channelIndex].outstanding != 0) --state.channels[channelIndex].outstanding;

            RefillIntentsLocked(state, channelIndex);
        }

        return;
    }

    if (frame.command == Glink::CMD_RX_INTENT_REQ)
    {
        EmitLocked(state, Glink::CMD_RX_INTENT_REQ_ACK, frame.param1, 1u, nullptr, 0);

        if (channelIndex < state.channelCount)
        {
            const Types::U32 size = frame.param2 != 0 ? frame.param2 : state.intentSize;

            if (PostIntentLocked(state, channelIndex, size)) ++state.channels[channelIndex].outstanding;
        }

        return;
    }

    if (frame.command == Glink::CMD_INTENT)
    {
        for (Types::U32 index = 0; payload && index < frame.param2; ++index)
        {
            const Types::U32 offset = index * Glink::INTENT_PAIR_BYTES;

            if (offset + Glink::INTENT_PAIR_BYTES > frame.payloadBytes) break;

            NoteIntentLocked(state, channelIndex, Load32(payload + offset), Load32(payload + offset + 4u));
        }

        FlushPendingLocked(state);
        return;
    }

    if (frame.command == Glink::CMD_RX_DONE || frame.command == Glink::CMD_RX_DONE_W_REUSE)
    {
        ReleaseIntentLocked(state, channelIndex, frame.param2, frame.command == Glink::CMD_RX_DONE_W_REUSE);
        FlushPendingLocked(state);
        return;
    }

    if (frame.command == Glink::CMD_CLOSE)
    {
        if (channelIndex < state.channelCount)
        {
            state.channels[channelIndex].localId = 0;
            state.channels[channelIndex].outstanding = 0;
        }

        EmitLocked(state, Glink::CMD_CLOSE_ACK, frame.param1, 0u, nullptr, 0);
        return;
    }

    if (frame.command == Glink::CMD_OPEN_ACK) return;
    if (frame.command == Glink::CMD_CLOSE_ACK) return;
    if (frame.command == Glink::CMD_SIGNALS) return;
    if (frame.command == Glink::CMD_RX_INTENT_REQ_ACK) return;

    ++state.unknownCommands;

    if (frame.command < Glink::COMMAND_LIMIT && (state.unknownCommandMask & (1u << frame.command)) == 0)
    {
        state.unknownCommandMask |= 1u << frame.command;
        LOG_WARN(Log::Category::Device, "glink: unhandled rx cmd %u on cid=%u (first occurrence)", frame.command,
                 frame.param1);
    }
}

static void PollEdgeLocked(EdgeState& state, Types::U32 edgeIndex)
{
    Types::U8 staging[Glink::MAX_FRAME_BYTES];

    if (!state.attached) return;

    if (DescriptorWord(state, state.peerHeadIndex) == 0 && DescriptorWord(state, state.consumeTailIndex) != 0 &&
        DescriptorWord(state, state.peerTailIndex) == 0 && DescriptorWord(state, state.produceHeadIndex) != 0)
    {
        LOG_WARN(Log::Category::Device, "glink: peer reset detected on edge %u, resynchronising", edgeIndex);
        ResetLocked(state);
        return;
    }

    for (Types::U32 guard = 0; guard < Glink::MAX_FRAMES_PER_POLL; ++guard)
    {
        const Types::U32 available = InboundAvailable(state);

        if (available < Glink::HEADER_BYTES) return;

        const Types::U32 window = available < sizeof(staging) ? available : static_cast<Types::U32>(sizeof(staging));
        const Types::U32 tail = DescriptorWord(state, state.consumeTailIndex);

        if (!RingCopyOut(state.inboundFifo, state.inboundBytes, tail, staging, window)) return;

        Glink::Frame frame = {};
        Glink::Decode result = Glink::DecodeFrame(staging, window, frame);

        if (result == Glink::Decode::Incomplete && window < available) result = Glink::Decode::Invalid;
        if (result == Glink::Decode::Incomplete) return;

        if (result == Glink::Decode::Invalid)
        {
            ++state.desyncs;
            LOG_WARN(Log::Category::Device, "glink: framing desync on edge %u, cmd=%u param2=%u, resynchronising", edgeIndex,
                     Load16(staging), Load32(staging + 4));
            ResynchroniseLocked(state);
            return;
        }

        DescriptorWordSet(state, state.consumeTailIndex,
                          static_cast<Types::U32>((static_cast<Types::U64>(tail) + frame.totalBytes) % state.inboundBytes));
        ++state.rxFrames;
        state.rxBytes += frame.totalBytes;

        DispatchLocked(state, edgeIndex, frame, frame.payloadBytes != 0 ? staging + Glink::HEADER_BYTES : nullptr);
    }
}

static void ServicePdrLocked()
{
    bool any = false;

    if (pdrRounds >= Glink::PDR_INDICATION_REPEATS) return;

    const Types::U64 now = Clock::GuestNanos();

    if (pdrNextDeadline == 0 || now < pdrNextDeadline) return;

    for (Types::U32 index = 0; index < Glink::PDR_QUEUE_SLOTS; ++index)
    {
        if (!pdrQueue[index].active) continue;
        if (pdrQueue[index].edgeIndex >= EDGE_SLOTS) continue;

        EdgeState& state = edges[pdrQueue[index].edgeIndex];

        if (!state.attached) continue;

        QmiSendStateIndication(state, pdrQueue[index].channelIndex, pdrQueue[index].destinationNode,
                               pdrQueue[index].destinationPort, pdrQueue[index].localPort, pdrQueue[index].path);
        any = true;
    }

    if (!any)
    {
        pdrNextDeadline = 0;
        return;
    }

    ++pdrRounds;
    pdrNextDeadline = now + Glink::PDR_INDICATION_PERIOD_NANOS;
}

static void ConfigureEdge(EdgeState& state, Glink::Edge edge)
{
    state = {};
    state.consumeTailIndex = 0;
    state.peerHeadIndex = 1;
    state.peerTailIndex = 2;
    state.produceHeadIndex = 3;
    state.nextIntentId = 1;

    if (edge == Glink::Edge::Adsp)
    {
        state.ipccClient = Glink::ADSP_IPCC_CLIENT;
        state.ipccSignal = Glink::ADSP_IPCC_SIGNAL;
        state.smemHost = Smem::HOST_ADSP;
        state.intentDepth = Glink::LOCAL_INTENT_DEPTH;
        state.intentSize = Glink::LOCAL_INTENT_SIZE;
        state.channelCount = sizeof(ADSP_CHANNELS) / sizeof(ADSP_CHANNELS[0]);

        for (Types::U32 index = 0; index < state.channelCount; ++index) state.channels[index].name = ADSP_CHANNELS[index];
    }
    else if (edge == Glink::Edge::Cdsp)
    {
        state.ipccClient = Glink::CDSP_IPCC_CLIENT;
        state.ipccSignal = Glink::CDSP_IPCC_SIGNAL;
        state.smemHost = Smem::HOST_CDSP;
        state.intentDepth = Glink::CDSP_INTENT_DEPTH;
        state.intentSize = Glink::LOCAL_INTENT_SIZE;
        state.channelCount = sizeof(CDSP_CHANNELS) / sizeof(CDSP_CHANNELS[0]);

        for (Types::U32 index = 0; index < state.channelCount; ++index) state.channels[index].name = CDSP_CHANNELS[index];
    }
    else
    {
        state.ipccClient = Glink::SPSS_IPCC_CLIENT;
        state.ipccSignal = Glink::SPSS_IPCC_SIGNAL;
        state.smemHost = Smem::HOST_SPSS;
        state.intentDepth = Glink::SPSS_INTENT_DEPTH;
        state.intentSize = Glink::SPSS_INTENT_SIZE;
        state.peerTailIndex = 3;
        state.produceHeadIndex = 4;
        state.channelCount = sizeof(SPSS_CHANNELS) / sizeof(SPSS_CHANNELS[0]);

        for (Types::U32 index = 0; index < state.channelCount; ++index) state.channels[index].name = SPSS_CHANNELS[index];
    }

    ClearIntents(state);
}

static void ResetSinkEntry(void* context, Types::U16 host)
{
    if (host == Smem::HOST_ADSP) Glink::Reset(Glink::Edge::Adsp);
    if (host == Smem::HOST_CDSP) Glink::Reset(Glink::Edge::Cdsp);
}

static void DoorbellSinkEntry(void* context, Types::U32 clientId, Types::U32 signalId)
{
    Glink::Doorbell(clientId, signalId);
}

Types::Status Glink::Initialise()
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    for (Types::U32 index = 0; index < EDGE_SLOTS; ++index) ConfigureEdge(edges[index], static_cast<Glink::Edge>(index));

    for (Types::U32 index = 0; index < Glink::PDR_QUEUE_SLOTS; ++index) pdrQueue[index] = {};

    pdrNextDeadline = 0;
    pdrRounds = 0;
    pdrIndicationTxn = 1;
    qmiRequests = 0;
    qmiReplies = 0;
    pdrIndications = 0;
    qrtrPackets = 0;
    unroutedData = 0;
    gprLostReplies = 0;
    initialised = true;
    Fastrpc::Reset();

    Smem::SetResetSink(ResetSinkEntry, nullptr);

    const Types::Status sinkStatus = Peripherals::AddDoorbellSink(DoorbellSinkEntry, nullptr);

    if (!Types::IsOk(sinkStatus))
    {
        LOG_ERROR(Log::Category::Device,
                  "glink: no ipcc doorbell sink slot, so no edge would ever be attached and every channel would stay "
                  "closed (%s)",
                  Types::StatusName(sinkStatus));

        initialised = false;

        return sinkStatus;
    }

    return Gpr::Initialise();
}

void Glink::Shutdown()
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    Smem::SetResetSink(nullptr, nullptr);
    Peripherals::RemoveDoorbellSink(DoorbellSinkEntry, nullptr);

    for (Types::U32 index = 0; index < EDGE_SLOTS; ++index) ConfigureEdge(edges[index], static_cast<Glink::Edge>(index));

    Gpr::Shutdown();
    initialised = false;
}

bool Glink::Attach(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    EdgeState* state = EdgeAt(edge);

    if (!initialised || !state) return false;
    if (state->attached) return true;
    if (edge == Glink::Edge::Spss) return false;

    const Types::GuestPhys partition = Smem::HostPartition(state->smemHost);

    if (partition == 0) return false;

    const Types::GuestPhys descriptor = Smem::ItemAddress(partition, Glink::DESC_ITEM, 0);
    const Types::GuestPhys inbound = Smem::ItemAddress(partition, Glink::FIFO_AP_TO_DSP_ITEM, 0);

    if (descriptor == 0 || inbound == 0) return false;

    Types::GuestPhys outbound = Smem::ItemAddress(partition, Glink::FIFO_DSP_TO_AP_ITEM, 0);

    if (outbound == 0) outbound = Smem::ItemAddress(partition, Glink::FIFO_DSP_TO_AP_ITEM, Glink::FIFO_BYTES);
    if (outbound == 0) return false;

    const Types::U32 inboundBytes = Smem::ItemSize(partition, Glink::FIFO_AP_TO_DSP_ITEM);
    const Types::U32 outboundBytes = Smem::ItemSize(partition, Glink::FIFO_DSP_TO_AP_ITEM);

    if (inboundBytes < 2u || outboundBytes < 2u) return false;

    state->descriptor = descriptor;
    state->inboundFifo = inbound;
    state->outboundFifo = outbound;
    state->inboundBytes = inboundBytes;
    state->outboundBytes = outboundBytes;
    state->attached = true;

    LOG_INFO(Log::Category::Device, "glink: edge %u attached, inbound=%u outbound=%u bytes",
             static_cast<Types::U32>(edge), inboundBytes, outboundBytes);

    return true;
}

bool Glink::AttachSpss(Types::GuestPhys configAddress, Types::U32 totalBytes)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    EdgeState* state = EdgeAt(Glink::Edge::Spss);

    if (!initialised || !state) return false;
    if (configAddress == 0 || totalBytes <= Glink::SPSS_CFG_BYTES) return false;

    state->descriptor = configAddress;
    state->attached = true;
    state->inboundBytes = 0;
    state->outboundBytes = 0;

    const Types::U32 inboundBytes = DescriptorWord(*state, 2);
    const Types::U32 outboundBytes = DescriptorWord(*state, 5);

    if (inboundBytes < 2u || outboundBytes < 2u
        || static_cast<Types::U64>(Glink::SPSS_CFG_BYTES) + inboundBytes + outboundBytes > totalBytes)
    {
        state->attached = false;
        state->descriptor = 0;
        return false;
    }

    state->inboundFifo = configAddress + Glink::SPSS_CFG_BYTES;
    state->outboundFifo = configAddress + Glink::SPSS_CFG_BYTES + inboundBytes;
    state->inboundBytes = inboundBytes;
    state->outboundBytes = outboundBytes;

    LOG_INFO(Log::Category::Device, "glink: spss edge attached, inbound=%u outbound=%u bytes", inboundBytes, outboundBytes);

    return true;
}

bool Glink::IsAttached(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state && state->attached;
}

void Glink::Reset(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    EdgeState* state = EdgeAt(edge);

    if (!state) return;

    ResetLocked(*state);
}

void Glink::Poll()
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    if (!initialised) return;

    Glink::Attach(Glink::Edge::Adsp);
    Glink::Attach(Glink::Edge::Cdsp);

    for (Types::U32 index = 0; index < EDGE_SLOTS; ++index)
    {
        if (!edges[index].attached) continue;

        PollEdgeLocked(edges[index], index);
        DrainGprLocked(edges[index]);
        DrainSscLocked(edges[index]);
        DrainSpssLocked(index);
        FlushPendingLocked(edges[index]);
        TopUpIntentsLocked(edges[index]);
    }

    ServicePdrLocked();
}

void Glink::Service()
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    if (!initialised) return;

    for (Types::U32 index = 0; index < EDGE_SLOTS; ++index)
    {
        if (!edges[index].attached) continue;

        DrainGprLocked(edges[index]);
        DrainSscLocked(edges[index]);
        DrainSpssLocked(index);
        FlushPendingLocked(edges[index]);
    }
}

void Glink::Doorbell(Types::U32 clientId, Types::U32 signalId)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    if (!initialised) return;

    for (Types::U32 index = 0; index < EDGE_SLOTS; ++index)
    {
        if (edges[index].ipccClient != clientId) continue;
        if (edges[index].ipccSignal != signalId) continue;

        Glink::Attach(static_cast<Glink::Edge>(index));

        if (!edges[index].attached) continue;

        PollEdgeLocked(edges[index], index);
        DrainGprLocked(edges[index]);
        DrainSscLocked(edges[index]);
        DrainSpssLocked(index);
        FlushPendingLocked(edges[index]);
        TopUpIntentsLocked(edges[index]);
    }

    ServicePdrLocked();
}

Types::U32 Glink::ChannelCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state ? state->channelCount : 0;
}

const char* Glink::ChannelName(Glink::Edge edge, Types::U32 index)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    if (!state || index >= state->channelCount) return nullptr;

    return state->channels[index].name;
}

bool Glink::ChannelIsOpen(Glink::Edge edge, Types::U32 index)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    if (!state || index >= state->channelCount) return false;

    return state->channels[index].remoteId != 0 && state->channels[index].localId != 0;
}

Types::U16 Glink::ChannelRemoteId(Glink::Edge edge, Types::U32 index)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    if (!state || index >= state->channelCount) return 0;

    return state->channels[index].remoteId;
}

Types::U16 Glink::ChannelLocalId(Glink::Edge edge, Types::U32 index)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    if (!state || index >= state->channelCount) return 0;

    return state->channels[index].localId;
}

Types::U32 Glink::ChannelOutstandingIntents(Glink::Edge edge, Types::U32 index)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    if (!state || index >= state->channelCount) return 0;

    return state->channels[index].outstanding;
}

bool Glink::ChannelIndexByName(Glink::Edge edge, const char* name, Types::U32& index)
{
    const EdgeState* state = EdgeAt(edge);

    if (!state || !name) return false;

    for (Types::U32 candidate = 0; candidate < state->channelCount; ++candidate)
    {
        if (std::strcmp(state->channels[candidate].name, name) != 0) continue;

        index = candidate;

        return true;
    }

    return false;
}

void Glink::SetSpssFirmware(Glink::SpssReceiver receiver, Glink::SpssService service, void* context)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    spssReceiver = receiver;
    spssService = service;
    spssContext = context;
}

bool Glink::SendNamed(Glink::Edge edge, const char* channel, const void* data, Types::U32 length)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    EdgeState* state = EdgeAt(edge);
    Types::U32 index = 0;

    if (!state || !state->attached || !data) return false;
    if (!Glink::ChannelIndexByName(edge, channel, index)) return false;
    if (state->channels[index].remoteId == 0 || state->channels[index].localId == 0) return false;

    return SendDataLocked(*state, index, static_cast<const Types::U8*>(data), length);
}

bool Glink::ChannelOpenByName(Glink::Edge edge, const char* channel)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    Types::U32 index = 0;

    if (!Glink::IsAttached(edge)) return false;
    if (!Glink::ChannelIndexByName(edge, channel, index)) return false;

    return Glink::ChannelIsOpen(edge, index);
}

bool Glink::Send(Glink::Edge edge, Types::U16 channelId, const void* data, Types::U32 length)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    EdgeState* state = EdgeAt(edge);

    if (!state || !state->attached || !data) return false;

    return SendDataLocked(*state, ChannelIndexById(*state, channelId), static_cast<const Types::U8*>(data), length);
}

bool Glink::Emit(Glink::Edge edge, Types::U16 command, Types::U16 param1, Types::U32 param2, const void* payload,
                 Types::U32 payloadBytes)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    EdgeState* state = EdgeAt(edge);

    if (!state) return false;

    return EmitLocked(*state, command, param1, param2, payload, payloadBytes);
}

bool Glink::NoteIntent(Glink::Edge edge, Types::U16 channelId, Types::U32 size, Types::U32 intentId)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    EdgeState* state = EdgeAt(edge);

    if (!state) return false;

    const Types::U32 channelIndex = ChannelIndexById(*state, channelId);

    if (channelIndex >= state->channelCount) return false;

    const Types::U32 before = state->intentOverflow;

    NoteIntentLocked(*state, channelIndex, size, intentId);

    return state->intentOverflow == before;
}

bool Glink::HaveIntent(Glink::Edge edge, Types::U16 channelId, Types::U32 length)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    if (!state) return false;

    return FreeIntentLocked(*state, ChannelIndexById(*state, channelId), length) < Glink::PEER_INTENT_SLOTS;
}

Types::U32 Glink::FreeIntentCount(Glink::Edge edge, Types::U16 channelId)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    if (!state) return 0;

    const Types::U32 channelIndex = ChannelIndexById(*state, channelId);
    Types::U32 count = 0;

    for (Types::U32 index = 0; index < Glink::PEER_INTENT_SLOTS; ++index)
    {
        if (state->intents[index].intentId == 0) continue;
        if (state->intents[index].used) continue;
        if (state->intents[index].channelIndex != channelIndex) continue;

        ++count;
    }

    return count;
}

void Glink::FlushPending(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    EdgeState* state = EdgeAt(edge);

    if (!state) return;

    FlushPendingLocked(*state);
}

bool Glink::PeerWrite(Glink::Edge edge, const void* bytes, Types::U32 length)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    EdgeState* state = EdgeAt(edge);

    if (!state || !state->attached || !bytes) return false;

    const Types::U32 head = DescriptorWord(*state, state->peerHeadIndex);
    const Types::U32 tail = DescriptorWord(*state, state->consumeTailIndex);

    if (head >= state->inboundBytes || tail >= state->inboundBytes || state->inboundBytes < 2u) return false;

    const Types::U32 space = (tail > head ? tail - head : state->inboundBytes - head + tail) - 1u;

    if (length > space) return false;
    if (!RingCopyIn(state->inboundFifo, state->inboundBytes, head, static_cast<const Types::U8*>(bytes), length))
    {
        return false;
    }

    DescriptorWordSet(*state, state->peerHeadIndex, static_cast<Types::U32>((static_cast<Types::U64>(head) + length) % state->inboundBytes));

    return true;
}

Types::U32 Glink::PeerAvailable(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    if (!state) return 0;

    return OutboundAvailable(*state);
}

Types::U32 Glink::PeerSpace(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    if (!state) return 0;

    return OutboundSpace(*state);
}

bool Glink::PeerRead(Glink::Edge edge, void* destination, Types::U32 length)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    EdgeState* state = EdgeAt(edge);

    if (!state || !state->attached || !destination || state->outboundBytes < 2u) return false;
    if (length > OutboundAvailable(*state)) return false;

    const Types::U32 tail = DescriptorWord(*state, state->peerTailIndex);

    if (!RingCopyOut(state->outboundFifo, state->outboundBytes, tail, static_cast<Types::U8*>(destination), length))
    {
        return false;
    }

    DescriptorWordSet(*state, state->peerTailIndex, static_cast<Types::U32>((static_cast<Types::U64>(tail) + length) % state->outboundBytes));

    return true;
}

Types::U32 Glink::RxFrameCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state ? state->rxFrames : 0;
}

Types::U32 Glink::TxFrameCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state ? state->txFrames : 0;
}

Types::U32 Glink::RxByteCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state ? state->rxBytes : 0;
}

Types::U32 Glink::TxByteCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state ? state->txBytes : 0;
}

Types::U32 Glink::DesyncCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state ? state->desyncs : 0;
}

Types::U32 Glink::UnknownCommandCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state ? state->unknownCommands : 0;
}

Types::U32 Glink::IntentExhaustionCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state ? state->intentExhaustion : 0;
}

Types::U32 Glink::IntentOverflowCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state ? state->intentOverflow : 0;
}

Types::U32 Glink::PendingCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    if (!state) return 0;

    Types::U32 count = 0;

    for (Types::U32 index = 0; index < Glink::PENDING_SLOTS; ++index)
    {
        if (state->pending[index].length != 0) ++count;
    }

    return count;
}

Types::U32 Glink::DroppedPacketCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state ? state->droppedPackets : 0;
}

Types::U32 Glink::ResetCount(Glink::Edge edge)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    const EdgeState* state = EdgeAt(edge);

    return state ? state->resets : 0;
}

Types::U32 Glink::QmiRequestCount()
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    return qmiRequests;
}

Types::U32 Glink::QmiReplyCount()
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    return qmiReplies;
}

Types::U32 Glink::PdrIndicationCount()
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    return pdrIndications;
}

Types::U32 Glink::QrtrPacketCount()
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    return qrtrPackets;
}

Types::U32 Glink::UnroutedDataCount()
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    return unroutedData;
}

Types::U32 Glink::GprLostReplyCount()
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    return gprLostReplies;
}

static_assert(Glink::SNAPSHOT_EDGE_COUNT == EDGE_SLOTS,
    "Glink::SavedState carries one entry per edge, so adding an edge must bump the Glink snapshot module version and "
    "this constant together");

void Glink::SaveState(Glink::SavedState& saved)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    saved.pdrNextDeadline = pdrNextDeadline;
    saved.pdrRounds = pdrRounds;
    saved.pdrIndicationTxn = pdrIndicationTxn;
    saved.qmiRequests = qmiRequests;
    saved.qmiReplies = qmiReplies;
    saved.pdrIndications = pdrIndications;
    saved.qrtrPackets = qrtrPackets;
    saved.unroutedData = unroutedData;
    saved.gprLostReplies = gprLostReplies;
    saved.initialised = initialised ? 1u : 0u;
    saved.edgeCount = EDGE_SLOTS;
    Ssc::SaveState(saved.ssc);
    Fastrpc::SaveState(saved.fastrpc);

    for (Types::U32 index = 0; index < EDGE_SLOTS; ++index)
    {
        const EdgeState& state = edges[index];
        Glink::SavedEdge& entry = saved.edges[index];

        entry.descriptor = state.descriptor;
        entry.inboundFifo = state.inboundFifo;
        entry.outboundFifo = state.outboundFifo;
        entry.inboundBytes = state.inboundBytes;
        entry.outboundBytes = state.outboundBytes;
        entry.consumeTailIndex = state.consumeTailIndex;
        entry.peerHeadIndex = state.peerHeadIndex;
        entry.peerTailIndex = state.peerTailIndex;
        entry.produceHeadIndex = state.produceHeadIndex;
        entry.ipccClient = state.ipccClient;
        entry.ipccSignal = state.ipccSignal;
        entry.intentDepth = state.intentDepth;
        entry.intentSize = state.intentSize;
        entry.nextIntentId = state.nextIntentId;
        entry.channelCount = state.channelCount;
        entry.attached = state.attached ? 1u : 0u;
        entry.versioned = state.versioned ? 1u : 0u;
        entry.announced = state.announced ? 1u : 0u;
        entry.rxFrames = state.rxFrames;
        entry.txFrames = state.txFrames;
        entry.rxBytes = state.rxBytes;
        entry.txBytes = state.txBytes;
        entry.desyncs = state.desyncs;
        entry.unknownCommands = state.unknownCommands;
        entry.unknownCommandMask = state.unknownCommandMask;
        entry.intentExhaustion = state.intentExhaustion;
        entry.intentOverflow = state.intentOverflow;
        entry.droppedPackets = state.droppedPackets;
        entry.resets = state.resets;
        entry.reserved = 0;
        entry.smemHost = state.smemHost;
        entry.nextRemoteId = state.nextRemoteId;

        for (Types::U32 channel = 0; channel < Glink::MAX_CHANNELS; ++channel)
        {
            entry.channels[channel].outstanding = state.channels[channel].outstanding;
            entry.channels[channel].remoteId = state.channels[channel].remoteId;
            entry.channels[channel].localId = state.channels[channel].localId;
        }

        for (Types::U32 slot = 0; slot < Glink::PEER_INTENT_SLOTS; ++slot)
        {
            entry.intents[slot].channelIndex = state.intents[slot].channelIndex;
            entry.intents[slot].intentId = state.intents[slot].intentId;
            entry.intents[slot].size = state.intents[slot].size;
            entry.intents[slot].used = state.intents[slot].used ? 1u : 0u;
        }

        for (Types::U32 slot = 0; slot < Glink::PENDING_SLOTS; ++slot)
        {
            entry.pending[slot].channelIndex = state.pending[slot].channelIndex;
            entry.pending[slot].length = state.pending[slot].length;

            for (Types::U32 byte = 0; byte < Glink::PENDING_PAYLOAD_BYTES; ++byte)
            {
                entry.pending[slot].buffer[byte] = state.pending[slot].buffer[byte];
            }
        }
    }

    for (Types::U32 slot = 0; slot < Glink::PDR_QUEUE_SLOTS; ++slot)
    {
        saved.pdrQueue[slot].active = pdrQueue[slot].active ? 1u : 0u;
        saved.pdrQueue[slot].edgeIndex = pdrQueue[slot].edgeIndex;
        saved.pdrQueue[slot].channelIndex = pdrQueue[slot].channelIndex;
        saved.pdrQueue[slot].destinationNode = pdrQueue[slot].destinationNode;
        saved.pdrQueue[slot].destinationPort = pdrQueue[slot].destinationPort;
        saved.pdrQueue[slot].localPort = pdrQueue[slot].localPort;

        for (Types::U32 byte = 0; byte < Glink::PDR_PATH_BYTES; ++byte)
        {
            saved.pdrQueue[slot].path[byte] = pdrQueue[slot].path[byte];
        }
    }
}

bool Glink::RestoreState(const Glink::SavedState& saved)
{
    std::lock_guard<std::recursive_mutex> guard(edgeLock);

    if (saved.edgeCount != EDGE_SLOTS) return false;
    if ((saved.initialised != 0) != initialised) return false;

    for (Types::U32 index = 0; index < EDGE_SLOTS; ++index)
    {
        const Glink::SavedEdge& entry = saved.edges[index];

        if (entry.channelCount != edges[index].channelCount) return false;
        if (entry.smemHost != edges[index].smemHost) return false;
        if (entry.attached != 0 && (entry.inboundBytes < 2u || entry.outboundBytes < 2u)) return false;

        for (Types::U32 slot = 0; slot < Glink::PEER_INTENT_SLOTS; ++slot)
        {
            if (entry.intents[slot].used != 0 && entry.intents[slot].channelIndex >= entry.channelCount) return false;
        }

        for (Types::U32 slot = 0; slot < Glink::PENDING_SLOTS; ++slot)
        {
            if (entry.pending[slot].length > Glink::PENDING_PAYLOAD_BYTES) return false;
            if (entry.pending[slot].length != 0 && entry.pending[slot].channelIndex >= entry.channelCount) return false;
        }
    }

    for (Types::U32 slot = 0; slot < Glink::PDR_QUEUE_SLOTS; ++slot)
    {
        if (saved.pdrQueue[slot].active != 0)
        {
            if (saved.pdrQueue[slot].edgeIndex >= EDGE_SLOTS) return false;
            if (saved.pdrQueue[slot].channelIndex >= edges[saved.pdrQueue[slot].edgeIndex].channelCount) return false;
        }
    }

    Ssc::SavedState prevSsc = {};
    Ssc::SaveState(prevSsc);

    if (!Ssc::RestoreState(saved.ssc)) return false;
    if (!Fastrpc::RestoreState(saved.fastrpc))
    {
        Ssc::RestoreState(prevSsc);
        return false;
    }

    pdrNextDeadline = saved.pdrNextDeadline;
    pdrRounds = saved.pdrRounds;
    pdrIndicationTxn = static_cast<Types::U16>(saved.pdrIndicationTxn);
    qmiRequests = saved.qmiRequests;
    qmiReplies = saved.qmiReplies;
    pdrIndications = saved.pdrIndications;
    qrtrPackets = saved.qrtrPackets;
    unroutedData = saved.unroutedData;
    gprLostReplies = saved.gprLostReplies;

    for (Types::U32 index = 0; index < EDGE_SLOTS; ++index)
    {
        EdgeState& state = edges[index];
        const Glink::SavedEdge& entry = saved.edges[index];

        state.descriptor = entry.descriptor;
        state.inboundFifo = entry.inboundFifo;
        state.outboundFifo = entry.outboundFifo;
        state.inboundBytes = entry.inboundBytes;
        state.outboundBytes = entry.outboundBytes;
        state.consumeTailIndex = entry.consumeTailIndex;
        state.peerHeadIndex = entry.peerHeadIndex;
        state.peerTailIndex = entry.peerTailIndex;
        state.produceHeadIndex = entry.produceHeadIndex;
        state.ipccClient = entry.ipccClient;
        state.ipccSignal = entry.ipccSignal;
        state.intentDepth = entry.intentDepth;
        state.intentSize = entry.intentSize;
        state.nextIntentId = entry.nextIntentId;
        state.attached = entry.attached != 0;
        state.versioned = entry.versioned != 0;
        state.announced = entry.announced != 0;
        state.rxFrames = entry.rxFrames;
        state.txFrames = entry.txFrames;
        state.rxBytes = entry.rxBytes;
        state.txBytes = entry.txBytes;
        state.desyncs = entry.desyncs;
        state.unknownCommands = entry.unknownCommands;
        state.unknownCommandMask = entry.unknownCommandMask;
        state.intentExhaustion = entry.intentExhaustion;
        state.intentOverflow = entry.intentOverflow;
        state.droppedPackets = entry.droppedPackets;
        state.resets = entry.resets;
        state.nextRemoteId = entry.nextRemoteId;

        for (Types::U32 channel = 0; channel < Glink::MAX_CHANNELS; ++channel)
        {
            state.channels[channel].outstanding = entry.channels[channel].outstanding;
            state.channels[channel].remoteId = entry.channels[channel].remoteId;
            state.channels[channel].localId = entry.channels[channel].localId;
        }

        for (Types::U32 slot = 0; slot < Glink::PEER_INTENT_SLOTS; ++slot)
        {
            state.intents[slot].channelIndex = entry.intents[slot].channelIndex;
            state.intents[slot].intentId = entry.intents[slot].intentId;
            state.intents[slot].size = entry.intents[slot].size;
            state.intents[slot].used = entry.intents[slot].used != 0;
        }

        for (Types::U32 slot = 0; slot < Glink::PENDING_SLOTS; ++slot)
        {
            state.pending[slot].channelIndex = entry.pending[slot].channelIndex;
            state.pending[slot].length = entry.pending[slot].length;

            for (Types::U32 byte = 0; byte < Glink::PENDING_PAYLOAD_BYTES; ++byte)
            {
                state.pending[slot].buffer[byte] = entry.pending[slot].buffer[byte];
            }
        }
    }

    for (Types::U32 slot = 0; slot < Glink::PDR_QUEUE_SLOTS; ++slot)
    {
        pdrQueue[slot].active = saved.pdrQueue[slot].active != 0;
        pdrQueue[slot].edgeIndex = saved.pdrQueue[slot].edgeIndex;
        pdrQueue[slot].channelIndex = saved.pdrQueue[slot].channelIndex;
        pdrQueue[slot].destinationNode = saved.pdrQueue[slot].destinationNode;
        pdrQueue[slot].destinationPort = saved.pdrQueue[slot].destinationPort;
        pdrQueue[slot].localPort = saved.pdrQueue[slot].localPort;

        for (Types::U32 byte = 0; byte < Glink::PDR_PATH_BYTES; ++byte)
        {
            pdrQueue[slot].path[byte] = saved.pdrQueue[slot].path[byte];
        }
        pdrQueue[slot].path[Glink::PDR_PATH_BYTES - 1] = 0;
    }

    return true;
}
