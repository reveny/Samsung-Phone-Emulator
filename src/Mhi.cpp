#include "Mhi.hpp"

#include "Log.hpp"
#include "Memory.hpp"

#include <cstring>
#include <deque>
#include <memory>
#include <vector>

namespace
{
    constexpr Types::U32 MHI_VERSION = 0x01000000;
    constexpr Types::U32 MHICTRL_RESET_BIT = 1u << 1;
    constexpr Types::U32 MHI_STATE_SHIFT = 8;
    constexpr Types::U32 MHI_STATE_MASK = 0xFFu << MHI_STATE_SHIFT;
    constexpr Types::U32 MHISTATUS_READY_BIT = 1u << 0;
    constexpr Types::U32 MHISTATUS_SYSERR_BIT = 1u << 2;
    constexpr Types::U32 BHI_STATUS_SUCCESS = 2u << 30;
    constexpr Types::U32 BHIE_STATUS_COMPLETE = 2u << 30;
    constexpr Types::U32 BHIE_SEQUENCE_MASK = 0x3FFFFFFF;

    constexpr Types::U32 CONTEXT_RBASE = 12;
    constexpr Types::U32 CONTEXT_RLEN = 20;
    constexpr Types::U32 CONTEXT_RP = 28;
    constexpr Types::U32 CONTEXT_WP = 36;
    constexpr Types::U32 EVENT_MSIVEC = 8;
    constexpr Types::U32 CHANNEL_ERINDEX = 8;

    constexpr Types::U32 CHANNEL_STATE_DISABLED = 1;
    constexpr Types::U32 CHANNEL_STATE_RUNNING = 2;
    constexpr Types::U32 CHANNEL_STATE_SUSPENDED = 3;
    constexpr Types::U32 CHANNEL_STATE_MASK = 0xFF;

    constexpr Types::U32 TRE_CHAIN_BIT = 1u << 0;
    constexpr Types::U32 TRE_IEOB_BIT = 1u << 8;
    constexpr Types::U32 TRE_IEOT_BIT = 1u << 9;
    constexpr Types::U32 TRE_LENGTH_MASK = 0xFFFF;

    constexpr Types::U32 PACKET_STATE_CHANGE = 0x20;
    constexpr Types::U32 PACKET_COMMAND_COMPLETION = 0x21;
    constexpr Types::U32 PACKET_TRANSFER = 0x22;
    constexpr Types::U32 PACKET_EE = 0x40;
    constexpr Types::U32 COMMAND_NOP = 1;
    constexpr Types::U32 COMMAND_RESET = 16;
    constexpr Types::U32 COMMAND_STOP = 17;
    constexpr Types::U32 COMMAND_START = 18;
    constexpr Types::U32 CODE_SUCCESS = 1;
    constexpr Types::U32 CODE_EOT = 2;
    constexpr Types::U32 CODE_OVERFLOW = 3;
    constexpr Types::U32 CODE_EOB = 4;
    constexpr Types::U32 CODE_UNDEFINED = 0x10;

    constexpr Types::U32 MAX_BURST = 256;

    constexpr Types::U32 CHANNEL_TYPE_OUTBOUND = 1;
    constexpr Types::U32 CHANNEL_TYPE_OFFSET = 4;
    constexpr size_t MAX_PENDING_PACKETS = 512;

    struct ChannelState
    {
        bool running;
        Types::U64 readPointer;
        std::deque<std::vector<Types::U8>> pending;
    };

    struct Device
    {
        Mhi::Config config;
        Mhi::ExecEnv environment;
        Mhi::State state;
        bool environmentAnnounced;
        bool ready;
        bool sysErr;
        Types::U32 mhiCtrl;
        Types::U32 mhiCfg;
        Types::U64 channelContexts;
        Types::U64 eventContexts;
        Types::U64 commandContext;
        Types::U64 ctrlBase;
        Types::U64 ctrlLimit;
        Types::U64 dataBase;
        Types::U64 dataLimit;
        Types::U64 commandReadPointer;
        Types::U64 commandWritePointer;
        bool commandPending;
        Types::U32 doorbellHigh[Mhi::MAX_CHANNELS];
        Types::U32 eventDoorbellHigh[Mhi::MAX_EVENT_RINGS];
        Types::U32 commandDoorbellHigh;
        ChannelState channels[Mhi::MAX_CHANNELS];
        bool eventRaise[Mhi::MAX_EVENT_RINGS];
        bool eventFullWarned[Mhi::MAX_EVENT_RINGS];
        Types::U64 imageAddress;
        Types::U32 imageSize;
        Types::U32 imageDoorbell;
        Types::U32 intVector;
        Types::U32 bhiStatus;
        Types::U64 txVectorAddress;
        Types::U32 txVectorSize;
        Types::U32 txVectorDoorbell;
        Types::U32 txVectorStatus;
        Types::U64 rxVectorAddress;
        Types::U32 rxVectorSize;
        Types::U32 rxVectorDoorbell;
        Types::U32 rxVectorStatus;
        Mhi::Stats stats;
    };

    Device gDevice = {};

    Types::U64 Read64(Types::U64 address)
    {
        Types::U64 value = 0;

        if (!Types::IsOk(Memory::ReadBlock(address, &value, sizeof(value)))) return 0;

        return value;
    }

    Types::U32 Read32(Types::U64 address)
    {
        Types::U32 value = 0;

        if (!Types::IsOk(Memory::ReadBlock(address, &value, sizeof(value)))) return 0;

        return value;
    }

    void Write64(Types::U64 address, Types::U64 value)
    {
        Memory::WriteBlock(address, &value, sizeof(value));
    }

    void Write32(Types::U64 address, Types::U32 value)
    {
        Memory::WriteBlock(address, &value, sizeof(value));
    }

    Types::U64 Merge(Types::U64 current, Types::U64 value, bool high)
    {
        if (high) return (current & 0xFFFFFFFFull) | (value << 32);

        return (current & ~0xFFFFFFFFull) | (value & 0xFFFFFFFFull);
    }

    Types::U64 ChannelContext(Types::U32 channel)
    {
        return gDevice.channelContexts + Types::U64(channel) * Mhi::CONTEXT_BYTES;
    }

    Types::U64 EventContext(Types::U32 ring)
    {
        return gDevice.eventContexts + Types::U64(ring) * Mhi::CONTEXT_BYTES;
    }

    bool InRing(Types::U64 pointer, Types::U64 base, Types::U64 length)
    {
        return length >= Mhi::ELEMENT_BYTES && length <= ~Types::U64(0) - base && pointer >= base && pointer - base <= length - Mhi::ELEMENT_BYTES;
    }

    Types::U64 Advance(Types::U64 pointer, Types::U64 base, Types::U64 length)
    {
        if (pointer < base || length < Mhi::ELEMENT_BYTES) return base;

        const Types::U64 offset = pointer - base;

        if (offset >= length || length - offset <= Mhi::ELEMENT_BYTES) return base;

        return pointer + Mhi::ELEMENT_BYTES;
    }

    bool PostEvent(Types::U32 ring, Types::U64 pointer, Types::U32 dword0, Types::U32 dword1)
    {
        Device& device = gDevice;

        if (ring >= device.config.eventRingCount || ring >= Mhi::MAX_EVENT_RINGS || device.eventContexts == 0) return false;

        const Types::U64 context = EventContext(ring);
        const Types::U64 base = Read64(context + CONTEXT_RBASE);
        const Types::U64 length = Read64(context + CONTEXT_RLEN);
        const Types::U64 readPointer = Read64(context + CONTEXT_RP);
        const Types::U64 writePointer = Read64(context + CONTEXT_WP);

        if (!InRing(readPointer, base, length)) return false;

        if (readPointer == writePointer)
        {
            if (!device.eventFullWarned[ring]) LOG_WARN(Log::Category::Device, "mhi: event ring %u is full", ring);

            device.eventFullWarned[ring] = true;
            return false;
        }

        device.eventFullWarned[ring] = false;

        Types::U8 element[Mhi::ELEMENT_BYTES];
        std::memcpy(element, &pointer, 8);
        std::memcpy(element + 8, &dword0, 4);
        std::memcpy(element + 12, &dword1, 4);
        Memory::WriteBlock(readPointer, element, sizeof(element));
        Write64(context + CONTEXT_RP, Advance(readPointer, base, length));
        device.eventRaise[ring] = true;
        ++device.stats.events;
        return true;
    }

    void FlushEvents()
    {
        Device& device = gDevice;

        for (Types::U32 ring = 0; ring < device.config.eventRingCount && ring < Mhi::MAX_EVENT_RINGS; ++ring)
        {
            if (!device.eventRaise[ring]) continue;

            device.eventRaise[ring] = false;

            if (device.config.raise) device.config.raise(device.config.context, Read32(EventContext(ring) + EVENT_MSIVEC));
        }
    }

    void PostStateChange(Mhi::State state)
    {
        PostEvent(0, 0, static_cast<Types::U32>(state) << 24, PACKET_STATE_CHANGE << 16);
    }

    void PostEnvironment(Mhi::ExecEnv environment)
    {
        PostEvent(0, 0, static_cast<Types::U32>(environment) << 24, PACKET_EE << 16);
    }

    void RaiseIntVector()
    {
        if (gDevice.config.raise) gDevice.config.raise(gDevice.config.context, gDevice.intVector);
    }

    void SetEnvironment(Mhi::ExecEnv environment)
    {
        Device& device = gDevice;

        device.environment = environment;
        LOG_INFO(Log::Category::Device, "mhi: execution environment %u", static_cast<unsigned>(environment));

        if (device.config.transition) device.config.transition(device.config.context, environment);
    }

    void ResetChannels()
    {
        for (Types::U32 channel = 0; channel < Mhi::MAX_CHANNELS; ++channel)
        {
            gDevice.channels[channel] = {};
        }
    }

    void EnterState(Mhi::State state)
    {
        Device& device = gDevice;

        if (device.state == state) return;

        device.state = state;
        LOG_INFO(Log::Category::Device, "mhi: state %u", static_cast<unsigned>(state));

        if (state == Mhi::State::M0 || state == Mhi::State::M3 || state == Mhi::State::M1) PostStateChange(state);

        if (state == Mhi::State::M0 && !device.environmentAnnounced)
        {
            device.environmentAnnounced = true;
            PostEnvironment(device.environment);
        }
    }

    void WriteControl(Types::U32 value)
    {
        Device& device = gDevice;

        device.mhiCtrl = value;

        if (value & MHICTRL_RESET_BIT)
        {
            ResetChannels();
            device.state = Mhi::State::Reset;
            device.commandPending = false;
            device.environmentAnnounced = false;
            device.mhiCtrl &= ~MHICTRL_RESET_BIT;
            device.ready = device.environment != Mhi::ExecEnv::Pbl;

            if (device.ready) device.state = Mhi::State::Ready;

            LOG_INFO(Log::Category::Device, "mhi: host reset, environment %u", static_cast<unsigned>(device.environment));
            return;
        }

        const Mhi::State requested = static_cast<Mhi::State>((value & MHI_STATE_MASK) >> MHI_STATE_SHIFT);

        LOG_INFO(Log::Category::Device, "mhi: control 0x%x in state %u ready %u", value, static_cast<unsigned>(device.state),
                 device.ready ? 1u : 0u);

        if (requested == Mhi::State::M0 && device.ready) EnterState(Mhi::State::M0);
        if (requested == Mhi::State::M3 && device.state == Mhi::State::M0) EnterState(Mhi::State::M3);
        if (requested == Mhi::State::SysErr) device.sysErr = true;
    }

    void CompleteCommand(Types::U64 element, Types::U32 code)
    {
        PostEvent(0, element, code << 24, PACKET_COMMAND_COMPLETION << 16);
    }

    void SetChannelState(Types::U32 channel, Types::U32 state)
    {
        const Types::U64 context = ChannelContext(channel);
        const Types::U32 config = Read32(context);

        Write32(context, (config & ~CHANNEL_STATE_MASK) | state);
    }

    void ExecuteCommand(Types::U64 element)
    {
        Device& device = gDevice;
        const Types::U32 dword1 = Read32(element + 12);
        const Types::U32 type = (dword1 >> 16) & 0xFF;
        const Types::U32 channel = (dword1 >> 24) & 0xFF;

        ++device.stats.commands;

        if (type == COMMAND_NOP)
        {
            CompleteCommand(element, CODE_SUCCESS);
            return;
        }

        if (channel >= device.config.channelCount || channel >= Mhi::MAX_CHANNELS)
        {
            CompleteCommand(element, CODE_UNDEFINED);
            return;
        }

        ChannelState& state = device.channels[channel];

        if (type == COMMAND_START)
        {
            state.running = true;
            state.readPointer = Read64(ChannelContext(channel) + CONTEXT_RP);
            SetChannelState(channel, CHANNEL_STATE_RUNNING);
            CompleteCommand(element, CODE_SUCCESS);
            LOG_INFO(Log::Category::Device, "mhi: channel %u started", channel);

            if (device.config.channelEvent) device.config.channelEvent(device.config.context, channel, true);

            return;
        }

        if (type == COMMAND_STOP)
        {
            state.running = false;
            SetChannelState(channel, CHANNEL_STATE_SUSPENDED);
            CompleteCommand(element, CODE_SUCCESS);

            if (device.config.channelEvent) device.config.channelEvent(device.config.context, channel, false);

            return;
        }

        if (type == COMMAND_RESET)
        {
            state = {};
            SetChannelState(channel, CHANNEL_STATE_DISABLED);
            CompleteCommand(element, CODE_SUCCESS);
            LOG_INFO(Log::Category::Device, "mhi: channel %u reset", channel);

            if (device.config.channelEvent) device.config.channelEvent(device.config.context, channel, false);

            return;
        }

        CompleteCommand(element, CODE_UNDEFINED);
    }

    void ProcessCommands()
    {
        Device& device = gDevice;

        if (!device.commandPending || device.commandContext == 0) return;

        device.commandPending = false;

        const Types::U64 base = Read64(device.commandContext + CONTEXT_RBASE);
        const Types::U64 length = Read64(device.commandContext + CONTEXT_RLEN);

        if (length < Mhi::ELEMENT_BYTES || length > ~Types::U64(0) - base) return;

        if (!InRing(device.commandReadPointer, base, length))
        {
            device.commandReadPointer = Read64(device.commandContext + CONTEXT_RP);
            if (!InRing(device.commandReadPointer, base, length)) return;
        }

        Types::U32 burst = 0;

        while (device.commandReadPointer != device.commandWritePointer && burst++ < MAX_BURST)
        {
            const Types::U64 element = device.commandReadPointer;

            device.commandReadPointer = Advance(element, base, length);
            Write64(device.commandContext + CONTEXT_RP, device.commandReadPointer);
            ExecuteCommand(element);
        }
    }

    void ProcessOutbound(Types::U32 channel)
    {
        Device& device = gDevice;
        ChannelState& state = device.channels[channel];

        if (!state.running) return;

        const Types::U64 context = ChannelContext(channel);
        const Types::U64 base = Read64(context + CONTEXT_RBASE);
        const Types::U64 length = Read64(context + CONTEXT_RLEN);
        const Types::U64 writePointer = Read64(context + CONTEXT_WP);
        const Types::U32 eventRing = Read32(context + CHANNEL_ERINDEX);

        if (length < Mhi::ELEMENT_BYTES || length > ~Types::U64(0) - base) return;

        if (!InRing(state.readPointer, base, length))
        {
            state.readPointer = Read64(context + CONTEXT_RP);
            if (!InRing(state.readPointer, base, length)) return;
        }

        std::vector<Types::U8> packet;
        Types::U32 burst = 0;

        while (state.readPointer != writePointer && burst++ < MAX_BURST)
        {
            const Types::U64 element = state.readPointer;
            const Types::U64 buffer = Read64(element);
            const Types::U32 dword0 = Read32(element + 8);
            const Types::U32 dword1 = Read32(element + 12);
            const Types::U32 bytes = dword0 & TRE_LENGTH_MASK;

            state.readPointer = Advance(element, base, length);
            Write64(context + CONTEXT_RP, state.readPointer);

            const size_t start = packet.size();

            packet.resize(start + bytes);

            if (bytes) Memory::ReadBlock(buffer, packet.data() + start, bytes);

            if (dword1 & (TRE_IEOT_BIT | TRE_IEOB_BIT))
            {
                const Types::U32 code = (dword1 & TRE_IEOT_BIT) ? CODE_EOT : CODE_EOB;
                PostEvent(eventRing, element, (code << 24) | bytes, (PACKET_TRANSFER << 16) | (channel << 24));
            }

            if (dword1 & TRE_CHAIN_BIT) continue;

            ++device.stats.outbound;

            if (device.config.data) device.config.data(device.config.context, channel, packet.data(), static_cast<Types::U32>(packet.size()));

            packet.clear();
        }
    }

    bool DeliverInbound(Types::U32 channel, const std::vector<Types::U8>& packet)
    {
        Device& device = gDevice;
        ChannelState& state = device.channels[channel];
        const Types::U64 context = ChannelContext(channel);
        const Types::U64 base = Read64(context + CONTEXT_RBASE);
        const Types::U64 ringLength = Read64(context + CONTEXT_RLEN);
        const Types::U64 writePointer = Read64(context + CONTEXT_WP);
        const Types::U32 eventRing = Read32(context + CHANNEL_ERINDEX);
        const Types::U32 length = static_cast<Types::U32>(packet.size());

        if (ringLength < Mhi::ELEMENT_BYTES || ringLength > ~Types::U64(0) - base) return false;

        if (!InRing(state.readPointer, base, ringLength))
        {
            state.readPointer = Read64(context + CONTEXT_RP);
            if (!InRing(state.readPointer, base, ringLength)) return false;
        }

        if (state.readPointer == writePointer) return false;

        Types::U32 offset = 0;
        Types::U32 burst = 0;

        while (burst++ < MAX_BURST)
        {
            if (state.readPointer == writePointer) break;

            const Types::U64 element = state.readPointer;
            const Types::U64 buffer = Read64(element);
            const Types::U32 capacity = Read32(element + 8) & TRE_LENGTH_MASK;
            const Types::U32 dword1 = Read32(element + 12);
            const Types::U32 remaining = length - offset;
            const Types::U32 chunk = remaining < capacity ? remaining : capacity;

            if (chunk) Memory::WriteBlock(buffer, packet.data() + offset, chunk);

            offset += chunk;
            state.readPointer = Advance(element, base, ringLength);
            Write64(context + CONTEXT_RP, state.readPointer);

            const bool done = offset >= length;
            const bool chained = (dword1 & TRE_CHAIN_BIT) != 0;

            if (done || !chained || (dword1 & (TRE_IEOT_BIT | TRE_IEOB_BIT)))
            {
                const Types::U32 code = done ? CODE_EOT : (chained ? CODE_EOB : CODE_OVERFLOW);
                PostEvent(eventRing, element, (code << 24) | chunk, (PACKET_TRANSFER << 16) | (channel << 24));
            }

            if (done || !chained) break;
        }

        if (offset < length) ++device.stats.inboundDropped;

        ++device.stats.inbound;
        return true;
    }

    void DrainInbound(Types::U32 channel)
    {
        ChannelState& state = gDevice.channels[channel];

        while (state.running && !state.pending.empty())
        {
            if (!DeliverInbound(channel, state.pending.front())) return;

            state.pending.pop_front();
        }
    }

    void WriteDoorbell(Types::U64 offset, Types::U64 value)
    {
        Device& device = gDevice;
        const Types::U32 index = static_cast<Types::U32>(offset / 8);
        const bool high = (offset & 4) != 0;

        if (offset < Types::U64(Mhi::MAX_CHANNELS) * 8)
        {
            if (high)
            {
                device.doorbellHigh[index] = static_cast<Types::U32>(value);
                return;
            }

            if (index >= device.config.channelCount) return;

            if (Read32(ChannelContext(index) + CHANNEL_TYPE_OFFSET) == CHANNEL_TYPE_OUTBOUND)
            {
                ProcessOutbound(index);
            }
            else
            {
                DrainInbound(index);
            }

            FlushEvents();
        }
    }

    void WriteEventDoorbell(Types::U64 offset, Types::U64 value)
    {
        const Types::U32 index = static_cast<Types::U32>(offset / 8);

        if (index >= Mhi::MAX_EVENT_RINGS) return;

        if (offset & 4)
        {
            gDevice.eventDoorbellHigh[index] = static_cast<Types::U32>(value);
            return;
        }
    }

    void CompleteBhi()
    {
        Device& device = gDevice;

        ++device.stats.bhiLoads;
        device.bhiStatus = BHI_STATUS_SUCCESS;
        LOG_INFO(Log::Category::Device, "mhi: bhi image 0x%llx bytes %u session %u", static_cast<unsigned long long>(device.imageAddress),
                 device.imageSize, device.imageDoorbell);

        if (device.environment == Mhi::ExecEnv::Pbl) SetEnvironment(Mhi::ExecEnv::Sbl);

        device.ready = true;

        if (device.state == Mhi::State::Reset) device.state = Mhi::State::Ready;

        RaiseIntVector();
    }

    void CompleteBhie()
    {
        Device& device = gDevice;

        ++device.stats.bhieLoads;
        device.txVectorStatus = BHIE_STATUS_COMPLETE | (device.txVectorDoorbell & BHIE_SEQUENCE_MASK);
        LOG_INFO(Log::Category::Device, "mhi: bhie vector table 0x%llx bytes %u", static_cast<unsigned long long>(device.txVectorAddress),
                 device.txVectorSize);

        RaiseIntVector();
        SetEnvironment(Mhi::ExecEnv::Amss);
        PostEnvironment(Mhi::ExecEnv::Amss);
        device.environmentAnnounced = true;
        FlushEvents();
    }

    Types::U64 ReadBhi(Types::U64 offset)
    {
        const Device& device = gDevice;

        switch (offset)
        {
            case Mhi::BHI_BHIVERSION_MINOR: return 0;
            case Mhi::BHI_BHIVERSION_MAJOR: return 1;
            case Mhi::BHI_IMGADDR_LOW: return device.imageAddress & 0xFFFFFFFF;
            case Mhi::BHI_IMGADDR_HIGH: return device.imageAddress >> 32;
            case Mhi::BHI_IMGSIZE: return device.imageSize;
            case Mhi::BHI_IMGTXDB: return device.imageDoorbell;
            case Mhi::BHI_INTVEC: return device.intVector;
            case Mhi::BHI_EXECENV: return static_cast<Types::U32>(device.environment);
            case Mhi::BHI_STATUS: return device.bhiStatus;
            case Mhi::BHI_ERRCODE: return 0;
            case Mhi::BHI_SERIALNU: return device.config.serialNumber;
            case Mhi::BHI_SBLANTIROLLVER: return 0;
            case Mhi::BHI_NUMSEG: return 0;
            case Mhi::BHI_MSMHWID: return device.config.hardwareId;
        }

        return 0;
    }

    void WriteBhi(Types::U64 offset, Types::U64 value)
    {
        Device& device = gDevice;

        if (offset == Mhi::BHI_IMGADDR_LOW) device.imageAddress = Merge(device.imageAddress, value, false);
        if (offset == Mhi::BHI_IMGADDR_HIGH) device.imageAddress = Merge(device.imageAddress, value, true);
        if (offset == Mhi::BHI_IMGSIZE) device.imageSize = static_cast<Types::U32>(value);
        if (offset == Mhi::BHI_INTVEC) device.intVector = static_cast<Types::U32>(value);
        if (offset == Mhi::BHI_STATUS) device.bhiStatus = static_cast<Types::U32>(value);

        if (offset == Mhi::BHI_IMGTXDB)
        {
            device.imageDoorbell = static_cast<Types::U32>(value);
            CompleteBhi();
        }
    }

    Types::U64 ReadBhie(Types::U64 offset)
    {
        const Device& device = gDevice;

        switch (offset)
        {
            case Mhi::BHIE_MSMSOCID: return device.config.socId;
            case Mhi::BHIE_TXVECADDR_LOW: return device.txVectorAddress & 0xFFFFFFFF;
            case Mhi::BHIE_TXVECADDR_HIGH: return device.txVectorAddress >> 32;
            case Mhi::BHIE_TXVECSIZE: return device.txVectorSize;
            case Mhi::BHIE_TXVECDB: return device.txVectorDoorbell;
            case Mhi::BHIE_TXVECSTATUS: return device.txVectorStatus;
            case Mhi::BHIE_RXVECADDR_LOW: return device.rxVectorAddress & 0xFFFFFFFF;
            case Mhi::BHIE_RXVECADDR_HIGH: return device.rxVectorAddress >> 32;
            case Mhi::BHIE_RXVECSIZE: return device.rxVectorSize;
            case Mhi::BHIE_RXVECDB: return device.rxVectorDoorbell;
            case Mhi::BHIE_RXVECSTATUS: return device.rxVectorStatus;
        }

        return 0;
    }

    void WriteBhie(Types::U64 offset, Types::U64 value)
    {
        Device& device = gDevice;

        if (offset == Mhi::BHIE_TXVECADDR_LOW) device.txVectorAddress = Merge(device.txVectorAddress, value, false);
        if (offset == Mhi::BHIE_TXVECADDR_HIGH) device.txVectorAddress = Merge(device.txVectorAddress, value, true);
        if (offset == Mhi::BHIE_TXVECSIZE) device.txVectorSize = static_cast<Types::U32>(value);
        if (offset == Mhi::BHIE_RXVECADDR_LOW) device.rxVectorAddress = Merge(device.rxVectorAddress, value, false);
        if (offset == Mhi::BHIE_RXVECADDR_HIGH) device.rxVectorAddress = Merge(device.rxVectorAddress, value, true);
        if (offset == Mhi::BHIE_RXVECSIZE) device.rxVectorSize = static_cast<Types::U32>(value);

        if (offset == Mhi::BHIE_TXVECDB)
        {
            device.txVectorDoorbell = static_cast<Types::U32>(value);
            CompleteBhie();
        }

        if (offset == Mhi::BHIE_RXVECDB)
        {
            device.rxVectorDoorbell = static_cast<Types::U32>(value);
            device.rxVectorStatus = BHIE_STATUS_COMPLETE | (device.rxVectorDoorbell & BHIE_SEQUENCE_MASK);
        }
    }

    Types::U64 ReadRegister(Types::U64 offset)
    {
        const Device& device = gDevice;
        Types::U32 status = static_cast<Types::U32>(device.state) << MHI_STATE_SHIFT;

        if (device.ready) status |= MHISTATUS_READY_BIT;
        if (device.sysErr) status |= MHISTATUS_SYSERR_BIT;

        switch (offset)
        {
            case Mhi::MHIREGLEN: return Mhi::REGISTER_SPAN;
            case Mhi::MHIVER: return MHI_VERSION;
            case Mhi::MHICFG: return device.mhiCfg;
            case Mhi::CHDBOFF: return device.config.chdbOffset;
            case Mhi::ERDBOFF: return device.config.erdbOffset;
            case Mhi::MISCOFF: return 0;
            case Mhi::BHIOFF: return device.config.bhiOffset;
            case Mhi::BHIEOFF: return device.config.bhieOffset;
            case Mhi::DEBUGOFF: return 0;
            case Mhi::MHICTRL: return device.mhiCtrl;
            case Mhi::MHISTATUS: return status;
            case Mhi::CCABAP_LOWER: return device.channelContexts & 0xFFFFFFFF;
            case Mhi::CCABAP_HIGHER: return device.channelContexts >> 32;
            case Mhi::ECABAP_LOWER: return device.eventContexts & 0xFFFFFFFF;
            case Mhi::ECABAP_HIGHER: return device.eventContexts >> 32;
            case Mhi::CRCBAP_LOWER: return device.commandContext & 0xFFFFFFFF;
            case Mhi::CRCBAP_HIGHER: return device.commandContext >> 32;
            case Mhi::MHICTRLBASE_LOWER: return device.ctrlBase & 0xFFFFFFFF;
            case Mhi::MHICTRLBASE_HIGHER: return device.ctrlBase >> 32;
            case Mhi::MHICTRLLIMIT_LOWER: return device.ctrlLimit & 0xFFFFFFFF;
            case Mhi::MHICTRLLIMIT_HIGHER: return device.ctrlLimit >> 32;
            case Mhi::MHIDATABASE_LOWER: return device.dataBase & 0xFFFFFFFF;
            case Mhi::MHIDATABASE_HIGHER: return device.dataBase >> 32;
            case Mhi::MHIDATALIMIT_LOWER: return device.dataLimit & 0xFFFFFFFF;
            case Mhi::MHIDATALIMIT_HIGHER: return device.dataLimit >> 32;
        }

        return 0;
    }

    void WriteRegister(Types::U64 offset, Types::U64 value)
    {
        Device& device = gDevice;

        switch (offset)
        {
            case Mhi::MHICFG: device.mhiCfg = static_cast<Types::U32>(value); return;
            case Mhi::MHICTRL: WriteControl(static_cast<Types::U32>(value)); FlushEvents(); return;
            case Mhi::CCABAP_LOWER: device.channelContexts = Merge(device.channelContexts, value, false); return;
            case Mhi::CCABAP_HIGHER: device.channelContexts = Merge(device.channelContexts, value, true); return;
            case Mhi::ECABAP_LOWER: device.eventContexts = Merge(device.eventContexts, value, false); return;
            case Mhi::ECABAP_HIGHER: device.eventContexts = Merge(device.eventContexts, value, true); return;
            case Mhi::CRCBAP_LOWER: device.commandContext = Merge(device.commandContext, value, false); return;
            case Mhi::CRCBAP_HIGHER: device.commandContext = Merge(device.commandContext, value, true); return;
            case Mhi::MHICTRLBASE_LOWER: device.ctrlBase = Merge(device.ctrlBase, value, false); return;
            case Mhi::MHICTRLBASE_HIGHER: device.ctrlBase = Merge(device.ctrlBase, value, true); return;
            case Mhi::MHICTRLLIMIT_LOWER: device.ctrlLimit = Merge(device.ctrlLimit, value, false); return;
            case Mhi::MHICTRLLIMIT_HIGHER: device.ctrlLimit = Merge(device.ctrlLimit, value, true); return;
            case Mhi::MHIDATABASE_LOWER: device.dataBase = Merge(device.dataBase, value, false); return;
            case Mhi::MHIDATABASE_HIGHER: device.dataBase = Merge(device.dataBase, value, true); return;
            case Mhi::MHIDATALIMIT_LOWER: device.dataLimit = Merge(device.dataLimit, value, false); return;
            case Mhi::MHIDATALIMIT_HIGHER: device.dataLimit = Merge(device.dataLimit, value, true); return;
            case Mhi::CRDB_HIGHER: device.commandDoorbellHigh = static_cast<Types::U32>(value); return;
        }

        if (offset == Mhi::CRDB_LOWER)
        {
            device.commandWritePointer = (Types::U64(device.commandDoorbellHigh) << 32) | (value & 0xFFFFFFFF);
            device.commandPending = true;
            ProcessCommands();
            FlushEvents();
        }
    }

    bool Within(Types::U64 offset, Types::U64 base, Types::U64 span)
    {
        return base != 0 && offset >= base && offset - base < span;
    }
}

void Mhi::Reset(const Config& config)
{
    gDevice = {};
    gDevice.config = config;
    if (gDevice.config.channelCount > MAX_CHANNELS) gDevice.config.channelCount = MAX_CHANNELS;
    if (gDevice.config.eventRingCount > MAX_EVENT_RINGS) gDevice.config.eventRingCount = MAX_EVENT_RINGS;
    gDevice.environment = ExecEnv::Pbl;
    gDevice.state = State::Reset;
    gDevice.mhiCfg = (gDevice.config.eventRingCount << 16) | gDevice.config.channelCount;
}

bool Mhi::Owns(Types::U64 offset)
{
    const Config& config = gDevice.config;

    if (offset < REGISTER_SPAN) return true;
    if (Within(offset, config.chdbOffset, Types::U64(config.channelCount) * 8)) return true;
    if (Within(offset, config.erdbOffset, Types::U64(config.eventRingCount) * 8)) return true;
    if (Within(offset, config.bhiOffset, BHI_SPAN)) return true;

    return Within(offset, config.bhieOffset, BHIE_SPAN);
}

Types::U64 Mhi::Read(Types::U64 offset, Types::AccessSize size)
{
    const Config& config = gDevice.config;

    if (offset < REGISTER_SPAN) return ReadRegister(offset);
    if (Within(offset, config.bhiOffset, BHI_SPAN)) return ReadBhi(offset - config.bhiOffset);
    if (Within(offset, config.bhieOffset, BHIE_SPAN)) return ReadBhie(offset - config.bhieOffset);

    return 0;
}

void Mhi::Write(Types::U64 offset, Types::U64 value, Types::AccessSize size)
{
    const Config& config = gDevice.config;

    if (offset < REGISTER_SPAN)
    {
        WriteRegister(offset, value);
        return;
    }

    if (Within(offset, config.chdbOffset, Types::U64(config.channelCount) * 8))
    {
        WriteDoorbell(offset - config.chdbOffset, value);
        return;
    }

    if (Within(offset, config.erdbOffset, Types::U64(config.eventRingCount) * 8))
    {
        WriteEventDoorbell(offset - config.erdbOffset, value);
        return;
    }

    if (Within(offset, config.bhiOffset, BHI_SPAN))
    {
        WriteBhi(offset - config.bhiOffset, value);
        return;
    }

    if (Within(offset, config.bhieOffset, BHIE_SPAN)) WriteBhie(offset - config.bhieOffset, value);
}

void Mhi::Service()
{
    ProcessCommands();

    for (Types::U32 channel = 0; channel < gDevice.config.channelCount && channel < MAX_CHANNELS; ++channel)
    {
        if (!gDevice.channels[channel].pending.empty()) DrainInbound(channel);
    }

    FlushEvents();
}

bool Mhi::Send(Types::U32 channel, const Types::U8* data, Types::U32 length)
{
    Device& device = gDevice;

    if (channel >= device.config.channelCount || channel >= MAX_CHANNELS) return false;
    if (length != 0 && !data) return false;

    ChannelState& state = device.channels[channel];

    if (!state.running) return false;

    if (state.pending.size() >= MAX_PENDING_PACKETS)
    {
        ++device.stats.inboundDropped;
        return false;
    }

    if (length == 0) state.pending.emplace_back();
    else state.pending.emplace_back(data, data + length);
    DrainInbound(channel);
    FlushEvents();
    return true;
}

bool Mhi::ChannelRunning(Types::U32 channel)
{
    if (channel >= MAX_CHANNELS) return false;

    return gDevice.channels[channel].running;
}

Types::U32 Mhi::FreeBuffers(Types::U32 channel)
{
    Device& device = gDevice;

    if (channel >= MAX_CHANNELS || !device.channels[channel].running) return 0;

    const Types::U64 context = ChannelContext(channel);
    const Types::U64 base = Read64(context + CONTEXT_RBASE);
    const Types::U64 ringLength = Read64(context + CONTEXT_RLEN);
    const Types::U64 writePointer = Read64(context + CONTEXT_WP);
    const Types::U64 readPointer = device.channels[channel].readPointer;

    if (!InRing(readPointer, base, ringLength) || !InRing(writePointer, base, ringLength)) return 0;

    const Types::U64 used = writePointer >= readPointer ? writePointer - readPointer : ringLength - (readPointer - writePointer);
    return static_cast<Types::U32>(used / ELEMENT_BYTES);
}

Mhi::ExecEnv Mhi::Environment()
{
    return gDevice.environment;
}

Mhi::State Mhi::CurrentState()
{
    return gDevice.state;
}

Mhi::Stats Mhi::Snapshot()
{
    return gDevice.stats;
}

void Mhi::SaveState(std::vector<Types::U8>& blob)
{
    const Device& device = gDevice;
    const Types::U64 words[] = {
        static_cast<Types::U64>(device.environment), static_cast<Types::U64>(device.state), device.ready, device.sysErr, device.mhiCtrl,
        device.mhiCfg, device.channelContexts, device.eventContexts, device.commandContext, device.ctrlBase, device.ctrlLimit,
        device.dataBase, device.dataLimit, device.commandReadPointer, device.commandWritePointer, device.commandPending,
        device.commandDoorbellHigh, device.imageAddress, device.imageSize, device.imageDoorbell, device.intVector, device.bhiStatus,
        device.txVectorAddress, device.txVectorSize, device.txVectorDoorbell, device.txVectorStatus, device.rxVectorAddress,
        device.rxVectorSize, device.rxVectorDoorbell, device.rxVectorStatus, device.environmentAnnounced
    };

    StateBlob::Put(blob, words, sizeof(words));
    StateBlob::Put(blob, device.doorbellHigh, sizeof(device.doorbellHigh));
    StateBlob::Put(blob, device.eventDoorbellHigh, sizeof(device.eventDoorbellHigh));

    for (const ChannelState& channel : device.channels)
    {
        StateBlob::PutU32(blob, channel.running ? 1 : 0);
        StateBlob::PutU64(blob, channel.readPointer);
        StateBlob::PutU64(blob, channel.pending.size());

        for (const auto& packet : channel.pending) StateBlob::PutBytes(blob, packet);
    }
}

bool Mhi::RestoreState(StateBlob::Cursor& cursor)
{
    auto loaded = std::make_unique<Device>();
    loaded->config = gDevice.config;

    Types::U64 words[31] = {};

    StateBlob::Get(cursor, words, sizeof(words));
    loaded->environment = static_cast<ExecEnv>(words[0]);
    loaded->state = static_cast<State>(words[1]);
    loaded->ready = words[2] != 0;
    loaded->sysErr = words[3] != 0;
    loaded->mhiCtrl = static_cast<Types::U32>(words[4]);
    loaded->mhiCfg = static_cast<Types::U32>(words[5]);
    loaded->channelContexts = words[6];
    loaded->eventContexts = words[7];
    loaded->commandContext = words[8];
    loaded->ctrlBase = words[9];
    loaded->ctrlLimit = words[10];
    loaded->dataBase = words[11];
    loaded->dataLimit = words[12];
    loaded->commandReadPointer = words[13];
    loaded->commandWritePointer = words[14];
    loaded->commandPending = words[15] != 0;
    loaded->commandDoorbellHigh = static_cast<Types::U32>(words[16]);
    loaded->imageAddress = words[17];
    loaded->imageSize = static_cast<Types::U32>(words[18]);
    loaded->imageDoorbell = static_cast<Types::U32>(words[19]);
    loaded->intVector = static_cast<Types::U32>(words[20]);
    loaded->bhiStatus = static_cast<Types::U32>(words[21]);
    loaded->txVectorAddress = words[22];
    loaded->txVectorSize = static_cast<Types::U32>(words[23]);
    loaded->txVectorDoorbell = static_cast<Types::U32>(words[24]);
    loaded->txVectorStatus = static_cast<Types::U32>(words[25]);
    loaded->rxVectorAddress = words[26];
    loaded->rxVectorSize = static_cast<Types::U32>(words[27]);
    loaded->rxVectorDoorbell = static_cast<Types::U32>(words[28]);
    loaded->rxVectorStatus = static_cast<Types::U32>(words[29]);
    loaded->environmentAnnounced = words[30] != 0;
    StateBlob::Get(cursor, loaded->doorbellHigh, sizeof(loaded->doorbellHigh));
    StateBlob::Get(cursor, loaded->eventDoorbellHigh, sizeof(loaded->eventDoorbellHigh));

    for (ChannelState& channel : loaded->channels)
    {
        channel.running = StateBlob::GetU32(cursor) != 0;
        channel.readPointer = StateBlob::GetU64(cursor);
        channel.pending.clear();

        const Types::U64 count = StateBlob::GetU64(cursor);

        if (cursor.failed || count > MAX_PENDING_PACKETS) return false;

        for (Types::U64 index = 0; index < count && !cursor.failed; ++index)
        {
            std::vector<Types::U8> packet;

            if (StateBlob::GetBytes(cursor, packet)) channel.pending.push_back(std::move(packet));
        }
    }

    if (cursor.failed) return false;

    gDevice = std::move(*loaded);
    return true;
}
