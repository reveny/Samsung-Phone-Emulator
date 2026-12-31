#include "WlanDp.hpp"

#include "Log.hpp"
#include "Memory.hpp"
#include "NetStack.hpp"
#include "WlanAir.hpp"

#include <cstdlib>
#include <cstring>

namespace
{
    constexpr Types::U32 R0_STRIDE = 0x58;
    constexpr Types::U32 R2_STRIDE = 0x8;
    constexpr Types::U32 BASE_LSB = 0x00;
    constexpr Types::U32 BASE_MSB = 0x04;
    constexpr Types::U32 RING_ID = 0x08;
    constexpr Types::U32 DST_POINTER_ADDR = 0x14;
    constexpr Types::U32 SRC_POINTER_ADDR = 0x1C;
    constexpr Types::U32 MSI_LSB = 0x48;
    constexpr Types::U32 MSI_MSB = 0x4C;
    constexpr Types::U32 MSI_DATA = 0x50;
    constexpr Types::U32 MSI_ENABLE = 1u << 8;
    constexpr Types::U32 R2_HEAD = 0x0;
    constexpr Types::U32 R2_TAIL = 0x4;

    constexpr Types::U32 TCL_DATA_R0 = 0xA44690;
    constexpr Types::U32 TCL_DATA_R2 = 0xA46000;
    constexpr Types::U32 TCL_DATA_RINGS = 3;
    constexpr Types::U32 WBM2SW_R0 = 0xA34920;
    constexpr Types::U32 WBM2SW_R2 = 0xA370C0;
    constexpr Types::U32 WBM2SW_RINGS = 5;
    constexpr Types::U32 REO2SW1_R0 = 0xA38244;
    constexpr Types::U32 REO2SW1_R2 = 0xA3B030;
    constexpr Types::U32 REO_CMD_R0 = 0xA38194;
    constexpr Types::U32 REO_CMD_R2 = 0xA3B020;
    constexpr Types::U32 REO_STATUS_R0 = 0xA3855C;
    constexpr Types::U32 REO_STATUS_R2 = 0xA3B078;

    constexpr Types::U32 TCL_ENTRY_DWORDS = 8;
    constexpr Types::U32 TCL_HEADER_DWORDS = 1;
    constexpr Types::U32 WBM_ENTRY_DWORDS = 8;
    constexpr Types::U32 REO_ENTRY_DWORDS = 16;
    constexpr Types::U32 REFILL_ENTRY_DWORDS = 2;
    constexpr Types::U32 RBM_SW0 = 3;
    constexpr Types::U32 WBM_TRANSMIT_ONCE = 1u << 24;
    constexpr Types::U32 WBM_FIRST_MSDU = 1u << 9;
    constexpr Types::U32 WBM_LAST_MSDU = 1u << 10;
    constexpr Types::U32 REO_STATUS_REQUIRED = 1u << 16;
    constexpr Types::U32 REO_STATUS_MAX_DWORDS = 26;
    constexpr Types::U32 TLV_TAG_SHIFT = 1;
    constexpr Types::U32 TLV_TAG_MASK = 0x1FF;
    constexpr Types::U32 TLV_LENGTH_SHIFT = 10;
    constexpr Types::U32 REO_STATUS_TAGS[][2] = {
        { 0x132, 0x137 }, { 0x133, 0x138 }, { 0x134, 0x139 }, { 0x135, 0x13A }, { 0x155, 0x156 }, { 0x1A3, 0x099 },
    };

    constexpr Types::U32 HTT_RING_HOST_REFILL = 5;
    constexpr Types::U32 SRING_BASE_LSB = 1;
    constexpr Types::U32 SRING_BASE_MSB = 2;
    constexpr Types::U32 SRING_SIZE = 3;
    constexpr Types::U32 SRING_HEAD_LSB = 4;
    constexpr Types::U32 SRING_HEAD_MSB = 5;
    constexpr Types::U32 SRING_TAIL_LSB = 6;
    constexpr Types::U32 SRING_TAIL_MSB = 7;
    constexpr Types::U32 SRING_MSI_DATA = 10;

    constexpr Types::U32 ENCAP_RAW = 0;
    constexpr Types::U32 ENCAP_NATIVE_WIFI = 1;
    constexpr Types::U32 ENCAP_ETHERNET = 2;
    constexpr Types::U32 EXTENSION_DESCRIPTOR = 1u << 0;
    constexpr Types::U32 WIFI_HEADER_BYTES = 24;
    constexpr Types::U32 QOS_CONTROL_BYTES = 2;
    constexpr Types::U32 LLC_SNAP_BYTES = 8;
    constexpr Types::U8 FRAME_TYPE_DATA = 2;
    constexpr Types::U8 SUBTYPE_QOS_BIT = 0x8;
    constexpr Types::U32 CHECKSUM_OFFLOAD_MASK = 0x1Fu << 16;
    constexpr Types::U16 ETHERTYPE_IPV4 = 0x0800;
    constexpr Types::U16 ETHERTYPE_IPV6 = 0x86DD;
    constexpr Types::U32 IPV4_HEADER_BYTES = 20;
    constexpr Types::U32 IPV6_HEADER_BYTES = 40;
    constexpr Types::U32 IPV4_CHECKSUM_OFFSET = 10;
    constexpr Types::U8 PROTOCOL_TCP = 6;
    constexpr Types::U8 PROTOCOL_UDP = 17;
    constexpr Types::U32 TCP_HEADER_BYTES = 20;
    constexpr Types::U32 UDP_HEADER_BYTES = 8;
    constexpr Types::U32 TCP_CHECKSUM_OFFSET = 16;
    constexpr Types::U32 UDP_CHECKSUM_OFFSET = 6;

    constexpr Types::U32 RX_TLV_BYTES = 0x188;
    constexpr Types::U32 RX_BUFFER_BYTES = 2048;
    constexpr Types::U32 MSDU_END_FLAGS = 0x2C;
    constexpr Types::U32 MSDU_END_FIRST = 1u << 28;
    constexpr Types::U32 MSDU_END_LAST = 1u << 29;
    constexpr Types::U32 MSDU_END_DA_MCBC = 1u << 25;
    constexpr Types::U32 MSDU_END_DA_VALID_BYTE = 0x2F;
    constexpr Types::U32 ATTENTION_DONE = 0x5C;
    constexpr Types::U32 ATTENTION_DONE_BIT = 1u << 31;
    constexpr Types::U32 MSDU_START_LENGTH = 0x68;
    constexpr Types::U32 MSDU_START_DECAP = 0x6C;
    constexpr Types::U32 DECAP_ETHERNET = 2;
    constexpr Types::U32 MPDU_START_TAG = 0x8C;
    constexpr Types::U32 MPDU_START_TAG_VALUE = 0x19E;
    constexpr Types::U32 MPDU_START_PEER_META = 0xB0;
    constexpr Types::U32 MPDU_START_PEER_ID = 0xBA;

    constexpr Types::U32 REO_MSDU_COUNT_ONE = 1;
    constexpr Types::U32 REO_MSDU_FIRST = 1u << 0;
    constexpr Types::U32 REO_MSDU_LAST = 1u << 1;
    constexpr Types::U32 REO_MSDU_LENGTH_SHIFT = 3;
    constexpr Types::U32 REO_MSDU_DA_VALID = 1u << 25;
    constexpr Types::U32 REO_MSDU_DA_MCBC = 1u << 26;
    constexpr Types::U32 REO_PUSH_ROUTING = 1u << 9;
    constexpr Types::U32 PEER_META_VDEV_SHIFT = 16;

    constexpr Types::U32 MAX_PEERS = 16;
    constexpr Types::U32 MAX_BURST = 64;

    struct Ring
    {
        Types::U64 base;
        Types::U32 dwords;
        Types::U32 entryDwords;
        Types::U64 pointerAddress;
        Types::U64 msiAddress;
        Types::U32 msiData;
        bool msi;
    };

    struct HostRing
    {
        bool valid;
        Types::U64 base;
        Types::U32 dwords;
        Types::U32 entryDwords;
        Types::U64 headAddress;
        Types::U64 tailAddress;
    };

    struct Peer
    {
        bool valid;
        Types::U32 vdevId;
        Types::U32 peerId;
        Types::U8 mac[6];
    };

    struct State
    {
        Types::U32 tclTail[TCL_DATA_RINGS];
        Types::U32 wbmHead[WBM2SW_RINGS];
        Types::U32 reoHead;
        Types::U32 reoCommandTail;
        Types::U32 reoStatusHead;
        Types::U32 refillTail;
        HostRing refill;
        Peer peers[MAX_PEERS];
        WlanDp::Stats stats;
    };

    struct Runtime
    {
        WlanDp::ReadRegister read;
        WlanDp::RaiseMsi raise;
        void* context;
        bool trace;
    };

    State gState = {};
    Runtime gRuntime = {};

    Types::U32 Register(Types::U32 address)
    {
        return gRuntime.read ? gRuntime.read(gRuntime.context, address) : 0;
    }

    Ring UmacRing(Types::U32 r0, bool source)
    {
        Ring ring = {};
        const Types::U32 high = Register(r0 + BASE_MSB);
        const Types::U32 pointer = r0 + (source ? SRC_POINTER_ADDR : DST_POINTER_ADDR);
        const Types::U32 msiHigh = Register(r0 + MSI_MSB);

        ring.base = Types::U64(Register(r0 + BASE_LSB)) | (Types::U64(high & 0xFF) << 32);
        ring.dwords = (high >> 8) & 0xFFFFF;
        ring.entryDwords = Register(r0 + RING_ID) & 0xFF;
        ring.pointerAddress = Types::U64(Register(pointer)) | (Types::U64(Register(pointer + 4) & 0xFF) << 32);
        ring.msiAddress = Types::U64(Register(r0 + MSI_LSB)) | (Types::U64(msiHigh & 0xFF) << 32);
        ring.msiData = Register(r0 + MSI_DATA);
        ring.msi = (msiHigh & MSI_ENABLE) != 0;
        return ring;
    }

    bool Usable(const Ring& ring, Types::U32 entryDwords)
    {
        return ring.base != 0 && ring.entryDwords == entryDwords && ring.dwords >= 2 * entryDwords && ring.dwords % entryDwords == 0;
    }

    void Publish(Types::U64 address, Types::U32 value)
    {
        if (address == 0) return;

        Memory::WriteBlock(address, &value, sizeof(value));
    }

    Types::U32 ReadPointer(Types::U64 address)
    {
        Types::U32 value = 0;

        if (address != 0) Memory::ReadBlock(address, &value, sizeof(value));

        return value;
    }

    void Raise(const Ring& ring)
    {
        if (!ring.msi || !gRuntime.raise) return;

        gRuntime.raise(gRuntime.context, ring.msiAddress, ring.msiData);
    }

    bool PushDestination(Types::U32 r0, Types::U32 r2, Types::U32& head, const Types::U32* entry, Types::U32 entryDwords)
    {
        const Ring ring = UmacRing(r0, false);

        if (!Usable(ring, entryDwords)) return false;

        head %= ring.dwords;

        if (head % entryDwords != 0 || head + entryDwords > ring.dwords) return false;

        const Types::U32 tail = Register(r2 + R2_TAIL) % ring.dwords;
        const Types::U32 next = (head + entryDwords) % ring.dwords;

        if (next == tail) return false;
        if (!Types::IsOk(Memory::WriteBlock(ring.base + Types::U64(head) * 4, entry, entryDwords * 4))) return false;

        head = next;
        Publish(ring.pointerAddress, head);
        Raise(ring);
        return true;
    }

    const Peer* FindPeer(const Types::U8* mac)
    {
        if (!mac) return nullptr;

        for (const Peer& peer : gState.peers)
        {
            if (peer.valid && std::memcmp(peer.mac, mac, 6) == 0) return &peer;
        }

        return nullptr;
    }

    Types::U32 ToEthernet(const Types::U8* frame, Types::U32 length, Types::U8* ethernet)
    {
        if (length < WIFI_HEADER_BYTES + LLC_SNAP_BYTES) return 0;

        const Types::U8 type = (frame[0] >> 2) & 0x3;
        const Types::U8 subtype = (frame[0] >> 4) & 0xF;

        if (type != FRAME_TYPE_DATA) return 0;

        const Types::U32 header = WIFI_HEADER_BYTES + ((subtype & SUBTYPE_QOS_BIT) ? QOS_CONTROL_BYTES : 0);

        if (length < header + LLC_SNAP_BYTES) return 0;

        const Types::U32 payload = length - header - LLC_SNAP_BYTES;

        if (payload + NetStack::ETHERNET_HEADER_BYTES > NetStack::MAX_FRAME_BYTES) return 0;

        std::memcpy(ethernet, frame + 16, 6);
        std::memcpy(ethernet + 6, frame + 10, 6);
        std::memcpy(ethernet + 12, frame + header + 6, 2);
        std::memcpy(ethernet + NetStack::ETHERNET_HEADER_BYTES, frame + header + LLC_SNAP_BYTES, payload);
        return payload + NetStack::ETHERNET_HEADER_BYTES;
    }

    Types::U32 SumBytes(const Types::U8* bytes, Types::U32 length, Types::U32 sum)
    {
        for (Types::U32 index = 0; index + 1 < length; index += 2) sum += (Types::U32(bytes[index]) << 8) | bytes[index + 1];

        if (length & 1) sum += Types::U32(bytes[length - 1]) << 8;

        return sum;
    }

    Types::U16 Fold(Types::U32 sum)
    {
        while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);

        return static_cast<Types::U16>(~sum);
    }

    void Store16(Types::U8* bytes, Types::U16 value)
    {
        bytes[0] = static_cast<Types::U8>(value >> 8);
        bytes[1] = static_cast<Types::U8>(value);
    }

    void FinishTransport(Types::U8* segment, Types::U32 length, Types::U8 protocol, Types::U32 pseudo)
    {
        Types::U32 field = 0;

        if (protocol == PROTOCOL_TCP && length >= TCP_HEADER_BYTES) field = TCP_CHECKSUM_OFFSET;
        if (protocol == PROTOCOL_UDP && length >= UDP_HEADER_BYTES) field = UDP_CHECKSUM_OFFSET;
        if (field == 0) return;

        Store16(segment + field, 0);

        Types::U16 checksum = Fold(SumBytes(segment, length, pseudo + protocol + length));

        if (protocol == PROTOCOL_UDP && checksum == 0) checksum = 0xFFFF;

        Store16(segment + field, checksum);
    }

    void FinishChecksums(Types::U8* frame, Types::U32 length)
    {
        if (length < NetStack::ETHERNET_HEADER_BYTES + IPV4_HEADER_BYTES) return;

        const Types::U16 etherType = static_cast<Types::U16>((frame[12] << 8) | frame[13]);
        Types::U8* ip = frame + NetStack::ETHERNET_HEADER_BYTES;
        const Types::U32 available = length - NetStack::ETHERNET_HEADER_BYTES;

        if (etherType == ETHERTYPE_IPV4)
        {
            const Types::U32 headerBytes = (ip[0] & 0xF) * 4;
            const Types::U32 total = (Types::U32(ip[2]) << 8) | ip[3];

            if (headerBytes < IPV4_HEADER_BYTES || total < headerBytes || total > available) return;

            Store16(ip + IPV4_CHECKSUM_OFFSET, 0);
            Store16(ip + IPV4_CHECKSUM_OFFSET, Fold(SumBytes(ip, headerBytes, 0)));
            FinishTransport(ip + headerBytes, total - headerBytes, ip[9], SumBytes(ip + 12, 8, 0));
            return;
        }

        if (etherType != ETHERTYPE_IPV6 || available < IPV6_HEADER_BYTES) return;

        const Types::U32 payload = (Types::U32(ip[4]) << 8) | ip[5];

        if (payload + IPV6_HEADER_BYTES > available) return;

        FinishTransport(ip + IPV6_HEADER_BYTES, payload, ip[6], SumBytes(ip + 8, 32, 0));
    }

    void TraceFrame(const char* direction, const Types::U8* frame, Types::U32 length)
    {
        if (!gRuntime.trace || length < NetStack::ETHERNET_HEADER_BYTES + IPV4_HEADER_BYTES) return;

        const Types::U16 etherType = static_cast<Types::U16>((frame[12] << 8) | frame[13]);
        const Types::U8* ip = frame + NetStack::ETHERNET_HEADER_BYTES;

        if (etherType != ETHERTYPE_IPV4)
        {
            LOG_WARN(Log::Category::Device, "wlandp: %s ethertype 0x%04x length %u", direction, etherType, length);
            return;
        }

        const Types::U32 headerBytes = (ip[0] & 0xF) * 4;

        if (headerBytes < IPV4_HEADER_BYTES || NetStack::ETHERNET_HEADER_BYTES + headerBytes + 4 > length)
        {
            LOG_WARN(Log::Category::Device, "wlandp: %s proto %u %u.%u.%u.%u -> %u.%u.%u.%u length %u", direction, ip[9], ip[12], ip[13], ip[14],
                     ip[15], ip[16], ip[17], ip[18], ip[19], length);
            return;
        }

        const Types::U8* transport = ip + headerBytes;

        LOG_WARN(Log::Category::Device, "wlandp: %s proto %u %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u length %u", direction, ip[9], ip[12], ip[13], ip[14], ip[15],
                 (transport[0] << 8) | transport[1], ip[16], ip[17], ip[18], ip[19], (transport[2] << 8) | transport[3], length);
    }

    void CompleteTransmit(const Types::U32* descriptor)
    {
        const Types::U32 manager = (descriptor[1] >> 8) & 0x7;
        const Types::U32 ring = manager >= RBM_SW0 ? manager - RBM_SW0 : 0;

        if (ring >= WBM2SW_RINGS) return;

        const Peer* peer = FindPeer(WlanAir::BSSID);
        Types::U32 release[WBM_ENTRY_DWORDS] = {};
        release[0] = descriptor[0];
        release[1] = descriptor[1];
        release[3] = WBM_TRANSMIT_ONCE;
        release[4] = WBM_FIRST_MSDU | WBM_LAST_MSDU;
        release[7] = peer ? peer->peerId : 0;

        if (!PushDestination(WBM2SW_R0 + ring * R0_STRIDE, WBM2SW_R2 + ring * R2_STRIDE, gState.wbmHead[ring], release, WBM_ENTRY_DWORDS))
        {
            LOG_WARN(Log::Category::Device, "wlandp: tx completion ring %u unavailable", ring);
        }
    }

    void Forward(const Types::U32* descriptor)
    {
        const Types::U64 buffer = Types::U64(descriptor[0]) | (Types::U64(descriptor[1] & 0xFF) << 32);
        const Types::U32 length = descriptor[3] & 0xFFFF;
        const Types::U32 offset = descriptor[3] >> 23;
        const Types::U32 encap = (descriptor[2] >> 2) & 0x3;

        if ((descriptor[2] & EXTENSION_DESCRIPTOR) || buffer == 0 || length == 0 || length > RX_BUFFER_BYTES || buffer > ~Types::U64(0) - offset)
        {
            if (gRuntime.trace) LOG_WARN(Log::Category::Device, "wlandp: tx dropped words %08x %08x %08x", descriptor[1], descriptor[2], descriptor[3]);

            ++gState.stats.txDropped;
            return;
        }

        Types::U8 frame[RX_BUFFER_BYTES];
        Types::U8 ethernet[NetStack::MAX_FRAME_BYTES];

        if (!Types::IsOk(Memory::ReadBlock(buffer + offset, frame, length)))
        {
            ++gState.stats.txDropped;
            return;
        }

        Types::U32 ethernetLength = 0;

        if (encap == ENCAP_ETHERNET && length <= NetStack::MAX_FRAME_BYTES)
        {
            std::memcpy(ethernet, frame, length);
            ethernetLength = length;
        }

        if (encap == ENCAP_NATIVE_WIFI || encap == ENCAP_RAW) ethernetLength = ToEthernet(frame, length, ethernet);

        if (gRuntime.trace)
        {
            LOG_WARN(Log::Category::Device, "wlandp: tx encap %u length %u offset %u words %08x %08x %08x %08x", encap, length, offset,
                     descriptor[2], descriptor[3], descriptor[4], descriptor[5]);
        }

        if (ethernetLength == 0)
        {
            ++gState.stats.txDropped;
            return;
        }

        if (descriptor[3] & CHECKSUM_OFFLOAD_MASK) FinishChecksums(ethernet, ethernetLength);

        TraceFrame("tx", ethernet, ethernetLength);

        if (!NetStack::Running() && !NetStack::Start(nullptr, nullptr))
        {
            ++gState.stats.txDropped;
            return;
        }

        NetStack::SendFromGuest(ethernet, ethernetLength);
        ++gState.stats.txFrames;
    }

    void ServiceTransmit(Types::U32 index)
    {
        const Ring ring = UmacRing(TCL_DATA_R0 + index * R0_STRIDE, true);

        if (!Usable(ring, TCL_ENTRY_DWORDS)) return;

        const Types::U32 head = Register(TCL_DATA_R2 + index * R2_STRIDE + R2_HEAD) % ring.dwords;
        Types::U32& tail = gState.tclTail[index];
        Types::U32 burst = 0;

        tail %= ring.dwords;

        if (head % TCL_ENTRY_DWORDS != 0 || tail % TCL_ENTRY_DWORDS != 0 || tail == head) return;

        while (tail != head && burst++ < MAX_BURST)
        {
            Types::U32 descriptor[TCL_ENTRY_DWORDS] = {};

            if (!Types::IsOk(Memory::ReadBlock(ring.base + Types::U64(tail) * 4, descriptor, sizeof(descriptor)))) break;

            tail = (tail + TCL_ENTRY_DWORDS) % ring.dwords;
            Forward(descriptor + TCL_HEADER_DWORDS);
            CompleteTransmit(descriptor + TCL_HEADER_DWORDS);
        }

        Publish(ring.pointerAddress, tail);
    }

    void ReplyReoCommand(const Types::U32* command)
    {
        const Types::U32 tag = (command[0] >> TLV_TAG_SHIFT) & TLV_TAG_MASK;

        for (const auto& pair : REO_STATUS_TAGS)
        {
            if (pair[0] != tag) continue;

            const Ring ring = UmacRing(REO_STATUS_R0, false);
            Types::U32 status[REO_STATUS_MAX_DWORDS] = {};

            if (ring.entryDwords == 0 || ring.entryDwords > REO_STATUS_MAX_DWORDS) return;

            status[0] = (pair[1] << TLV_TAG_SHIFT) | (((ring.entryDwords - 1) * 4) << TLV_LENGTH_SHIFT);
            status[1] = command[1] & 0xFFFF;

            if (!PushDestination(REO_STATUS_R0, REO_STATUS_R2, gState.reoStatusHead, status, ring.entryDwords))
            {
                LOG_WARN(Log::Category::Device, "wlandp: reo status ring unavailable");
            }

            return;
        }

        LOG_WARN(Log::Category::Device, "wlandp: unknown reo command tag 0x%x", tag);
    }

    void ServiceReoCommands()
    {
        const Ring ring = UmacRing(REO_CMD_R0, true);

        if (ring.base == 0 || ring.entryDwords < 2 || ring.dwords < 2 * ring.entryDwords || ring.dwords % ring.entryDwords != 0) return;

        const Types::U32 head = Register(REO_CMD_R2 + R2_HEAD) % ring.dwords;
        Types::U32& tail = gState.reoCommandTail;

        tail %= ring.dwords;

        if (head % ring.entryDwords != 0 || tail % ring.entryDwords != 0 || tail == head) return;

        Types::U32 burst = 0;

        while (tail != head && burst++ < MAX_BURST)
        {
            Types::U32 command[2] = {};

            if (!Types::IsOk(Memory::ReadBlock(ring.base + Types::U64(tail) * 4, command, sizeof(command)))) break;

            tail = (tail + ring.entryDwords) % ring.dwords;
            ++gState.stats.reoCommands;

            if (command[1] & REO_STATUS_REQUIRED) ReplyReoCommand(command);
        }

        Publish(ring.pointerAddress, tail);
    }

    bool TakeRefill(Types::U32* entry)
    {
        HostRing& refill = gState.refill;

        if (!refill.valid || refill.base == 0 || refill.entryDwords != REFILL_ENTRY_DWORDS || refill.dwords < 2 * REFILL_ENTRY_DWORDS ||
            refill.dwords % REFILL_ENTRY_DWORDS != 0) return false;

        const Types::U32 head = ReadPointer(refill.headAddress) % refill.dwords;

        gState.refillTail %= refill.dwords;

        if (head % REFILL_ENTRY_DWORDS != 0 || gState.refillTail % REFILL_ENTRY_DWORDS != 0 || gState.refillTail == head) return false;
        if (!Types::IsOk(Memory::ReadBlock(refill.base + Types::U64(gState.refillTail) * 4, entry, REFILL_ENTRY_DWORDS * 4))) return false;

        gState.refillTail = (gState.refillTail + refill.entryDwords) % refill.dwords;
        Publish(refill.tailAddress, gState.refillTail);
        return true;
    }

    void Put32(Types::U8* buffer, Types::U32 offset, Types::U32 value)
    {
        std::memcpy(buffer + offset, &value, sizeof(value));
    }

    bool Deliver(const Types::U8* frame, Types::U32 length)
    {
        const Peer* peer = FindPeer(WlanAir::BSSID);

        if (!peer || length < NetStack::ETHERNET_HEADER_BYTES || length + RX_TLV_BYTES > RX_BUFFER_BYTES) return false;

        const Ring reo = UmacRing(REO2SW1_R0, false);

        if (!Usable(reo, REO_ENTRY_DWORDS)) return false;

        gState.reoHead %= reo.dwords;

        if (gState.reoHead % REO_ENTRY_DWORDS != 0) return false;

        const Types::U32 reoTail = Register(REO2SW1_R2 + R2_TAIL) % reo.dwords;

        if ((gState.reoHead + REO_ENTRY_DWORDS) % reo.dwords == reoTail) return false;

        Types::U32 refill[REFILL_ENTRY_DWORDS] = {};

        if (!TakeRefill(refill))
        {
            ++gState.stats.refillEmpty;
            return false;
        }

        const Types::U64 buffer = Types::U64(refill[0]) | (Types::U64(refill[1] & 0xFF) << 32);

        if (buffer == 0) return false;

        const bool multicast = (frame[0] & 1) != 0;
        const Types::U32 peerMeta = peer->peerId | (peer->vdevId << PEER_META_VDEV_SHIFT);
        Types::U8 packet[RX_BUFFER_BYTES] = {};

        Put32(packet, MSDU_END_FLAGS, MSDU_END_FIRST | MSDU_END_LAST | (multicast ? MSDU_END_DA_MCBC : 0));
        packet[MSDU_END_DA_VALID_BYTE] |= 1;
        Put32(packet, ATTENTION_DONE, ATTENTION_DONE_BIT);
        Put32(packet, MSDU_START_LENGTH, length & 0x3FFF);
        Put32(packet, MSDU_START_DECAP, DECAP_ETHERNET << 8);
        Put32(packet, MPDU_START_TAG, MPDU_START_TAG_VALUE);
        Put32(packet, MPDU_START_PEER_META, peerMeta);
        packet[MPDU_START_PEER_ID] = static_cast<Types::U8>(peer->peerId);
        packet[MPDU_START_PEER_ID + 1] = static_cast<Types::U8>(peer->peerId >> 8);
        std::memcpy(packet + RX_TLV_BYTES, frame, length);

        if (!Types::IsOk(Memory::WriteBlock(buffer, packet, RX_TLV_BYTES + length))) return false;

        Types::U32 descriptor[REO_ENTRY_DWORDS] = {};
        descriptor[0] = refill[0];
        descriptor[1] = refill[1];
        descriptor[2] = REO_MSDU_COUNT_ONE;
        descriptor[3] = peerMeta;
        descriptor[4] = REO_MSDU_FIRST | REO_MSDU_LAST | (length << REO_MSDU_LENGTH_SHIFT) | REO_MSDU_DA_VALID | (multicast ? REO_MSDU_DA_MCBC : 0);
        descriptor[7] = REO_PUSH_ROUTING;

        if (!PushDestination(REO2SW1_R0, REO2SW1_R2, gState.reoHead, descriptor, REO_ENTRY_DWORDS)) return false;

        ++gState.stats.rxFrames;
        return true;
    }

    void ServiceReceive()
    {
        if (!NetStack::Running()) return;

        Types::U8 frame[NetStack::MAX_FRAME_BYTES];

        for (Types::U32 burst = 0; burst < MAX_BURST && NetStack::Pending(); ++burst)
        {
            const Types::U32 length = NetStack::ReceiveForGuest(frame, sizeof(frame));

            if (length == 0) break;

            TraceFrame("rx", frame, length);

            if (Deliver(frame, length)) continue;

            ++gState.stats.rxDropped;
        }
    }
}

void WlanDp::Reset(ReadRegister read, RaiseMsi raise, void* context)
{
    gState = {};
    gRuntime.read = read;
    gRuntime.raise = raise;
    gRuntime.context = context;
    gRuntime.trace = std::getenv("DM2Q_WLAN_DP_TRACE") != nullptr;
}

void WlanDp::Shutdown()
{
    if (NetStack::Running()) NetStack::Stop();
}

void WlanDp::HostRingSetup(const Types::U32* words, Types::U32 count)
{
    if (count < SRING_SETUP_WORDS) return;

    const Types::U32 ringId = (words[0] >> 16) & 0xFF;

    LOG_INFO(Log::Category::Device, "wlandp: host ring %u pdev %u type %u base 0x%x size %u entry %u head 0x%x tail 0x%x msi 0x%x", ringId,
             (words[0] >> 8) & 0xFF, words[0] >> 24, words[SRING_BASE_LSB], words[SRING_SIZE] & 0xFFFF, (words[SRING_SIZE] >> 16) & 0xFF,
             words[SRING_HEAD_LSB], words[SRING_TAIL_LSB], words[SRING_MSI_DATA]);

    if (ringId != HTT_RING_HOST_REFILL) return;

    HostRing& refill = gState.refill;
    refill.valid = true;
    refill.base = Types::U64(words[SRING_BASE_LSB]) | (Types::U64(words[SRING_BASE_MSB]) << 32);
    refill.dwords = words[SRING_SIZE] & 0xFFFF;
    refill.entryDwords = (words[SRING_SIZE] >> 16) & 0xFF;
    refill.headAddress = Types::U64(words[SRING_HEAD_LSB]) | (Types::U64(words[SRING_HEAD_MSB]) << 32);
    refill.tailAddress = Types::U64(words[SRING_TAIL_LSB]) | (Types::U64(words[SRING_TAIL_MSB]) << 32);
    gState.refillTail = 0;

    if (refill.base == 0 || refill.entryDwords != REFILL_ENTRY_DWORDS || refill.dwords < 2 * REFILL_ENTRY_DWORDS ||
        refill.dwords % REFILL_ENTRY_DWORDS != 0) refill.valid = false;
}

void WlanDp::PeerMapped(Types::U32 vdevId, Types::U32 peerId, const Types::U8* mac)
{
    if (!mac) return;

    Peer* slot = nullptr;
    Peer* empty = nullptr;

    for (Peer& peer : gState.peers)
    {
        if (peer.valid && peer.peerId == peerId) slot = &peer;
        if (!empty && !peer.valid) empty = &peer;
    }

    if (!slot) slot = empty;
    if (!slot) return;

    slot->valid = true;
    slot->vdevId = vdevId;
    slot->peerId = peerId;
    std::memcpy(slot->mac, mac, 6);
}

void WlanDp::PeerUnmapped(Types::U32 peerId)
{
    for (Peer& peer : gState.peers)
    {
        if (peer.valid && peer.peerId == peerId) peer = {};
    }
}

void WlanDp::Service()
{
    for (Types::U32 index = 0; index < TCL_DATA_RINGS; ++index) ServiceTransmit(index);

    ServiceReoCommands();
    ServiceReceive();
}

WlanDp::Stats WlanDp::Snapshot()
{
    return gState.stats;
}

void WlanDp::SaveState(std::vector<Types::U8>& blob)
{
    StateBlob::Put(blob, &gState, sizeof(gState));
}

bool WlanDp::RestoreState(StateBlob::Cursor& cursor)
{
    State loaded = {};

    if (!StateBlob::Get(cursor, &loaded, sizeof(loaded))) return false;
    if (loaded.refill.valid && (loaded.refill.base == 0 || loaded.refill.entryDwords != REFILL_ENTRY_DWORDS ||
                                loaded.refill.dwords < 2 * REFILL_ENTRY_DWORDS || loaded.refill.dwords % REFILL_ENTRY_DWORDS != 0))
    {
        return false;
    }

    gState = loaded;
    return true;
}
