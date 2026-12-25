#pragma once

#include "Types.hpp"

namespace NetStack
{
    static constexpr Types::U32 MAC_BYTES = 6;
    static constexpr Types::U32 ETHERNET_HEADER_BYTES = 14;
    static constexpr Types::U32 MTU = 1500;
    static constexpr Types::U32 MAX_FRAME_BYTES = ETHERNET_HEADER_BYTES + MTU;

    static constexpr Types::U32 GATEWAY_ADDRESS = 0x0A000202;
    static constexpr Types::U32 DNS_ADDRESS = 0x0A000203;
    static constexpr Types::U32 GUEST_ADDRESS = 0x0A00020F;
    static constexpr Types::U32 NETMASK = 0xFFFFFF00;
    static constexpr Types::U32 LEASE_SECONDS = 86400;

    static constexpr Types::U8 GATEWAY_MAC[MAC_BYTES] = { 0x52, 0x54, 0x00, 0x12, 0x35, 0x02 };
    static constexpr const char* ALLOW_HOST_LOOPBACK_ENV = "DM2Q_NET_ALLOW_HOST_LOOPBACK";

    using FrameNotify = void (*)(void* context);

    struct Stats
    {
        Types::U64 framesFromGuest;
        Types::U64 framesToGuest;
        Types::U64 bytesFromGuest;
        Types::U64 bytesToGuest;
        Types::U64 tcpFlows;
        Types::U64 udpFlows;
        Types::U64 dhcpReplies;
        Types::U64 dropped;
    };

    void SetAllowHostLoopback(bool allow);
    bool HostLoopbackAllowed();

    bool Start(FrameNotify notify, void* context);
    void Stop();
    bool Running();
    void SendFromGuest(const Types::U8* frame, Types::U32 length);
    Types::U32 ReceiveForGuest(Types::U8* frame, Types::U32 capacity);
    bool Pending();
    Stats Snapshot();
}
