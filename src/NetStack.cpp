#include "NetStack.hpp"

#include "Log.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace
{
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;

    constexpr Types::U16 ETHERTYPE_IPV4 = 0x0800;
    constexpr Types::U16 ETHERTYPE_ARP = 0x0806;
    constexpr Types::U8 PROTOCOL_ICMP = 1;
    constexpr Types::U8 PROTOCOL_TCP = 6;
    constexpr Types::U8 PROTOCOL_UDP = 17;
    constexpr Types::U32 IPV4_HEADER_BYTES = 20;
    constexpr Types::U32 TCP_HEADER_BYTES = 20;
    constexpr Types::U32 UDP_HEADER_BYTES = 8;
    constexpr Types::U32 ICMP_HEADER_BYTES = 8;
    constexpr Types::U32 ARP_BYTES = 28;
    constexpr Types::U8 TCP_FIN = 0x01;
    constexpr Types::U8 TCP_SYN = 0x02;
    constexpr Types::U8 TCP_RST = 0x04;
    constexpr Types::U8 TCP_PSH = 0x08;
    constexpr Types::U8 TCP_ACK = 0x10;
    constexpr Types::U8 TCP_OPTION_END = 0;
    constexpr Types::U8 TCP_OPTION_NOP = 1;
    constexpr Types::U8 TCP_OPTION_MSS = 2;
    constexpr Types::U32 SEGMENT_BYTES = NetStack::MTU - IPV4_HEADER_BYTES - TCP_HEADER_BYTES;
    constexpr Types::U32 DEFAULT_SEGMENT_BYTES = 536;
    constexpr Types::U32 WINDOW_LIMIT = 65535;
    constexpr Types::U32 TO_HOST_LIMIT = 65535;
    constexpr Types::U32 TO_GUEST_LIMIT = 256 * 1024;
    constexpr Types::U32 READ_CHUNK_BYTES = 65536;
    constexpr Types::U32 UDP_DATAGRAM_LIMIT = 65536;
    constexpr int RETRANSMIT_MILLISECONDS = 300;
    constexpr int POLL_MILLISECONDS = 50;
    constexpr int TCP_IDLE_SECONDS = 7200;
    constexpr int TCP_CLOSING_SECONDS = 60;
    constexpr int UDP_IDLE_SECONDS = 120;
    constexpr int PING_IDLE_SECONDS = 30;
    constexpr Types::U32 MIN_SEGMENT_BYTES = 64;
    constexpr Types::U32 MAX_SOCKET_BURST = 64;
    constexpr size_t MAX_TCP_FLOWS = 512;
    constexpr size_t MAX_UDP_FLOWS = 256;
    constexpr size_t MAX_PING_FLOWS = 64;
    constexpr Types::U32 MAX_QUEUED_FRAMES = 8192;
    constexpr Types::U16 DHCP_SERVER_PORT = 67;
    constexpr Types::U16 DHCP_CLIENT_PORT = 68;
    constexpr Types::U16 DNS_PORT = 53;
    constexpr Types::U32 DHCP_MAGIC = 0x63825363;
    constexpr Types::U32 DHCP_MAGIC_OFFSET = 236;
    constexpr Types::U32 DHCP_OPTIONS_OFFSET = 240;
    constexpr Types::U32 DHCP_REPLY_BYTES = 300;
    constexpr Types::U8 DHCP_DISCOVER = 1;
    constexpr Types::U8 DHCP_OFFER = 2;
    constexpr Types::U8 DHCP_REQUEST = 3;
    constexpr Types::U8 DHCP_ACK = 5;
    constexpr Types::U8 DHCP_NAK = 6;
    constexpr Types::U8 DHCP_INFORM = 8;
    constexpr Types::U8 DHCP_OPTION_PAD = 0;
    constexpr Types::U8 DHCP_OPTION_MASK = 1;
    constexpr Types::U8 DHCP_OPTION_ROUTER = 3;
    constexpr Types::U8 DHCP_OPTION_DNS = 6;
    constexpr Types::U8 DHCP_OPTION_MTU = 26;
    constexpr Types::U8 DHCP_OPTION_BROADCAST = 28;
    constexpr Types::U8 DHCP_OPTION_REQUESTED = 50;
    constexpr Types::U8 DHCP_OPTION_LEASE = 51;
    constexpr Types::U8 DHCP_OPTION_TYPE = 53;
    constexpr Types::U8 DHCP_OPTION_SERVER = 54;
    constexpr Types::U8 DHCP_OPTION_RENEWAL = 58;
    constexpr Types::U8 DHCP_OPTION_REBINDING = 59;
    constexpr Types::U8 DHCP_OPTION_END = 255;
    constexpr Types::U8 ICMP_ECHO_REPLY = 0;
    constexpr Types::U8 ICMP_ECHO_REQUEST = 8;
    constexpr Types::U32 LOOPBACK_ADDRESS = 0x7F000001;
    constexpr Types::U32 FALLBACK_DNS_ADDRESS = 0x08080808;
    constexpr Types::U32 BROADCAST_ADDRESS = 0xFFFFFFFF;
    constexpr Types::U8 BROADCAST_MAC[NetStack::MAC_BYTES] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
#ifdef MSG_NOSIGNAL
    constexpr int SEND_FLAGS = MSG_NOSIGNAL;
#else
    constexpr int SEND_FLAGS = 0;
#endif

    enum class TcpState
    {
        Connecting,
        SynReceived,
        Established
    };

    struct TcpFlow
    {
        Types::U32 remoteAddress;
        Types::U16 remotePort;
        Types::U16 guestPort;
        int socket;
        TcpState state;
        Types::U32 initialSequence;
        Types::U32 guestNext;
        Types::U32 sendUnacked;
        Types::U32 guestWindow;
        Types::U32 guestMss;
        Types::U32 advertisedWindow;
        Types::U32 sentBytes;
        std::vector<Types::U8> toHost;
        std::vector<Types::U8> toGuest;
        bool hostClosed;
        bool finSent;
        bool finAcked;
        bool guestClosed;
        bool hostShutdown;
        bool dead;
        TimePoint lastSend;
        TimePoint lastActivity;
    };

    struct UdpFlow
    {
        Types::U32 remoteAddress;
        Types::U16 remotePort;
        Types::U16 guestPort;
        int socket;
        TimePoint lastActivity;
    };

    struct PingFlow
    {
        Types::U32 remoteAddress;
        Types::U16 identifier;
        int socket;
        TimePoint lastActivity;
    };

    struct Runtime
    {
        std::mutex queueMutex;
        std::deque<std::vector<Types::U8>> fromGuest;
        std::deque<std::vector<Types::U8>> toGuest;
        std::vector<std::unique_ptr<TcpFlow>> tcpFlows;
        std::vector<std::unique_ptr<UdpFlow>> udpFlows;
        std::vector<std::unique_ptr<PingFlow>> pingFlows;
        Types::U8 guestMac[NetStack::MAC_BYTES] = {};
        bool guestMacKnown = false;
        Types::U16 ipIdentifier = 0;
        Types::U32 dnsAddress = 0;
        int wakeRead = -1;
        int wakeWrite = -1;
        NetStack::FrameNotify notify = nullptr;
        void* notifyContext = nullptr;
        NetStack::Stats stats = {};

        ~Runtime();
    };

    std::mutex gLifecycleMutex;
    std::mutex gRuntimeMutex;
    std::shared_ptr<Runtime> gActiveRuntime;
    Runtime* gRuntime = nullptr;
    std::thread* gWorker = nullptr;
    std::atomic<bool> gRunning{false};

    std::shared_ptr<Runtime> AcquireRuntime()
    {
        std::lock_guard<std::mutex> lock(gRuntimeMutex);
        return gActiveRuntime;
    }

    Types::U16 Read16(const Types::U8* bytes)
    {
        return static_cast<Types::U16>((bytes[0] << 8) | bytes[1]);
    }

    Types::U32 Read32(const Types::U8* bytes)
    {
        return (Types::U32(bytes[0]) << 24) | (Types::U32(bytes[1]) << 16) | (Types::U32(bytes[2]) << 8) | Types::U32(bytes[3]);
    }

    void Write16(Types::U8* bytes, Types::U32 value)
    {
        bytes[0] = static_cast<Types::U8>(value >> 8);
        bytes[1] = static_cast<Types::U8>(value);
    }

    void Write32(Types::U8* bytes, Types::U32 value)
    {
        bytes[0] = static_cast<Types::U8>(value >> 24);
        bytes[1] = static_cast<Types::U8>(value >> 16);
        bytes[2] = static_cast<Types::U8>(value >> 8);
        bytes[3] = static_cast<Types::U8>(value);
    }

    Types::U32 ChecksumAdd(Types::U32 sum, const Types::U8* bytes, Types::U32 length)
    {
        Types::U32 index = 0;

        for (; index + 1 < length; index += 2) sum += Read16(bytes + index);
        if (index < length) sum += Types::U32(bytes[index]) << 8;

        return sum;
    }

    Types::U16 ChecksumFold(Types::U32 sum)
    {
        while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);

        return static_cast<Types::U16>(~sum);
    }

    Types::U32 PseudoHeaderSum(Types::U32 source, Types::U32 destination, Types::U8 protocol, Types::U32 length)
    {
        Types::U32 sum = (source >> 16) + (source & 0xFFFF) + (destination >> 16) + (destination & 0xFFFF);

        return sum + protocol + length;
    }

    int SecondsSince(TimePoint then, TimePoint now)
    {
        return static_cast<int>(std::chrono::duration_cast<std::chrono::seconds>(now - then).count());
    }

    int MillisecondsSince(TimePoint then, TimePoint now)
    {
        return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(now - then).count());
    }

    void CloseSocket(int& socket)
    {
        if (socket < 0) return;

        close(socket);
        socket = -1;
    }

    Runtime::~Runtime()
    {
        for (auto& flow : tcpFlows) CloseSocket(flow->socket);
        for (auto& flow : udpFlows) CloseSocket(flow->socket);
        for (auto& flow : pingFlows) CloseSocket(flow->socket);

        CloseSocket(wakeRead);
        CloseSocket(wakeWrite);
    }

    bool MakeNonBlocking(int socket)
    {
        const int flags = fcntl(socket, F_GETFL, 0);

        if (flags < 0) return false;

        return fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
    }

    sockaddr_in HostAddress(Types::U32 address, Types::U16 port)
    {
        sockaddr_in result = {};
        result.sin_family = AF_INET;
        result.sin_port = htons(port);
        result.sin_addr.s_addr = htonl(address);
        return result;
    }

    Types::U32 HostTarget(Types::U32 address, Types::U16 port, Types::U8 protocol)
    {
        if (address == NetStack::DNS_ADDRESS && port == DNS_PORT && protocol == PROTOCOL_UDP) return gRuntime->dnsAddress;
        if (address == NetStack::GATEWAY_ADDRESS || address == NetStack::DNS_ADDRESS) return LOOPBACK_ADDRESS;

        return address;
    }

    Types::U32 ReadResolver()
    {
        FILE* file = std::fopen("/etc/resolv.conf", "r");

        if (!file) return FALLBACK_DNS_ADDRESS;

        char line[256];
        Types::U32 result = FALLBACK_DNS_ADDRESS;

        while (std::fgets(line, sizeof(line), file))
        {
            char name[128] = {};

            if (std::sscanf(line, "nameserver %127s", name) != 1) continue;

            in_addr parsed = {};

            if (inet_pton(AF_INET, name, &parsed) != 1) continue;

            result = ntohl(parsed.s_addr);
            break;
        }

        std::fclose(file);
        return result;
    }

    void WakeRuntime(const Runtime& runtime)
    {
        const Types::U8 token = 1;

        if (runtime.wakeWrite >= 0 && write(runtime.wakeWrite, &token, 1) < 0) return;
    }

    void IncrementStat(Types::U64& field)
    {
        std::lock_guard<std::mutex> lock(gRuntime->queueMutex);
        ++field;
    }

    void Deliver(std::vector<Types::U8>&& frame)
    {
        Runtime& runtime = *gRuntime;

        {
            std::lock_guard<std::mutex> lock(runtime.queueMutex);

            if (runtime.toGuest.size() >= MAX_QUEUED_FRAMES)
            {
                ++runtime.stats.dropped;
                return;
            }

            runtime.stats.bytesToGuest += frame.size();
            ++runtime.stats.framesToGuest;
            runtime.toGuest.push_back(std::move(frame));
        }

        if (runtime.notify) runtime.notify(runtime.notifyContext);
    }

    std::vector<Types::U8> NewFrame(const Types::U8* destinationMac, Types::U16 etherType, Types::U32 payloadBytes)
    {
        std::vector<Types::U8> frame(NetStack::ETHERNET_HEADER_BYTES + payloadBytes, 0);

        std::memcpy(frame.data(), destinationMac, NetStack::MAC_BYTES);
        std::memcpy(frame.data() + NetStack::MAC_BYTES, NetStack::GATEWAY_MAC, NetStack::MAC_BYTES);
        Write16(frame.data() + 12, etherType);
        return frame;
    }

    const Types::U8* GuestMac()
    {
        return gRuntime->guestMacKnown ? gRuntime->guestMac : BROADCAST_MAC;
    }

    void WriteIpv4Header(Types::U8* header, Types::U32 source, Types::U32 destination, Types::U8 protocol, Types::U32 payloadBytes)
    {
        header[0] = 0x45;
        header[1] = 0;
        Write16(header + 2, IPV4_HEADER_BYTES + payloadBytes);
        Write16(header + 4, gRuntime->ipIdentifier++);
        Write16(header + 6, 0x4000);
        header[8] = 64;
        header[9] = protocol;
        Write16(header + 10, 0);
        Write32(header + 12, source);
        Write32(header + 16, destination);
        Write16(header + 10, ChecksumFold(ChecksumAdd(0, header, IPV4_HEADER_BYTES)));
    }

    void SendUdp(Types::U32 source, Types::U16 sourcePort, Types::U32 destination, Types::U16 destinationPort, const Types::U8* payload,
                 Types::U32 length, const Types::U8* destinationMac)
    {
        if (length > NetStack::MTU - IPV4_HEADER_BYTES - UDP_HEADER_BYTES) return;

        std::vector<Types::U8> frame = NewFrame(destinationMac, ETHERTYPE_IPV4, IPV4_HEADER_BYTES + UDP_HEADER_BYTES + length);
        Types::U8* ip = frame.data() + NetStack::ETHERNET_HEADER_BYTES;
        Types::U8* udp = ip + IPV4_HEADER_BYTES;

        WriteIpv4Header(ip, source, destination, PROTOCOL_UDP, UDP_HEADER_BYTES + length);
        Write16(udp, sourcePort);
        Write16(udp + 2, destinationPort);
        Write16(udp + 4, UDP_HEADER_BYTES + length);
        std::memcpy(udp + UDP_HEADER_BYTES, payload, length);

        Types::U32 sum = PseudoHeaderSum(source, destination, PROTOCOL_UDP, UDP_HEADER_BYTES + length);
        Types::U16 checksum = ChecksumFold(ChecksumAdd(sum, udp, UDP_HEADER_BYTES + length));

        if (checksum == 0) checksum = 0xFFFF;
        Write16(udp + 6, checksum);
        Deliver(std::move(frame));
    }

    void SendTcp(const TcpFlow& flow, Types::U32 sequence, Types::U8 flags, const Types::U8* payload, Types::U32 length)
    {
        const bool withMss = (flags & TCP_SYN) != 0;
        const Types::U32 headerBytes = TCP_HEADER_BYTES + (withMss ? 4 : 0);
        std::vector<Types::U8> frame = NewFrame(GuestMac(), ETHERTYPE_IPV4, IPV4_HEADER_BYTES + headerBytes + length);
        Types::U8* ip = frame.data() + NetStack::ETHERNET_HEADER_BYTES;
        Types::U8* tcp = ip + IPV4_HEADER_BYTES;

        WriteIpv4Header(ip, flow.remoteAddress, NetStack::GUEST_ADDRESS, PROTOCOL_TCP, headerBytes + length);
        Write16(tcp, flow.remotePort);
        Write16(tcp + 2, flow.guestPort);
        Write32(tcp + 4, sequence);
        Write32(tcp + 8, (flags & TCP_ACK) ? flow.guestNext : 0);
        tcp[12] = static_cast<Types::U8>((headerBytes / 4) << 4);
        tcp[13] = flags;
        Write16(tcp + 14, flow.advertisedWindow);

        if (withMss)
        {
            tcp[20] = TCP_OPTION_MSS;
            tcp[21] = 4;
            Write16(tcp + 22, SEGMENT_BYTES);
        }

        if (length) std::memcpy(tcp + headerBytes, payload, length);

        const Types::U32 sum = PseudoHeaderSum(flow.remoteAddress, NetStack::GUEST_ADDRESS, PROTOCOL_TCP, headerBytes + length);
        Write16(tcp + 16, ChecksumFold(ChecksumAdd(sum, tcp, headerBytes + length)));
        Deliver(std::move(frame));
    }

    void SendReset(Types::U32 remoteAddress, Types::U16 remotePort, Types::U16 guestPort, Types::U32 sequence, Types::U32 acknowledge,
                   bool withAck)
    {
        TcpFlow flow = {};
        flow.remoteAddress = remoteAddress;
        flow.remotePort = remotePort;
        flow.guestPort = guestPort;
        flow.guestNext = acknowledge;
        SendTcp(flow, sequence, static_cast<Types::U8>(TCP_RST | (withAck ? TCP_ACK : 0)), nullptr, 0);
    }

    Types::U32 ReceiveWindow(const TcpFlow& flow)
    {
        const Types::U32 used = static_cast<Types::U32>(flow.toHost.size());

        if (used >= TO_HOST_LIMIT) return 0;

        const Types::U32 room = TO_HOST_LIMIT - used;
        return room < WINDOW_LIMIT ? room : WINDOW_LIMIT;
    }

    void SendAck(TcpFlow& flow)
    {
        flow.advertisedWindow = ReceiveWindow(flow);
        SendTcp(flow, flow.sendUnacked + flow.sentBytes + (flow.finSent && !flow.finAcked ? 1u : 0u), TCP_ACK, nullptr, 0);
    }

    void PumpToGuest(TcpFlow& flow, TimePoint now)
    {
        if (flow.state != TcpState::Established) return;

        const Types::U32 clampedMss = flow.guestMss < MIN_SEGMENT_BYTES ? MIN_SEGMENT_BYTES : flow.guestMss;
        const Types::U32 mss = clampedMss < SEGMENT_BYTES ? clampedMss : SEGMENT_BYTES;
        const Types::U32 pending = static_cast<Types::U32>(flow.toGuest.size());
        bool sent = false;

        flow.advertisedWindow = ReceiveWindow(flow);

        while (flow.sentBytes < pending && flow.sentBytes < flow.guestWindow)
        {
            Types::U32 chunk = pending - flow.sentBytes;
            const Types::U32 room = flow.guestWindow - flow.sentBytes;

            if (chunk > mss) chunk = mss;
            if (chunk > room) chunk = room;
            if (chunk == 0) break;

            const bool last = flow.sentBytes + chunk == pending;
            SendTcp(flow, flow.sendUnacked + flow.sentBytes, static_cast<Types::U8>(TCP_ACK | (last ? TCP_PSH : 0)),
                    flow.toGuest.data() + flow.sentBytes, chunk);
            flow.sentBytes += chunk;
            sent = true;
        }

        if (flow.hostClosed && !flow.finSent && flow.sentBytes == pending)
        {
            SendTcp(flow, flow.sendUnacked + flow.sentBytes, TCP_FIN | TCP_ACK, nullptr, 0);
            flow.finSent = true;
            sent = true;
        }

        if (sent) flow.lastSend = now;
    }

    void Retransmit(TcpFlow& flow, TimePoint now)
    {
        if (flow.state == TcpState::SynReceived)
        {
            if (MillisecondsSince(flow.lastSend, now) < RETRANSMIT_MILLISECONDS) return;

            flow.advertisedWindow = ReceiveWindow(flow);
            SendTcp(flow, flow.initialSequence, TCP_SYN | TCP_ACK, nullptr, 0);
            flow.lastSend = now;
            return;
        }

        if (flow.state != TcpState::Established) return;

        const bool outstanding = flow.sentBytes > 0 || (flow.finSent && !flow.finAcked);

        if (!outstanding) return;
        if (MillisecondsSince(flow.lastSend, now) < RETRANSMIT_MILLISECONDS) return;

        flow.sentBytes = 0;
        if (!flow.finAcked) flow.finSent = false;
        if (flow.guestWindow == 0) flow.guestWindow = 1;
        PumpToGuest(flow, now);
    }

    TcpFlow* FindTcp(Types::U32 remoteAddress, Types::U16 remotePort, Types::U16 guestPort)
    {
        for (auto& flow : gRuntime->tcpFlows)
        {
            if (flow->dead) continue;
            if (flow->remoteAddress == remoteAddress && flow->remotePort == remotePort && flow->guestPort == guestPort) return flow.get();
        }

        return nullptr;
    }

    Types::U32 ParseMss(const Types::U8* tcp, Types::U32 headerBytes)
    {
        Types::U32 offset = TCP_HEADER_BYTES;

        while (offset < headerBytes)
        {
            const Types::U8 kind = tcp[offset];

            if (kind == TCP_OPTION_END) break;
            if (kind == TCP_OPTION_NOP)
            {
                ++offset;
                continue;
            }

            if (offset + 1 >= headerBytes) break;

            const Types::U8 length = tcp[offset + 1];

            if (length < 2 || offset + length > headerBytes) break;
            if (kind == TCP_OPTION_MSS && length == 4)
            {
                const Types::U32 mss = Read16(tcp + offset + 2);
                return mss < MIN_SEGMENT_BYTES ? MIN_SEGMENT_BYTES : mss;
            }

            offset += length;
        }

        return DEFAULT_SEGMENT_BYTES;
    }

    void OpenTcp(Types::U32 remoteAddress, Types::U16 remotePort, Types::U16 guestPort, Types::U32 sequence, Types::U32 window,
                 Types::U32 mss, TimePoint now)
    {
        size_t liveFlows = 0;

        for (const auto& existing : gRuntime->tcpFlows)
        {
            if (!existing->dead) ++liveFlows;
        }

        if (liveFlows >= MAX_TCP_FLOWS || gRuntime->tcpFlows.size() >= MAX_TCP_FLOWS * 2)
        {
            IncrementStat(gRuntime->stats.dropped);
            SendReset(remoteAddress, remotePort, guestPort, 0, sequence + 1, true);
            return;
        }

        const int socket = ::socket(AF_INET, SOCK_STREAM, 0);

        if (socket < 0)
        {
            SendReset(remoteAddress, remotePort, guestPort, 0, sequence + 1, true);
            return;
        }

        const int one = 1;
        setsockopt(socket, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
        setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        MakeNonBlocking(socket);

        const sockaddr_in target = HostAddress(HostTarget(remoteAddress, remotePort, PROTOCOL_TCP), remotePort);
        const int result = connect(socket, reinterpret_cast<const sockaddr*>(&target), sizeof(target));

        if (result != 0 && errno != EINPROGRESS)
        {
            close(socket);
            SendReset(remoteAddress, remotePort, guestPort, 0, sequence + 1, true);
            return;
        }

        auto flow = std::make_unique<TcpFlow>();
        flow->remoteAddress = remoteAddress;
        flow->remotePort = remotePort;
        flow->guestPort = guestPort;
        flow->socket = socket;
        flow->state = TcpState::Connecting;
        flow->initialSequence = static_cast<Types::U32>(Clock::now().time_since_epoch().count()) * 2654435761u;
        flow->guestNext = sequence + 1;
        flow->sendUnacked = flow->initialSequence + 1;
        flow->guestWindow = window;
        flow->guestMss = mss;
        flow->lastSend = now;
        flow->lastActivity = now;
        gRuntime->tcpFlows.push_back(std::move(flow));
        IncrementStat(gRuntime->stats.tcpFlows);
    }

    void AcceptAck(TcpFlow& flow, Types::U32 acknowledge)
    {
        const Types::U32 outstanding = flow.sentBytes + (flow.finSent && !flow.finAcked ? 1u : 0u);
        const Types::U32 acked = acknowledge - flow.sendUnacked;

        if (acked == 0 || acked > outstanding) return;

        Types::U32 dataAcked = acked;

        if (dataAcked > flow.sentBytes)
        {
            dataAcked = flow.sentBytes;
            flow.finAcked = true;
        }

        flow.toGuest.erase(flow.toGuest.begin(), flow.toGuest.begin() + dataAcked);
        flow.sentBytes -= dataAcked;
        flow.sendUnacked += acked;
        flow.lastSend = Clock::now();
    }

    void HandleTcp(const Types::U8* ip, Types::U32 ipLength, Types::U32 headerBytes, TimePoint now)
    {
        const Types::U8* tcp = ip + headerBytes;
        const Types::U32 segmentBytes = ipLength - headerBytes;

        if (segmentBytes < TCP_HEADER_BYTES) return;

        const Types::U32 tcpHeaderBytes = (tcp[12] >> 4) * 4u;

        if (tcpHeaderBytes < TCP_HEADER_BYTES || tcpHeaderBytes > segmentBytes) return;

        const Types::U32 remoteAddress = Read32(ip + 16);
        const Types::U16 guestPort = Read16(tcp);
        const Types::U16 remotePort = Read16(tcp + 2);
        const Types::U32 sequence = Read32(tcp + 4);
        const Types::U32 acknowledge = Read32(tcp + 8);
        const Types::U8 flags = tcp[13];
        const Types::U32 window = Read16(tcp + 14);
        const Types::U8* payload = tcp + tcpHeaderBytes;
        const Types::U32 payloadBytes = segmentBytes - tcpHeaderBytes;
        TcpFlow* flow = FindTcp(remoteAddress, remotePort, guestPort);

        if (flags & TCP_RST)
        {
            if (!flow) return;

            flow->dead = true;
            return;
        }

        if ((flags & TCP_SYN) && !(flags & TCP_ACK))
        {
            if (flow && flow->guestNext == sequence + 1) return;
            if (flow) flow->dead = true;

            OpenTcp(remoteAddress, remotePort, guestPort, sequence, window, ParseMss(tcp, tcpHeaderBytes), now);
            return;
        }

        if (!flow)
        {
            if (flags & TCP_ACK)
            {
                SendReset(remoteAddress, remotePort, guestPort, acknowledge, 0, false);
                return;
            }

            SendReset(remoteAddress, remotePort, guestPort, 0, sequence + payloadBytes + ((flags & TCP_FIN) ? 1 : 0), true);
            return;
        }

        flow->lastActivity = now;

        if (flow->state == TcpState::Connecting) return;

        if (flow->state == TcpState::SynReceived)
        {
            if (!(flags & TCP_ACK) || acknowledge != flow->initialSequence + 1) return;

            flow->state = TcpState::Established;
        }

        if (flags & TCP_ACK)
        {
            AcceptAck(*flow, acknowledge);
            flow->guestWindow = window;
        }

        bool needAck = false;

        if (payloadBytes || (flags & TCP_FIN))
        {
            if (sequence != flow->guestNext)
            {
                SendAck(*flow);
                return;
            }

            Types::U32 room = ReceiveWindow(*flow);
            Types::U32 accepted = payloadBytes < room ? payloadBytes : room;

            if (accepted)
            {
                flow->toHost.insert(flow->toHost.end(), payload, payload + accepted);
                flow->guestNext += accepted;
            }

            if ((flags & TCP_FIN) && accepted == payloadBytes && !flow->guestClosed)
            {
                flow->guestClosed = true;
                flow->guestNext += 1;
            }

            needAck = true;
        }

        PumpToGuest(*flow, now);

        if (needAck) SendAck(*flow);
    }

    UdpFlow* FindUdp(Types::U32 remoteAddress, Types::U16 remotePort, Types::U16 guestPort)
    {
        for (auto& flow : gRuntime->udpFlows)
        {
            if (flow->remoteAddress == remoteAddress && flow->remotePort == remotePort && flow->guestPort == guestPort) return flow.get();
        }

        return nullptr;
    }

    void WriteDhcpOption(Types::U8* options, Types::U32& offset, Types::U8 code, Types::U32 value, Types::U32 bytes)
    {
        options[offset] = code;
        options[offset + 1] = static_cast<Types::U8>(bytes);

        if (bytes == 1) options[offset + 2] = static_cast<Types::U8>(value);
        if (bytes == 2) Write16(options + offset + 2, value);
        if (bytes == 4) Write32(options + offset + 2, value);

        offset += 2 + bytes;
    }

    void HandleDhcp(const Types::U8* request, Types::U32 length)
    {
        if (length < DHCP_OPTIONS_OFFSET) return;
        if (request[0] != 1) return;
        if (Read32(request + DHCP_MAGIC_OFFSET) != DHCP_MAGIC) return;

        Types::U8 type = 0;
        Types::U32 requested = 0;
        Types::U32 offset = DHCP_OPTIONS_OFFSET;

        while (offset < length)
        {
            const Types::U8 code = request[offset];

            if (code == DHCP_OPTION_END) break;
            if (code == DHCP_OPTION_PAD)
            {
                ++offset;
                continue;
            }

            if (offset + 1 >= length) break;

            const Types::U8 optionBytes = request[offset + 1];

            if (offset + 2 + optionBytes > length) break;
            if (code == DHCP_OPTION_TYPE && optionBytes == 1) type = request[offset + 2];
            if (code == DHCP_OPTION_REQUESTED && optionBytes == 4) requested = Read32(request + offset + 2);

            offset += 2 + optionBytes;
        }

        Types::U8 replyType = 0;

        if (type == DHCP_DISCOVER) replyType = DHCP_OFFER;
        if (type == DHCP_REQUEST) replyType = (requested == 0 || requested == NetStack::GUEST_ADDRESS) ? DHCP_ACK : DHCP_NAK;
        if (type == DHCP_INFORM) replyType = DHCP_ACK;
        if (replyType == 0) return;

        Types::U8 reply[DHCP_REPLY_BYTES] = {};

        reply[0] = 2;
        reply[1] = request[1];
        reply[2] = request[2];
        std::memcpy(reply + 4, request + 4, 4);
        std::memcpy(reply + 10, request + 10, 2);
        std::memcpy(reply + 12, request + 12, 4);

        if (replyType != DHCP_NAK && type != DHCP_INFORM) Write32(reply + 16, NetStack::GUEST_ADDRESS);
        if (replyType != DHCP_NAK) Write32(reply + 20, NetStack::GATEWAY_ADDRESS);

        std::memcpy(reply + 28, request + 28, 16);
        Write32(reply + DHCP_MAGIC_OFFSET, DHCP_MAGIC);

        Types::U32 option = DHCP_OPTIONS_OFFSET;

        WriteDhcpOption(reply, option, DHCP_OPTION_TYPE, replyType, 1);
        WriteDhcpOption(reply, option, DHCP_OPTION_SERVER, NetStack::GATEWAY_ADDRESS, 4);

        if (replyType != DHCP_NAK)
        {
            if (type != DHCP_INFORM)
            {
                WriteDhcpOption(reply, option, DHCP_OPTION_LEASE, NetStack::LEASE_SECONDS, 4);
                WriteDhcpOption(reply, option, DHCP_OPTION_RENEWAL, NetStack::LEASE_SECONDS / 2, 4);
                WriteDhcpOption(reply, option, DHCP_OPTION_REBINDING, NetStack::LEASE_SECONDS / 8 * 7, 4);
            }

            WriteDhcpOption(reply, option, DHCP_OPTION_MASK, NetStack::NETMASK, 4);
            WriteDhcpOption(reply, option, DHCP_OPTION_ROUTER, NetStack::GATEWAY_ADDRESS, 4);
            WriteDhcpOption(reply, option, DHCP_OPTION_DNS, NetStack::DNS_ADDRESS, 4);
            WriteDhcpOption(reply, option, DHCP_OPTION_BROADCAST, NetStack::GUEST_ADDRESS | ~NetStack::NETMASK, 4);
            WriteDhcpOption(reply, option, DHCP_OPTION_MTU, NetStack::MTU, 2);
        }

        reply[option] = DHCP_OPTION_END;
        IncrementStat(gRuntime->stats.dhcpReplies);
        LOG_INFO(Log::Category::Device, "net: dhcp %u -> %u", static_cast<unsigned>(type), static_cast<unsigned>(replyType));
        SendUdp(NetStack::GATEWAY_ADDRESS, DHCP_SERVER_PORT, BROADCAST_ADDRESS, DHCP_CLIENT_PORT, reply, DHCP_REPLY_BYTES, BROADCAST_MAC);
    }

    void HandleUdp(const Types::U8* ip, Types::U32 ipLength, Types::U32 headerBytes, TimePoint now)
    {
        const Types::U8* udp = ip + headerBytes;
        const Types::U32 segmentBytes = ipLength - headerBytes;

        if (segmentBytes < UDP_HEADER_BYTES) return;

        const Types::U32 udpBytes = Read16(udp + 4);

        if (udpBytes < UDP_HEADER_BYTES || udpBytes > segmentBytes) return;

        const Types::U32 remoteAddress = Read32(ip + 16);
        const Types::U16 guestPort = Read16(udp);
        const Types::U16 remotePort = Read16(udp + 2);
        const Types::U8* payload = udp + UDP_HEADER_BYTES;
        const Types::U32 payloadBytes = udpBytes - UDP_HEADER_BYTES;

        if (remotePort == DHCP_SERVER_PORT && guestPort == DHCP_CLIENT_PORT)
        {
            HandleDhcp(payload, payloadBytes);
            return;
        }

        if (remoteAddress == BROADCAST_ADDRESS || (remoteAddress >> 28) == 0xE) return;
        if ((remoteAddress | NetStack::NETMASK) == BROADCAST_ADDRESS && (remoteAddress & NetStack::NETMASK) ==
            (NetStack::GUEST_ADDRESS & NetStack::NETMASK)) return;

        UdpFlow* flow = FindUdp(remoteAddress, remotePort, guestPort);

        if (!flow)
        {
            if (gRuntime->udpFlows.size() >= MAX_UDP_FLOWS)
            {
                IncrementStat(gRuntime->stats.dropped);
                return;
            }

            const int socket = ::socket(AF_INET, SOCK_DGRAM, 0);

            if (socket < 0) return;

            MakeNonBlocking(socket);

            const sockaddr_in target = HostAddress(HostTarget(remoteAddress, remotePort, PROTOCOL_UDP), remotePort);

            if (connect(socket, reinterpret_cast<const sockaddr*>(&target), sizeof(target)) != 0)
            {
                close(socket);
                return;
            }

            auto created = std::make_unique<UdpFlow>();
            created->remoteAddress = remoteAddress;
            created->remotePort = remotePort;
            created->guestPort = guestPort;
            created->socket = socket;
            flow = created.get();
            gRuntime->udpFlows.push_back(std::move(created));
            IncrementStat(gRuntime->stats.udpFlows);
        }

        flow->lastActivity = now;

        if (send(flow->socket, payload, payloadBytes, 0) < 0) IncrementStat(gRuntime->stats.dropped);
    }

    void HandleIcmp(const Types::U8* ip, Types::U32 ipLength, Types::U32 headerBytes, TimePoint now)
    {
        const Types::U8* icmp = ip + headerBytes;
        const Types::U32 icmpBytes = ipLength - headerBytes;

        if (icmpBytes < ICMP_HEADER_BYTES) return;
        if (icmp[0] != ICMP_ECHO_REQUEST) return;

        const Types::U32 remoteAddress = Read32(ip + 16);
        const Types::U16 identifier = Read16(icmp + 4);

        PingFlow* flow = nullptr;

        for (auto& candidate : gRuntime->pingFlows)
        {
            if (candidate->remoteAddress == remoteAddress && candidate->identifier == identifier) flow = candidate.get();
        }

        if (!flow)
        {
            if (gRuntime->pingFlows.size() >= MAX_PING_FLOWS)
            {
                IncrementStat(gRuntime->stats.dropped);
                return;
            }

            const int socket = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);

            if (socket < 0) return;

            MakeNonBlocking(socket);

            auto created = std::make_unique<PingFlow>();
            created->remoteAddress = remoteAddress;
            created->identifier = identifier;
            created->socket = socket;
            flow = created.get();
            gRuntime->pingFlows.push_back(std::move(created));
        }

        flow->lastActivity = now;

        const sockaddr_in target = HostAddress(HostTarget(remoteAddress, 0, PROTOCOL_ICMP), 0);

        if (sendto(flow->socket, icmp, icmpBytes, 0, reinterpret_cast<const sockaddr*>(&target), sizeof(target)) < 0)
        {
            IncrementStat(gRuntime->stats.dropped);
        }
    }

    void HandleArp(const Types::U8* arp, Types::U32 length)
    {
        if (length < ARP_BYTES) return;
        if (Read16(arp) != 1 || Read16(arp + 2) != ETHERTYPE_IPV4 || arp[4] != 6 || arp[5] != 4) return;
        if (Read16(arp + 6) != 1) return;

        const Types::U32 sender = Read32(arp + 14);
        const Types::U32 target = Read32(arp + 24);

        if (target == NetStack::GUEST_ADDRESS || target == sender) return;
        if ((target & NetStack::NETMASK) != (NetStack::GUEST_ADDRESS & NetStack::NETMASK)) return;

        std::vector<Types::U8> frame = NewFrame(arp + 8, ETHERTYPE_ARP, ARP_BYTES);
        Types::U8* reply = frame.data() + NetStack::ETHERNET_HEADER_BYTES;

        Write16(reply, 1);
        Write16(reply + 2, ETHERTYPE_IPV4);
        reply[4] = 6;
        reply[5] = 4;
        Write16(reply + 6, 2);
        std::memcpy(reply + 8, NetStack::GATEWAY_MAC, NetStack::MAC_BYTES);
        Write32(reply + 14, target);
        std::memcpy(reply + 18, arp + 8, NetStack::MAC_BYTES);
        Write32(reply + 24, sender);
        Deliver(std::move(frame));
    }

    void HandleFrame(const std::vector<Types::U8>& frame, TimePoint now)
    {
        if (frame.size() < NetStack::ETHERNET_HEADER_BYTES) return;

        Runtime& runtime = *gRuntime;
        const Types::U8* bytes = frame.data();
        const Types::U16 etherType = Read16(bytes + 12);
        const Types::U8* payload = bytes + NetStack::ETHERNET_HEADER_BYTES;
        const Types::U32 payloadBytes = static_cast<Types::U32>(frame.size()) - NetStack::ETHERNET_HEADER_BYTES;

        if ((bytes[6] & 1) == 0)
        {
            std::memcpy(runtime.guestMac, bytes + 6, NetStack::MAC_BYTES);
            runtime.guestMacKnown = true;
        }

        if (etherType == ETHERTYPE_ARP)
        {
            HandleArp(payload, payloadBytes);
            return;
        }

        if (etherType != ETHERTYPE_IPV4) return;
        if (payloadBytes < IPV4_HEADER_BYTES || (payload[0] >> 4) != 4) return;

        const Types::U32 headerBytes = (payload[0] & 0xF) * 4u;
        const Types::U32 totalBytes = Read16(payload + 2);

        if (headerBytes < IPV4_HEADER_BYTES || totalBytes < headerBytes || totalBytes > payloadBytes) return;
        if ((Read16(payload + 6) & 0x3FFF) != 0) return;

        const Types::U8 protocol = payload[9];

        if (protocol == PROTOCOL_TCP) HandleTcp(payload, totalBytes, headerBytes, now);
        if (protocol == PROTOCOL_UDP) HandleUdp(payload, totalBytes, headerBytes, now);
        if (protocol == PROTOCOL_ICMP) HandleIcmp(payload, totalBytes, headerBytes, now);
    }

    void ServiceTcpSocket(TcpFlow& flow, short events, TimePoint now)
    {
        if (flow.state == TcpState::Connecting)
        {
            if (!(events & (POLLOUT | POLLERR | POLLHUP))) return;

            int error = 0;
            socklen_t errorBytes = sizeof(error);

            getsockopt(flow.socket, SOL_SOCKET, SO_ERROR, &error, &errorBytes);

            if (error != 0)
            {
                SendReset(flow.remoteAddress, flow.remotePort, flow.guestPort, 0, flow.guestNext, true);
                flow.dead = true;
                return;
            }

            flow.state = TcpState::SynReceived;
            flow.advertisedWindow = ReceiveWindow(flow);
            SendTcp(flow, flow.initialSequence, TCP_SYN | TCP_ACK, nullptr, 0);
            flow.lastSend = now;
            return;
        }

        if ((events & POLLOUT) && !flow.toHost.empty())
        {
            const ssize_t written = send(flow.socket, flow.toHost.data(), flow.toHost.size(), SEND_FLAGS);

            if (written < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            {
                SendReset(flow.remoteAddress, flow.remotePort, flow.guestPort, flow.sendUnacked + flow.sentBytes, flow.guestNext, true);
                flow.dead = true;
                return;
            }

            if (written > 0)
            {
                const bool wasTight = flow.advertisedWindow < WINDOW_LIMIT / 2;

                flow.toHost.erase(flow.toHost.begin(), flow.toHost.begin() + written);
                flow.lastActivity = now;

                if (wasTight) SendAck(flow);
            }
        }

        if (flow.guestClosed && flow.toHost.empty() && !flow.hostShutdown)
        {
            shutdown(flow.socket, SHUT_WR);
            flow.hostShutdown = true;
        }

        if ((events & (POLLIN | POLLHUP | POLLERR)) && !flow.hostClosed && flow.state == TcpState::Established)
        {
            Types::U8 buffer[READ_CHUNK_BYTES];
            const Types::U32 buffered = static_cast<Types::U32>(flow.toGuest.size());
            Types::U32 room = buffered < TO_GUEST_LIMIT ? TO_GUEST_LIMIT - buffered : 0;

            if (room > sizeof(buffer)) room = sizeof(buffer);

            const ssize_t received = room ? recv(flow.socket, buffer, room, 0) : -1;

            if (received > 0)
            {
                flow.toGuest.insert(flow.toGuest.end(), buffer, buffer + received);
                flow.lastActivity = now;
            }

            if (received == 0) flow.hostClosed = true;

            if (received < 0 && room && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            {
                SendReset(flow.remoteAddress, flow.remotePort, flow.guestPort, flow.sendUnacked + flow.sentBytes, flow.guestNext, true);
                flow.dead = true;
                return;
            }

            PumpToGuest(flow, now);
        }
    }

    void ServiceUdpSocket(UdpFlow& flow, TimePoint now)
    {
        Types::U8 buffer[UDP_DATAGRAM_LIMIT];

        for (Types::U32 packet = 0; packet < MAX_SOCKET_BURST; ++packet)
        {
            const ssize_t received = recv(flow.socket, buffer, sizeof(buffer), 0);

            if (received < 0) return;

            flow.lastActivity = now;
            SendUdp(flow.remoteAddress, flow.remotePort, NetStack::GUEST_ADDRESS, flow.guestPort, buffer, static_cast<Types::U32>(received),
                    GuestMac());
        }
    }

    void ServicePingSocket(PingFlow& flow, TimePoint now)
    {
        Types::U8 buffer[UDP_DATAGRAM_LIMIT];

        for (Types::U32 packet = 0; packet < MAX_SOCKET_BURST; ++packet)
        {
            const ssize_t received = recv(flow.socket, buffer, sizeof(buffer), 0);

            if (received <= 0) return;

            Types::U32 offset = 0;
            const Types::U32 total = static_cast<Types::U32>(received);

            if (total >= IPV4_HEADER_BYTES && (buffer[0] >> 4) == 4)
            {
                const Types::U32 ihl = (buffer[0] & 0xF) * 4u;
                if (ihl >= IPV4_HEADER_BYTES) offset = ihl;
            }
            if (offset + ICMP_HEADER_BYTES > total) continue;

            Types::U8* icmp = buffer + offset;
            const Types::U32 icmpBytes = total - offset;

            if (icmpBytes > NetStack::MTU - IPV4_HEADER_BYTES) continue;
            if (icmp[0] != ICMP_ECHO_REPLY) continue;

            flow.lastActivity = now;
            Write16(icmp + 4, flow.identifier);
            Write16(icmp + 2, 0);
            Write16(icmp + 2, ChecksumFold(ChecksumAdd(0, icmp, icmpBytes)));

            std::vector<Types::U8> frame = NewFrame(GuestMac(), ETHERTYPE_IPV4, IPV4_HEADER_BYTES + icmpBytes);
            Types::U8* ip = frame.data() + NetStack::ETHERNET_HEADER_BYTES;

            WriteIpv4Header(ip, flow.remoteAddress, NetStack::GUEST_ADDRESS, PROTOCOL_ICMP, icmpBytes);
            std::memcpy(ip + IPV4_HEADER_BYTES, icmp, icmpBytes);
            Deliver(std::move(frame));
        }
    }

    void Reap(TimePoint now)
    {
        Runtime& runtime = *gRuntime;

        for (auto& flow : runtime.tcpFlows)
        {
            if (flow->dead) continue;

            const bool finished = flow->guestClosed && flow->finAcked && flow->toHost.empty();
            const int idle = SecondsSince(flow->lastActivity, now);

            if (finished || idle > TCP_IDLE_SECONDS) flow->dead = true;
            if ((flow->guestClosed || flow->hostClosed) && idle > TCP_CLOSING_SECONDS) flow->dead = true;
        }

        for (size_t index = 0; index < runtime.tcpFlows.size();)
        {
            if (!runtime.tcpFlows[index]->dead)
            {
                ++index;
                continue;
            }

            CloseSocket(runtime.tcpFlows[index]->socket);
            runtime.tcpFlows.erase(runtime.tcpFlows.begin() + index);
        }

        for (size_t index = 0; index < runtime.udpFlows.size();)
        {
            UdpFlow& flow = *runtime.udpFlows[index];
            const int limit = flow.remotePort == DNS_PORT ? PING_IDLE_SECONDS : UDP_IDLE_SECONDS;

            if (SecondsSince(flow.lastActivity, now) <= limit)
            {
                ++index;
                continue;
            }

            CloseSocket(flow.socket);
            runtime.udpFlows.erase(runtime.udpFlows.begin() + index);
        }

        for (size_t index = 0; index < runtime.pingFlows.size();)
        {
            PingFlow& flow = *runtime.pingFlows[index];

            if (SecondsSince(flow.lastActivity, now) <= PING_IDLE_SECONDS)
            {
                ++index;
                continue;
            }

            CloseSocket(flow.socket);
            runtime.pingFlows.erase(runtime.pingFlows.begin() + index);
        }
    }

    void Worker(std::shared_ptr<Runtime> runtimeOwner)
    {
        Runtime& runtime = *runtimeOwner;
        std::vector<pollfd> descriptors;
        std::vector<Types::U32> owners;

        while (gRunning.load(std::memory_order_acquire))
        {
            descriptors.clear();
            owners.clear();
            descriptors.push_back({ runtime.wakeRead, POLLIN, 0 });
            owners.push_back(0);

            for (Types::U32 index = 0; index < runtime.tcpFlows.size(); ++index)
            {
                const TcpFlow& flow = *runtime.tcpFlows[index];
                short events = 0;

                if (flow.state == TcpState::Connecting || !flow.toHost.empty()) events |= POLLOUT;
                if (flow.state == TcpState::Established && !flow.hostClosed && flow.toGuest.size() < TO_GUEST_LIMIT) events |= POLLIN;

                descriptors.push_back({ flow.socket, events, 0 });
                owners.push_back(1u << 30 | index);
            }

            for (Types::U32 index = 0; index < runtime.udpFlows.size(); ++index)
            {
                descriptors.push_back({ runtime.udpFlows[index]->socket, POLLIN, 0 });
                owners.push_back(2u << 30 | index);
            }

            for (Types::U32 index = 0; index < runtime.pingFlows.size(); ++index)
            {
                descriptors.push_back({ runtime.pingFlows[index]->socket, POLLIN, 0 });
                owners.push_back(3u << 30 | index);
            }

            const int ready = poll(descriptors.data(), static_cast<nfds_t>(descriptors.size()), POLL_MILLISECONDS);
            const TimePoint now = Clock::now();

            if (ready > 0 && (descriptors[0].revents & POLLIN))
            {
                Types::U8 drain[256];

                while (read(runtime.wakeRead, drain, sizeof(drain)) > 0)
                {
                }
            }

            std::deque<std::vector<Types::U8>> inbound;

            {
                std::lock_guard<std::mutex> lock(runtime.queueMutex);
                inbound.swap(runtime.fromGuest);
            }

            if (ready > 0)
            {
                for (Types::U32 index = 1; index < descriptors.size(); ++index)
                {
                    const short events = descriptors[index].revents;

                    if (!events) continue;

                    const Types::U32 kind = owners[index] >> 30;
                    const Types::U32 slot = owners[index] & ((1u << 30) - 1);

                    if (kind == 1 && slot < runtime.tcpFlows.size() && !runtime.tcpFlows[slot]->dead) ServiceTcpSocket(*runtime.tcpFlows[slot], events, now);
                    if (kind == 2 && slot < runtime.udpFlows.size()) ServiceUdpSocket(*runtime.udpFlows[slot], now);
                    if (kind == 3 && slot < runtime.pingFlows.size()) ServicePingSocket(*runtime.pingFlows[slot], now);
                }
            }

            for (const auto& frame : inbound) HandleFrame(frame, now);

            for (auto& flow : runtime.tcpFlows)
            {
                if (!flow->dead) Retransmit(*flow, now);
            }

            Reap(now);
        }
    }
}

bool NetStack::Start(FrameNotify notify, void* context)
{
    std::lock_guard<std::mutex> lifecycleLock(gLifecycleMutex);

    if (gRunning.load(std::memory_order_acquire)) return true;

    int pipes[2];

    if (pipe(pipes) != 0) return false;

    if (!MakeNonBlocking(pipes[0]) || !MakeNonBlocking(pipes[1]))
    {
        close(pipes[0]);
        close(pipes[1]);
        return false;
    }

    auto runtime = std::make_shared<Runtime>();
    runtime->wakeRead = pipes[0];
    runtime->wakeWrite = pipes[1];
    runtime->notify = notify;
    runtime->notifyContext = context;
    runtime->dnsAddress = ReadResolver();
    runtime->ipIdentifier = 1;

    {
        std::lock_guard<std::mutex> lock(gRuntimeMutex);
        gActiveRuntime = runtime;
    }

    gRuntime = runtime.get();
    gRunning.store(true, std::memory_order_release);
    gWorker = new std::thread(Worker, runtime);

    LOG_INFO(Log::Category::Device, "net: user networking up, guest 10.0.2.15 gateway 10.0.2.2 dns %u.%u.%u.%u",
             runtime->dnsAddress >> 24, (runtime->dnsAddress >> 16) & 0xFF, (runtime->dnsAddress >> 8) & 0xFF,
             runtime->dnsAddress & 0xFF);
    return true;
}

void NetStack::Stop()
{
    std::lock_guard<std::mutex> lifecycleLock(gLifecycleMutex);

    if (!gRunning.exchange(false, std::memory_order_acq_rel)) return;

    std::shared_ptr<Runtime> runtime;

    {
        std::lock_guard<std::mutex> lock(gRuntimeMutex);
        runtime = std::move(gActiveRuntime);
    }

    if (runtime) WakeRuntime(*runtime);

    if (gWorker)
    {
        gWorker->join();
        delete gWorker;
        gWorker = nullptr;
    }

    gRuntime = nullptr;

    if (runtime)
    {
        for (auto& flow : runtime->tcpFlows) CloseSocket(flow->socket);
        runtime->tcpFlows.clear();
        for (auto& flow : runtime->udpFlows) CloseSocket(flow->socket);
        runtime->udpFlows.clear();
        for (auto& flow : runtime->pingFlows) CloseSocket(flow->socket);
        runtime->pingFlows.clear();
    }
}

bool NetStack::Running()
{
    return gRunning.load(std::memory_order_acquire);
}

void NetStack::SendFromGuest(const Types::U8* frame, Types::U32 length)
{
    if (!frame || length < ETHERNET_HEADER_BYTES || length > MAX_FRAME_BYTES + 4) return;

    const std::shared_ptr<Runtime> runtime = AcquireRuntime();

    if (!runtime || !Running()) return;

    {
        std::lock_guard<std::mutex> lock(runtime->queueMutex);

        if (runtime->fromGuest.size() >= MAX_QUEUED_FRAMES)
        {
            ++runtime->stats.dropped;
            return;
        }

        runtime->stats.bytesFromGuest += length;
        ++runtime->stats.framesFromGuest;
        runtime->fromGuest.emplace_back(frame, frame + length);
    }

    WakeRuntime(*runtime);
}

Types::U32 NetStack::ReceiveForGuest(Types::U8* frame, Types::U32 capacity)
{
    if (!frame || capacity == 0) return 0;

    const std::shared_ptr<Runtime> runtime = AcquireRuntime();

    if (!runtime || !Running()) return 0;

    std::lock_guard<std::mutex> lock(runtime->queueMutex);

    if (runtime->toGuest.empty()) return 0;

    std::vector<Types::U8>& next = runtime->toGuest.front();
    const Types::U32 length = static_cast<Types::U32>(next.size());

    if (length > capacity)
    {
        runtime->toGuest.pop_front();
        return 0;
    }

    std::memcpy(frame, next.data(), length);
    runtime->toGuest.pop_front();
    return length;
}

bool NetStack::Pending()
{
    const std::shared_ptr<Runtime> runtime = AcquireRuntime();

    if (!runtime || !Running()) return false;

    std::lock_guard<std::mutex> lock(runtime->queueMutex);
    return !runtime->toGuest.empty();
}

NetStack::Stats NetStack::Snapshot()
{
    const std::shared_ptr<Runtime> runtime = AcquireRuntime();

    if (!runtime) return {};

    std::lock_guard<std::mutex> lock(runtime->queueMutex);
    return runtime->stats;
}
