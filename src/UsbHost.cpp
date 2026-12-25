#include "UsbHost.hpp"

#include "Clock.hpp"
#include "Log.hpp"
#include "Machine.hpp"
#include "Max77705.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

struct UsbHostState
{
    Types::U32 cable;
    Types::U32 stage;
    Types::U32 controlState;
    Types::U32 retries;
    Types::U8 setup[8];
    Types::U8 controlBuffer[UsbHost::CONTROL_BUFFER_BYTES];
    Types::U32 controlLength;
    Types::U32 controlExpected;
    Types::U32 configurationValue;
    Types::U32 configurationLength;
    Types::U32 adbIn;
    Types::U32 adbOut;
    Types::U32 adbInterface;
    Types::U64 controlStarted;
};

struct BridgeState
{
    int listener;
    int connection;
    int pending;
    Types::U32 port;
    Types::U32 announced;
    Types::U8 toDevice[UsbHost::TCP_BUFFER_BYTES];
    Types::U32 toDeviceCount;
    Types::U8 fromDevice[UsbHost::TCP_BUFFER_BYTES];
    Types::U32 fromDeviceCount;
    Types::U32 transferLeft;
    Types::U32 payloadNext;
    Types::U32 zeroLengthPending;
    Types::U32 inTransfer;
    Types::U64 bytesToDevice;
    Types::U64 bytesFromDevice;
};

static constexpr int INVALID_SOCKET = -1;
static constexpr int LISTEN_BACKLOG = 4;
static int retainedListener = INVALID_SOCKET;
static Types::U32 retainedPort = 0;
static constexpr int CABLE_NO_REQUEST = 0;
static constexpr int CABLE_ATTACH = 1;
static constexpr int CABLE_DETACH = 2;
#ifdef MSG_NOSIGNAL
static constexpr int SEND_FLAGS = MSG_NOSIGNAL;
#else
static constexpr int SEND_FLAGS = 0;
#endif

static std::atomic<int> cableRequest{ CABLE_NO_REQUEST };

static UsbHostState state;
static BridgeState bridge;
static UsbHost::Config activeConfig;
static bool initialised = false;

static UsbHost::Stage CurrentStageOf()
{
    return static_cast<UsbHost::Stage>(state.stage);
}

static void SetStage(UsbHost::Stage stage)
{
    state.stage = static_cast<Types::U32>(stage);
    state.controlState = static_cast<Types::U32>(UsbHost::ControlState::Idle);
    state.retries = 0;
}

static void CloseSocket(int& handle)
{
    if (handle == INVALID_SOCKET) return;

    ::close(handle);
    handle = INVALID_SOCKET;
}

static void ResetBridge()
{
    CloseSocket(bridge.connection);
    CloseSocket(bridge.pending);
    bridge.toDeviceCount = 0;
    bridge.fromDeviceCount = 0;
    bridge.transferLeft = 0;
    bridge.payloadNext = 0;
    bridge.zeroLengthPending = 0;
    bridge.inTransfer = 0;
}

static void ResetEnumeration()
{
    SetStage(UsbHost::Stage::Detached);
    state.controlLength = 0;
    state.controlExpected = 0;
    state.configurationValue = 0;
    state.configurationLength = 0;
    state.adbIn = 0;
    state.adbOut = 0;
    state.adbInterface = 0;
    ResetBridge();
}

static int OpenListener(Types::U32 port)
{
    const int handle = ::socket(AF_INET, SOCK_STREAM, 0);

    if (handle < 0) return INVALID_SOCKET;

    int reuse = 1;
    ::setsockopt(handle, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    sockaddr_in address;
    std::memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(static_cast<Types::U16>(port));

    int local = handle;

    if (::bind(handle, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 || ::listen(handle, LISTEN_BACKLOG) != 0)
    {
        CloseSocket(local);
        return INVALID_SOCKET;
    }

    const int flags = ::fcntl(handle, F_GETFL, 0);
    if (flags >= 0) ::fcntl(handle, F_SETFL, flags | O_NONBLOCK);

    return handle;
}

static bool EmulatorPort(Types::U32 port)
{
    return port >= UsbHost::DEFAULT_ADB_PORT && port <= UsbHost::LAST_EMULATOR_ADB_PORT && (port & 1u) == 1u;
}

static void OpenBridgeListener(Types::U32 requested)
{
    bridge.listener = OpenListener(requested);

    if (bridge.listener != INVALID_SOCKET)
    {
        bridge.port = requested;
        return;
    }

    if (EmulatorPort(requested))
    {
        for (Types::U32 port = requested + 2; port <= UsbHost::LAST_EMULATOR_ADB_PORT; port += 2)
        {
            bridge.listener = OpenListener(port);

            if (bridge.listener == INVALID_SOCKET) continue;

            bridge.port = port;
            LOG_INFO(Log::Category::Device, "usbhost: tcp %u is taken, the adb bridge uses tcp %u", requested, port);
            return;
        }
    }

    LOG_WARN(Log::Category::Device, "usbhost: cannot listen on tcp %u", requested);
}

static void AnnounceToServer()
{
    const int handle = ::socket(AF_INET, SOCK_STREAM, 0);

    if (handle < 0) return;

    int local = handle;
#ifdef SO_NOSIGPIPE
    const int enabled = 1;
    ::setsockopt(handle, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
#endif

    sockaddr_in address;
    std::memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(static_cast<Types::U16>(activeConfig.serverPort));

    if (::connect(handle, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
    {
        CloseSocket(local);
        return;
    }

    char request[64];
    char message[80];
    const int requestLength = std::snprintf(request, sizeof(request), "%s%u", UsbHost::EMULATOR_REGISTRATION, bridge.port);

    if (requestLength > 0 && static_cast<size_t>(requestLength) < sizeof(request))
    {
        const int messageLength = std::snprintf(message, sizeof(message), "%04x%s", requestLength, request);

        if (messageLength > 0 && static_cast<size_t>(messageLength) < sizeof(message) &&
            ::send(handle, message, static_cast<size_t>(messageLength), SEND_FLAGS) == messageLength)
        {
            LOG_INFO(Log::Category::Device, "usbhost: announced tcp %u to the adb server as emulator-%u", bridge.port,
                     bridge.port - 1);
        }
    }

    CloseSocket(local);
}

static void ServiceAnnounce()
{
    if (!activeConfig.announceToServer || bridge.listener == INVALID_SOCKET || !EmulatorPort(bridge.port)) return;

    if (!UsbHost::AdbReady())
    {
        bridge.announced = 0;
        return;
    }

    if (bridge.connection != INVALID_SOCKET || bridge.announced != 0) return;

    bridge.announced = 1;
    AnnounceToServer();
}

static void BuildSetup(Types::U8 requestType, Types::U8 request, Types::U16 value, Types::U16 index, Types::U16 length)
{
    state.setup[0] = requestType;
    state.setup[1] = request;
    state.setup[2] = static_cast<Types::U8>(value & 0xFFu);
    state.setup[3] = static_cast<Types::U8>(value >> 8);
    state.setup[4] = static_cast<Types::U8>(index & 0xFFu);
    state.setup[5] = static_cast<Types::U8>(index >> 8);
    state.setup[6] = static_cast<Types::U8>(length & 0xFFu);
    state.setup[7] = static_cast<Types::U8>(length >> 8);
    state.controlExpected = length;
    state.controlLength = 0;
    state.controlState = static_cast<Types::U32>(UsbHost::ControlState::Setup);
    state.controlStarted = Clock::HostNanos();
}

static bool ControlIn()
{
    return (state.setup[0] & 0x80u) != 0;
}

static void StepControl()
{
    for (Types::U32 step = 0; step < UsbHost::CONTROL_STEPS_PER_POLL; ++step)
    {
        const UsbHost::ControlState control = static_cast<UsbHost::ControlState>(state.controlState);

        if (control == UsbHost::ControlState::Setup)
        {
            const Dwc3::Packet result = Dwc3::Setup(state.setup);

            if (result != Dwc3::Packet::Ok) return;

            state.controlState = static_cast<Types::U32>(state.controlExpected != 0 ? UsbHost::ControlState::Data : UsbHost::ControlState::Status);
            continue;
        }

        if (control == UsbHost::ControlState::Data)
        {
            if (ControlIn())
            {
                Types::U8 packet[Dwc3::CONTROL_MAX_PACKET];
                Types::U32 length = 0;
                const Dwc3::Packet result = Dwc3::InPacket(1, packet, sizeof(packet), length);

                if (result == Dwc3::Packet::Stalled)
                {
                    state.controlState = static_cast<Types::U32>(UsbHost::ControlState::Stalled);
                    return;
                }

                if (result != Dwc3::Packet::Ok) return;

                const Types::U32 room = state.controlLength < UsbHost::CONTROL_BUFFER_BYTES ? UsbHost::CONTROL_BUFFER_BYTES - state.controlLength : 0;
                const Types::U32 copy = length < room ? length : room;

                if (copy != 0) std::memcpy(state.controlBuffer + state.controlLength, packet, copy);
                state.controlLength += copy;

                if (length < Dwc3::CONTROL_MAX_PACKET || state.controlLength >= state.controlExpected)
                {
                    state.controlState = static_cast<Types::U32>(UsbHost::ControlState::Status);
                }

                continue;
            }

            if (state.controlLength >= state.controlExpected || state.controlLength >= UsbHost::CONTROL_BUFFER_BYTES)
            {
                state.controlState = static_cast<Types::U32>(UsbHost::ControlState::Status);
                continue;
            }

            Types::U32 left = state.controlExpected - state.controlLength;
            const Types::U32 bufferLeft = UsbHost::CONTROL_BUFFER_BYTES - state.controlLength;
            if (left > bufferLeft) left = bufferLeft;
            const Types::U32 count = left < Dwc3::CONTROL_MAX_PACKET ? left : Dwc3::CONTROL_MAX_PACKET;
            const Dwc3::Packet result = Dwc3::OutPacket(0, state.controlBuffer + state.controlLength, count);

            if (result == Dwc3::Packet::Stalled)
            {
                state.controlState = static_cast<Types::U32>(UsbHost::ControlState::Stalled);
                return;
            }

            if (result != Dwc3::Packet::Ok) return;

            state.controlLength += count;

            if (state.controlLength >= state.controlExpected) state.controlState = static_cast<Types::U32>(UsbHost::ControlState::Status);

            continue;
        }

        if (control == UsbHost::ControlState::Status)
        {
            Dwc3::Packet result = Dwc3::Packet::NotReady;

            if (ControlIn() && state.controlExpected != 0)
            {
                result = Dwc3::OutPacket(0, nullptr, 0);
            }
            else
            {
                Types::U8 packet[Dwc3::CONTROL_MAX_PACKET];
                Types::U32 length = 0;

                result = Dwc3::InPacket(1, packet, sizeof(packet), length);
            }

            if (result == Dwc3::Packet::Stalled)
            {
                state.controlState = static_cast<Types::U32>(UsbHost::ControlState::Stalled);
                return;
            }

            if (result != Dwc3::Packet::Ok) return;

            state.controlState = static_cast<Types::U32>(UsbHost::ControlState::Done);
            return;
        }

        return;
    }
}

static Types::U16 ReadU16(const Types::U8* bytes)
{
    return static_cast<Types::U16>(bytes[0] | (bytes[1] << 8));
}

bool UsbHost::ParseConfiguration(const Types::U8* bytes, Types::U32 length, Types::U32& configurationValue, Types::U32& adbInterface,
                                 Types::U32& adbIn, Types::U32& adbOut)
{
    adbIn = 0;
    adbOut = 0;
    adbInterface = 0;
    configurationValue = 0;

    if (!bytes || length < 9 || bytes[1] != UsbHost::DESCRIPTOR_CONFIGURATION) return false;

    configurationValue = bytes[5];

    bool inAdb = false;
    Types::U32 offset = 0;

    while (offset + 2 <= length)
    {
        const Types::U32 size = bytes[offset];
        const Types::U8 type = bytes[offset + 1];

        if (size < 2 || offset + size > length) break;

        if (type == UsbHost::DESCRIPTOR_INTERFACE && size >= 9)
        {
            inAdb = bytes[offset + 5] == UsbHost::ADB_CLASS && bytes[offset + 6] == UsbHost::ADB_SUBCLASS &&
                    bytes[offset + 7] == UsbHost::ADB_PROTOCOL;

            if (inAdb) adbInterface = bytes[offset + 2];
        }

        if (type == UsbHost::DESCRIPTOR_ENDPOINT && size >= 7 && inAdb && (bytes[offset + 3] & 3u) == UsbHost::ENDPOINT_BULK)
        {
            const Types::U8 address = bytes[offset + 2];
            const Types::U32 physical = (address & 0x0Fu) * 2u + ((address & 0x80u) != 0 ? 1u : 0u);

            if ((address & 0x80u) != 0 && adbIn == 0) adbIn = physical;
            if ((address & 0x80u) == 0 && adbOut == 0) adbOut = physical;
        }

        offset += size;
    }

    return adbIn != 0 && adbOut != 0;
}

static void BeginStage()
{
    switch (CurrentStageOf())
    {
        case UsbHost::Stage::DeviceDescriptorShort:
            BuildSetup(0x80, UsbHost::REQUEST_GET_DESCRIPTOR, UsbHost::DESCRIPTOR_DEVICE << 8, 0, 64);
            return;
        case UsbHost::Stage::SetAddress:
            BuildSetup(0x00, UsbHost::REQUEST_SET_ADDRESS, UsbHost::DEVICE_ADDRESS, 0, 0);
            return;
        case UsbHost::Stage::DeviceDescriptor:
            BuildSetup(0x80, UsbHost::REQUEST_GET_DESCRIPTOR, UsbHost::DESCRIPTOR_DEVICE << 8, 0, 18);
            return;
        case UsbHost::Stage::ConfigurationHeader:
            BuildSetup(0x80, UsbHost::REQUEST_GET_DESCRIPTOR, UsbHost::DESCRIPTOR_CONFIGURATION << 8, 0, 9);
            return;
        case UsbHost::Stage::Configuration:
            BuildSetup(0x80, UsbHost::REQUEST_GET_DESCRIPTOR, UsbHost::DESCRIPTOR_CONFIGURATION << 8, 0,
                       static_cast<Types::U16>(state.configurationLength));
            return;
        case UsbHost::Stage::SetConfiguration:
            BuildSetup(0x00, UsbHost::REQUEST_SET_CONFIGURATION, static_cast<Types::U16>(state.configurationValue), 0, 0);
            return;
        default:
            return;
    }
}

static void FinishStage()
{
    switch (CurrentStageOf())
    {
        case UsbHost::Stage::DeviceDescriptorShort:
            SetStage(UsbHost::Stage::SetAddress);
            return;
        case UsbHost::Stage::SetAddress:
            SetStage(UsbHost::Stage::DeviceDescriptor);
            return;
        case UsbHost::Stage::DeviceDescriptor:
            if (state.controlLength >= 18)
            {
                LOG_INFO(Log::Category::Device, "usbhost: device %04x:%04x usb %x.%02x with %u configuration(s)",
                         ReadU16(state.controlBuffer + 8), ReadU16(state.controlBuffer + 10), state.controlBuffer[3],
                         state.controlBuffer[2], state.controlBuffer[17]);
            }

            SetStage(UsbHost::Stage::ConfigurationHeader);
            return;
        case UsbHost::Stage::ConfigurationHeader:
        {
            Types::U32 total = state.controlLength >= 4 ? ReadU16(state.controlBuffer + 2) : 0;

            if (total > UsbHost::CONTROL_BUFFER_BYTES) total = UsbHost::CONTROL_BUFFER_BYTES;

            state.configurationLength = total;
            SetStage(total >= 9 ? UsbHost::Stage::Configuration : UsbHost::Stage::Failed);
            return;
        }
        case UsbHost::Stage::Configuration:
        {
            Types::U32 value = 0;
            Types::U32 interfaceNumber = 0;
            Types::U32 in = 0;
            Types::U32 out = 0;
            const bool adb = UsbHost::ParseConfiguration(state.controlBuffer, state.controlLength, value, interfaceNumber, in, out);

            state.configurationValue = value != 0 ? value : 1;
            state.adbIn = adb ? in : 0;
            state.adbOut = adb ? out : 0;
            state.adbInterface = interfaceNumber;

            if (adb) LOG_INFO(Log::Category::Device, "usbhost: adb interface %u with bulk in ep%u out ep%u", interfaceNumber, in, out);
            if (!adb) LOG_INFO(Log::Category::Device, "usbhost: configuration %u carries no adb interface", state.configurationValue);

            SetStage(UsbHost::Stage::SetConfiguration);
            return;
        }
        case UsbHost::Stage::SetConfiguration:
            LOG_INFO(Log::Category::Device, "usbhost: configuration %u set at address %u", state.configurationValue, Dwc3::Address());
            SetStage(UsbHost::Stage::Configured);
            return;
        default:
            return;
    }
}

static void ServiceEnumeration()
{
    const UsbHost::Stage stage = CurrentStageOf();

    if (stage == UsbHost::Stage::Detached || stage == UsbHost::Stage::Configured || stage == UsbHost::Stage::Failed) return;

    if (state.controlState == static_cast<Types::U32>(UsbHost::ControlState::Idle)) BeginStage();

    StepControl();

    const UsbHost::ControlState control = static_cast<UsbHost::ControlState>(state.controlState);

    if (control == UsbHost::ControlState::Done)
    {
        FinishStage();
        return;
    }

    const Types::U64 now = Clock::HostNanos();
    const bool timedOut = now >= state.controlStarted && now - state.controlStarted > UsbHost::CONTROL_TIMEOUT_NS;

    if (control != UsbHost::ControlState::Stalled && !timedOut) return;

    ++state.retries;

    if (state.retries >= UsbHost::CONTROL_RETRY_LIMIT)
    {
        LOG_WARN(Log::Category::Device, "usbhost: enumeration stage %u failed (%s)", state.stage, timedOut ? "timeout" : "stall");
        SetStage(UsbHost::Stage::Failed);
        return;
    }

    const Types::U32 retries = state.retries;

    state.controlState = static_cast<Types::U32>(UsbHost::ControlState::Idle);
    state.retries = retries;
}

static void ServiceConnection()
{
    const bool wanted = state.cable != 0 && Dwc3::Running();

    if (wanted && CurrentStageOf() == UsbHost::Stage::Detached)
    {
        Dwc3::SetAttached(true);

        if (Dwc3::Connected())
        {
            SetStage(UsbHost::Stage::DeviceDescriptorShort);
            LOG_INFO(Log::Category::Device, "usbhost: enumerating");
        }

        return;
    }

    if (!wanted && CurrentStageOf() != UsbHost::Stage::Detached)
    {
        if (state.cable == 0) Dwc3::SetAttached(false);

        LOG_INFO(Log::Category::Device, "usbhost: device went away (%s)", state.cable == 0 ? "cable removed" : "pull-up dropped");
        ResetEnumeration();
        return;
    }

    if (wanted && !Dwc3::Connected())
    {
        ResetEnumeration();
        Dwc3::SetAttached(true);
    }
}

static void DropHost()
{
    CloseSocket(bridge.connection);
    bridge.fromDeviceCount = 0;
    bridge.announced = 0;

    const Types::U64 owed = Types::U64(bridge.transferLeft) + bridge.payloadNext;

    if (owed > UsbHost::TCP_BUFFER_BYTES)
    {
        ResetBridge();
        return;
    }

    std::memset(bridge.toDevice, 0, static_cast<size_t>(owed));
    bridge.toDeviceCount = static_cast<Types::U32>(owed);
}

static void AcceptConnection()
{
    if (bridge.listener == INVALID_SOCKET) return;

    const int accepted = ::accept(bridge.listener, nullptr, nullptr);

    if (accepted < 0) return;

    if (!UsbHost::AdbReady())
    {
        int refused = accepted;
        CloseSocket(refused);
        return;
    }

    const int enabled = 1;
#ifdef SO_NOSIGPIPE
    ::setsockopt(accepted, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
#endif
    ::setsockopt(accepted, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled));

    const int flags = ::fcntl(accepted, F_GETFL, 0);
    if (flags >= 0) ::fcntl(accepted, F_SETFL, flags | O_NONBLOCK);

    CloseSocket(bridge.pending);
    bridge.pending = accepted;
}

static void ServicePending()
{
    if (bridge.pending == INVALID_SOCKET) return;

    Types::U8 command[UsbHost::ADB_COMMAND_BYTES] = {};
    const ssize_t peeked = ::recv(bridge.pending, command, sizeof(command), MSG_PEEK);

    if (peeked < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;

    if (peeked < static_cast<ssize_t>(sizeof(command)))
    {
        if (peeked == 0 || peeked < 0) CloseSocket(bridge.pending);
        return;
    }

    if (std::memcmp(command, UsbHost::ADB_CONNECT_COMMAND, sizeof(command)) != 0)
    {
        LOG_INFO(Log::Category::Device, "usbhost: closed a tcp %u client that did not open with an adb CNXN", bridge.port);
        CloseSocket(bridge.pending);
        return;
    }

    const bool replacing = bridge.connection != INVALID_SOCKET;

    if (replacing) DropHost();

    bridge.connection = bridge.pending;
    bridge.pending = INVALID_SOCKET;

    LOG_INFO(Log::Category::Device, "usbhost: adb host connected on tcp %u%s", bridge.port,
             replacing ? ", replacing the previous host" : "");
}

static void ReceiveFromHost()
{
    if (bridge.connection == INVALID_SOCKET) return;

    const Types::U32 space = UsbHost::TCP_BUFFER_BYTES - bridge.toDeviceCount;

    if (space == 0) return;

    const ssize_t received = ::recv(bridge.connection, bridge.toDevice + bridge.toDeviceCount, space, 0);

    if (received == 0)
    {
        LOG_INFO(Log::Category::Device, "usbhost: adb host disconnected");
        DropHost();
        return;
    }

    if (received < 0)
    {
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
        {
            LOG_INFO(Log::Category::Device, "usbhost: adb host connection lost");
            DropHost();
        }
        return;
    }

    bridge.toDeviceCount += static_cast<Types::U32>(received);
}

static void ConsumeToDevice(Types::U32 count)
{
    std::memmove(bridge.toDevice, bridge.toDevice + count, bridge.toDeviceCount - count);
    bridge.toDeviceCount -= count;
    bridge.bytesToDevice += count;
}

static bool StartNextTransfer()
{
    if (bridge.payloadNext != 0)
    {
        bridge.transferLeft = bridge.payloadNext;
        bridge.payloadNext = 0;
        return true;
    }

    if (bridge.toDeviceCount < UsbHost::ADB_HEADER_BYTES) return false;

    Types::U32 payload = 0;

    std::memcpy(&payload, bridge.toDevice + UsbHost::ADB_LENGTH_OFFSET, sizeof(payload));

    if (payload > UsbHost::ADB_MAX_PAYLOAD)
    {
        LOG_WARN(Log::Category::Device, "usbhost: adb host sent a %u byte payload, dropping the connection", payload);
        ResetBridge();
        return false;
    }

    bridge.transferLeft = UsbHost::ADB_HEADER_BYTES;
    bridge.payloadNext = payload;

    return true;
}

static void SendToDevice()
{
    const Types::U32 maxPacket = Dwc3::MaxPacket(state.adbOut);

    if (maxPacket == 0) return;

    for (Types::U32 packets = 0; packets < UsbHost::PACKETS_PER_POLL; ++packets)
    {
        if (bridge.zeroLengthPending != 0)
        {
            const Dwc3::Packet result = Dwc3::OutPacket(state.adbOut, nullptr, 0);

            if (result != Dwc3::Packet::Ok) return;

            bridge.zeroLengthPending = 0;
            continue;
        }

        if (bridge.transferLeft == 0 && !StartNextTransfer()) return;

        Types::U32 count = bridge.transferLeft < maxPacket ? bridge.transferLeft : maxPacket;

        if (count > bridge.toDeviceCount) return;

        const Dwc3::Packet result = Dwc3::OutPacket(state.adbOut, bridge.toDevice, count);

        if (result != Dwc3::Packet::Ok) return;

        ConsumeToDevice(count);
        bridge.transferLeft -= count;

        if (bridge.transferLeft == 0 && count == maxPacket) bridge.zeroLengthPending = 1;
    }
}

static void ReceiveFromDevice()
{
    for (Types::U32 packets = 0; packets < UsbHost::PACKETS_PER_POLL; ++packets)
    {
        if (UsbHost::TCP_BUFFER_BYTES - bridge.fromDeviceCount < UsbHost::PACKET_BYTES) return;

        Types::U32 length = 0;
        const Dwc3::Packet result = Dwc3::InPacket(state.adbIn, bridge.fromDevice + bridge.fromDeviceCount, UsbHost::PACKET_BYTES, length);

        if (result != Dwc3::Packet::Ok) return;

        bridge.fromDeviceCount += length;
        bridge.bytesFromDevice += length;
    }
}

static void SendToHost()
{
    if (bridge.fromDeviceCount == 0) return;

    if (bridge.connection == INVALID_SOCKET)
    {
        bridge.fromDeviceCount = 0;
        return;
    }

    const ssize_t sent = ::send(bridge.connection, bridge.fromDevice, bridge.fromDeviceCount, SEND_FLAGS);

    if (sent < 0)
    {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;

        LOG_INFO(Log::Category::Device, "usbhost: adb host connection lost");
        DropHost();
        return;
    }

    std::memmove(bridge.fromDevice, bridge.fromDevice + sent, bridge.fromDeviceCount - static_cast<Types::U32>(sent));
    bridge.fromDeviceCount -= static_cast<Types::U32>(sent);
}

static void ServiceBridge()
{
    AcceptConnection();
    ServiceAnnounce();

    if (!UsbHost::AdbReady())
    {
        if (bridge.connection != INVALID_SOCKET || bridge.pending != INVALID_SOCKET) ResetBridge();
        return;
    }

    ServicePending();
    ReceiveFromHost();
    SendToDevice();

    ReceiveFromDevice();
    SendToHost();
}

UsbHost::Config UsbHost::DefaultConfig()
{
    UsbHost::Config config;

    config.controller = Dwc3::DefaultConfig();
    config.cableAttached = true;
    config.listenOnHost = true;
    config.announceToServer = true;
    config.adbPort = UsbHost::DEFAULT_ADB_PORT;
    config.serverPort = UsbHost::ADB_SERVER_PORT;

    const char* text = std::getenv(UsbHost::ADB_PORT_ENV);

    if (text && text[0] != 0)
    {
        char* end = nullptr;
        const unsigned long parsed = std::strtoul(text, &end, 10);

        if (end != text && parsed == 0) config.listenOnHost = false;
        if (end != text && parsed != 0 && parsed < 65536) config.adbPort = static_cast<Types::U32>(parsed);
    }

    const char* server = std::getenv(UsbHost::ADB_SERVER_PORT_ENV);

    if (server && server[0] != 0)
    {
        char* end = nullptr;
        const unsigned long parsed = std::strtoul(server, &end, 10);

        if (end != server && parsed != 0 && parsed < 65536) config.serverPort = static_cast<Types::U32>(parsed);
    }

    return config;
}

Types::Status UsbHost::Initialise(const UsbHost::Config& config)
{
    if (initialised) UsbHost::Shutdown();

    activeConfig = config;
    std::memset(&state, 0, sizeof(state));
    bridge.listener = INVALID_SOCKET;
    bridge.connection = INVALID_SOCKET;
    bridge.pending = INVALID_SOCKET;
    ResetEnumeration();
    bridge.bytesToDevice = 0;
    bridge.bytesFromDevice = 0;

    const Types::Status status = Dwc3::Initialise(config.controller);

    if (!Types::IsOk(status)) return status;

    state.cable = config.cableAttached ? 1u : 0u;
    Max77705::SetCable(config.cableAttached);

    bridge.port = 0;
    bridge.announced = 0;

    if (config.listenOnHost && retainedListener != INVALID_SOCKET)
    {
        bridge.listener = retainedListener;
        bridge.port = retainedPort;
        retainedListener = INVALID_SOCKET;
    }
    else if (config.listenOnHost)
    {
        OpenBridgeListener(config.adbPort);
    }

    initialised = true;

    LOG_INFO(Log::Category::Device, "usbhost: virtual host on the dwc3 port, cable %s, adb bridge on tcp %u",
             state.cable != 0 ? "attached" : "detached", bridge.port);

    return Types::Status::Ok;
}

void UsbHost::Shutdown()
{
    ResetBridge();
    if (Machine::WarmResetInProgress() && bridge.listener != INVALID_SOCKET)
    {
        CloseSocket(retainedListener);
        retainedListener = bridge.listener;
        retainedPort = bridge.port;
        bridge.listener = INVALID_SOCKET;
    }
    CloseSocket(bridge.listener);
    Dwc3::Shutdown();
    initialised = false;
}

bool UsbHost::IsInitialised()
{
    return initialised;
}

Types::U32 UsbHost::RegionCount()
{
    return Dwc3::RegionCount();
}

void UsbHost::RequestCable(bool attached)
{
    cableRequest.store(attached ? CABLE_ATTACH : CABLE_DETACH, std::memory_order_release);
}

void UsbHost::Poll()
{
    if (!initialised) return;

    const int request = cableRequest.exchange(CABLE_NO_REQUEST, std::memory_order_acq_rel);

    if (request != CABLE_NO_REQUEST) UsbHost::SetCable(request == CABLE_ATTACH);

    ServiceConnection();
    ServiceEnumeration();
    ServiceBridge();
}

void UsbHost::SetCable(bool attached)
{
    state.cable = attached ? 1u : 0u;
    Max77705::SetCable(attached);

    LOG_INFO(Log::Category::Device, "usbhost: cable %s", attached ? "attached" : "detached");

    if (!attached)
    {
        Dwc3::SetAttached(false);
        ResetEnumeration();
    }
}

bool UsbHost::CableAttached()
{
    return state.cable != 0;
}

UsbHost::Stage UsbHost::CurrentStage()
{
    return CurrentStageOf();
}

bool UsbHost::AdbReady()
{
    return CurrentStageOf() == UsbHost::Stage::Configured && state.adbIn != 0 && state.adbOut != 0 && Dwc3::Connected();
}

Types::U32 UsbHost::AdbPort()
{
    return bridge.port;
}

Types::U64 UsbHost::BytesToDevice()
{
    return bridge.bytesToDevice;
}

Types::U64 UsbHost::BytesFromDevice()
{
    return bridge.bytesFromDevice;
}

void UsbHost::SaveState(UsbHost::SavedState& saved)
{
    Dwc3::SaveState(saved.controller);
    saved.cable = state.cable;
    saved.stage = state.stage;
    saved.controlState = state.controlState;
    saved.retries = state.retries;
    std::memcpy(saved.setup, state.setup, sizeof(saved.setup));
    std::memcpy(saved.controlBuffer, state.controlBuffer, sizeof(saved.controlBuffer));
    saved.controlLength = state.controlLength;
    saved.controlExpected = state.controlExpected;
    saved.configurationValue = state.configurationValue;
    saved.configurationLength = state.configurationLength;
    saved.adbIn = state.adbIn;
    saved.adbOut = state.adbOut;
    saved.adbInterface = state.adbInterface;
}

bool UsbHost::RestoreState(const UsbHost::SavedState& saved)
{
    if (saved.stage > static_cast<Types::U32>(UsbHost::Stage::Failed)) return false;
    if (saved.controlState > static_cast<Types::U32>(UsbHost::ControlState::Stalled)) return false;
    if (saved.controlLength > UsbHost::CONTROL_BUFFER_BYTES || saved.adbIn >= Dwc3::ENDPOINT_COUNT) return false;
    if (saved.controlExpected > UsbHost::CONTROL_BUFFER_BYTES || saved.configurationLength > UsbHost::CONTROL_BUFFER_BYTES) return false;
    if (saved.adbOut >= Dwc3::ENDPOINT_COUNT) return false;
    if (!Dwc3::RestoreState(saved.controller)) return false;

    ResetBridge();
    state.cable = saved.cable;
    state.stage = saved.stage;
    state.controlState = saved.controlState;
    state.retries = saved.retries;
    std::memcpy(state.setup, saved.setup, sizeof(state.setup));
    std::memcpy(state.controlBuffer, saved.controlBuffer, sizeof(state.controlBuffer));
    state.controlLength = saved.controlLength;
    state.controlExpected = saved.controlExpected;
    state.configurationValue = saved.configurationValue;
    state.configurationLength = saved.configurationLength;
    state.adbIn = saved.adbIn;
    state.adbOut = saved.adbOut;
    state.adbInterface = saved.adbInterface;
    state.controlStarted = Clock::HostNanos();

    return true;
}
