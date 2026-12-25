#include "AdbPipe.hpp"

#include "Gic.hpp"
#include "Log.hpp"
#include "Mmio.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <thread>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace
{
    constexpr int INVALID_SOCKET = -1;
    constexpr int POLL_TIMEOUT_MILLISECONDS = 2;
    constexpr Types::U32 TRANSFER_CHUNK_BYTES = 4096;

    struct Runtime
    {
        AdbPipe::PortState ports[AdbPipe::PORT_COUNT];
        Irq::Line lines[AdbPipe::PORT_COUNT];
        int listeners[AdbPipe::PORT_COUNT];
        std::atomic<int> connections[AdbPipe::PORT_COUNT];
        Types::U32 hostPorts[AdbPipe::PORT_COUNT];
        Types::U8 promptWindow[AdbPipe::PROMPT_WINDOW_BYTES];
        Types::U32 promptLength;
        Types::U32 bootstrapInjections;
        char bootstrap[AdbPipe::BOOTSTRAP_BYTES];
        Types::U32 bootstrapLength;
    };

    Runtime runtime;
    AdbPipe::Config activeConfig;
    bool initialised = false;
    std::atomic<bool> guard{false};
    std::atomic<bool> workerRunning{false};
    std::thread* worker = nullptr;

    void Acquire()
    {
        while (guard.exchange(true, std::memory_order_acquire))
        {
            while (guard.load(std::memory_order_relaxed))
            {
            }
        }
    }

    void Release()
    {
        guard.store(false, std::memory_order_release);
    }

    bool ValidPort(Types::U32 port)
    {
        return port < AdbPipe::PORT_COUNT;
    }

    void ClearPort(AdbPipe::PortState& state)
    {
        state.bytesToGuest = 0;
        state.bytesFromGuest = 0;
        state.geniStatus = 0;
        state.mIrqStatus = AdbPipe::M_CMD_DONE_EN;
        state.mIrqEnable = 0;
        state.sIrqStatus = 0;
        state.sIrqEnable = 0;
        state.txRemaining = 0;
        state.txWatermark = 0;
        state.rxWatermark = 0;
        state.rxRfrWatermark = 0;
        state.clkCfg = 0;
        state.outputCtrl = 0;
        state.clkSel = 0;
        state.dmaModeEnable = 0;
        state.mCmd0 = 0;
        state.sCmd0 = 0;
        state.rxHead = 0;
        state.rxTail = 0;
        state.rxCount = 0;
        state.txHead = 0;
        state.txTail = 0;
        state.txCount = 0;
        state.interruptLevel = 0;

        std::memset(state.rxRing, 0, sizeof(state.rxRing));
        std::memset(state.txRing, 0, sizeof(state.txRing));
    }

    void ClearAllLocked()
    {
        for (Types::U32 index = 0; index < AdbPipe::PORT_COUNT; ++index)
        {
            ClearPort(runtime.ports[index]);
        }

        std::memset(runtime.promptWindow, 0, sizeof(runtime.promptWindow));
        runtime.promptLength = 0;
        runtime.bootstrapInjections = 0;
    }

    void RefreshLevelsLocked(Types::U32 port)
    {
        AdbPipe::PortState& state = runtime.ports[port];

        state.mIrqStatus |= AdbPipe::M_TX_FIFO_WATERMARK_EN;

        if (state.rxCount != 0)
        {
            state.sIrqStatus |= AdbPipe::S_RX_FIFO_WATERMARK_EN | AdbPipe::S_RX_FIFO_LAST_EN;
        }
        else
        {
            state.sIrqStatus &= ~(AdbPipe::S_RX_FIFO_WATERMARK_EN | AdbPipe::S_RX_FIFO_LAST_EN);
        }
    }

    void UpdateInterruptLocked(Types::U32 port)
    {
        AdbPipe::PortState& state = runtime.ports[port];

        RefreshLevelsLocked(port);

        const bool pending = ((state.mIrqStatus & state.mIrqEnable) != 0) ||
                             ((state.sIrqStatus & state.sIrqEnable) != 0);

        state.interruptLevel = pending ? 1u : 0u;

        if (runtime.lines[port] != Irq::INVALID_LINE) Irq::SetLevel(runtime.lines[port], pending);
    }

    bool PushReceiveByteLocked(AdbPipe::PortState& state, Types::U8 value)
    {
        if (state.rxCount >= AdbPipe::RING_BYTES) return false;

        state.rxRing[state.rxTail] = value;
        state.rxTail = (state.rxTail + 1) % AdbPipe::RING_BYTES;
        ++state.rxCount;
        ++state.bytesToGuest;

        return true;
    }

    bool PushTransmitByteLocked(AdbPipe::PortState& state, Types::U8 value)
    {
        if (state.txCount >= AdbPipe::RING_BYTES) return false;

        state.txRing[state.txTail] = value;
        state.txTail = (state.txTail + 1) % AdbPipe::RING_BYTES;
        ++state.txCount;
        ++state.bytesFromGuest;

        return true;
    }

    bool PopTransmitByteLocked(AdbPipe::PortState& state, Types::U8& value)
    {
        if (state.txCount == 0)
        {
            value = 0;
            return false;
        }

        value = state.txRing[state.txHead];
        state.txHead = (state.txHead + 1) % AdbPipe::RING_BYTES;
        --state.txCount;

        return true;
    }

    void InjectBootstrapLocked()
    {
        AdbPipe::PortState& state = runtime.ports[AdbPipe::SHELL_PORT];

        for (Types::U32 index = 0; index < runtime.bootstrapLength; ++index)
        {
            if (!PushReceiveByteLocked(state, static_cast<Types::U8>(runtime.bootstrap[index]))) break;
        }

        ++runtime.bootstrapInjections;

        UpdateInterruptLocked(AdbPipe::SHELL_PORT);
    }

    void ObserveShellOutputLocked(Types::U8 value)
    {
        if (!activeConfig.injectBootstrap) return;
        if (runtime.bootstrapLength == 0) return;
        if (runtime.bootstrapInjections >= AdbPipe::BOOTSTRAP_MAX_INJECTIONS) return;

        if (runtime.promptLength < AdbPipe::PROMPT_WINDOW_BYTES)
        {
            runtime.promptWindow[runtime.promptLength] = value;
            ++runtime.promptLength;
        }
        else
        {
            for (Types::U32 index = 1; index < AdbPipe::PROMPT_WINDOW_BYTES; ++index)
            {
                runtime.promptWindow[index - 1] = runtime.promptWindow[index];
            }

            runtime.promptWindow[AdbPipe::PROMPT_WINDOW_BYTES - 1] = value;
        }

        if (runtime.promptLength < 2) return;

        const Types::U8 last = runtime.promptWindow[runtime.promptLength - 1];
        const Types::U8 previous = runtime.promptWindow[runtime.promptLength - 2];

        if (last != ' ') return;
        if (previous != '$' && previous != '#') return;

        InjectBootstrapLocked();

        runtime.promptLength = 0;
    }

    void EmitByteLocked(Types::U32 port, Types::U8 value)
    {
        PushTransmitByteLocked(runtime.ports[port], value);

        if (port == AdbPipe::SHELL_PORT) ObserveShellOutputLocked(value);
    }

    void WriteTxFifoLocked(Types::U32 port, Types::U32 value)
    {
        AdbPipe::PortState& state = runtime.ports[port];

        for (Types::U32 index = 0; index < AdbPipe::BYTES_PER_FIFO_WORD; ++index)
        {
            const Types::U8 byte = static_cast<Types::U8>((value >> (index * 8)) & 0xFFu);

            if (state.txRemaining != 0) --state.txRemaining;
            else if (byte == 0) continue;

            EmitByteLocked(port, byte);
        }

        state.geniStatus &= ~AdbPipe::M_GENI_CMD_ACTIVE;
        state.mIrqStatus |= AdbPipe::M_CMD_DONE_EN | AdbPipe::M_TX_FIFO_WATERMARK_EN;

        UpdateInterruptLocked(port);
    }

    Types::U32 ReadRxFifoLocked(Types::U32 port)
    {
        AdbPipe::PortState& state = runtime.ports[port];
        Types::U32 value = 0;

        for (Types::U32 index = 0; index < AdbPipe::BYTES_PER_FIFO_WORD && state.rxCount != 0; ++index)
        {
            value |= static_cast<Types::U32>(state.rxRing[state.rxHead]) << (index * 8);
            state.rxHead = (state.rxHead + 1) % AdbPipe::RING_BYTES;
            --state.rxCount;
        }

        UpdateInterruptLocked(port);

        return value;
    }

    Types::U32 RxFifoStatusLocked(Types::U32 port)
    {
        const AdbPipe::PortState& state = runtime.ports[port];

        if (state.rxCount == 0) return 0;

        Types::U32 visible = state.rxCount;

        if (visible > AdbPipe::RX_FIFO_VISIBLE_BYTES) visible = AdbPipe::RX_FIFO_VISIBLE_BYTES;

        const Types::U32 fullWords = visible / AdbPipe::BYTES_PER_FIFO_WORD;
        const Types::U32 partial = visible % AdbPipe::BYTES_PER_FIFO_WORD;

        if (partial == 0) return fullWords & AdbPipe::RX_FIFO_WC_MASK;

        Types::U32 result = (fullWords + 1) & AdbPipe::RX_FIFO_WC_MASK;

        result |= AdbPipe::RX_LAST;
        result |= (partial << AdbPipe::RX_LAST_BYTE_VALID_SHIFT) & AdbPipe::RX_LAST_BYTE_VALID_MASK;

        return result;
    }

    Types::U64 ReadLocked(Types::U32 port, Types::U64 offset)
    {
        AdbPipe::PortState& state = runtime.ports[port];

        if (offset >= AdbPipe::SE_GENI_TX_FIFO && offset < AdbPipe::SE_GENI_TX_FIFO_END) return 0;
        if (offset >= AdbPipe::SE_GENI_RX_FIFO && offset < AdbPipe::SE_GENI_RX_FIFO_END) return ReadRxFifoLocked(port);

        switch (offset)
        {
            case AdbPipe::SE_GENI_STATUS: return state.geniStatus;
            case AdbPipe::SE_GENI_M_IRQ_STATUS: return state.mIrqStatus | AdbPipe::M_TX_FIFO_WATERMARK_EN;
            case AdbPipe::SE_GENI_M_IRQ_EN: return state.mIrqEnable;
            case AdbPipe::SE_GENI_M_CMD0: return state.mCmd0;
            case AdbPipe::SE_GENI_M_CMD_CTRL_REG: return 0;
            case AdbPipe::SE_GENI_S_IRQ_STATUS: return state.sIrqStatus;
            case AdbPipe::SE_GENI_S_IRQ_EN: return state.sIrqEnable;
            case AdbPipe::SE_GENI_S_CMD0: return state.sCmd0;
            case AdbPipe::SE_GENI_S_CMD_CTRL_REG: return 0;
            case AdbPipe::SE_GENI_TX_FIFO_STATUS: return 0;
            case AdbPipe::SE_GENI_RX_FIFO_STATUS: return RxFifoStatusLocked(port);
            case AdbPipe::SE_GENI_TX_WATERMARK_REG: return state.txWatermark;
            case AdbPipe::SE_GENI_RX_WATERMARK_REG: return state.rxWatermark;
            case AdbPipe::SE_GENI_RX_RFR_WATERMARK_REG: return state.rxRfrWatermark;
            case AdbPipe::GENI_FW_REVISION_RO: return AdbPipe::FW_REVISION_VALUE;
            case AdbPipe::GENI_IF_DISABLE_RO: return 0;
            case AdbPipe::SE_HW_PARAM_0: return AdbPipe::HW_PARAM_0_VALUE;
            case AdbPipe::SE_HW_PARAM_1: return AdbPipe::HW_PARAM_1_VALUE;
            case AdbPipe::GENI_SER_M_CLK_CFG:
            case AdbPipe::GENI_SER_S_CLK_CFG: return state.clkCfg;
            case AdbPipe::GENI_OUTPUT_CTRL: return state.outputCtrl;
            case AdbPipe::SE_GENI_CLK_SEL: return state.clkSel;
            case AdbPipe::SE_GENI_DMA_MODE_EN: return state.dmaModeEnable;
            case AdbPipe::SE_GENI_IOS:
            case AdbPipe::SE_GENI_M_GP_LENGTH:
            case AdbPipe::GENI_FORCE_DEFAULT_REG:
            case AdbPipe::SE_UART_IO_MACRO_CTRL:
            case AdbPipe::SE_DMA_TX_IRQ_STAT:
            case AdbPipe::SE_DMA_RX_IRQ_STAT:
            case AdbPipe::SE_DMA_TX_IRQ_EN:
            case AdbPipe::SE_DMA_RX_IRQ_EN: return 0;
            default: break;
        }

        return 0;
    }

    void WriteLocked(Types::U32 port, Types::U64 offset, Types::U32 value)
    {
        AdbPipe::PortState& state = runtime.ports[port];

        if (offset >= AdbPipe::SE_GENI_TX_FIFO && offset < AdbPipe::SE_GENI_TX_FIFO_END)
        {
            WriteTxFifoLocked(port, value);
            return;
        }

        if (offset >= AdbPipe::SE_GENI_RX_FIFO && offset < AdbPipe::SE_GENI_RX_FIFO_END) return;

        switch (offset)
        {
            case AdbPipe::SE_GENI_M_CMD0:
                state.mCmd0 = value;
                state.geniStatus |= AdbPipe::M_GENI_CMD_ACTIVE;
                state.mIrqStatus &= ~AdbPipe::M_CMD_DONE_EN;
                UpdateInterruptLocked(port);
                return;
            case AdbPipe::SE_GENI_M_CMD_CTRL_REG:
                if ((value & AdbPipe::GENI_CMD_CANCEL) != 0)
                {
                    state.geniStatus &= ~AdbPipe::M_GENI_CMD_ACTIVE;
                    state.mIrqStatus |= AdbPipe::M_CMD_CANCEL_EN;
                }
                if ((value & AdbPipe::GENI_CMD_ABORT) != 0)
                {
                    state.geniStatus &= ~AdbPipe::M_GENI_CMD_ACTIVE;
                    state.mIrqStatus |= AdbPipe::M_CMD_ABORT_EN;
                }
                if ((value & AdbPipe::GENI_CMD_DISABLE) != 0) state.geniStatus &= ~AdbPipe::M_GENI_CMD_ACTIVE;
                UpdateInterruptLocked(port);
                return;
            case AdbPipe::SE_GENI_S_CMD0:
                state.sCmd0 = value;
                state.geniStatus |= AdbPipe::S_GENI_CMD_ACTIVE;
                UpdateInterruptLocked(port);
                return;
            case AdbPipe::SE_GENI_S_CMD_CTRL_REG:
                if ((value & AdbPipe::GENI_CMD_CANCEL) != 0)
                {
                    state.geniStatus &= ~AdbPipe::S_GENI_CMD_ACTIVE;
                    state.sIrqStatus |= AdbPipe::S_CMD_CANCEL_EN;
                }
                if ((value & AdbPipe::GENI_CMD_ABORT) != 0)
                {
                    state.geniStatus &= ~AdbPipe::S_GENI_CMD_ACTIVE;
                    state.sIrqStatus |= AdbPipe::S_CMD_ABORT_EN;
                }
                if ((value & AdbPipe::GENI_CMD_DISABLE) != 0) state.geniStatus &= ~AdbPipe::S_GENI_CMD_ACTIVE;
                UpdateInterruptLocked(port);
                return;
            case AdbPipe::SE_GENI_M_IRQ_EN:
                state.mIrqEnable = value;
                UpdateInterruptLocked(port);
                return;
            case AdbPipe::SE_GENI_M_IRQ_CLEAR:
                state.mIrqStatus &= ~value;
                UpdateInterruptLocked(port);
                return;
            case AdbPipe::SE_GENI_S_IRQ_EN:
                state.sIrqEnable = value;
                UpdateInterruptLocked(port);
                return;
            case AdbPipe::SE_GENI_S_IRQ_CLEAR:
                state.sIrqStatus &= ~value;
                UpdateInterruptLocked(port);
                return;
            case AdbPipe::SE_UART_TX_TRANS_LEN:
                state.txRemaining = value & AdbPipe::TX_TRANS_LEN_MASK;
                return;
            case AdbPipe::SE_GENI_TX_WATERMARK_REG:
                state.txWatermark = value;
                return;
            case AdbPipe::SE_GENI_RX_WATERMARK_REG:
                state.rxWatermark = value;
                return;
            case AdbPipe::SE_GENI_RX_RFR_WATERMARK_REG:
                state.rxRfrWatermark = value;
                return;
            case AdbPipe::GENI_SER_M_CLK_CFG:
            case AdbPipe::GENI_SER_S_CLK_CFG:
                state.clkCfg = value;
                return;
            case AdbPipe::GENI_OUTPUT_CTRL:
                state.outputCtrl = value;
                return;
            case AdbPipe::SE_GENI_CLK_SEL:
                state.clkSel = value;
                return;
            case AdbPipe::SE_GENI_DMA_MODE_EN:
                state.dmaModeEnable = value;
                return;
            default:
                return;
        }
    }

    Types::U64 MmioRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
    {
        const Types::U32 port = static_cast<Types::U32>(reinterpret_cast<Types::U64>(context));

        return AdbPipe::Read(port, offset, size, status);
    }

    void MmioWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
    {
        const Types::U32 port = static_cast<Types::U32>(reinterpret_cast<Types::U64>(context));

        AdbPipe::Write(port, offset, value, size, status);
    }

    void CloseSocket(int& handle)
    {
        if (handle == INVALID_SOCKET) return;

        ::close(handle);
        handle = INVALID_SOCKET;
    }

    void DropConnection(Types::U32 port)
    {
        int handle = runtime.connections[port].exchange(INVALID_SOCKET, std::memory_order_acq_rel);

        CloseSocket(handle);
    }

    int OpenListener(Types::U32 hostPort)
    {
        const int handle = ::socket(AF_INET, SOCK_STREAM, 0);

        if (handle < 0) return INVALID_SOCKET;

        int reuse = 1;
        ::setsockopt(handle, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

        sockaddr_in address;
        std::memset(&address, 0, sizeof(address));
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(static_cast<Types::U16>(hostPort));

        int local = handle;

        if (::bind(handle, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
        {
            CloseSocket(local);
            return INVALID_SOCKET;
        }

        if (::listen(handle, 1) != 0)
        {
            CloseSocket(local);
            return INVALID_SOCKET;
        }

        const int flags = ::fcntl(handle, F_GETFL, 0);
        if (flags >= 0) ::fcntl(handle, F_SETFL, flags | O_NONBLOCK);

        return handle;
    }

    void ServiceAccept(Types::U32 port)
    {
        if (runtime.listeners[port] == INVALID_SOCKET) return;

        const int accepted = ::accept(runtime.listeners[port], nullptr, nullptr);

        if (accepted < 0) return;

#ifdef SO_NOSIGPIPE
        const int enabled = 1;
        ::setsockopt(accepted, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
#endif

        const int flags = ::fcntl(accepted, F_GETFL, 0);
        if (flags >= 0) ::fcntl(accepted, F_SETFL, flags | O_NONBLOCK);

        int nodelay = 1;
        ::setsockopt(accepted, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

        int previous = runtime.connections[port].exchange(accepted, std::memory_order_acq_rel);

        CloseSocket(previous);

        LOG_INFO(Log::Category::Device, "adbpipe: host connected to port %u (tcp %u)", port, runtime.hostPorts[port]);
    }

    void ServiceReceive(Types::U32 port)
    {
        const int handle = runtime.connections[port].load(std::memory_order_acquire);

        if (handle == INVALID_SOCKET) return;

        Types::U8 buffer[TRANSFER_CHUNK_BYTES];

        Acquire();
        Types::U32 space = AdbPipe::RING_BYTES - runtime.ports[port].rxCount;
        Release();

        if (space == 0) return;
        if (space > TRANSFER_CHUNK_BYTES) space = TRANSFER_CHUNK_BYTES;

        const ssize_t received = ::recv(handle, buffer, space, 0);

        if (received == 0)
        {
            DropConnection(port);
            LOG_INFO(Log::Category::Device, "adbpipe: host closed port %u", port);
            return;
        }

        if (received < 0)
        {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) DropConnection(port);
            return;
        }

        Acquire();

        for (ssize_t index = 0; index < received; ++index)
        {
            PushReceiveByteLocked(runtime.ports[port], buffer[index]);
        }

        UpdateInterruptLocked(port);
        Release();
    }

    void ServiceTransmit(Types::U32 port)
    {
#ifdef MSG_NOSIGNAL
        constexpr int SEND_FLAGS = MSG_NOSIGNAL;
#else
        constexpr int SEND_FLAGS = 0;
#endif
        const int handle = runtime.connections[port].load(std::memory_order_acquire);

        Types::U8 buffer[TRANSFER_CHUNK_BYTES];
        Types::U32 count = 0;

        Acquire();

        while (count < TRANSFER_CHUNK_BYTES)
        {
            Types::U8 value = 0;

            if (!PopTransmitByteLocked(runtime.ports[port], value)) break;

            buffer[count] = value;
            ++count;
        }

        Release();

        if (count == 0) return;
        if (handle == INVALID_SOCKET) return;

        Types::U32 offset = 0;

        while (offset < count && workerRunning.load(std::memory_order_acquire))
        {
            const ssize_t sent = ::send(handle, buffer + offset, count - offset, SEND_FLAGS);

            if (sent > 0)
            {
                offset += static_cast<Types::U32>(sent);
                continue;
            }

            if (sent < 0 && errno == EINTR) continue;

            if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            {
                pollfd waiter;
                waiter.fd = handle;
                waiter.events = POLLOUT;
                waiter.revents = 0;

                const int ready = ::poll(&waiter, 1, POLL_TIMEOUT_MILLISECONDS);

                if ((ready < 0 && errno != EINTR) || (ready > 0 && (waiter.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0))
                {
                    DropConnection(port);
                    return;
                }

                continue;
            }

            DropConnection(port);
            return;
        }
    }

    void WorkerMain()
    {
        while (workerRunning.load(std::memory_order_acquire))
        {
            pollfd waiters[AdbPipe::PORT_COUNT * 2];
            Types::U32 waiterCount = 0;
            Types::U32 listenerIndex[AdbPipe::PORT_COUNT];
            Types::U32 connectionIndex[AdbPipe::PORT_COUNT];

            for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
            {
                listenerIndex[port] = AdbPipe::PORT_COUNT * 2;
                connectionIndex[port] = AdbPipe::PORT_COUNT * 2;

                if (runtime.listeners[port] != INVALID_SOCKET)
                {
                    waiters[waiterCount].fd = runtime.listeners[port];
                    waiters[waiterCount].events = POLLIN;
                    waiters[waiterCount].revents = 0;
                    listenerIndex[port] = waiterCount;
                    ++waiterCount;
                }

                const int handle = runtime.connections[port].load(std::memory_order_acquire);

                if (handle != INVALID_SOCKET)
                {
                    waiters[waiterCount].fd = handle;
                    waiters[waiterCount].events = POLLIN;
                    waiters[waiterCount].revents = 0;
                    connectionIndex[port] = waiterCount;
                    ++waiterCount;
                }
            }

            if (waiterCount != 0) ::poll(waiters, waiterCount, POLL_TIMEOUT_MILLISECONDS);
            else std::this_thread::sleep_for(std::chrono::milliseconds(POLL_TIMEOUT_MILLISECONDS));

            for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
            {
                if (listenerIndex[port] < waiterCount && (waiters[listenerIndex[port]].revents & POLLIN) != 0)
                {
                    ServiceAccept(port);
                }

                if (connectionIndex[port] < waiterCount)
                {
                    const short revents = waiters[connectionIndex[port]].revents;

                    if ((revents & POLLIN) != 0)
                    {
                        ServiceReceive(port);
                    }

                    if ((revents & (POLLHUP | POLLERR | POLLNVAL)) != 0)
                    {
                        DropConnection(port);
                    }
                }

                ServiceTransmit(port);
            }
        }
    }

    const char* const GUEST_DEBUG_PROP =
        "ro.console.enable=1\n"
        "ro.debuggable=1\n";

    struct OverlayFile
    {
        const char* name;
        const char* text;
        Types::U32 mode;
    };

    Types::U8 hostKey[AdbPipe::ADB_KEY_MAX_BYTES + 1];
    Types::U32 hostKeyLength = 0;
    bool hostKeyLoaded = false;
    bool hostTransportRequested = false;

    void LoadHostKey()
    {
        hostKeyLoaded = true;
        hostKeyLength = 0;
        hostKey[0] = 0;

        char path[512];

        if (!AdbPipe::HostKeyPath(path, sizeof(path))) return;

        const int descriptor = ::open(path, O_RDONLY);

        if (descriptor < 0) return;

        Types::U32 total = 0;

        while (total < AdbPipe::ADB_KEY_MAX_BYTES)
        {
            const ssize_t read = ::read(descriptor, hostKey + total, AdbPipe::ADB_KEY_MAX_BYTES - total);

            if (read > 0)
            {
                total += static_cast<Types::U32>(read);
                continue;
            }

            if (read < 0 && errno == EINTR) continue;

            break;
        }

        ::close(descriptor);

        if (total == 0) return;

        hostKeyLength = total;
        hostKey[hostKeyLength] = 0;
    }

    const Types::U8* HostKeyBytes(Types::U32& length)
    {
        if (!hostKeyLoaded) LoadHostKey();

        length = hostKeyLength;

        return hostKey;
    }

    void WriteHexField(Types::U8* destination, Types::U32 value)
    {
        static const char DIGITS[] = "0123456789ABCDEF";

        for (Types::U32 index = 0; index < AdbPipe::CPIO_FIELD_DIGITS; ++index)
        {
            const Types::U32 shift = (AdbPipe::CPIO_FIELD_DIGITS - 1 - index) * 4;

            destination[index] = static_cast<Types::U8>(DIGITS[(value >> shift) & 0xFu]);
        }
    }

    Types::U32 AlignUpTo4(Types::U32 value)
    {
        return (value + 3u) & ~3u;
    }

    Types::U32 EmitCpioEntry(Types::U8* destination, Types::U32 capacity, Types::U32 offset, const char* name, Types::U32 mode,
                             Types::U32 inode, const Types::U8* body, Types::U32 bodyLength)
    {
        if (!destination || !name || (bodyLength != 0 && !body)) return 0;

        const size_t nameLength = std::strlen(name) + 1;

        if (nameLength > ~Types::U32(0) - AdbPipe::CPIO_HEADER_BYTES - 3 || bodyLength > ~Types::U32(0) - 3) return 0;

        const Types::U32 headerSpan = AlignUpTo4(AdbPipe::CPIO_HEADER_BYTES + static_cast<Types::U32>(nameLength));
        const Types::U32 bodySpan = AlignUpTo4(bodyLength);
        const Types::U64 total = Types::U64(headerSpan) + bodySpan;

        if (offset > capacity || total > capacity - offset) return 0;

        Types::U8* entry = destination + offset;

        std::memset(entry, 0, headerSpan + bodySpan);
        std::memcpy(entry, AdbPipe::CPIO_MAGIC, 6);

        const Types::U32 fields[13] = { inode, mode, 0, 0, 1, 0, bodyLength, 0, 0, 0, 0, static_cast<Types::U32>(nameLength), 0 };

        for (Types::U32 index = 0; index < 13; ++index)
        {
            WriteHexField(entry + 6 + index * AdbPipe::CPIO_FIELD_DIGITS, fields[index]);
        }

        std::memcpy(entry + AdbPipe::CPIO_HEADER_BYTES, name, nameLength);

        if (bodyLength != 0) std::memcpy(entry + headerSpan, body, bodyLength);

        return headerSpan + bodySpan;
    }

    Types::U32 EnvironmentPortBase()
    {
        const char* text = std::getenv(AdbPipe::HOST_PORT_ENV);

        if (!text || text[0] == 0) return AdbPipe::DEFAULT_HOST_PORT_BASE;

        char* end = nullptr;
        const unsigned long parsed = std::strtoul(text, &end, 10);

        if (end == text || parsed == 0 || parsed > 65000) return AdbPipe::DEFAULT_HOST_PORT_BASE;

        return static_cast<Types::U32>(parsed);
    }

    bool EnvironmentEnabled()
    {
        const char* text = std::getenv(AdbPipe::ENABLE_ENV);

        if (!text || text[0] == 0) return hostTransportRequested;

        return !(text[0] == '0' && text[1] == 0);
    }

    bool EnvironmentBootstrapRequested()
    {
        const char* text = std::getenv(AdbPipe::BOOTSTRAP_ENV);

        return text != nullptr && text[0] != 0;
    }

    void LoadBootstrap()
    {
        const char* text = std::getenv(AdbPipe::BOOTSTRAP_ENV);

        if (!text || text[0] == 0) text = AdbPipe::DEFAULT_BOOTSTRAP;

        Types::U32 length = 0;

        while (text[length] != 0 && length < AdbPipe::BOOTSTRAP_BYTES - 2) ++length;

        std::memcpy(runtime.bootstrap, text, length);

        if (length == 0 || runtime.bootstrap[length - 1] != '\n')
        {
            runtime.bootstrap[length] = '\n';
            ++length;
        }

        runtime.bootstrap[length] = 0;
        runtime.bootstrapLength = length;
    }
}

AdbPipe::Config AdbPipe::DefaultConfig()
{
    AdbPipe::Config config;

    config.base[AdbPipe::SHELL_PORT] = AdbPipe::PORT0_BASE;
    config.base[AdbPipe::STREAM_PORT] = AdbPipe::PORT1_BASE;
    config.interruptId[AdbPipe::SHELL_PORT] = AdbPipe::PORT0_INTERRUPT;
    config.interruptId[AdbPipe::STREAM_PORT] = AdbPipe::PORT1_INTERRUPT;
    config.hostPortBase = EnvironmentPortBase();
    config.registerMmio = true;
    config.listenOnHost = EnvironmentEnabled();
    config.injectBootstrap = EnvironmentEnabled() && EnvironmentBootstrapRequested();

    return config;
}

void AdbPipe::SetHostTransport(bool enabled)
{
    hostTransportRequested = enabled;
}

bool AdbPipe::HostTransportEnabled()
{
    return hostTransportRequested;
}

bool AdbPipe::HostKeyPath(char* destination, Types::U32 capacity)
{
    if (!destination || capacity == 0) return false;

    destination[0] = 0;

    const char* home = std::getenv("HOME");

    if (!home || home[0] == 0) return false;

    const size_t homeLength = std::strlen(home);
    const size_t tailLength = std::strlen(AdbPipe::HOST_KEY_RELATIVE_PATH);

    if (homeLength > capacity || tailLength >= capacity - homeLength) return false;

    std::memcpy(destination, home, homeLength);
    std::memcpy(destination + homeLength, AdbPipe::HOST_KEY_RELATIVE_PATH, tailLength + 1);

    return true;
}

Types::U32 AdbPipe::BuildRamdiskOverlay(Types::U8* destination, Types::U32 capacity)
{
    if (!destination || capacity == 0) return 0;

    Types::U32 keyLength = 0;
    const Types::U8* key = HostKeyBytes(keyLength);

    const OverlayFile files[AdbPipe::RAMDISK_OVERLAY_FILE_COUNT] = {
        { "adb_debug.prop", GUEST_DEBUG_PROP, AdbPipe::CPIO_MODE_FILE },
        { "adb_keys", nullptr, AdbPipe::CPIO_MODE_FILE },
        { "force_debuggable", "", AdbPipe::CPIO_MODE_FILE }
    };

    const Types::U32 prefixLength = static_cast<Types::U32>(std::strlen(AdbPipe::FIRST_STAGE_PREFIX));
    Types::U32 offset = 0;
    Types::U32 inode = 1;

    for (Types::U32 pass = 0; pass < 2; ++pass)
    {
        for (Types::U32 index = 0; index < AdbPipe::RAMDISK_OVERLAY_FILE_COUNT; ++index)
        {
            char name[128];
            Types::U32 nameLength = 0;

            if (pass == 1)
            {
                std::memcpy(name, AdbPipe::FIRST_STAGE_PREFIX, prefixLength);
                nameLength = prefixLength;
            }

            const Types::U32 leaf = static_cast<Types::U32>(std::strlen(files[index].name));

            if (nameLength + leaf + 1 > sizeof(name)) return 0;

            std::memcpy(name + nameLength, files[index].name, leaf + 1);

            const Types::U8* body = files[index].text ? reinterpret_cast<const Types::U8*>(files[index].text) : key;
            const Types::U32 bodyLength =
                files[index].text ? static_cast<Types::U32>(std::strlen(files[index].text)) : keyLength;

            const Types::U32 written =
                EmitCpioEntry(destination, capacity, offset, name, files[index].mode, inode, body, bodyLength);

            if (written == 0) return 0;

            offset = offset + written;
            inode = inode + 1;
        }
    }

    const Types::U32 trailer =
        EmitCpioEntry(destination, capacity, offset, AdbPipe::CPIO_TRAILER_NAME, 0, 0, nullptr, 0);

    if (trailer == 0) return 0;

    return offset + trailer;
}

Types::Status AdbPipe::Initialise(const AdbPipe::Config& config)
{
    if (initialised || worker) AdbPipe::Shutdown();

    activeConfig = config;

    for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
    {
        runtime.lines[port] = Irq::INVALID_LINE;
        runtime.listeners[port] = INVALID_SOCKET;
        runtime.connections[port].store(INVALID_SOCKET, std::memory_order_release);
        runtime.hostPorts[port] = config.hostPortBase + port;
    }

    LoadBootstrap();

    Acquire();
    ClearAllLocked();
    Release();

    for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
    {
        runtime.lines[port] = Irq::Allocate(Gic::SPI_BASE + config.interruptId[port],
                                            port == AdbPipe::SHELL_PORT ? "adbpipe0" : "adbpipe1");

        if (runtime.lines[port] == Irq::INVALID_LINE)
        {
            LOG_WARN(Log::Category::Device, "adbpipe: no interrupt line available for port %u", port);
        }
    }

    if (config.registerMmio)
    {
        for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
        {
            Mmio::Region region;
            region.base = config.base[port];
            region.size = AdbPipe::REGION_SIZE;
            region.read = MmioRead;
            region.write = MmioWrite;
            region.context = reinterpret_cast<void*>(static_cast<Types::U64>(port));
            region.name = port == AdbPipe::SHELL_PORT ? "adbpipe0" : "adbpipe1";

            const Types::Status status = Mmio::Register(region);

            if (!Types::IsOk(status))
            {
                LOG_ERROR(Log::Category::Device, "adbpipe: mmio registration failed for port %u (%s)", port,
                          Types::StatusName(status));
                return status;
            }
        }
    }

    if (config.listenOnHost)
    {
        for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
        {
            runtime.listeners[port] = OpenListener(runtime.hostPorts[port]);

            if (runtime.listeners[port] == INVALID_SOCKET)
            {
                LOG_WARN(Log::Category::Device, "adbpipe: could not listen on 127.0.0.1:%u, port %u is guest only",
                         runtime.hostPorts[port], port);
            }
            else
            {
                LOG_INFO(Log::Category::Device, "adbpipe: port %u listening on 127.0.0.1:%u", port,
                         runtime.hostPorts[port]);
            }
        }

        workerRunning.store(true, std::memory_order_release);
        worker = new std::thread(WorkerMain);
    }

    initialised = true;

    LOG_INFO(Log::Category::Device, "adbpipe: geni uart at 0x%llx irq %u and 0x%llx irq %u",
             static_cast<unsigned long long>(config.base[0]), config.interruptId[0],
             static_cast<unsigned long long>(config.base[1]), config.interruptId[1]);

    return Types::Status::Ok;
}

void AdbPipe::Shutdown()
{
    workerRunning.store(false, std::memory_order_release);

    if (worker)
    {
        if (worker->joinable()) worker->join();

        delete worker;
        worker = nullptr;
    }

    for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
    {
        DropConnection(port);
        CloseSocket(runtime.listeners[port]);

        if (runtime.lines[port] != Irq::INVALID_LINE) Irq::SetLevel(runtime.lines[port], false);

        runtime.lines[port] = Irq::INVALID_LINE;
    }

    Acquire();
    ClearAllLocked();
    Release();

    initialised = false;
}

void AdbPipe::Reset()
{
    Acquire();
    ClearAllLocked();

    for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
    {
        UpdateInterruptLocked(port);
    }

    Release();
}

bool AdbPipe::IsInitialised()
{
    return initialised;
}

Types::U32 AdbPipe::RegionCount()
{
    return AdbPipe::PORT_COUNT;
}

Irq::Line AdbPipe::InterruptLine(Types::U32 port)
{
    if (!ValidPort(port)) return Irq::INVALID_LINE;

    return runtime.lines[port];
}

bool AdbPipe::InterruptPending(Types::U32 port)
{
    if (!ValidPort(port)) return false;
    if (runtime.lines[port] == Irq::INVALID_LINE) return false;

    return Irq::CurrentLevel(runtime.lines[port]);
}

Types::U64 AdbPipe::Read(Types::U32 port, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    if (!ValidPort(port) || offset >= AdbPipe::REGION_SIZE)
    {
        status = Types::Status::Unmapped;
        return 0;
    }

    const Types::U64 aligned = offset & ~static_cast<Types::U64>(3);

    Acquire();
    const Types::U64 value = ReadLocked(port, aligned);
    Release();

    return value;
}

void AdbPipe::Write(Types::U32 port, Types::U64 offset, Types::U64 value, Types::AccessSize size,
                    Types::Status& status)
{
    status = Types::Status::Ok;

    if (!ValidPort(port) || offset >= AdbPipe::REGION_SIZE)
    {
        status = Types::Status::Unmapped;
        return;
    }

    const Types::U64 aligned = offset & ~static_cast<Types::U64>(3);

    Acquire();
    WriteLocked(port, aligned, static_cast<Types::U32>(value & 0xFFFFFFFFull));
    Release();
}

Types::U32 AdbPipe::PushReceive(Types::U32 port, const Types::U8* bytes, Types::U32 count)
{
    if (!ValidPort(port) || !bytes) return 0;

    Types::U32 accepted = 0;

    Acquire();

    while (accepted < count)
    {
        if (!PushReceiveByteLocked(runtime.ports[port], bytes[accepted])) break;

        ++accepted;
    }

    UpdateInterruptLocked(port);
    Release();

    return accepted;
}

Types::U32 AdbPipe::PopTransmit(Types::U32 port, Types::U8* bytes, Types::U32 capacity)
{
    if (!ValidPort(port) || !bytes) return 0;

    Types::U32 produced = 0;

    Acquire();

    while (produced < capacity)
    {
        Types::U8 value = 0;

        if (!PopTransmitByteLocked(runtime.ports[port], value)) break;

        bytes[produced] = value;
        ++produced;
    }

    Release();

    return produced;
}

Types::U32 AdbPipe::ReceiveCount(Types::U32 port)
{
    if (!ValidPort(port)) return 0;

    Acquire();
    const Types::U32 count = runtime.ports[port].rxCount;
    Release();

    return count;
}

Types::U32 AdbPipe::ReceiveSpace(Types::U32 port)
{
    if (!ValidPort(port)) return 0;

    Acquire();
    const Types::U32 count = AdbPipe::RING_BYTES - runtime.ports[port].rxCount;
    Release();

    return count;
}

Types::U32 AdbPipe::TransmitCount(Types::U32 port)
{
    if (!ValidPort(port)) return 0;

    Acquire();
    const Types::U32 count = runtime.ports[port].txCount;
    Release();

    return count;
}

Types::U64 AdbPipe::BytesToGuest(Types::U32 port)
{
    if (!ValidPort(port)) return 0;

    Acquire();
    const Types::U64 count = runtime.ports[port].bytesToGuest;
    Release();

    return count;
}

Types::U64 AdbPipe::BytesFromGuest(Types::U32 port)
{
    if (!ValidPort(port)) return 0;

    Acquire();
    const Types::U64 count = runtime.ports[port].bytesFromGuest;
    Release();

    return count;
}

Types::U32 AdbPipe::BootstrapInjections()
{
    Acquire();
    const Types::U32 count = runtime.bootstrapInjections;
    Release();

    return count;
}

const char* AdbPipe::BootstrapCommand()
{
    return runtime.bootstrap;
}

Types::U32 AdbPipe::HostPort(Types::U32 port)
{
    if (!ValidPort(port)) return 0;

    return runtime.hostPorts[port];
}

bool AdbPipe::HostConnected(Types::U32 port)
{
    if (!ValidPort(port)) return false;

    return runtime.connections[port].load(std::memory_order_acquire) != INVALID_SOCKET;
}

void AdbPipe::SaveState(AdbPipe::SavedState& state)
{
    Acquire();

    state.portCount = AdbPipe::PORT_COUNT;
    state.bootstrapInjections = runtime.bootstrapInjections;
    state.promptLength = runtime.promptLength;
    state.reserved = 0;

    std::memcpy(state.promptWindow, runtime.promptWindow, sizeof(state.promptWindow));

    for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
    {
        state.ports[port] = runtime.ports[port];
    }

    Release();
}

bool AdbPipe::RestoreState(const AdbPipe::SavedState& state)
{
    if (state.portCount != AdbPipe::PORT_COUNT) return false;
    if (state.promptLength > AdbPipe::PROMPT_WINDOW_BYTES) return false;
    if (state.bootstrapInjections > AdbPipe::BOOTSTRAP_MAX_INJECTIONS) return false;

    for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
    {
        const AdbPipe::PortState& saved = state.ports[port];

        if (saved.rxHead >= AdbPipe::RING_BYTES) return false;
        if (saved.rxTail >= AdbPipe::RING_BYTES) return false;
        if (saved.txHead >= AdbPipe::RING_BYTES) return false;
        if (saved.txTail >= AdbPipe::RING_BYTES) return false;
        if (saved.rxCount > AdbPipe::RING_BYTES) return false;
        if (saved.txCount > AdbPipe::RING_BYTES) return false;
        if (saved.interruptLevel > 1) return false;
    }

    Acquire();

    runtime.bootstrapInjections = state.bootstrapInjections;
    runtime.promptLength = state.promptLength;

    std::memcpy(runtime.promptWindow, state.promptWindow, sizeof(runtime.promptWindow));

    for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
    {
        runtime.ports[port] = state.ports[port];
        UpdateInterruptLocked(port);
    }

    Release();

    for (Types::U32 port = 0; port < AdbPipe::PORT_COUNT; ++port)
    {
        DropConnection(port);
    }

    return true;
}
