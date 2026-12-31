#include "Uart.hpp"

#include "Gic.hpp"

#include "Log.hpp"
#include "Mmio.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#include <pthread.h>

struct UartState
{
    Types::U32 geniStatus;
    Types::U32 mIrqStatus;
    Types::U32 mIrqEnable;
    Types::U32 sIrqStatus;
    Types::U32 sIrqEnable;
    Types::U32 txRemaining;
    Types::U32 txWatermark;
    Types::U32 rxWatermark;
    Types::U32 rxRfrWatermark;
    Types::U32 clkCfg;
    Types::U32 outputCtrl;
    Types::U32 clkSel;
    Types::U32 dmaModeEnable;
    Types::U32 mCmd0;
    Types::U32 sCmd0;
    Types::U8 rxFifo[Uart::RX_FIFO_DEPTH_BYTES];
    Types::U32 rxHead;
    Types::U32 rxTail;
    Types::U32 rxCount;
    char txLine[Uart::TX_LINE_BUFFER_BYTES];
    Types::U32 txLineLength;
    Types::U64 bytesTransmitted;
};

static UartState state;
static Uart::Config activeConfig;
static Irq::Line interruptLine = Irq::INVALID_LINE;
static std::atomic<bool> stateGuard{false};

static constexpr std::size_t OUTPUT_QUEUE_BYTES = 1u << 20;
static constexpr std::size_t OUTPUT_CHUNK_BYTES = 64u << 10;
static std::mutex gOutputMutex;
static std::condition_variable gOutputReady;
static std::condition_variable gOutputSpace;
static std::vector<char> gOutputQueue;
static std::size_t gOutputHead = 0;
static std::size_t gOutputUsed = 0;
static bool gOutputWriting = false;
static bool gOutputStop = false;
static bool gOutputRunning = false;
static std::thread gOutputThread;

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

static void ClearState()
{
    state.geniStatus = 0;
    state.mIrqStatus = Uart::M_CMD_DONE_EN;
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
    state.txLineLength = 0;
    state.bytesTransmitted = 0;

    for (Types::U32 index = 0; index < Uart::RX_FIFO_DEPTH_BYTES; ++index)
    {
        state.rxFifo[index] = 0;
    }
}

static void OutputLoop()
{
#ifdef __APPLE__
    pthread_setname_np("uart-out");
#else
    pthread_setname_np(pthread_self(), "uart-out");
#endif
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0);
#endif

    std::vector<char> chunk(OUTPUT_CHUNK_BYTES);
    std::unique_lock<std::mutex> lock(gOutputMutex);

    while (true)
    {
        gOutputReady.wait(lock, []() { return gOutputUsed != 0 || gOutputStop; });
        if (gOutputUsed == 0) break;

        const std::size_t contiguous = std::min(gOutputUsed, OUTPUT_QUEUE_BYTES - gOutputHead);
        const std::size_t length = std::min(contiguous, chunk.size());
        std::memcpy(chunk.data(), gOutputQueue.data() + gOutputHead, length);
        gOutputWriting = true;
        lock.unlock();

        std::fwrite(chunk.data(), 1, length, stdout);
        std::fflush(stdout);

        lock.lock();
        gOutputHead = (gOutputHead + length) % OUTPUT_QUEUE_BYTES;
        gOutputUsed -= length;
        gOutputWriting = false;
        gOutputSpace.notify_all();
    }

    gOutputWriting = false;
    gOutputSpace.notify_all();
}

static void DrainOutput()
{
    std::unique_lock<std::mutex> lock(gOutputMutex);
    gOutputSpace.wait(lock, []() { return !gOutputRunning || (gOutputUsed == 0 && !gOutputWriting); });
}

static void StopOutput()
{
    {
        std::lock_guard<std::mutex> lock(gOutputMutex);
        if (!gOutputRunning) return;
        gOutputStop = true;
    }
    gOutputReady.notify_all();
    if (gOutputThread.joinable()) gOutputThread.join();
    std::lock_guard<std::mutex> lock(gOutputMutex);
    gOutputRunning = false;
    gOutputSpace.notify_all();
}

static void StartOutput()
{
    std::lock_guard<std::mutex> lock(gOutputMutex);
    if (gOutputRunning) return;
    gOutputQueue.resize(OUTPUT_QUEUE_BYTES);
    gOutputHead = 0;
    gOutputUsed = 0;
    gOutputStop = false;
    gOutputRunning = true;
    gOutputThread = std::thread(OutputLoop);
    static bool registered = false;
    if (!registered) std::atexit(StopOutput);
    registered = true;
}

static void QueueOutput(const char* text, std::size_t length)
{
    std::unique_lock<std::mutex> lock(gOutputMutex);

    if (!gOutputRunning)
    {
        std::fwrite(text, 1, length, stdout);
        std::fflush(stdout);
        return;
    }

    while (length > 0)
    {
        gOutputSpace.wait(lock, []() { return gOutputUsed < OUTPUT_QUEUE_BYTES || !gOutputRunning; });
        if (!gOutputRunning)
        {
            std::fwrite(text, 1, length, stdout);
            std::fflush(stdout);
            return;
        }

        const std::size_t tail = (gOutputHead + gOutputUsed) % OUTPUT_QUEUE_BYTES;
        const std::size_t room = std::min(OUTPUT_QUEUE_BYTES - gOutputUsed, OUTPUT_QUEUE_BYTES - tail);
        const std::size_t copied = std::min(room, length);
        std::memcpy(gOutputQueue.data() + tail, text, copied);
        gOutputUsed += copied;
        text += copied;
        length -= copied;
        gOutputReady.notify_one();
    }
}

static void FlushLocked()
{
    if (state.txLineLength == 0) return;

    if (activeConfig.writeToStdout) QueueOutput(state.txLine, state.txLineLength);

    state.txLineLength = 0;
}

static bool InterruptPendingFor(Types::U32 mIrqStatus, Types::U32 mIrqEnable, Types::U32 sIrqStatus, Types::U32 sIrqEnable,
                                Types::U32 txWatermark)
{
    const Types::U32 mainStatus = mIrqStatus | (txWatermark != 0 ? Uart::M_TX_FIFO_WATERMARK_EN : 0u);
    return ((mainStatus & mIrqEnable) != 0) || ((sIrqStatus & sIrqEnable) != 0);
}

static void UpdateInterruptLocked()
{
    const bool pending = InterruptPendingFor(state.mIrqStatus, state.mIrqEnable, state.sIrqStatus, state.sIrqEnable, state.txWatermark);

    if (interruptLine != Irq::INVALID_LINE) Irq::SetLevel(interruptLine, pending);
}

static void EmitByteLocked(Types::U8 value)
{
    if (state.txLineLength >= Uart::TX_LINE_BUFFER_BYTES) FlushLocked();

    state.txLine[state.txLineLength] = static_cast<char>(value);
    ++state.txLineLength;
    ++state.bytesTransmitted;

    if (value == '\n' || state.txLineLength == Uart::TX_LINE_BUFFER_BYTES) FlushLocked();
}

static void WriteTxFifoLocked(Types::U32 value)
{
    for (Types::U32 index = 0; index < Uart::BYTES_PER_FIFO_WORD; ++index)
    {
        const Types::U8 byte = static_cast<Types::U8>((value >> (index * 8)) & 0xFFu);

        if (state.txRemaining != 0) --state.txRemaining;
        else if (byte == 0) continue;

        EmitByteLocked(byte);
    }

    if (state.txRemaining == 0)
    {
        state.geniStatus &= ~Uart::M_GENI_CMD_ACTIVE;
        state.mIrqStatus |= Uart::M_CMD_DONE_EN;
    }
    state.mIrqStatus |= Uart::M_TX_FIFO_WATERMARK_EN;

    UpdateInterruptLocked();
}

static Types::U32 ReadRxFifoLocked()
{
    Types::U32 value = 0;

    for (Types::U32 index = 0; index < Uart::BYTES_PER_FIFO_WORD && state.rxCount != 0; ++index)
    {
        value |= static_cast<Types::U32>(state.rxFifo[state.rxHead]) << (index * 8);
        state.rxHead = (state.rxHead + 1) % Uart::RX_FIFO_DEPTH_BYTES;
        --state.rxCount;
    }

    if (state.rxCount == 0) state.sIrqStatus &= ~(Uart::S_RX_FIFO_WATERMARK_EN | Uart::S_RX_FIFO_LAST_EN);

    UpdateInterruptLocked();

    return value;
}

static Types::U32 RxFifoStatusLocked()
{
    if (state.rxCount == 0) return 0;

    const Types::U32 fullWords = state.rxCount / Uart::BYTES_PER_FIFO_WORD;
    const Types::U32 partial = state.rxCount % Uart::BYTES_PER_FIFO_WORD;

    if (partial == 0) return fullWords & Uart::RX_FIFO_WC_MASK;

    Types::U32 value = (fullWords + 1) & Uart::RX_FIFO_WC_MASK;
    value |= Uart::RX_LAST;
    value |= (partial << Uart::RX_LAST_BYTE_VALID_SHIFT) & Uart::RX_LAST_BYTE_VALID_MASK;

    return value;
}

static Types::U64 ReadLocked(Types::U64 offset)
{
    if (offset >= Uart::SE_GENI_TX_FIFO && offset < Uart::SE_GENI_TX_FIFO_END) return 0;
    if (offset >= Uart::SE_GENI_RX_FIFO && offset < Uart::SE_GENI_RX_FIFO_END) return ReadRxFifoLocked();

    switch (offset)
    {
        case Uart::SE_GENI_STATUS:
            return state.geniStatus;
        case Uart::SE_GENI_M_IRQ_STATUS:
            return state.mIrqStatus | Uart::M_TX_FIFO_WATERMARK_EN;
        case Uart::SE_GENI_M_IRQ_EN:
            return state.mIrqEnable;
        case Uart::SE_GENI_M_CMD0:
            return state.mCmd0;
        case Uart::SE_GENI_M_CMD_CTRL_REG:
            return 0;
        case Uart::SE_GENI_S_IRQ_STATUS:
            return state.sIrqStatus;
        case Uart::SE_GENI_S_IRQ_EN:
            return state.sIrqEnable;
        case Uart::SE_GENI_S_CMD0:
            return state.sCmd0;
        case Uart::SE_GENI_S_CMD_CTRL_REG:
            return 0;
        case Uart::SE_GENI_TX_FIFO_STATUS:
            return 0;
        case Uart::SE_GENI_RX_FIFO_STATUS:
            return RxFifoStatusLocked();
        case Uart::SE_GENI_TX_WATERMARK_REG:
            return state.txWatermark;
        case Uart::SE_GENI_RX_WATERMARK_REG:
            return state.rxWatermark;
        case Uart::SE_GENI_RX_RFR_WATERMARK_REG:
            return state.rxRfrWatermark;
        case Uart::GENI_FW_REVISION_RO:
            return Uart::FW_REVISION_VALUE;
        case Uart::GENI_IF_DISABLE_RO:
            return 0;
        case Uart::SE_HW_PARAM_0:
            return Uart::HW_PARAM_0_VALUE;
        case Uart::SE_HW_PARAM_1:
            return Uart::HW_PARAM_1_VALUE;
        case Uart::GENI_SER_M_CLK_CFG:
        case Uart::GENI_SER_S_CLK_CFG:
            return state.clkCfg;
        case Uart::GENI_OUTPUT_CTRL:
            return state.outputCtrl;
        case Uart::SE_GENI_CLK_SEL:
            return state.clkSel;
        case Uart::SE_GENI_DMA_MODE_EN:
            return state.dmaModeEnable;
        case Uart::SE_GENI_IOS:
        case Uart::SE_GENI_M_GP_LENGTH:
        case Uart::GENI_FORCE_DEFAULT_REG:
        case Uart::SE_DMA_TX_IRQ_STAT:
        case Uart::SE_DMA_RX_IRQ_STAT:
        case Uart::SE_DMA_TX_IRQ_EN:
        case Uart::SE_DMA_RX_IRQ_EN:
            return 0;
        default:
            break;
    }

    LOG_DEBUG(Log::Category::Device, "uart: unmodelled read @ 0x%llx", static_cast<unsigned long long>(offset));

    return 0;
}

static void WriteLocked(Types::U64 offset, Types::U32 value)
{
    if (offset >= Uart::SE_GENI_TX_FIFO && offset < Uart::SE_GENI_TX_FIFO_END)
    {
        WriteTxFifoLocked(value);
        return;
    }

    if (offset >= Uart::SE_GENI_RX_FIFO && offset < Uart::SE_GENI_RX_FIFO_END) return;

    switch (offset)
    {
        case Uart::SE_GENI_M_CMD0:
            state.mCmd0 = value;
            state.geniStatus |= Uart::M_GENI_CMD_ACTIVE;
            state.mIrqStatus &= ~Uart::M_CMD_DONE_EN;
            UpdateInterruptLocked();
            return;
        case Uart::SE_GENI_M_CMD_CTRL_REG:
            if (value & Uart::GENI_CMD_CANCEL)
            {
                state.geniStatus &= ~Uart::M_GENI_CMD_ACTIVE;
                state.mIrqStatus |= Uart::M_CMD_CANCEL_EN;
            }
            if (value & Uart::GENI_CMD_ABORT)
            {
                state.geniStatus &= ~Uart::M_GENI_CMD_ACTIVE;
                state.mIrqStatus |= Uart::M_CMD_ABORT_EN;
            }
            if (value & Uart::GENI_CMD_DISABLE) state.geniStatus &= ~Uart::M_GENI_CMD_ACTIVE;
            UpdateInterruptLocked();
            return;
        case Uart::SE_GENI_S_CMD0:
            state.sCmd0 = value;
            state.geniStatus |= Uart::S_GENI_CMD_ACTIVE;
            UpdateInterruptLocked();
            return;
        case Uart::SE_GENI_S_CMD_CTRL_REG:
            if (value & Uart::GENI_CMD_CANCEL)
            {
                state.geniStatus &= ~Uart::S_GENI_CMD_ACTIVE;
                state.sIrqStatus |= Uart::S_CMD_CANCEL_EN;
            }
            if (value & Uart::GENI_CMD_ABORT)
            {
                state.geniStatus &= ~Uart::S_GENI_CMD_ACTIVE;
                state.sIrqStatus |= Uart::S_CMD_ABORT_EN;
            }
            if (value & Uart::GENI_CMD_DISABLE) state.geniStatus &= ~Uart::S_GENI_CMD_ACTIVE;
            UpdateInterruptLocked();
            return;
        case Uart::SE_GENI_M_IRQ_EN:
            state.mIrqEnable = value;
            UpdateInterruptLocked();
            return;
        case Uart::SE_GENI_M_IRQ_CLEAR:
            state.mIrqStatus &= ~value;
            UpdateInterruptLocked();
            return;
        case Uart::SE_GENI_S_IRQ_EN:
            state.sIrqEnable = value;
            UpdateInterruptLocked();
            return;
        case Uart::SE_GENI_S_IRQ_CLEAR:
            state.sIrqStatus &= ~value;
            UpdateInterruptLocked();
            return;
        case Uart::SE_UART_TX_TRANS_LEN:
            state.txRemaining = value & Uart::TX_TRANS_LEN_MASK;
            return;
        case Uart::SE_GENI_TX_WATERMARK_REG:
            state.txWatermark = value;
            UpdateInterruptLocked();
            return;
        case Uart::SE_GENI_RX_WATERMARK_REG:
            state.rxWatermark = value;
            return;
        case Uart::SE_GENI_RX_RFR_WATERMARK_REG:
            state.rxRfrWatermark = value;
            return;
        case Uart::GENI_SER_M_CLK_CFG:
        case Uart::GENI_SER_S_CLK_CFG:
            state.clkCfg = value;
            return;
        case Uart::GENI_OUTPUT_CTRL:
            state.outputCtrl = value;
            return;
        case Uart::SE_GENI_CLK_SEL:
            state.clkSel = value;
            return;
        case Uart::SE_GENI_DMA_MODE_EN:
            state.dmaModeEnable = value;
            return;
        case Uart::GENI_FORCE_DEFAULT_REG:
        case Uart::SE_UART_TX_TRANS_CFG:
        case Uart::SE_UART_TX_WORD_LEN:
        case Uart::SE_UART_TX_STOP_BIT_LEN:
        case Uart::SE_UART_RX_TRANS_CFG:
        case Uart::SE_UART_RX_WORD_LEN:
        case Uart::SE_UART_RX_STALE_CNT:
        case Uart::SE_UART_TX_PARITY_CFG:
        case Uart::SE_UART_RX_PARITY_CFG:
        case Uart::SE_UART_MANUAL_RFR:
        case Uart::SE_UART_LOOPBACK_CFG:
        case Uart::SE_UART_IO_MACRO_CTRL:
        case Uart::SE_DMA_TX_IRQ_CLR:
        case Uart::SE_DMA_RX_IRQ_CLR:
        case Uart::SE_DMA_TX_IRQ_EN:
        case Uart::SE_DMA_RX_IRQ_EN:
            return;
        default:
            break;
    }

    LOG_DEBUG(Log::Category::Device, "uart: unmodelled write @ 0x%llx = 0x%llx", static_cast<unsigned long long>(offset),
              static_cast<unsigned long long>(value));
}

static Types::U64 MmioRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    return Uart::Read(offset, size, status);
}

static void MmioWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    Uart::Write(offset, value, size, status);
}

Uart::Config Uart::DefaultConfig()
{
    Uart::Config config;
    config.base = Uart::SM8550_UART0_BASE;
    config.interruptId = Uart::SM8550_UART0_INTERRUPT;
    config.registerMmio = true;
    config.writeToStdout = true;

    return config;
}

Types::Status Uart::Initialise(const Uart::Config& config)
{
    activeConfig = config;

    AcquireGuard();
    ClearState();
    ReleaseGuard();

    if (config.writeToStdout) StartOutput();

    interruptLine = Irq::Allocate(Gic::SPI_BASE + config.interruptId, "uart0");
    if (interruptLine == Irq::INVALID_LINE) LOG_WARN(Log::Category::Device, "uart: no interrupt line available");

    if (config.registerMmio)
    {
        Mmio::Region region;
        region.base = config.base;
        region.size = Uart::REGION_SIZE;
        region.read = MmioRead;
        region.write = MmioWrite;
        region.context = nullptr;
        region.name = "uart0";
        region.concurrent = true;

        const Types::Status status = Mmio::Register(region);
        if (!Types::IsOk(status))
        {
            LOG_ERROR(Log::Category::Device, "uart: mmio registration failed (%s)", Types::StatusName(status));
            return status;
        }
    }

    LOG_INFO(Log::Category::Device, "uart: geni serial at 0x%llx irq %u", static_cast<unsigned long long>(config.base),
             config.interruptId);

    return Types::Status::Ok;
}

void Uart::Shutdown()
{
    AcquireGuard();
    FlushLocked();
    ClearState();
    ReleaseGuard();
    DrainOutput();

    if (interruptLine != Irq::INVALID_LINE) Irq::SetLevel(interruptLine, false);

    interruptLine = Irq::INVALID_LINE;
}

void Uart::Reset()
{
    AcquireGuard();
    FlushLocked();
    ClearState();
    UpdateInterruptLocked();
    ReleaseGuard();
}

Irq::Line Uart::InterruptLine()
{
    return interruptLine;
}

bool Uart::InterruptPending()
{
    if (interruptLine == Irq::INVALID_LINE) return false;

    return Irq::CurrentLevel(interruptLine);
}

Types::U64 Uart::Read(Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    if (offset >= Uart::REGION_SIZE)
    {
        status = Types::Status::Unmapped;
        return 0;
    }

    const Types::U64 alignedOffset = offset & ~static_cast<Types::U64>(3);

    AcquireGuard();
    const Types::U64 value = ReadLocked(alignedOffset);
    ReleaseGuard();

    return value;
}

void Uart::Write(Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    if (offset >= Uart::REGION_SIZE)
    {
        status = Types::Status::Unmapped;
        return;
    }

    const Types::U64 alignedOffset = offset & ~static_cast<Types::U64>(3);

    AcquireGuard();
    WriteLocked(alignedOffset, static_cast<Types::U32>(value & 0xFFFFFFFFull));
    ReleaseGuard();
}

Types::U32 Uart::PushReceive(const Types::U8* bytes, Types::U32 count)
{
    if (!bytes) return 0;
    if (count == 0) return 0;

    AcquireGuard();

    Types::U32 accepted = 0;
    while (accepted < count && state.rxCount < Uart::RX_FIFO_DEPTH_BYTES)
    {
        state.rxFifo[state.rxTail] = bytes[accepted];
        state.rxTail = (state.rxTail + 1) % Uart::RX_FIFO_DEPTH_BYTES;
        ++state.rxCount;
        ++accepted;
    }

    if (state.rxCount != 0) state.sIrqStatus |= Uart::S_RX_FIFO_WATERMARK_EN;

    UpdateInterruptLocked();
    ReleaseGuard();

    return accepted;
}

Types::U32 Uart::ReceiveCount()
{
    AcquireGuard();
    const Types::U32 count = state.rxCount;
    ReleaseGuard();

    return count;
}

Types::U32 Uart::ReceiveSpace()
{
    AcquireGuard();
    const Types::U32 space = Uart::RX_FIFO_DEPTH_BYTES - state.rxCount;
    ReleaseGuard();

    return space;
}

void Uart::Flush()
{
    AcquireGuard();
    FlushLocked();
    ReleaseGuard();
    DrainOutput();
}

Types::U64 Uart::BytesTransmitted()
{
    AcquireGuard();
    const Types::U64 count = state.bytesTransmitted;
    ReleaseGuard();

    return count;
}

void Uart::SaveState(Uart::SavedState& saved)
{
    AcquireGuard();

    saved.bytesTransmitted = state.bytesTransmitted;
    saved.geniStatus = state.geniStatus;
    saved.mIrqStatus = state.mIrqStatus;
    saved.mIrqEnable = state.mIrqEnable;
    saved.sIrqStatus = state.sIrqStatus;
    saved.sIrqEnable = state.sIrqEnable;
    saved.txRemaining = state.txRemaining;
    saved.txWatermark = state.txWatermark;
    saved.rxWatermark = state.rxWatermark;
    saved.rxRfrWatermark = state.rxRfrWatermark;
    saved.clkCfg = state.clkCfg;
    saved.outputCtrl = state.outputCtrl;
    saved.clkSel = state.clkSel;
    saved.dmaModeEnable = state.dmaModeEnable;
    saved.mCmd0 = state.mCmd0;
    saved.sCmd0 = state.sCmd0;
    saved.rxHead = state.rxHead;
    saved.rxTail = state.rxTail;
    saved.rxCount = state.rxCount;
    saved.txLineLength = state.txLineLength;

    const bool pending = InterruptPendingFor(state.mIrqStatus, state.mIrqEnable, state.sIrqStatus, state.sIrqEnable, state.txWatermark);

    saved.interruptLevel = pending ? 1u : 0u;

    for (Types::U32 index = 0; index < Uart::RX_FIFO_DEPTH_BYTES; ++index) saved.rxFifo[index] = state.rxFifo[index];

    for (Types::U32 index = 0; index < Uart::TX_LINE_BUFFER_BYTES; ++index)
    {
        saved.txLine[index] = index < state.txLineLength ? static_cast<Types::U8>(state.txLine[index]) : Types::U8(0);
    }

    ReleaseGuard();
}

bool Uart::RestoreState(const Uart::SavedState& saved)
{
    if (saved.rxHead >= Uart::RX_FIFO_DEPTH_BYTES) return false;
    if (saved.rxTail >= Uart::RX_FIFO_DEPTH_BYTES) return false;
    if (saved.rxCount > Uart::RX_FIFO_DEPTH_BYTES) return false;
    if (saved.txLineLength >= Uart::TX_LINE_BUFFER_BYTES) return false;

    AcquireGuard();

    const bool pending = InterruptPendingFor(saved.mIrqStatus, saved.mIrqEnable, saved.sIrqStatus, saved.sIrqEnable, saved.txWatermark);
    const bool line = interruptLine != Irq::INVALID_LINE && Irq::CurrentLevel(interruptLine);
    const bool agreed = interruptLine == Irq::INVALID_LINE || line == pending;

    if (!agreed || pending != (saved.interruptLevel != 0))
    {
        ReleaseGuard();
        return false;
    }

    state.bytesTransmitted = saved.bytesTransmitted;
    state.geniStatus = saved.geniStatus;
    state.mIrqStatus = saved.mIrqStatus;
    state.mIrqEnable = saved.mIrqEnable;
    state.sIrqStatus = saved.sIrqStatus;
    state.sIrqEnable = saved.sIrqEnable;
    state.txRemaining = saved.txRemaining;
    state.txWatermark = saved.txWatermark;
    state.rxWatermark = saved.rxWatermark;
    state.rxRfrWatermark = saved.rxRfrWatermark;
    state.clkCfg = saved.clkCfg;
    state.outputCtrl = saved.outputCtrl;
    state.clkSel = saved.clkSel;
    state.dmaModeEnable = saved.dmaModeEnable;
    state.mCmd0 = saved.mCmd0;
    state.sCmd0 = saved.sCmd0;
    state.rxHead = saved.rxHead;
    state.rxTail = saved.rxTail;
    state.rxCount = saved.rxCount;
    state.txLineLength = saved.txLineLength;

    for (Types::U32 index = 0; index < Uart::RX_FIFO_DEPTH_BYTES; ++index) state.rxFifo[index] = saved.rxFifo[index];

    for (Types::U32 index = 0; index < Uart::TX_LINE_BUFFER_BYTES; ++index)
    {
        state.txLine[index] = static_cast<char>(saved.txLine[index]);
    }

    ReleaseGuard();

    return true;
}
