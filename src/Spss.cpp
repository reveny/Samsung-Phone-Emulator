#include "Spss.hpp"

#include "Gic.hpp"
#include "Glink.hpp"
#include "Log.hpp"
#include "Mmio.hpp"
#include "Scm.hpp"
#include "Smem.hpp"
#include "SocMap.hpp"

struct RegionRecord
{
    const char* name;
    Types::GuestPhys base;
    Types::U64 size;
};

static Types::U32 irqStatus;
static Types::U32 irqMask;
static Types::U32 soc2spRmb;
static Types::U32 rmbGpm;
static Types::U32 rmbErr;
static Types::U32 errSpare2;
static Types::U32 codeSize;
static Types::U64 glinkAddress;
static Types::U32 glinkSize;

static bool booted;
static bool irqAsserted;

static Types::U32 bootCount;
static Types::U32 shutdownCount;
static Types::U32 glinkAttachCount;
static Types::U32 glinkRejectCount;

static Irq::Line interruptLine = Irq::INVALID_LINE;

static RegionRecord registeredRegions[Spss::REGION_COUNT];
static Types::U32 registeredCount;
static bool registered;

static void ResetState()
{
    irqStatus = Spss::SCSR_READY_MASK;
    irqMask = Spss::IRQ_MASK_ALL;
    soc2spRmb = 0;
    rmbGpm = Spss::RMB_GPM_IMAGE_RUNNING;
    rmbErr = 0;
    errSpare2 = 0;
    codeSize = Spss::CODE_SIZE_BYTES;
    glinkAddress = 0;
    glinkSize = 0;

    booted = true;
    irqAsserted = false;

    bootCount = 0;
    shutdownCount = 0;
    glinkAttachCount = 0;
    glinkRejectCount = 0;
}

static void UpdateInterrupt()
{
    if (interruptLine == Irq::INVALID_LINE) return;

    const bool level = (irqStatus & ~irqMask) != 0u;

    if (level == irqAsserted) return;

    irqAsserted = level;

    Irq::SetLevel(interruptLine, level);
}

static bool DescriptorInsideSmem(Types::GuestPhys address, Types::U32 bytes)
{
    const Types::GuestPhys base = Smem::Base();
    const Types::U64 size = Smem::Size();

    if (base == 0 || size == 0) return false;
    if (bytes == 0 || size < bytes) return false;
    if (address < base) return false;

    return address - base <= size - bytes;
}

static void AttachGlink()
{
    if (glinkAddress == 0 || glinkSize <= Spss::GLINK_CFG_BYTES)
    {
        glinkRejectCount = glinkRejectCount + 1u;

        LOG_WARN(Log::Category::Device, "spss: glink descriptor 0x%llx+0x%x is not usable",
                 static_cast<unsigned long long>(glinkAddress), glinkSize);

        return;
    }

    if (!DescriptorInsideSmem(glinkAddress, glinkSize))
    {
        glinkRejectCount = glinkRejectCount + 1u;

        LOG_WARN(Log::Category::Device, "spss: glink descriptor 0x%llx+0x%x lies outside shared memory 0x%llx+0x%llx",
                 static_cast<unsigned long long>(glinkAddress), glinkSize,
                 static_cast<unsigned long long>(Smem::Base()), static_cast<unsigned long long>(Smem::Size()));

        return;
    }

    if (!Glink::AttachSpss(glinkAddress, glinkSize))
    {
        glinkRejectCount = glinkRejectCount + 1u;

        LOG_WARN(Log::Category::Device, "spss: glink descriptor 0x%llx+0x%x was rejected by the transport",
                 static_cast<unsigned long long>(glinkAddress), glinkSize);

        return;
    }

    Glink::Reset(Glink::Edge::Spss);

    glinkAttachCount = glinkAttachCount + 1u;

    LOG_INFO(Log::Category::Device, "spss: glink edge published at 0x%llx+0x%x",
             static_cast<unsigned long long>(glinkAddress), glinkSize);
}

static Types::U64 WindowRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    switch (offset)
    {
        case Spss::REG_CODE_SIZE: return codeSize;
        case Spss::REG_IRQ_STATUS: return irqStatus;
        case Spss::REG_SPCOM_STATUS: return irqStatus;
        case Spss::REG_IRQ_MASK: return irqMask;
        case Spss::REG_SOC2SP_RMB: return soc2spRmb;
        case Spss::REG_RMB_ERR: return rmbErr;
        case Spss::REG_RMB_GPM: return rmbGpm;
        case Spss::REG_ERR_SPARE2: return errSpare2;
        case Spss::REG_GLINK_SIZE: return glinkSize;
        case Spss::REG_DEBUG0:
        case Spss::REG_DEBUG1:
        case Spss::REG_DEBUG3: return booted ? Spss::DEBUG_SIGNATURE : 0u;
        case Spss::REG_DEBUG0 + 4:
        case Spss::REG_DEBUG1 + 4:
        case Spss::REG_DEBUG3 + 4: return booted ? Spss::DEBUG_ITERATION : 0u;
        default: break;
    }

    if (offset == Spss::REG_GLINK_ADDR)
    {
        if (size == Types::AccessSize::Doubleword) return glinkAddress;

        return static_cast<Types::U32>(glinkAddress);
    }

    if (offset == Spss::REG_GLINK_ADDR + 4) return static_cast<Types::U32>(glinkAddress >> 32);

    return 0;
}

static void WindowWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    const Types::U32 word = static_cast<Types::U32>(value);

    switch (offset)
    {
        case Spss::REG_IRQ_CLR:
            irqStatus &= ~word;
            UpdateInterrupt();
            return;
        case Spss::REG_IRQ_MASK:
            irqMask = word;
            UpdateInterrupt();
            return;
        case Spss::REG_SOC2SP_RMB:
            soc2spRmb = word;
            return;
        case Spss::REG_RMB_ERR:
            rmbErr = word;
            return;
        case Spss::REG_ERR_SPARE2:
            errSpare2 = word;
            return;
        case Spss::REG_GLINK_SIZE:
            glinkSize = word;
            AttachGlink();
            return;
        default:
            break;
    }

    if (offset == Spss::REG_GLINK_ADDR)
    {
        if (size == Types::AccessSize::Doubleword)
        {
            glinkAddress = value;
            return;
        }

        glinkAddress = (glinkAddress & 0xFFFFFFFF00000000ull) | static_cast<Types::U64>(word);

        return;
    }

    if (offset == Spss::REG_GLINK_ADDR + 4)
    {
        glinkAddress = (glinkAddress & 0x00000000FFFFFFFFull) | (static_cast<Types::U64>(word) << 32);

        return;
    }
}

static Types::U64 FuseRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    if (offset != 0) return 0;

    return Spss::FUSE_CONFIG_MODE_MASK;
}

static void FuseWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;
}

static void PasSinkEntry(void* context, Types::U32 pasId, bool start)
{
    Spss::PasEvent(pasId, start);
}

static Types::Status AddRegion(const char* name, Types::GuestPhys base, Types::U64 size, Mmio::ReadHandler read,
                               Mmio::WriteHandler write)
{
    if (registeredCount >= Spss::REGION_COUNT) return Types::Status::OutOfMemory;

    Mmio::Region region;
    region.base = base;
    region.size = size;
    region.read = read;
    region.write = write;
    region.context = nullptr;
    region.name = name;

    const Types::Status status = Mmio::Register(region);

    if (!Types::IsOk(status))
    {
        LOG_ERROR(Log::Category::Device, "spss: %s registration failed (%s)", name, Types::StatusName(status));

        return status;
    }

    registeredRegions[registeredCount].name = name;
    registeredRegions[registeredCount].base = base;
    registeredRegions[registeredCount].size = size;
    registeredCount = registeredCount + 1u;

    return Types::Status::Ok;
}

Types::Status Spss::RegisterAll()
{
    if (registered) return Types::Status::Ok;

    ResetState();

    registeredCount = 0;

    interruptLine = Irq::Allocate(Gic::SPI_BASE + static_cast<Types::U32>(SocMap::SPSS_IRQ), "spss");

    if (interruptLine == Irq::INVALID_LINE)
    {
        LOG_WARN(Log::Category::Device, "spss: no interrupt line available");
    }

    Types::Status status = AddRegion("spss", SocMap::SPSS_BASE, SocMap::SPSS_SIZE, WindowRead, WindowWrite);
    if (!Types::IsOk(status)) return status;

    status = AddRegion("spss-fuse", SocMap::SPSS_FUSE_BASE, SocMap::SPSS_FUSE_SIZE, FuseRead, FuseWrite);
    if (!Types::IsOk(status)) return status;

    status = Scm::AddPasSink(PasSinkEntry, nullptr);

    if (!Types::IsOk(status))
    {
        LOG_ERROR(Log::Category::Device,
                  "spss: no pas sink slot, so the secure processor would never learn that its image was authenticated "
                  "(%s)",
                  Types::StatusName(status));

        return status;
    }

    status = Spu::Initialise();
    if (!Types::IsOk(status)) return status;

    registered = true;

    LOG_INFO(Log::Category::Device,
             "spss: %u regions registered, general purpose mailbox 0x%x selects the attach path, summary 0x%08x "
             "masked 0x%08x, code size 0x%x",
             registeredCount, rmbGpm, irqStatus, irqMask, codeSize);

    return Types::Status::Ok;
}

void Spss::Shutdown()
{
    Scm::RemovePasSink(PasSinkEntry, nullptr);
    Spu::Shutdown();

    if (interruptLine != Irq::INVALID_LINE && irqAsserted) Irq::SetLevel(interruptLine, false);

    ResetState();

    registeredCount = 0;
    registered = false;
    interruptLine = Irq::INVALID_LINE;
}

bool Spss::IsRegistered()
{
    return registered;
}

Types::U32 Spss::RegionCount()
{
    return registeredCount;
}

const char* Spss::RegionName(Types::U32 index)
{
    if (index >= registeredCount) return nullptr;

    return registeredRegions[index].name;
}

bool Spss::RegionExtent(Types::U32 index, Types::GuestPhys& base, Types::U64& size)
{
    if (index >= registeredCount) return false;

    base = registeredRegions[index].base;
    size = registeredRegions[index].size;

    return true;
}

Irq::Line Spss::InterruptLine()
{
    return interruptLine;
}

void Spss::PasEvent(Types::U32 pasId, bool start)
{
    if (pasId != Spss::PAS_ID) return;
    if (!registered) return;

    if (!start)
    {
        booted = false;
        irqStatus = 0;
        rmbGpm |= Spss::RMB_GPM_IMAGE_NOT_RUNNING;
        glinkAddress = 0;
        glinkSize = 0;
        shutdownCount = shutdownCount + 1u;

        Spu::Reset();
        UpdateInterrupt();

        LOG_INFO(Log::Category::Device, "spss: secure processor stopped");

        return;
    }

    booted = true;
    rmbErr = 0;
    errSpare2 = 0;
    rmbGpm &= ~Spss::RMB_GPM_IMAGE_NOT_RUNNING;
    irqStatus |= Spss::SCSR_READY_MASK;
    bootCount = bootCount + 1u;

    UpdateInterrupt();

    LOG_INFO(Log::Category::Device, "spss: secure processor started, status 0x%08x mask 0x%08x", irqStatus, irqMask);
}

bool Spss::IsBooted()
{
    return booted;
}

bool Spss::ImageRunning()
{
    return (rmbGpm & Spss::RMB_GPM_IMAGE_NOT_RUNNING) == 0u;
}

bool Spss::InterruptAsserted()
{
    return irqAsserted;
}

Types::U32 Spss::InterruptStatus()
{
    return irqStatus;
}

Types::U32 Spss::InterruptMask()
{
    return irqMask;
}

Types::U32 Spss::GeneralPurpose()
{
    return rmbGpm;
}

Types::U32 Spss::ErrorStatus()
{
    return rmbErr;
}

Types::U32 Spss::Soc2SpMailbox()
{
    return soc2spRmb;
}

Types::U32 Spss::CodeSize()
{
    return codeSize;
}

Types::GuestPhys Spss::GlinkAddress()
{
    return glinkAddress;
}

Types::U32 Spss::GlinkSize()
{
    return glinkSize;
}

bool Spss::GlinkAttached()
{
    return Glink::IsAttached(Glink::Edge::Spss);
}

Types::U32 Spss::BootCount()
{
    return bootCount;
}

Types::U32 Spss::ShutdownCount()
{
    return shutdownCount;
}

Types::U32 Spss::GlinkAttachCount()
{
    return glinkAttachCount;
}

Types::U32 Spss::GlinkRejectCount()
{
    return glinkRejectCount;
}

void Spss::SaveState(Spss::SavedState& saved)
{
    saved.glinkAddress = glinkAddress;
    saved.irqStatus = irqStatus;
    saved.irqMask = irqMask;
    saved.soc2spRmb = soc2spRmb;
    saved.rmbGpm = rmbGpm;
    saved.rmbErr = rmbErr;
    saved.errSpare2 = errSpare2;
    saved.codeSize = codeSize;
    saved.glinkSize = glinkSize;
    saved.booted = booted ? 1u : 0u;
    saved.irqAsserted = irqAsserted ? 1u : 0u;
    saved.bootCount = bootCount;
    saved.shutdownCount = shutdownCount;
    saved.glinkAttachCount = glinkAttachCount;
    saved.glinkRejectCount = glinkRejectCount;
    Spu::SaveState(saved.spu);
}

bool Spss::RestoreState(const Spss::SavedState& saved)
{
    const bool nextAsserted = saved.irqAsserted != 0;
    const bool level = (saved.irqStatus & ~saved.irqMask) != 0u;

    if (level != nextAsserted) return false;
    if (interruptLine != Irq::INVALID_LINE && Irq::CurrentLevel(interruptLine) != level) return false;
    if (!Spu::RestoreState(saved.spu)) return false;

    glinkAddress = saved.glinkAddress;
    irqStatus = saved.irqStatus;
    irqMask = saved.irqMask;
    soc2spRmb = saved.soc2spRmb;
    rmbGpm = saved.rmbGpm;
    rmbErr = saved.rmbErr;
    errSpare2 = saved.errSpare2;
    codeSize = saved.codeSize;
    glinkSize = saved.glinkSize;
    booted = saved.booted != 0;
    irqAsserted = nextAsserted;
    bootCount = saved.bootCount;
    shutdownCount = saved.shutdownCount;
    glinkAttachCount = saved.glinkAttachCount;
    glinkRejectCount = saved.glinkRejectCount;

    return true;
}
