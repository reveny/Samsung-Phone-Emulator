#include "Pcie.hpp"

#include "Irq.hpp"
#include "Log.hpp"
#include "Mmio.hpp"

#include <cstdlib>
#include <cstring>
#include <memory>

namespace
{
    constexpr Types::U64 PARF_PM_STTS = 0x024;
    constexpr Types::U64 PARF_PHY_CTRL = 0x040;
    constexpr Types::U32 PARF_PHY_POWER_DOWN = 1u << 0;
    constexpr Types::U64 PARF_LTSSM = 0x1B0;
    constexpr Types::U64 PARF_INT_ALL_STATUS = 0x224;
    constexpr Types::U64 PARF_INT_ALL_CLEAR = 0x228;
    constexpr Types::U64 PARF_INT_ALL_2_STATUS = 0x500;
    constexpr Types::U64 PARF_INT_ALL_2_CLEAR = 0x504;
    constexpr Types::U32 PARF_LTSSM_ENABLE = 1u << 8;
    constexpr Types::U32 PARF_LTSSM_L0 = 0x11;
    constexpr Types::U32 PARF_PM_ENTER_L23 = 1u << 5;
    constexpr Types::U64 PHY_STATUS = 0x214;

    constexpr Types::U64 ELBI_SYS_CTRL = 0x04;
    constexpr Types::U64 ELBI_SYS_STTS = 0x08;
    constexpr Types::U64 ELBI_SIZE = 0xA8;
    constexpr Types::U32 ELBI_PME_TURNOFF = 1u << 4;
    constexpr Types::U32 ELBI_LINK_UP_STATUS = (0x11u << 12) | (1u << 10);

    constexpr Types::U64 IATU_CTRL1 = 0x00;
    constexpr Types::U64 IATU_CTRL2 = 0x04;
    constexpr Types::U64 IATU_LOWER_BASE = 0x08;
    constexpr Types::U64 IATU_LIMIT = 0x10;
    constexpr Types::U64 IATU_LOWER_TARGET = 0x14;
    constexpr Types::U32 IATU_ENABLE = 1u << 31;
    constexpr Types::U32 IATU_TYPE_CFG0 = 4;

    constexpr Types::U32 RC_ID = 0x010B17CB;
    constexpr Types::U64 RC_LNKCTL = 0x80;
    constexpr Types::U32 RC_LNKSTA_UP = 0x3012u << 16;
    constexpr Types::U32 LNKCTL_RETRAIN = 1u << 5;
    constexpr Types::U32 LNKSTA_LBMS = 1u << 30;

    constexpr Types::U64 CFG_COMMAND = 0x04;
    constexpr Types::U64 CFG_BAR0 = 0x10;
    constexpr Types::U64 CFG_BAR1 = 0x14;
    constexpr Types::U64 CFG_INTERRUPT = 0x3C;
    constexpr Types::U64 CFG_PM = 0x40;
    constexpr Types::U64 CFG_MSI = 0x50;
    constexpr Types::U64 CFG_EXPRESS = 0x70;
    constexpr Types::U32 MSI_CONTROL_ENABLE = 1u << 0;
    constexpr Types::U32 MSI_CONTROL_MME_SHIFT = 4;
    constexpr Types::U32 MSI_CONTROL_MME_MASK = 7u << MSI_CONTROL_MME_SHIFT;
    constexpr Types::U32 MSI_CONTROL_CAPS = 0x0180 | (5u << 1);

    struct Rc
    {
        Types::U32 parf[Pcie::PARF_SIZE / 4];
        Types::U32 phy[Pcie::PHY_SIZE / 4];
        Types::U32 rcMhi[Pcie::RC_MHI_SIZE / 4];
        Types::U32 dbi[Pcie::ELBI_OFFSET / 4];
        Types::U32 elbi[ELBI_SIZE / 4];
        Types::U32 iatu[0x1000 / 4];
        Types::U32 config[Pcie::CONFIG_BYTES / 4];
        Types::U32 writable[Pcie::CONFIG_BYTES / 4];
        bool pmeTurnOff;
        bool attached;
        Pcie::Endpoint endpoint;
        Irq::Line msiLines[Pcie::MSI_VECTORS];
        Types::U32 pendingMsi;
        bool linkReported;
        bool badAddressLogged;
        bool trace;
        Pcie::Stats stats;
    };

    Rc* gRc = nullptr;

    bool LinkIsUp()
    {
        if (!gRc) return false;
        if (gRc->parf[PARF_PHY_CTRL / 4] & PARF_PHY_POWER_DOWN) return false;

        return (gRc->parf[PARF_LTSSM / 4] & PARF_LTSSM_ENABLE) != 0;
    }

    Types::U32 Mask(Types::AccessSize size)
    {
        if (size == Types::AccessSize::Byte) return 0xFF;
        if (size == Types::AccessSize::Half) return 0xFFFF;

        return 0xFFFFFFFF;
    }

    Types::U32 Extract(Types::U32 word, Types::U64 offset, Types::AccessSize size)
    {
        return (word >> ((offset & 3) * 8)) & Mask(size);
    }

    Types::U32 Merge(Types::U32 word, Types::U64 offset, Types::U64 value, Types::AccessSize size)
    {
        const Types::U32 shift = static_cast<Types::U32>((offset & 3) * 8);
        const Types::U32 mask = Mask(size) << shift;

        return (word & ~mask) | ((static_cast<Types::U32>(value) << shift) & mask);
    }

    void NotifyLink()
    {
        const bool up = LinkIsUp();

        if (up == gRc->linkReported) return;

        gRc->linkReported = up;
        LOG_INFO(Log::Category::Device, "pcie: link %s", up ? "up" : "down");

        if (gRc->attached && gRc->endpoint.linkChange) gRc->endpoint.linkChange(gRc->endpoint.context, up);
    }

    void SetConfig(Types::U64 offset, Types::U32 value, Types::U32 writable)
    {
        gRc->config[offset / 4] = value;
        gRc->writable[offset / 4] = writable;
    }

    void BuildConfig()
    {
        const Pcie::Endpoint& endpoint = gRc->endpoint;

        std::memset(gRc->config, 0, sizeof(gRc->config));
        std::memset(gRc->writable, 0, sizeof(gRc->writable));

        SetConfig(0x00, (Types::U32(endpoint.deviceId) << 16) | endpoint.vendorId, 0);
        SetConfig(CFG_COMMAND, 0x00100000, 0x000007FF);
        SetConfig(0x08, (endpoint.classCode << 8) | endpoint.revision, 0);
        SetConfig(0x0C, 0, 0x0000FFFF);
        SetConfig(CFG_BAR0, 0x4, endpoint.barBytes != 0 ? (static_cast<Types::U32>(~(endpoint.barBytes - 1)) & 0xFFFFFFF0) : 0);
        SetConfig(CFG_BAR1, 0, 0xFFFFFFFF);
        SetConfig(0x2C, (Types::U32(endpoint.subsystemId) << 16) | endpoint.subsystemVendorId, 0);
        SetConfig(0x34, CFG_PM, 0);
        SetConfig(CFG_INTERRUPT, 0x00000100, 0x000000FF);
        SetConfig(CFG_PM, 0x00030001 | (Types::U32(CFG_MSI) << 8), 0);
        SetConfig(CFG_PM + 4, 0x00000008, 0x00008103);
        SetConfig(CFG_MSI, 0x05 | (Types::U32(CFG_EXPRESS) << 8) | (MSI_CONTROL_CAPS << 16),
                  (MSI_CONTROL_ENABLE | MSI_CONTROL_MME_MASK) << 16);
        SetConfig(CFG_MSI + 0x04, 0, 0xFFFFFFFC);
        SetConfig(CFG_MSI + 0x08, 0, 0xFFFFFFFF);
        SetConfig(CFG_MSI + 0x0C, 0, 0x0000FFFF);
        SetConfig(CFG_MSI + 0x10, 0, 0xFFFFFFFF);
        SetConfig(CFG_MSI + 0x14, 0, 0);
        SetConfig(CFG_EXPRESS, 0x00020010, 0);
        SetConfig(CFG_EXPRESS + 0x04, 0x00008000, 0);
        SetConfig(CFG_EXPRESS + 0x08, 0x00002810, 0x0000FFFF);
        SetConfig(CFG_EXPRESS + 0x0C, 0x00000C12, 0);
        SetConfig(CFG_EXPRESS + 0x10, 0x10120000, 0x0000FFFF);
        SetConfig(CFG_EXPRESS + 0x24, 0x0000081F, 0);
        SetConfig(CFG_EXPRESS + 0x28, 0, 0x0000FFFF);
        SetConfig(CFG_EXPRESS + 0x2C, 0x00000006, 0);
        SetConfig(CFG_EXPRESS + 0x30, 0x00000002, 0x0000FFFF);
    }

    void DeliverPending()
    {
        Rc& rc = *gRc;
        const Types::U32 mask = rc.config[(CFG_MSI + 0x10) / 4];
        const Types::U32 ready = rc.pendingMsi & ~mask;

        if (!ready) return;

        for (Types::U32 vector = 0; vector < Pcie::MSI_VECTORS; ++vector)
        {
            if (!(ready & (1u << vector))) continue;

            rc.pendingMsi &= ~(1u << vector);
            Pcie::RaiseMsi(vector);
        }
    }

    Types::U32 ReadConfig(Types::U64 offset)
    {
        ++gRc->stats.configReads;

        if (offset >= Pcie::CONFIG_BYTES) return 0;
        if (offset == CFG_MSI + 0x14) return gRc->pendingMsi;

        return gRc->config[offset / 4];
    }

    void WriteConfig(Types::U64 offset, Types::U32 value)
    {
        Rc& rc = *gRc;

        ++rc.stats.configWrites;

        if (offset >= Pcie::CONFIG_BYTES) return;

        const Types::U32 index = static_cast<Types::U32>(offset / 4);
        const Types::U32 writable = rc.writable[index];
        const Types::U32 before = rc.config[index];

        rc.config[index] = (before & ~writable) | (value & writable);

        if (rc.trace)
        {
            LOG_INFO(Log::Category::Device, "pcie: config write 0x%03llx = 0x%08x -> 0x%08x", static_cast<unsigned long long>(offset), value,
                     rc.config[index]);
        }

        if (offset == CFG_MSI)
        {
            const Types::U32 control = rc.config[index] >> 16;

            LOG_INFO(Log::Category::Device, "pcie: endpoint msi %s, %u vectors, data 0x%x",
                     (control & MSI_CONTROL_ENABLE) ? "enabled" : "disabled", 1u << ((control & MSI_CONTROL_MME_MASK) >> MSI_CONTROL_MME_SHIFT),
                     rc.config[(CFG_MSI + 0x0C) / 4] & 0xFFFF);
        }

        if (offset == CFG_BAR0 || offset == CFG_BAR1)
        {
            LOG_INFO(Log::Category::Device, "pcie: endpoint bar0 at 0x%llx", static_cast<unsigned long long>(Pcie::BarAddress()));
        }

        if (offset == CFG_MSI + 0x10) DeliverPending();
    }

    bool ConfigTarget(Types::U64 offset)
    {
        const Rc& rc = *gRc;
        const Types::U32 control = rc.iatu[IATU_CTRL2 / 4];
        const Types::U64 address = Pcie::CONF_BASE + offset;

        if (!(control & IATU_ENABLE)) return false;
        if ((rc.iatu[IATU_CTRL1 / 4] & 0x1F) != IATU_TYPE_CFG0) return false;
        if (address < rc.iatu[IATU_LOWER_BASE / 4] || address > rc.iatu[IATU_LIMIT / 4]) return false;

        const Types::U32 target = rc.iatu[IATU_LOWER_TARGET / 4] + static_cast<Types::U32>(address - rc.iatu[IATU_LOWER_BASE / 4]);

        return (target >> 16) == 0x0100 && LinkIsUp() && rc.attached;
    }

    Types::U32 ReadDbi(Types::U64 offset)
    {
        const Rc& rc = *gRc;
        const Types::U32 index = static_cast<Types::U32>(offset / 4);

        switch (offset)
        {
            case 0x000: return RC_ID;
            case 0x004: return 0x00100000 | (rc.dbi[index] & 0xFFFF);
            case 0x008: return 0x06040000;
            case 0x00C: return 0x00010000;
            case 0x010: return 0;
            case 0x014: return 0;
            case 0x024: return 0;
            case 0x028: return 0;
            case 0x02C: return 0;
            case 0x034: return 0x40;
            case 0x038: return 0;
            case 0x040: return 0x00037001;
            case 0x070: return 0x00420010;
            case 0x074: return 0x00008000;
            case 0x07C: return 0x00100C12;
            case 0x094: return 0x0000081F;
            case 0x09C: return 0x0000000E;
            case 0x100: return 0;
        }

        if (offset == RC_LNKCTL)
        {
            const Types::U32 status = LinkIsUp() ? RC_LNKSTA_UP : 0;
            return (rc.dbi[index] & (0xFFFF | LNKSTA_LBMS)) | status;
        }

        return rc.dbi[index];
    }

    void WriteDbi(Types::U64 offset, Types::U32 value)
    {
        Rc& rc = *gRc;
        const Types::U32 index = static_cast<Types::U32>(offset / 4);

        if (offset == RC_LNKCTL)
        {
            Types::U32 stored = (rc.dbi[index] & LNKSTA_LBMS & ~(value & LNKSTA_LBMS)) | (value & 0xFFFF & ~LNKCTL_RETRAIN);

            if (value & LNKCTL_RETRAIN) stored |= LNKSTA_LBMS;

            rc.dbi[index] = stored;
            return;
        }

        rc.dbi[index] = value;
    }

    Types::U64 RcRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;

        const Types::U64 aligned = offset & ~3ull;

        if (aligned < Pcie::ELBI_OFFSET) return Extract(ReadDbi(aligned), offset, size);

        if (aligned < Pcie::ELBI_OFFSET + ELBI_SIZE)
        {
            const Types::U64 elbi = aligned - Pcie::ELBI_OFFSET;

            if (elbi == ELBI_SYS_STTS) return Extract(LinkIsUp() ? ELBI_LINK_UP_STATUS : 0, offset, size);

            return Extract(gRc->elbi[elbi / 4], offset, size);
        }

        if (aligned >= Pcie::IATU_OFFSET && aligned - Pcie::IATU_OFFSET < sizeof(gRc->iatu))
        {
            return Extract(gRc->iatu[(aligned - Pcie::IATU_OFFSET) / 4], offset, size);
        }

        return 0;
    }

    void RcWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;

        const Types::U64 aligned = offset & ~3ull;
        Rc& rc = *gRc;

        if (aligned < Pcie::ELBI_OFFSET)
        {
            WriteDbi(aligned, Merge(ReadDbi(aligned), offset, value, size));
            return;
        }

        if (aligned < Pcie::ELBI_OFFSET + ELBI_SIZE)
        {
            const Types::U64 elbi = aligned - Pcie::ELBI_OFFSET;
            const Types::U32 merged = Merge(rc.elbi[elbi / 4], offset, value, size);

            rc.elbi[elbi / 4] = merged;

            if (elbi == ELBI_SYS_CTRL && (merged & ELBI_PME_TURNOFF)) rc.pmeTurnOff = true;

            return;
        }

        if (aligned >= Pcie::IATU_OFFSET && aligned - Pcie::IATU_OFFSET < sizeof(rc.iatu))
        {
            const Types::U64 index = (aligned - Pcie::IATU_OFFSET) / 4;
            rc.iatu[index] = Merge(rc.iatu[index], offset, value, size);
        }
    }

    Types::U64 ParfRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;

        const Types::U64 aligned = offset & ~3ull;
        const Rc& rc = *gRc;

        if (aligned >= Pcie::PARF_SIZE) return 0;
        if (aligned == PARF_INT_ALL_STATUS || aligned == PARF_INT_ALL_CLEAR) return 0;
        if (aligned == PARF_INT_ALL_2_STATUS || aligned == PARF_INT_ALL_2_CLEAR) return 0;
        if (aligned == PARF_PM_STTS) return Extract(rc.pmeTurnOff ? PARF_PM_ENTER_L23 : 0, offset, size);

        if (aligned == PARF_LTSSM)
        {
            const Types::U32 value = (rc.parf[aligned / 4] & ~0x3Fu) | (LinkIsUp() ? PARF_LTSSM_L0 : 0);
            return Extract(value, offset, size);
        }

        return Extract(rc.parf[aligned / 4], offset, size);
    }

    void ParfWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;

        const Types::U64 aligned = offset & ~3ull;
        if (aligned >= Pcie::PARF_SIZE) return;
        Rc& rc = *gRc;
        const Types::U32 merged = Merge(rc.parf[aligned / 4], offset, value, size);

        if (aligned == PARF_INT_ALL_CLEAR || aligned == PARF_INT_ALL_2_CLEAR) return;

        if (aligned == PARF_LTSSM)
        {
            const bool enabling = (merged & PARF_LTSSM_ENABLE) && !(rc.parf[aligned / 4] & PARF_LTSSM_ENABLE);

            if (enabling) rc.pmeTurnOff = false;

            rc.parf[aligned / 4] = merged & ~0x3Fu;
            NotifyLink();
            return;
        }

        rc.parf[aligned / 4] = merged;

        if (aligned == PARF_PHY_CTRL) NotifyLink();
    }

    Types::U64 PhyRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;

        const Types::U64 aligned = offset & ~3ull;

        if (aligned >= Pcie::PHY_SIZE || aligned == PHY_STATUS) return 0;

        return Extract(gRc->phy[aligned / 4], offset, size);
    }

    void PhyWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;

        const Types::U64 aligned = offset & ~3ull;
        if (aligned >= Pcie::PHY_SIZE) return;
        gRc->phy[aligned / 4] = Merge(gRc->phy[aligned / 4], offset, value, size);
    }

    Types::U64 RcMhiRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;
        const Types::U64 aligned = offset & ~3ull;
        if (aligned >= Pcie::RC_MHI_SIZE) return 0;
        return Extract(gRc->rcMhi[aligned / 4], offset, size);
    }

    void RcMhiWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;

        const Types::U64 aligned = offset & ~3ull;
        if (aligned >= Pcie::RC_MHI_SIZE) return;
        const Types::U64 index = aligned / 4;
        gRc->rcMhi[index] = Merge(gRc->rcMhi[index], offset, value, size);
    }

    Types::U64 ConfRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;

        if (!ConfigTarget(offset)) return Mask(size);

        return Extract(ReadConfig(offset & 0xFFC), offset, size);
    }

    void ConfWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;

        if (!ConfigTarget(offset)) return;

        const Types::U64 aligned = offset & 0xFFC;
        WriteConfig(aligned, Merge(ReadConfig(aligned), offset, value, size));
    }

    bool BarHit(Types::U64 address, Types::U64& offset)
    {
        const Rc& rc = *gRc;

        if (!rc.attached || !(rc.config[CFG_COMMAND / 4] & 0x2)) return false;

        const Types::U64 base = Pcie::BarAddress();

        if (base == 0 || rc.endpoint.barBytes == 0 || address < base || address - base >= rc.endpoint.barBytes) return false;

        offset = address - base;
        return true;
    }

    Types::U64 MemRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;

        Types::U64 barOffset = 0;

        if (!BarHit(Pcie::MEM_BASE + offset, barOffset)) return size == Types::AccessSize::Doubleword ? ~0ull : Mask(size);
        if (!gRc->endpoint.read) return size == Types::AccessSize::Doubleword ? ~0ull : Mask(size);

        ++gRc->stats.barReads;
        return gRc->endpoint.read(gRc->endpoint.context, barOffset, size);
    }

    void MemWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
    {
        status = Types::Status::Ok;

        Types::U64 barOffset = 0;

        if (!BarHit(Pcie::MEM_BASE + offset, barOffset)) return;
        if (!gRc->endpoint.write) return;

        ++gRc->stats.barWrites;
        gRc->endpoint.write(gRc->endpoint.context, barOffset, value, size);
    }

    Types::Status RegisterRegion(Types::GuestPhys base, Types::U64 size, Mmio::ReadHandler read, Mmio::WriteHandler write, const char* name)
    {
        Mmio::Region region = {};
        region.base = base;
        region.size = size;
        region.read = read;
        region.write = write;
        region.context = nullptr;
        region.name = name;
        return Mmio::Register(region);
    }
}

Types::Status Pcie::Initialise()
{
    if (gRc) return Types::Status::Ok;

    gRc = new Rc();
    gRc->trace = std::getenv("DM2Q_PCIE_TRACE") != nullptr;

    for (Types::U32 vector = 0; vector < MSI_VECTORS; ++vector)
    {
        gRc->msiLines[vector] = Irq::Allocate(MSI_INTID_BASE + vector, "pcie0-msi");
    }

    const struct
    {
        Types::GuestPhys base;
        Types::U64 size;
        Mmio::ReadHandler read;
        Mmio::WriteHandler write;
        const char* name;
    } regions[REGION_COUNT] = {
        { PARF_BASE, PARF_SIZE, ParfRead, ParfWrite, "pcie0-parf" },
        { RC_MHI_BASE, RC_MHI_SIZE, RcMhiRead, RcMhiWrite, "pcie0-mhi" },
        { PHY_BASE, PHY_SIZE, PhyRead, PhyWrite, "pcie0-phy" },
        { DBI_BASE, DBI_SIZE, RcRead, RcWrite, "pcie0-dbi" },
        { CONF_BASE, CONF_SIZE, ConfRead, ConfWrite, "pcie0-conf" },
        { MEM_BASE, MEM_SIZE, MemRead, MemWrite, "pcie0-mem" }
    };

    for (const auto& region : regions)
    {
        const Types::Status status = RegisterRegion(region.base, region.size, region.read, region.write, region.name);

        if (!Types::IsOk(status))
        {
            delete gRc;
            gRc = nullptr;
            return status;
        }
    }

    gRc->dbi[0x03C / 4] = 0x00000100;
    gRc->dbi[0x0A0 / 4] = 0x00000003;
    gRc->dbi[0x044 / 4] = 0x00000008;
    return Types::Status::Ok;
}

void Pcie::Shutdown()
{
    delete gRc;
    gRc = nullptr;
}

void Pcie::Attach(const Endpoint& endpoint)
{
    if (!gRc) return;

    gRc->endpoint = endpoint;
    gRc->attached = true;
    BuildConfig();
}

bool Pcie::LinkUp()
{
    return LinkIsUp();
}

bool Pcie::MsiEnabled()
{
    if (!gRc) return false;

    return ((gRc->config[CFG_MSI / 4] >> 16) & MSI_CONTROL_ENABLE) != 0;
}

Types::U32 Pcie::MsiVectorCount()
{
    if (!MsiEnabled()) return 0;

    const Types::U32 count = 1u << (((gRc->config[CFG_MSI / 4] >> 16) & MSI_CONTROL_MME_MASK) >> MSI_CONTROL_MME_SHIFT);
    return count > MSI_VECTORS ? MSI_VECTORS : count;
}

void Pcie::RaiseMsi(Types::U32 vector)
{
    if (!gRc || !MsiEnabled()) return;

    Rc& rc = *gRc;
    const Types::U32 count = MsiVectorCount();

    if (vector >= count) vector = 0;

    if (rc.config[(CFG_MSI + 0x10) / 4] & (1u << vector))
    {
        rc.pendingMsi |= 1u << vector;
        ++rc.stats.msiMasked;
        return;
    }

    const Types::U64 address = (Types::U64(rc.config[(CFG_MSI + 0x08) / 4]) << 32) | rc.config[(CFG_MSI + 0x04) / 4];
    const Types::U32 data = (rc.config[(CFG_MSI + 0x0C) / 4] & 0xFFFF & ~(count - 1)) | vector;

    if (address != MSI_ADDRESS || data < MSI_INTID_BASE || data >= MSI_INTID_BASE + MSI_VECTORS)
    {
        if (!rc.badAddressLogged) LOG_WARN(Log::Category::Device, "pcie: msi to 0x%llx data 0x%x is not routable",
                                           static_cast<unsigned long long>(address), data);

        rc.badAddressLogged = true;
        return;
    }

    ++rc.stats.msiSent;
    Irq::Pulse(rc.msiLines[data - MSI_INTID_BASE]);
}

void Pcie::SignalMsi(Types::U64 address, Types::U32 data)
{
    if (!gRc || !MsiEnabled()) return;

    Rc& rc = *gRc;

    if (address != MSI_ADDRESS || data < MSI_INTID_BASE || data >= MSI_INTID_BASE + MSI_VECTORS)
    {
        if (!rc.badAddressLogged) LOG_WARN(Log::Category::Device, "pcie: msi write to 0x%llx data 0x%x is not routable",
                                           static_cast<unsigned long long>(address), data);

        rc.badAddressLogged = true;
        return;
    }

    const Types::U32 vector = data - MSI_INTID_BASE;

    if (rc.config[(CFG_MSI + 0x10) / 4] & (1u << vector))
    {
        rc.pendingMsi |= 1u << vector;
        ++rc.stats.msiMasked;
        return;
    }

    ++rc.stats.msiSent;
    Irq::Pulse(rc.msiLines[vector]);
}

Types::U64 Pcie::BarAddress()
{
    if (!gRc) return 0;

    return ((Types::U64(gRc->config[CFG_BAR1 / 4]) << 32) | gRc->config[CFG_BAR0 / 4]) & ~0xFull;
}

Pcie::Stats Pcie::Snapshot()
{
    if (!gRc) return {};

    return gRc->stats;
}

void Pcie::SaveState(std::vector<Types::U8>& blob)
{
    if (!gRc) return;

    const Rc& rc = *gRc;

    StateBlob::Put(blob, rc.parf, sizeof(rc.parf));
    StateBlob::Put(blob, rc.phy, sizeof(rc.phy));
    StateBlob::Put(blob, rc.rcMhi, sizeof(rc.rcMhi));
    StateBlob::Put(blob, rc.dbi, sizeof(rc.dbi));
    StateBlob::Put(blob, rc.elbi, sizeof(rc.elbi));
    StateBlob::Put(blob, rc.iatu, sizeof(rc.iatu));
    StateBlob::Put(blob, rc.config, sizeof(rc.config));
    StateBlob::Put(blob, rc.writable, sizeof(rc.writable));
    StateBlob::PutU32(blob, rc.pendingMsi);
    StateBlob::PutU32(blob, (rc.pmeTurnOff ? 1u : 0u) | (rc.linkReported ? 2u : 0u));
}

bool Pcie::RestoreState(StateBlob::Cursor& cursor)
{
    if (!gRc) return false;

    auto loaded = std::make_unique<Rc>(*gRc);

    StateBlob::Get(cursor, loaded->parf, sizeof(loaded->parf));
    StateBlob::Get(cursor, loaded->phy, sizeof(loaded->phy));
    StateBlob::Get(cursor, loaded->rcMhi, sizeof(loaded->rcMhi));
    StateBlob::Get(cursor, loaded->dbi, sizeof(loaded->dbi));
    StateBlob::Get(cursor, loaded->elbi, sizeof(loaded->elbi));
    StateBlob::Get(cursor, loaded->iatu, sizeof(loaded->iatu));
    StateBlob::Get(cursor, loaded->config, sizeof(loaded->config));
    StateBlob::Get(cursor, loaded->writable, sizeof(loaded->writable));
    loaded->pendingMsi = StateBlob::GetU32(cursor);

    const Types::U32 flags = StateBlob::GetU32(cursor);

    loaded->pmeTurnOff = (flags & 1u) != 0;
    loaded->linkReported = (flags & 2u) != 0;

    if (cursor.failed) return false;

    *gRc = *loaded;
    return true;
}
