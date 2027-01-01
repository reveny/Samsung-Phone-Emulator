#include "Kdp.hpp"

#include "Log.hpp"
#include "Memory.hpp"
#include "Mmu.hpp"
#include "Rkp.hpp"

#include <cstring>

static Kdp::Layout gLayout;
static bool gInitialized;
static Types::U32 gCredentialSlotSize;
static Types::U32 gSecuritySlotSize;
static Kdp::NamespaceLayout gNamespaceLayout;
static constexpr Types::U32 MAX_SLAB_PAGES = Kdp::MAX_SLAB_PAGES;

using SlabPage = Kdp::SlabPage;

static SlabPage gSlabPages[MAX_SLAB_PAGES];

static_assert(sizeof(Kdp::Layout) == 128);

void Kdp::SaveState(Kdp::SavedState& destination)
{
    destination.layout = gLayout;
    destination.namespaceLayout = gNamespaceLayout;
    std::memcpy(destination.slabPages, gSlabPages, sizeof(gSlabPages));
    destination.credentialSlotSize = gCredentialSlotSize;
    destination.securitySlotSize = gSecuritySlotSize;
    destination.initialized = gInitialized;
}

bool Kdp::RestoreState(const Kdp::SavedState& source)
{
    if (source.initialized)
    {
        const Kdp::Layout& layout = source.layout;

        if (layout.credentialBytes < 64 || layout.credentialBytes > 4096 || layout.securityBytes < 8 || layout.securityBytes > 4096 ||
            ((layout.credentialBytes | layout.securityBytes) & 3) != 0 || layout.readOnlyEnd <= layout.readOnlyStart ||
            (layout.initialPageDirectory & 4095) != 0)
        {
            return false;
        }

        for (Types::U32 index = 1; index <= 9; ++index)
        {
            const Types::U32 width = index == 5 || index == 6 || index == 7 || index == 8 ? 8 : 4;

            if (layout.offsets[index] > layout.credentialBytes - width) return false;
        }

        if (source.credentialSlotSize != 0 || source.securitySlotSize != 0)
        {
            if (source.credentialSlotSize < layout.credentialBytes || source.credentialSlotSize > 4096 ||
                source.securitySlotSize < layout.securityBytes || source.securitySlotSize > 4096 ||
                ((source.credentialSlotSize | source.securitySlotSize) & 7) != 0)
            {
                return false;
            }
        }

        const Kdp::NamespaceLayout& ns = source.namespaceLayout;

        if (ns.objectSize != 0)
        {
            if (ns.objectSize < 32 || ns.objectSize > 4096 || ns.slotSize < ns.objectSize || ns.slotSize > 4096 ||
                ns.backPointerOffset > ns.objectSize - 8 || ns.superblockOffset > ns.objectSize - 8 ||
                ns.flagsOffset > ns.objectSize - 4 || ns.userNamespaceOffset > ns.objectSize - 8 ||
                ns.dataOffset > ns.objectSize - 8)
            {
                return false;
            }
        }
    }
    else if (source.credentialSlotSize != 0 || source.securitySlotSize != 0 || source.namespaceLayout.objectSize != 0)
    {
        return false;
    }

    for (const SlabPage& page : source.slabPages)
    {
        if (page.type > 3 || (page.address & 4095) != 0) return false;
        if (!source.initialized && page.type != 0) return false;
    }

    gLayout = source.layout;
    gNamespaceLayout = source.namespaceLayout;
    std::memcpy(gSlabPages, source.slabPages, sizeof(gSlabPages));
    gCredentialSlotSize = source.credentialSlotSize;
    gSecuritySlotSize = source.securitySlotSize;
    gInitialized = source.initialized;

    return true;
}

void Kdp::Reset()
{
    gInitialized = false;
    gLayout = {};
    gCredentialSlotSize = 0;
    gSecuritySlotSize = 0;
    gNamespaceLayout = {};
    std::memset(gSlabPages, 0, sizeof(gSlabPages));
}

bool Kdp::GetLayout(Kdp::Layout& layout)
{
    if (!gInitialized) return false;
    layout = gLayout;
    return true;
}

Types::U32 Kdp::CredentialSlotSize()
{
    return gCredentialSlotSize;
}

Types::U32 Kdp::SecuritySlotSize()
{
    return gSecuritySlotSize;
}

static bool Resolve(CpuState::Core& core, Types::U64 address, Types::U64 size, Types::U64& physical)
{
    Mmu::TranslationResult result = {};
    Mmu::FaultInfo fault = {};
    if ((address & 4095) + size > 4096) return false;
    if (!Types::IsOk(Mmu::TranslateCoherent(core,address, Types::AccessType::Read, result, fault)) || result.device) return false;
    if (!Memory::ResolveHost(result.physicalAddress, size)) return false;
    physical = result.physicalAddress;
    return true;
}

static bool ReadDescriptor(CpuState::Core& core, Types::U64 address, void* destination, Types::U32 size)
{
    if (address > ~Types::U64(0) - size || (address & 3)) return false;
    auto* bytes = static_cast<Types::U8*>(destination);
    for (Types::U32 offset = 0; offset < size; offset += 4)
    {
        Types::U64 physical = 0;
        if (!Resolve(core, address + offset, 4, physical) || !Types::IsOk(Memory::ReadBlock(physical, bytes + offset, 4))) return false;
    }
    return true;
}

static SlabPage* FindSlab(Types::U64 physical)
{
    for (SlabPage& page : gSlabPages)
        if (page.type && page.address == (physical & ~Types::U64(4095))) return &page;
    return nullptr;
}

static bool SetSlab(CpuState::Core& core)
{
    Types::U64 physical = 0;
    if (!gInitialized || (core.x[2] & 4095) || core.x[3] < 1 || core.x[3] > 3 || !Resolve(core, core.x[2], 4096, physical))
        return false;
    SlabPage* page = FindSlab(physical);
    if (page && page->type != core.x[3]) return false;
    if (!page)
    {
        for (SlabPage& candidate : gSlabPages)
        {
            if (candidate.type) continue;
            page = &candidate;
            break;
        }
    }
    if (!page || !Rkp::SetPageWritable(core, core.x[2], false)) return false;
    page->address = physical;
    page->type = static_cast<Types::U32>(core.x[3]);
    return true;
}

static bool SetFreePointer(CpuState::Core& core)
{
    Types::U64 physical = 0;
    if (core.x[3] > 4088 || (core.x[3] & 7) || !Resolve(core, core.x[2], core.x[3] + 8, physical)) return false;
    const SlabPage* page = FindSlab(physical);
    if (!page) return false;
    const Types::U32 slotSize = page->type == 1 ? gCredentialSlotSize : page->type == 2 ? gSecuritySlotSize : gNamespaceLayout.slotSize;
    if (core.x[3] + 8 > slotSize) return false;
    Types::Status status = Types::Status::Ok;
    Memory::WritePhys(physical + core.x[3], core.x[5], Types::AccessSize::Doubleword, status);
    return Types::IsOk(status);
}

static bool InitializeNamespace(CpuState::Core& core)
{
    Kdp::NamespaceLayout layout;
    if (!gInitialized || !ReadDescriptor(core, core.x[2], &layout, sizeof(layout))) return false;
    if (layout.objectSize < 32 || layout.objectSize > 4096 || layout.slotSize < layout.objectSize || layout.slotSize > 4096 ||
        layout.backPointerOffset > layout.objectSize - 8 || layout.superblockOffset > layout.objectSize - 8 ||
        layout.flagsOffset > layout.objectSize - 4 || layout.userNamespaceOffset > layout.objectSize - 8 ||
        layout.dataOffset > layout.objectSize - 8) return false;
    gNamespaceLayout = layout;
    LOG_INFO(Log::Category::Smc, "kdp: registered mount layout, object=%u slot=%u bytes", layout.objectSize, layout.slotSize);
    return true;
}

static bool UpdateNamespace(CpuState::Core& core)
{
    Types::U64 physical = 0;
    if (!gNamespaceLayout.objectSize || !Resolve(core, core.x[2], gNamespaceLayout.objectSize, physical)) return false;
    const SlabPage* page = FindSlab(physical);
    if (!page || page->type != 3) return false;
    Types::U64 offset = 0;
    Types::AccessSize width = Types::AccessSize::Doubleword;
    if (core.x[1] == 0x11) offset = gNamespaceLayout.backPointerOffset;
    else if (core.x[1] == 0x15)
    {
        offset = gNamespaceLayout.flagsOffset;
        width = Types::AccessSize::Word;
    }
    else if (core.x[1] == 0x20) offset = gNamespaceLayout.userNamespaceOffset;
    else if (core.x[1] == 0x12)
    {
        Types::U8 data[4096];
        const Types::U32 size = gNamespaceLayout.backPointerOffset;
        if (!size || (size & 3) || !ReadDescriptor(core, core.x[3], data, size)) return false;
        return Types::IsOk(Memory::WriteBlock(physical, data, size));
    }
    else if (core.x[1] == 0x13)
    {
        Types::Status status = Types::Status::Ok;
        Memory::WritePhys(physical + gNamespaceLayout.dataOffset, core.x[3], width, status);
        if (!Types::IsOk(status)) return false;
        Memory::WritePhys(physical + gNamespaceLayout.superblockOffset, core.x[4], width, status);
        return Types::IsOk(status);
    }
    else return false;
    Types::Status status = Types::Status::Ok;
    Memory::WritePhys(physical + offset, core.x[3], width, status);
    return Types::IsOk(status);
}

static bool ReadPointer(CpuState::Core& core, Types::U64 address, Types::U64& value)
{
    return ReadDescriptor(core, address, &value, sizeof(value));
}

static bool TaskPageDirectory(CpuState::Core& core, Types::U64 task, Types::U64& directory)
{
    Types::U64 mm = 0;
    if (task > ~Types::U64(0) - gLayout.offsets[11] || !ReadPointer(core, task + gLayout.offsets[11], mm)) return false;
    directory = gLayout.initialPageDirectory;
    if (!mm) return true;
    return mm <= ~Types::U64(0) - gLayout.offsets[0] && ReadPointer(core, mm + gLayout.offsets[0], directory);
}

static bool PrepareCredential(CpuState::Core& core)
{
    Types::U64 parameters[6];
    if (!gInitialized || !ReadDescriptor(core, core.x[2], parameters, sizeof(parameters)) || parameters[4] > 2) return false;
    Types::U64 credentialPhysical = 0;
    Types::U64 securityPhysical = 0;
    Types::U64 counterPhysical = 0;
    if (!Resolve(core, parameters[1], gLayout.credentialBytes, credentialPhysical) ||
        !Resolve(core, parameters[3], gLayout.securityBytes, securityPhysical) ||
        !Resolve(core, parameters[2], 4, counterPhysical)) return false;
    const SlabPage* credentialPage = FindSlab(credentialPhysical);
    const SlabPage* securityPage = FindSlab(securityPhysical);
    if (!credentialPage || credentialPage->type != 1 || !securityPage || securityPage->type != 2) return false;
    Types::U8 credential[4096];
    Types::U8 security[4096];
    if (!ReadDescriptor(core, parameters[0], credential, gLayout.credentialBytes)) return false;
    Types::U64 originalSecurity = 0;
    std::memcpy(&originalSecurity, credential + gLayout.offsets[8], 8);
    if (!ReadDescriptor(core, originalSecurity, security, gLayout.securityBytes)) return false;
    const Types::U64 task = parameters[4] ? core.x[3] : parameters[5];
    Types::U64 directory = 0;
    if (!TaskPageDirectory(core, task, directory) || gLayout.offsets[6] < 8 || gLayout.offsets[15] > gLayout.securityBytes - 8)
        return false;
    const Types::U64 type = parameters[4];
    std::memcpy(credential + gLayout.offsets[6] - 8, &parameters[2], 8);
    std::memcpy(credential + gLayout.offsets[6], &task, 8);
    std::memcpy(credential + gLayout.offsets[5], &directory, 8);
    std::memcpy(credential + gLayout.offsets[7], &type, 8);
    std::memcpy(credential + gLayout.offsets[8], &parameters[3], 8);
    std::memcpy(security + gLayout.offsets[15], &parameters[1], 8);
    if (!Types::IsOk(Memory::WriteBlock(securityPhysical, security, gLayout.securityBytes))) return false;
    return Types::IsOk(Memory::WriteBlock(credentialPhysical, credential, gLayout.credentialBytes));
}

static bool UpdateCredential(CpuState::Core& core)
{
    Types::U64 physical = 0;
    if (!gInitialized || !Resolve(core, core.x[2], gLayout.credentialBytes, physical)) return false;
    const SlabPage* page = FindSlab(physical);
    if (!page || page->type != 1) return false;
    Types::U64 directory = core.x[3];

    Types::Status status = Types::Status::Ok;
    Memory::WritePhys(physical + gLayout.offsets[5], directory, Types::AccessSize::Doubleword, status);
    return Types::IsOk(status);
}

static bool MarkProtectedProcess(CpuState::Core& core)
{
    char path[32];
    Types::U64 credential = 0;
    Types::U64 physical = 0;
    if (!gInitialized || core.x[3] > ~Types::U64(0) - gLayout.offsets[10] ||
        !ReadDescriptor(core, core.x[2], path, sizeof(path)) ||
        !ReadPointer(core, core.x[3] + gLayout.offsets[10], credential) ||
        !Resolve(core, credential, gLayout.credentialBytes, physical)) return false;
    const SlabPage* page = FindSlab(physical);
    if (!page || page->type != 1 || gLayout.offsets[7] > gLayout.credentialBytes - 8) return false;
    Types::Status status = Types::Status::Ok;
    Types::U64 type = Memory::ReadPhys(physical + gLayout.offsets[7], Types::AccessSize::Doubleword, status);
    if (!Types::IsOk(status)) return false;
    if (!std::memcmp(path, "/system/bin/adbd", sizeof("/system/bin/adbd")) ||
        !std::memcmp(path, "/system/bin/process32", sizeof("/system/bin/process32")) ||
        !std::memcmp(path, "system/bin/process64", sizeof("system/bin/process64"))) type |= 4;
    if (!std::memcmp(path, "/system/bin/idmap2", sizeof("/system/bin/idmap2")) ||
        !std::memcmp(path, "/system/bin/patchoat", sizeof("/system/bin/patchoat"))) type &= ~Types::U64(2);
    Memory::WritePhys(physical + gLayout.offsets[7], type, Types::AccessSize::Doubleword, status);
    return Types::IsOk(status);
}

static bool ClearSecurityPointer(CpuState::Core& core)
{
    if (!gInitialized || core.x[2] < gLayout.offsets[8]) return false;
    Types::U64 physical = 0;
    if (!Resolve(core, core.x[2] - gLayout.offsets[8], gLayout.credentialBytes, physical)) return false;
    const SlabPage* page = FindSlab(physical);
    if (!page || page->type != 1) return false;
    Types::Status status = Types::Status::Ok;
    Memory::WritePhys(physical + gLayout.offsets[8], 0, Types::AccessSize::Doubleword, status);
    return Types::IsOk(status);
}

bool Kdp::Service(CpuState::Core& core)
{
    if (core.x[0] != FUNCTION_ID || !Rkp::PoolSize()) return false;
    if (core.x[1] == 7)
    {
        core.x[0] = ClearSecurityPointer(core) ? 0 : static_cast<Types::U64>(-22LL);
        return true;
    }
    if (core.x[1] == 9)
    {
        core.x[0] = MarkProtectedProcess(core) ? 0 : static_cast<Types::U64>(-22LL);
        return true;
    }
    if (core.x[1] == 5 || core.x[1] == 6)
    {
        const bool ok = core.x[1] == 5 ? PrepareCredential(core) : UpdateCredential(core);
        core.x[0] = ok ? 0 : static_cast<Types::U64>(-22LL);
        return true;
    }
    if (core.x[1] == 0x11 || core.x[1] == 0x12 || core.x[1] == 0x13 || core.x[1] == 0x15 || core.x[1] == 0x20)
    {
        core.x[0] = UpdateNamespace(core) ? 0 : static_cast<Types::U64>(-22LL);
        return true;
    }
    if (core.x[1] == 3 || core.x[1] == 4 || core.x[1] == 8 || core.x[1] == 0x10)
    {
        bool ok = false;
        if (core.x[1] == 3) ok = SetSlab(core);
        if (core.x[1] == 4) ok = SetFreePointer(core);
        if (core.x[1] == 0x10) ok = InitializeNamespace(core);
        if (core.x[1] == 8)
        {
            Types::U64 physical = 0;
            SlabPage* page = (gInitialized && Resolve(core, core.x[2], 4096, physical)) ? FindSlab(physical) : nullptr;
            ok = page != nullptr && Rkp::SetPageWritable(core, core.x[2], true);
            if (ok) *page = {};
        }
        core.x[0] = ok ? 0 : static_cast<Types::U64>(-22LL);
        return true;
    }
    if (core.x[1] == 2)
    {
        if (!gInitialized || core.x[2] < gLayout.credentialBytes || core.x[2] > 4096 || core.x[3] < gLayout.securityBytes ||
            core.x[3] > 4096 || ((core.x[2] | core.x[3]) & 7))
        {
            core.x[0] = static_cast<Types::U64>(-22LL);
            return true;
        }
        gCredentialSlotSize = static_cast<Types::U32>(core.x[2]);
        gSecuritySlotSize = static_cast<Types::U32>(core.x[3]);
        core.x[0] = 0;
        LOG_INFO(Log::Category::Smc, "kdp: registered slab sizes, credential=%u security=%u bytes",
                 gCredentialSlotSize, gSecuritySlotSize);
        return true;
    }
    if (core.x[1] != 0) return false;
    if (gInitialized || (core.x[2] & 7) || core.x[2] > ~Types::U64(0) - sizeof(Layout))
    {
        core.x[0] = static_cast<Types::U64>(-22LL);
        return true;
    }
    Types::U8 bytes[sizeof(Layout)];
    for (Types::U32 offset = 0; offset < sizeof(Layout); offset += 8)
    {
        Mmu::TranslationResult result = {};
        Mmu::FaultInfo fault = {};
        if (!Types::IsOk(Mmu::TranslateCoherent(core,core.x[2] + offset, Types::AccessType::Read, result, fault)) || result.device ||
            !Types::IsOk(Memory::ReadBlock(result.physicalAddress, bytes + offset, 8)))
        {
            core.x[0] = static_cast<Types::U64>(-14LL);
            return true;
        }
    }
    Layout layout;
    std::memcpy(&layout, bytes, sizeof(layout));
    if (layout.credentialBytes < 64 || layout.credentialBytes > 4096 || layout.securityBytes < 8 || layout.securityBytes > 4096 ||
        ((layout.credentialBytes | layout.securityBytes) & 3) ||
        layout.readOnlyEnd <= layout.readOnlyStart || (layout.initialPageDirectory & 4095))
    {
        core.x[0] = static_cast<Types::U64>(-22LL);
        return true;
    }
    for (Types::U32 index = 1; index <= 9; ++index)
    {
        const Types::U32 width = index == 5 || index == 6 || index == 7 || index == 8 ? 8 : 4;
        if (layout.offsets[index] <= layout.credentialBytes - width) continue;
        core.x[0] = static_cast<Types::U64>(-22LL);
        return true;
    }
    gLayout = layout;
    gInitialized = true;
    core.x[0] = 0;
    LOG_INFO(Log::Category::Smc, "kdp: registered credential layout, credential=%u security=%u bytes",
             layout.credentialBytes, layout.securityBytes);
    return true;
}
