#include "Rkp.hpp"

#include "Log.hpp"
#include "Memory.hpp"
#include "Mmu.hpp"

#include <cstring>

static Types::U64 gPoolAddress;
static Types::U64 gPoolSize;
static constexpr Types::U32 PAGE_BYTES = 4096;
static constexpr Types::U32 MAX_PAGES = Rkp::POOL_PAGES;
static Types::U32 gAllocations[MAX_PAGES];
static Types::U64 gPageDirectories[MAX_PAGES];
static Types::U64 gCodePages[MAX_PAGES];
static Rkp::ProtectionHandler gProtectionHandler;
static bool gStarted;
static bool gProtected;
static Types::U64 gKernelOffset;
static Types::U64 gInitialData[Rkp::INITIAL_DATA_WORDS];

void Rkp::SaveState(Rkp::SavedState& destination)
{
    destination.poolAddress = gPoolAddress;
    destination.poolSize = gPoolSize;
    std::memcpy(destination.allocations, gAllocations, sizeof(gAllocations));
    std::memcpy(destination.pageDirectories, gPageDirectories, sizeof(gPageDirectories));
    std::memcpy(destination.codePages, gCodePages, sizeof(gCodePages));
    destination.kernelOffset = gKernelOffset;
    std::memcpy(destination.initialData, gInitialData, sizeof(gInitialData));
    destination.started = gStarted;
    destination.protectedKernel = gProtected;
}

bool Rkp::RestoreState(const Rkp::SavedState& source)
{
    if (source.poolSize == 0)
    {
        if (source.poolAddress != 0 || source.started || source.protectedKernel) return false;
    }
    else
    {
        if (source.poolSize > Rkp::POOL_BYTES || (source.poolAddress & (PAGE_BYTES - 1)) != 0 ||
            (source.poolSize & (PAGE_BYTES - 1)) != 0 || source.poolAddress + source.poolSize < source.poolAddress)
        {
            return false;
        }
    }

    if (source.protectedKernel && !source.started) return false;

    const Types::U32 poolPages = static_cast<Types::U32>(source.poolSize / PAGE_BYTES);

    for (Types::U32 i = 0; i < MAX_PAGES; ++i)
    {
        if (i >= poolPages)
        {
            if (source.allocations[i] != 0) return false;
            continue;
        }

        const Types::U32 run = source.allocations[i];

        if (run == 0) continue;
        if (run == ~Types::U32(0) || run > poolPages - i) return false;

        for (Types::U32 j = 1; j < run; ++j)
        {
            if (source.allocations[i + j] != ~Types::U32(0)) return false;
        }

        i += run - 1;
    }

    gPoolAddress = source.poolAddress;
    gPoolSize = source.poolSize;
    std::memcpy(gAllocations, source.allocations, sizeof(gAllocations));
    std::memcpy(gPageDirectories, source.pageDirectories, sizeof(gPageDirectories));
    std::memcpy(gCodePages, source.codePages, sizeof(gCodePages));
    gKernelOffset = source.kernelOffset;
    std::memcpy(gInitialData, source.initialData, sizeof(gInitialData));
    gStarted = source.started;
    gProtected = source.protectedKernel;

    return true;
}

Types::Status Rkp::Configure(Types::U64 address, Types::U64 size)
{
    if (gPoolSize) return Types::Status::InvalidArgument;
    if (!size || size > POOL_BYTES || (address & 4095) || (size & 4095) || address + size < address)
        return Types::Status::InvalidArgument;
    if (!Memory::ResolveHost(address, size)) return Types::Status::InvalidArgument;
    gPoolAddress = address;
    gPoolSize = size;
    std::memset(gAllocations, 0, sizeof(gAllocations));
    gStarted = false;
    gProtected = false;
    return Types::Status::Ok;
}

void Rkp::Reset()
{
    gProtectionHandler = nullptr;
    std::memset(gPageDirectories, 0, sizeof(gPageDirectories));
    std::memset(gCodePages, 0, sizeof(gCodePages));
    gStarted = false;
    gProtected = false;
    gKernelOffset = 0;
    std::memset(gInitialData, 0, sizeof(gInitialData));
    gPoolAddress = 0;
    gPoolSize = 0;
    std::memset(gAllocations, 0, sizeof(gAllocations));
}

Types::U64 Rkp::PoolAddress()
{
    return gPoolAddress;
}

Types::U64 Rkp::PoolSize()
{
    return gPoolSize;
}

void Rkp::SetProtectionHandler(Rkp::ProtectionHandler handler)
{
    gProtectionHandler = handler;
}

static bool ReadWords(CpuState::Core& core, Types::U64 address, Types::U64* words, Types::U32 count)
{
    if ((address & 7) || address + Types::U64(count) * 8 < address) return false;
    for (Types::U32 index = 0; index < count; ++index)
    {
        Mmu::TranslationResult result = {};
        Mmu::FaultInfo fault = {};
        if (!Types::IsOk(Mmu::TranslateCoherent(core,address + Types::U64(index) * 8, Types::AccessType::Read, result, fault))) return false;
        if (result.device || !Memory::ResolveHost(result.physicalAddress, 8)) return false;
        Types::Status status = Types::Status::Ok;
        words[index] = Memory::ReadPhys(result.physicalAddress, Types::AccessSize::Doubleword, status);
        if (!Types::IsOk(status)) return false;
    }
    return true;
}

static bool Start(CpuState::Core& core)
{
    Types::U64 data[20];
    if (gStarted || !gProtectionHandler || !ReadWords(core, core.x[2], data, 20) || data[0] != 0x5AFE0001)
    {
        core.x[0] = static_cast<Types::U64>(-22LL);
        return true;
    }
    const Types::U64 textStart = data[10] - core.x[3];
    const Types::U64 textSize = data[11] - data[10];
    const Types::U64 readOnlyStart = data[15] - core.x[3];
    const Types::U64 readOnlySize = data[16] - data[15];
    if (!textSize || !readOnlySize || ((textStart | textSize | readOnlyStart | readOnlySize) & (PAGE_BYTES - 1)) ||
        !Memory::ResolveHost(textStart, textSize) || !Memory::ResolveHost(readOnlyStart, readOnlySize))
    {
        core.x[0] = static_cast<Types::U64>(-22LL);
        return true;
    }
    std::memcpy(gInitialData, data, sizeof(data));
    gKernelOffset = core.x[3];
    gStarted = true;
    core.x[0] = 0;
    LOG_INFO(Log::Category::Smc, "rkp: registered kernel text 0x%llx+0x%llx and rodata 0x%llx+0x%llx",
             static_cast<unsigned long long>(textStart), static_cast<unsigned long long>(textSize),
             static_cast<unsigned long long>(readOnlyStart), static_cast<unsigned long long>(readOnlySize));
    return true;
}

static bool DeferredStart(CpuState::Core& core)
{
    if (!gStarted || !gProtectionHandler)
    {
        core.x[0] = static_cast<Types::U64>(-22LL);
        return true;
    }
    if (gProtected)
    {
        core.x[0] = 0;
        return true;
    }
    const Types::U64 textStart = gInitialData[10] - gKernelOffset;
    const Types::U64 textSize = gInitialData[11] - gInitialData[10];
    const Types::U64 readOnlyStart = gInitialData[15] - gKernelOffset;
    const Types::U64 readOnlySize = gInitialData[16] - gInitialData[15];
    if (!gProtectionHandler(textStart, textSize, false))
    {
        core.x[0] = static_cast<Types::U64>(-5LL);
        return true;
    }
    if (!gProtectionHandler(readOnlyStart, readOnlySize, false))
    {
        gProtectionHandler(textStart, textSize, true);
        core.x[0] = static_cast<Types::U64>(-5LL);
        return true;
    }
    gProtected = true;
    core.x[0] = 0;
    LOG_INFO(Log::Category::Smc, "rkp: protected kernel text 0x%llx+0x%llx and rodata 0x%llx+0x%llx",
             static_cast<unsigned long long>(textStart), static_cast<unsigned long long>(textSize),
             static_cast<unsigned long long>(readOnlyStart), static_cast<unsigned long long>(readOnlySize));
    return true;
}

static bool ResolveOutput(CpuState::Core& core, Types::U64 address, Types::U64& physical)
{
    if (address & 7) return false;
    Mmu::TranslationResult result = {};
    Mmu::FaultInfo fault = {};
    if (!Types::IsOk(Mmu::TranslateCoherent(core,address, Types::AccessType::Write, result, fault))) return false;
    if (result.device || !Memory::ResolveHost(result.physicalAddress, 8)) return false;
    physical = result.physicalAddress;
    return true;
}

static void WriteOutput(Types::U64 address, Types::U64 value)
{
    Types::U8 bytes[8];
    for (Types::U32 index = 0; index < 8; ++index) bytes[index] = static_cast<Types::U8>(value >> (index * 8));
    Memory::WriteBlock(address, bytes, 8);
}

static bool Allocate(CpuState::Core& core)
{
    Types::U64 output = 0;
    const Types::U64 count = core.x[3];
    if (!ResolveOutput(core, core.x[2], output) || !count || count > gPoolSize / PAGE_BYTES || core.x[4] > 1 || core.x[5])
    {
        core.x[0] = static_cast<Types::U64>(-22LL);
        return true;
    }
    Types::U32 run = 0;
    for (Types::U32 index = 0; index < gPoolSize / PAGE_BYTES; ++index)
    {
        run = gAllocations[index] ? 0 : run + 1;
        if (run != count) continue;
        const Types::U32 first = index + 1 - run;
        const Types::U64 address = gPoolAddress + Types::U64(first) * PAGE_BYTES;
        std::memset(Memory::ResolveHost(address, count * PAGE_BYTES), 0, count * PAGE_BYTES);
        gAllocations[first] = static_cast<Types::U32>(count);
        for (Types::U32 page = first + 1; page <= index; ++page) gAllocations[page] = ~Types::U32(0);
        WriteOutput(output, address);
        core.x[0] = 0;
        LOG_DEBUG(Log::Category::Smc, "rkp: allocated %llu pages at 0x%llx",
                  static_cast<unsigned long long>(count), static_cast<unsigned long long>(address));
        return true;
    }
    WriteOutput(output, 0);
    core.x[0] = 0;
    return true;
}

static bool Free(CpuState::Core& core)
{
    Types::U64 address = core.x[2];
    if (!Memory::IsRam(address))
    {
        Mmu::TranslationResult result = {};
        Mmu::FaultInfo fault = {};
        if (!Types::IsOk(Mmu::TranslateCoherent(core,address, Types::AccessType::Read, result, fault)))
        {
            core.x[0] = static_cast<Types::U64>(-22LL);
            return true;
        }
        address = result.physicalAddress;
    }
    if ((address & (PAGE_BYTES - 1)) || address < gPoolAddress || address - gPoolAddress >= gPoolSize)
    {
        core.x[0] = static_cast<Types::U64>(-22LL);
        return true;
    }
    const Types::U32 first = static_cast<Types::U32>((address - gPoolAddress) / PAGE_BYTES);
    const Types::U32 count = gAllocations[first];
    if (!count || count == ~Types::U32(0))
    {
        core.x[0] = static_cast<Types::U64>(-22LL);
        return true;
    }
    if (gStarted && (!gProtectionHandler || !gProtectionHandler(address, Types::U64(count) * PAGE_BYTES, true)))
    {
        core.x[0] = static_cast<Types::U64>(-5LL);
        return true;
    }
    for (Types::U64& page : gPageDirectories)
        if (page >= address && page - address < Types::U64(count) * PAGE_BYTES) page = 0;
    for (Types::U64& page : gCodePages)
        if (page >= address && page - address < Types::U64(count) * PAGE_BYTES) page = 0;
    std::memset(gAllocations + first, 0, count * sizeof(gAllocations[0]));
    core.x[0] = 0;
    return true;
}

bool Rkp::SetPageWritable(CpuState::Core& core, Types::U64 address, bool writable)
{
    Mmu::TranslationResult result = {};
    Mmu::FaultInfo fault = {};
    if (!gStarted || !gProtectionHandler || (address & (PAGE_BYTES - 1)) ||
        !Types::IsOk(Mmu::TranslateCoherent(core,address, Types::AccessType::Read, result, fault)) || result.device ||
        !Memory::ResolveHost(result.physicalAddress, PAGE_BYTES))
    {
        return false;
    }
    return gProtectionHandler(result.physicalAddress, PAGE_BYTES, writable);
}

static bool SetDirectoryWritable(CpuState::Core& core, bool writable)
{
    Mmu::TranslationResult result = {};
    Mmu::FaultInfo fault = {};
    if (!Types::IsOk(Mmu::TranslateCoherent(core,core.x[2], Types::AccessType::Read, result, fault)) || result.physicalAddress == 0)
    {
        return false;
    }
    Types::U64* slot = nullptr;
    for (Types::U64& page : gPageDirectories)
    {
        if (page != 0 && page == result.physicalAddress)
        {
            slot = &page;
            break;
        }
        if (!writable && !page && !slot) slot = &page;
    }
    if (!slot || !Rkp::SetPageWritable(core, core.x[2], writable)) return false;
    *slot = writable ? 0 : result.physicalAddress;
    return true;
}

bool Rkp::WritePageDirectory(Types::U64 address, Types::U64 value, Types::AccessSize size)
{
    if (!gStarted || size != Types::AccessSize::Doubleword || (address & 7)) return false;
    bool registered = false;
    for (Types::U64 page : gPageDirectories)
        if (page && page == (address & ~Types::U64(4095))) registered = true;
    if (!registered) return false;
    if ((value & 1) && ((value & 3) != 3 || !Memory::ResolveHost(value & 0x0000FFFFFFFFF000ULL, PAGE_BYTES))) return false;
    Types::Status status = Types::Status::Ok;
    Memory::WritePhys(address, value, size, status);
    return Types::IsOk(status);
}

static bool ProtectCode(CpuState::Core& core, Types::U64 executableBytes)
{
    const Types::U64 address = core.x[2];
    const Types::U64 size = core.x[3];
    if (!gStarted || !gProtectionHandler || !size || size > Rkp::POOL_BYTES ||
        ((address | size | executableBytes) & (PAGE_BYTES - 1)) || executableBytes > size || address + size < address || core.x[4] > 1 || core.x[5])
    {
        core.x[0] = static_cast<Types::U64>(-22LL);
        return true;
    }
    
    Types::U64 pages[MAX_PAGES];
    const Types::U32 count = static_cast<Types::U32>(size / PAGE_BYTES);
    for (Types::U32 index = 0; index < count; ++index)
    {
        Mmu::TranslationResult result = {};
        Mmu::FaultInfo fault = {};
        if (!Types::IsOk(Mmu::TranslateCoherent(core,address + Types::U64(index) * PAGE_BYTES, Types::AccessType::Read, result, fault)) ||
            result.device || !Memory::ResolveHost(result.physicalAddress, PAGE_BYTES))
        {
            core.x[0] = static_cast<Types::U64>(-14LL);
            return true;
        }
        pages[index] = result.physicalAddress;
    }

    Types::U32 available = 0;
    for (Types::U64 page : gCodePages) if (!page) ++available;
    if (!core.x[4] && executableBytes / PAGE_BYTES > available)
    {
        core.x[0] = static_cast<Types::U64>(-12LL);
        return true;
    }

    for (Types::U32 index = 0; index < count; ++index)
    {
        if (!gProtectionHandler(pages[index], PAGE_BYTES, core.x[4] != 0))
        {
            core.x[0] = static_cast<Types::U64>(-5LL);
            return true;
        }
        Types::U64* empty = nullptr;
        bool found = false;
        for (Types::U64& page : gCodePages)
        {
            if (page == pages[index])
            {
                found = true;
                if (core.x[4]) page = 0;
            }
            if (!page && !empty) empty = &page;
        }
        if (!core.x[4] && Types::U64(index) * PAGE_BYTES < executableBytes && !found && empty) *empty = pages[index];
    }

    core.x[0] = 0;
    return true;
}

bool Rkp::WriteInstruction(Types::U64 address, Types::U64 value, Types::AccessSize size)
{
    if (!gStarted || size != Types::AccessSize::Word || (address & 3)) return false;
    const Types::U64 text = gInitialData[10] - gKernelOffset;
    bool executable = gProtected && address >= text && address - text < gInitialData[11] - gInitialData[10];
    for (Types::U64 page : gCodePages)
        if (page && page == (address & ~Types::U64(4095))) executable = true;
    if (!executable) return false;
    Types::Status status = Types::Status::Ok;
    Memory::WritePhys(address, value, size, status);
    return Types::IsOk(status);
}

static bool ModuleLoad(CpuState::Core& core)
{
    Types::U64 descriptor[7];
    if ((core.x[2] != 1 && core.x[2] != 2) || core.x[4] || core.x[5] ||
        !ReadWords(core, core.x[3], descriptor, 7) || descriptor[0] || descriptor[1] || descriptor[4] < descriptor[3])
    {
        core.x[0] = static_cast<Types::U64>(-22LL);
        return true;
    }

    CpuState::Core request = core;
    request.x[4] = core.x[2] == 2 ? 1 : 0;
    request.x[2] = descriptor[2];
    request.x[3] = descriptor[4];

    if (request.x[3])
    {
        ProtectCode(request, descriptor[3]);
        if (request.x[0])
        {
            core.x[0] = request.x[0];
            return true;
        }
    }

    request.x[2] = descriptor[5];
    request.x[3] = descriptor[6];
    if (request.x[3]) ProtectCode(request, descriptor[6]);
    else request.x[0] = 0;
    core.x[0] = request.x[0];
    return true;
}

bool Rkp::Service(CpuState::Core& core)
{
    if (core.x[0] != FUNCTION_ID || !gPoolSize) return false;
    if (core.x[1] == START) return Start(core);
    if (core.x[1] == DEFERRED_START) return DeferredStart(core);
    if (core.x[1] == PGD_READ_ONLY || core.x[1] == PGD_READ_WRITE)
    {
        core.x[0] = SetDirectoryWritable(core, core.x[1] == PGD_READ_WRITE) ? 0 : static_cast<Types::U64>(-22LL);
        return true;
    }

    if (core.x[1] == ALLOCATE) return Allocate(core);
    if (core.x[1] == FREE) return Free(core);
    if (core.x[1] == BPF_LOAD || core.x[1] == KPROBE_PAGE) return ProtectCode(core, core.x[3]);
    if (core.x[1] == MODULE_LOAD) return ModuleLoad(core);
    if (core.x[1] != GET_RO_INFO) return false;

    Types::U64 addressOutput = 0;
    Types::U64 sizeOutput = 0;
    if (!ResolveOutput(core, core.x[2], addressOutput) || !ResolveOutput(core, core.x[3], sizeOutput) || addressOutput == sizeOutput)
    {
        core.x[0] = static_cast<Types::U64>(-22LL);
        LOG_WARN(Log::Category::Smc, "rkp: invalid GET_RO_INFO output pointers");
        return true;
    }

    Types::U8 addressBytes[8];
    Types::U8 sizeBytes[8];
    for (Types::U32 index = 0; index < 8; ++index)
    {
        addressBytes[index] = static_cast<Types::U8>(gPoolAddress >> (index * 8));
        sizeBytes[index] = static_cast<Types::U8>(gPoolSize >> (index * 8));
    }

    const Types::Status addressStatus = Memory::WriteBlock(addressOutput, addressBytes, 8);
    const Types::Status sizeStatus = Memory::WriteBlock(sizeOutput, sizeBytes, 8);
    core.x[0] = Types::IsOk(addressStatus) && Types::IsOk(sizeStatus) ? 0 : static_cast<Types::U64>(-14LL);
    LOG_DEBUG(Log::Category::Smc, "rkp: GET_RO_INFO pool=0x%llx size=0x%llx",
              static_cast<unsigned long long>(gPoolAddress), static_cast<unsigned long long>(gPoolSize));
    return true;
}
