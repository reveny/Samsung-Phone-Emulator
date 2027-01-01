#include "Arm32Hvf.hpp"

#include "Arm32.hpp"
#include "Arm32Jit.hpp"
#include "Clock.hpp"
#include "Hvf.hpp"
#include "Log.hpp"
#include "Machine.hpp"
#include "Memory.hpp"
#include "Mmu.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>

static thread_local Types::U64 gReturnAddresses[4];
static thread_local Types::U64 gStateAddresses[4];
static thread_local Types::U64 gSavedState;
static thread_local Types::U64 gEntryState;
static thread_local Types::U64 gEntryAddress;
static thread_local bool gSavedStateValid;
static thread_local Types::U32 gReturnCount;
static thread_local Types::U64 gGuestDebugControl;
static thread_local Types::U64 gGuestBreakpoints[16][2];
static thread_local Arm32::State gArm;
static thread_local char gError[256];
static thread_local Types::U64 gEntries;
static thread_local Types::U32 gTrace[32][19];
static thread_local Types::U32 gTraceIndex;

void Arm32Hvf::CaptureThread(Arm32Hvf::ThreadState& destination)
{
    std::memcpy(destination.returnAddresses, gReturnAddresses, sizeof(gReturnAddresses));
    std::memcpy(destination.stateAddresses, gStateAddresses, sizeof(gStateAddresses));
    destination.savedState = gSavedState;
    destination.entryState = gEntryState;
    destination.entryAddress = gEntryAddress;
    destination.guestDebugControl = gGuestDebugControl;
    std::memcpy(destination.guestBreakpoints, gGuestBreakpoints, sizeof(gGuestBreakpoints));
    destination.returnCount = gReturnCount;
    destination.savedStateValid = gSavedStateValid;
    destination.arm = gArm;
    destination.arm.fetchWindow.valid = false;
}

void Arm32Hvf::RestoreThread(const Arm32Hvf::ThreadState& source)
{
    std::memcpy(gReturnAddresses, source.returnAddresses, sizeof(gReturnAddresses));
    std::memcpy(gStateAddresses, source.stateAddresses, sizeof(gStateAddresses));
    gSavedState = source.savedState;
    gEntryState = source.entryState;
    gEntryAddress = source.entryAddress;
    gGuestDebugControl = source.guestDebugControl;
    std::memcpy(gGuestBreakpoints, source.guestBreakpoints, sizeof(gGuestBreakpoints));
    gReturnCount = source.returnCount <= 4 ? source.returnCount : 0;
    gSavedStateValid = source.savedStateValid;
    gArm = source.arm;
    gArm.fetchWindow.valid = false;
}

struct TaskUsage
{
    Types::U64 key;
    Types::U64 retired;
    Types::U64 slices;
    Types::U32 samplePc;
};

static constexpr Types::U32 SLICE_INSTRUCTIONS = 32768;
static constexpr Types::U64 SLICE_NANOS = 2000000;
static constexpr const char* UNDEFINED_FATAL_ENV = "DM2Q_ARM32_UNDEFINED_FATAL";
static constexpr Types::U32 TASK_USAGE_CAPACITY = 256;
static constexpr Types::U32 TASK_USAGE_REPORTED = 16;
static constexpr Types::U64 TASK_KEY_ASID_FLAG = 1ULL << 32;
static thread_local TaskUsage gUsage[TASK_USAGE_CAPACITY];
static thread_local Types::U32 gUsageCount;
static thread_local Types::U64 gUsageOverflow;

static Types::U64 SliceKey(hv_vcpu_t cpu, const CpuState::Core& core)
{
    Types::U64 pid = 0;
    if (hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_CONTEXTIDR_EL1, &pid) == HV_SUCCESS && pid) return pid;
    return TASK_KEY_ASID_FLAG | Mmu::GetContext(core.coreIndex).asid;
}

static void RecordUsage(Types::U64 key, Types::U64 retired, Types::U32 pc)
{
    for (Types::U32 index = 0; index < gUsageCount; ++index)
    {
        if (gUsage[index].key != key) continue;
        gUsage[index].retired += retired;
        ++gUsage[index].slices;
        return;
    }
    if (gUsageCount == TASK_USAGE_CAPACITY)
    {
        gUsageOverflow += retired;
        return;
    }
    gUsage[gUsageCount++] = { key, retired, 1, pc };
}

static bool UndefinedFatal()
{
    static const bool fatal = std::getenv(UNDEFINED_FATAL_ENV) != nullptr;

    return fatal;
}

static bool Check(hv_return_t result, const char* operation)
{
    if (result == HV_SUCCESS) return true;
    std::snprintf(gError, sizeof(gError), "%s failed: 0x%x", operation, result);
    return false;
}

const char* Arm32Hvf::LastError()
{
    return gError;
}

bool Arm32Hvf::Enable(hv_vcpu_t cpu)
{
    gReturnCount = 0;
    gEntryAddress = 0;
    gSavedStateValid = false;
    gGuestDebugControl = 0;
    std::memset(gGuestBreakpoints, 0, sizeof(gGuestBreakpoints));
    gEntries = 0;
    gUsageCount = 0;
    gUsageOverflow = 0;
    gTraceIndex = 0;
    gError[0] = 0;
    Arm32::Reset(gArm);
    Types::U64 features = 0;
    if (!Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_ID_AA64PFR0_EL1, &features), "read CPU features")) return false;
    features = (features & ~Types::U64(15)) | 2;
    return Check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_ID_AA64PFR0_EL1, features), "advertise ARM32 interpreter") &&
           Check(hv_vcpu_set_trap_debug_exceptions(cpu, true), "trap interpreter return breakpoints") &&
           Check(hv_vcpu_set_trap_debug_reg_accesses(cpu, true), "virtualize debug registers");
}

bool Arm32Hvf::ConfigureReturns(hv_vcpu_t cpu, Types::U64 kernelOffset)
{
    if (gReturnCount) return true;
    const auto& boot = Machine::Boot();
    const Types::U64 bytes = boot.imageBytes < 0x20000 ? boot.imageBytes : 0x20000;
    const auto* words = static_cast<const Types::U32*>(Memory::ResolveHost(boot.loadAddress, bytes));
    if (!words) return false;
    for (Types::U64 offset = 4; offset < bytes / 4; ++offset)
    {
        if (words[offset] != 0xD69F03E0) continue;
        Types::U64 previous = offset - 1;
        if (words[previous] == 0xD503201F) --previous;
        if ((words[previous] & 0xFFC003FF) != 0x910003FF || words[previous - 1] != 0xF9407BFE) continue;
        if (gReturnCount == 2)
        {
            std::snprintf(gError, sizeof(gError), "too many kernel return sites for ARM32 breakpoints");
            return false;
        }
        const Types::U64 address = boot.loadAddress + kernelOffset + offset * 4;
        const auto valueRegister = static_cast<hv_sys_reg_t>(HV_SYS_REG_DBGBVR0_EL1 + gReturnCount * 8);
        const auto controlRegister = static_cast<hv_sys_reg_t>(HV_SYS_REG_DBGBCR0_EL1 + gReturnCount * 8);
        if (!Check(hv_vcpu_set_sys_reg(cpu, valueRegister, address), "set kernel return address") ||
            !Check(hv_vcpu_set_sys_reg(cpu, controlRegister, 0x1E7), "enable kernel return breakpoint")) return false;
        Types::U64 stateOffset = offset;
        while (stateOffset && offset - stateOffset < 32 && words[stateOffset] != 0xD5184016) --stateOffset;
        if (words[stateOffset] != 0xD5184016)
        {
            std::snprintf(gError, sizeof(gError), "kernel return state write was not recognized");
            return false;
        }
        const Types::U64 stateAddress = boot.loadAddress + kernelOffset + stateOffset * 4;
        const auto stateValue = static_cast<hv_sys_reg_t>(HV_SYS_REG_DBGBVR0_EL1 + (gReturnCount + 2) * 8);
        const auto stateControl = static_cast<hv_sys_reg_t>(HV_SYS_REG_DBGBCR0_EL1 + (gReturnCount + 2) * 8);
        if (!Check(hv_vcpu_set_sys_reg(cpu, stateValue, stateAddress), "set return state interception") ||
            !Check(hv_vcpu_set_sys_reg(cpu, stateControl, 0x1E7), "enable return state interception")) return false;
        gStateAddresses[gReturnCount] = stateAddress;
        gReturnAddresses[gReturnCount++] = address;
        LOG_INFO(Log::Category::Machine, "arm32: kernel return interception at 0x%llx", static_cast<unsigned long long>(address));
    }
    if (!gReturnCount)
    {
        std::snprintf(gError, sizeof(gError), "kernel return sequence was not recognized");
        return false;
    }
    return Check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_MDSCR_EL1, gGuestDebugControl | 0xA000), "enable return interception");
}

bool Arm32Hvf::IsReturnAddress(Types::U64 address)
{
    for (Types::U32 index = 0; index < gReturnCount; ++index)
        if (gReturnAddresses[index] == address || gStateAddresses[index] == address) return true;
    if (gEntryAddress == address) return true;
    return false;
}

bool Arm32Hvf::DebugRegister(hv_vcpu_t cpu, Types::U32 encoding, bool read, Types::U64& value)
{
    if ((encoding & ~0x79U) == HV_SYS_REG_DBGBVR0_EL1)
    {
        const Types::U32 slot = (encoding >> 3) & 15;
        const Types::U32 control = encoding & 1;
        if (read) value = gGuestBreakpoints[slot][control];
        else
        {
            if (control && (value & 1))
            {
                std::snprintf(gError, sizeof(gError), "guest hardware breakpoints conflict with ARM32 return interception");
                return true;
            }
            gGuestBreakpoints[slot][control] = value;
        }
        return true;
    }
    if (encoding != HV_SYS_REG_MDSCR_EL1) return false;
    if (read) value = gGuestDebugControl;
    else
    {
        gGuestDebugControl = value;
        Check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_MDSCR_EL1, value | (gReturnCount ? 0xA000 : 0)), "write guest debug control");
    }
    return true;
}

static bool SyncContext(hv_vcpu_t cpu, CpuState::Core& core)
{
    Mmu::Context context = {};
    if (!Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_TTBR0_EL1, &context.ttbr0), "ARM32 TTBR0") ||
        !Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_TTBR1_EL1, &context.ttbr1), "ARM32 TTBR1") ||
        !Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_TCR_EL1, &context.tcr), "ARM32 TCR") ||
        !Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_MAIR_EL1, &context.mair), "ARM32 MAIR") ||
        !Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_SCTLR_EL1, &context.sctlr), "ARM32 SCTLR")) return false;
    context.enabled = context.sctlr & 1;
    context.asid = static_cast<Types::U16>(((context.tcr & (1ULL << 22)) ? context.ttbr1 : context.ttbr0) >> 48);
    Mmu::SetContext(core.coreIndex, context);
    Mmu::InvalidateAll();
    core.currentEl = 0;
    core.pan = 0;
    return true;
}

static bool SyncFloating(hv_vcpu_t cpu, bool toNative)
{
    for (Types::U32 index = 0; index < 16; ++index)
    {
        hv_simd_fp_uchar16_t value;
        const auto reg = static_cast<hv_simd_fp_reg_t>(HV_SIMD_FP_REG_Q0 + index);
        if (toNative)
        {
            std::memcpy(&value, &gArm.d[index * 2], 16);
            if (!Check(hv_vcpu_set_simd_fp_reg(cpu, reg, value), "restore interpreted vector")) return false;
        }
        else
        {
            if (!Check(hv_vcpu_get_simd_fp_reg(cpu, reg, &value), "read interpreted vector")) return false;
            std::memcpy(&gArm.d[index * 2], &value, 16);
        }
    }
    if (toNative)
        return Check(hv_vcpu_set_reg(cpu, HV_REG_FPCR, gArm.fpscr & 0x07F79F00), "restore ARM32 FP control") &&
               Check(hv_vcpu_set_reg(cpu, HV_REG_FPSR, gArm.fpscr & 0xF800009F), "restore ARM32 FP status");
    Types::U64 control = 0, status = 0;
    if (!Check(hv_vcpu_get_reg(cpu, HV_REG_FPCR, &control), "read ARM32 FP control") ||
        !Check(hv_vcpu_get_reg(cpu, HV_REG_FPSR, &status), "read ARM32 FP status")) return false;
    gArm.fpscr = static_cast<Types::U32>(control | status);
    return true;
}

bool Arm32Hvf::WillInterpret(hv_vcpu_t cpu)
{
    Types::U64 pc = 0, saved = 0;
    if (!Check(hv_vcpu_get_reg(cpu, HV_REG_PC, &pc), "inspect return PC")) return false;
    bool returning = false;
    for (Types::U32 index = 0; index < gReturnCount; ++index) returning |= pc == gReturnAddresses[index];
    if (!returning) return false;
    if (!Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, &saved), "inspect return mode")) return false;
    return ((gSavedStateValid ? gSavedState : saved) & 0x10) != 0;
}

bool Arm32Hvf::HandleReturn(hv_vcpu_t cpu, CpuState::Core& core)
{
    Types::U64 pc = 0;
    if (!Check(hv_vcpu_get_reg(cpu, HV_REG_PC, &pc), "breakpoint address")) return false;
    if (pc == gEntryAddress)
    {
        gEntryAddress = 0;
        return Check(hv_vcpu_set_reg(cpu, HV_REG_X23, gEntryState), "restore emulated saved state") &&
               Check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_DBGBCR4_EL1, 0), "disable entry interception") &&
               Check(hv_vcpu_set_reg(cpu, HV_REG_PC, pc + 4), "advance saved state read");
    }
    for (Types::U32 index = 0; index < gReturnCount; ++index)
    {
        if (pc != gStateAddresses[index]) continue;
        if (!Check(hv_vcpu_get_reg(cpu, HV_REG_X22, &gSavedState), "read full return state")) return false;
        gSavedStateValid = true;
        return Check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, gSavedState), "write native return state") &&
               Check(hv_vcpu_set_reg(cpu, HV_REG_PC, pc + 4), "advance return state write");
    }
    Types::U64 target = 0, saved = 0;
    if (!Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_ELR_EL1, &target), "return address") ||
        !Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, &saved), "return state")) return false;
    if (gSavedStateValid) saved = gSavedState;
    gSavedStateValid = false;
    if (!(saved & 0x10))
        return Check(hv_vcpu_set_reg(cpu, HV_REG_CPSR, saved), "native return state") &&
               Check(hv_vcpu_set_reg(cpu, HV_REG_PC, target), "native return address");
    if ((saved & 31) != 0x10 || target > 0xFFFFFFFF)
    {
        std::snprintf(gError, sizeof(gError), "unsupported ARM32 return mode 0x%llx", static_cast<unsigned long long>(saved));
        return false;
    }
    if (!SyncContext(cpu, core) || !SyncFloating(cpu, false)) return false;
    for (Types::U32 index = 0; index < 15; ++index)
    {
        Types::U64 value = 0;
        if (!Check(hv_vcpu_get_reg(cpu, static_cast<hv_reg_t>(HV_REG_X0 + index), &value), "ARM32 register")) return false;
        gArm.r[index] = static_cast<Types::U32>(value);
    }
    Types::U64 access = 0;
    if (!Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_CPACR_EL1, &access), "ARM32 floating access")) return false;
    gArm.floatingEnabled = ((access >> 20) & 3) == 3;
    Types::U64 tls = 0;
    if (!Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_TPIDRRO_EL0, &tls), "ARM32 TLS")) return false;
    gArm.tls = static_cast<Types::U32>(tls);
    gArm.cpsr = static_cast<Types::U32>(saved);
    gArm.r[15] = static_cast<Types::U32>(target) & ((saved & 0x20) ? ~1U : ~3U);
    gArm.exclusiveBytes = 0;
    gArm.fetchWindow.valid = false;
    if (++gEntries <= 8)
        LOG_INFO(Log::Category::Machine, "arm32: interpreting entry 0x%llx cpsr=0x%llx",
                 static_cast<unsigned long long>(target), static_cast<unsigned long long>(saved));
    Arm32::Result result = Arm32::Result::Continue;
    const bool traceEnabled = Log::IsEnabled(Log::Category::Machine, Log::Level::Debug);
    const Types::U64 start = Clock::HostNanos();
    const Types::U64 retiredBefore = gArm.retired;
    const Types::U32 slicePc = gArm.r[15];
    if (!traceEnabled && Arm32Jit::Enabled())
    {
        result = Arm32Jit::Run(gArm, core, SLICE_INSTRUCTIONS, start + SLICE_NANOS, Hvf::VirtualCounter);
    }
    else for (Types::U32 count = 0; count < SLICE_INSTRUCTIONS; ++count)
    {
        const Types::U32 previousPc = gArm.r[15];
        result = Arm32::Step(gArm, core, Hvf::VirtualCounter);
        if (traceEnabled)
        {
            auto* trace = gTrace[gTraceIndex++ & 31];
            trace[0] = previousPc;
            trace[1] = gArm.instruction;
            trace[2] = gArm.cpsr;
            std::memcpy(trace + 3, gArm.r, sizeof(gArm.r));
        }
        if (result != Arm32::Result::Continue) break;
        if ((count & 1023) == 1023 && Clock::HostNanos() - start >= SLICE_NANOS) break;
    }
    RecordUsage(SliceKey(cpu, core), gArm.retired - retiredBefore, slicePc);
    if (result == Arm32::Result::Undefined || (result == Arm32::Result::MemoryFault && gArm.fault.address < 4096))
    {
        for (Types::U32 index = 0; index < 32; ++index)
        {
            const auto* trace = gTrace[(gTraceIndex + index) & 31];
            LOG_DEBUG(Log::Category::Machine, "arm32: trace pc=%x insn=%x cpsr=%x r0=%x r1=%x r2=%x r3=%x r4=%x r5=%x lr=%x next=%x",
                     trace[0], trace[1], trace[2], trace[3], trace[4], trace[5], trace[6], trace[7], trace[8], trace[17], trace[18]);
        }
    }
    if (result == Arm32::Result::SupervisorCall && gArm.r[7] == 4 && gArm.r[0] <= 2)
    {
        char output[513] = {};
        const Types::U32 bytes = gArm.r[2] < sizeof(output) - 1 ? gArm.r[2] : sizeof(output) - 1;
        for (Types::U32 offset = 0; offset < bytes; ++offset)
        {
            Types::Status status = Types::Status::Ok;
            output[offset] = static_cast<char>(Mmu::Read(core, gArm.r[1] + offset, Types::AccessSize::Byte, status));
            if (!Types::IsOk(status)) break;
        }
        LOG_INFO(Log::Category::Machine, "arm32: guest fd %u: %s", gArm.r[0], output);
    }
    if (result == Arm32::Result::SupervisorCall && (gArm.r[7] == 1 || gArm.r[7] == 248))
        LOG_INFO(Log::Category::Machine, "arm32: guest %s status=%u retired=%llu",
                 gArm.r[7] == 248 ? "exit_group" : "exit", gArm.r[0], static_cast<unsigned long long>(gArm.retired));
    if (result == Arm32::Result::SupervisorCall)
        LOG_DEBUG(Log::Category::Machine, "arm32: syscall %u pc=0x%x args=0x%x,0x%x,0x%x retired=%llu",
                 gArm.r[7], gArm.r[15], gArm.r[0], gArm.r[1], gArm.r[2], static_cast<unsigned long long>(gArm.retired));
    if (result == Arm32::Result::MemoryFault)
        LOG_DEBUG(Log::Category::Machine, "arm32: fault pc=0x%x address=0x%llx access=%u fsc=0x%x",
                 gArm.r[15], static_cast<unsigned long long>(gArm.fault.address),
                 static_cast<unsigned>(gArm.fault.accessType), gArm.fault.faultStatusCode);
    if (result == Arm32::Result::Undefined && UndefinedFatal())
    {
        std::snprintf(gError, sizeof(gError), "ARM32 unsupported instruction 0x%08x at 0x%08x cpsr=0x%08x after %llu instructions",
                      gArm.instruction, gArm.r[15], gArm.cpsr, static_cast<unsigned long long>(gArm.retired));
        return false;
    }
    if (result == Arm32::Result::Undefined)
        LOG_WARN(Log::Category::Machine, "arm32: undefined instruction 0x%08x at 0x%08x cpsr=0x%08x delivered to the guest",
                 gArm.instruction, gArm.r[15], gArm.cpsr);
    for (Types::U32 index = 0; index < 15; ++index)
        if (!Check(hv_vcpu_set_reg(cpu, static_cast<hv_reg_t>(HV_REG_X0 + index), gArm.r[index]), "restore ARM32 register")) return false;
    if (!SyncFloating(cpu, true)) return false;
    Types::U64 vector = 0;
    if (!Check(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_VBAR_EL1, &vector), "ARM32 exception vector")) return false;
    Types::U64 syndrome = 0;
    if (result == Arm32::Result::SupervisorCall) syndrome = (0x11ULL << 26) | (gArm.instructionBytes == 4 ? 1ULL << 25 : 0) | gArm.immediate;
    if (result == Arm32::Result::Undefined) syndrome = 1ULL << 25;
    if (result == Arm32::Result::FloatingTrap) syndrome = (7ULL << 26) | (1ULL << 25) | (0xEULL << 20) | (1ULL << 24) | 10;
    if (result == Arm32::Result::MemoryFault)
    {
        const auto& fault = gArm.fault;
        syndrome = (Types::U64(fault.accessType == Types::AccessType::Execute ? 0x20 : 0x24) << 26) |
                   (gArm.instructionBytes == 4 ? 1ULL << 25 : 0) | fault.faultStatusCode |
                   (fault.accessType == Types::AccessType::Write ? 64 : 0);
        if (!Check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_FAR_EL1, fault.address), "ARM32 fault address")) return false;
    }
    if (!Check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_ELR_EL1, gArm.r[15]), "ARM32 exception return") ||
        !Check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, gArm.cpsr), "ARM32 exception state")) return false;
    if (result != Arm32::Result::Continue && !Check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_ESR_EL1, syndrome), "ARM32 syndrome")) return false;
    core.currentEl = 1;
    const Types::U64 entry = vector + (result == Arm32::Result::Continue ? 0x680 : 0x600);
    Types::U64 cursor = entry;
    bool found = false;
    for (Types::U32 count = 0; count < 256; ++count)
    {
        Types::Status status = Types::Status::Ok;
        const Types::U32 instruction = static_cast<Types::U32>(Mmu::Read(core, cursor, Types::AccessSize::Word, status));
        if (!Types::IsOk(status)) break;
        if (instruction == 0xD5384017)
        {
            found = true;
            break;
        }
        if ((instruction & 0xFC000000) == 0x14000000)
            cursor += static_cast<Types::I32>(instruction << 6) >> 4;
        else cursor += 4;
    }
    if (!found)
    {
        std::snprintf(gError, sizeof(gError), "ARM32 exception saved-state read was not recognized");
        return false;
    }
    gEntryState = gArm.cpsr;
    gEntryAddress = cursor;
    if (!Check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_DBGBVR4_EL1, cursor), "set entry state interception") ||
        !Check(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_DBGBCR4_EL1, 0x1E7), "enable entry state interception")) return false;
    return Check(hv_vcpu_set_reg(cpu, HV_REG_CPSR, 0x3C5), "enter native kernel") &&
           Check(hv_vcpu_set_reg(cpu, HV_REG_PC, vector + (result == Arm32::Result::Continue ? 0x680 : 0x600)), "enter ARM32 vector");
}

void Arm32Hvf::Report(Types::U32 coreIndex)
{
    LOG_INFO(Log::Category::Machine, "arm32: core=%u retired=%llu entries=%llu last_pc=0x%x",
             coreIndex,
             static_cast<unsigned long long>(gArm.retired), static_cast<unsigned long long>(gEntries), gArm.r[15]);
    bool reported[TASK_USAGE_CAPACITY] = {};
    for (Types::U32 rank = 0; rank < TASK_USAGE_REPORTED && rank < gUsageCount; ++rank)
    {
        Types::U32 best = gUsageCount;
        for (Types::U32 index = 0; index < gUsageCount; ++index)
            if (!reported[index] && (best == gUsageCount || gUsage[index].retired > gUsage[best].retired)) best = index;
        reported[best] = true;
        const TaskUsage& usage = gUsage[best];
        const bool byAsid = (usage.key & TASK_KEY_ASID_FLAG) != 0;
        LOG_INFO(Log::Category::Machine, "arm32: task %s=%llu retired=%llu slices=%llu first_pc=0x%x",
                 byAsid ? "asid" : "pid", static_cast<unsigned long long>(usage.key & ~TASK_KEY_ASID_FLAG),
                 static_cast<unsigned long long>(usage.retired), static_cast<unsigned long long>(usage.slices), usage.samplePc);
    }
    if (gUsageOverflow)
        LOG_INFO(Log::Category::Machine, "arm32: untracked tasks retired=%llu", static_cast<unsigned long long>(gUsageOverflow));
    Arm32Jit::Report(coreIndex);
}
