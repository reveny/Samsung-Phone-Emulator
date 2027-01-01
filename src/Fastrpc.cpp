#include "Fastrpc.hpp"

#include "Log.hpp"
#include "Memory.hpp"
#include "Smmu.hpp"

#include <cstring>

struct Arguments
{
    Types::U32 count;
    Types::U64 address[Fastrpc::MAX_ARGUMENTS];
    Types::U64 length[Fastrpc::MAX_ARGUMENTS];
};

struct Request
{
    char name[Fastrpc::MAX_NAME_BYTES];
    Types::U32 handle;
};

typedef bool (*RequestReader)(const Types::U8* message, Types::U32 scalars, Arguments& arguments, Request& request);

static Fastrpc::HeldInvoke gHeld[Fastrpc::MAX_HELD];
static Fastrpc::Process gProcesses[Fastrpc::MAX_PROCESSES];
static Fastrpc::Module gModules[Fastrpc::MAX_MODULES];
static Types::U32 gNextHandle = Fastrpc::FIRST_MODULE_HANDLE;
static Types::U32 gLogged = 0;

static Types::U32 Load32(const Types::U8* bytes)
{
    return static_cast<Types::U32>(bytes[0]) | (static_cast<Types::U32>(bytes[1]) << 8) | (static_cast<Types::U32>(bytes[2]) << 16) |
           (static_cast<Types::U32>(bytes[3]) << 24);
}

static Types::U64 Load64(const Types::U8* bytes)
{
    return static_cast<Types::U64>(Load32(bytes)) | (static_cast<Types::U64>(Load32(bytes + 4)) << 32);
}

static void Store32(Types::U8* bytes, Types::U32 value)
{
    bytes[0] = static_cast<Types::U8>(value);
    bytes[1] = static_cast<Types::U8>(value >> 8);
    bytes[2] = static_cast<Types::U8>(value >> 16);
    bytes[3] = static_cast<Types::U8>(value >> 24);
}

static void Store64(Types::U8* bytes, Types::U64 value)
{
    Store32(bytes, static_cast<Types::U32>(value));
    Store32(bytes + 4, static_cast<Types::U32>(value >> 32));
}

static Types::U32 MethodOf(Types::U32 scalars)
{
    return (scalars >> Fastrpc::METHOD_SHIFT) & Fastrpc::METHOD_MASK;
}

static Types::U32 InBuffers(Types::U32 scalars)
{
    return (scalars >> Fastrpc::INBUFS_SHIFT) & Fastrpc::BUFS_MASK;
}

static Types::U32 OutBuffers(Types::U32 scalars)
{
    return (scalars >> Fastrpc::OUTBUFS_SHIFT) & Fastrpc::BUFS_MASK;
}

static Types::U32 Handles(Types::U32 scalars)
{
    return ((scalars >> Fastrpc::INHANDLES_SHIFT) & Fastrpc::HANDLES_MASK) + (scalars & Fastrpc::HANDLES_MASK);
}

static void Respond(Types::U64 context, Types::U32 retval, Fastrpc::Reply& reply)
{
    std::memset(reply.bytes, 0, sizeof(reply.bytes));
    Store64(reply.bytes, context);
    Store32(reply.bytes + Fastrpc::RETVAL_OFFSET, retval);
}

static Fastrpc::Process* FindProcess(Types::U32 pid, bool create)
{
    Fastrpc::Process* unused = nullptr;

    for (Types::U32 index = 0; index < Fastrpc::MAX_PROCESSES; ++index)
    {
        Fastrpc::Process& process = gProcesses[index];

        if (process.used != 0 && process.pid == pid) return &process;
        if (process.used == 0 && unused == nullptr) unused = &process;
    }

    if (!create || unused == nullptr) return nullptr;

    *unused = {};
    unused->pid = pid;
    unused->used = 1;

    return unused;
}

static Fastrpc::Module* FindModule(Types::U32 pid, Types::U32 handle)
{
    for (Types::U32 index = 0; index < Fastrpc::MAX_MODULES; ++index)
    {
        Fastrpc::Module& module = gModules[index];

        if (module.used != 0 && module.pid == pid && module.handle == handle) return &module;
    }

    return nullptr;
}

static Fastrpc::Module* FreeModule()
{
    for (Types::U32 index = 0; index < Fastrpc::MAX_MODULES; ++index)
    {
        if (gModules[index].used == 0) return &gModules[index];
    }

    return nullptr;
}

static void ForgetProcess(Types::U32 pid)
{
    for (Types::U32 index = 0; index < Fastrpc::MAX_HELD; ++index)
    {
        if (gHeld[index].used != 0 && gHeld[index].pid == pid) gHeld[index] = {};
    }

    for (Types::U32 index = 0; index < Fastrpc::MAX_MODULES; ++index)
    {
        if (gModules[index].used != 0 && gModules[index].pid == pid) gModules[index] = {};
    }

    Fastrpc::Process* process = FindProcess(pid, false);

    if (process != nullptr) *process = {};
}

static void HoldInvoke(Types::U32 pid, Types::U64 context)
{
    for (Types::U32 index = 0; index < Fastrpc::MAX_HELD; ++index)
    {
        if (gHeld[index].used != 0) continue;

        gHeld[index].context = context;
        gHeld[index].pid = pid;
        gHeld[index].used = 1;

        return;
    }

    LOG_WARN(Log::Category::Device, "fastrpc: no room to remember the held listener wait of pid %u, its exit cannot release it", pid);
}

static Types::U32 ReleaseHeld(Types::U32 pid, Fastrpc::Reply* replies, Types::U32 capacity)
{
    Types::U32 count = 0;

    for (Types::U32 index = 0; index < Fastrpc::MAX_HELD && count < capacity; ++index)
    {
        if (gHeld[index].used == 0 || gHeld[index].pid != pid) continue;

        Respond(gHeld[index].context, Fastrpc::REMOTE_FAILURE, replies[count]);
        ++count;
        gHeld[index] = {};
    }

    return count;
}

static bool AddIova(Types::U64 iova, Types::U64 delta, Types::U64& out)
{
    const Types::U64 offset = iova & Fastrpc::IOVA_MASK;
    if (delta > Fastrpc::IOVA_MASK - offset) return false;
    out = (iova & ~Fastrpc::IOVA_MASK) | (offset + delta);
    return true;
}

static bool CopyIova(Types::U64 iova, Types::U8* bytes, Types::U32 length, bool write)
{
    if (!bytes && length != 0) return false;

    const Types::U32 bank = static_cast<Types::U32>(iova >> Fastrpc::CONTEXT_BANK_SHIFT);
    const Types::U64 base = iova & Fastrpc::IOVA_MASK;
    Types::U32 done = 0;

    if (bank > Fastrpc::CONTEXT_BANK_MASK) return false;
    if (static_cast<Types::U64>(length) > Fastrpc::IOVA_MASK - base + 1ull) return false;

    while (done < length)
    {
        const Types::U64 address = base + done;
        const Types::U32 inPage = Fastrpc::PAGE_BYTES - static_cast<Types::U32>(address & (Fastrpc::PAGE_BYTES - 1u));
        const Types::U32 chunk = inPage < length - done ? inPage : length - done;
        Types::GuestPhys physical = address;

        if (address > Fastrpc::IOVA_MASK) return false;
        if (bank != 0 && Smmu::TranslateStream(Fastrpc::ADSP_STREAM_BASE | bank, address, physical) != Smmu::Mapping::Translated) return false;

        const Types::Status status = write ? Memory::WriteBlock(physical, bytes + done, chunk) : Memory::ReadBlock(physical, bytes + done, chunk);

        if (!Types::IsOk(status)) return false;

        done += chunk;
    }

    return true;
}

static bool DecodeArguments(const Types::U8* message, Types::U32 scalars, Arguments& arguments)
{
    const Types::U64 base = Load64(message + Fastrpc::PAGE_ADDRESS_OFFSET);
    const Types::U32 buffers = InBuffers(scalars) + OutBuffers(scalars);
    const Types::U32 total = buffers + Handles(scalars);
    Types::U8 remote[Fastrpc::MAX_ARGUMENTS * Fastrpc::REMOTE_ARG_BYTES];
    Types::U8 list[Fastrpc::MAX_ARGUMENTS * Fastrpc::INVOKE_BUF_BYTES];

    if (base == 0 || total == 0 || total > Fastrpc::MAX_ARGUMENTS) return false;

    Types::U64 listAddress = 0;
    Types::U64 pages = 0;
    if (!AddIova(base, static_cast<Types::U64>(total) * Fastrpc::REMOTE_ARG_BYTES, listAddress)) return false;
    if (!AddIova(base, static_cast<Types::U64>(total) * (Fastrpc::REMOTE_ARG_BYTES + Fastrpc::INVOKE_BUF_BYTES), pages)) return false;

    if (!CopyIova(base, remote, total * Fastrpc::REMOTE_ARG_BYTES, false)) return false;
    if (!CopyIova(listAddress, list, total * Fastrpc::INVOKE_BUF_BYTES, false)) return false;

    arguments = {};
    arguments.count = buffers;

    for (Types::U32 index = 0; index < buffers; ++index)
    {
        const Types::U64 pointer = Load64(remote + index * Fastrpc::REMOTE_ARG_BYTES);
        const Types::U64 length = Load64(remote + index * Fastrpc::REMOTE_ARG_BYTES + 8);

        arguments.length[index] = length;

        if (length == 0) continue;

        const Types::U32 pageCount = Load32(list + index * Fastrpc::INVOKE_BUF_BYTES);
        const Types::U32 pageIndex = Load32(list + index * Fastrpc::INVOKE_BUF_BYTES + 4);
        Types::U8 page[Fastrpc::PHY_PAGE_BYTES];

        if (pageCount != 1 || pageIndex > total) return false;

        Types::U64 pageEntryAddress = 0;
        if (!AddIova(pages, static_cast<Types::U64>(pageIndex) * Fastrpc::PHY_PAGE_BYTES, pageEntryAddress)) return false;
        if (!CopyIova(pageEntryAddress, page, sizeof(page), false)) return false;

        const Types::U64 offset = pointer & (Fastrpc::PAGE_BYTES - 1u);
        const Types::U64 pageSize = Load64(page + 8);

        if (length > pageSize || offset > pageSize - length) return false;
        if (!AddIova(Load64(page), offset, arguments.address[index])) return false;
    }

    return true;
}

static bool ReadOpenRequest(const Types::U8* message, Types::U32 scalars, Arguments& arguments, Request& request)
{
    Types::U8 primary[Fastrpc::PRIMARY_BYTES];

    if (InBuffers(scalars) != 2 || OutBuffers(scalars) != 2) return false;
    if (!DecodeArguments(message, scalars, arguments)) return false;
    if (arguments.length[0] != Fastrpc::PRIMARY_BYTES || arguments.length[2] != Fastrpc::PRIMARY_BYTES) return false;
    if (!CopyIova(arguments.address[0], primary, sizeof(primary), false)) return false;

    const Types::U32 nameLength = Load32(primary);
    const Types::U32 errorLength = Load32(primary + 4);

    if (nameLength == 0 || nameLength > Fastrpc::MAX_NAME_BYTES) return false;
    if (arguments.length[1] != nameLength || arguments.length[3] != errorLength) return false;
    if (!CopyIova(arguments.address[1], reinterpret_cast<Types::U8*>(request.name), nameLength, false)) return false;

    return request.name[nameLength - 1] == 0;
}

static bool ReadCloseRequest(const Types::U8* message, Types::U32 scalars, Arguments& arguments, Request& request)
{
    Types::U8 primary[Fastrpc::PRIMARY_BYTES];

    if (InBuffers(scalars) != 1 || OutBuffers(scalars) != 2) return false;
    if (!DecodeArguments(message, scalars, arguments)) return false;
    if (arguments.length[0] != Fastrpc::PRIMARY_BYTES || arguments.length[1] != Fastrpc::CLOSE_OUT_BYTES) return false;
    if (!CopyIova(arguments.address[0], primary, sizeof(primary), false)) return false;
    if (arguments.length[2] != Load32(primary + 4)) return false;

    request.handle = Load32(primary);

    return true;
}

static bool ReadRequest(const Types::U8* message, Types::U32 length, Types::U32 scalars, RequestReader reader, Arguments& arguments,
                        Request& request)
{
    if (length < Fastrpc::MESSAGE_WITH_PAGE_BYTES) return false;

    request = {};

    return reader(message, scalars, arguments, request);
}

static bool AllocateHandle(Types::U32 pid, Types::U32& outHandle)
{
    Types::U32 candidate = gNextHandle >= Fastrpc::FIRST_MODULE_HANDLE ? gNextHandle : Fastrpc::FIRST_MODULE_HANDLE;

    for (Types::U32 attempt = 0; attempt <= Fastrpc::MAX_MODULES; ++attempt)
    {
        if (FindModule(pid, candidate) == nullptr)
        {
            outHandle = candidate;
            gNextHandle = candidate == 0xFFFFFFFFu ? Fastrpc::FIRST_MODULE_HANDLE : candidate + 1u;
            return true;
        }

        candidate = candidate == 0xFFFFFFFFu ? Fastrpc::FIRST_MODULE_HANDLE : candidate + 1u;
    }

    return false;
}

static Types::U32 OpenModule(Types::U32 pid, const Types::U8* message, Types::U32 length, Types::U32 scalars)
{
    Arguments arguments = {};
    Request request = {};

    if (!ReadRequest(message, length, scalars, ReadOpenRequest, arguments, request))
    {
        const Types::U64 page = length >= Fastrpc::MESSAGE_WITH_PAGE_BYTES ? Load64(message + Fastrpc::PAGE_ADDRESS_OFFSET) : 0;

        LOG_WARN(Log::Category::Device, "fastrpc: pid %u asked to open a module but its arguments at 0x%llx could not be read", pid,
                 static_cast<unsigned long long>(page));
        return Fastrpc::REMOTE_FAILURE;
    }

    if (std::strcmp(request.name, Fastrpc::DEFAULT_LISTENER_MODULE) != 0)
    {
        LOG_INFO(Log::Category::Device, "fastrpc: pid %u cannot open '%s', the dsp has no loadable skeletons", pid, request.name);
        return Fastrpc::REMOTE_FAILURE;
    }

    Fastrpc::Module* module = FreeModule();
    Types::U8 primary[Fastrpc::PRIMARY_BYTES];
    Types::U8 terminator = 0;
    Types::U32 handle = 0;

    if (module == nullptr) return Fastrpc::REMOTE_FAILURE;
    if (!AllocateHandle(pid, handle)) return Fastrpc::REMOTE_FAILURE;

    Store32(primary, handle);
    Store32(primary + 4, 0);

    if (!CopyIova(arguments.address[2], primary, sizeof(primary), true)) return Fastrpc::REMOTE_FAILURE;
    if (arguments.length[3] != 0 && !CopyIova(arguments.address[3], &terminator, 1, true)) return Fastrpc::REMOTE_FAILURE;

    module->pid = pid;
    module->handle = handle;
    module->used = 1;

    LOG_INFO(Log::Category::Device, "fastrpc: pid %u opened the built-in '%s' as remote handle 0x%x", pid, request.name, handle);

    return Fastrpc::REMOTE_SUCCESS;
}

static Types::U32 CloseModule(Types::U32 pid, const Types::U8* message, Types::U32 length, Types::U32 scalars)
{
    Arguments arguments = {};
    Request request = {};
    Types::U8 status[Fastrpc::CLOSE_OUT_BYTES] = {};

    if (!ReadRequest(message, length, scalars, ReadCloseRequest, arguments, request)) return Fastrpc::REMOTE_FAILURE;

    Fastrpc::Module* module = FindModule(pid, request.handle);

    if (module == nullptr) return Fastrpc::REMOTE_FAILURE;
    if (!CopyIova(arguments.address[1], status, sizeof(status), true)) return Fastrpc::REMOTE_FAILURE;

    *module = {};

    return Fastrpc::REMOTE_SUCCESS;
}

static bool IsProcessExit(Types::U32 handle, Types::U32 scalars)
{
    if (handle != Fastrpc::CURRENT_PROCESS_HANDLE) return false;

    return scalars == Fastrpc::SCALARS_PROCESS_EXIT || scalars == Fastrpc::SCALARS_PROCESS1_EXIT;
}

static bool KnownProcessGroupMethod(Types::U32 method)
{
    return method == Fastrpc::METHOD_ATTACH || method == Fastrpc::METHOD_RELEASE || method == Fastrpc::METHOD_CREATE ||
           method == Fastrpc::METHOD_CREATE_ATTR || method == Fastrpc::METHOD_CREATE_STATIC;
}

static void LogInvoke(Types::U32 pid, Types::U32 handle, Types::U32 scalars, const char* outcome)
{
    if (gLogged >= Fastrpc::LOGGED_INVOKES) return;

    ++gLogged;

    LOG_INFO(Log::Category::Device, "glink: fastrpc invoke pid %u handle %u method %u sc 0x%x %s", pid, handle, MethodOf(scalars), scalars,
             outcome);
}

void Fastrpc::Reset()
{
    for (Types::U32 index = 0; index < Fastrpc::MAX_HELD; ++index) gHeld[index] = {};
    for (Types::U32 index = 0; index < Fastrpc::MAX_PROCESSES; ++index) gProcesses[index] = {};
    for (Types::U32 index = 0; index < Fastrpc::MAX_MODULES; ++index) gModules[index] = {};

    gNextHandle = Fastrpc::FIRST_MODULE_HANDLE;
    gLogged = 0;
}

Types::U32 Fastrpc::Invoke(const Types::U8* message, Types::U32 length, Fastrpc::Reply* replies, Types::U32 capacity)
{
    if (message == nullptr || replies == nullptr || capacity == 0 || length < Fastrpc::MESSAGE_BYTES) return 0;

    const Types::U32 pid = Load32(message);
    const Types::U64 context = Load64(message + Fastrpc::CONTEXT_OFFSET);
    const Types::U32 handle = Load32(message + Fastrpc::HANDLE_OFFSET);
    const Types::U32 scalars = Load32(message + Fastrpc::SCALARS_OFFSET);
    const Types::U32 method = MethodOf(scalars);
    Types::U32 retval = Fastrpc::REMOTE_FAILURE;
    Types::U32 count = 0;

    if (handle == Fastrpc::LISTENER_HANDLE && (method == Fastrpc::METHOD_LISTENER_NEXT_INVOKE || method == Fastrpc::METHOD_LISTENER_NEXT2))
    {
        if (!Fastrpc::ProcessExiting(pid))
        {
            HoldInvoke(pid, context);
            LogInvoke(pid, handle, scalars, "held until the dsp has a request");

            return 0;
        }

        LogInvoke(pid, handle, scalars, "rejected, the process is exiting");
        Respond(context, Fastrpc::REMOTE_FAILURE, replies[0]);

        return 1;
    }

    if (IsProcessExit(handle, scalars))
    {
        Fastrpc::Process* process = FindProcess(pid, true);

        if (process != nullptr) process->exiting = 1;

        count = ReleaseHeld(pid, replies, capacity - 1);
        retval = Fastrpc::REMOTE_SUCCESS;

        if (count != 0) LOG_INFO(Log::Category::Device, "fastrpc: pid %u exited, %u held listener waits return to the apps processor", pid, count);
    }
    else if (handle == Fastrpc::PROCESS_GROUP_HANDLE)
    {
        if (KnownProcessGroupMethod(method)) retval = Fastrpc::REMOTE_SUCCESS;
        if (method == Fastrpc::METHOD_RELEASE) ForgetProcess(pid);
    }
    else if (handle == Fastrpc::LISTENER_HANDLE || handle == Fastrpc::DSP_UTILITIES_HANDLE || handle == Fastrpc::CURRENT_PROCESS_HANDLE)
    {
        retval = Fastrpc::REMOTE_SUCCESS;
    }
    else if (handle == Fastrpc::REMOTECTL_HANDLE)
    {
        if (method == Fastrpc::METHOD_REMOTECTL_OPEN) retval = OpenModule(pid, message, length, scalars);
        if (method == Fastrpc::METHOD_REMOTECTL_CLOSE) retval = CloseModule(pid, message, length, scalars);
    }
    else if (FindModule(pid, handle) != nullptr && OutBuffers(scalars) == 0 && Handles(scalars) == 0)
    {
        retval = Fastrpc::REMOTE_SUCCESS;
    }

    LogInvoke(pid, handle, scalars, retval == Fastrpc::REMOTE_SUCCESS ? "accepted" : "rejected");
    Respond(context, retval, replies[count]);

    return count + 1;
}

Types::U32 Fastrpc::HeldCount()
{
    Types::U32 count = 0;

    for (Types::U32 index = 0; index < Fastrpc::MAX_HELD; ++index)
    {
        if (gHeld[index].used != 0) ++count;
    }

    return count;
}

bool Fastrpc::ProcessExiting(Types::U32 pid)
{
    const Fastrpc::Process* process = FindProcess(pid, false);

    return process != nullptr && process->exiting != 0;
}

void Fastrpc::SaveState(Fastrpc::SavedState& state)
{
    state = {};

    for (Types::U32 index = 0; index < Fastrpc::MAX_HELD; ++index) state.held[index] = gHeld[index];
    for (Types::U32 index = 0; index < Fastrpc::MAX_PROCESSES; ++index) state.processes[index] = gProcesses[index];
    for (Types::U32 index = 0; index < Fastrpc::MAX_MODULES; ++index) state.modules[index] = gModules[index];

    state.nextHandle = gNextHandle;
    state.logged = gLogged;
}

bool Fastrpc::RestoreState(const Fastrpc::SavedState& state)
{
    if (state.nextHandle < Fastrpc::FIRST_MODULE_HANDLE) return false;

    for (Types::U32 index = 0; index < Fastrpc::MAX_HELD; ++index) gHeld[index] = state.held[index];
    for (Types::U32 index = 0; index < Fastrpc::MAX_PROCESSES; ++index) gProcesses[index] = state.processes[index];
    for (Types::U32 index = 0; index < Fastrpc::MAX_MODULES; ++index) gModules[index] = state.modules[index];

    gNextHandle = state.nextHandle;
    gLogged = state.logged;

    return true;
}
