#pragma once

#include "CpuState.hpp"
#include "Types.hpp"

namespace Rkp
{
    static constexpr Types::U64 FUNCTION_ID = 0xC300C001;
    static constexpr Types::U64 START = 0;
    static constexpr Types::U64 DEFERRED_START = 1;
    static constexpr Types::U64 GET_RO_INFO = 2;
    static constexpr Types::U64 PGD_READ_ONLY = 5;
    static constexpr Types::U64 PGD_READ_WRITE = 6;
    static constexpr Types::U64 ALLOCATE = 7;
    static constexpr Types::U64 FREE = 8;
    static constexpr Types::U64 MODULE_LOAD = 10;
    static constexpr Types::U64 BPF_LOAD = 11;
    static constexpr Types::U64 KPROBE_PAGE = 17;
    static constexpr Types::U64 POOL_BYTES = 64ULL * 1024 * 1024;
    static constexpr Types::U32 POOL_PAGES = static_cast<Types::U32>(POOL_BYTES / 4096u);
    static constexpr Types::U32 INITIAL_DATA_WORDS = 20;

    using ProtectionHandler = bool (*)(Types::U64 address, Types::U64 size, bool writable);

    struct SavedState
    {
        Types::U64 poolAddress;
        Types::U64 poolSize;
        Types::U32 allocations[POOL_PAGES];
        Types::U64 pageDirectories[POOL_PAGES];
        Types::U64 codePages[POOL_PAGES];
        Types::U64 kernelOffset;
        Types::U64 initialData[INITIAL_DATA_WORDS];
        bool started;
        bool protectedKernel;
    };

    void SaveState(SavedState& destination);
    bool RestoreState(const SavedState& source);

    Types::Status Configure(Types::U64 address, Types::U64 size);
    void Reset();
    Types::U64 PoolAddress();
    Types::U64 PoolSize();
    void SetProtectionHandler(ProtectionHandler handler);
    bool SetPageWritable(CpuState::Core& core, Types::U64 address, bool writable);
    bool WriteInstruction(Types::U64 address, Types::U64 value, Types::AccessSize size);
    bool WritePageDirectory(Types::U64 address, Types::U64 value, Types::AccessSize size);
    bool Service(CpuState::Core& core);
}
