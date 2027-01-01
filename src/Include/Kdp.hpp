#pragma once

#include "CpuState.hpp"

namespace Kdp
{
    static constexpr Types::U64 FUNCTION_ID = 0xC300C002;

    struct Layout
    {
        Types::U64 readOnlyStart;
        Types::U64 readOnlyEnd;
        Types::U64 initialPageDirectory;
        Types::U32 credentialBytes;
        Types::U32 securityBytes;
        Types::U32 offsets[18];
        Types::U64 verifiedBootState;
        Types::U64 enforcingAddress;
        Types::U64 initializedAddress;
    };

    struct NamespaceLayout
    {
        Types::U32 slotSize;
        Types::U32 objectSize;
        Types::U32 backPointerOffset;
        Types::U32 superblockOffset;
        Types::U32 flagsOffset;
        Types::U32 dataOffset;
        Types::U32 userNamespaceOffset;
    };

    static constexpr Types::U32 MAX_SLAB_PAGES = 8192;

    struct SlabPage
    {
        Types::U64 address;
        Types::U32 type;
    };

    struct SavedState
    {
        Layout layout;
        NamespaceLayout namespaceLayout;
        SlabPage slabPages[MAX_SLAB_PAGES];
        Types::U32 credentialSlotSize;
        Types::U32 securitySlotSize;
        bool initialized;
    };

    void Reset();
    void SaveState(SavedState& destination);
    bool RestoreState(const SavedState& source);
    bool GetLayout(Layout& layout);
    Types::U32 CredentialSlotSize();
    Types::U32 SecuritySlotSize();
    bool Service(CpuState::Core& core);
}
