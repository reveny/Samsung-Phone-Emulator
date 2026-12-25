#pragma once

#include "Types.hpp"

namespace Spu
{
    static constexpr const char* CHANNEL_KERNEL = "sp_kernel";
    static constexpr const char* CHANNEL_CRYPTOAPP = "cryptoapp";
    static constexpr const char* CHANNEL_KEYMASTER = "sp_keymaster";
    static constexpr const char* CHANNEL_NVM = "sec_nvm_sp_nvm";

    static constexpr Types::U32 HEADER_BYTES = 8u;
    static constexpr Types::U32 MAX_RX_BYTES = 300u;
    static constexpr Types::U32 MAX_TX_PAYLOAD_BYTES = 268u;

    static constexpr Types::U32 CMD_CHECK_HEALTH = 0x3E8u;
    static constexpr Types::U32 CMD_SYSPARAM_READ = 0x3E9u;
    static constexpr Types::U32 CMD_SYSPARAM_WRITE = 0x3EAu;
    static constexpr Types::U32 CMD_SYSDATA_READ = 0x3EBu;

    static constexpr Types::U32 SYSPARAM_FW_VERSION = 0u;
    static constexpr Types::U32 SYSPARAM_FW_BUILD = 1u;
    static constexpr Types::U32 SYSPARAM_APP_VERSION = 3u;
    static constexpr Types::U32 SYSPARAM_APP_BUILD = 4u;
    static constexpr Types::U32 SYSPARAM_HW_VERSION = 5u;
    static constexpr Types::U32 SYSPARAM_FIPS_OVERRIDE = 6u;

    static constexpr Types::U32 UUID_ASYM_CRYPTOAPP = 0x3D86A887u;
    static constexpr Types::U32 UUID_CRYPTOAPP = 0xEF80345Eu;
    static constexpr Types::U32 UUID_KEYMASTER = 0x24500E2Fu;
    static constexpr Types::U32 UUID_QUEST_IMAGE = 0x2A719A61u;

    static constexpr Types::U32 FW_VERSION = 0x00040001u;
    static constexpr Types::U32 FW_BUILD = 0x00000F12u;
    static constexpr Types::U32 HW_VERSION = 0x00020000u;
    static constexpr Types::U32 APP_VERSION = 0x00040001u;
    static constexpr Types::U32 APP_BUILD = 0x000003F4u;

    static constexpr Types::I32 STATUS_OK = 0;
    static constexpr Types::I32 STATUS_INVALID = -2;
    static constexpr Types::U32 SYSDATA_STATUS_OK = 0x6582F6C8u;
    static constexpr Types::U32 SYSDATA_CHUNK_BYTES = 256u;
    static constexpr Types::U32 HEALTH_DATA_BYTES = 56u;

    static constexpr Types::U8 NVM_REQ_INIT_DONE = 0x0Fu;
    static constexpr Types::U8 NVM_RSP_INIT_DONE = 0x6Bu;
    static constexpr Types::U32 NVM_INIT_TXN = 1u;

    static constexpr Types::U32 KEY_MATERIAL_MAGIC = 0x494D4B53u;
    static constexpr Types::U32 KEY_MATERIAL_BYTES = 40u;
    static constexpr Types::U32 SECRET_BYTES = 32u;
    static constexpr Types::U32 MAILBOX_HEADER_BYTES = 4u;
    static constexpr Types::U32 MAX_MAILBOX_BYTES = 0x5000u;
    static constexpr Types::U32 MAX_KEYMASTER_MESSAGE_BYTES = 0x20000u;

    Types::Status Initialise();
    void Shutdown();
    void Reset();

    void Receive(const char* channel, const Types::U8* data, Types::U32 length);
    void Service();

    bool KeymasterInit(Types::GuestPhys sharedBuffer, Types::U32 sharedBytes);
    void KeymasterProvision(const Types::U8* preshared);
    bool KeymasterReady();
    bool KeymasterCall(const Types::U8* request, Types::U32 requestLength, Types::U8* response, Types::U32 capacity, Types::U32& used);

    bool NvmInitSent();
    bool NvmReady();
    Types::U32 CryptoappRequests();
    Types::U32 RejectedMessages();
    Types::U32 KeymasterCalls();
    Types::GuestPhys KeymasterMailbox();

    struct SavedState
    {
        Types::U64 mailbox;
        Types::U32 mailboxBytes;
        Types::U32 keymasterReady;
        Types::U32 nvmInitSent;
        Types::U32 nvmReady;
        Types::U32 cryptoappRequests;
        Types::U32 rejectedMessages;
        Types::U32 keymasterCalls;
        Types::U32 reserved;
        Types::U8 preshared[SECRET_BYTES];
    };

    void SaveState(SavedState& state);
    bool RestoreState(const SavedState& state);
}
