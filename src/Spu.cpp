#include "Spu.hpp"

#include "Glink.hpp"
#include "Log.hpp"
#include "Memory.hpp"
#include "SpKeymaster.hpp"

#include <cstring>

static bool gInitialised = false;
static bool gNvmInitSent = false;
static bool gNvmReady = false;
static bool gKeymasterReady = false;
static Types::GuestPhys gMailbox = 0;
static Types::U32 gMailboxBytes = 0;
static Types::U32 gCryptoappRequests = 0;
static Types::U32 gRejectedMessages = 0;
static Types::U32 gKeymasterCalls = 0;
static Types::U8 gPreshared[Spu::SECRET_BYTES];
static Types::U8 gMailboxCopy[Spu::MAX_MAILBOX_BYTES];

static Types::U32 Load32(const Types::U8* bytes)
{
    return static_cast<Types::U32>(bytes[0]) | (static_cast<Types::U32>(bytes[1]) << 8) | (static_cast<Types::U32>(bytes[2]) << 16) |
           (static_cast<Types::U32>(bytes[3]) << 24);
}

static void Store32(Types::U8* bytes, Types::U32 value)
{
    bytes[0] = static_cast<Types::U8>(value);
    bytes[1] = static_cast<Types::U8>(value >> 8);
    bytes[2] = static_cast<Types::U8>(value >> 16);
    bytes[3] = static_cast<Types::U8>(value >> 24);
}

static void ReceiverEntry(void* context, const char* channel, const Types::U8* data, Types::U32 length)
{
    Spu::Receive(channel, data, length);
}

static void ServiceEntry(void* context)
{
    Spu::Service();
}

static void Reply(const char* channel, Types::U32 transaction, const Types::U8* payload, Types::U32 length)
{
    Types::U8 message[Spu::HEADER_BYTES + Spu::MAX_TX_PAYLOAD_BYTES];

    if (length > Spu::MAX_TX_PAYLOAD_BYTES) return;

    Store32(message, 0);
    Store32(message + 4, transaction);

    if (length != 0) std::memcpy(message + Spu::HEADER_BYTES, payload, length);

    Glink::SendNamed(Glink::Edge::Spss, channel, message, Spu::HEADER_BYTES + length);
}

static void ReplyStatusValue(const char* channel, Types::U32 transaction, Types::I32 status, Types::U32 value)
{
    Types::U8 payload[8];

    Store32(payload, static_cast<Types::U32>(status));
    Store32(payload + 4, value);
    Reply(channel, transaction, payload, sizeof(payload));
}

static bool AppVersion(Types::U32 uuid, Types::U32 id, Types::U32& value)
{
    if (uuid != Spu::UUID_ASYM_CRYPTOAPP && uuid != Spu::UUID_CRYPTOAPP && uuid != Spu::UUID_KEYMASTER) return false;

    value = id == Spu::SYSPARAM_APP_BUILD ? Spu::APP_BUILD : Spu::APP_VERSION;

    return true;
}

static void SysparamRead(Types::U32 transaction, const Types::U8* payload, Types::U32 length)
{
    if (length < 16)
    {
        ReplyStatusValue(Spu::CHANNEL_CRYPTOAPP, transaction, Spu::STATUS_INVALID, 0);
        return;
    }

    const Types::U32 id = Load32(payload + 4);
    const Types::U32 argument = Load32(payload + 8);
    Types::U32 value = 0;

    switch (id)
    {
        case Spu::SYSPARAM_FW_VERSION: value = Spu::FW_VERSION; break;
        case Spu::SYSPARAM_FW_BUILD: value = Spu::FW_BUILD; break;
        case Spu::SYSPARAM_HW_VERSION: value = Spu::HW_VERSION; break;
        case Spu::SYSPARAM_FIPS_OVERRIDE: value = 0; break;
        case Spu::SYSPARAM_APP_BUILD:
        case Spu::SYSPARAM_APP_VERSION:
            if (!AppVersion(argument, id, value))
            {
                ReplyStatusValue(Spu::CHANNEL_CRYPTOAPP, transaction, Spu::STATUS_INVALID, 0);
                return;
            }
            break;
        default:
            ReplyStatusValue(Spu::CHANNEL_CRYPTOAPP, transaction, Spu::STATUS_INVALID, 0);
            return;
    }

    ReplyStatusValue(Spu::CHANNEL_CRYPTOAPP, transaction, Spu::STATUS_OK, value);
}

static void Cryptoapp(Types::U32 transaction, const Types::U8* payload, Types::U32 length)
{
    ++gCryptoappRequests;

    if (length < 4)
    {
        ReplyStatusValue(Spu::CHANNEL_CRYPTOAPP, transaction, Spu::STATUS_INVALID, 0);
        return;
    }

    const Types::U32 command = Load32(payload);

    if (command == Spu::CMD_SYSPARAM_READ)
    {
        SysparamRead(transaction, payload, length);
        return;
    }

    if (command == Spu::CMD_CHECK_HEALTH)
    {
        Types::U8 health[4 + Spu::HEALTH_DATA_BYTES] = {};

        Store32(health, static_cast<Types::U32>(Spu::STATUS_OK));
        Reply(Spu::CHANNEL_CRYPTOAPP, transaction, health, sizeof(health));
        return;
    }

    if (command == Spu::CMD_SYSPARAM_WRITE)
    {
        Types::U8 status[4];

        Store32(status, static_cast<Types::U32>(Spu::STATUS_OK));
        Reply(Spu::CHANNEL_CRYPTOAPP, transaction, status, sizeof(status));
        return;
    }

    if (command == Spu::CMD_SYSDATA_READ)
    {
        Types::U8 data[4 + Spu::SYSDATA_CHUNK_BYTES] = {};

        Store32(data, Spu::SYSDATA_STATUS_OK);
        Reply(Spu::CHANNEL_CRYPTOAPP, transaction, data, sizeof(data));
        return;
    }

    LOG_WARN(Log::Category::Device, "spu: cryptoapp command 0x%x is not implemented", command);
    ReplyStatusValue(Spu::CHANNEL_CRYPTOAPP, transaction, Spu::STATUS_INVALID, 0);
}

static void NvmResponse(Types::U32 transaction, const Types::U8* payload, Types::U32 length)
{
    if (transaction != Spu::NVM_INIT_TXN || length < 1 || payload[0] != Spu::NVM_RSP_INIT_DONE)
    {
        ++gRejectedMessages;
        return;
    }

    if (!gNvmReady) LOG_INFO(Log::Category::Device, "spu: sec_nvm acknowledged the nvm init, the secure processor nvm is ready");

    gNvmReady = true;
}

Types::Status Spu::Initialise()
{
    Spu::Reset();
    Glink::SetSpssFirmware(ReceiverEntry, ServiceEntry, nullptr);
    gInitialised = true;

    return Types::Status::Ok;
}

void Spu::Shutdown()
{
    Glink::SetSpssFirmware(nullptr, nullptr, nullptr);
    Spu::Reset();
    gInitialised = false;
}

void Spu::Reset()
{
    gNvmInitSent = false;
    gNvmReady = false;
    gKeymasterReady = false;
    gMailbox = 0;
    gMailboxBytes = 0;
    gCryptoappRequests = 0;
    gRejectedMessages = 0;
    gKeymasterCalls = 0;
    std::memset(gPreshared, 0, sizeof(gPreshared));
    SpKeymaster::Reset();
}

void Spu::Receive(const char* channel, const Types::U8* data, Types::U32 length)
{
    if (!channel || !data || length < Spu::HEADER_BYTES || length > Spu::MAX_RX_BYTES)
    {
        ++gRejectedMessages;
        return;
    }

    const Types::U32 transaction = Load32(data + 4);
    const Types::U8* payload = data + Spu::HEADER_BYTES;
    const Types::U32 payloadLength = length - Spu::HEADER_BYTES;

    if (std::strcmp(channel, Spu::CHANNEL_CRYPTOAPP) == 0)
    {
        Cryptoapp(transaction, payload, payloadLength);
        return;
    }

    if (std::strcmp(channel, Spu::CHANNEL_NVM) == 0)
    {
        NvmResponse(transaction, payload, payloadLength);
        return;
    }

    ++gRejectedMessages;

    LOG_DEBUG(Log::Category::Device, "spu: %u byte message on '%s' has no handler", length, channel);
}

void Spu::Service()
{
    if (!gInitialised) return;

    if (!Glink::ChannelOpenByName(Glink::Edge::Spss, Spu::CHANNEL_NVM))
    {
        if (gNvmInitSent && !gNvmReady) gNvmInitSent = false;

        return;
    }

    if (gNvmInitSent) return;

    Types::U8 message[Spu::HEADER_BYTES + 1];

    Store32(message, 0);
    Store32(message + 4, Spu::NVM_INIT_TXN);
    message[Spu::HEADER_BYTES] = Spu::NVM_REQ_INIT_DONE;

    gNvmInitSent = true;
    Glink::SendNamed(Glink::Edge::Spss, Spu::CHANNEL_NVM, message, sizeof(message));

    LOG_INFO(Log::Category::Device, "spu: told sec_nvm that the secure processor nvm segments are initialised");
}

bool Spu::KeymasterInit(Types::GuestPhys sharedBuffer, Types::U32 sharedBytes)
{
    Types::U8 material[Spu::KEY_MATERIAL_BYTES];

    if (sharedBuffer == 0 || sharedBytes < Spu::KEY_MATERIAL_BYTES || sharedBytes > Spu::MAX_MAILBOX_BYTES) return false;
    if (!Types::IsOk(Memory::ReadBlock(sharedBuffer, material, sizeof(material)))) return false;
    if (Load32(material) != Spu::KEY_MATERIAL_MAGIC || Load32(material + 4) != Spu::SECRET_BYTES) return false;

    std::memcpy(gPreshared, material + 8, Spu::SECRET_BYTES);
    SpKeymaster::SetPresharedSecret(gPreshared);

    std::memset(material, 0, sizeof(material));
    Memory::WriteBlock(sharedBuffer, material, sizeof(material));

    gMailbox = sharedBuffer;
    gMailboxBytes = sharedBytes;
    gKeymasterReady = true;

    LOG_INFO(Log::Category::Device, "spu: sp_keymaster attached to the trustzone mailbox at 0x%llx+0x%x",
             static_cast<unsigned long long>(sharedBuffer), sharedBytes);

    return true;
}

void Spu::KeymasterProvision(const Types::U8* preshared)
{
    std::memcpy(gPreshared, preshared, Spu::SECRET_BYTES);
    SpKeymaster::SetPresharedSecret(gPreshared);
    gKeymasterReady = true;
}

bool Spu::KeymasterReady()
{
    return gKeymasterReady;
}

bool Spu::KeymasterCall(const Types::U8* request, Types::U32 requestLength, Types::U8* response, Types::U32 capacity, Types::U32& used)
{
    used = 0;

    if (!gKeymasterReady) return false;

    ++gKeymasterCalls;

    if (gMailbox == 0) return SpKeymaster::Serve(request, requestLength, response, capacity, used);
    if (gMailboxBytes < Spu::MAILBOX_HEADER_BYTES || gMailboxBytes > Spu::MAX_MAILBOX_BYTES) return false;

    const Types::U32 room = gMailboxBytes - Spu::MAILBOX_HEADER_BYTES;

    if (requestLength > room) return false;

    Types::U8 header[Spu::MAILBOX_HEADER_BYTES];

    Store32(header, requestLength);

    if (!Types::IsOk(Memory::WriteBlock(gMailbox, header, sizeof(header)))) return false;
    if (!Types::IsOk(Memory::WriteBlock(gMailbox + Spu::MAILBOX_HEADER_BYTES, request, requestLength))) return false;
    if (!Types::IsOk(Memory::ReadBlock(gMailbox, gMailboxCopy, Spu::MAILBOX_HEADER_BYTES + requestLength))) return false;

    const Types::U32 inbound = Load32(gMailboxCopy);
    static Types::U8 reply[Spu::MAX_MAILBOX_BYTES];
    Types::U32 replyLength = 0;

    if (inbound != requestLength) return false;

    if (!SpKeymaster::Serve(gMailboxCopy + Spu::MAILBOX_HEADER_BYTES, inbound, reply, room, replyLength)) return false;
    if (replyLength > room) return false;

    Store32(header, replyLength);

    if (!Types::IsOk(Memory::WriteBlock(gMailbox, header, sizeof(header)))) return false;
    if (!Types::IsOk(Memory::WriteBlock(gMailbox + Spu::MAILBOX_HEADER_BYTES, reply, replyLength))) return false;
    if (replyLength > capacity) return false;
    if (!Types::IsOk(Memory::ReadBlock(gMailbox + Spu::MAILBOX_HEADER_BYTES, response, replyLength))) return false;

    used = replyLength;

    return true;
}

bool Spu::NvmInitSent()
{
    return gNvmInitSent;
}

bool Spu::NvmReady()
{
    return gNvmReady;
}

Types::U32 Spu::CryptoappRequests()
{
    return gCryptoappRequests;
}

Types::U32 Spu::RejectedMessages()
{
    return gRejectedMessages;
}

Types::U32 Spu::KeymasterCalls()
{
    return gKeymasterCalls;
}

Types::GuestPhys Spu::KeymasterMailbox()
{
    return gMailbox;
}

void Spu::SaveState(Spu::SavedState& state)
{
    state = {};
    state.mailbox = gMailbox;
    state.mailboxBytes = gMailboxBytes;
    state.keymasterReady = gKeymasterReady ? 1u : 0u;
    state.nvmInitSent = gNvmInitSent ? 1u : 0u;
    state.nvmReady = gNvmReady ? 1u : 0u;
    state.cryptoappRequests = gCryptoappRequests;
    state.rejectedMessages = gRejectedMessages;
    state.keymasterCalls = gKeymasterCalls;
    std::memcpy(state.preshared, gPreshared, sizeof(gPreshared));
}

bool Spu::RestoreState(const Spu::SavedState& state)
{
    if (state.mailbox == 0)
    {
        if (state.mailboxBytes != 0) return false;
    }
    else
    {
        if (state.mailboxBytes < Spu::MAILBOX_HEADER_BYTES || state.mailboxBytes > Spu::MAX_MAILBOX_BYTES) return false;
    }

    SpKeymaster::Reset();

    gMailbox = state.mailbox;
    gMailboxBytes = state.mailboxBytes;
    gKeymasterReady = state.keymasterReady != 0;
    gNvmInitSent = state.nvmInitSent != 0;
    gNvmReady = state.nvmReady != 0;
    gCryptoappRequests = state.cryptoappRequests;
    gRejectedMessages = state.rejectedMessages;
    gKeymasterCalls = state.keymasterCalls;
    std::memcpy(gPreshared, state.preshared, sizeof(gPreshared));

    if (gKeymasterReady) SpKeymaster::SetPresharedSecret(gPreshared);

    return true;
}
