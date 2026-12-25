#include "HwVault.hpp"

#include "Crypto.hpp"
#include "K250a.hpp"
#include "Log.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

static constexpr Types::U8 T1_DEVICE_NAD = 0x12;
static constexpr Types::U8 T1_HOST_NAD = 0x21;
static constexpr Types::U8 T1_RESYNCH_REQUEST = 0xC0;
static constexpr Types::U8 T1_RESYNCH_RESPONSE = 0xE0;
static constexpr Types::U32 T1_MAX_INFORMATION = 254;
static constexpr Types::U32 T1_FRAME_BYTES = 260;
static constexpr Types::U16 SW_SUCCESS = 0x9000;

static constexpr Types::U32 STEP_CORE_OPEN = 0x03;
static constexpr Types::U32 STEP_BOOT_FIRMWARE = 0xA0;
static constexpr Types::U32 STEP_BOOT_FIRMWARE_STATUS = 0xB0;
static constexpr Types::U32 STEP_WEAVER_SELECT = 0xB8;
static constexpr Types::U32 STEP_WEAVER_CONFIG = 0xBC;
static constexpr Types::U32 STEP_WEAVER_INVALID_SLOT = 0xC5;
static constexpr Types::U32 STEP_WEAVER_INVALID_LENGTH = 0xC6;
static constexpr Types::U32 STEP_WEAVER_READ = 0xCC;
static constexpr Types::U32 STEP_WEAVER_READ_LENGTH = 0xCE;
static constexpr Types::U32 STEP_WEAVER_WRITE = 0xD0;
static constexpr Types::U32 STEP_WEAVER_UPDATE = 0xD5;
static constexpr Types::U32 STEP_WEAVER_TIMEOUT = 0xDB;
static constexpr Types::U32 GRDG_CODE_MASK = 0x7F00FFFF;
static constexpr Types::U32 GRDG_STEP_SHIFT = 16;

static constexpr Types::U8 WEAVER_CLA = 0x81;
static constexpr Types::U8 WEAVER_INS_CONFIG = 0x35;
static constexpr Types::U8 WEAVER_INS_READ = 0xCB;
static constexpr Types::U8 WEAVER_INS_WRITE = 0xDB;
static constexpr Types::U8 WEAVER_INS_UPDATE = 0xDF;
static constexpr Types::U8 WEAVER_INS_MAX_TIMEOUT = 0xE1;
static constexpr Types::U8 WEAVER_SLOT_P1 = 0x10;
static constexpr Types::U8 WEAVER_RESULT_THROTTLED = 3;
static constexpr Types::U32 WEAVER_AID_BYTES = 16;
static constexpr Types::U32 WEAVER_CONFIG_BYTES = 3;
static constexpr Types::U32 FEATURE_WEAVER_CACHE = 0;

static constexpr Types::U8 CORE_VERSION[HwVault::VERSION_BYTES] =
    { 0x47, 0x00, 0x03, 0x05, '2', '5', '0', '3', '3', '1', '1', '5', '1', '0', '2', '7' };
static constexpr Types::U8 SNVM_VERSION[HwVault::VERSION_BYTES] =
    { 0x47, 0x00, 0x03, 0x01, '2', '2', '0', '9', '2', '7', '1', '0', '0', '9', '0', '7' };
static constexpr Types::U8 IWEAVER_VERSION[HwVault::VERSION_BYTES] =
    { 0x47, 0x00, 0x03, 0x06, '2', '6', '0', '4', '2', '7', '1', '0', '0', '1', '0', '2' };

struct Item
{
    Types::U32 tag;
    Types::U32 integer;
    const Types::U8* data;
    Types::U32 length;
};

struct Message
{
    Types::U32 command;
    Types::U32 count;
    Item items[HwVault::MAX_ITEMS];
};

struct Writer
{
    Types::U8* out;
    Types::U32 capacity;
    Types::U32 used;
    bool ok;
};

struct WeaverConfig
{
    Types::U32 slots;
    Types::U32 keyBytes;
    Types::U32 valueBytes;
};

static constexpr Types::U8 STORE_MAGIC[8] = { 'D', 'M', '2', 'Q', 'H', 'W', 'V', 1 };
static constexpr Types::U32 PATH_BYTES = 4096;
static constexpr Types::U32 SHA256_BYTES = 32;
static constexpr Types::U32 STEP_SNVM_INIT = 0x60;
static constexpr Types::U32 STEP_SNVM_LENGTH = 0x73;
static constexpr Types::I32 SE_MEMORY_FAILURE = -33;
static constexpr Types::U8 SECNVM_HEADER_MAGIC = 'S';
static constexpr Types::U8 SECNVM_OP_GET = 1;
static constexpr Types::U8 SECNVM_OP_PUT = 2;
static constexpr Types::U8 SECNVM_OP_DELETE = 3;
static constexpr Types::U8 SECNVM_ANY_PERSISTENCE = 0xFF;
static constexpr Types::U32 SECNVM_HEADER_NONCE = 4;
static constexpr Types::U32 SECNVM_HEADER_LENGTH = 36;
static constexpr Types::U32 SECNVM_HEADER_DIGEST = 40;
static constexpr Types::U32 ROT_NONCE_BYTES = 16;
static constexpr Types::U32 FIRMWARE_TABLE_OFFSET = 0x10;
static constexpr Types::U32 FIRMWARE_SECTION_BYTES = 0x20;
static constexpr Types::U32 FIRMWARE_SECTIONS = 6;
static constexpr Types::U32 COMPONENT_CORE = 0;
static constexpr Types::U32 COMPONENT_SNVM = 1;
static constexpr Types::U32 COMPONENT_IWEAVER = 2;

static HwVault::State gState;
static HwVault::Store gStore;
static Types::U8 gScratch[HwVault::PERSISTENT_CREDENTIAL_BYTES];
static constexpr Types::U32 UNKNOWN_LOG_LIMIT = 32;

static char gPath[PATH_BYTES];
static bool gReadOnly;
static Types::U32 gUnknownLogged;

static Types::U32 ReadLe32(const Types::U8* source)
{
    return static_cast<Types::U32>(source[0]) | (static_cast<Types::U32>(source[1]) << 8) |
           (static_cast<Types::U32>(source[2]) << 16) | (static_cast<Types::U32>(source[3]) << 24);
}

static void WriteLe32(Types::U8* destination, Types::U32 value)
{
    destination[0] = static_cast<Types::U8>(value);
    destination[1] = static_cast<Types::U8>(value >> 8);
    destination[2] = static_cast<Types::U8>(value >> 16);
    destination[3] = static_cast<Types::U8>(value >> 24);
}

static Types::U32 ReadBe32(const Types::U8* source)
{
    return (static_cast<Types::U32>(source[0]) << 24) | (static_cast<Types::U32>(source[1]) << 16) |
           (static_cast<Types::U32>(source[2]) << 8) | static_cast<Types::U32>(source[3]);
}

static Types::U32 GrdgError(Types::U32 code, Types::U32 step)
{
    const Types::U32 magnitude = (code & GRDG_CODE_MASK) | ((step & 0xFF) << GRDG_STEP_SHIFT);

    return 0u - magnitude;
}

static bool ParseMessage(const Types::U8* bytes, Types::U32 available, Message& message)
{
    if (available < HwVault::HEADER_BYTES) return false;

    const Types::U32 payload = ReadLe32(bytes + 4);

    if (payload > HwVault::MESSAGE_MAX_BYTES - HwVault::HEADER_BYTES) return false;
    if (payload + HwVault::HEADER_BYTES > available) return false;

    message.command = ReadLe32(bytes);
    message.count = 0;

    const Types::U32 end = payload + HwVault::HEADER_BYTES;
    Types::U32 position = HwVault::HEADER_BYTES;

    while (position < end)
    {
        if (end - position < 8) return false;
        if (message.count == HwVault::MAX_ITEMS) return false;

        Item& item = message.items[message.count];
        item.tag = ReadLe32(bytes + position);
        item.integer = 0;
        item.data = nullptr;
        item.length = 0;

        const Types::U32 type = item.tag & HwVault::ITEM_TYPE_MASK;

        if (type == HwVault::ITEM_INTEGER)
        {
            item.integer = ReadLe32(bytes + position + 4);
            position += 8;
        }
        else if (type == HwVault::ITEM_BYTES)
        {
            item.length = ReadLe32(bytes + position + 4);
            position += 8;

            if (item.length > end - position) return false;

            item.data = bytes + position;
            position += item.length;
        }
        else
        {
            return false;
        }

        message.count = message.count + 1;
    }

    return true;
}

static const Item* FindItem(const Message& message, Types::U32 tag)
{
    for (Types::U32 index = 0; index < message.count; ++index)
    {
        if (message.items[index].tag == tag) return &message.items[index];
    }

    return nullptr;
}

static void AddInteger(Writer& writer, Types::U32 tag, Types::U32 value)
{
    if (!writer.ok || writer.capacity - writer.used < 8)
    {
        writer.ok = false;
        return;
    }

    WriteLe32(writer.out + writer.used, tag);
    WriteLe32(writer.out + writer.used + 4, value);
    writer.used += 8;
}

static void AddBytes(Writer& writer, Types::U32 tag, const Types::U8* data, Types::U32 length)
{
    if (!writer.ok || writer.capacity - writer.used < 8 || writer.capacity - writer.used - 8 < length)
    {
        writer.ok = false;
        return;
    }

    WriteLe32(writer.out + writer.used, tag);
    WriteLe32(writer.out + writer.used + 4, length);

    if (length) std::memcpy(writer.out + writer.used + 8, data, length);

    writer.used += 8 + length;
}

static bool ReadFrame(Types::U8* frame, Types::U32& informationBytes)
{
    K250a::Read(frame, 3);

    informationBytes = frame[2];

    if (frame[0] != T1_HOST_NAD || informationBytes > T1_MAX_INFORMATION) return false;

    K250a::Read(frame + 3, informationBytes + 1);

    Types::U8 checksum = 0;

    for (Types::U32 index = 0; index < informationBytes + 4; ++index) checksum ^= frame[index];

    return checksum == 0;
}

static void WriteFrame(Types::U8 control, const Types::U8* information, Types::U32 length)
{
    Types::U8 frame[T1_FRAME_BYTES] = { T1_DEVICE_NAD, control, static_cast<Types::U8>(length) };

    if (length) std::memcpy(frame + 3, information, length);

    Types::U8 checksum = 0;

    for (Types::U32 index = 0; index < length + 3; ++index) checksum ^= frame[index];

    frame[length + 3] = checksum;

    K250a::Write(frame, length + 4);
}

static bool Resynchronize()
{
    WriteFrame(T1_RESYNCH_REQUEST, nullptr, 0);

    Types::U8 frame[T1_FRAME_BYTES];
    Types::U32 informationBytes = 0;

    if (!ReadFrame(frame, informationBytes)) return false;
    if (frame[1] != T1_RESYNCH_RESPONSE || informationBytes != 0) return false;

    gState.sequence = 0;

    return true;
}

static bool Transceive(const Types::U8* apdu, Types::U32 length, Types::U8* reply, Types::U32 replyCapacity, Types::U32& replyBytes,
                       Types::U16& status)
{
    replyBytes = 0;
    status = 0;

    if (length > T1_MAX_INFORMATION) return false;

    WriteFrame(static_cast<Types::U8>(gState.sequence << 6), apdu, length);
    gState.sequence ^= 1;

    Types::U8 frame[T1_FRAME_BYTES];
    Types::U32 informationBytes = 0;

    if (!ReadFrame(frame, informationBytes)) return false;
    if ((frame[1] & 0xA0) != 0 || informationBytes < 2) return false;

    const Types::U32 dataBytes = informationBytes - 2;

    if (dataBytes > replyCapacity) return false;

    if (dataBytes) std::memcpy(reply, frame + 3, dataBytes);

    replyBytes = dataBytes;
    status = static_cast<Types::U16>((frame[3 + dataBytes] << 8) | frame[4 + dataBytes]);

    return true;
}

static Types::U32 BootFirmware()
{
    if (!Resynchronize()) return GrdgError(1, STEP_CORE_OPEN);

    const Types::U8 apdu[] = { 0x00, 0xFC, 0x00, 0x00, 0x00 };
    Types::U8 reply[T1_FRAME_BYTES];
    Types::U32 replyBytes = 0;
    Types::U16 status = 0;

    if (!Transceive(apdu, sizeof(apdu), reply, sizeof(reply), replyBytes, status)) return GrdgError(1, STEP_BOOT_FIRMWARE);
    if (status != SW_SUCCESS) return GrdgError(0, STEP_BOOT_FIRMWARE_STATUS);

    gState.sequence = 0;

    return HwVault::RESULT_OK;
}

static Types::U32 ActivateWeaver()
{
    if (!gState.initialized) return GrdgError(1, STEP_WEAVER_SELECT);
    if (gState.weaverActive) return HwVault::RESULT_OK;

    Types::U8 apdu[5 + WEAVER_AID_BYTES] = { 0x01, 0xA4, 0x04, 0x00, WEAVER_AID_BYTES, 'i', 'W', 'E', 'A', 'V', 'E', 'R' };
    Types::U8 reply[T1_FRAME_BYTES];
    Types::U32 replyBytes = 0;
    Types::U16 status = 0;

    if (!Transceive(apdu, sizeof(apdu), reply, sizeof(reply), replyBytes, status)) return GrdgError(1, STEP_WEAVER_SELECT);
    if (status != SW_SUCCESS) return GrdgError(0, STEP_WEAVER_SELECT);

    gState.weaverActive = 1;

    return HwVault::RESULT_OK;
}

static Types::U32 QueryWeaverConfig(WeaverConfig& config)
{
    const Types::U32 activated = ActivateWeaver();

    if (activated != HwVault::RESULT_OK) return activated;

    const Types::U8 apdu[] = { WEAVER_CLA, WEAVER_INS_CONFIG, 0x00, 0x00, WEAVER_CONFIG_BYTES };
    Types::U8 reply[T1_FRAME_BYTES];
    Types::U32 replyBytes = 0;
    Types::U16 status = 0;

    if (!Transceive(apdu, sizeof(apdu), reply, sizeof(reply), replyBytes, status)) return GrdgError(1, STEP_WEAVER_CONFIG);
    if (status != SW_SUCCESS || replyBytes != WEAVER_CONFIG_BYTES) return GrdgError(0, STEP_WEAVER_CONFIG);

    config.slots = reply[0];
    config.keyBytes = reply[1];
    config.valueBytes = reply[2];

    return HwVault::RESULT_OK;
}

static Types::U32 SimpleWeaverCommand(Types::U8 instruction, Types::U32 step, Types::U8* reply, Types::U32 replyCapacity,
                                      Types::U32& replyBytes)
{
    const Types::U32 activated = ActivateWeaver();

    if (activated != HwVault::RESULT_OK) return activated;

    const Types::U8 apdu[] = { WEAVER_CLA, instruction, 0x00, 0x00, 0x00 };
    Types::U16 status = 0;

    if (!Transceive(apdu, sizeof(apdu), reply, replyCapacity, replyBytes, status)) return GrdgError(1, step);
    if (status != SW_SUCCESS) return GrdgError(0, step);

    return HwVault::RESULT_OK;
}

static Types::U32 HandleKvInit(const Message& request, Writer& response)
{
    if (gState.initialized) return HwVault::RESULT_OK;

    const Types::U32 booted = BootFirmware();

    if (booted != HwVault::RESULT_OK) return booted;

    gState.initialized = 1;
    gState.weaverActive = 0;

    return HwVault::RESULT_OK;
}

static Types::U32 HandleKvDeinit(const Message& request, Writer& response)
{
    gState.initialized = 0;
    gState.weaverActive = 0;

    return HwVault::RESULT_OK;
}

static Types::U32 HandleWeaverInit(const Message& request, Writer& response)
{
    return HwVault::RESULT_OK;
}

static Types::U32 HandleWeaverGetConfig(const Message& request, Writer& response)
{
    WeaverConfig config = {};
    const Types::U32 result = QueryWeaverConfig(config);

    if (result != HwVault::RESULT_OK) return result;

    const Types::U8 encoded[WEAVER_CONFIG_BYTES] =
    {
        static_cast<Types::U8>(config.slots), static_cast<Types::U8>(config.keyBytes), static_cast<Types::U8>(config.valueBytes)
    };

    AddBytes(response, HwVault::TAG_WEAVER_CONFIG, encoded, sizeof(encoded));

    return HwVault::RESULT_OK;
}

static Types::U32 HandleWeaverRead(const Message& request, Writer& response)
{
    const Item* slot = FindItem(request, HwVault::TAG_WEAVER_SLOT_INDEX);
    const Item* key = FindItem(request, HwVault::TAG_WEAVER_KEY);

    if (slot == nullptr || key == nullptr) return HwVault::ERROR_UNKNOWN;

    WeaverConfig config = {};
    const Types::U32 configured = QueryWeaverConfig(config);

    if (configured != HwVault::RESULT_OK) return configured;
    if (slot->integer >= config.slots) return GrdgError(0, STEP_WEAVER_INVALID_SLOT);
    if (key->length != config.keyBytes) return GrdgError(0, STEP_WEAVER_INVALID_LENGTH);
    if (key->length > T1_MAX_INFORMATION - 6 || config.valueBytes >= 255) return GrdgError(0, STEP_WEAVER_INVALID_LENGTH);

    Types::U8 apdu[T1_MAX_INFORMATION] = { WEAVER_CLA, WEAVER_INS_READ, WEAVER_SLOT_P1, static_cast<Types::U8>(slot->integer),
                                           static_cast<Types::U8>(key->length) };

    std::memcpy(apdu + 5, key->data, key->length);
    apdu[5 + key->length] = static_cast<Types::U8>(config.valueBytes + 1);

    Types::U8 reply[T1_FRAME_BYTES];
    Types::U32 replyBytes = 0;
    Types::U16 status = 0;

    if (!Transceive(apdu, 6 + key->length, reply, sizeof(reply), replyBytes, status)) return GrdgError(1, STEP_WEAVER_READ);
    if (status != SW_SUCCESS || replyBytes == 0) return GrdgError(0, STEP_WEAVER_READ);

    const Types::U32 result = reply[0];
    Types::U32 failures = 0;
    Types::U32 timeout = 0;
    const Types::U8* value = nullptr;
    Types::U32 valueBytes = 0;

    if (result == HwVault::RESULT_OK)
    {
        if (replyBytes != config.valueBytes + 1) return GrdgError(0, STEP_WEAVER_READ_LENGTH);

        value = reply + 1;
        valueBytes = config.valueBytes;
    }
    else if (result == WEAVER_RESULT_THROTTLED)
    {
        if (replyBytes != 9) return GrdgError(0, STEP_WEAVER_READ_LENGTH);

        failures = ReadBe32(reply + 1);
        timeout = ReadBe32(reply + 5);
    }
    else
    {
        if (replyBytes != 5) return GrdgError(0, STEP_WEAVER_READ_LENGTH);

        failures = ReadBe32(reply + 1);
    }

    AddBytes(response, HwVault::TAG_WEAVER_VALUE, value, valueBytes);
    AddInteger(response, HwVault::TAG_WEAVER_RESULT, result);
    AddInteger(response, HwVault::TAG_WEAVER_TIME_OUT, timeout);
    AddInteger(response, HwVault::TAG_WEAVER_FAILURE_COUNT, failures);

    return HwVault::RESULT_OK;
}

static Types::U32 HandleWeaverWrite(const Message& request, Writer& response)
{
    const Item* slot = FindItem(request, HwVault::TAG_WEAVER_SLOT_INDEX);
    const Item* key = FindItem(request, HwVault::TAG_WEAVER_KEY);
    const Item* value = FindItem(request, HwVault::TAG_WEAVER_VALUE);

    if (slot == nullptr || key == nullptr || value == nullptr) return HwVault::ERROR_UNKNOWN;

    WeaverConfig config = {};
    const Types::U32 configured = QueryWeaverConfig(config);

    if (configured != HwVault::RESULT_OK) return configured;
    if (slot->integer >= config.slots) return GrdgError(0, STEP_WEAVER_INVALID_SLOT);
    if (key->length != config.keyBytes || value->length != config.valueBytes) return GrdgError(0, STEP_WEAVER_INVALID_LENGTH);
    if (key->length > T1_MAX_INFORMATION - 7 || value->length > T1_MAX_INFORMATION - 7 - key->length)
        return GrdgError(0, STEP_WEAVER_INVALID_LENGTH);

    const Types::U32 dataBytes = 2 + key->length + value->length;
    Types::U8 apdu[T1_MAX_INFORMATION] = { WEAVER_CLA, WEAVER_INS_WRITE, WEAVER_SLOT_P1, static_cast<Types::U8>(slot->integer),
                                           static_cast<Types::U8>(dataBytes), static_cast<Types::U8>(key->length),
                                           static_cast<Types::U8>(value->length) };

    std::memcpy(apdu + 7, key->data, key->length);
    std::memcpy(apdu + 7 + key->length, value->data, value->length);

    Types::U8 reply[T1_FRAME_BYTES];
    Types::U32 replyBytes = 0;
    Types::U16 status = 0;

    if (!Transceive(apdu, 5 + dataBytes, reply, sizeof(reply), replyBytes, status)) return GrdgError(1, STEP_WEAVER_WRITE);
    if (status != SW_SUCCESS) return GrdgError(0, STEP_WEAVER_WRITE);

    AddInteger(response, HwVault::TAG_WEAVER_RESULT, HwVault::RESULT_OK);

    return HwVault::RESULT_OK;
}

static Types::U32 HandleWeaverUpdate(const Message& request, Writer& response)
{
    Types::U8 reply[T1_FRAME_BYTES];
    Types::U32 replyBytes = 0;

    return SimpleWeaverCommand(WEAVER_INS_UPDATE, STEP_WEAVER_UPDATE, reply, sizeof(reply), replyBytes);
}

static Types::U32 HandleThrottleTime(const Message& request, Writer& response)
{
    Types::U8 reply[T1_FRAME_BYTES];
    Types::U32 replyBytes = 0;
    const Types::U32 result = SimpleWeaverCommand(WEAVER_INS_MAX_TIMEOUT, STEP_WEAVER_TIMEOUT, reply, sizeof(reply), replyBytes);

    if (result != HwVault::RESULT_OK) return result;
    if (replyBytes != 4) return GrdgError(0, STEP_WEAVER_TIMEOUT);

    AddInteger(response, HwVault::TAG_WEAVER_TIME_OUT, ReadBe32(reply));

    return HwVault::RESULT_OK;
}

static Types::U32 HandleSetFeature(const Message& request, Writer& response)
{
    const Item* feature = FindItem(request, HwVault::TAG_WEAVER_FEATURE_ID);
    const Item* value = FindItem(request, HwVault::TAG_WEAVER_FEATURE_VALUE);

    if (feature == nullptr || value == nullptr) return HwVault::ERROR_UNKNOWN;
    if (feature->integer != FEATURE_WEAVER_CACHE) return HwVault::ERROR_INVALID_ARGUMENT;

    gState.weaverCache = value->integer ? 1 : 0;

    return HwVault::RESULT_OK;
}

static Types::U32 HandleSetMigrationData(const Message& request, Writer& response)
{
    const Item* data = FindItem(request, HwVault::TAG_WEAVER_MIGRATION_STATUS);

    if (data == nullptr) return HwVault::ERROR_UNKNOWN;
    if (data->length != HwVault::MIGRATION_BYTES) return HwVault::ERROR_INVALID_ARGUMENT;

    std::memcpy(gState.migration, data->data, HwVault::MIGRATION_BYTES);
    gState.migrationSet = 1;

    return HwVault::RESULT_OK;
}

static Types::U32 HandleGetMigrationData(const Message& request, Writer& response)
{
    if (!gState.migrationSet) return HwVault::ERROR_UNKNOWN;

    AddBytes(response, HwVault::TAG_WEAVER_MIGRATION_STATUS, gState.migration, HwVault::MIGRATION_BYTES);

    return HwVault::RESULT_OK;
}

static Types::U32 HandleWeaverMigration(const Message& request, Writer& response)
{
    const Item* slot = FindItem(request, HwVault::TAG_WEAVER_SLOT_INDEX);

    if (slot == nullptr) return HwVault::ERROR_UNKNOWN;

    WeaverConfig config = {};
    const Types::U32 configured = QueryWeaverConfig(config);

    if (configured != HwVault::RESULT_OK) return configured;
    if (slot->integer >= config.slots) return GrdgError(0, STEP_WEAVER_INVALID_SLOT);

    return HwVault::RESULT_OK;
}

static Types::U32 HandleKvGetInfo(const Message& request, Writer& response)
{
    if (!gState.initialized) return HwVault::GRDG_ERROR_BIAS + GrdgError(1, STEP_CORE_OPEN);

    const Types::U8 keyFlag = HwVault::KEY_FLAG_PROVISIONED;

    AddBytes(response, HwVault::TAG_KV2_KEY_FLAG, &keyFlag, 1);
    AddBytes(response, HwVault::TAG_KV2_BL_VERSION, CORE_VERSION, HwVault::VERSION_BYTES);
    AddBytes(response, HwVault::TAG_KV2_FW_VERSION, gStore.versions[COMPONENT_CORE], HwVault::VERSION_BYTES);
    AddBytes(response, HwVault::TAG_KV2_CRYPTO_VERSION, CORE_VERSION, HwVault::VERSION_BYTES);
    AddBytes(response, HwVault::TAG_KV2_HW_VERSION, CORE_VERSION, HwVault::VERSION_BYTES);

    return HwVault::RESULT_OK;
}

static Types::U32 HandleKvGetAppInfo(const Message& request, Writer& response)
{
    const Item* channel = FindItem(request, HwVault::TAG_KV2_CHANNEL);
    const Item* index = FindItem(request, HwVault::TAG_KV2_APP_INDEX);

    if (channel == nullptr || index == nullptr) return HwVault::ERROR_UNKNOWN;
    if (!gState.initialized) return HwVault::GRDG_ERROR_BIAS + GrdgError(1, STEP_CORE_OPEN);
    if (index->integer != 0) return HwVault::ERROR_INVALID_ARGUMENT;

    Types::U8 info[HwVault::APP_INFO_BYTES] = {};

    if (channel->integer == 0) std::memcpy(info, gStore.versions[COMPONENT_SNVM], HwVault::VERSION_BYTES);
    else if (channel->integer == 1) std::memcpy(info, gStore.versions[COMPONENT_IWEAVER], HwVault::VERSION_BYTES);
    else return HwVault::ERROR_INVALID_ARGUMENT;

    AddBytes(response, HwVault::TAG_KV2_FW_VERSION, info, sizeof(info));

    return HwVault::RESULT_OK;
}

static bool PersistStore()
{
    if (!gPath[0]) return true;
    if (gReadOnly) return false;

    char temporary[PATH_BYTES + 8];
    std::snprintf(temporary, sizeof(temporary), "%s.tmp", gPath);

    FILE* file = std::fopen(temporary, "wb");

    if (!file) return false;

    bool ok = fchmod(fileno(file), 0600) == 0 && std::fwrite(STORE_MAGIC, 1, sizeof(STORE_MAGIC), file) == sizeof(STORE_MAGIC) &&
              std::fwrite(&gStore, 1, sizeof(gStore), file) == sizeof(gStore);

    if (ok) ok = std::fflush(file) == 0 && fsync(fileno(file)) == 0;
    if (std::fclose(file)) ok = false;
    if (ok) ok = std::rename(temporary, gPath) == 0;
    if (!ok) std::remove(temporary);

    return ok;
}

static void DefaultStore()
{
    gStore = {};

    if (!Crypto::HostEntropy(gStore.deviceKey, HwVault::KEY_BYTES))
    {
        for (Types::U32 index = 0; index < HwVault::KEY_BYTES; ++index) gStore.deviceKey[index] = static_cast<Types::U8>(index * 37 + 11);
    }

    std::memcpy(gStore.versions[COMPONENT_CORE], CORE_VERSION, HwVault::VERSION_BYTES);
    std::memcpy(gStore.versions[COMPONENT_SNVM], SNVM_VERSION, HwVault::VERSION_BYTES);
    std::memcpy(gStore.versions[COMPONENT_IWEAVER], IWEAVER_VERSION, HwVault::VERSION_BYTES);
}

static bool StoreValid()
{
    for (const HwVault::Credential& slot : gStore.persistent)
    {
        if (slot.length > HwVault::PERSISTENT_CREDENTIAL_BYTES) return false;
    }

    for (const HwVault::Credential& slot : gStore.volatileSlots)
    {
        if (slot.length > HwVault::VOLATILE_CREDENTIAL_BYTES) return false;
    }

    return true;
}

static bool Random(Types::U8* output, Types::U32 length)
{
    return Crypto::HostEntropy(output, length);
}

static void Mac(const char* label, const Types::U8* first, Types::U32 firstLength, const Types::U8* second, Types::U32 secondLength,
                Types::U8* mac)
{
    Crypto::HmacContext context;

    Crypto::HmacInit(context, Crypto::Digest::Sha256, gStore.deviceKey, HwVault::KEY_BYTES);
    Crypto::HmacUpdate(context, reinterpret_cast<const Types::U8*>(label), std::strlen(label));

    if (firstLength) Crypto::HmacUpdate(context, first, firstLength);
    if (secondLength) Crypto::HmacUpdate(context, second, secondLength);

    Crypto::HmacFinal(context, mac);
}

static void ApplyKeystream(const Types::U8* nonce, Types::U32 nonceLength, Types::U8* data, Types::U32 length)
{
    Types::U8 block[SHA256_BYTES];

    for (Types::U32 offset = 0; offset < length; offset += SHA256_BYTES)
    {
        Types::U8 counter[4];

        WriteLe32(counter, offset / SHA256_BYTES);
        Mac("ENC", nonce, nonceLength, counter, sizeof(counter), block);

        const Types::U32 chunk = length - offset < SHA256_BYTES ? length - offset : SHA256_BYTES;

        for (Types::U32 index = 0; index < chunk; ++index) data[offset + index] ^= block[index];
    }
}

static Types::U32 SeCode(Types::I32 code)
{
    return static_cast<Types::U32>(code);
}

static HwVault::Credential* SlotFor(Types::U32 persistent, Types::U32 index, Types::U32& capacity)
{
    if (persistent)
    {
        capacity = HwVault::PERSISTENT_CREDENTIAL_BYTES;

        return index < HwVault::PERSISTENT_SLOTS ? &gStore.persistent[index] : nullptr;
    }

    capacity = HwVault::VOLATILE_CREDENTIAL_BYTES;

    return index < HwVault::VOLATILE_SLOTS ? &gStore.volatileSlots[index] : nullptr;
}

static HwVault::Credential* SlotForDeletion(Types::U32 index)
{
    if (index < HwVault::VOLATILE_SLOTS) return &gStore.volatileSlots[index];
    if (index < HwVault::VOLATILE_SLOTS + HwVault::PERSISTENT_SLOTS) return &gStore.persistent[index - HwVault::VOLATILE_SLOTS];

    return nullptr;
}

static void BuildHeader(Types::U8* header, Types::U8 operation, Types::U32 index, Types::U8 persistence, const Types::U8* nonce,
                        const Types::U8* payload, Types::U32 payloadLength)
{
    std::memset(header, 0, HwVault::HEADER_SECNVM_BYTES);

    header[0] = SECNVM_HEADER_MAGIC;
    header[1] = operation;
    header[2] = static_cast<Types::U8>(index);
    header[3] = persistence;

    std::memcpy(header + SECNVM_HEADER_NONCE, nonce, HwVault::NONCE_BYTES);
    WriteLe32(header + SECNVM_HEADER_LENGTH, payloadLength);

    if (payloadLength) Crypto::Hash(Crypto::Digest::Sha256, payload, payloadLength, header + SECNVM_HEADER_DIGEST);
}

static bool HeaderMatches(const Types::U8* header, Types::U8 operation, Types::U32 index)
{
    return header[0] == SECNVM_HEADER_MAGIC && header[1] == operation && header[2] == index;
}

static Types::U32 AuthorizeSeRequest(const Item* header, const Item* auth, const Types::U8* payload, Types::U32 payloadLength,
                                     Types::U8 operation, Types::U32 index)
{
    if (header->length != HwVault::HEADER_SECNVM_BYTES || auth->length != HwVault::AUTH_BYTES)
    {
        return GrdgError(0, STEP_SNVM_LENGTH);
    }

    Types::U8 expected[HwVault::AUTH_BYTES];
    Mac("SSP", header->data, header->length, payload, payloadLength, expected);

    if (!Crypto::ConstantTimeEqual(expected, auth->data, HwVault::AUTH_BYTES)) return SeCode(HwVault::SE_SECURITY_NOT_SATISFIED);
    if (!HeaderMatches(header->data, operation, index)) return SeCode(HwVault::SE_SECURITY_NOT_SATISFIED);
    if (ReadLe32(header->data + SECNVM_HEADER_LENGTH) != payloadLength) return SeCode(HwVault::SE_SECURITY_NOT_SATISFIED);
    if (!gState.nonceValid) return SeCode(HwVault::SE_SECURITY_NOT_SATISFIED);
    if (!Crypto::ConstantTimeEqual(gState.nonce, header->data + SECNVM_HEADER_NONCE, HwVault::NONCE_BYTES))
    {
        return SeCode(HwVault::SE_SECURITY_NOT_SATISFIED);
    }

    gState.nonceValid = 0;

    return HwVault::RESULT_OK;
}

static Types::U32 HandleGetRandom(const Message& request, Writer& response)
{
    if (!gState.initialized) return GrdgError(1, STEP_SNVM_INIT);

    Types::U8 nonce[HwVault::NONCE_BYTES];

    if (!Random(nonce, sizeof(nonce))) return HwVault::ERROR_UNKNOWN;

    std::memcpy(gState.nonce, nonce, sizeof(nonce));
    gState.nonceValid = 1;

    AddBytes(response, HwVault::TAG_NONCE, nonce, sizeof(nonce));

    return HwVault::RESULT_OK;
}

static Types::U32 SignRequest(const Message& request, Writer& response, Types::U8 operation)
{
    const Item* index = FindItem(request, HwVault::TAG_SECNVM_INDEX);
    const Item* random = FindItem(request, HwVault::TAG_SECNVM_RANDOM);

    if (index == nullptr || random == nullptr) return HwVault::ERROR_UNKNOWN;
    if (random->length != HwVault::NONCE_BYTES || index->integer > 0xFF) return HwVault::ERROR_INVALID_ARGUMENT;

    Types::U8 header[HwVault::HEADER_SECNVM_BYTES];
    Types::U8 auth[HwVault::AUTH_BYTES];

    BuildHeader(header, operation, index->integer, SECNVM_ANY_PERSISTENCE, random->data, nullptr, 0);
    Mac("SSP", header, sizeof(header), nullptr, 0, auth);

    AddBytes(response, HwVault::TAG_SECNVM_HEADER, header, sizeof(header));
    AddBytes(response, HwVault::TAG_SECNVM_SSP_AUTH, auth, sizeof(auth));

    return HwVault::RESULT_OK;
}

static Types::U32 HandleSignGet(const Message& request, Writer& response)
{
    return SignRequest(request, response, SECNVM_OP_GET);
}

static Types::U32 HandleSignDelete(const Message& request, Writer& response)
{
    return SignRequest(request, response, SECNVM_OP_DELETE);
}

static Types::U32 HandleSignPut(const Message& request, Writer& response)
{
    const Item* index = FindItem(request, HwVault::TAG_SECNVM_INDEX);
    const Item* persistent = FindItem(request, HwVault::TAG_SECNVM_PERSISTENT);
    const Item* random = FindItem(request, HwVault::TAG_SECNVM_RANDOM);
    const Item* credential = FindItem(request, HwVault::TAG_SECNVM_CRED);

    if (index == nullptr || persistent == nullptr || random == nullptr || credential == nullptr) return HwVault::ERROR_UNKNOWN;
    if (random->length != HwVault::NONCE_BYTES || index->integer > 0xFF) return HwVault::ERROR_INVALID_ARGUMENT;

    Types::U32 capacity = 0;

    if (SlotFor(persistent->integer, index->integer, capacity) == nullptr) return HwVault::ERROR_INVALID_ARGUMENT;
    if (credential->length == 0 || credential->length > capacity) return HwVault::ERROR_INVALID_ARGUMENT;

    std::memcpy(gScratch, credential->data, credential->length);
    ApplyKeystream(random->data, random->length, gScratch, credential->length);

    Types::U8 header[HwVault::HEADER_SECNVM_BYTES];
    Types::U8 auth[HwVault::AUTH_BYTES];

    BuildHeader(header, SECNVM_OP_PUT, index->integer, persistent->integer ? 1 : 0, random->data, gScratch, credential->length);
    Mac("SSP", header, sizeof(header), gScratch, credential->length, auth);

    AddBytes(response, HwVault::TAG_SECNVM_HEADER, header, sizeof(header));
    AddBytes(response, HwVault::TAG_SECNVM_CRED, gScratch, credential->length);
    AddBytes(response, HwVault::TAG_SECNVM_SSP_AUTH, auth, sizeof(auth));

    return HwVault::RESULT_OK;
}

static Types::U32 HandlePutCredential(const Message& request, Writer& response)
{
    const Item* index = FindItem(request, HwVault::TAG_SECNVM_INDEX);
    const Item* persistent = FindItem(request, HwVault::TAG_SECNVM_PERSISTENT);
    const Item* header = FindItem(request, HwVault::TAG_SECNVM_HEADER);
    const Item* credential = FindItem(request, HwVault::TAG_SECNVM_CRED);
    const Item* auth = FindItem(request, HwVault::TAG_SECNVM_SSP_AUTH);

    if (index == nullptr || persistent == nullptr || header == nullptr || credential == nullptr || auth == nullptr)
    {
        return HwVault::ERROR_UNKNOWN;
    }

    if (!gState.initialized) return GrdgError(1, STEP_SNVM_INIT);

    Types::U32 capacity = 0;
    HwVault::Credential* slot = SlotFor(persistent->integer, index->integer, capacity);

    if (slot == nullptr) return SeCode(HwVault::SE_WRONG_PARAMETERS);
    if (credential->length == 0 || credential->length > capacity) return SeCode(HwVault::SE_WRONG_PARAMETERS);

    const Types::U32 authorized = AuthorizeSeRequest(header, auth, credential->data, credential->length, SECNVM_OP_PUT, index->integer);

    if (authorized != HwVault::RESULT_OK) return authorized;
    if (header->data[3] != (persistent->integer ? 1 : 0)) return SeCode(HwVault::SE_SECURITY_NOT_SATISFIED);

    const HwVault::Credential previous = *slot;

    std::memcpy(slot->data, credential->data, credential->length);
    ApplyKeystream(header->data + SECNVM_HEADER_NONCE, HwVault::NONCE_BYTES, slot->data, credential->length);
    std::memset(slot->data + credential->length, 0, sizeof(slot->data) - credential->length);
    slot->length = credential->length;

    if (PersistStore()) return HwVault::RESULT_OK;

    *slot = previous;

    return SeCode(SE_MEMORY_FAILURE);
}

static Types::U32 HandleGetCredential(const Message& request, Writer& response)
{
    const Item* index = FindItem(request, HwVault::TAG_SECNVM_INDEX);
    const Item* persistent = FindItem(request, HwVault::TAG_SECNVM_PERSISTENT);
    const Item* header = FindItem(request, HwVault::TAG_SECNVM_HEADER);
    const Item* auth = FindItem(request, HwVault::TAG_SECNVM_SSP_AUTH);

    if (index == nullptr || persistent == nullptr || header == nullptr || auth == nullptr) return HwVault::ERROR_UNKNOWN;
    if (!gState.initialized) return GrdgError(1, STEP_SNVM_INIT);

    Types::U32 capacity = 0;
    const HwVault::Credential* slot = SlotFor(persistent->integer, index->integer, capacity);

    if (slot == nullptr) return SeCode(HwVault::SE_WRONG_PARAMETERS);

    const Types::U32 authorized = AuthorizeSeRequest(header, auth, nullptr, 0, SECNVM_OP_GET, index->integer);

    if (authorized != HwVault::RESULT_OK) return authorized;
    if (slot->length == 0) return SeCode(HwVault::SE_NOT_FOUND);

    Types::U8 seAuth[HwVault::AUTH_BYTES];

    std::memcpy(gScratch, slot->data, slot->length);
    ApplyKeystream(header->data + SECNVM_HEADER_NONCE, HwVault::NONCE_BYTES, gScratch, slot->length);
    Mac("SE", header->data, header->length, gScratch, slot->length, seAuth);

    AddBytes(response, HwVault::TAG_SECNVM_CRED, gScratch, slot->length);
    AddBytes(response, HwVault::TAG_SECNVM_SE_AUTH, seAuth, sizeof(seAuth));

    return HwVault::RESULT_OK;
}

static Types::U32 HandleVerifyGet(const Message& request, Writer& response)
{
    const Item* header = FindItem(request, HwVault::TAG_SECNVM_HEADER);
    const Item* credential = FindItem(request, HwVault::TAG_SECNVM_CRED);
    const Item* seAuth = FindItem(request, HwVault::TAG_SECNVM_SE_AUTH);

    if (header == nullptr || credential == nullptr || seAuth == nullptr) return HwVault::ERROR_UNKNOWN;
    if (header->length != HwVault::HEADER_SECNVM_BYTES || seAuth->length != HwVault::AUTH_BYTES) return HwVault::ERROR_INVALID_ARGUMENT;
    if (credential->length == 0 || credential->length > sizeof(gScratch)) return HwVault::ERROR_INVALID_ARGUMENT;
    if (header->data[0] != SECNVM_HEADER_MAGIC || header->data[1] != SECNVM_OP_GET) return HwVault::ERROR_INVALID_ARGUMENT;

    Types::U8 expected[HwVault::AUTH_BYTES];
    Mac("SE", header->data, header->length, credential->data, credential->length, expected);

    if (!Crypto::ConstantTimeEqual(expected, seAuth->data, HwVault::AUTH_BYTES)) return HwVault::ERROR_INVALID_ARGUMENT;

    std::memcpy(gScratch, credential->data, credential->length);
    ApplyKeystream(header->data + SECNVM_HEADER_NONCE, HwVault::NONCE_BYTES, gScratch, credential->length);

    AddBytes(response, HwVault::TAG_SECNVM_CRED, gScratch, credential->length);

    return HwVault::RESULT_OK;
}

static Types::U32 HandleDeleteCredential(const Message& request, Writer& response)
{
    const Item* index = FindItem(request, HwVault::TAG_SECNVM_INDEX);
    const Item* header = FindItem(request, HwVault::TAG_SECNVM_HEADER);
    const Item* auth = FindItem(request, HwVault::TAG_SECNVM_SSP_AUTH);

    if (index == nullptr || header == nullptr || auth == nullptr) return HwVault::ERROR_UNKNOWN;
    if (!gState.initialized) return GrdgError(1, STEP_SNVM_INIT);

    HwVault::Credential* slot = SlotForDeletion(index->integer);

    if (slot == nullptr) return SeCode(HwVault::SE_WRONG_PARAMETERS);

    const Types::U32 authorized = AuthorizeSeRequest(header, auth, nullptr, 0, SECNVM_OP_DELETE, index->integer);

    if (authorized != HwVault::RESULT_OK) return authorized;
    if (slot->length == 0) return SeCode(HwVault::SE_NOT_FOUND);

    const HwVault::Credential previous = *slot;

    std::memset(slot, 0, sizeof(*slot));

    if (PersistStore()) return HwVault::RESULT_OK;

    *slot = previous;

    return SeCode(SE_MEMORY_FAILURE);
}

static Types::U32 HandleFactoryReset(const Message& request, Writer& response)
{
    if (!gState.initialized) return GrdgError(1, STEP_SNVM_INIT);

    std::vector<HwVault::Credential> previous(gStore.volatileSlots, gStore.volatileSlots + HwVault::VOLATILE_SLOTS);

    for (HwVault::Credential& slot : gStore.volatileSlots) std::memset(&slot, 0, sizeof(slot));

    if (PersistStore()) return HwVault::RESULT_OK;

    std::memcpy(gStore.volatileSlots, previous.data(), sizeof(gStore.volatileSlots));

    return SeCode(SE_MEMORY_FAILURE);
}

static Types::U32 HandleGenerateRot(const Message& request, Writer& response)
{
    Types::U8 rot[HwVault::ROT_BYTES];
    Types::U8 wrapped[HwVault::WRAPPED_ROT_BYTES];

    if (!Random(rot, sizeof(rot)) || !Random(wrapped, ROT_NONCE_BYTES)) return HwVault::ERROR_UNKNOWN;

    std::memcpy(wrapped + ROT_NONCE_BYTES, rot, sizeof(rot));
    ApplyKeystream(wrapped, ROT_NONCE_BYTES, wrapped + ROT_NONCE_BYTES, HwVault::ROT_BYTES);
    Mac("ROT", wrapped, ROT_NONCE_BYTES + HwVault::ROT_BYTES, nullptr, 0, wrapped + ROT_NONCE_BYTES + HwVault::ROT_BYTES);
    Crypto::SecureZero(rot, sizeof(rot));

    AddBytes(response, HwVault::TAG_HWVAULT_ROT, wrapped, sizeof(wrapped));

    return HwVault::RESULT_OK;
}

static Types::U32 HandleSetRot(const Message& request, Writer& response)
{
    const Item* wrapped = FindItem(request, HwVault::TAG_HWVAULT_ROT);

    if (wrapped == nullptr) return HwVault::ERROR_ALLOCATION_FAILURE;
    if (wrapped->length != HwVault::WRAPPED_ROT_BYTES) return HwVault::ERROR_INVALID_ARGUMENT;

    Types::U8 expected[HwVault::AUTH_BYTES];
    Mac("ROT", wrapped->data, ROT_NONCE_BYTES + HwVault::ROT_BYTES, nullptr, 0, expected);

    if (!Crypto::ConstantTimeEqual(expected, wrapped->data + ROT_NONCE_BYTES + HwVault::ROT_BYTES, HwVault::AUTH_BYTES))
    {
        return HwVault::ERROR_INVALID_ARGUMENT;
    }

    std::memcpy(gState.rot, wrapped->data + ROT_NONCE_BYTES, HwVault::ROT_BYTES);
    ApplyKeystream(wrapped->data, ROT_NONCE_BYTES, gState.rot, HwVault::ROT_BYTES);
    gState.rotSet = 1;

    return HwVault::RESULT_OK;
}

static bool ManifestListsVersion(const Item& manifest, const Types::U8* version)
{
    char text[9];
    std::snprintf(text, sizeof(text), "%02X%02X%02X%02X", version[0], version[1], version[2], version[3]);

    for (Types::U32 offset = 0; offset + 8 <= manifest.length; ++offset)
    {
        if (std::memcmp(manifest.data + offset, text, 8) == 0) return true;
    }

    return false;
}

static Types::U32 HandleFirmwareUpdate(const Message& request, Writer& response)
{
    const Item* firmware = FindItem(request, HwVault::TAG_KV2_FIRMWARE);
    const Item* manifest = FindItem(request, HwVault::TAG_KV_FW_MANIFEST);

    if (firmware == nullptr || manifest == nullptr) return HwVault::ERROR_UNKNOWN;
    if (!gState.initialized) return HwVault::GRDG_ERROR_BIAS + GrdgError(1, STEP_CORE_OPEN);
    if (firmware->length < FIRMWARE_TABLE_OFFSET + FIRMWARE_SECTIONS * FIRMWARE_SECTION_BYTES) return HwVault::ERROR_INVALID_ARGUMENT;

    Types::U8 versions[HwVault::FIRMWARE_COMPONENTS][HwVault::VERSION_BYTES];
    std::memcpy(versions, gStore.versions, sizeof(versions));
    bool changed = false;

    for (Types::U32 section = 0; section < FIRMWARE_SECTIONS; ++section)
    {
        const Types::U8* entry = firmware->data + FIRMWARE_TABLE_OFFSET + section * FIRMWARE_SECTION_BYTES;

        if (ReadBe32(entry + 4) != 1) continue;

        Types::U32 component = HwVault::FIRMWARE_COMPONENTS;

        if (std::memcmp(entry, "CORA", 4) == 0 || std::memcmp(entry, "CORB", 4) == 0) component = COMPONENT_CORE;
        else if (std::memcmp(entry, "SNVM", 4) == 0) component = COMPONENT_SNVM;
        else if (std::memcmp(entry, "IWEA", 4) == 0) component = COMPONENT_IWEAVER;

        if (component == HwVault::FIRMWARE_COMPONENTS) continue;
        if (!ManifestListsVersion(*manifest, entry + 8)) return HwVault::ERROR_INVALID_ARGUMENT;
        if (std::memcmp(versions[component], entry + 8, HwVault::VERSION_BYTES) == 0) continue;

        std::memcpy(versions[component], entry + 8, HwVault::VERSION_BYTES);
        changed = true;
    }

    if (!changed) return HwVault::RESULT_OK;

    Types::U8 previous[HwVault::FIRMWARE_COMPONENTS][HwVault::VERSION_BYTES];
    std::memcpy(previous, gStore.versions, sizeof(previous));
    std::memcpy(gStore.versions, versions, sizeof(versions));

    LOG_INFO(Log::Category::Smc, "hwvault: secure element firmware updated to core %02X%02X%02X%02X snvm %02X%02X%02X%02X iweaver %02X%02X%02X%02X",
             versions[0][0], versions[0][1], versions[0][2], versions[0][3], versions[1][0], versions[1][1], versions[1][2], versions[1][3],
             versions[2][0], versions[2][1], versions[2][2], versions[2][3]);

    if (PersistStore()) return HwVault::RESULT_OK;

    std::memcpy(gStore.versions, previous, sizeof(previous));

    return SeCode(SE_MEMORY_FAILURE);
}

struct Handler
{
    Types::U32 command;
    Types::U32 (*serve)(const Message& request, Writer& response);
};

static const Handler HANDLERS[] =
{
    { HwVault::CMD_SIGN_REQUEST_FOR_SECNVM_GET, HandleSignGet },
    { HwVault::CMD_VERIFY_RESPONSE_FOR_SECNVM_GET, HandleVerifyGet },
    { HwVault::CMD_SIGN_REQUEST_FOR_SECNVM_PUT, HandleSignPut },
    { HwVault::CMD_SIGN_REQUEST_FOR_SECNVM_DELETE, HandleSignDelete },
    { HwVault::CMD_GENERATE_HWVAULT_ROT, HandleGenerateRot },
    { HwVault::CMD_SET_HWVAULT_ROT, HandleSetRot },
    { HwVault::CMD_KV1_GET_RANDOM, HandleGetRandom },
    { HwVault::CMD_KV1_PUT_CRED, HandlePutCredential },
    { HwVault::CMD_KV1_GET_CRED, HandleGetCredential },
    { HwVault::CMD_KV1_DEL_CRED, HandleDeleteCredential },
    { HwVault::CMD_KV1_FACTORY_RESET, HandleFactoryReset },
    { HwVault::CMD_KV_FW_UPDATE_WITH_MANIFEST, HandleFirmwareUpdate },
    { HwVault::CMD_WEAVER_INIT, HandleWeaverInit },
    { HwVault::CMD_WEAVER_GET_CONFIG, HandleWeaverGetConfig },
    { HwVault::CMD_WEAVER_UPDATE, HandleWeaverUpdate },
    { HwVault::CMD_GET_THROTTLE_TIME, HandleThrottleTime },
    { HwVault::CMD_WEAVER_SET_FEATURE, HandleSetFeature },
    { HwVault::CMD_KV1_ENHANCED_WEAVER_READ, HandleWeaverRead },
    { HwVault::CMD_KV1_ENHANCED_WEAVER_WRITE, HandleWeaverWrite },
    { HwVault::CMD_KV1_ENHANCED_WEAVER_MIGRATION, HandleWeaverMigration },
    { HwVault::CMD_KV1_SET_MIGRATION_DATA, HandleSetMigrationData },
    { HwVault::CMD_KV1_GET_MIGRATION_DATA, HandleGetMigrationData },
    { HwVault::CMD_KV2_GET_INFO, HandleKvGetInfo },
    { HwVault::CMD_KV2_GET_APP_INFO, HandleKvGetAppInfo },
    { HwVault::CMD_KV2_INIT, HandleKvInit },
    { HwVault::CMD_KV2_DEINIT, HandleKvDeinit }
};

bool HwVault::Attach(const char* diskPath, bool readOnly)
{
    gState = {};
    gPath[0] = 0;
    gReadOnly = readOnly;
    DefaultStore();

    if (!diskPath) return true;

    const int count = std::snprintf(gPath, sizeof(gPath), "%s.hwvault", diskPath);

    if (count < 0 || static_cast<Types::U32>(count) >= sizeof(gPath)) return false;

    FILE* file = std::fopen(gPath, "rb");

    if (!file && errno == ENOENT)
    {
        LOG_WARN(Log::Category::Device,
                 "hwvault: %s does not exist, so the vault starts from its factory store. When the disk is a clone of a booted "
                 "disk, copy the source disk's .hwvault and .k250a sidecars next to it, or its existing users cannot be unlocked",
                 gPath);

        return readOnly || PersistStore();
    }

    if (!file) return false;

    Types::U8 magic[sizeof(STORE_MAGIC)] = {};
    bool ok = std::fread(magic, 1, sizeof(magic), file) == sizeof(magic) && std::memcmp(magic, STORE_MAGIC, sizeof(magic)) == 0 &&
              std::fread(&gStore, 1, sizeof(gStore), file) == sizeof(gStore) && std::fgetc(file) == EOF;

    if (std::fclose(file)) ok = false;
    if (ok) ok = StoreValid();
    if (!ok) DefaultStore();

    return ok;
}

void HwVault::Reset()
{
    gState = {};
}

bool HwVault::Serve(const Types::U8* request, Types::U32 requestBytes, Types::U8* response, Types::U32 responseCapacity,
                    Types::U32& responseBytes)
{
    responseBytes = 0;

    if (responseCapacity < HwVault::HEADER_BYTES) return false;

    Writer writer = { response, responseCapacity, HwVault::HEADER_BYTES, true };
    Message message = {};
    Types::U32 result = HwVault::ERROR_UNKNOWN;
    bool known = false;

    if (ParseMessage(request, requestBytes, message))
    {
        for (const Handler& handler : HANDLERS)
        {
            if (handler.command != message.command) continue;

            known = true;
            result = handler.serve(message, writer);
            break;
        }
    }

    if (!writer.ok) return false;

    AddInteger(writer, HwVault::TAG_RET_VALUE, result);

    if (!writer.ok) return false;

    WriteLe32(response, HwVault::CMD_RESPONSE);
    WriteLe32(response + 4, writer.used - HwVault::HEADER_BYTES);
    responseBytes = writer.used;

    if (!known && gUnknownLogged < UNKNOWN_LOG_LIMIT)
    {
        gUnknownLogged = gUnknownLogged + 1;

        LOG_INFO(Log::Category::Smc, "hwvault: command %u with %u items is not implemented by the trusted application", message.command,
                 message.count);

        for (Types::U32 index = 0; index < message.count; ++index)
        {
            LOG_INFO(Log::Category::Smc, "hwvault:   item tag 0x%08x integer %u length %u", message.items[index].tag,
                     message.items[index].integer, message.items[index].length);
        }
    }
    else
    {
        LOG_DEBUG(Log::Category::Smc, "hwvault: command %u returned 0x%x in %u bytes", message.command, result, responseBytes);
    }

    return true;
}

void HwVault::SaveState(HwVault::State& state)
{
    state = gState;
}

bool HwVault::RestoreState(const HwVault::State& state)
{
    if (state.initialized > 1 || state.sequence > 1 || state.weaverActive > 1 || state.weaverCache > 1 || state.migrationSet > 1 ||
        state.nonceValid > 1 || state.rotSet > 1)
    {
        return false;
    }

    gState = state;

    return true;
}
