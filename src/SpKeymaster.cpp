#include "SpKeymaster.hpp"

#include "Crypto.hpp"
#include "Der.hpp"
#include "DeviceIds.hpp"
#include "EfsOverlay.hpp"
#include "Keybox.hpp"
#include "Log.hpp"
#include "Scm.hpp"

#include <cstring>

static constexpr Types::U32 ENGINE_REQUEST_BYTES = 32768u;
static constexpr Types::U32 ENGINE_RESPONSE_BYTES = 131072u;
static constexpr Types::U32 OUTDATA_TAG_INT0 = 0u;
static constexpr Types::U32 OUTDATA_TAG_LONG0 = 1u;
static constexpr Types::U32 OUTDATA_TAG_BIN0 = 2u;
static constexpr Types::U32 OUTDATA_TAG_BIN1 = 3u;
static constexpr Types::U32 OUTDATA_TAG_PARAMS = 4u;
static constexpr Types::U32 INDATA_TAG_INT0 = 0u;
static constexpr Types::U32 INDATA_TAG_LONG0 = 1u;
static constexpr Types::U32 INDATA_TAG_BIN0 = 3u;
static constexpr Types::U32 INDATA_TAG_BIN1 = 4u;
static constexpr Types::U32 INDATA_TAG_KEY = 6u;
static constexpr Types::U32 INDATA_TAG_PARAMS = 8u;
static constexpr Types::U32 PARAM_TAG_INTEGER = 0u;
static constexpr Types::U32 PARAM_TAG_BYTES = 1u;
static constexpr Types::U32 MAX_CHAIN_CERTIFICATES = 4u;
static constexpr Types::U32 EC_INTERNAL_HEADER_BYTES = 16u;
static constexpr Types::U32 MAX_EC_COMPONENT_BYTES = 66u;
static constexpr Types::I64 DEFAULT_NOT_AFTER_SECONDS = 253402300799ll;
static constexpr Types::U32 TAG_TYPE_SHIFT = 28u;

struct Param
{
    Types::U32 tag;
    Types::U64 integer;
    const Types::U8* bytes;
    Types::U32 length;
    bool isBytes;
};

struct ParamList
{
    Param items[SpKeymaster::MAX_PARAMS];
    Types::U32 count;
};

struct EngineRequest
{
    Types::I64 command;
    bool hasInt0;
    Types::U64 int0;
    bool hasLong0;
    Types::U64 long0;
    const Types::U8* bin0;
    Types::U32 bin0Length;
    bool hasBin0;
    const Types::U8* bin1;
    Types::U32 bin1Length;
    bool hasBin1;
    const Types::U8* key;
    Types::U32 keyLength;
    const ParamList* params;
};

struct EngineReply
{
    Types::I64 error;
    bool hasLong0;
    Types::U64 long0;
    const Types::U8* bin0;
    Types::U32 bin0Length;
    const Types::U8* bin1;
    Types::U32 bin1Length;
    ParamList params;
};

struct OperationSlot
{
    bool active;
    Types::U64 handle;
    Types::U32 algorithm;
    Types::U32 purpose;
    Types::U32 componentBytes;
};

static Types::U8 gEngineRequest[ENGINE_REQUEST_BYTES];
static Types::U8 gEngineResponse[ENGINE_RESPONSE_BYTES];
static Types::U8 gDeviceKey[SpKeymaster::SECRET_BYTES];
static Types::U8 gPresharedSecret[SpKeymaster::SECRET_BYTES];
static bool gHavePreshared = false;
static bool gDeviceKeyReady = false;
static Types::U8 gDeviceIdsRecord[Scm::KM_MAX_DEVICE_IDS_BYTES];
static Types::U32 gDeviceIdsRecordLength = 0;
static OperationSlot gOperations[SpKeymaster::MAX_OPERATIONS];
static Types::U32 gRequests = 0;
static Types::I32 gLastError = 0;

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

static Types::U32 TagType(Types::U32 tag)
{
    return tag >> TAG_TYPE_SHIFT;
}

static bool Inside(Types::U32 offset, Types::U32 length, Types::U32 total)
{
    if (offset > total) return false;

    return length <= total - offset;
}

static void EnsureDeviceKey()
{
    if (gDeviceKeyReady) return;

    const Types::U8* label = reinterpret_cast<const Types::U8*>(SpKeymaster::DEVICE_KEY_LABEL);

    Crypto::Hash(Crypto::Digest::Sha256, label, std::strlen(SpKeymaster::DEVICE_KEY_LABEL), gDeviceKey);
    gDeviceKeyReady = true;
}

static bool AddInteger(ParamList& list, Types::U32 tag, Types::U64 value)
{
    if (list.count >= SpKeymaster::MAX_PARAMS) return false;

    Param& param = list.items[list.count++];

    param.tag = tag;
    param.integer = value;
    param.bytes = nullptr;
    param.length = 0;
    param.isBytes = false;

    return true;
}

static bool AddBytes(ParamList& list, Types::U32 tag, const Types::U8* bytes, Types::U32 length)
{
    if (list.count >= SpKeymaster::MAX_PARAMS) return false;

    Param& param = list.items[list.count++];

    param.tag = tag;
    param.integer = 0;
    param.bytes = bytes;
    param.length = length;
    param.isBytes = true;

    return true;
}

static const Param* FindParam(const ParamList& list, Types::U32 tag)
{
    for (Types::U32 index = 0; index < list.count; ++index)
    {
        if (list.items[index].tag == tag) return &list.items[index];
    }

    return nullptr;
}

static bool ParseLegacyParams(const Types::U8* request, Types::U32 requestLength, Types::U32 offset, Types::U32 count, ParamList& list)
{
    list.count = 0;

    if (count == 0) return true;
    if (offset == 0 || count > SpKeymaster::MAX_PARAMS) return false;
    if (!Inside(offset, count * SpKeymaster::PARAM_ENTRY_BYTES, requestLength)) return false;

    const Types::U8* base = request + offset;
    const Types::U32 available = requestLength - offset;

    for (Types::U32 index = 0; index < count; ++index)
    {
        const Types::U8* entry = base + index * SpKeymaster::PARAM_ENTRY_BYTES;
        const Types::U32 tag = Load32(entry);
        const Types::U32 type = TagType(tag);

        if (tag == SpKeymaster::TAG_AUTH_TOKEN) continue;

        if (type >= 1u && type <= 4u)
        {
            if (!AddInteger(list, tag, Load32(entry + 4))) return false;
            continue;
        }

        if (type == 5u || type == 6u || type == 10u)
        {
            if (!AddInteger(list, tag, Load64(entry + 4))) return false;
            continue;
        }

        if (type == 7u)
        {
            if (!AddInteger(list, tag, 1u)) return false;
            continue;
        }

        if (type == 8u || type == 9u)
        {
            const Types::U32 dataOffset = Load32(entry + 4);
            const Types::U32 dataLength = Load32(entry + 8);

            if (!Inside(dataOffset, dataLength, available)) return false;
            if (!AddBytes(list, tag, base + dataOffset, dataLength)) return false;
        }
    }

    return true;
}

static bool WriteParams(Der::Writer& writer, const ParamList& list)
{
    Der::BeginContext(writer, INDATA_TAG_PARAMS);
    Der::Begin(writer, Der::SET);

    for (Types::U32 index = 0; index < list.count; ++index)
    {
        const Param& param = list.items[index];

        Der::Begin(writer, Der::SEQUENCE);
        Der::Integer(writer, static_cast<Types::I64>(static_cast<Types::U64>(param.tag)));

        if (param.isBytes)
        {
            Der::BeginContext(writer, PARAM_TAG_BYTES);
            Der::OctetString(writer, param.bytes, param.length);
            Der::End(writer);
        }
        else
        {
            Der::BeginContext(writer, PARAM_TAG_INTEGER);
            Der::Integer(writer, static_cast<Types::I64>(param.integer));
            Der::End(writer);
        }

        Der::End(writer);
    }

    Der::End(writer);
    Der::End(writer);

    return !writer.failed;
}

static Types::U32 EncodeRequest(const EngineRequest& request)
{
    Der::Writer writer;

    Der::Init(writer, gEngineRequest, sizeof(gEngineRequest));
    Der::Begin(writer, Der::SEQUENCE);
    Der::Integer(writer, Scm::KEYMINT_INDATA_VERSION);
    Der::Integer(writer, Scm::KEYMINT_INDATA_KEYMASTER_VERSION);
    Der::Integer(writer, request.command);
    Der::Integer(writer, 0);

    if (request.hasInt0)
    {
        Der::BeginContext(writer, INDATA_TAG_INT0);
        Der::Integer(writer, static_cast<Types::I64>(request.int0));
        Der::End(writer);
    }

    if (request.hasLong0)
    {
        Der::BeginContext(writer, INDATA_TAG_LONG0);
        Der::Integer(writer, static_cast<Types::I64>(request.long0));
        Der::End(writer);
    }

    if (request.hasBin0)
    {
        Der::BeginContext(writer, INDATA_TAG_BIN0);
        Der::OctetString(writer, request.bin0, request.bin0Length);
        Der::End(writer);
    }

    if (request.hasBin1)
    {
        Der::BeginContext(writer, INDATA_TAG_BIN1);
        Der::OctetString(writer, request.bin1, request.bin1Length);
        Der::End(writer);
    }

    if (request.key)
    {
        Der::BeginContext(writer, INDATA_TAG_KEY);
        Der::OctetString(writer, request.key, request.keyLength);
        Der::End(writer);
    }

    if (request.params && !WriteParams(writer, *request.params)) return 0;

    Der::End(writer);

    if (!Der::Ok(writer)) return 0;

    return writer.length;
}

static bool ReadContextInteger(const Der::Element& element, Types::U64& value)
{
    Der::Cursor inner;
    Der::Element child;
    Types::I64 decoded = 0;

    if (!Der::Enter(element, inner)) return false;
    if (!Der::Next(inner, child)) return false;
    if (!Der::IsUniversal(child, Der::INTEGER)) return false;
    if (!Der::ReadInteger(child, decoded)) return false;

    value = static_cast<Types::U64>(decoded);

    return true;
}

static bool ReadContextOctets(const Der::Element& element, const Types::U8*& data, Types::U32& length)
{
    Der::Cursor inner;
    Der::Element child;

    if (!Der::Enter(element, inner)) return false;
    if (!Der::Next(inner, child)) return false;
    if (!Der::IsUniversal(child, Der::OCTET_STRING)) return false;

    data = child.content;
    length = child.length;

    return true;
}

static bool ParseReplyParams(const Der::Element& element, ParamList& list)
{
    Der::Cursor outer;
    Der::Element set;
    Der::Cursor entries;
    Der::Element entry;

    list.count = 0;

    if (!Der::Enter(element, outer)) return false;
    if (!Der::Next(outer, set)) return false;
    if (!Der::Enter(set, entries)) return false;

    while (Der::Next(entries, entry))
    {
        Der::Cursor fields;
        Der::Element field;
        Types::I64 tag = 0;

        if (!Der::Enter(entry, fields)) return false;
        if (!Der::Next(fields, field) || !Der::ReadInteger(field, tag)) return false;

        const Types::U32 tagValue = static_cast<Types::U32>(static_cast<Types::U64>(tag));
        bool added = false;

        while (Der::Next(fields, field))
        {
            if (Der::IsContext(field, PARAM_TAG_INTEGER))
            {
                Types::U64 value = 0;

                if (!ReadContextInteger(field, value)) return false;
                if (!AddInteger(list, tagValue, value)) return false;

                added = true;
            }
            else if (Der::IsContext(field, PARAM_TAG_BYTES))
            {
                const Types::U8* data = nullptr;
                Types::U32 length = 0;

                if (!ReadContextOctets(field, data, length)) return false;
                if (!AddBytes(list, tagValue, data, length)) return false;

                added = true;
            }
        }

        if (!added && !AddInteger(list, tagValue, 0)) return false;
    }

    return true;
}

static bool CallEngine(const EngineRequest& request, EngineReply& reply)
{
    std::memset(&reply, 0, sizeof(reply));
    reply.error = SpKeymaster::ERROR_UNKNOWN;

    const Types::U32 encoded = EncodeRequest(request);

    if (encoded == 0)
    {
        LOG_WARN(Log::Category::Device, "spu: sp_keymaster could not encode engine command %lld", static_cast<long long>(request.command));

        return false;
    }

    Types::U32 responseLength = 0;

    EnsureDeviceKey();
    Scm::StrongBoxEnter(gDeviceKey);

    const bool served = Scm::KeyMintServeRequest(gEngineRequest, encoded, gEngineResponse, sizeof(gEngineResponse), responseLength);

    Scm::StrongBoxLeave();

    if (!served)
    {
        LOG_WARN(Log::Category::Device, "spu: sp_keymaster engine refused a %u byte command %lld request", encoded,
                 static_cast<long long>(request.command));

        return false;
    }

    Der::Cursor top;
    Der::Element sequence;
    Der::Cursor fields;
    Der::Element field;
    Types::I64 header[4] = {};

    Der::Open(top, gEngineResponse, responseLength);

    if (!Der::Next(top, sequence) || !Der::Enter(sequence, fields))
    {
        LOG_WARN(Log::Category::Device, "spu: sp_keymaster engine reply of %u bytes starting %02x %02x %02x %02x is not a sequence",
                 responseLength, gEngineResponse[0], gEngineResponse[1], gEngineResponse[2], gEngineResponse[3]);

        return false;
    }

    for (Types::U32 index = 0; index < 4; ++index)
    {
        if (!Der::Next(fields, field) || !Der::ReadInteger(field, header[index]))
        {
            LOG_WARN(Log::Category::Device, "spu: sp_keymaster engine reply header field %u is malformed", index);

            return false;
        }
    }

    reply.error = header[3];

    LOG_DEBUG(Log::Category::Device, "spu: sp_keymaster engine command %lld returned %lld", static_cast<long long>(request.command),
              static_cast<long long>(reply.error));

    while (Der::Next(fields, field))
    {
        if (Der::IsContext(field, OUTDATA_TAG_LONG0))
        {
            reply.hasLong0 = ReadContextInteger(field, reply.long0);
        }
        else if (Der::IsContext(field, OUTDATA_TAG_BIN0))
        {
            ReadContextOctets(field, reply.bin0, reply.bin0Length);
        }
        else if (Der::IsContext(field, OUTDATA_TAG_BIN1))
        {
            ReadContextOctets(field, reply.bin1, reply.bin1Length);
        }
        else if (Der::IsContext(field, OUTDATA_TAG_PARAMS))
        {
            if (!ParseReplyParams(field, reply.params)) return false;
        }
        else if (Der::IsContext(field, OUTDATA_TAG_INT0))
        {
            Types::U64 ignored = 0;

            ReadContextInteger(field, ignored);
        }
    }

    return true;
}

static void EngineDefaults(EngineRequest& request, Types::I64 command)
{
    std::memset(&request, 0, sizeof(request));
    request.command = command;
}

static void PutU32Slot(Types::U8* blob, Types::U32 flagOffset, Types::U32 value, Types::U32& count)
{
    blob[flagOffset] = 1;
    Store32(blob + flagOffset + 1, value);
    ++count;
}

static void PutU64Slot(Types::U8* blob, Types::U32 flagOffset, Types::U64 value, Types::U32& count)
{
    blob[flagOffset] = 1;
    Store64(blob + flagOffset + 1, value);
    ++count;
}

static void PutBool(Types::U8* blob, Types::U32 offset, Types::U32& count)
{
    blob[offset] = 1;
    ++count;
}

static void PutRepeated(Types::U8* blob, Types::U32 arrayOffset, Types::U32 countOffset, Types::U32 limit, Types::U32 elementBytes,
                        Types::U64 value, Types::U32& count)
{
    const Types::U32 used = Load32(blob + countOffset);

    if (used >= limit) return;

    if (elementBytes == 8u)
    {
        Store64(blob + arrayOffset + used * 8u, value);
    }
    else
    {
        Store32(blob + arrayOffset + used * 4u, static_cast<Types::U32>(value));
    }

    Store32(blob + countOffset, used + 1u);
    ++count;
}

static void FillCharacteristics(Types::U8* blob, const ParamList& characteristics)
{
    Types::U32 hardware = 0;
    Types::U32 software = 0;

    for (Types::U32 index = 0; index < characteristics.count; ++index)
    {
        const Param& param = characteristics.items[index];

        switch (param.tag)
        {
            case Scm::KM_TAG_PURPOSE:
                PutRepeated(blob, SpKeymaster::BLOB_PURPOSES, SpKeymaster::BLOB_PURPOSE_COUNT, SpKeymaster::MAX_PURPOSES, 4, param.integer,
                            hardware);
                break;
            case Scm::KM_TAG_BLOCK_MODE:
                PutRepeated(blob, SpKeymaster::BLOB_BLOCK_MODES, SpKeymaster::BLOB_BLOCK_MODE_COUNT, SpKeymaster::MAX_BLOCK_MODES, 4,
                            param.integer, hardware);
                break;
            case Scm::KM_TAG_DIGEST:
                PutRepeated(blob, SpKeymaster::BLOB_DIGESTS, SpKeymaster::BLOB_DIGEST_COUNT, SpKeymaster::MAX_DIGESTS, 4, param.integer,
                            hardware);
                break;
            case Scm::KM_TAG_PADDING:
                PutRepeated(blob, SpKeymaster::BLOB_PADDINGS, SpKeymaster::BLOB_PADDING_COUNT, SpKeymaster::MAX_PADDINGS, 4, param.integer,
                            hardware);
                break;
            case SpKeymaster::TAG_USER_SECURE_ID:
                PutRepeated(blob, SpKeymaster::BLOB_SECURE_IDS, SpKeymaster::BLOB_SECURE_ID_COUNT, SpKeymaster::MAX_SECURE_IDS, 8,
                            param.integer, hardware);
                break;
            case Scm::KM_TAG_ALGORITHM: PutU32Slot(blob, SpKeymaster::BLOB_ALGORITHM, static_cast<Types::U32>(param.integer), hardware); break;
            case Scm::KM_TAG_KEY_SIZE: PutU32Slot(blob, SpKeymaster::BLOB_KEY_SIZE, static_cast<Types::U32>(param.integer), hardware); break;
            case Scm::KM_TAG_CALLER_NONCE: PutBool(blob, SpKeymaster::BLOB_CALLER_NONCE, hardware); break;
            case Scm::KM_TAG_MIN_MAC_LENGTH:
                PutU32Slot(blob, SpKeymaster::BLOB_MIN_MAC_LENGTH, static_cast<Types::U32>(param.integer), hardware);
                break;
            case Scm::KM_TAG_EC_CURVE: PutU32Slot(blob, SpKeymaster::BLOB_EC_CURVE, static_cast<Types::U32>(param.integer), hardware); break;
            case Scm::KM_TAG_RSA_PUBLIC_EXPONENT: PutU64Slot(blob, SpKeymaster::BLOB_RSA_EXPONENT, param.integer, hardware); break;
            case SpKeymaster::TAG_INCLUDE_UNIQUE_ID: PutBool(blob, SpKeymaster::BLOB_INCLUDE_UNIQUE_ID, hardware); break;
            case SpKeymaster::TAG_MIN_SECONDS_BETWEEN_OPS:
                PutU32Slot(blob, SpKeymaster::BLOB_MIN_SECONDS_BETWEEN_OPS, static_cast<Types::U32>(param.integer), hardware);
                break;
            case SpKeymaster::TAG_MAX_USES_PER_BOOT:
                PutU32Slot(blob, SpKeymaster::BLOB_MAX_USES_PER_BOOT, static_cast<Types::U32>(param.integer), hardware);
                break;
            case Scm::KM_TAG_NO_AUTH_REQUIRED: PutBool(blob, SpKeymaster::BLOB_NO_AUTH_REQUIRED, hardware); break;
            case SpKeymaster::TAG_USER_AUTH_TYPE:
                PutU32Slot(blob, SpKeymaster::BLOB_USER_AUTH_TYPE, static_cast<Types::U32>(param.integer), hardware);
                break;
            case SpKeymaster::TAG_AUTH_TIMEOUT:
                PutU32Slot(blob, SpKeymaster::BLOB_AUTH_TIMEOUT, static_cast<Types::U32>(param.integer), hardware);
                break;
            case Scm::KM_TAG_ORIGIN: PutU32Slot(blob, SpKeymaster::BLOB_ORIGIN, static_cast<Types::U32>(param.integer), hardware); break;
            case SpKeymaster::TAG_ROLLBACK_RESISTANCE: PutBool(blob, SpKeymaster::BLOB_ROLLBACK_RESISTANCE, hardware); break;
            case Scm::KM_TAG_OS_VERSION: PutU32Slot(blob, SpKeymaster::BLOB_OS_VERSION, static_cast<Types::U32>(param.integer), hardware); break;
            case Scm::KM_TAG_OS_PATCHLEVEL:
                PutU32Slot(blob, SpKeymaster::BLOB_OS_PATCHLEVEL, static_cast<Types::U32>(param.integer), hardware);
                break;
            case Scm::KM_TAG_VENDOR_PATCHLEVEL:
                Store32(blob + SpKeymaster::BLOB_VENDOR_PATCHLEVEL, static_cast<Types::U32>(param.integer));
                blob[SpKeymaster::BLOB_VENDOR_PATCHLEVEL_FLAG] = 1;
                ++hardware;
                break;
            case Scm::KM_TAG_BOOT_PATCHLEVEL:
                Store32(blob + SpKeymaster::BLOB_BOOT_PATCHLEVEL, static_cast<Types::U32>(param.integer));
                blob[SpKeymaster::BLOB_BOOT_PATCHLEVEL_FLAG] = 1;
                ++hardware;
                break;
            case SpKeymaster::TAG_TRUSTED_USER_PRESENCE_REQUIRED: PutBool(blob, SpKeymaster::BLOB_TRUSTED_USER_PRESENCE, hardware); break;
            case SpKeymaster::TAG_TRUSTED_CONFIRMATION_REQUIRED: PutBool(blob, SpKeymaster::BLOB_TRUSTED_CONFIRMATION, hardware); break;
            case SpKeymaster::TAG_ACTIVE_DATETIME: PutU64Slot(blob, SpKeymaster::BLOB_ACTIVE_DATETIME, param.integer, software); break;
            case SpKeymaster::TAG_ORIGINATION_EXPIRE_DATETIME:
                PutU64Slot(blob, SpKeymaster::BLOB_ORIGINATION_EXPIRE, param.integer, software);
                break;
            case SpKeymaster::TAG_USAGE_EXPIRE_DATETIME: PutU64Slot(blob, SpKeymaster::BLOB_USAGE_EXPIRE, param.integer, software); break;
            case SpKeymaster::TAG_USER_ID: PutU32Slot(blob, SpKeymaster::BLOB_USER_ID, static_cast<Types::U32>(param.integer), software); break;
            case SpKeymaster::TAG_ALLOW_WHILE_ON_BODY: PutBool(blob, SpKeymaster::BLOB_ALLOW_WHILE_ON_BODY, software); break;
            case SpKeymaster::TAG_UNLOCKED_DEVICE_REQUIRED: PutBool(blob, SpKeymaster::BLOB_UNLOCKED_DEVICE_REQUIRED, software); break;
            case Scm::KM_TAG_CREATION_DATETIME: PutU64Slot(blob, SpKeymaster::BLOB_CREATION_DATETIME, param.integer, software); break;
            default: break;
        }
    }

    Store32(blob + SpKeymaster::BLOB_HARDWARE_TYPE, SpKeymaster::HARDWARE_TYPE_STRONGBOX);
    ++hardware;

    Store32(blob + SpKeymaster::BLOB_TEE_COUNT, hardware);
    Store32(blob + SpKeymaster::BLOB_SW_COUNT, software);
}

static void BlobMac(const Types::U8* blob, Types::U32 length, Types::U8* mac)
{
    EnsureDeviceKey();
    Crypto::Hmac(Crypto::Digest::Sha256, gDeviceKey, sizeof(gDeviceKey), blob, length, mac);
}

static bool PackBlob(const Types::U8* inner, Types::U32 innerLength, const ParamList& characteristics, Types::U8* output,
                     Types::U32 capacity, Types::U32& length)
{
    if (innerLength == 0 || innerLength > SpKeymaster::MAX_INNER_BLOB_BYTES) return false;

    const Types::U32 total = SpKeymaster::BLOB_INNER + innerLength + SpKeymaster::BLOB_MAC_BYTES;

    if (total > capacity) return false;

    std::memset(output, 0, SpKeymaster::BLOB_INNER);
    Store64(output, SpKeymaster::BLOB_MAGIC);
    Store64(output + 8, SpKeymaster::BLOB_VERSION);
    FillCharacteristics(output, characteristics);
    Store32(output + SpKeymaster::BLOB_INNER_LENGTH, innerLength);
    std::memcpy(output + SpKeymaster::BLOB_INNER, inner, innerLength);
    BlobMac(output, SpKeymaster::BLOB_INNER + innerLength, output + SpKeymaster::BLOB_INNER + innerLength);

    length = total;

    return true;
}

static bool UnpackBlob(const Types::U8* blob, Types::U32 length, const Types::U8*& inner, Types::U32& innerLength)
{
    Types::U8 mac[SpKeymaster::BLOB_MAC_BYTES];

    if (length < SpKeymaster::BLOB_INNER + SpKeymaster::BLOB_MAC_BYTES) return false;
    if (Load64(blob) != SpKeymaster::BLOB_MAGIC) return false;

    innerLength = Load32(blob + SpKeymaster::BLOB_INNER_LENGTH);

    if (innerLength == 0 || innerLength > SpKeymaster::MAX_INNER_BLOB_BYTES) return false;
    if (SpKeymaster::BLOB_INNER + innerLength + SpKeymaster::BLOB_MAC_BYTES != length) return false;

    BlobMac(blob, SpKeymaster::BLOB_INNER + innerLength, mac);

    if (!Crypto::ConstantTimeEqual(mac, blob + SpKeymaster::BLOB_INNER + innerLength, sizeof(mac))) return false;

    inner = blob + SpKeymaster::BLOB_INNER;

    return true;
}

static Types::U32 BlobAlgorithm(const Types::U8* blob)
{
    if (blob[SpKeymaster::BLOB_ALGORITHM] == 0) return 0;

    return Load32(blob + SpKeymaster::BLOB_ALGORITHM + 1);
}

static Types::U32 EcComponentBytes(const Types::U8* blob)
{
    const Types::U32 curve = blob[SpKeymaster::BLOB_EC_CURVE] != 0 ? Load32(blob + SpKeymaster::BLOB_EC_CURVE + 1) : 1u;

    if (curve == 0u) return 28u;
    if (curve == 2u) return 48u;
    if (curve == 3u) return 66u;

    return 32u;
}

static OperationSlot* FindOperation(Types::U64 handle)
{
    for (Types::U32 index = 0; index < SpKeymaster::MAX_OPERATIONS; ++index)
    {
        if (gOperations[index].active && gOperations[index].handle == handle) return &gOperations[index];
    }

    return nullptr;
}

static OperationSlot* AllocateSlot()
{
    for (Types::U32 index = 0; index < SpKeymaster::MAX_OPERATIONS; ++index)
    {
        if (!gOperations[index].active) return &gOperations[index];
    }

    return nullptr;
}

static void AbortEngineOperation(Types::U64 handle)
{
    EngineRequest engine;
    EngineReply reply;

    EngineDefaults(engine, Scm::KEYMINT_CMD_ABORT);
    engine.hasLong0 = true;
    engine.long0 = handle;
    CallEngine(engine, reply);
}

static Types::U32 Respond(Types::U8* response, Types::U32 capacity, Types::I32 status, Types::U32 length)
{
    if (capacity < 4) return 0;

    Store32(response, static_cast<Types::U32>(status));
    gLastError = status;

    const Types::U32 written = length < 4 ? 4 : length;

    return written > capacity ? capacity : written;
}

static Types::U32 BlobResponse(Types::U8* response, Types::U32 capacity, const EngineReply& reply, Types::U32 offsetField)
{
    static Types::U8 blob[SpKeymaster::MAX_BLOB_BYTES];
    Types::U32 blobLength = 0;
    const Types::U32 dataOffset = offsetField + 8u;

    if (!PackBlob(reply.bin1, reply.bin1Length, reply.params, blob, sizeof(blob), blobLength))
    {
        LOG_WARN(Log::Category::Device, "spu: sp_keymaster could not wrap a %u byte engine key blob", reply.bin1Length);

        return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, 16);
    }

    if (!Inside(dataOffset, blobLength, capacity)) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, 16);

    std::memset(response, 0, dataOffset);
    Store32(response + offsetField, dataOffset);
    Store32(response + offsetField + 4, blobLength);
    std::memcpy(response + dataOffset, blob, blobLength);

    return Respond(response, capacity, SpKeymaster::ERROR_OK, dataOffset + blobLength);
}

static Types::U32 GenerateKey(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    static ParamList params;
    EngineRequest engine;
    EngineReply reply;

    if (length < 12) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, 16);
    if (!ParseLegacyParams(request, length, Load32(request + 4), Load32(request + 8), params))
    {
        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, 16);
    }

    EngineDefaults(engine, Scm::KEYMINT_CMD_GEN_KEY);
    engine.params = &params;

    if (!CallEngine(engine, reply)) return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, 16);
    if (reply.error != 0) return Respond(response, capacity, static_cast<Types::I32>(reply.error), 16);

    return BlobResponse(response, capacity, reply, 8);
}

static Types::U32 ImportKey(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    static ParamList params;
    EngineRequest engine;
    EngineReply reply;

    if (length < 0x18) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, 16);
    if (!ParseLegacyParams(request, length, Load32(request + 8), Load32(request + 0xC), params))
    {
        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, 16);
    }

    const Types::U32 keyOffset = Load32(request + 0x10);
    const Types::U32 keyLength = Load32(request + 0x14);

    if (!Inside(keyOffset, keyLength, length)) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, 16);

    EngineDefaults(engine, Scm::KEYMINT_CMD_IMPORT_KEY);
    engine.hasInt0 = true;
    engine.int0 = Load32(request + 4);
    engine.hasBin0 = true;
    engine.bin0 = request + keyOffset;
    engine.bin0Length = keyLength;
    engine.params = &params;

    if (!CallEngine(engine, reply)) return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, 16);
    if (reply.error != 0) return Respond(response, capacity, static_cast<Types::I32>(reply.error), 16);

    return BlobResponse(response, capacity, reply, 8);
}

static bool RequestBlob(const Types::U8* request, Types::U32 length, Types::U32 offsetField, const Types::U8*& blob, Types::U32& blobLength,
                        const Types::U8*& inner, Types::U32& innerLength)
{
    if (!Inside(offsetField, 8, length)) return false;

    const Types::U32 offset = Load32(request + offsetField);

    blobLength = Load32(request + offsetField + 4);

    if (!Inside(offset, blobLength, length)) return false;

    blob = request + offset;

    return UnpackBlob(blob, blobLength, inner, innerLength);
}

static Types::U32 GetCharacteristics(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    const Types::U8* blob = nullptr;
    const Types::U8* inner = nullptr;
    Types::U32 blobLength = 0;
    Types::U32 innerLength = 0;
    EngineRequest engine;
    EngineReply reply;

    if (!RequestBlob(request, length, 4, blob, blobLength, inner, innerLength))
    {
        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_KEY_BLOB, 16);
    }

    EngineDefaults(engine, Scm::KEYMINT_CMD_GET_KEY_CHARACTERISTICS);
    engine.key = inner;
    engine.keyLength = innerLength;

    if (!CallEngine(engine, reply)) return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, 16);

    std::memset(response, 0, 16);

    return Respond(response, capacity, static_cast<Types::I32>(reply.error), 16);
}

static Types::U32 ExportKey(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    const Types::U8* blob = nullptr;
    const Types::U8* inner = nullptr;
    Types::U32 blobLength = 0;
    Types::U32 innerLength = 0;
    EngineRequest engine;
    EngineReply reply;
    const Types::U32 dataOffset = 0x14;

    std::memset(response, 0, capacity < dataOffset ? capacity : dataOffset);

    if (capacity < dataOffset) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, capacity);
    if (length < 0x20) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, dataOffset);
    if (!RequestBlob(request, length, 4, blob, blobLength, inner, innerLength))
    {
        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_KEY_BLOB, dataOffset);
    }

    EngineDefaults(engine, Scm::KEYMINT_CMD_EXPORT_KEY);
    engine.hasInt0 = true;
    engine.int0 = Load32(request + 0xC);
    engine.key = inner;
    engine.keyLength = innerLength;

    if (!CallEngine(engine, reply)) return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, dataOffset);

    std::memset(response, 0, dataOffset);

    if (reply.error != 0) return Respond(response, capacity, static_cast<Types::I32>(reply.error), dataOffset);
    if (!Inside(dataOffset, reply.bin0Length, capacity)) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, dataOffset);

    Store32(response + 0xC, dataOffset);
    Store32(response + 0x10, reply.bin0Length);
    std::memcpy(response + dataOffset, reply.bin0, reply.bin0Length);

    return Respond(response, capacity, SpKeymaster::ERROR_OK, dataOffset + reply.bin0Length);
}

static Types::U32 Begin(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    static ParamList params;
    const Types::U8* blob = nullptr;
    const Types::U8* inner = nullptr;
    Types::U32 blobLength = 0;
    Types::U32 innerLength = 0;
    EngineRequest engine;
    EngineReply reply;
    const Types::U32 responseBytes = 0x28;

    std::memset(response, 0, capacity < responseBytes ? capacity : responseBytes);

    if (capacity < responseBytes) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, capacity);
    if (length < 0x18) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, responseBytes);
    if (!RequestBlob(request, length, 8, blob, blobLength, inner, innerLength))
    {
        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_KEY_BLOB, responseBytes);
    }

    if (!ParseLegacyParams(request, length, Load32(request + 0x10), Load32(request + 0x14), params))
    {
        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, responseBytes);
    }

    OperationSlot* slot = AllocateSlot();

    if (!slot) return Respond(response, capacity, Scm::KEYMINT_ERROR_TOO_MANY_OPERATIONS, responseBytes);

    EngineDefaults(engine, Scm::KEYMINT_CMD_BEGIN);
    engine.hasInt0 = true;
    engine.int0 = Load32(request + 4);
    engine.key = inner;
    engine.keyLength = innerLength;
    engine.params = &params;

    if (!CallEngine(engine, reply)) return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, responseBytes);
    if (reply.error != 0) return Respond(response, capacity, static_cast<Types::I32>(reply.error), responseBytes);

    const Types::U32 algorithm = BlobAlgorithm(blob);

    slot->active = true;
    slot->handle = reply.long0;
    slot->algorithm = algorithm;
    slot->purpose = static_cast<Types::U32>(engine.int0);
    slot->componentBytes = EcComponentBytes(blob);

    Store64(response + 8, reply.long0);
    Store32(response + 0x10, algorithm);

    const Param* nonce = FindParam(reply.params, Scm::KM_TAG_NONCE);

    if (nonce && nonce->isBytes && nonce->length <= 16)
    {
        std::memcpy(response + 0x14, nonce->bytes, nonce->length);
        Store32(response + 0x24, nonce->length);
    }

    return Respond(response, capacity, SpKeymaster::ERROR_OK, responseBytes);
}

static bool InputSlice(const Types::U8* request, Types::U32 length, Types::U32 offsetField, const Types::U8*& data, Types::U32& dataLength)
{
    const Types::U32 offset = Load32(request + offsetField);

    dataLength = Load32(request + offsetField + 4);
    data = nullptr;

    if (dataLength == 0) return true;
    if (dataLength > SpKeymaster::MAX_INPUT_BYTES) return false;
    if (!Inside(offset, dataLength, length)) return false;

    data = request + offset;

    return true;
}

static Types::U32 Update(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    static ParamList params;
    const Types::U8* input = nullptr;
    Types::U32 inputLength = 0;
    EngineRequest engine;
    EngineReply reply;
    const Types::U32 dataOffset = 0x14;

    std::memset(response, 0, capacity < dataOffset ? capacity : dataOffset);

    if (capacity < dataOffset) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, capacity);
    if (length < 0x1C) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, dataOffset);

    const Types::U64 handle = Load64(request + 4);
    OperationSlot* slot = FindOperation(handle);

    if (!slot) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_OPERATION_HANDLE, dataOffset);
    if (!ParseLegacyParams(request, length, Load32(request + 0xC), Load32(request + 0x10), params) ||
        !InputSlice(request, length, 0x14, input, inputLength))
    {
        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, dataOffset);
    }

    EngineDefaults(engine, Scm::KEYMINT_CMD_UPDATE);
    engine.hasLong0 = true;
    engine.long0 = handle;
    engine.hasBin0 = inputLength != 0;
    engine.bin0 = input;
    engine.bin0Length = inputLength;
    engine.params = &params;

    if (!CallEngine(engine, reply)) return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, dataOffset);

    if (reply.error != 0)
    {
        const Types::I32 error = static_cast<Types::I32>(reply.error);

        slot->active = false;
        AbortEngineOperation(handle);

        return Respond(response, capacity, error, dataOffset);
    }

    if (!Inside(dataOffset, reply.bin0Length, capacity)) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, dataOffset);

    Store32(response + 8, reply.bin0Length != 0 ? dataOffset : 0);
    Store32(response + 0xC, reply.bin0Length);
    Store32(response + 0x10, inputLength);

    if (reply.bin0Length != 0) std::memcpy(response + dataOffset, reply.bin0, reply.bin0Length);

    return Respond(response, capacity, SpKeymaster::ERROR_OK, dataOffset + reply.bin0Length);
}

static Types::U32 MinimalComponent(const Types::U8* data, Types::U32 length, const Types::U8*& start)
{
    Types::U32 skip = 0;

    while (skip + 1 < length && data[skip] == 0) ++skip;

    start = data + skip;

    return length - skip;
}

static bool InternalToDer(const Types::U8* signature, Types::U32 length, Types::U8* der, Types::U32 capacity, Types::U32& derLength)
{
    if (length < EC_INTERNAL_HEADER_BYTES) return false;

    const Types::U32 rOffset = Load32(signature);
    const Types::U32 rLength = Load32(signature + 4);
    const Types::U32 sOffset = Load32(signature + 8);
    const Types::U32 sLength = Load32(signature + 12);

    if (!Inside(rOffset, rLength, length) || !Inside(sOffset, sLength, length)) return false;

    const Types::U8* r = nullptr;
    const Types::U8* s = nullptr;
    const Types::U32 rUsed = MinimalComponent(signature + rOffset, rLength, r);
    const Types::U32 sUsed = MinimalComponent(signature + sOffset, sLength, s);
    Der::Writer writer;

    Der::Init(writer, der, capacity);
    Der::Begin(writer, Der::SEQUENCE);
    Der::UnsignedInteger(writer, r, rUsed);
    Der::UnsignedInteger(writer, s, sUsed);
    Der::End(writer);

    if (!Der::Ok(writer)) return false;

    derLength = writer.length;

    return true;
}

static bool DerToRaw(const Types::U8* der, Types::U32 length, Types::U32 componentBytes, Types::U8* raw)
{
    Der::Cursor top;
    Der::Element sequence;
    Der::Cursor fields;
    Der::Element field;

    Der::Open(top, der, length);

    if (!Der::Next(top, sequence) || !Der::Enter(sequence, fields)) return false;

    std::memset(raw, 0, componentBytes * 2u);

    for (Types::U32 index = 0; index < 2; ++index)
    {
        const Types::U8* bytes = nullptr;
        Types::U32 used = 0;

        if (!Der::Next(fields, field) || !Der::ReadUnsigned(field, bytes, used)) return false;

        while (used > componentBytes && *bytes == 0)
        {
            ++bytes;
            --used;
        }

        if (used > componentBytes) return false;

        std::memcpy(raw + index * componentBytes + (componentBytes - used), bytes, used);
    }

    return true;
}

static Types::U32 Finish(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    static ParamList params;
    static Types::U8 converted[2u * MAX_EC_COMPONENT_BYTES + 16u];
    const Types::U8* input = nullptr;
    const Types::U8* signature = nullptr;
    Types::U32 inputLength = 0;
    Types::U32 signatureLength = 0;
    EngineRequest engine;
    EngineReply reply;
    const Types::U32 dataOffset = 0x10;

    std::memset(response, 0, capacity < dataOffset ? capacity : dataOffset);

    if (length < 0x24) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, dataOffset);

    const Types::U64 handle = Load64(request + 4);
    OperationSlot* slot = FindOperation(handle);

    if (!slot) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_OPERATION_HANDLE, dataOffset);

    if (!ParseLegacyParams(request, length, Load32(request + 0xC), Load32(request + 0x10), params) ||
        !InputSlice(request, length, 0x14, input, inputLength))
    {
        slot->active = false;
        AbortEngineOperation(handle);

        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, dataOffset);
    }

    signatureLength = Load32(request + 0x20);

    if (signatureLength != 0)
    {
        const Types::U32 signatureOffset = Load32(request + 0x1C);

        if (!Inside(signatureOffset, signatureLength, length))
        {
            slot->active = false;
            AbortEngineOperation(handle);

            return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, dataOffset);
        }

        signature = request + signatureOffset;
    }

    const bool ecVerify = slot->algorithm == Scm::KM_ALGORITHM_EC && slot->purpose == Scm::KM_PURPOSE_VERIFY;
    const bool ecSign = slot->algorithm == Scm::KM_ALGORITHM_EC && slot->purpose == Scm::KM_PURPOSE_SIGN;
    Types::U32 convertedLength = 0;

    if (ecVerify && signature)
    {
        if (!InternalToDer(signature, signatureLength, converted, sizeof(converted), convertedLength))
        {
            slot->active = false;
            AbortEngineOperation(handle);

            return Respond(response, capacity, SpKeymaster::ERROR_VERIFICATION_FAILED, dataOffset);
        }

        signature = converted;
        signatureLength = convertedLength;
    }

    EngineDefaults(engine, Scm::KEYMINT_CMD_FINISH);
    engine.hasLong0 = true;
    engine.long0 = handle;
    engine.hasBin0 = inputLength != 0;
    engine.bin0 = input;
    engine.bin0Length = inputLength;
    engine.hasBin1 = signature != nullptr;
    engine.bin1 = signature;
    engine.bin1Length = signatureLength;
    engine.params = &params;

    slot->active = false;

    if (!CallEngine(engine, reply))
    {
        AbortEngineOperation(handle);

        return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, dataOffset);
    }
    if (reply.error != 0) return Respond(response, capacity, static_cast<Types::I32>(reply.error), dataOffset);

    const Types::U8* output = reply.bin0;
    Types::U32 outputLength = reply.bin0Length;

    if (ecSign && outputLength != 0)
    {
        if (!DerToRaw(reply.bin0, reply.bin0Length, slot->componentBytes, converted))
        {
            return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, dataOffset);
        }

        output = converted;
        outputLength = 2u * slot->componentBytes;
    }

    if (!Inside(dataOffset, outputLength, capacity)) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, dataOffset);

    Store32(response + 8, outputLength != 0 ? dataOffset : 0);
    Store32(response + 0xC, outputLength);

    if (outputLength != 0) std::memcpy(response + dataOffset, output, outputLength);

    return Respond(response, capacity, SpKeymaster::ERROR_OK, dataOffset + outputLength);
}

static Types::U32 Abort(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    EngineRequest engine;
    EngineReply reply;

    if (length < 0xC) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, 8);

    const Types::U64 handle = Load64(request + 4);
    OperationSlot* slot = FindOperation(handle);

    if (!slot) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_OPERATION_HANDLE, 8);

    slot->active = false;

    EngineDefaults(engine, Scm::KEYMINT_CMD_ABORT);
    engine.hasLong0 = true;
    engine.long0 = handle;

    if (!CallEngine(engine, reply)) return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, 8);

    return Respond(response, capacity, static_cast<Types::I32>(reply.error), 8);
}

static Types::U32 UpgradeKey(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    const Types::U8* blob = nullptr;
    const Types::U8* inner = nullptr;
    Types::U32 blobLength = 0;
    Types::U32 innerLength = 0;
    const Types::U32 dataOffset = 0x10;

    if (!RequestBlob(request, length, 4, blob, blobLength, inner, innerLength))
    {
        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_KEY_BLOB, dataOffset);
    }
    if (!Inside(dataOffset, blobLength, capacity)) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, dataOffset);

    std::memset(response, 0, dataOffset);
    Store32(response + 8, dataOffset);
    Store32(response + 0xC, blobLength);
    std::memcpy(response + dataOffset, blob, blobLength);

    return Respond(response, capacity, SpKeymaster::ERROR_OK, dataOffset + blobLength);
}

static Types::I64 DaysFromCivil(Types::I64 year, Types::I64 month, Types::I64 day)
{
    year -= month <= 2 ? 1 : 0;

    const Types::I64 era = (year >= 0 ? year : year - 399) / 400;
    const Types::I64 yearOfEra = year - era * 400;
    const Types::I64 dayOfYear = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    const Types::I64 dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear;

    return era * 146097 + dayOfEra - 719468;
}

static Types::I64 TztmSeconds(const Types::U8* tztm)
{
    const Types::I64 second = Load32(tztm);
    const Types::I64 minute = Load32(tztm + 4);
    const Types::I64 hour = Load32(tztm + 8);
    const Types::I64 day = Load32(tztm + 12);
    const Types::I64 month = Load32(tztm + 16);
    const Types::I64 year = Load32(tztm + 20);

    if (month < 1 || month > 12 || day < 1) return -1;

    return DaysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;
}

static bool AddAttestationKeys(ParamList& params, Types::U32 algorithm, Types::U8* wrapped, Types::U32 capacity)
{
    const Keybox::Data& keybox = EfsOverlay::CurrentKeybox();
    const bool preferEc = algorithm == Scm::KM_ALGORITHM_EC;
    const Keybox::Key& key = preferEc && keybox.ec.present ? keybox.ec : (keybox.rsa.present ? keybox.rsa : keybox.ec);

    if (!key.present || key.certificateCount == 0) return false;

    const bool isEc = &key == &keybox.ec;
    const Types::U32 keyAlgorithm = isEc ? Scm::KM_ALGORITHM_EC : Scm::KM_ALGORITHM_RSA;
    Types::U32 wrappedLength = 0;

    EnsureDeviceKey();
    Scm::StrongBoxEnter(gDeviceKey);

    const bool ok = Scm::WrapAttestationKey(keyAlgorithm, key.privateKey, key.privateKeyLength, wrapped, capacity, wrappedLength);

    Scm::StrongBoxLeave();

    if (!ok) return false;

    const Types::U32 keyTag = isEc ? Scm::KM_TAG_SAMSUNG_GAK_EC : Scm::KM_TAG_SAMSUNG_GAK_RSA;
    const Types::U32 chainTag = isEc ? Scm::KM_TAG_SAMSUNG_GAK_EC_CERT : Scm::KM_TAG_SAMSUNG_GAK_RSA_CERT;

    if (!AddBytes(params, keyTag, wrapped, wrappedLength)) return false;

    for (Types::U32 index = 0; index < key.certificateCount && index < Scm::KM_SAMSUNG_CHAIN_CERTIFICATES; ++index)
    {
        if (!AddBytes(params, chainTag + index, key.certificates[index], key.certificateLengths[index])) return false;
    }

    return true;
}

static bool RequestsDeviceIds(const ParamList& params)
{
    for (Types::U32 index = 0; index < params.count; ++index)
    {
        const Types::U32 tag = params.items[index].tag;

        if (tag >= Scm::KM_TAG_ATTESTATION_ID_BRAND && tag <= Scm::KM_TAG_ATTESTATION_ID_MODEL) return true;
        if (tag == Scm::KM_TAG_ATTESTATION_ID_SECOND_IMEI) return true;
    }

    return false;
}

static bool AddDeviceIds(ParamList& params)
{
    if (gDeviceIdsRecordLength == 0)
    {
        DeviceIds::Values values = {};

        if (!EfsOverlay::CollectDeviceIds(values)) return false;

        EnsureDeviceKey();
        Scm::StrongBoxEnter(gDeviceKey);

        const bool sealed = Scm::BuildDeviceIds(values, gDeviceIdsRecord, sizeof(gDeviceIdsRecord), gDeviceIdsRecordLength);

        Scm::StrongBoxLeave();

        if (!sealed)
        {
            gDeviceIdsRecordLength = 0;
            return false;
        }
    }

    return AddBytes(params, Scm::KM_TAG_SAMSUNG_DEVICE_IDS, gDeviceIdsRecord, gDeviceIdsRecordLength);
}

static Types::U32 AttestKey(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    static ParamList params;
    static Types::U8 wrapped[Scm::KEYMINT_MAX_BLOB_BYTES];
    const Types::U8* blob = nullptr;
    const Types::U8* inner = nullptr;
    Types::U32 blobLength = 0;
    Types::U32 innerLength = 0;
    EngineRequest engine;
    EngineReply reply;
    const Types::U32 tableOffset = 0x18;

    std::memset(response, 0, capacity < tableOffset ? capacity : tableOffset);

    if (capacity < tableOffset) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, capacity);

    if (length < 0x5C) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, tableOffset);
    if (!RequestBlob(request, length, 4, blob, blobLength, inner, innerLength))
    {
        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_KEY_BLOB, tableOffset);
    }

    if (!ParseLegacyParams(request, length, Load32(request + 0xC), Load32(request + 0x10), params))
    {
        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, tableOffset);
    }

    const Types::I64 notBefore = TztmSeconds(request + 0x14);
    const Types::I64 notAfter = TztmSeconds(request + 0x38);

    if (!AddInteger(params, Scm::KM_TAG_CERTIFICATE_NOT_BEFORE, static_cast<Types::U64>(notBefore > 0 ? notBefore * 1000 : 0)) ||
        !AddInteger(params, Scm::KM_TAG_CERTIFICATE_NOT_AFTER,
                    static_cast<Types::U64>((notAfter > 0 ? notAfter : DEFAULT_NOT_AFTER_SECONDS) * 1000)))
    {
        return Respond(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, tableOffset);
    }

    if (!AddAttestationKeys(params, BlobAlgorithm(blob), wrapped, sizeof(wrapped)))
    {
        LOG_WARN(Log::Category::Device, "spu: sp_keymaster has no provisioned attestation key to attest with");

        return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, tableOffset);
    }

    if (RequestsDeviceIds(params) && !AddDeviceIds(params))
    {
        LOG_WARN(Log::Category::Device, "spu: sp_keymaster has no provisioned device ids to attest");

        return Respond(response, capacity, Scm::KEYMINT_ERROR_CANNOT_ATTEST_IDS, tableOffset);
    }

    EngineDefaults(engine, Scm::KEYMINT_CMD_ATTEST_EXISTING_KEY);
    engine.key = inner;
    engine.keyLength = innerLength;
    engine.params = &params;

    if (!CallEngine(engine, reply)) return Respond(response, capacity, SpKeymaster::ERROR_UNKNOWN, tableOffset);
    if (reply.error != 0) return Respond(response, capacity, static_cast<Types::I32>(reply.error), tableOffset);

    const Types::U8* certificates[MAX_CHAIN_CERTIFICATES] = {};
    Types::U32 lengths[MAX_CHAIN_CERTIFICATES] = {};
    Types::U32 count = 0;

    certificates[count] = reply.bin0;
    lengths[count++] = reply.bin0Length;

    const Types::U32 chainTags[2] = { Scm::KM_TAG_SAMSUNG_GAK_EC_CERT, Scm::KM_TAG_SAMSUNG_GAK_RSA_CERT };

    for (Types::U32 family = 0; family < 2; ++family)
    {
        for (Types::U32 index = 0; index < Scm::KM_SAMSUNG_CHAIN_CERTIFICATES && count < MAX_CHAIN_CERTIFICATES; ++index)
        {
            const Param* certificate = FindParam(reply.params, chainTags[family] + index);

            if (!certificate || !certificate->isBytes) continue;

            certificates[count] = certificate->bytes;
            lengths[count++] = certificate->length;
        }
    }

    Types::U32 cursor = count * 8u;

    if (!Inside(tableOffset, cursor, capacity)) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, tableOffset);

    for (Types::U32 index = 0; index < count; ++index)
    {
        if (!Inside(tableOffset + cursor, lengths[index], capacity))
        {
            return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, tableOffset);
        }

        Store32(response + tableOffset + index * 8u, cursor);
        Store32(response + tableOffset + index * 8u + 4u, lengths[index]);
        std::memcpy(response + tableOffset + cursor, certificates[index], lengths[index]);
        cursor += lengths[index];
    }

    Store32(response + 8, tableOffset);
    Store32(response + 0xC, cursor);
    Store32(response + 0x10, count);

    LOG_INFO(Log::Category::Device, "spu: sp_keymaster attested a key with a %u certificate chain", count);

    return Respond(response, capacity, SpKeymaster::ERROR_OK, tableOffset + cursor);
}

static bool CborHead(const Types::U8* data, Types::U32 length, Types::U32& offset, Types::U8& major, Types::U64& value)
{
    if (offset >= length) return false;

    const Types::U8 initial = data[offset++];
    const Types::U8 info = initial & 0x1Fu;

    major = static_cast<Types::U8>(initial >> 5);

    if (info < 24u)
    {
        value = info;
        return true;
    }

    Types::U32 bytes = 0;

    if (info == 24u) bytes = 1;
    if (info == 25u) bytes = 2;
    if (info == 26u) bytes = 4;
    if (info == 27u) bytes = 8;
    if (bytes == 0 || !Inside(offset, bytes, length)) return false;

    value = 0;

    for (Types::U32 index = 0; index < bytes; ++index) value = (value << 8) | data[offset + index];

    offset += bytes;

    return true;
}

static Types::U32 CborPutHead(Types::U8* output, Types::U8 major, Types::U64 value)
{
    const Types::U8 prefix = static_cast<Types::U8>(major << 5);

    if (value < 24u)
    {
        output[0] = static_cast<Types::U8>(prefix | value);
        return 1;
    }

    if (value <= 0xFFu)
    {
        output[0] = static_cast<Types::U8>(prefix | 24u);
        output[1] = static_cast<Types::U8>(value);
        return 2;
    }

    output[0] = static_cast<Types::U8>(prefix | 25u);
    output[1] = static_cast<Types::U8>(value >> 8);
    output[2] = static_cast<Types::U8>(value);

    return 3;
}

static void SharingNonce(Types::U8* nonce)
{
    const Types::U8* label = reinterpret_cast<const Types::U8*>(SpKeymaster::SHARING_NONCE_LABEL);

    EnsureDeviceKey();
    Crypto::Hmac(Crypto::Digest::Sha256, gDeviceKey, sizeof(gDeviceKey), label, std::strlen(SpKeymaster::SHARING_NONCE_LABEL), nonce);
}

static Types::U32 CborResponse(Types::U8* response, Types::U32 capacity, Types::I32 status, const Types::U8* body, Types::U32 bodyLength)
{
    if (!Inside(8, bodyLength, capacity)) return Respond(response, capacity, SpKeymaster::ERROR_INVALID_INPUT_LENGTH, 8);

    Store32(response + 4, bodyLength);

    if (bodyLength != 0) std::memcpy(response + 8, body, bodyLength);

    return Respond(response, capacity, status, 8 + bodyLength);
}

static Types::U32 HmacSharingParameters(Types::U8* response, Types::U32 capacity)
{
    Types::U8 body[2u * SpKeymaster::SECRET_BYTES + 16u];
    Types::U32 used = 0;

    used += CborPutHead(body + used, 5, 2);
    used += CborPutHead(body + used, 0, SpKeymaster::CBOR_LABEL_SEED);
    used += CborPutHead(body + used, 2, SpKeymaster::SECRET_BYTES);
    std::memset(body + used, 0, SpKeymaster::SECRET_BYTES);
    used += SpKeymaster::SECRET_BYTES;
    used += CborPutHead(body + used, 0, SpKeymaster::CBOR_LABEL_NONCE);
    used += CborPutHead(body + used, 2, SpKeymaster::SECRET_BYTES);
    SharingNonce(body + used);
    used += SpKeymaster::SECRET_BYTES;

    return CborResponse(response, capacity, SpKeymaster::ERROR_OK, body, used);
}

static Types::U32 SeedLength(const Types::U8* seed)
{
    Types::U32 length = SpKeymaster::SECRET_BYTES;

    while (length != 0 && seed[length - 1] == 0) --length;

    return length;
}

static Types::U32 ComputeSharedHmac(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    Types::U8 material[SpKeymaster::MAX_SHARING_PARTICIPANTS * SpKeymaster::SHARING_RECORD_BYTES];
    Types::U32 offset = 4;
    Types::U8 major = 0;
    Types::U64 value = 0;

    if (!gHavePreshared) return CborResponse(response, capacity, SpKeymaster::ERROR_HARDWARE_TYPE_UNAVAILABLE, nullptr, 0);
    if (!CborHead(request, length, offset, major, value) || major != 5)
    {
        return CborResponse(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, nullptr, 0);
    }
    if (!CborHead(request, length, offset, major, value) || major != 0 || value != SpKeymaster::CBOR_LABEL_PARAMETERS)
    {
        return CborResponse(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, nullptr, 0);
    }

    if (!CborHead(request, length, offset, major, value) || major != 2 || value > static_cast<Types::U64>(length - offset))
    {
        return CborResponse(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, nullptr, 0);
    }

    const Types::U32 recordBytes = static_cast<Types::U32>(value);
    const Types::U32 participants = recordBytes / SpKeymaster::SHARING_RECORD_BYTES;

    if (participants == 0 || participants > SpKeymaster::MAX_SHARING_PARTICIPANTS || recordBytes % SpKeymaster::SHARING_RECORD_BYTES != 0)
    {
        return CborResponse(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, nullptr, 0);
    }

    Types::U32 materialBytes = 0;
    Types::U32 seedBytes = 0;
    Types::U8 ownNonce[SpKeymaster::SECRET_BYTES];

    SharingNonce(ownNonce);

    for (Types::U32 index = 0; index < participants; ++index)
    {
        const Types::U8* record = request + offset + index * SpKeymaster::SHARING_RECORD_BYTES;
        const bool own = std::memcmp(record + SpKeymaster::SECRET_BYTES, ownNonce, sizeof(ownNonce)) == 0;
        const Types::U32 seedLength = own ? SpKeymaster::SECRET_BYTES : SeedLength(record);

        std::memcpy(material + materialBytes, record, seedLength);
        materialBytes += seedLength;
        seedBytes += seedLength;
        std::memcpy(material + materialBytes, record + SpKeymaster::SECRET_BYTES, SpKeymaster::SECRET_BYTES);
        materialBytes += SpKeymaster::SECRET_BYTES;
    }

    Types::U8 check[SpKeymaster::SECRET_BYTES];

    Crypto::Hmac(Crypto::Digest::Sha256, gPresharedSecret, sizeof(gPresharedSecret), material, materialBytes, check);

    Types::U8 body[SpKeymaster::SECRET_BYTES + 8u];
    Types::U32 used = 0;

    used += CborPutHead(body + used, 5, 1);
    used += CborPutHead(body + used, 0, SpKeymaster::CBOR_LABEL_SHARING_CHECK);
    used += CborPutHead(body + used, 2, sizeof(check));
    std::memcpy(body + used, check, sizeof(check));
    used += sizeof(check);

    LOG_INFO(Log::Category::Device, "spu: sp_keymaster computed the shared hmac over %u participants (%u seed bytes), check %02x%02x%02x%02x",
             participants, seedBytes, check[0], check[1], check[2], check[3]);

    return CborResponse(response, capacity, SpKeymaster::ERROR_OK, body, used);
}

static Types::U32 Configure(const Types::U8* request, Types::U32 length, Types::U8* response, Types::U32 capacity)
{
    static ParamList params;
    Types::U32 offset = 4;
    Types::U8 major = 0;
    Types::U64 pairs = 0;
    EngineRequest engine;
    EngineReply reply;

    params.count = 0;

    if (!CborHead(request, length, offset, major, pairs) || major != 5)
    {
        return CborResponse(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, nullptr, 0);
    }

    if (pairs > static_cast<Types::U64>((length - offset) / 2u))
    {
        return CborResponse(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, nullptr, 0);
    }

    for (Types::U64 index = 0; index < pairs; ++index)
    {
        Types::U8 labelMajor = 0;
        Types::U64 label = 0;
        Types::U8 valueMajor = 0;
        Types::U64 value = 0;

        if (!CborHead(request, length, offset, labelMajor, label) ||
            !CborHead(request, length, offset, valueMajor, value))
        {
            return CborResponse(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, nullptr, 0);
        }

        if (valueMajor == 2 || valueMajor == 3)
        {
            if (value > static_cast<Types::U64>(length - offset))
            {
                return CborResponse(response, capacity, SpKeymaster::ERROR_INVALID_ARGUMENT, nullptr, 0);
            }

            offset += static_cast<Types::U32>(value);
            continue;
        }

        if (labelMajor != 0 || valueMajor != 0) continue;
        if (label > 0xFFFFFFFFull) continue;

        const Types::U32 tag = static_cast<Types::U32>(label);

        if (tag == Scm::KM_TAG_OS_VERSION || tag == Scm::KM_TAG_OS_PATCHLEVEL || tag == Scm::KM_TAG_VENDOR_PATCHLEVEL)
        {
            AddInteger(params, tag, value);
        }
    }

    EngineDefaults(engine, Scm::KEYMINT_CMD_OPEN_CONNECTION);
    engine.params = &params;

    if (!CallEngine(engine, reply)) return CborResponse(response, capacity, SpKeymaster::ERROR_UNKNOWN, nullptr, 0);

    return CborResponse(response, capacity, static_cast<Types::I32>(reply.error), nullptr, 0);
}

void SpKeymaster::Reset()
{
    for (Types::U32 index = 0; index < SpKeymaster::MAX_OPERATIONS; ++index) gOperations[index] = {};

    Crypto::SecureZero(gPresharedSecret, sizeof(gPresharedSecret));
    Crypto::SecureZero(gDeviceKey, sizeof(gDeviceKey));
    Crypto::SecureZero(gDeviceIdsRecord, sizeof(gDeviceIdsRecord));
    gHavePreshared = false;
    gDeviceKeyReady = false;
    gDeviceIdsRecordLength = 0;
    gRequests = 0;
    gLastError = 0;
}

void SpKeymaster::SetPresharedSecret(const Types::U8* secret)
{
    std::memcpy(gPresharedSecret, secret, sizeof(gPresharedSecret));
    gHavePreshared = true;
}

bool SpKeymaster::HasPresharedSecret()
{
    return gHavePreshared;
}

bool SpKeymaster::Serve(const Types::U8* request, Types::U32 requestLength, Types::U8* response, Types::U32 capacity, Types::U32& used)
{
    used = 0;

    if (requestLength < 4 || capacity < 16) return false;

    const Types::U32 command = Load32(request);

    ++gRequests;
    std::memset(response, 0, 16);

    switch (command)
    {
        case SpKeymaster::CMD_GENERATE_KEY: used = GenerateKey(request, requestLength, response, capacity); break;
        case SpKeymaster::CMD_GET_KEY_CHARACTERISTICS: used = GetCharacteristics(request, requestLength, response, capacity); break;
        case SpKeymaster::CMD_IMPORT_KEY: used = ImportKey(request, requestLength, response, capacity); break;
        case SpKeymaster::CMD_EXPORT_KEY: used = ExportKey(request, requestLength, response, capacity); break;
        case SpKeymaster::CMD_DELETE_KEY: used = Respond(response, capacity, SpKeymaster::ERROR_OK, 8); break;
        case SpKeymaster::CMD_BEGIN: used = Begin(request, requestLength, response, capacity); break;
        case SpKeymaster::CMD_UPDATE: used = Update(request, requestLength, response, capacity); break;
        case SpKeymaster::CMD_FINISH: used = Finish(request, requestLength, response, capacity); break;
        case SpKeymaster::CMD_ABORT: used = Abort(request, requestLength, response, capacity); break;
        case SpKeymaster::CMD_UPGRADE_KEY: used = UpgradeKey(request, requestLength, response, capacity); break;
        case SpKeymaster::CMD_ATTEST_KEY: used = AttestKey(request, requestLength, response, capacity); break;
        case SpKeymaster::CMD_CONFIGURE: used = Configure(request, requestLength, response, capacity); break;
        case SpKeymaster::CMD_DESTROY_ATTESTATION_IDS: used = CborResponse(response, capacity, SpKeymaster::ERROR_OK, nullptr, 0); break;
        case SpKeymaster::CMD_GET_HMAC_SHARING_PARAMETERS: used = HmacSharingParameters(response, capacity); break;
        case SpKeymaster::CMD_COMPUTE_SHARED_HMAC: used = ComputeSharedHmac(request, requestLength, response, capacity); break;
        default:
            used = Respond(response, capacity, SpKeymaster::ERROR_UNIMPLEMENTED, 8);

            LOG_WARN(Log::Category::Device, "spu: sp_keymaster command 0x%x is not implemented", command);

            break;
    }

    LOG_DEBUG(Log::Category::Device, "spu: sp_keymaster command 0x%x answered status %d in %u bytes", command, gLastError, used);

    return used != 0;
}

Types::U32 SpKeymaster::LiveOperations()
{
    Types::U32 live = 0;

    for (Types::U32 index = 0; index < SpKeymaster::MAX_OPERATIONS; ++index)
    {
        if (gOperations[index].active) ++live;
    }

    return live;
}

Types::U32 SpKeymaster::RequestCount()
{
    return gRequests;
}

Types::I32 SpKeymaster::LastError()
{
    return gLastError;
}
