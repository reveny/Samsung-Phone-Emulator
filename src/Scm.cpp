#include "Scm.hpp"

#include "Attestation.hpp"
#include "Clock.hpp"
#include "Crypto.hpp"
#include "Devices.hpp"
#include "Ec.hpp"
#include "EfsOverlay.hpp"
#include "KeyFormats.hpp"
#include "Log.hpp"
#include "Machine.hpp"
#include "Memory.hpp"
#include "QtiKeymaster.hpp"
#include "Rkp.hpp"
#include "Kdp.hpp"
#include "Rsa.hpp"
#include "VerifiedBoot.hpp"
#include "X509.hpp"

#include <cstring>
#include <mutex>

static_assert(Scm::PAS_SINK_SLOTS >= Devices::MODULE_COUNT,
    "every device module must be able to hold a peripheral-image-loader subscription at the same time, so the slot "
    "table has to be at least as large as Devices::MODULE_COUNT; adding a module without growing it would make the "
    "last registration fail at bring-up");

static constexpr Types::U64 RANDOM_SEED = 0xA5A5C3C396966969ULL;
static constexpr Types::U64 RANDOM_MULTIPLIER = 0x2545F4914F6CDD1DULL;

static constexpr Types::U32 SHA256_BLOCK_BYTES = 64;
static constexpr Types::U32 SHA256_ROUNDS = 64;

static constexpr Types::U8 ASN1_INTEGER = 0x02;
static constexpr Types::U8 ASN1_OCTET_STRING = 0x04;
static constexpr Types::U8 ASN1_SEQUENCE = 0x30;
static constexpr Types::U8 ASN1_SET = 0x31;
static constexpr Types::U8 ASN1_CONTEXT_CONSTRUCTED = 0xA0;
static constexpr Types::U8 ASN1_CLASS_MASK = 0xC0;
static constexpr Types::U8 ASN1_CONTEXT_CLASS = 0x80;
static constexpr Types::U8 ASN1_TAG_NUMBER_MASK = 0x1F;

static constexpr Types::U32 KM_SHARED_LENGTH_PREFIX = 8;
static constexpr Types::U32 KM_MINIMUM_RESPONSE_BYTES = 16;
static constexpr Types::U32 KM_OUTDATA_BODY_CAPACITY = 102400;
static constexpr Types::U32 KM_PARAM_BODY_CAPACITY = 2304;
static constexpr Types::U32 KM_PARAMS_CAPACITY = 4096;
static constexpr Types::U32 KM_DER_INTEGER_CAPACITY = 16;

static constexpr Types::U32 KM_INDATA_TAG_INT0 = 0;
static constexpr Types::U32 KM_INDATA_TAG_LONG0 = 1;
static constexpr Types::U32 KM_INDATA_TAG_LONG1 = 2;
static constexpr Types::U32 KM_INDATA_TAG_BIN0 = 3;
static constexpr Types::U32 KM_INDATA_TAG_BIN1 = 4;
static constexpr Types::U32 KM_INDATA_TAG_BIN2 = 5;
static constexpr Types::U32 KM_INDATA_TAG_KEY = 6;
static constexpr Types::U32 KM_INDATA_TAG_PARAMS = 8;
static constexpr Types::U32 KM_INDATA_TAG_ATTEST_PARAMS = 9;

static constexpr Types::U32 KM_OUTDATA_TAG_INT0 = 0;
static constexpr Types::U32 KM_OUTDATA_TAG_LONG0 = 1;
static constexpr Types::U32 KM_OUTDATA_TAG_BIN0 = 2;
static constexpr Types::U32 KM_OUTDATA_TAG_BIN1 = 3;
static constexpr Types::U32 KM_OUTDATA_TAG_PARAMS = 4;

static constexpr Types::U32 KM_PARAM_TAG_INTEGER = 0;
static constexpr Types::U32 KM_PARAM_TAG_BYTES = 1;

static constexpr Types::U32 AES_BLOCK_BYTES = 16;

static constexpr Types::U64 KEYMINT_FIRST_OPERATION_HANDLE = 0x1000;

static constexpr Types::U32 LEGACY_KM_GET_VERSION = 0x200;
static constexpr Types::U32 LEGACY_KM_SET_VERSION = 0x207;
static constexpr Types::U32 LEGACY_KM_SPU_INIT = 0x20D;
static constexpr Types::U32 LEGACY_KM_GET_DATE_SUPPORT = 0x215;
static constexpr Types::U32 LEGACY_KM_SPU_SSR_RESET_FLAGS = 0x216;
static constexpr Types::U32 LEGACY_KM_KEYMINT_SET_VERSION = 0x3121;
static constexpr Types::U32 LEGACY_KM_KEYMINT_CONFIGURE = 0x2116;
static constexpr Types::U32 LEGACY_KM_VERSION_RESPONSE_BYTES = 20;
static constexpr Types::U32 LEGACY_KM_STATUS_RESPONSE_BYTES = 8;

static constexpr Types::U32 ICE_EXT_ARGUMENT_WORDS = 3;

static constexpr Types::U32 APP_NAME_CAPACITY = 64;
static constexpr Types::U32 QSEE_APP_COUNT = 4;

struct QseeAppEntry
{
    const char* name;
    Types::U32 appId;
    bool loaded;
};

struct SmcinvokeObject
{
    Scm::ObjectType type;
    bool active;
    Types::U32 refCount;
};

struct SmcinvokeCounts
{
    Types::U32 bufferIn;
    Types::U32 bufferOut;
    Types::U32 objectIn;
    Types::U32 objectOut;
    Types::U32 total;
};

struct UidEntry
{
    Types::U32 uid;
    Scm::ObjectType type;
    const char* name;
};

static const UidEntry UID_TABLE[] =
{
    { Scm::SMCINVOKE_UID_QSEECOM_COMPAT_APP_LOADER, Scm::ObjectType::AppController, "CQSEEComCompatAppLoader" },
    { Scm::SMCINVOKE_UID_QSEECOM_LISTENER_REG, Scm::ObjectType::ListenerRegistrar, "QSEEComListenerRegistrar" }
};

static const Types::U32 SHA256_CONSTANTS[SHA256_ROUNDS] =
{
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2
};

static Scm::IceKeySlot gIceSlots[Scm::ICE_MAX_SLOTS];
static std::mutex gIceMutex;
static SmcinvokeObject gObjects[Scm::SMCINVOKE_MAX_OBJECTS];
static Types::U8 gInvokeBuffer[Scm::SMCINVOKE_MAX_BUFFER_BYTES];
static Types::U8 gMasterKey[Scm::KEYMINT_MASTER_KEY_BYTES];
static Types::U8 gSessionKey[Scm::KEYMINT_MASTER_KEY_BYTES];
static Types::U8 gTeeMasterKey[Scm::KEYMINT_MASTER_KEY_BYTES];
static bool gStrongBoxDomain = false;

static QseeAppEntry gAppTable[QSEE_APP_COUNT] =
{
    { "keymaster", Scm::QSEE_KEYMINT_APP_ID, false },
    { "keymaster64", Scm::QSEE_KEYMASTER64_APP_ID, false },
    { "skeymaster", Scm::QSEE_SKEYMASTER_APP_ID, false },
    { "gatekeeper", Scm::QSEE_GATEKEEPER_APP_ID, false }
};

static QseeAppEntry* gPendingLoad = nullptr;
static Types::U32 gNextHandle = Scm::SMCINVOKE_FIRST_HANDLE;
static Types::U64 gNextShmBridgeHandle = Scm::MP_FIRST_SHM_BRIDGE_HANDLE;
static Types::U64 gRandomState = RANDOM_SEED;
static Types::U64 gCallCount = 0;
static Types::U64 gLastFunctionId = 0;
static Types::U32 gUnsupportedLogged = 0;
static Types::U32 gInvokeErrorsLogged = 0;
static bool gInitialised = false;
struct PasSinkSlot
{
    Scm::PasSink sink;
    void* context;
};

static PasSinkSlot gPasSinks[Scm::PAS_SINK_SLOTS] = {};
static Types::U32 gPasSinkCount = 0;

static bool LogBudget(Types::U32& counter)
{
    if (counter >= Scm::LOG_REPEAT_LIMIT) return false;

    counter = counter + 1;

    return true;
}

static Types::U64 NextRandom()
{
    Types::U64 value = gRandomState;

    value ^= value >> 12;
    value ^= value << 25;
    value ^= value >> 27;

    gRandomState = value;

    return value * RANDOM_MULTIPLIER;
}

static void FillRandom(Types::U8* destination, Types::U32 length)
{
    for (Types::U32 index = 0; index < length; ++index)
    {
        destination[index] = static_cast<Types::U8>(NextRandom() >> 24);
    }
}

static Types::U32 RotateRight(Types::U32 value, Types::U32 amount)
{
    return (value >> amount) | (value << (32 - amount));
}

static void Sha256Compress(Types::U32* state, const Types::U8* block)
{
    Types::U32 words[SHA256_ROUNDS];

    for (Types::U32 index = 0; index < 16; ++index)
    {
        words[index] = (static_cast<Types::U32>(block[index * 4 + 0]) << 24) |
                       (static_cast<Types::U32>(block[index * 4 + 1]) << 16) |
                       (static_cast<Types::U32>(block[index * 4 + 2]) << 8) |
                       static_cast<Types::U32>(block[index * 4 + 3]);
    }

    for (Types::U32 index = 16; index < SHA256_ROUNDS; ++index)
    {
        const Types::U32 previous = words[index - 15];
        const Types::U32 recent = words[index - 2];
        const Types::U32 sigma0 = RotateRight(previous, 7) ^ RotateRight(previous, 18) ^ (previous >> 3);
        const Types::U32 sigma1 = RotateRight(recent, 17) ^ RotateRight(recent, 19) ^ (recent >> 10);

        words[index] = words[index - 16] + sigma0 + words[index - 7] + sigma1;
    }

    Types::U32 a = state[0];
    Types::U32 b = state[1];
    Types::U32 c = state[2];
    Types::U32 d = state[3];
    Types::U32 e = state[4];
    Types::U32 f = state[5];
    Types::U32 g = state[6];
    Types::U32 h = state[7];

    for (Types::U32 index = 0; index < SHA256_ROUNDS; ++index)
    {
        const Types::U32 sum1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
        const Types::U32 choose = (e & f) ^ (~e & g);
        const Types::U32 temp1 = h + sum1 + choose + SHA256_CONSTANTS[index] + words[index];
        const Types::U32 sum0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
        const Types::U32 majority = (a & b) ^ (a & c) ^ (b & c);
        const Types::U32 temp2 = sum0 + majority;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

struct Sha256Context
{
    Types::U32 state[8];
    Types::U64 length;
    Types::U32 bufferLength;
    Types::U8 buffer[SHA256_BLOCK_BYTES];
};

static void Sha256Init(Sha256Context& context)
{
    static const Types::U32 INITIAL[8] =
    {
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
    };

    for (Types::U32 index = 0; index < 8; ++index)
    {
        context.state[index] = INITIAL[index];
    }

    context.length = 0;
    context.bufferLength = 0;
    std::memset(context.buffer, 0, sizeof(context.buffer));
}

static void Sha256Update(Sha256Context& context, const Types::U8* message, Types::U64 length)
{
    context.length += length;

    Types::U64 offset = 0;

    if (context.bufferLength != 0)
    {
        const Types::U32 room = SHA256_BLOCK_BYTES - context.bufferLength;
        const Types::U32 taken = length < room ? static_cast<Types::U32>(length) : room;

        std::memcpy(context.buffer + context.bufferLength, message, taken);
        context.bufferLength += taken;
        offset = taken;

        if (context.bufferLength < SHA256_BLOCK_BYTES) return;

        Sha256Compress(context.state, context.buffer);
        context.bufferLength = 0;
    }

    while (length - offset >= SHA256_BLOCK_BYTES)
    {
        Sha256Compress(context.state, message + offset);
        offset += SHA256_BLOCK_BYTES;
    }

    const Types::U32 remainder = static_cast<Types::U32>(length - offset);

    if (remainder != 0)
    {
        std::memcpy(context.buffer, message + offset, remainder);
        context.bufferLength = remainder;
    }
}

static void Sha256Final(Sha256Context& context, Types::U8* digest)
{
    Types::U8 tail[SHA256_BLOCK_BYTES * 2];
    const Types::U32 remainder = context.bufferLength;

    std::memset(tail, 0, sizeof(tail));
    if (remainder != 0) std::memcpy(tail, context.buffer, remainder);

    tail[remainder] = 0x80;

    const Types::U32 tailBlocks = (remainder + 9 > SHA256_BLOCK_BYTES) ? 2u : 1u;
    const Types::U32 tailBytes = tailBlocks * SHA256_BLOCK_BYTES;
    const Types::U64 bitLength = context.length * 8;

    for (Types::U32 index = 0; index < 8; ++index)
    {
        tail[tailBytes - 1 - index] = static_cast<Types::U8>(bitLength >> (8 * index));
    }

    for (Types::U32 block = 0; block < tailBlocks; ++block)
    {
        Sha256Compress(context.state, tail + block * SHA256_BLOCK_BYTES);
    }

    for (Types::U32 index = 0; index < 8; ++index)
    {
        digest[index * 4 + 0] = static_cast<Types::U8>(context.state[index] >> 24);
        digest[index * 4 + 1] = static_cast<Types::U8>(context.state[index] >> 16);
        digest[index * 4 + 2] = static_cast<Types::U8>(context.state[index] >> 8);
        digest[index * 4 + 3] = static_cast<Types::U8>(context.state[index]);
    }
}

static void Sha256(const Types::U8* message, Types::U64 length, Types::U8* digest)
{
    Sha256Context context;

    Sha256Init(context);
    Sha256Update(context, message, length);
    Sha256Final(context, digest);
}

static void HmacSha256Start(Sha256Context& context, const Types::U8* key, Types::U32 keyLength)
{
    Types::U8 block[SHA256_BLOCK_BYTES];

    std::memset(block, 0, sizeof(block));

    if (keyLength > SHA256_BLOCK_BYTES)
    {
        Sha256(key, keyLength, block);
    }
    else if (keyLength != 0)
    {
        std::memcpy(block, key, keyLength);
    }

    for (Types::U32 index = 0; index < SHA256_BLOCK_BYTES; ++index)
    {
        block[index] = static_cast<Types::U8>(block[index] ^ 0x36);
    }

    Sha256Init(context);
    Sha256Update(context, block, sizeof(block));
}

static void HmacSha256Finish(Sha256Context& context, const Types::U8* key, Types::U32 keyLength, Types::U8* digest)
{
    Types::U8 block[SHA256_BLOCK_BYTES];
    Types::U8 inner[Scm::SHA256_DIGEST_BYTES];
    Sha256Context outer;

    Sha256Final(context, inner);
    std::memset(block, 0, sizeof(block));

    if (keyLength > SHA256_BLOCK_BYTES)
    {
        Sha256(key, keyLength, block);
    }
    else if (keyLength != 0)
    {
        std::memcpy(block, key, keyLength);
    }

    for (Types::U32 index = 0; index < SHA256_BLOCK_BYTES; ++index)
    {
        block[index] = static_cast<Types::U8>(block[index] ^ 0x5C);
    }

    Sha256Init(outer);
    Sha256Update(outer, block, sizeof(block));
    Sha256Update(outer, inner, sizeof(inner));
    Sha256Final(outer, digest);
}

static void WriteBe64(Types::U8* destination, Types::U64 value)
{
    for (Types::U32 index = 0; index < 8; ++index)
    {
        destination[index] = static_cast<Types::U8>(value >> (56 - index * 8));
    }
}

static Types::U32 ReadLe32(const Types::U8* source)
{
    return static_cast<Types::U32>(source[0]) | (static_cast<Types::U32>(source[1]) << 8) |
           (static_cast<Types::U32>(source[2]) << 16) | (static_cast<Types::U32>(source[3]) << 24);
}

static Types::U64 ReadLe64(const Types::U8* source)
{
    return static_cast<Types::U64>(ReadLe32(source)) | (static_cast<Types::U64>(ReadLe32(source + 4)) << 32);
}

static void WriteLe32(Types::U8* destination, Types::U32 value)
{
    destination[0] = static_cast<Types::U8>(value);
    destination[1] = static_cast<Types::U8>(value >> 8);
    destination[2] = static_cast<Types::U8>(value >> 16);
    destination[3] = static_cast<Types::U8>(value >> 24);
}

static void WriteLe64(Types::U8* destination, Types::U64 value)
{
    WriteLe32(destination, static_cast<Types::U32>(value));
    WriteLe32(destination + 4, static_cast<Types::U32>(value >> 32));
}

static Types::U64 SignExtend(Types::I32 value)
{
    return static_cast<Types::U64>(static_cast<Types::I64>(value));
}

static void SetResult(CpuState::Core& core, Types::I32 value)
{
    core.x[0] = SignExtend(value);
}

static void EnsureInitialised()
{
    if (gInitialised) return;

    Scm::Initialise();
}

static SmcinvokeCounts DecodeCounts(Types::U32 counts)
{
    SmcinvokeCounts decoded;

    decoded.bufferIn = counts & 0xF;
    decoded.bufferOut = (counts >> 4) & 0xF;
    decoded.objectIn = (counts >> 8) & 0xF;
    decoded.objectOut = (counts >> 12) & 0xF;
    decoded.total = decoded.bufferIn + decoded.bufferOut + decoded.objectIn + decoded.objectOut;

    return decoded;
}

static Types::U8* ArgumentSlot(Types::U8* buffer, Types::U32 index)
{
    return buffer + Scm::SMCINVOKE_HEADER_BYTES + index * Scm::SMCINVOKE_ARG_BYTES;
}

static Types::U32 ArgumentOffset(const Types::U8* buffer, Types::U32 index)
{
    return ReadLe32(buffer + Scm::SMCINVOKE_HEADER_BYTES + index * Scm::SMCINVOKE_ARG_BYTES);
}

static Types::U32 ArgumentSize(const Types::U8* buffer, Types::U32 index)
{
    return ReadLe32(buffer + Scm::SMCINVOKE_HEADER_BYTES + index * Scm::SMCINVOKE_ARG_BYTES + 4);
}

static void SetArgumentSize(Types::U8* buffer, Types::U32 index, Types::U32 value)
{
    WriteLe32(ArgumentSlot(buffer, index) + 4, value);
}

static void SetArgumentHandle(Types::U8* buffer, Types::U32 index, Types::U32 value)
{
    WriteLe32(ArgumentSlot(buffer, index), value);
}

static Types::U32 RoomFor(Types::U32 offset, Types::U32 size, Types::U32 bufferSize)
{
    if (offset > bufferSize) return 0;

    const Types::U32 available = bufferSize - offset;

    return size < available ? size : available;
}

static void ClearOutputs(Types::U8* buffer, const SmcinvokeCounts& counts)
{
    for (Types::U32 index = 0; index < counts.bufferOut; ++index)
    {
        SetArgumentSize(buffer, counts.bufferIn + index, 0);
    }

    for (Types::U32 index = 0; index < counts.objectOut; ++index)
    {
        SetArgumentHandle(buffer, counts.bufferIn + counts.bufferOut + counts.objectIn + index, Scm::SMCINVOKE_TZ_OBJ_NULL);
    }
}

static Types::U32 AllocateHandle(Scm::ObjectType type)
{
    for (Types::U32 index = gNextHandle; index < Scm::SMCINVOKE_MAX_OBJECTS; ++index)
    {
        if (gObjects[index].active) continue;

        gObjects[index].type = type;
        gObjects[index].active = true;
        gObjects[index].refCount = 1;

        if (index + 1 < Scm::SMCINVOKE_MAX_OBJECTS) gNextHandle = index + 1;

        return index;
    }

    for (Types::U32 index = Scm::SMCINVOKE_FIRST_HANDLE; index < gNextHandle; ++index)
    {
        if (gObjects[index].active) continue;

        gObjects[index].type = type;
        gObjects[index].active = true;
        gObjects[index].refCount = 1;
        gNextHandle = index + 1;

        return index;
    }

    LOG_WARN(Log::Category::Smc, "scm: smcinvoke object table is full");

    return Scm::SMCINVOKE_TZ_OBJ_NULL;
}

static bool ReadOpenUid(const Types::U8* buffer, Types::U32 bufferSize, const SmcinvokeCounts& counts, Types::U32& uid)
{
    if (counts.bufferIn < 1) return false;

    const Types::U32 offset = ArgumentOffset(buffer, 0);
    const Types::U32 size = ArgumentSize(buffer, 0);

    if (size < 4) return false;
    if (offset > bufferSize) return false;
    if (bufferSize - offset < 4) return false;

    uid = ReadLe32(buffer + offset);

    return true;
}

static Scm::ObjectType TypeForUid(Types::U32 uid, bool haveUid, Scm::ObjectType fallback, const char*& name)
{
    if (haveUid)
    {
        for (Types::U32 index = 0; index < sizeof(UID_TABLE) / sizeof(UID_TABLE[0]); ++index)
        {
            if (UID_TABLE[index].uid != uid) continue;

            name = UID_TABLE[index].name;

            return UID_TABLE[index].type;
        }
    }

    name = "unidentified";

    return fallback;
}

static bool Asn1GetLength(const Types::U8* cursor, const Types::U8* end, Types::U32& headerLength, Types::U32& valueLength)
{
    if (cursor + 2 > end) return false;

    if ((cursor[1] & 0x80) == 0)
    {
        headerLength = 2;
        valueLength = cursor[1];

        return cursor + headerLength + valueLength <= end;
    }

    const Types::U32 count = cursor[1] & 0x7F;

    if (count == 0 || count > 4) return false;
    if (cursor + 2 + count > end) return false;

    Types::U32 length = 0;

    for (Types::U32 index = 0; index < count; ++index)
    {
        length = (length << 8) | cursor[2 + index];
    }

    headerLength = 2 + count;
    valueLength = length;

    return cursor + headerLength + valueLength <= end;
}

struct DerCursor
{
    const Types::U8* cursor;
    const Types::U8* end;
};

struct DerValue
{
    bool present;
    const Types::U8* data;
    Types::U32 length;
};

static bool DerNext(DerCursor& reader, Types::U8& identifier, DerValue& value)
{
    if (reader.cursor >= reader.end) return false;

    Types::U32 headerLength = 0;
    Types::U32 valueLength = 0;

    if (!Asn1GetLength(reader.cursor, reader.end, headerLength, valueLength)) return false;

    identifier = reader.cursor[0];
    value.present = true;
    value.data = reader.cursor + headerLength;
    value.length = valueLength;
    reader.cursor = value.data + valueLength;

    return true;
}

static bool DerEnter(const DerValue& value, Types::U8 expected, DerCursor& reader)
{
    if (!value.present) return false;

    DerCursor outer;

    outer.cursor = value.data;
    outer.end = value.data + value.length;

    Types::U8 identifier = 0;
    DerValue inner;

    if (!DerNext(outer, identifier, inner)) return false;
    if (identifier != expected) return false;

    reader.cursor = inner.data;
    reader.end = inner.data + inner.length;

    return true;
}

static bool DerOpenSequence(const Types::U8* der, Types::U32 length, Types::U8 expected, DerCursor& reader)
{
    DerCursor outer;

    outer.cursor = der;
    outer.end = der + length;

    Types::U8 identifier = 0;
    DerValue value;

    if (!DerNext(outer, identifier, value)) return false;
    if (identifier != expected) return false;

    reader.cursor = value.data;
    reader.end = value.data + value.length;

    return true;
}

static bool DerReadInteger(const DerValue& value, Types::I64& decoded)
{
    if (!value.present) return false;
    if (value.length == 0 || value.length > 9) return false;

    Types::U64 accumulator = (value.data[0] & 0x80) != 0 ? ~Types::U64(0) : 0;

    for (Types::U32 index = 0; index < value.length; ++index)
    {
        accumulator = (accumulator << 8) | value.data[index];
    }

    decoded = static_cast<Types::I64>(accumulator);

    return true;
}

static bool DerReadTaggedInteger(const DerValue& value, Types::U8 innerIdentifier, Types::I64& decoded)
{
    DerCursor outer;

    outer.cursor = value.data;
    outer.end = value.data + value.length;

    Types::U8 identifier = 0;
    DerValue inner;

    if (!value.present) return false;
    if (!DerNext(outer, identifier, inner)) return false;
    if (identifier != innerIdentifier) return false;

    return DerReadInteger(inner, decoded);
}

static bool DerReadTaggedOctets(const DerValue& value, DerValue& octets)
{
    DerCursor outer;

    if (!value.present) return false;

    outer.cursor = value.data;
    outer.end = value.data + value.length;

    Types::U8 identifier = 0;

    if (!DerNext(outer, identifier, octets)) return false;

    return identifier == ASN1_OCTET_STRING;
}

static Types::U32 DerContextTagNumber(Types::U8 identifier)
{
    return static_cast<Types::U32>(identifier & ASN1_TAG_NUMBER_MASK);
}

static bool DerIsContext(Types::U8 identifier)
{
    return (identifier & ASN1_CLASS_MASK) == ASN1_CONTEXT_CLASS;
}

static const Types::U8* SharedBufferPayload(const Types::U8* data, Types::U32 size, Types::U32& payloadLength)
{
    if (size >= KM_SHARED_LENGTH_PREFIX + 2)
    {
        const Types::U64 declared = ReadLe64(data);

        if (declared > 0 && declared <= size - KM_SHARED_LENGTH_PREFIX && data[KM_SHARED_LENGTH_PREFIX] == ASN1_SEQUENCE)
        {
            payloadLength = static_cast<Types::U32>(declared);

            return data + KM_SHARED_LENGTH_PREFIX;
        }
    }

    payloadLength = size;

    return data;
}

static Types::U32 DerIntegerContent(Types::U8* out, Types::I64 value)
{
    Types::U8 raw[8];

    for (Types::U32 index = 0; index < 8; ++index)
    {
        raw[index] = static_cast<Types::U8>(static_cast<Types::U64>(value) >> (56 - index * 8));
    }

    Types::U32 first = 0;

    if (value < 0)
    {
        while (first < 7 && raw[first] == 0xFF && (raw[first + 1] & 0x80) != 0)
        {
            first = first + 1;
        }
    }
    else
    {
        while (first < 7 && raw[first] == 0x00 && (raw[first + 1] & 0x80) == 0)
        {
            first = first + 1;
        }

        if (raw[first] >= 0x80)
        {
            out[0] = 0;
            std::memcpy(out + 1, raw + first, 8 - first);

            return 9 - first;
        }
    }

    std::memcpy(out, raw + first, 8 - first);

    return 8 - first;
}

static Types::U32 Asn1PutLength(Types::U8* out, Types::U32 length)
{
    if (length <= 0x7F)
    {
        out[0] = static_cast<Types::U8>(length);

        return 1;
    }

    if (length <= 0xFF)
    {
        out[0] = 0x81;
        out[1] = static_cast<Types::U8>(length);

        return 2;
    }

    if (length <= 0xFFFF)
    {
        out[0] = 0x82;
        out[1] = static_cast<Types::U8>(length >> 8);
        out[2] = static_cast<Types::U8>(length);

        return 3;
    }

    if (length <= 0xFFFFFF)
    {
        out[0] = 0x83;
        out[1] = static_cast<Types::U8>(length >> 16);
        out[2] = static_cast<Types::U8>(length >> 8);
        out[3] = static_cast<Types::U8>(length);

        return 4;
    }

    out[0] = 0x84;
    out[1] = static_cast<Types::U8>(length >> 24);
    out[2] = static_cast<Types::U8>(length >> 16);
    out[3] = static_cast<Types::U8>(length >> 8);
    out[4] = static_cast<Types::U8>(length);

    return 5;
}

static Types::U32 Asn1PutTlv(Types::U8* out, Types::U32 capacity, Types::U8 identifier, const Types::U8* data, Types::U32 length)
{
    Types::U8 lengthBytes[5];
    const Types::U32 lengthSize = Asn1PutLength(lengthBytes, length);

    if (capacity < 1 + lengthSize + length) return 0;

    out[0] = identifier;
    std::memcpy(out + 1, lengthBytes, lengthSize);

    if (length != 0) std::memcpy(out + 1 + lengthSize, data, length);

    return 1 + lengthSize + length;
}

struct KmParam
{
    Types::U32 tag;
    Types::U64 integer;
    Types::U32 bytesOffset;
    Types::U32 bytesLength;
    bool hasInteger;
    bool hasBytes;
};

struct KmParamSet
{
    Types::U32 count;
    Types::U32 arenaUsed;
    KmParam params[Scm::KEYMINT_MAX_PARAMS];
    Types::U8 arena[Scm::KEYMINT_PARAM_ARENA_BYTES];
};

static void ParamsClear(KmParamSet& set)
{
    set.count = 0;
    set.arenaUsed = 0;
}

static bool ParamsAddInteger(KmParamSet& set, Types::U32 tag, Types::U64 value)
{
    if (set.count >= Scm::KEYMINT_MAX_PARAMS) return false;

    KmParam& param = set.params[set.count];

    param.tag = tag;
    param.integer = value;
    param.hasInteger = true;
    param.hasBytes = false;
    param.bytesOffset = 0;
    param.bytesLength = 0;
    set.count = set.count + 1;

    return true;
}

static bool ParamsAddBytes(KmParamSet& set, Types::U32 tag, const Types::U8* data, Types::U32 length)
{
    if (set.count >= Scm::KEYMINT_MAX_PARAMS) return false;
    if (set.arenaUsed + length > Scm::KEYMINT_PARAM_ARENA_BYTES) return false;

    KmParam& param = set.params[set.count];

    param.tag = tag;
    param.integer = 0;
    param.hasInteger = false;
    param.hasBytes = true;
    param.bytesOffset = set.arenaUsed;
    param.bytesLength = length;

    if (length != 0) std::memcpy(set.arena + set.arenaUsed, data, length);

    set.arenaUsed += length;
    set.count = set.count + 1;

    return true;
}

static bool ParamsCopy(KmParamSet& destination, const KmParamSet& source, Types::U32 index)
{
    const KmParam& param = source.params[index];

    if (param.hasBytes) return ParamsAddBytes(destination, param.tag, source.arena + param.bytesOffset, param.bytesLength);

    return ParamsAddInteger(destination, param.tag, param.integer);
}

static const KmParam* ParamsFind(const KmParamSet& set, Types::U32 tag)
{
    for (Types::U32 index = 0; index < set.count; ++index)
    {
        if (set.params[index].tag == tag) return &set.params[index];
    }

    return nullptr;
}

static bool ParamsInteger(const KmParamSet& set, Types::U32 tag, Types::U64& value)
{
    const KmParam* param = ParamsFind(set, tag);

    if (param == nullptr) return false;
    if (!param->hasInteger) return false;

    value = param->integer;

    return true;
}

static Types::U64 ParamsIntegerOr(const KmParamSet& set, Types::U32 tag, Types::U64 fallback)
{
    Types::U64 value = 0;

    return ParamsInteger(set, tag, value) ? value : fallback;
}

static bool ParamsHasValue(const KmParamSet& set, Types::U32 tag, Types::U64 value)
{
    for (Types::U32 index = 0; index < set.count; ++index)
    {
        if (set.params[index].tag != tag) continue;
        if (!set.params[index].hasInteger) continue;
        if (set.params[index].integer == value) return true;
    }

    return false;
}

static bool KmTagUsesBytes(Types::U32 tag)
{
    const Types::U32 type = tag & Scm::KM_TAG_TYPE_MASK;

    return type == Scm::KM_TAG_TYPE_BYTES || type == Scm::KM_TAG_TYPE_BIGNUM;
}

static bool KmTagIsHidden(Types::U32 tag)
{
    return tag == Scm::KM_TAG_APPLICATION_ID || tag == Scm::KM_TAG_APPLICATION_DATA || tag == Scm::KM_TAG_ROOT_OF_TRUST ||
           tag == Scm::KM_TAG_NONCE || tag == Scm::KM_TAG_MAC_LENGTH || tag == Scm::KM_TAG_RESET_SINCE_ID_ROTATION;
}

static bool KmTagIsDeviceId(Types::U32 tag)
{
    return (tag >= Scm::KM_TAG_ATTESTATION_ID_BRAND && tag <= Scm::KM_TAG_ATTESTATION_ID_MODEL) ||
           tag == Scm::KM_TAG_ATTESTATION_ID_SECOND_IMEI;
}

static bool KmTagIsAttestation(Types::U32 tag)
{
    return KmTagIsDeviceId(tag) || tag == Scm::KM_TAG_SAMSUNG_ATTEST_KEY || tag == Scm::KM_TAG_SAMSUNG_ATTEST_ISSUER ||
           tag == Scm::KM_TAG_ATTESTATION_CHALLENGE || tag == Scm::KM_TAG_ATTESTATION_APPLICATION_ID ||
           tag == Scm::KM_TAG_CERTIFICATE_SERIAL || tag == Scm::KM_TAG_CERTIFICATE_SUBJECT ||
           tag == Scm::KM_TAG_CERTIFICATE_NOT_BEFORE || tag == Scm::KM_TAG_CERTIFICATE_NOT_AFTER ||
           tag == Scm::KM_TAG_UNIQUE_ID;
}

static bool KmTagIsProvisioning(Types::U32 tag)
{
    return tag >= Scm::KM_TAG_SAMSUNG_PROVISION_FIRST && tag <= Scm::KM_TAG_SAMSUNG_PROVISION_LAST;
}

static Types::U32 BuildKmParam(Types::U8* out, Types::U32 capacity, const KmParam& param, const Types::U8* arena)
{
    Types::U8 body[KM_PARAM_BODY_CAPACITY];
    Types::U8 content[KM_DER_INTEGER_CAPACITY];
    Types::U32 bodyLength = 0;

    Types::U32 contentLength = DerIntegerContent(content, static_cast<Types::I64>(static_cast<Types::U64>(param.tag)));
    Types::U32 written = Asn1PutTlv(body, sizeof(body), ASN1_INTEGER, content, contentLength);

    if (written == 0) return 0;

    bodyLength += written;

    if (param.hasInteger)
    {
        Types::U8 inner[KM_DER_INTEGER_CAPACITY + 4];

        contentLength = DerIntegerContent(content, static_cast<Types::I64>(param.integer));

        const Types::U32 innerLength = Asn1PutTlv(inner, sizeof(inner), ASN1_INTEGER, content, contentLength);

        if (innerLength == 0) return 0;

        written = Asn1PutTlv(body + bodyLength, sizeof(body) - bodyLength,
                             static_cast<Types::U8>(ASN1_CONTEXT_CONSTRUCTED | KM_PARAM_TAG_INTEGER), inner, innerLength);

        if (written == 0) return 0;

        bodyLength += written;
    }

    if (param.hasBytes)
    {
        Types::U8 inner[KM_PARAM_BODY_CAPACITY];

        if (param.bytesLength > KM_PARAM_BODY_CAPACITY - 8) return 0;

        const Types::U32 innerLength = Asn1PutTlv(inner, sizeof(inner), ASN1_OCTET_STRING, arena + param.bytesOffset,
                                                  param.bytesLength);

        if (innerLength == 0) return 0;

        written = Asn1PutTlv(body + bodyLength, sizeof(body) - bodyLength,
                             static_cast<Types::U8>(ASN1_CONTEXT_CONSTRUCTED | KM_PARAM_TAG_BYTES), inner, innerLength);

        if (written == 0) return 0;

        bodyLength += written;
    }

    return Asn1PutTlv(out, capacity, ASN1_SEQUENCE, body, bodyLength);
}

static bool ParamShapeMatchesTag(const KmParam& param)
{
    if (KmTagUsesBytes(param.tag)) return param.hasBytes && !param.hasInteger;

    return param.hasInteger && !param.hasBytes;
}

static Types::U32 BuildKmParamSetBody(Types::U8* out, Types::U32 capacity, const KmParamSet& set)
{
    Types::U32 used = 0;

    for (Types::U32 index = 0; index < set.count; ++index)
    {
        if (!ParamShapeMatchesTag(set.params[index]))
        {
            LOG_DEBUG(Log::Category::Smc, "scm: keymint drops parameter 0x%x whose value does not match its tag type",
                      set.params[index].tag);
            continue;
        }

        const Types::U32 written = BuildKmParam(out + used, capacity - used, set.params[index], set.arena);

        if (written == 0) return 0;

        used += written;
    }

    return used;
}

static Types::U32 BuildKmParamSet(Types::U8* out, Types::U32 capacity, const KmParamSet& set)
{
    Types::U8 body[KM_PARAMS_CAPACITY];
    const Types::U32 bodyLength = BuildKmParamSetBody(body, sizeof(body), set);

    if (bodyLength == 0 && set.count != 0) return 0;

    return Asn1PutTlv(out, capacity, ASN1_SET, body, bodyLength);
}

static bool ParseKmParam(const Types::U8* data, Types::U32 length, KmParamSet& set)
{
    DerCursor reader;

    if (!DerOpenSequence(data, length, ASN1_SEQUENCE, reader)) return false;

    Types::U8 identifier = 0;
    DerValue value;

    if (!DerNext(reader, identifier, value)) return false;
    if (identifier != ASN1_INTEGER) return false;

    Types::I64 tag = 0;

    if (!DerReadInteger(value, tag)) return false;

    KmParam param;

    param.tag = static_cast<Types::U32>(static_cast<Types::U64>(tag));
    param.integer = 0;
    param.bytesOffset = 0;
    param.bytesLength = 0;
    param.hasInteger = false;
    param.hasBytes = false;

    const Types::U8* bytesData = nullptr;
    Types::U32 bytesLength = 0;

    while (DerNext(reader, identifier, value))
    {
        if (!DerIsContext(identifier)) continue;

        const Types::U32 number = DerContextTagNumber(identifier);

        if (number == KM_PARAM_TAG_INTEGER)
        {
            Types::I64 decoded = 0;

            if (!DerReadTaggedInteger(value, ASN1_INTEGER, decoded)) return false;

            param.integer = static_cast<Types::U64>(decoded);
            param.hasInteger = true;
        }
        else if (number == KM_PARAM_TAG_BYTES)
        {
            DerValue octets;

            if (!DerReadTaggedOctets(value, octets)) return false;

            bytesData = octets.data;
            bytesLength = octets.length;
            param.hasBytes = true;
        }
    }

    if (param.hasBytes) return ParamsAddBytes(set, param.tag, bytesData, bytesLength);
    if (param.hasInteger) return ParamsAddInteger(set, param.tag, param.integer);

    return ParamsAddInteger(set, param.tag, 0);
}

static bool ParseKmParamSetBody(const Types::U8* data, Types::U32 length, KmParamSet& set)
{
    DerCursor reader;

    reader.cursor = data;
    reader.end = data + length;

    while (reader.cursor < reader.end)
    {
        const Types::U8* start = reader.cursor;
        Types::U8 identifier = 0;
        DerValue value;

        if (!DerNext(reader, identifier, value)) return false;
        if (identifier != ASN1_SEQUENCE) return false;
        if (!ParseKmParam(start, static_cast<Types::U32>(reader.cursor - start), set)) return false;
    }

    return true;
}

static bool ParseKmParamSet(const Types::U8* data, Types::U32 length, KmParamSet& set)
{
    DerCursor reader;

    if (!DerOpenSequence(data, length, ASN1_SET, reader)) return false;

    return ParseKmParamSetBody(reader.cursor, static_cast<Types::U32>(reader.end - reader.cursor), set);
}

static void KeyBlobKeystream(const Types::U8* nonce, Types::U8* destination, Types::U32 length)
{
    Types::U8 input[Scm::KEYMINT_MASTER_KEY_BYTES + Scm::KEYMINT_BLOB_NONCE_BYTES + 4];
    Types::U8 digest[Scm::SHA256_DIGEST_BYTES];
    Types::U32 produced = 0;
    Types::U32 counter = 0;

    std::memcpy(input, gMasterKey, Scm::KEYMINT_MASTER_KEY_BYTES);
    std::memcpy(input + Scm::KEYMINT_MASTER_KEY_BYTES, nonce, Scm::KEYMINT_BLOB_NONCE_BYTES);

    while (produced < length)
    {
        WriteLe32(input + Scm::KEYMINT_MASTER_KEY_BYTES + Scm::KEYMINT_BLOB_NONCE_BYTES, counter);
        Sha256(input, sizeof(input), digest);

        const Types::U32 remaining = length - produced;
        const Types::U32 taken = remaining < Scm::SHA256_DIGEST_BYTES ? remaining : Scm::SHA256_DIGEST_BYTES;

        for (Types::U32 index = 0; index < taken; ++index)
        {
            destination[produced + index] = static_cast<Types::U8>(destination[produced + index] ^ digest[index]);
        }

        produced += taken;
        counter = counter + 1;
    }
}

static void KeyBlobMac(const Types::U8* blob, Types::U32 length, Types::U8* mac)
{
    Sha256Context context;

    Sha256Init(context);
    Sha256Update(context, gMasterKey, Scm::KEYMINT_MASTER_KEY_BYTES);
    Sha256Update(context, blob, length);
    Sha256Final(context, mac);
}

static bool KeyBlobPack(const Types::U8* key, Types::U32 keyLength, const Types::U8* params, Types::U32 paramsLength,
                        Types::U8* blob, Types::U32 capacity, Types::U32& blobLength)
{
    const Types::U32 bodyLength = keyLength + paramsLength;
    const Types::U32 total = Scm::KEYMINT_BLOB_HEADER_BYTES + bodyLength + Scm::SHA256_DIGEST_BYTES;

    if (keyLength > Scm::KEYMINT_MAX_KEY_BYTES) return false;
    if (total > capacity) return false;

    std::memset(blob, 0, Scm::KEYMINT_BLOB_HEADER_BYTES);
    WriteLe32(blob + 0, Scm::KEYMINT_BLOB_MAGIC);
    WriteLe32(blob + 4, Scm::KEYMINT_BLOB_VERSION);
    WriteLe32(blob + 8, keyLength);
    WriteLe32(blob + 12, paramsLength);
    FillRandom(blob + 16, Scm::KEYMINT_BLOB_NONCE_BYTES);

    if (keyLength != 0) std::memcpy(blob + Scm::KEYMINT_BLOB_HEADER_BYTES, key, keyLength);
    if (paramsLength != 0) std::memcpy(blob + Scm::KEYMINT_BLOB_HEADER_BYTES + keyLength, params, paramsLength);

    KeyBlobKeystream(blob + 16, blob + Scm::KEYMINT_BLOB_HEADER_BYTES, bodyLength);
    KeyBlobMac(blob, Scm::KEYMINT_BLOB_HEADER_BYTES + bodyLength, blob + Scm::KEYMINT_BLOB_HEADER_BYTES + bodyLength);

    blobLength = total;

    return true;
}

static bool KeyBlobUnpack(const Types::U8* blob, Types::U32 blobLength, Types::U8* key, Types::U32& keyLength,
                          KmParamSet& params)
{
    Types::U8 plain[Scm::KEYMINT_MAX_BLOB_BYTES];
    Types::U8 mac[Scm::SHA256_DIGEST_BYTES];

    if (blobLength < Scm::KEYMINT_BLOB_HEADER_BYTES + Scm::SHA256_DIGEST_BYTES) return false;
    if (ReadLe32(blob + 0) != Scm::KEYMINT_BLOB_MAGIC) return false;
    if (ReadLe32(blob + 4) != Scm::KEYMINT_BLOB_VERSION) return false;

    const Types::U32 storedKeyLength = ReadLe32(blob + 8);
    const Types::U32 storedParamsLength = ReadLe32(blob + 12);
    const Types::U64 bodyLength = Types::U64(storedKeyLength) + Types::U64(storedParamsLength);
    const Types::U64 total = Types::U64(Scm::KEYMINT_BLOB_HEADER_BYTES) + bodyLength + Scm::SHA256_DIGEST_BYTES;

    if (storedKeyLength > Scm::KEYMINT_MAX_KEY_BYTES) return false;
    if (total > blobLength) return false;
    if (bodyLength > sizeof(plain)) return false;

    KeyBlobMac(blob, Scm::KEYMINT_BLOB_HEADER_BYTES + static_cast<Types::U32>(bodyLength), mac);

    const Types::U8* storedMac = blob + Scm::KEYMINT_BLOB_HEADER_BYTES + bodyLength;
    Types::U8 difference = 0;

    for (Types::U32 index = 0; index < Scm::SHA256_DIGEST_BYTES; ++index)
    {
        difference = static_cast<Types::U8>(difference | (storedMac[index] ^ mac[index]));
    }

    if (difference != 0) return false;

    std::memcpy(plain, blob + Scm::KEYMINT_BLOB_HEADER_BYTES, static_cast<Types::U32>(bodyLength));
    KeyBlobKeystream(blob + 16, plain, static_cast<Types::U32>(bodyLength));

    keyLength = storedKeyLength;
    if (storedKeyLength != 0) std::memcpy(key, plain, storedKeyLength);

    ParamsClear(params);

    if (storedParamsLength == 0) return true;

    return ParseKmParamSet(plain + storedKeyLength, storedParamsLength, params);
}

struct KmOperation
{
    bool active;
    bool aadFinished;
    Types::U64 handle;
    Types::U32 purpose;
    Types::U32 algorithm;
    Types::U32 blockMode;
    Types::U32 padding;
    Types::U32 digest;
    Types::U32 macBits;
    Types::U32 keyLength;
    Types::U32 blockLength;
    Types::U32 holdLength;
    Types::U32 holdTarget;
    Types::U64 aadLength;
    Types::U64 dataLength;
    Types::U8 key[Scm::KEYMINT_MAX_KEY_BYTES];
    Types::U8 hashSubkey[AES_BLOCK_BYTES];
    Types::U8 initialCounter[AES_BLOCK_BYTES];
    Types::U8 counter[AES_BLOCK_BYTES];
    Types::U8 ghash[AES_BLOCK_BYTES];
    Types::U8 block[AES_BLOCK_BYTES];
    Types::U8 hold[AES_BLOCK_BYTES];
    Sha256Context hash;
    Crypto::HashContext digestContext;
    Types::U32 mgfDigest;
    Types::U32 inputLength;
    bool inputOverflow;
    Types::U8 input[Scm::KEYMINT_MAX_ASYMMETRIC_INPUT];
};

static KmOperation gOperations[Scm::KEYMINT_MAX_OPERATIONS];
static Types::U64 gNextOperationHandle = KEYMINT_FIRST_OPERATION_HANDLE;
static Types::U64 gReportedOsVersion = Scm::KEYMINT_OS_VERSION;
static Types::U64 gReportedOsPatchlevel = Scm::KEYMINT_OS_PATCHLEVEL;
static Types::U64 gReportedVendorPatchlevel = Scm::KEYMINT_VENDOR_PATCHLEVEL;
static Types::U64 gReportedBootPatchlevel = Scm::KEYMINT_BOOT_PATCHLEVEL;
static Types::I64 gLastKeyMintCommand = 0;
static Types::I64 gLastKeyMintError = 0;

static KmOperation* FindOperation(Types::U64 handle)
{
    if (handle == 0) return nullptr;

    for (Types::U32 index = 0; index < Scm::KEYMINT_MAX_OPERATIONS; ++index)
    {
        if (!gOperations[index].active) continue;
        if (gOperations[index].handle != handle) continue;

        return &gOperations[index];
    }

    return nullptr;
}

static KmOperation* AllocateOperation()
{
    for (Types::U32 index = 0; index < Scm::KEYMINT_MAX_OPERATIONS; ++index)
    {
        if (gOperations[index].active) continue;

        KmOperation& operation = gOperations[index];

        std::memset(&operation, 0, sizeof(operation));
        operation.active = true;
        operation.handle = gNextOperationHandle;
        gNextOperationHandle = gNextOperationHandle + 1;

        return &operation;
    }

    return nullptr;
}

static void ReleaseOperation(KmOperation& operation)
{
    std::memset(&operation, 0, sizeof(operation));
}

static void GcmDeriveInitialCounter(KmOperation& operation, const Crypto::AesKeySchedule& schedule, const Types::U8* nonce,
                                    Types::U32 nonceLength)
{
    Types::U8 zero[AES_BLOCK_BYTES];

    std::memset(zero, 0, sizeof(zero));
    Crypto::AesEncryptBlock(schedule, zero, operation.hashSubkey);
    std::memset(operation.initialCounter, 0, AES_BLOCK_BYTES);

    if (nonceLength == Scm::KEYMINT_GCM_NONCE_BYTES)
    {
        std::memcpy(operation.initialCounter, nonce, nonceLength);
        operation.initialCounter[AES_BLOCK_BYTES - 1] = 1;
    }
    else
    {
        Types::U8 lengths[AES_BLOCK_BYTES];
        Types::U32 offset = 0;

        while (offset + AES_BLOCK_BYTES <= nonceLength)
        {
            Crypto::GhashAbsorb(operation.initialCounter, operation.hashSubkey, nonce + offset, AES_BLOCK_BYTES);
            offset += AES_BLOCK_BYTES;
        }

        if (offset < nonceLength)
        {
            Crypto::GhashAbsorb(operation.initialCounter, operation.hashSubkey, nonce + offset, nonceLength - offset);
        }

        std::memset(lengths, 0, sizeof(lengths));
        WriteBe64(lengths + 8, Types::U64(nonceLength) * 8);
        Crypto::GhashAbsorb(operation.initialCounter, operation.hashSubkey, lengths, AES_BLOCK_BYTES);
    }

    std::memcpy(operation.counter, operation.initialCounter, AES_BLOCK_BYTES);
    std::memset(operation.ghash, 0, AES_BLOCK_BYTES);
}

static void OperationAbsorbAad(KmOperation& operation, const Types::U8* data, Types::U32 length)
{
    Types::U32 offset = 0;

    operation.aadLength += length;

    while (offset < length)
    {
        const Types::U32 room = AES_BLOCK_BYTES - operation.blockLength;
        const Types::U32 taken = (length - offset) < room ? (length - offset) : room;

        std::memcpy(operation.block + operation.blockLength, data + offset, taken);
        operation.blockLength += taken;
        offset += taken;

        if (operation.blockLength != AES_BLOCK_BYTES) continue;

        Crypto::GhashAbsorb(operation.ghash, operation.hashSubkey, operation.block, AES_BLOCK_BYTES);
        operation.blockLength = 0;
    }
}

static void OperationFinishAad(KmOperation& operation)
{
    if (operation.aadFinished) return;

    if (operation.blockLength != 0)
    {
        Crypto::GhashAbsorb(operation.ghash, operation.hashSubkey, operation.block, operation.blockLength);
        operation.blockLength = 0;
    }

    operation.aadFinished = true;
}

static Types::U32 GcmTransform(KmOperation& operation, const Crypto::AesKeySchedule& schedule, const Types::U8* input,
                               Types::U32 length, Types::U8* output, bool final)
{
    Types::U32 offset = 0;

    while (offset < length)
    {
        const Types::U32 room = AES_BLOCK_BYTES - operation.blockLength;
        const Types::U32 taken = (length - offset) < room ? (length - offset) : room;
        Types::U8 keystream[AES_BLOCK_BYTES];

        if (operation.blockLength == 0) Crypto::GcmIncrementCounter(operation.counter);

        Crypto::AesEncryptBlock(schedule, operation.counter, keystream);

        for (Types::U32 index = 0; index < taken; ++index)
        {
            const Types::U32 position = operation.blockLength + index;
            const Types::U8 transformed = static_cast<Types::U8>(input[offset + index] ^ keystream[position]);

            operation.block[position] = operation.purpose == Scm::KM_PURPOSE_ENCRYPT ? transformed : input[offset + index];
            output[offset + index] = transformed;
        }

        operation.blockLength += taken;
        operation.dataLength += taken;
        offset += taken;

        if (operation.blockLength != AES_BLOCK_BYTES) continue;

        Crypto::GhashAbsorb(operation.ghash, operation.hashSubkey, operation.block, AES_BLOCK_BYTES);
        operation.blockLength = 0;
    }

    if (final && operation.blockLength != 0)
    {
        Crypto::GhashAbsorb(operation.ghash, operation.hashSubkey, operation.block, operation.blockLength);
        operation.blockLength = 0;
    }

    return length;
}

static void GcmComputeTag(KmOperation& operation, const Crypto::AesKeySchedule& schedule, Types::U8* tag)
{
    Types::U8 lengths[AES_BLOCK_BYTES];
    Types::U8 mask[AES_BLOCK_BYTES];

    WriteBe64(lengths, operation.aadLength * 8);
    WriteBe64(lengths + 8, operation.dataLength * 8);
    Crypto::GhashAbsorb(operation.ghash, operation.hashSubkey, lengths, AES_BLOCK_BYTES);
    Crypto::AesEncryptBlock(schedule, operation.initialCounter, mask);

    for (Types::U32 index = 0; index < AES_BLOCK_BYTES; ++index)
    {
        tag[index] = static_cast<Types::U8>(operation.ghash[index] ^ mask[index]);
    }
}

static void StorageDeriveKey(const Types::U8* key, Types::U32 keyLength, Types::U8 domain, Types::U8* derived)
{
    static const Types::U8 LABEL[] = { 'D', 'M', '2', 'Q', '-', 'I', 'C', 'E' };
    Sha256Context context;

    HmacSha256Start(context, key, keyLength);
    Sha256Update(context, LABEL, sizeof(LABEL));
    Sha256Update(context, &domain, 1);
    HmacSha256Finish(context, key, keyLength, derived);
}

static bool StorageWrapKey(const Types::U8* key, Types::U8* wrapped)
{
    KmOperation operation = {};
    Crypto::AesKeySchedule schedule;

    if (!Crypto::AesExpandKey(gSessionKey, sizeof(gSessionKey), schedule)) return false;

    WriteLe32(wrapped, Scm::KEYMINT_MAGIC);
    WriteLe32(wrapped + 4, Scm::KEYMINT_VERSION);
    FillRandom(wrapped + 8, Scm::WRAPPED_NONCE_BYTES);
    operation.purpose = Scm::KM_PURPOSE_ENCRYPT;
    GcmDeriveInitialCounter(operation, schedule, wrapped + 8, Scm::WRAPPED_NONCE_BYTES);
    OperationAbsorbAad(operation, wrapped, 8);
    OperationFinishAad(operation);
    GcmTransform(operation, schedule, key, Scm::ICE_KEY_BYTES, wrapped + 20, true);
    GcmComputeTag(operation, schedule, wrapped + 20 + Scm::ICE_KEY_BYTES);

    return true;
}

static bool StorageUnwrapKey(const Types::U8* wrapped, Types::U32 length, Types::U8* key)
{
    if (length != Scm::WRAPPED_KEY_BYTES) return false;
    if (ReadLe32(wrapped) != Scm::KEYMINT_MAGIC || ReadLe32(wrapped + 4) != Scm::KEYMINT_VERSION) return false;

    KmOperation operation = {};
    Crypto::AesKeySchedule schedule;
    Types::U8 tag[Scm::WRAPPED_TAG_BYTES];
    Types::U8 plain[Scm::ICE_KEY_BYTES];

    if (!Crypto::AesExpandKey(gSessionKey, sizeof(gSessionKey), schedule)) return false;

    operation.purpose = Scm::KM_PURPOSE_DECRYPT;
    GcmDeriveInitialCounter(operation, schedule, wrapped + 8, Scm::WRAPPED_NONCE_BYTES);
    OperationAbsorbAad(operation, wrapped, 8);
    OperationFinishAad(operation);
    GcmTransform(operation, schedule, wrapped + 20, sizeof(plain), plain, true);
    GcmComputeTag(operation, schedule, tag);
    Types::U8 difference = 0;

    for (Types::U32 index = 0; index < sizeof(tag); ++index)
    {
        difference |= tag[index] ^ wrapped[20 + sizeof(plain) + index];
    }

    if (difference != 0) return false;

    std::memcpy(key, plain, sizeof(plain));
    return true;
}

bool Scm::IceTransform(Types::U32 slot, Types::U64 dataUnit, Types::U32 dataUnitBytes, Types::U8* data,
                       Types::U64 length, bool encrypt)
{
    if (slot >= Scm::ICE_MAX_SLOTS) return false;
    return Scm::IceTransformKey(gIceSlots[slot], dataUnit, dataUnitBytes, data, length, encrypt);
}

bool Scm::IceTransformKey(const Scm::IceKeySlot& key, Types::U64 dataUnit, Types::U32 dataUnitBytes, Types::U8* data,
                          Types::U64 length, bool encrypt)
{
    if (!key.active) return false;
    const Types::U32 keyBytes = key.keySize;
    if (keyBytes != 32 && keyBytes != Scm::ICE_KEY_BYTES) return false;
    if (dataUnitBytes < 512 || dataUnitBytes > 65536 || (dataUnitBytes & (dataUnitBytes - 1)) != 0) return false;
    if (length % dataUnitBytes != 0 || data == nullptr) return false;
    if (length != 0 && dataUnit > ~Types::U64(0) - (length / dataUnitBytes - 1)) return false;

    Crypto::AesKeySchedule dataSchedule;
    Crypto::AesKeySchedule tweakSchedule;

    if (!Crypto::AesExpandKey(key.key, keyBytes / 2, dataSchedule)) return false;
    if (!Crypto::AesExpandKey(key.key + keyBytes / 2, keyBytes / 2, tweakSchedule)) return false;

    for (Types::U64 offset = 0; offset < length; offset += dataUnitBytes, ++dataUnit)
    {
        Types::U8 number[AES_BLOCK_BYTES] = {};
        Types::U8 tweak[AES_BLOCK_BYTES];

        WriteLe64(number, dataUnit);
        Crypto::AesEncryptBlock(tweakSchedule, number, tweak);

        for (Types::U32 block = 0; block < dataUnitBytes; block += AES_BLOCK_BYTES)
        {
            Types::U8 transformed[AES_BLOCK_BYTES];

            for (Types::U32 index = 0; index < AES_BLOCK_BYTES; ++index)
            {
                transformed[index] = data[offset + block + index] ^ tweak[index];
            }

            if (encrypt) Crypto::AesEncryptBlock(dataSchedule, transformed, transformed);
            else Crypto::AesDecryptBlock(dataSchedule, transformed, transformed);

            Types::U8 carry = 0;

            for (Types::U32 index = 0; index < AES_BLOCK_BYTES; ++index)
            {
                data[offset + block + index] = transformed[index] ^ tweak[index];
                const Types::U8 nextCarry = tweak[index] >> 7;
                tweak[index] = static_cast<Types::U8>((tweak[index] << 1) | carry);
                carry = nextCarry;
            }

            if (carry != 0) tweak[0] ^= 0x87;
        }
    }

    return true;
}

static Types::U32 TransformBlock(KmOperation& operation, const Crypto::AesKeySchedule& schedule, Types::U8* output);

static bool HoldsLastBlock(const KmOperation& operation)
{
    return operation.padding == Scm::KM_PADDING_PKCS7 && operation.purpose == Scm::KM_PURPOSE_DECRYPT;
}

static Types::U32 BlockCipherTransform(KmOperation& operation, const Crypto::AesKeySchedule& schedule, const Types::U8* input,
                                       Types::U32 length, Types::U8* output)
{
    Types::U32 produced = 0;
    Types::U32 offset = 0;

    while (offset < length)
    {
        if (operation.blockLength == AES_BLOCK_BYTES) produced += TransformBlock(operation, schedule, output + produced);

        const Types::U32 room = AES_BLOCK_BYTES - operation.blockLength;
        const Types::U32 taken = (length - offset) < room ? (length - offset) : room;

        std::memcpy(operation.block + operation.blockLength, input + offset, taken);
        operation.blockLength += taken;
        offset += taken;

        if (operation.blockLength != AES_BLOCK_BYTES) continue;
        if (HoldsLastBlock(operation) && offset == length) break;

        produced += TransformBlock(operation, schedule, output + produced);
    }

    return produced;
}

static void CtrIncrementCounter(Types::U8* counter)
{
    for (int index = static_cast<int>(AES_BLOCK_BYTES) - 1; index >= 0; --index)
    {
        counter[index] = static_cast<Types::U8>(counter[index] + 1u);
        if (counter[index] != 0) break;
    }
}

static Types::U32 TransformBlock(KmOperation& operation, const Crypto::AesKeySchedule& schedule, Types::U8* output)
{
    {
        Types::U8 transformed[AES_BLOCK_BYTES];

        if (operation.blockMode == Scm::KM_BLOCK_MODE_CTR)
        {
            Types::U8 keystream[AES_BLOCK_BYTES];

            Crypto::AesEncryptBlock(schedule, operation.counter, keystream);
            CtrIncrementCounter(operation.counter);

            for (Types::U32 index = 0; index < AES_BLOCK_BYTES; ++index)
            {
                transformed[index] = static_cast<Types::U8>(operation.block[index] ^ keystream[index]);
            }
        }
        else if (operation.purpose == Scm::KM_PURPOSE_ENCRYPT)
        {
            Types::U8 staged[AES_BLOCK_BYTES];

            for (Types::U32 index = 0; index < AES_BLOCK_BYTES; ++index)
            {
                const Types::U8 chain = operation.blockMode == Scm::KM_BLOCK_MODE_CBC ? operation.counter[index] : 0;

                staged[index] = static_cast<Types::U8>(operation.block[index] ^ chain);
            }

            Crypto::AesEncryptBlock(schedule, staged, transformed);
            std::memcpy(operation.counter, transformed, AES_BLOCK_BYTES);
        }
        else
        {
            Types::U8 staged[AES_BLOCK_BYTES];

            Crypto::AesDecryptBlock(schedule, operation.block, staged);

            for (Types::U32 index = 0; index < AES_BLOCK_BYTES; ++index)
            {
                const Types::U8 chain = operation.blockMode == Scm::KM_BLOCK_MODE_CBC ? operation.counter[index] : 0;

                transformed[index] = static_cast<Types::U8>(staged[index] ^ chain);
            }

            std::memcpy(operation.counter, operation.block, AES_BLOCK_BYTES);
        }

        std::memcpy(output, transformed, AES_BLOCK_BYTES);
        operation.dataLength += AES_BLOCK_BYTES;
        operation.blockLength = 0;
    }

    return AES_BLOCK_BYTES;
}

static Types::I32 FinishPkcs7(KmOperation& operation, const Crypto::AesKeySchedule& schedule, Types::U8* output, Types::U32& produced)
{
    if (operation.purpose == Scm::KM_PURPOSE_ENCRYPT)
    {
        const Types::U32 pad = AES_BLOCK_BYTES - operation.blockLength;

        std::memset(operation.block + operation.blockLength, static_cast<int>(pad), pad);
        operation.blockLength = AES_BLOCK_BYTES;
        produced += TransformBlock(operation, schedule, output);

        return Scm::KEYMINT_ERROR_OK;
    }

    if (operation.blockLength != AES_BLOCK_BYTES) return Scm::KEYMINT_ERROR_INVALID_INPUT_LENGTH;

    TransformBlock(operation, schedule, output);

    const Types::U32 pad = output[AES_BLOCK_BYTES - 1];
    Types::U32 bad = pad == 0 || pad > AES_BLOCK_BYTES ? 1u : 0u;

    for (Types::U32 index = 0; index < AES_BLOCK_BYTES && bad == 0; ++index)
    {
        if (index >= AES_BLOCK_BYTES - pad && output[index] != pad) bad = 1;
    }

    if (bad != 0)
    {
        Crypto::SecureZero(output, AES_BLOCK_BYTES);

        return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
    }

    produced += AES_BLOCK_BYTES - pad;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::U32 CtrFlushTail(KmOperation& operation, const Crypto::AesKeySchedule& schedule, Types::U8* output)
{
    if (operation.blockLength == 0) return 0;

    Types::U8 keystream[AES_BLOCK_BYTES];
    const Types::U32 tailLength = operation.blockLength;

    Crypto::AesEncryptBlock(schedule, operation.counter, keystream);
    CtrIncrementCounter(operation.counter);

    for (Types::U32 index = 0; index < tailLength; ++index)
    {
        output[index] = static_cast<Types::U8>(operation.block[index] ^ keystream[index]);
    }

    operation.blockLength = 0;

    return tailLength;
}

struct KmIndata
{
    Types::I64 version;
    Types::I64 keymasterVersion;
    Types::I64 command;
    Types::I64 processId;
    bool hasInt0;
    bool hasLong0;
    bool hasLong1;
    bool hasParams;
    Types::U64 int0;
    Types::U64 long0;
    Types::U64 long1;
    DerValue bin0;
    DerValue bin1;
    DerValue bin2;
    DerValue key;
};

struct KmOutdata
{
    Types::I64 error;
    bool hasInt0;
    bool hasLong0;
    bool hasBin0;
    bool hasBin1;
    bool hasParams;
    Types::U64 int0;
    Types::U64 long0;
    Types::U32 bin0Length;
    Types::U32 bin1Length;
};

static constexpr Types::U32 KEYMINT_OUTPUT_CAPACITY = 98304;
static constexpr Types::U32 KEYMINT_MAX_OPERATION_INPUT = KEYMINT_OUTPUT_CAPACITY - 64;

static KmParamSet gRequestParams;
static KmParamSet gAttestParams;
static KmParamSet gKeyCharacteristics;
static KmParamSet gResponseParams;
static Types::U8 gKeyMintBin0[KEYMINT_OUTPUT_CAPACITY];
static Types::U8 gKeyMintBin1[Scm::KEYMINT_MAX_BLOB_BYTES + Scm::SHA256_DIGEST_BYTES];

static void ClearDerValue(DerValue& value)
{
    value.present = false;
    value.data = nullptr;
    value.length = 0;
}

static bool ParseKmIndata(const Types::U8* der, Types::U32 length, KmIndata& request, KmParamSet& params)
{
    DerCursor reader;

    request.hasInt0 = false;
    request.hasLong0 = false;
    request.hasLong1 = false;
    request.hasParams = false;
    request.int0 = 0;
    request.long0 = 0;
    request.long1 = 0;
    ClearDerValue(request.bin0);
    ClearDerValue(request.bin1);
    ClearDerValue(request.bin2);
    ClearDerValue(request.key);
    ParamsClear(params);
    ParamsClear(gAttestParams);

    if (!DerOpenSequence(der, length, ASN1_SEQUENCE, reader)) return false;

    Types::U8 identifier = 0;
    DerValue value;

    if (!DerNext(reader, identifier, value) || identifier != ASN1_INTEGER) return false;
    if (!DerReadInteger(value, request.version)) return false;
    if (!DerNext(reader, identifier, value) || identifier != ASN1_INTEGER) return false;
    if (!DerReadInteger(value, request.keymasterVersion)) return false;
    if (!DerNext(reader, identifier, value) || identifier != ASN1_INTEGER) return false;
    if (!DerReadInteger(value, request.command)) return false;
    if (!DerNext(reader, identifier, value) || identifier != ASN1_INTEGER) return false;
    if (!DerReadInteger(value, request.processId)) return false;

    while (DerNext(reader, identifier, value))
    {
        if (!DerIsContext(identifier)) continue;

        const Types::U32 number = DerContextTagNumber(identifier);
        Types::I64 decoded = 0;

        if (number == KM_INDATA_TAG_INT0 && DerReadTaggedInteger(value, ASN1_INTEGER, decoded))
        {
            request.int0 = static_cast<Types::U64>(decoded);
            request.hasInt0 = true;
        }
        else if (number == KM_INDATA_TAG_LONG0 && DerReadTaggedInteger(value, ASN1_INTEGER, decoded))
        {
            request.long0 = static_cast<Types::U64>(decoded);
            request.hasLong0 = true;
        }
        else if (number == KM_INDATA_TAG_LONG1 && DerReadTaggedInteger(value, ASN1_INTEGER, decoded))
        {
            request.long1 = static_cast<Types::U64>(decoded);
            request.hasLong1 = true;
        }
        else if (number == KM_INDATA_TAG_BIN0)
        {
            DerReadTaggedOctets(value, request.bin0);
        }
        else if (number == KM_INDATA_TAG_BIN1)
        {
            DerReadTaggedOctets(value, request.bin1);
        }
        else if (number == KM_INDATA_TAG_BIN2)
        {
            DerReadTaggedOctets(value, request.bin2);
        }
        else if (number == KM_INDATA_TAG_KEY)
        {
            DerReadTaggedOctets(value, request.key);
        }
        else if (number == KM_INDATA_TAG_PARAMS)
        {
            DerCursor inner;

            if (DerEnter(value, ASN1_SET, inner))
            {
                const Types::U32 setLength = static_cast<Types::U32>(inner.end - inner.cursor);

                request.hasParams = ParseKmParamSetBody(inner.cursor, setLength, params);

                if (!request.hasParams)
                {
                    LOG_ERROR(Log::Category::Smc,
                              "scm: keymint command %lld sent a %u byte parameter set that stopped parsing after %u of %u "
                              "parameters and %u of %u arena bytes, and the command will be answered from the truncated set",
                              static_cast<long long>(request.command), setLength, params.count, Scm::KEYMINT_MAX_PARAMS,
                              params.arenaUsed, Scm::KEYMINT_PARAM_ARENA_BYTES);
                }
            }
        }
        else if (number == KM_INDATA_TAG_ATTEST_PARAMS)
        {
            DerCursor inner;

            if (DerEnter(value, ASN1_SET, inner))
            {
                ParseKmParamSetBody(inner.cursor, static_cast<Types::U32>(inner.end - inner.cursor), gAttestParams);
            }
        }
    }

    return true;
}

static Types::U32 BuildKmOutdata(Types::U8* out, Types::U32 capacity, Types::I64 version, Types::I64 command,
                                 Types::I64 processId, const KmOutdata& response, const KmParamSet& params)
{
    static Types::U8 body[KM_OUTDATA_BODY_CAPACITY];
    Types::U8 content[KM_DER_INTEGER_CAPACITY];
    Types::U32 bodyLength = 0;
    Types::U32 written = 0;

    const Types::I64 header[4] = { version, command, processId, response.error };

    for (Types::U32 index = 0; index < 4; ++index)
    {
        const Types::U32 contentLength = DerIntegerContent(content, header[index]);

        written = Asn1PutTlv(body + bodyLength, sizeof(body) - bodyLength, ASN1_INTEGER, content, contentLength);

        if (written == 0) return 0;

        bodyLength += written;
    }

    for (Types::U32 field = 0; field < 2; ++field)
    {
        const bool present = field == 0 ? response.hasInt0 : response.hasLong0;

        if (!present) continue;

        const Types::U64 value = field == 0 ? response.int0 : response.long0;
        const Types::U32 number = field == 0 ? KM_OUTDATA_TAG_INT0 : KM_OUTDATA_TAG_LONG0;
        Types::U8 inner[KM_DER_INTEGER_CAPACITY + 4];
        const Types::U32 contentLength = DerIntegerContent(content, static_cast<Types::I64>(value));
        const Types::U32 innerLength = Asn1PutTlv(inner, sizeof(inner), ASN1_INTEGER, content, contentLength);

        if (innerLength == 0) return 0;

        written = Asn1PutTlv(body + bodyLength, sizeof(body) - bodyLength,
                             static_cast<Types::U8>(ASN1_CONTEXT_CONSTRUCTED | number), inner, innerLength);

        if (written == 0) return 0;

        bodyLength += written;
    }

    if (response.hasBin0)
    {
        static Types::U8 inner[KEYMINT_OUTPUT_CAPACITY + 16];
        const Types::U32 innerLength = Asn1PutTlv(inner, sizeof(inner), ASN1_OCTET_STRING, gKeyMintBin0,
                                                  response.bin0Length);

        if (innerLength == 0) return 0;

        written = Asn1PutTlv(body + bodyLength, sizeof(body) - bodyLength,
                             static_cast<Types::U8>(ASN1_CONTEXT_CONSTRUCTED | KM_OUTDATA_TAG_BIN0), inner, innerLength);

        if (written == 0) return 0;

        bodyLength += written;
    }

    if (response.hasBin1)
    {
        Types::U8 inner[Scm::KEYMINT_MAX_BLOB_BYTES + Scm::SHA256_DIGEST_BYTES + 16];
        const Types::U32 innerLength = Asn1PutTlv(inner, sizeof(inner), ASN1_OCTET_STRING, gKeyMintBin1,
                                                  response.bin1Length);

        if (innerLength == 0) return 0;

        written = Asn1PutTlv(body + bodyLength, sizeof(body) - bodyLength,
                             static_cast<Types::U8>(ASN1_CONTEXT_CONSTRUCTED | KM_OUTDATA_TAG_BIN1), inner, innerLength);

        if (written == 0) return 0;

        bodyLength += written;
    }

    if (response.hasParams)
    {
        Types::U8 inner[KM_PARAMS_CAPACITY + 16];
        const Types::U32 innerLength = BuildKmParamSet(inner, sizeof(inner), params);

        if (innerLength == 0) return 0;

        written = Asn1PutTlv(body + bodyLength, sizeof(body) - bodyLength,
                             static_cast<Types::U8>(ASN1_CONTEXT_CONSTRUCTED | KM_OUTDATA_TAG_PARAMS), inner, innerLength);

        if (written == 0) return 0;

        bodyLength += written;
    }

    return Asn1PutTlv(out, capacity, ASN1_SEQUENCE, body, bodyLength);
}

static bool AlgorithmKeySizeAllowed(Types::U32 algorithm, Types::U64 keySizeBits)
{
    if (algorithm == Scm::KM_ALGORITHM_AES)
    {
        return keySizeBits == 128 || keySizeBits == 192 || keySizeBits == 256;
    }

    if (algorithm == Scm::KM_ALGORITHM_HMAC)
    {
        if (keySizeBits < 64 || keySizeBits > 512) return false;

        return keySizeBits % 8 == 0;
    }

    return false;
}

static bool BuildGeneratedCharacteristics(const KmParamSet& request, KmParamSet& characteristics)
{
    ParamsClear(characteristics);

    for (Types::U32 index = 0; index < request.count; ++index)
    {
        const Types::U32 tag = request.params[index].tag;

        if (KmTagIsHidden(tag)) continue;
        if (KmTagIsAttestation(tag)) continue;
        if (KmTagIsProvisioning(tag)) continue;
        if (tag == Scm::KM_TAG_ORIGIN) continue;

        if (!ParamsCopy(characteristics, request, index)) return false;
    }

    if (!ParamsAddInteger(characteristics, Scm::KM_TAG_ORIGIN, Scm::KM_ORIGIN_GENERATED)) return false;

    if (ParamsFind(characteristics, Scm::KM_TAG_OS_VERSION) == nullptr)
    {
        if (!ParamsAddInteger(characteristics, Scm::KM_TAG_OS_VERSION, gReportedOsVersion)) return false;
    }

    if (ParamsFind(characteristics, Scm::KM_TAG_OS_PATCHLEVEL) == nullptr)
    {
        if (!ParamsAddInteger(characteristics, Scm::KM_TAG_OS_PATCHLEVEL, gReportedOsPatchlevel)) return false;
    }

    if (ParamsFind(characteristics, Scm::KM_TAG_VENDOR_PATCHLEVEL) == nullptr)
    {
        if (!ParamsAddInteger(characteristics, Scm::KM_TAG_VENDOR_PATCHLEVEL, gReportedVendorPatchlevel)) return false;
    }

    if (ParamsFind(characteristics, Scm::KM_TAG_BOOT_PATCHLEVEL) == nullptr)
    {
        const Types::U32 measured = VerifiedBoot::Current().bootPatchLevel;
        const bool configured = gReportedBootPatchlevel != Scm::KEYMINT_BOOT_PATCHLEVEL;
        const Types::U64 level = configured || measured == 0 ? gReportedBootPatchlevel : measured;

        if (!ParamsAddInteger(characteristics, Scm::KM_TAG_BOOT_PATCHLEVEL, level)) return false;
    }

    return true;
}

static void AdoptHostPatchlevels(const KmParamSet& request)
{
    gReportedOsVersion = ParamsIntegerOr(request, Scm::KM_TAG_OS_VERSION, gReportedOsVersion);
    gReportedOsPatchlevel = ParamsIntegerOr(request, Scm::KM_TAG_OS_PATCHLEVEL, gReportedOsPatchlevel);
    gReportedVendorPatchlevel = ParamsIntegerOr(request, Scm::KM_TAG_VENDOR_PATCHLEVEL, gReportedVendorPatchlevel);
    gReportedBootPatchlevel = ParamsIntegerOr(request, Scm::KM_TAG_BOOT_PATCHLEVEL, gReportedBootPatchlevel);

    LOG_DEBUG(Log::Category::Smc,
              "scm: keymint takes its reported os version %llu, patch level %llu and vendor patch level %llu from the host",
              static_cast<unsigned long long>(gReportedOsVersion), static_cast<unsigned long long>(gReportedOsPatchlevel),
              static_cast<unsigned long long>(gReportedVendorPatchlevel));
}

static Types::I32 StoreGeneratedKey(const Types::U8* key, Types::U32 keyLength, const KmParamSet& characteristics,
                                    KmOutdata& response)
{
    Types::U8 paramsDer[KM_PARAMS_CAPACITY];
    const Types::U32 paramsLength = BuildKmParamSet(paramsDer, sizeof(paramsDer), characteristics);

    if (paramsLength == 0) return Scm::KEYMINT_ERROR_UNKNOWN;

    Types::U32 blobLength = 0;

    if (!KeyBlobPack(key, keyLength, paramsDer, paramsLength, gKeyMintBin1, Scm::KEYMINT_MAX_BLOB_BYTES, blobLength))
    {
        return Scm::KEYMINT_ERROR_UNKNOWN;
    }

    response.hasBin1 = true;
    response.bin1Length = blobLength;
    response.hasParams = true;

    return Scm::KEYMINT_ERROR_OK;
}

struct AsymmetricKey
{
    Types::U32 algorithm;
    KeyFormats::EcKey ec;
    Rsa::PrivateKey rsa;
};

static Crypto::Drbg gAsymmetricDrbg;
static bool gAsymmetricDrbgReady = false;
static AsymmetricKey gAsymmetricKey;
static X509::Signer gCertificateSigner;
static KmParamSet gAttestationKeyParams;
static Attestation::Param gAttestationParams[Attestation::MAX_PARAMS];
static Types::U8 gAttestationKeyMaterial[Scm::KEYMINT_MAX_KEY_BYTES];
static Types::U8 gKeyDescription[Attestation::MAX_DESCRIPTION_BYTES];

static Crypto::Drbg& AsymmetricDrbg()
{
    if (gAsymmetricDrbgReady) return gAsymmetricDrbg;

    Types::U8 entropy[Scm::KEYMINT_DRBG_ENTROPY_BYTES];

    if (!Crypto::HostEntropy(entropy, sizeof(entropy))) FillRandom(entropy, sizeof(entropy));

    Crypto::DrbgInstantiate(gAsymmetricDrbg, entropy, sizeof(entropy), nullptr, 0);
    gAsymmetricDrbgReady = true;

    return gAsymmetricDrbg;
}

static bool IsAsymmetric(Types::U64 algorithm)
{
    return algorithm == Scm::KM_ALGORITHM_EC || algorithm == Scm::KM_ALGORITHM_RSA;
}

static bool SelectEcCurve(const KmParamSet& params, Ec::Curve& curve)
{
    Types::U64 value = 0;

    if (ParamsInteger(params, Scm::KM_TAG_EC_CURVE, value))
    {
        if (value > Scm::KM_EC_CURVE_P521) return false;

        curve = static_cast<Ec::Curve>(value);

        return true;
    }

    const Types::U64 bits = ParamsIntegerOr(params, Scm::KM_TAG_KEY_SIZE, 0);

    for (Types::U32 index = 0; index <= Scm::KM_EC_CURVE_P521; ++index)
    {
        const Ec::Curve candidate = static_cast<Ec::Curve>(index);

        if (Ec::OrderBits(candidate) != bits) continue;

        curve = candidate;

        return true;
    }

    return false;
}

static bool RequestBytes(const KmParamSet& request, Types::U32 tag, const Types::U8*& data, Types::U32& length)
{
    const KmParamSet* sets[] = { &request, &gAttestParams };

    for (const KmParamSet* set : sets)
    {
        const KmParam* param = ParamsFind(*set, tag);

        if (param == nullptr || !param->hasBytes || param->bytesLength == 0) continue;

        data = set->arena + param->bytesOffset;
        length = param->bytesLength;

        return true;
    }

    return false;
}

static bool RequestBytesAllowEmpty(const KmParamSet& request, Types::U32 tag, const Types::U8*& data, Types::U32& length)
{
    const KmParamSet* sets[] = { &request, &gAttestParams };

    for (const KmParamSet* set : sets)
    {
        const KmParam* param = ParamsFind(*set, tag);

        if (param == nullptr || !param->hasBytes) continue;

        data = param->bytesLength != 0 ? set->arena + param->bytesOffset : nullptr;
        length = param->bytesLength;

        return true;
    }

    return false;
}

static bool DecodeAsymmetricKey(Types::U32 algorithm, const Types::U8* der, Types::U32 length, AsymmetricKey& key)
{
    key.algorithm = algorithm;

    if (algorithm == Scm::KM_ALGORITHM_EC) return KeyFormats::DecodeEcPrivate(der, length, false, Ec::Curve::P256, key.ec);
    if (algorithm == Scm::KM_ALGORITHM_RSA) return KeyFormats::DecodeRsaPrivate(der, length, key.rsa);

    return false;
}

static bool EncodeAsymmetricPublicInfo(const AsymmetricKey& key, Types::U8* output, Types::U32 capacity, Types::U32& length)
{
    if (key.algorithm == Scm::KM_ALGORITHM_EC)
    {
        return KeyFormats::EncodeEcPublicInfo(key.ec.curve, key.ec.publicPoint, output, capacity, length);
    }

    static Rsa::PublicKey publicKey;

    Rsa::PublicFromPrivate(key.rsa, publicKey);

    return KeyFormats::EncodeRsaPublicInfo(publicKey, output, capacity, length);
}

static void SignerFromKey(const AsymmetricKey& key, X509::Signer& signer)
{
    signer.type = key.algorithm == Scm::KM_ALGORITHM_EC ? X509::SignerType::Ec : X509::SignerType::Rsa;
    signer.ec = key.ec;
    signer.rsa = key.rsa;
}

static bool CompleteAsymmetricCharacteristics(Types::U64 algorithm, Types::U32 keyBits, Ec::Curve curve, Types::U64 exponent,
                                              KmParamSet& characteristics)
{
    if (ParamsFind(characteristics, Scm::KM_TAG_KEY_SIZE) == nullptr)
    {
        if (!ParamsAddInteger(characteristics, Scm::KM_TAG_KEY_SIZE, keyBits)) return false;
    }

    if (algorithm == Scm::KM_ALGORITHM_EC)
    {
        if (ParamsFind(characteristics, Scm::KM_TAG_EC_CURVE) != nullptr) return true;

        return ParamsAddInteger(characteristics, Scm::KM_TAG_EC_CURVE, static_cast<Types::U64>(curve));
    }

    if (ParamsFind(characteristics, Scm::KM_TAG_RSA_PUBLIC_EXPONENT) != nullptr) return true;

    return ParamsAddInteger(characteristics, Scm::KM_TAG_RSA_PUBLIC_EXPONENT, exponent);
}

static bool LoadAttestationKey(const KmParamSet& request, Types::U32 algorithm, X509::Signer& signer, Types::U32& certificateTag)
{
    const bool preferEc = algorithm == Scm::KM_ALGORITHM_EC;
    const Types::U32 keyTags[] = { preferEc ? Scm::KM_TAG_SAMSUNG_GAK_EC : Scm::KM_TAG_SAMSUNG_GAK_RSA,
                                   preferEc ? Scm::KM_TAG_SAMSUNG_GAK_RSA : Scm::KM_TAG_SAMSUNG_GAK_EC };

    for (const Types::U32 keyTag : keyTags)
    {
        const Types::U8* blob = nullptr;
        Types::U32 blobLength = 0;
        const Types::U8* certificate = nullptr;
        Types::U32 certificateLength = 0;
        Types::U32 materialLength = 0;
        const Types::U32 chainTag = keyTag == Scm::KM_TAG_SAMSUNG_GAK_EC ? Scm::KM_TAG_SAMSUNG_GAK_EC_CERT
                                                                         : Scm::KM_TAG_SAMSUNG_GAK_RSA_CERT;

        if (!RequestBytes(request, keyTag, blob, blobLength)) continue;
        if (!RequestBytes(request, chainTag, certificate, certificateLength)) continue;
        if (!KeyBlobUnpack(blob, blobLength, gAttestationKeyMaterial, materialLength, gAttestationKeyParams)) continue;

        const Types::U32 keyAlgorithm = static_cast<Types::U32>(ParamsIntegerOr(gAttestationKeyParams, Scm::KM_TAG_ALGORITHM, 0));

        if (!DecodeAsymmetricKey(keyAlgorithm, gAttestationKeyMaterial, materialLength, gAsymmetricKey)) continue;

        SignerFromKey(gAsymmetricKey, signer);
        certificateTag = chainTag;

        return true;
    }

    return false;
}

static Types::I32 LoadCallerAttestKey(const KmParamSet& request, const Types::U8* blob, Types::U32 blobLength, X509::Signer& signer,
                                      X509::Fields& fields)
{
    Types::U32 materialLength = 0;

    if (!KeyBlobUnpack(blob, blobLength, gAttestationKeyMaterial, materialLength, gAttestationKeyParams))
        return Scm::KEYMINT_ERROR_INVALID_KEY_BLOB;
    if (!ParamsHasValue(gAttestationKeyParams, Scm::KM_TAG_PURPOSE, Scm::KM_PURPOSE_ATTEST_KEY))
        return Scm::KEYMINT_ERROR_INCOMPATIBLE_PURPOSE;

    const Types::U32 keyAlgorithm = static_cast<Types::U32>(ParamsIntegerOr(gAttestationKeyParams, Scm::KM_TAG_ALGORITHM, 0));

    if (!DecodeAsymmetricKey(keyAlgorithm, gAttestationKeyMaterial, materialLength, gAsymmetricKey))
        return Scm::KEYMINT_ERROR_INVALID_KEY_BLOB;
    if (!RequestBytes(request, Scm::KM_TAG_SAMSUNG_ATTEST_ISSUER, fields.issuer, fields.issuerLength) || fields.issuerLength == 0)
        return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;

    SignerFromKey(gAsymmetricKey, signer);

    return Scm::KEYMINT_ERROR_OK;
}

static void AppendAttestationParam(const KmParamSet& set, Types::U32 index, Types::U32& count)
{
    if (count >= Attestation::MAX_PARAMS) return;

    const KmParam& param = set.params[index];

    if (!Attestation::TagIsListed(param.tag)) return;

    Attestation::Param& target = gAttestationParams[count];

    target.tag = param.tag;
    target.integer = param.integer;
    target.hasBytes = param.hasBytes;
    target.bytes = param.hasBytes ? set.arena + param.bytesOffset : nullptr;
    target.length = param.hasBytes ? param.bytesLength : 0;
    ++count;
}

static bool BuildAttestationExtension(const KmParamSet& characteristics, const KmParamSet& request, const Types::U8* challenge,
                                      Types::U32 challengeLength, Types::U32& length)
{
    Types::U32 count = 0;

    for (Types::U32 index = 0; index < characteristics.count; ++index) AppendAttestationParam(characteristics, index, count);

    for (Types::U32 index = 0; index < request.count; ++index)
    {
        const Types::U32 tag = request.params[index].tag;

        if (tag != Scm::KM_TAG_ATTESTATION_APPLICATION_ID && tag != Scm::KM_TAG_CREATION_DATETIME && !KmTagIsDeviceId(tag)) continue;
        if (ParamsFind(characteristics, tag) != nullptr) continue;

        AppendAttestationParam(request, index, count);
    }

    Attestation::Description description = {};

    description.challenge = challenge;
    description.challengeLength = challengeLength;
    description.params = gAttestationParams;
    description.count = count;
    description.securityLevel = gStrongBoxDomain ? Attestation::SECURITY_LEVEL_STRONGBOX : Attestation::SECURITY_LEVEL_TRUSTED_ENVIRONMENT;
    description.attestationVersion = gStrongBoxDomain ? Attestation::KEYMASTER4_ATTESTATION_VERSION : Attestation::VERSION;
    description.keymasterVersion = gStrongBoxDomain ? Attestation::KEYMASTER4_VERSION : Attestation::VERSION;
    description.rootOfTrust.bootKey = VerifiedBoot::BootKey();
    description.rootOfTrust.bootKeyLength = VerifiedBoot::DIGEST_BYTES;
    description.rootOfTrust.bootHash = VerifiedBoot::BootHash();
    description.rootOfTrust.bootHashLength = VerifiedBoot::DIGEST_BYTES;
    description.rootOfTrust.deviceLocked = VerifiedBoot::Locked();
    description.rootOfTrust.bootState = VerifiedBoot::BootState();

    return Attestation::BuildKeyDescription(description, gKeyDescription, sizeof(gKeyDescription), length);
}

static KmParamSet gDeviceIdParams;
static KmParamSet gDeviceIdWrapped;
static KmParamSet gDeviceIdScratch;

static void DeviceIdsKey(Types::U8* key)
{
    const Types::U8* label = reinterpret_cast<const Types::U8*>(Scm::KM_DEVICE_IDS_KEY_LABEL);
    Sha256Context context;

    HmacSha256Start(context, gMasterKey, Scm::KEYMINT_MASTER_KEY_BYTES);
    Sha256Update(context, label, std::strlen(Scm::KM_DEVICE_IDS_KEY_LABEL));
    HmacSha256Finish(context, gMasterKey, Scm::KEYMINT_MASTER_KEY_BYTES, key);
}

static void DeviceIdMac(const Types::U8* key, const Types::U8* data, Types::U32 length, Types::U8* mac)
{
    Sha256Context context;

    HmacSha256Start(context, key, Scm::SHA256_DIGEST_BYTES);
    if (length != 0) Sha256Update(context, data, length);
    HmacSha256Finish(context, key, Scm::SHA256_DIGEST_BYTES, mac);
}

static bool DeviceIdsMacOfParams(const Types::U8* key, const KmParamSet& idParams, Types::U8* mac)
{
    Types::U8 joined[DeviceIds::SLOT_COUNT * Scm::SHA256_DIGEST_BYTES];
    Types::U32 joinedLength = 0;

    for (Types::U32 slot = 0; slot < DeviceIds::SLOT_COUNT; ++slot)
    {
        const KmParam* param = ParamsFind(idParams, Scm::KM_TAG_SAMSUNG_DEVICE_ID_FIRST + slot);

        if (param == nullptr || !param->hasBytes) continue;
        if (param->bytesLength != Scm::SHA256_DIGEST_BYTES) return false;

        std::memcpy(joined + joinedLength, idParams.arena + param->bytesOffset, Scm::SHA256_DIGEST_BYTES);
        joinedLength += Scm::SHA256_DIGEST_BYTES;
    }

    if (joinedLength == 0) return false;

    DeviceIdMac(key, joined, joinedLength, mac);

    return true;
}

static Types::U32 PutContextSet(Types::U8* out, Types::U32 capacity, Types::U32 number, const KmParamSet& set)
{
    Types::U8 encoded[KM_PARAMS_CAPACITY];
    const Types::U32 length = BuildKmParamSet(encoded, sizeof(encoded), set);

    if (length == 0) return 0;

    return Asn1PutTlv(out, capacity, static_cast<Types::U8>(ASN1_CONTEXT_CONSTRUCTED | number), encoded, length);
}

static bool ParseDeviceIds(const Types::U8* blob, Types::U32 length, Types::I64& version, DerValue& mac, KmParamSet& idParams,
                           KmParamSet& wrapped)
{
    DerCursor reader;
    Types::U8 identifier = 0;
    DerValue value;

    ParamsClear(idParams);
    ParamsClear(wrapped);

    if (!DerOpenSequence(blob, length, ASN1_SEQUENCE, reader)) return false;
    if (!DerNext(reader, identifier, value) || identifier != ASN1_INTEGER || !DerReadInteger(value, version)) return false;
    if (!DerNext(reader, identifier, mac) || identifier != ASN1_OCTET_STRING) return false;

    while (DerNext(reader, identifier, value))
    {
        if (!DerIsContext(identifier)) continue;

        DerCursor inner;
        const Types::U32 number = DerContextTagNumber(identifier);

        if (number > 1) continue;
        if (!DerEnter(value, ASN1_SET, inner)) return false;
        if (!ParseKmParamSetBody(inner.cursor, static_cast<Types::U32>(inner.end - inner.cursor), number == 0 ? idParams : wrapped))
            return false;
    }

    return true;
}

static Types::U32 DeviceIdSlotFor(Types::U32 tag, Types::U32 choice)
{
    static const Types::U32 PRIMARY[Scm::KM_DEVICE_ID_REQUEST_TAGS] = {
        static_cast<Types::U32>(DeviceIds::Slot::Brand),   static_cast<Types::U32>(DeviceIds::Slot::Device),
        static_cast<Types::U32>(DeviceIds::Slot::Product), static_cast<Types::U32>(DeviceIds::Slot::Serial),
        static_cast<Types::U32>(DeviceIds::Slot::Imei),    static_cast<Types::U32>(DeviceIds::Slot::Meid),
        static_cast<Types::U32>(DeviceIds::Slot::Manufacturer), static_cast<Types::U32>(DeviceIds::Slot::Model),
    };
    const Types::U32 imeiTag = Scm::KM_TAG_ATTESTATION_ID_BRAND + static_cast<Types::U32>(DeviceIds::Slot::Serial) + 1;

    if (tag == imeiTag || tag == Scm::KM_TAG_ATTESTATION_ID_SECOND_IMEI)
    {
        if (choice == 0) return static_cast<Types::U32>(DeviceIds::Slot::Imei);
        if (choice == 1) return static_cast<Types::U32>(DeviceIds::Slot::SecondImei);

        return Scm::KM_DEVICE_ID_NO_SLOT;
    }

    if (choice != 0 || tag < Scm::KM_TAG_ATTESTATION_ID_BRAND || tag > Scm::KM_TAG_ATTESTATION_ID_MODEL) return Scm::KM_DEVICE_ID_NO_SLOT;

    return PRIMARY[tag - Scm::KM_TAG_ATTESTATION_ID_BRAND];
}

static void LogDeviceIdMismatch(Types::U32 tag, const Types::U8* requested, Types::U32 requestedLength, const KmParamSet& wrapped)
{
    Types::U8 saved[DeviceIds::MAX_VALUE_BYTES] = {};
    Types::U32 savedLength = 0;
    const Types::U32 slot = DeviceIdSlotFor(tag, 0);
    const KmParam* param = slot == Scm::KM_DEVICE_ID_NO_SLOT ? nullptr : ParamsFind(wrapped, Scm::KM_TAG_SAMSUNG_DEVICE_ID_FIRST + slot);

    if (param != nullptr && param->hasBytes)
    {
        Types::U8 plain[Scm::KEYMINT_MAX_KEY_BYTES];
        Types::U32 plainLength = 0;

        if (KeyBlobUnpack(wrapped.arena + param->bytesOffset, param->bytesLength, plain, plainLength, gDeviceIdScratch))
        {
            savedLength = plainLength < sizeof(saved) - 1 ? plainLength : static_cast<Types::U32>(sizeof(saved) - 1);
            std::memcpy(saved, plain, savedLength);
        }
    }

    LOG_WARN(Log::Category::Smc, "scm: keymint device id mismatched, tag 0x%x requested \"%.*s\" but the provisioned id is \"%s\"", tag,
             static_cast<int>(requestedLength), reinterpret_cast<const char*>(requested), reinterpret_cast<const char*>(saved));
}

static Types::I32 CheckAttestationIds(const KmParamSet& request)
{
    bool requested = false;

    for (Types::U32 index = 0; index < request.count; ++index)
    {
        if (KmTagIsDeviceId(request.params[index].tag)) requested = true;
    }

    if (!requested) return Scm::KEYMINT_ERROR_OK;

    const Types::U8* blob = nullptr;
    Types::U32 blobLength = 0;
    Types::I64 version = 0;
    DerValue storedMac = {};
    Types::U8 key[Scm::SHA256_DIGEST_BYTES];
    Types::U8 mac[Scm::SHA256_DIGEST_BYTES];

    if (!RequestBytes(request, Scm::KM_TAG_SAMSUNG_DEVICE_IDS, blob, blobLength))
    {
        LOG_WARN(Log::Category::Smc, "scm: keymint was asked to attest device ids but no provisioned device ids came with the request");
        return Scm::KEYMINT_ERROR_CANNOT_ATTEST_IDS;
    }

    if (!ParseDeviceIds(blob, blobLength, version, storedMac, gDeviceIdParams, gDeviceIdWrapped) ||
        version != Scm::KM_DEVICE_IDS_VERSION)
    {
        LOG_WARN(Log::Category::Smc, "scm: keymint could not decode the provisioned device ids record");
        return Scm::KEYMINT_ERROR_CANNOT_ATTEST_IDS;
    }

    DeviceIdsKey(key);

    if (!DeviceIdsMacOfParams(key, gDeviceIdParams, mac) || storedMac.length != sizeof(mac) || std::memcmp(storedMac.data, mac, sizeof(mac)) != 0)
    {
        LOG_WARN(Log::Category::Smc, "scm: keymint rejected the provisioned device ids, their hmac does not match");
        return Scm::KEYMINT_ERROR_CANNOT_ATTEST_IDS;
    }

    for (Types::U32 index = 0; index < request.count; ++index)
    {
        const KmParam& param = request.params[index];

        if (!KmTagIsDeviceId(param.tag)) continue;

        const Types::U8* value = param.hasBytes ? request.arena + param.bytesOffset : nullptr;
        const Types::U32 valueLength = param.hasBytes ? param.bytesLength : 0;
        bool matched = false;

        DeviceIdMac(key, value, valueLength, mac);

        for (Types::U32 choice = 0; choice < 2 && !matched; ++choice)
        {
            const Types::U32 slot = DeviceIdSlotFor(param.tag, choice);

            if (slot == Scm::KM_DEVICE_ID_NO_SLOT) continue;

            const KmParam* saved = ParamsFind(gDeviceIdParams, Scm::KM_TAG_SAMSUNG_DEVICE_ID_FIRST + slot);

            matched = saved != nullptr && saved->hasBytes && saved->bytesLength == sizeof(mac) &&
                      std::memcmp(gDeviceIdParams.arena + saved->bytesOffset, mac, sizeof(mac)) == 0;
        }

        if (!matched)
        {
            LogDeviceIdMismatch(param.tag, value, valueLength, gDeviceIdWrapped);
            return Scm::KEYMINT_ERROR_CANNOT_ATTEST_IDS;
        }
    }

    return Scm::KEYMINT_ERROR_OK;
}

static Types::U8 KeyUsageFor(Types::U32 algorithm, const KmParamSet& characteristics)
{
    Types::U8 usage = 0;

    if (ParamsHasValue(characteristics, Scm::KM_TAG_PURPOSE, Scm::KM_PURPOSE_SIGN)) usage |= X509::KEY_USAGE_DIGITAL_SIGNATURE;
    if (ParamsHasValue(characteristics, Scm::KM_TAG_PURPOSE, Scm::KM_PURPOSE_AGREE_KEY)) usage |= X509::KEY_USAGE_KEY_AGREEMENT;
    if (ParamsHasValue(characteristics, Scm::KM_TAG_PURPOSE, Scm::KM_PURPOSE_ATTEST_KEY)) usage |= X509::KEY_USAGE_KEY_CERT_SIGN;

    if (algorithm == Scm::KM_ALGORITHM_RSA && (ParamsHasValue(characteristics, Scm::KM_TAG_PURPOSE, Scm::KM_PURPOSE_ENCRYPT) ||
                                               ParamsHasValue(characteristics, Scm::KM_TAG_PURPOSE, Scm::KM_PURPOSE_DECRYPT)))
    {
        usage |= X509::KEY_USAGE_KEY_ENCIPHERMENT | X509::KEY_USAGE_DATA_ENCIPHERMENT;
    }

    return usage;
}

static Types::I64 MillisToUnixSeconds(Types::I64 millis)
{
    Types::I64 seconds = millis / 1000;

    if (millis % 1000 < 0) --seconds;

    return seconds;
}

static Types::I32 BuildKeyCertificate(const AsymmetricKey& key, const KmParamSet& request, KmOutdata& response,
                                      KmParamSet& characteristics)
{
    static const Types::U8 DEFAULT_SERIAL[] = { 1 };
    Types::U8 publicInfo[KeyFormats::MAX_PUBLIC_INFO_BYTES];
    Types::U8 defaultSubject[X509::MAX_NAME_BYTES];
    X509::Fields fields = {};
    const Types::U8* challenge = nullptr;
    Types::U32 challengeLength = 0;
    Types::U32 certificateTag = 0;

    if (!EncodeAsymmetricPublicInfo(key, publicInfo, sizeof(publicInfo), fields.publicInfoLength)) return Scm::KEYMINT_ERROR_UNKNOWN;
    if (!RequestBytes(request, Scm::KM_TAG_CERTIFICATE_SUBJECT, fields.subject, fields.subjectLength))
    {
        if (!X509::BuildName("Android Keystore Key", defaultSubject, sizeof(defaultSubject), fields.subjectLength))
        {
            return Scm::KEYMINT_ERROR_UNKNOWN;
        }

        fields.subject = defaultSubject;
    }

    if (!RequestBytes(request, Scm::KM_TAG_CERTIFICATE_SERIAL, fields.serial, fields.serialLength))
    {
        fields.serial = DEFAULT_SERIAL;
        fields.serialLength = sizeof(DEFAULT_SERIAL);
    }

    fields.publicInfo = publicInfo;
    fields.notBefore = MillisToUnixSeconds(static_cast<Types::I64>(ParamsIntegerOr(request, Scm::KM_TAG_CERTIFICATE_NOT_BEFORE, 0)));
    fields.notAfter = MillisToUnixSeconds(static_cast<Types::I64>(
        ParamsIntegerOr(request, Scm::KM_TAG_CERTIFICATE_NOT_AFTER, Scm::KEYMINT_DEFAULT_NOT_AFTER_SECONDS * 1000)));
    fields.keyUsage = KeyUsageFor(key.algorithm, characteristics);
    fields.issuer = fields.subject;
    fields.issuerLength = fields.subjectLength;
    gCertificateSigner.type = X509::SignerType::None;

    const Types::U8* attestKey = nullptr;
    Types::U32 attestKeyLength = 0;
    const bool callerAttestKey = RequestBytes(request, Scm::KM_TAG_SAMSUNG_ATTEST_KEY, attestKey, attestKeyLength) && attestKeyLength != 0;

    if (callerAttestKey && RequestBytesAllowEmpty(request, Scm::KM_TAG_ATTESTATION_CHALLENGE, challenge, challengeLength))
    {
        const Types::I32 loaded = LoadCallerAttestKey(request, attestKey, attestKeyLength, gCertificateSigner, fields);

        if (loaded != Scm::KEYMINT_ERROR_OK) return loaded;

        const Types::I32 ids = CheckAttestationIds(request);

        if (ids != Scm::KEYMINT_ERROR_OK) return ids;
        if (!BuildAttestationExtension(characteristics, request, challenge, challengeLength, fields.attestationLength))
        {
            return Scm::KEYMINT_ERROR_UNKNOWN;
        }

        fields.attestation = gKeyDescription;
    }
    else if (RequestBytesAllowEmpty(request, Scm::KM_TAG_ATTESTATION_CHALLENGE, challenge, challengeLength))
    {
        const Types::U8* intermediate = nullptr;
        Types::U32 intermediateLength = 0;
        const Types::I32 ids = CheckAttestationIds(request);

        if (ids != Scm::KEYMINT_ERROR_OK) return ids;

        if (!LoadAttestationKey(request, key.algorithm, gCertificateSigner, certificateTag))
        {
            LOG_WARN(Log::Category::Smc, "scm: keymint was asked to attest a key but no provisioned attestation key came with the request");

            return Scm::KEYMINT_ERROR_UNKNOWN;
        }

        RequestBytes(request, certificateTag, intermediate, intermediateLength);

        if (!X509::CertificateSubject(intermediate, intermediateLength, fields.issuer, fields.issuerLength))
        {
            return Scm::KEYMINT_ERROR_UNKNOWN;
        }

        if (!BuildAttestationExtension(characteristics, request, challenge, challengeLength, fields.attestationLength))
        {
            return Scm::KEYMINT_ERROR_UNKNOWN;
        }

        fields.attestation = gKeyDescription;
    }
    else if (ParamsHasValue(characteristics, Scm::KM_TAG_PURPOSE, Scm::KM_PURPOSE_SIGN) ||
             ParamsHasValue(characteristics, Scm::KM_TAG_PURPOSE, Scm::KM_PURPOSE_ATTEST_KEY))
    {
        SignerFromKey(key, gCertificateSigner);
    }

    Types::U32 length = 0;

    if (!X509::Build(fields, gCertificateSigner, AsymmetricDrbg(), gKeyMintBin0, sizeof(gKeyMintBin0), length))
    {
        return Scm::KEYMINT_ERROR_UNKNOWN;
    }

    response.hasBin0 = true;
    response.bin0Length = length;

    if (certificateTag == 0) return Scm::KEYMINT_ERROR_OK;

    Types::U32 echoed = 0;
    Types::U32 completed = 0;
    const Keybox::Key& factory =
        certificateTag == Scm::KM_TAG_SAMSUNG_GAK_EC_CERT ? EfsOverlay::CurrentKeybox().ec : EfsOverlay::CurrentKeybox().rsa;
    const Types::U8* leading = nullptr;
    Types::U32 leadingLength = 0;
    const bool sameChain = RequestBytes(request, certificateTag, leading, leadingLength) && factory.certificateCount != 0 &&
                           leadingLength == factory.certificateLengths[0] &&
                           std::memcmp(leading, factory.certificates[0], leadingLength) == 0;

    for (Types::U32 index = 0; index < Scm::KM_SAMSUNG_CHAIN_CERTIFICATES; ++index)
    {
        const Types::U8* certificate = nullptr;
        Types::U32 certificateLength = 0;

        if (RequestBytes(request, certificateTag + index, certificate, certificateLength))
        {
            echoed |= 1u << index;
        }
        else if (sameChain && index < factory.certificateCount)
        {
            certificate = factory.certificates[index];
            certificateLength = factory.certificateLengths[index];
            completed |= 1u << index;
        }
        else
        {
            continue;
        }

        if (!ParamsAddBytes(characteristics, certificateTag + index, certificate, certificateLength)) return Scm::KEYMINT_ERROR_UNKNOWN;
    }

    LOG_INFO(Log::Category::Smc,
             "scm: keymint attested a %s key with the factory %s key, chain slots 0x%x came with the request and 0x%x from the keybox",
             key.algorithm == Scm::KM_ALGORITHM_EC ? "ec" : "rsa", certificateTag == Scm::KM_TAG_SAMSUNG_GAK_EC_CERT ? "ec" : "rsa", echoed,
             completed);

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 FinishAsymmetricKey(const AsymmetricKey& key, const Types::U8* der, Types::U32 derLength, const KmParamSet& request,
                                      KmOutdata& response, KmParamSet& characteristics)
{
    const Types::I32 stored = StoreGeneratedKey(der, derLength, characteristics, response);

    if (stored != Scm::KEYMINT_ERROR_OK) return stored;

    return BuildKeyCertificate(key, request, response, characteristics);
}

static Types::I32 GenerateAsymmetricKey(Types::U64 algorithm, const KmParamSet& request, KmOutdata& response,
                                        KmParamSet& characteristics)
{
    static AsymmetricKey key;
    Types::U8 der[KeyFormats::MAX_PRIVATE_DER_BYTES];
    Types::U32 derLength = 0;
    Types::U32 keyBits = 0;
    Ec::Curve curve = Ec::Curve::P256;
    const Types::U64 exponent = ParamsIntegerOr(request, Scm::KM_TAG_RSA_PUBLIC_EXPONENT, Rsa::DEFAULT_PUBLIC_EXPONENT);

    std::memset(&key, 0, sizeof(key));
    key.algorithm = static_cast<Types::U32>(algorithm);

    if (algorithm == Scm::KM_ALGORITHM_EC)
    {
        if (!SelectEcCurve(request, curve)) return Scm::KEYMINT_ERROR_UNSUPPORTED_EC_CURVE;

        key.ec.curve = curve;

        if (!Ec::GenerateKey(curve, AsymmetricDrbg(), key.ec.privateKey, key.ec.publicPoint)) return Scm::KEYMINT_ERROR_UNKNOWN;
        if (!KeyFormats::EncodeEcPrivate(key.ec, der, sizeof(der), derLength)) return Scm::KEYMINT_ERROR_UNKNOWN;

        keyBits = Ec::OrderBits(curve);
    }
    else
    {
        keyBits = static_cast<Types::U32>(ParamsIntegerOr(request, Scm::KM_TAG_KEY_SIZE, 0));

        if (!Rsa::KeySizeSupported(keyBits)) return Scm::KEYMINT_ERROR_UNSUPPORTED_KEY_SIZE;
        if (!Rsa::GenerateKey(keyBits, exponent, AsymmetricDrbg(), key.rsa)) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
        if (!KeyFormats::EncodeRsaPrivate(key.rsa, der, sizeof(der), derLength)) return Scm::KEYMINT_ERROR_UNKNOWN;
    }

    if (!BuildGeneratedCharacteristics(request, characteristics)) return Scm::KEYMINT_ERROR_UNKNOWN;
    if (!CompleteAsymmetricCharacteristics(algorithm, keyBits, curve, exponent, characteristics)) return Scm::KEYMINT_ERROR_UNKNOWN;

    return FinishAsymmetricKey(key, der, derLength, request, response, characteristics);
}

static Types::I32 ImportAsymmetricKey(Types::U64 algorithm, const KmIndata& request, const KmParamSet& params, KmOutdata& response,
                                      KmParamSet& characteristics)
{
    static AsymmetricKey key;
    Types::U8 der[KeyFormats::MAX_PRIVATE_DER_BYTES];
    Types::U32 derLength = 0;
    KeyFormats::KeyType type = KeyFormats::KeyType::Ec;
    Ec::Curve curve = Ec::Curve::P256;
    const Types::U8* inner = nullptr;
    Types::U32 innerLength = 0;
    Types::U32 keyBits = 0;

    if (request.hasInt0 && request.int0 != Scm::KM_KEY_FORMAT_PKCS8) return Scm::KEYMINT_ERROR_UNSUPPORTED_KEY_FORMAT;
    if (!request.bin0.present) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
    if (!KeyFormats::DecodePkcs8(request.bin0.data, request.bin0.length, type, curve, inner, innerLength))
    {
        return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
    }

    if ((type == KeyFormats::KeyType::Ec) != (algorithm == Scm::KM_ALGORITHM_EC)) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;

    std::memset(&key, 0, sizeof(key));
    key.algorithm = static_cast<Types::U32>(algorithm);

    if (algorithm == Scm::KM_ALGORITHM_EC)
    {
        if (!KeyFormats::DecodeEcPrivate(inner, innerLength, true, curve, key.ec)) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
        if (!KeyFormats::EncodeEcPrivate(key.ec, der, sizeof(der), derLength)) return Scm::KEYMINT_ERROR_UNKNOWN;

        keyBits = Ec::OrderBits(key.ec.curve);
        curve = key.ec.curve;
    }
    else
    {
        if (!KeyFormats::DecodeRsaPrivate(inner, innerLength, key.rsa)) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
        if (!KeyFormats::EncodeRsaPrivate(key.rsa, der, sizeof(der), derLength)) return Scm::KEYMINT_ERROR_UNKNOWN;

        keyBits = key.rsa.bits;
    }

    if (!BuildGeneratedCharacteristics(params, characteristics)) return Scm::KEYMINT_ERROR_UNKNOWN;

    for (Types::U32 index = 0; index < characteristics.count; ++index)
    {
        if (characteristics.params[index].tag == Scm::KM_TAG_ORIGIN) characteristics.params[index].integer = Scm::KM_ORIGIN_IMPORTED;
    }

    const Types::U64 exponent = ParamsIntegerOr(params, Scm::KM_TAG_RSA_PUBLIC_EXPONENT, Rsa::DEFAULT_PUBLIC_EXPONENT);

    if (!CompleteAsymmetricCharacteristics(algorithm, keyBits, curve, exponent, characteristics)) return Scm::KEYMINT_ERROR_UNKNOWN;

    return FinishAsymmetricKey(key, der, derLength, params, response, characteristics);
}

static Types::I32 KeyMintGenerateKey(const KmParamSet& request, KmOutdata& response, KmParamSet& characteristics)
{
    Types::U64 algorithm = 0;

    if (!ParamsInteger(request, Scm::KM_TAG_ALGORITHM, algorithm)) return Scm::KEYMINT_ERROR_UNSUPPORTED_ALGORITHM;

    const Types::U64 keySizeBits = ParamsIntegerOr(request, Scm::KM_TAG_KEY_SIZE, 0);

    if (IsAsymmetric(algorithm)) return GenerateAsymmetricKey(algorithm, request, response, characteristics);

    if (algorithm != Scm::KM_ALGORITHM_AES && algorithm != Scm::KM_ALGORITHM_HMAC)
    {
        LOG_DEBUG(Log::Category::Smc, "scm: keymint cannot generate a key of algorithm %llu, only aes, hmac, ec and rsa are modelled",
                  static_cast<unsigned long long>(algorithm));

        return Scm::KEYMINT_ERROR_UNSUPPORTED_ALGORITHM;
    }

    if (!AlgorithmKeySizeAllowed(static_cast<Types::U32>(algorithm), keySizeBits))
    {
        return Scm::KEYMINT_ERROR_UNSUPPORTED_KEY_SIZE;
    }

    if (algorithm == Scm::KM_ALGORITHM_HMAC)
    {
        if (!ParamsHasValue(request, Scm::KM_TAG_DIGEST, Scm::KM_DIGEST_SHA256)) return Scm::KEYMINT_ERROR_UNSUPPORTED_DIGEST;
        if (ParamsFind(request, Scm::KM_TAG_MIN_MAC_LENGTH) == nullptr) return Scm::KEYMINT_ERROR_UNSUPPORTED_MAC_LENGTH;
    }

    if (!BuildGeneratedCharacteristics(request, characteristics)) return Scm::KEYMINT_ERROR_UNKNOWN;

    Types::U8 key[Scm::KEYMINT_MAX_KEY_BYTES];
    const Types::U32 keyLength = static_cast<Types::U32>(keySizeBits / 8);

    FillRandom(key, keyLength);

    return StoreGeneratedKey(key, keyLength, characteristics, response);
}

static Types::I32 KeyMintImportKey(const KmIndata& request, const KmParamSet& params, KmOutdata& response,
                                   KmParamSet& characteristics)
{
    Types::U64 algorithm = 0;

    if (!ParamsInteger(params, Scm::KM_TAG_ALGORITHM, algorithm)) return Scm::KEYMINT_ERROR_UNSUPPORTED_ALGORITHM;
    if (IsAsymmetric(algorithm)) return ImportAsymmetricKey(algorithm, request, params, response, characteristics);
    if (algorithm != Scm::KM_ALGORITHM_AES && algorithm != Scm::KM_ALGORITHM_HMAC) return Scm::KEYMINT_ERROR_UNSUPPORTED_ALGORITHM;
    if (request.hasInt0 && request.int0 != Scm::KM_KEY_FORMAT_RAW) return Scm::KEYMINT_ERROR_UNSUPPORTED_KEY_FORMAT;
    if (!request.bin0.present) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
    if (request.bin0.length == 0 || request.bin0.length > Scm::KEYMINT_MAX_KEY_BYTES) return Scm::KEYMINT_ERROR_UNSUPPORTED_KEY_SIZE;

    const Types::U64 declaredBits = ParamsIntegerOr(params, Scm::KM_TAG_KEY_SIZE, Types::U64(request.bin0.length) * 8);

    if (declaredBits != Types::U64(request.bin0.length) * 8) return Scm::KEYMINT_ERROR_UNSUPPORTED_KEY_SIZE;
    if (!AlgorithmKeySizeAllowed(static_cast<Types::U32>(algorithm), declaredBits)) return Scm::KEYMINT_ERROR_UNSUPPORTED_KEY_SIZE;
    if (!BuildGeneratedCharacteristics(params, characteristics)) return Scm::KEYMINT_ERROR_UNKNOWN;

    for (Types::U32 index = 0; index < characteristics.count; ++index)
    {
        if (characteristics.params[index].tag != Scm::KM_TAG_ORIGIN) continue;

        characteristics.params[index].integer = Scm::KM_ORIGIN_IMPORTED;
    }

    if (ParamsFind(characteristics, Scm::KM_TAG_KEY_SIZE) == nullptr)
    {
        if (!ParamsAddInteger(characteristics, Scm::KM_TAG_KEY_SIZE, declaredBits)) return Scm::KEYMINT_ERROR_UNKNOWN;
    }

    return StoreGeneratedKey(request.bin0.data, request.bin0.length, characteristics, response);
}

static Types::I32 LoadKeyBlob(const DerValue& blob, Types::U8* key, Types::U32& keyLength, KmParamSet& characteristics)
{
    if (!blob.present) return Scm::KEYMINT_ERROR_INVALID_KEY_BLOB;
    if (!KeyBlobUnpack(blob.data, blob.length, key, keyLength, characteristics)) return Scm::KEYMINT_ERROR_INVALID_KEY_BLOB;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 KeyMintExportPublicKey(const KmIndata& request, KmOutdata& response)
{
    static Types::U8 material[Scm::KEYMINT_MAX_KEY_BYTES];
    Types::U32 materialLength = 0;
    const Types::I32 loaded = LoadKeyBlob(request.key, material, materialLength, gKeyCharacteristics);

    if (loaded != Scm::KEYMINT_ERROR_OK) return loaded;

    const Types::U64 algorithm = ParamsIntegerOr(gKeyCharacteristics, Scm::KM_TAG_ALGORITHM, 0);

    if (!IsAsymmetric(algorithm)) return Scm::KEYMINT_ERROR_UNSUPPORTED_KEY_FORMAT;
    if (!DecodeAsymmetricKey(static_cast<Types::U32>(algorithm), material, materialLength, gAsymmetricKey))
    {
        return Scm::KEYMINT_ERROR_INVALID_KEY_BLOB;
    }

    Types::U32 length = 0;

    if (!EncodeAsymmetricPublicInfo(gAsymmetricKey, gKeyMintBin0, sizeof(gKeyMintBin0), length)) return Scm::KEYMINT_ERROR_UNKNOWN;

    response.hasBin0 = true;
    response.bin0Length = length;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 KeyMintExportStorageKey(const KmIndata& request, KmOutdata& response)
{
    if (request.hasInt0 && request.int0 == Scm::KM_KEY_FORMAT_X509) return KeyMintExportPublicKey(request, response);

    if (!request.hasInt0 || request.int0 != Scm::KM_KEY_FORMAT_STORAGE_EPHEMERAL)
    {
        return Scm::KEYMINT_ERROR_UNSUPPORTED_KEY_FORMAT;
    }

    Types::U8 key[Scm::KEYMINT_MAX_KEY_BYTES];
    Types::U32 keyLength = 0;
    const Types::I32 loaded = LoadKeyBlob(request.key, key, keyLength, gKeyCharacteristics);

    if (loaded != Scm::KEYMINT_ERROR_OK) return loaded;
    if (ParamsFind(gKeyCharacteristics, Scm::KM_TAG_STORAGE_KEY) == nullptr) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
    if (ParamsIntegerOr(gKeyCharacteristics, Scm::KM_TAG_ALGORITHM, 0) != Scm::KM_ALGORITHM_AES || keyLength != 32)
    {
        return Scm::KEYMINT_ERROR_UNSUPPORTED_KEY_SIZE;
    }

    Types::U8 storageKey[Scm::ICE_KEY_BYTES];

    StorageDeriveKey(key, keyLength, 1, storageKey);
    StorageDeriveKey(key, keyLength, 2, storageKey + Scm::SHA256_DIGEST_BYTES);

    if (!StorageWrapKey(storageKey, gKeyMintBin0)) return Scm::KEYMINT_ERROR_UNKNOWN;

    response.hasBin0 = true;
    response.bin0Length = Scm::WRAPPED_KEY_BYTES;
    return Scm::KEYMINT_ERROR_OK;
}

static bool OperationHashes(const KmOperation& operation)
{
    if (operation.digest == Scm::KM_DIGEST_NONE) return false;

    return operation.purpose == Scm::KM_PURPOSE_SIGN || operation.purpose == Scm::KM_PURPOSE_VERIFY;
}

static Types::I32 ValidateAsymmetricBegin(const KmOperation& operation, Types::U64 digest, Types::U64 padding,
                                          const KmParamSet& characteristics)
{
    const Types::U32 purpose = operation.purpose;
    const bool rsa = operation.algorithm == Scm::KM_ALGORITHM_RSA;
    const bool signing = purpose == Scm::KM_PURPOSE_SIGN || purpose == Scm::KM_PURPOSE_VERIFY;

    if (purpose == Scm::KM_PURPOSE_AGREE_KEY) return rsa ? Scm::KEYMINT_ERROR_UNSUPPORTED_PURPOSE : Scm::KEYMINT_ERROR_OK;
    if (purpose > Scm::KM_PURPOSE_VERIFY) return Scm::KEYMINT_ERROR_UNSUPPORTED_PURPOSE;
    if (!rsa && !signing) return Scm::KEYMINT_ERROR_UNSUPPORTED_PURPOSE;
    if (digest != Scm::KM_DIGEST_NONE && !Crypto::DigestSupported(static_cast<Crypto::Digest>(digest)))
    {
        return Scm::KEYMINT_ERROR_UNSUPPORTED_DIGEST;
    }

    if (digest != Scm::KM_DIGEST_NONE && !ParamsHasValue(characteristics, Scm::KM_TAG_DIGEST, digest))
    {
        return Scm::KEYMINT_ERROR_INCOMPATIBLE_DIGEST;
    }

    if (!rsa) return Scm::KEYMINT_ERROR_OK;
    if (padding != Scm::KM_PADDING_NONE && !ParamsHasValue(characteristics, Scm::KM_TAG_PADDING, padding))
    {
        return Scm::KEYMINT_ERROR_INCOMPATIBLE_PADDING_MODE;
    }

    if (signing)
    {
        if (padding != Scm::KM_PADDING_NONE && padding != Scm::KM_PADDING_RSA_PSS && padding != Scm::KM_PADDING_RSA_PKCS1_SIGN)
        {
            return Scm::KEYMINT_ERROR_UNSUPPORTED_PADDING_MODE;
        }

        if (padding == Scm::KM_PADDING_RSA_PSS && digest == Scm::KM_DIGEST_NONE) return Scm::KEYMINT_ERROR_INCOMPATIBLE_DIGEST;

        return Scm::KEYMINT_ERROR_OK;
    }

    if (padding != Scm::KM_PADDING_NONE && padding != Scm::KM_PADDING_RSA_OAEP && padding != Scm::KM_PADDING_RSA_PKCS1_ENCRYPT)
    {
        return Scm::KEYMINT_ERROR_UNSUPPORTED_PADDING_MODE;
    }

    if (padding == Scm::KM_PADDING_RSA_OAEP && digest == Scm::KM_DIGEST_NONE) return Scm::KEYMINT_ERROR_INCOMPATIBLE_DIGEST;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 BeginAsymmetric(KmOperation& operation, const KmParamSet& params, const KmParamSet& characteristics,
                                  KmOutdata& response)
{
    const Types::U64 digest = ParamsIntegerOr(params, Scm::KM_TAG_DIGEST, Scm::KM_DIGEST_NONE);
    const Types::U64 padding = ParamsIntegerOr(params, Scm::KM_TAG_PADDING, Scm::KM_PADDING_NONE);
    const Types::I32 checked = ValidateAsymmetricBegin(operation, digest, padding, characteristics);

    if (checked != Scm::KEYMINT_ERROR_OK)
    {
        ReleaseOperation(operation);

        return checked;
    }

    operation.digest = static_cast<Types::U32>(digest);
    operation.padding = static_cast<Types::U32>(padding);
    operation.mgfDigest = static_cast<Types::U32>(ParamsIntegerOr(params, Scm::KM_TAG_RSA_OAEP_MGF_DIGEST, Scm::KM_DIGEST_SHA1));
    operation.aadFinished = true;

    if (OperationHashes(operation)) Crypto::HashInit(operation.digestContext, static_cast<Crypto::Digest>(operation.digest));

    response.hasLong0 = true;
    response.long0 = operation.handle;
    response.hasParams = true;

    return Scm::KEYMINT_ERROR_OK;
}

static void AbsorbAsymmetric(KmOperation& operation, const Types::U8* data, Types::U32 length)
{
    if (length == 0) return;

    if (OperationHashes(operation))
    {
        Crypto::HashUpdate(operation.digestContext, data, length);
        return;
    }

    if (operation.inputLength + length > sizeof(operation.input))
    {
        operation.inputOverflow = true;
        return;
    }

    std::memcpy(operation.input + operation.inputLength, data, length);
    operation.inputLength += length;
}

static bool PadToModulus(const Types::U8* data, Types::U32 length, Types::U32 modulusBytes, Types::U8* padded)
{
    if (length > modulusBytes) return false;

    std::memset(padded, 0, modulusBytes);
    if (length != 0) std::memcpy(padded + modulusBytes - length, data, length);

    return true;
}

static Types::I32 FinishEc(const KmOperation& operation, const KmIndata& request, const Types::U8* digest, Types::U32 digestLength,
                           KmOutdata& response)
{
    const KeyFormats::EcKey& key = gAsymmetricKey.ec;
    const Types::U32 fieldBytes = Ec::FieldBytes(key.curve);

    response.hasBin0 = true;
    response.bin0Length = 0;

    if (operation.purpose == Scm::KM_PURPOSE_AGREE_KEY)
    {
        Ec::Curve peerCurve = Ec::Curve::P256;
        const Types::U8* point = nullptr;
        Types::U32 pointLength = 0;

        if (!KeyFormats::DecodeEcPublicInfo(operation.input, operation.inputLength, peerCurve, point, pointLength))
        {
            return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
        }

        if (peerCurve != key.curve) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
        if (!Ec::Ecdh(key.curve, key.privateKey, point, pointLength, gKeyMintBin0)) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;

        response.bin0Length = fieldBytes;

        return Scm::KEYMINT_ERROR_OK;
    }

    const Types::U8* message = OperationHashes(operation) ? digest : operation.input;
    Types::U32 messageLength = OperationHashes(operation) ? digestLength : operation.inputLength;

    if (messageLength > fieldBytes) messageLength = fieldBytes;

    if (operation.purpose == Scm::KM_PURPOSE_SIGN)
    {
        Types::U32 signatureLength = 0;

        if (!Ec::EcdsaSign(key.curve, key.privateKey, message, messageLength, AsymmetricDrbg(), gKeyMintBin0, signatureLength))
        {
            return Scm::KEYMINT_ERROR_UNKNOWN;
        }

        response.bin0Length = signatureLength;

        return Scm::KEYMINT_ERROR_OK;
    }

    if (!Ec::EcdsaVerify(key.curve, key.publicPoint, Ec::PointBytes(key.curve), message, messageLength, request.bin1.data,
                         request.bin1.length))
    {
        return Scm::KEYMINT_ERROR_VERIFICATION_FAILED;
    }

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 FinishRsaSigning(const KmOperation& operation, const KmIndata& request, const Rsa::PublicKey& publicKey,
                                   const Types::U8* digest, Types::U32 digestLength, KmOutdata& response)
{
    const Rsa::PrivateKey& key = gAsymmetricKey.rsa;
    const Types::U32 modulusBytes = Rsa::ModulusBytes(key.bits);
    const Crypto::Digest digestType = static_cast<Crypto::Digest>(operation.digest);
    const Types::U8* message = OperationHashes(operation) ? digest : operation.input;
    const Types::U32 messageLength = OperationHashes(operation) ? digestLength : operation.inputLength;
    const bool signing = operation.purpose == Scm::KM_PURPOSE_SIGN;
    Types::U8 padded[Rsa::MAX_MODULUS_BYTES];
    Types::U8 recovered[Rsa::MAX_MODULUS_BYTES];
    bool ok = false;

    if (operation.padding == Scm::KM_PADDING_RSA_PKCS1_SIGN)
    {
        ok = signing ? Rsa::SignPkcs1(key, digestType, message, messageLength, gKeyMintBin0)
                     : Rsa::VerifyPkcs1(publicKey, digestType, message, messageLength, request.bin1.data, request.bin1.length);
    }
    else if (operation.padding == Scm::KM_PADDING_RSA_PSS)
    {
        ok = signing ? Rsa::SignPss(key, digestType, digest, digestLength, AsymmetricDrbg(), gKeyMintBin0)
                     : Rsa::VerifyPss(publicKey, digestType, digest, digestLength, request.bin1.data, request.bin1.length);
    }
    else
    {
        if (!PadToModulus(message, messageLength, modulusBytes, padded)) return Scm::KEYMINT_ERROR_INVALID_INPUT_LENGTH;

        if (signing)
        {
            ok = Rsa::RawPrivate(key, padded, modulusBytes, gKeyMintBin0);
        }
        else
        {
            ok = request.bin1.length == modulusBytes && Rsa::RawPublic(publicKey, request.bin1.data, request.bin1.length, recovered) &&
                 Crypto::ConstantTimeEqual(recovered, padded, modulusBytes);
        }
    }

    response.hasBin0 = true;
    response.bin0Length = signing && ok ? modulusBytes : 0;

    if (ok) return Scm::KEYMINT_ERROR_OK;

    return signing ? Scm::KEYMINT_ERROR_INVALID_ARGUMENT : Scm::KEYMINT_ERROR_VERIFICATION_FAILED;
}

static Types::I32 FinishRsaCipher(const KmOperation& operation, const Rsa::PublicKey& publicKey, KmOutdata& response)
{
    const Rsa::PrivateKey& key = gAsymmetricKey.rsa;
    const Types::U32 modulusBytes = Rsa::ModulusBytes(key.bits);
    const Crypto::Digest digestType = static_cast<Crypto::Digest>(operation.digest);
    const Crypto::Digest maskDigest = static_cast<Crypto::Digest>(operation.mgfDigest);
    const bool encrypting = operation.purpose == Scm::KM_PURPOSE_ENCRYPT;
    Types::U8 padded[Rsa::MAX_MODULUS_BYTES];
    Types::U32 length = modulusBytes;
    bool ok = false;

    if (operation.padding == Scm::KM_PADDING_RSA_OAEP)
    {
        ok = encrypting ? Rsa::EncryptOaep(publicKey, digestType, maskDigest, operation.input, operation.inputLength, AsymmetricDrbg(),
                                           gKeyMintBin0)
                        : Rsa::DecryptOaep(key, digestType, maskDigest, operation.input, operation.inputLength, gKeyMintBin0, length);
    }
    else if (operation.padding == Scm::KM_PADDING_RSA_PKCS1_ENCRYPT)
    {
        ok = encrypting ? Rsa::EncryptPkcs1(publicKey, operation.input, operation.inputLength, AsymmetricDrbg(), gKeyMintBin0)
                        : Rsa::DecryptPkcs1(key, operation.input, operation.inputLength, gKeyMintBin0, length);
    }
    else
    {
        if (!PadToModulus(operation.input, operation.inputLength, modulusBytes, padded)) return Scm::KEYMINT_ERROR_INVALID_INPUT_LENGTH;

        ok = encrypting ? Rsa::RawPublic(publicKey, padded, modulusBytes, gKeyMintBin0)
                        : Rsa::RawPrivate(key, padded, modulusBytes, gKeyMintBin0);
    }

    if (!ok) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;

    response.hasBin0 = true;
    response.bin0Length = length;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 FinishAsymmetric(KmOperation& operation, const KmIndata& request, KmOutdata& response)
{
    Types::U8 digest[Crypto::MAX_DIGEST_BYTES];
    Types::U32 digestLength = 0;
    Types::I32 result = Scm::KEYMINT_ERROR_OK;

    AbsorbAsymmetric(operation, request.bin0.data, request.bin0.length);

    if (operation.inputOverflow)
    {
        result = Scm::KEYMINT_ERROR_INVALID_INPUT_LENGTH;
    }
    else if (!DecodeAsymmetricKey(operation.algorithm, operation.key, operation.keyLength, gAsymmetricKey))
    {
        result = Scm::KEYMINT_ERROR_INVALID_KEY_BLOB;
    }
    else
    {
        if (OperationHashes(operation))
        {
            Crypto::HashFinal(operation.digestContext, digest);
            digestLength = Crypto::DigestBytes(static_cast<Crypto::Digest>(operation.digest));
        }

        if (operation.algorithm == Scm::KM_ALGORITHM_EC)
        {
            result = FinishEc(operation, request, digest, digestLength, response);
        }
        else
        {
            static Rsa::PublicKey publicKey;

            Rsa::PublicFromPrivate(gAsymmetricKey.rsa, publicKey);

            const bool signing = operation.purpose == Scm::KM_PURPOSE_SIGN || operation.purpose == Scm::KM_PURPOSE_VERIFY;

            result = signing ? FinishRsaSigning(operation, request, publicKey, digest, digestLength, response)
                             : FinishRsaCipher(operation, publicKey, response);
        }
    }

    ReleaseOperation(operation);

    return result;
}

static Types::I32 KeyMintBegin(const KmIndata& request, const KmParamSet& params, KmOutdata& response,
                               KmParamSet& characteristics, KmParamSet& outputParams)
{
    Types::U8 key[Scm::KEYMINT_MAX_KEY_BYTES];
    Types::U32 keyLength = 0;
    const Types::I32 loaded = LoadKeyBlob(request.key, key, keyLength, characteristics);

    if (loaded != Scm::KEYMINT_ERROR_OK) return loaded;
    if (ParamsFind(characteristics, Scm::KM_TAG_STORAGE_KEY) != nullptr) return Scm::KEYMINT_ERROR_INCOMPATIBLE_PURPOSE;
    if (!request.hasInt0) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;

    const Types::U32 purpose = static_cast<Types::U32>(request.int0);

    if (!ParamsHasValue(characteristics, Scm::KM_TAG_PURPOSE, purpose)) return Scm::KEYMINT_ERROR_INCOMPATIBLE_PURPOSE;

    const Types::U64 algorithm = ParamsIntegerOr(characteristics, Scm::KM_TAG_ALGORITHM, 0);

    ParamsClear(outputParams);

    KmOperation* operation = AllocateOperation();

    if (operation == nullptr) return Scm::KEYMINT_ERROR_TOO_MANY_OPERATIONS;

    operation->purpose = purpose;
    operation->algorithm = static_cast<Types::U32>(algorithm);
    operation->keyLength = keyLength;
    std::memcpy(operation->key, key, keyLength);

    if (IsAsymmetric(algorithm)) return BeginAsymmetric(*operation, params, characteristics, response);

    if (algorithm == Scm::KM_ALGORITHM_HMAC)
    {
        if (purpose != Scm::KM_PURPOSE_SIGN && purpose != Scm::KM_PURPOSE_VERIFY)
        {
            ReleaseOperation(*operation);

            return Scm::KEYMINT_ERROR_UNSUPPORTED_PURPOSE;
        }

        const Types::U64 digest = ParamsIntegerOr(params, Scm::KM_TAG_DIGEST,
                                                  ParamsIntegerOr(characteristics, Scm::KM_TAG_DIGEST, Scm::KM_DIGEST_SHA256));

        if (digest != Scm::KM_DIGEST_SHA256)
        {
            ReleaseOperation(*operation);

            return Scm::KEYMINT_ERROR_UNSUPPORTED_DIGEST;
        }

        const Types::U64 minMac = ParamsIntegerOr(characteristics, Scm::KM_TAG_MIN_MAC_LENGTH, 0);
        const Types::U64 macBits = ParamsIntegerOr(params, Scm::KM_TAG_MAC_LENGTH, minMac);

        if (macBits == 0 || macBits % 8 != 0 || macBits > Scm::SHA256_DIGEST_BYTES * 8 || macBits < minMac)
        {
            ReleaseOperation(*operation);

            return Scm::KEYMINT_ERROR_UNSUPPORTED_MAC_LENGTH;
        }

        operation->digest = static_cast<Types::U32>(digest);
        operation->macBits = static_cast<Types::U32>(macBits);
        operation->aadFinished = true;
        HmacSha256Start(operation->hash, operation->key, operation->keyLength);
        response.hasLong0 = true;
        response.long0 = operation->handle;
        response.hasParams = true;

        return Scm::KEYMINT_ERROR_OK;
    }

    if (algorithm != Scm::KM_ALGORITHM_AES)
    {
        ReleaseOperation(*operation);

        return Scm::KEYMINT_ERROR_UNSUPPORTED_ALGORITHM;
    }

    const Types::U64 blockMode = ParamsIntegerOr(params, Scm::KM_TAG_BLOCK_MODE, 0);
    const Types::U64 padding = ParamsIntegerOr(params, Scm::KM_TAG_PADDING, Scm::KM_PADDING_NONE);

    if (!ParamsHasValue(characteristics, Scm::KM_TAG_BLOCK_MODE, blockMode))
    {
        ReleaseOperation(*operation);

        return Scm::KEYMINT_ERROR_UNSUPPORTED_BLOCK_MODE;
    }

    if (padding != Scm::KM_PADDING_NONE && padding != Scm::KM_PADDING_PKCS7)
    {
        ReleaseOperation(*operation);

        return Scm::KEYMINT_ERROR_UNSUPPORTED_PADDING_MODE;
    }

    if (padding == Scm::KM_PADDING_PKCS7 && blockMode != Scm::KM_BLOCK_MODE_ECB && blockMode != Scm::KM_BLOCK_MODE_CBC)
    {
        ReleaseOperation(*operation);

        return Scm::KEYMINT_ERROR_INCOMPATIBLE_PADDING_MODE;
    }

    if (padding != Scm::KM_PADDING_NONE && !ParamsHasValue(characteristics, Scm::KM_TAG_PADDING, padding))
    {
        ReleaseOperation(*operation);

        return Scm::KEYMINT_ERROR_INCOMPATIBLE_PADDING_MODE;
    }

    operation->blockMode = static_cast<Types::U32>(blockMode);
    operation->padding = static_cast<Types::U32>(padding);

    Crypto::AesKeySchedule schedule;

    if (!Crypto::AesExpandKey(operation->key, operation->keyLength, schedule))
    {
        ReleaseOperation(*operation);

        return Scm::KEYMINT_ERROR_UNSUPPORTED_KEY_SIZE;
    }

    const KmParam* nonceParam = ParamsFind(params, Scm::KM_TAG_NONCE);

    if (blockMode == Scm::KM_BLOCK_MODE_GCM)
    {
        const Types::U64 minMac = ParamsIntegerOr(characteristics, Scm::KM_TAG_MIN_MAC_LENGTH, Scm::KEYMINT_GCM_MIN_MAC_BITS);
        const Types::U64 macBits = ParamsIntegerOr(params, Scm::KM_TAG_MAC_LENGTH, minMac);

        if (macBits % 8 != 0 || macBits > 128 || macBits < minMac || macBits < 96)
        {
            ReleaseOperation(*operation);

            return Scm::KEYMINT_ERROR_UNSUPPORTED_MAC_LENGTH;
        }

        operation->macBits = static_cast<Types::U32>(macBits);

        Types::U8 nonce[Scm::KEYMINT_GCM_NONCE_BYTES];
        const Types::U8* nonceData = nonce;
        Types::U32 nonceLength = Scm::KEYMINT_GCM_NONCE_BYTES;

        if (nonceParam != nullptr && nonceParam->hasBytes)
        {
            nonceData = params.arena + nonceParam->bytesOffset;
            nonceLength = nonceParam->bytesLength;
        }
        else if (purpose == Scm::KM_PURPOSE_DECRYPT)
        {
            ReleaseOperation(*operation);

            return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
        }
        else
        {
            FillRandom(nonce, sizeof(nonce));

            if (!ParamsAddBytes(outputParams, Scm::KM_TAG_NONCE, nonce, sizeof(nonce)))
            {
                ReleaseOperation(*operation);

                return Scm::KEYMINT_ERROR_UNKNOWN;
            }
        }

        if (nonceLength == 0)
        {
            ReleaseOperation(*operation);

            return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
        }

        GcmDeriveInitialCounter(*operation, schedule, nonceData, nonceLength);
        operation->holdTarget = purpose == Scm::KM_PURPOSE_DECRYPT ? operation->macBits / 8 : 0;
    }
    else if (blockMode == Scm::KM_BLOCK_MODE_CBC || blockMode == Scm::KM_BLOCK_MODE_CTR)
    {
        operation->aadFinished = true;

        if (nonceParam != nullptr && nonceParam->hasBytes && nonceParam->bytesLength == AES_BLOCK_BYTES)
        {
            std::memcpy(operation->counter, params.arena + nonceParam->bytesOffset, AES_BLOCK_BYTES);
        }
        else if (purpose == Scm::KM_PURPOSE_DECRYPT)
        {
            ReleaseOperation(*operation);

            return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
        }
        else
        {
            FillRandom(operation->counter, AES_BLOCK_BYTES);

            if (!ParamsAddBytes(outputParams, Scm::KM_TAG_NONCE, operation->counter, AES_BLOCK_BYTES))
            {
                ReleaseOperation(*operation);

                return Scm::KEYMINT_ERROR_UNKNOWN;
            }
        }
    }
    else if (blockMode == Scm::KM_BLOCK_MODE_ECB)
    {
        operation->aadFinished = true;
    }
    else
    {
        ReleaseOperation(*operation);

        return Scm::KEYMINT_ERROR_UNSUPPORTED_BLOCK_MODE;
    }

    response.hasLong0 = true;
    response.long0 = operation->handle;
    response.hasParams = true;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 OperationFeed(KmOperation& operation, const Crypto::AesKeySchedule& schedule, const Types::U8* input,
                                Types::U32 length, bool final, Types::U32& produced)
{
    if (operation.blockMode == Scm::KM_BLOCK_MODE_GCM)
    {
        OperationFinishAad(operation);
        produced += GcmTransform(operation, schedule, input, length, gKeyMintBin0 + produced, final);

        return Scm::KEYMINT_ERROR_OK;
    }

    produced += BlockCipherTransform(operation, schedule, input, length, gKeyMintBin0 + produced);

    if (!final) return Scm::KEYMINT_ERROR_OK;

    if (operation.blockMode == Scm::KM_BLOCK_MODE_CTR)
    {
        produced += CtrFlushTail(operation, schedule, gKeyMintBin0 + produced);

        return Scm::KEYMINT_ERROR_OK;
    }

    if (operation.padding == Scm::KM_PADDING_PKCS7) return FinishPkcs7(operation, schedule, gKeyMintBin0 + produced, produced);
    if (operation.blockLength != 0) return Scm::KEYMINT_ERROR_INVALID_INPUT_LENGTH;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 OperationConsume(KmOperation& operation, const Types::U8* input, Types::U32 length, bool final,
                                   Types::U32& produced)
{
    Crypto::AesKeySchedule schedule;

    produced = 0;

    if (operation.algorithm == Scm::KM_ALGORITHM_HMAC)
    {
        Sha256Update(operation.hash, input, length);

        return Scm::KEYMINT_ERROR_OK;
    }

    if (!Crypto::AesExpandKey(operation.key, operation.keyLength, schedule)) return Scm::KEYMINT_ERROR_UNKNOWN;

    const Types::U32 holdTarget = operation.holdTarget;

    if (holdTarget == 0) return OperationFeed(operation, schedule, input, length, final, produced);

    const Types::U64 available = Types::U64(operation.holdLength) + length;
    const Types::U64 consumable = available > holdTarget ? available - holdTarget : 0;
    const Types::U32 fromHold = operation.holdLength < consumable ? operation.holdLength
                                                                  : static_cast<Types::U32>(consumable);
    const Types::U32 fromInput = static_cast<Types::U32>(consumable) - fromHold;

    if (fromHold != 0)
    {
        const Types::I32 result = OperationFeed(operation, schedule, operation.hold, fromHold, false, produced);

        if (result != Scm::KEYMINT_ERROR_OK) return result;

        std::memmove(operation.hold, operation.hold + fromHold, operation.holdLength - fromHold);
        operation.holdLength -= fromHold;
    }

    const Types::I32 result = OperationFeed(operation, schedule, input, fromInput, final, produced);

    if (result != Scm::KEYMINT_ERROR_OK) return result;

    const Types::U32 leftover = length - fromInput;

    if (operation.holdLength + leftover > sizeof(operation.hold)) return Scm::KEYMINT_ERROR_INVALID_INPUT_LENGTH;
    if (leftover != 0) std::memcpy(operation.hold + operation.holdLength, input + fromInput, leftover);

    operation.holdLength += leftover;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 AbsorbRequestAad(KmOperation& operation, const KmParamSet& params, bool& hadAad)
{
    hadAad = false;

    const KmParam* aad = ParamsFind(params, Scm::KM_TAG_ASSOCIATED_DATA);

    if (aad == nullptr || !aad->hasBytes) return Scm::KEYMINT_ERROR_OK;

    hadAad = true;

    if (operation.algorithm == Scm::KM_ALGORITHM_HMAC)
    {
        if (aad->bytesLength != 0) Sha256Update(operation.hash, params.arena + aad->bytesOffset, aad->bytesLength);

        return Scm::KEYMINT_ERROR_OK;
    }

    if (operation.blockMode != Scm::KM_BLOCK_MODE_GCM) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
    if (operation.aadFinished) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;

    if (aad->bytesLength != 0) OperationAbsorbAad(operation, params.arena + aad->bytesOffset, aad->bytesLength);

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 KeyMintUpdate(const KmIndata& request, const KmParamSet& params, KmOutdata& response)
{
    KmOperation* operation = FindOperation(request.long0);

    if (!request.hasLong0 || operation == nullptr) return Scm::KEYMINT_ERROR_INVALID_OPERATION_HANDLE;

    if (IsAsymmetric(operation->algorithm))
    {
        AbsorbAsymmetric(*operation, request.bin0.data, request.bin0.length);
        response.hasBin0 = true;
        response.bin0Length = 0;

        return Scm::KEYMINT_ERROR_OK;
    }

    if (request.bin0.length > KEYMINT_MAX_OPERATION_INPUT) return Scm::KEYMINT_ERROR_INVALID_INPUT_LENGTH;

    bool hadAad = false;
    const Types::I32 aadResult = AbsorbRequestAad(*operation, params, hadAad);

    if (aadResult != Scm::KEYMINT_ERROR_OK) return aadResult;

    if (hadAad && request.bin0.length == 0)
    {
        response.hasBin0 = true;
        response.bin0Length = 0;

        return Scm::KEYMINT_ERROR_OK;
    }

    Types::U32 produced = 0;
    const Types::I32 result = OperationConsume(*operation, request.bin0.data, request.bin0.length, false, produced);

    if (result != Scm::KEYMINT_ERROR_OK) return result;

    response.hasBin0 = true;
    response.bin0Length = produced;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 KeyMintFinish(const KmIndata& request, const KmParamSet& params, KmOutdata& response)
{
    KmOperation* operation = FindOperation(request.long0);

    if (!request.hasLong0 || operation == nullptr) return Scm::KEYMINT_ERROR_INVALID_OPERATION_HANDLE;
    if (request.bin0.length > KEYMINT_MAX_OPERATION_INPUT)
    {
        ReleaseOperation(*operation);

        return Scm::KEYMINT_ERROR_INVALID_INPUT_LENGTH;
    }
    if (IsAsymmetric(operation->algorithm)) return FinishAsymmetric(*operation, request, response);

    bool hadAad = false;
    const Types::I32 aadResult = AbsorbRequestAad(*operation, params, hadAad);

    if (aadResult != Scm::KEYMINT_ERROR_OK)
    {
        ReleaseOperation(*operation);

        return aadResult;
    }

    Types::U32 produced = 0;
    Types::I32 result = OperationConsume(*operation, request.bin0.data, request.bin0.length, true, produced);

    if (result != Scm::KEYMINT_ERROR_OK)
    {
        ReleaseOperation(*operation);

        return result;
    }

    if (operation->algorithm == Scm::KM_ALGORITHM_HMAC)
    {
        Types::U8 mac[Scm::SHA256_DIGEST_BYTES];
        const Types::U32 macBytes = operation->macBits / 8;

        HmacSha256Finish(operation->hash, operation->key, operation->keyLength, mac);

        if (operation->purpose == Scm::KM_PURPOSE_VERIFY)
        {
            Types::U8 difference = 0;

            if (request.bin1.length != macBytes)
            {
                ReleaseOperation(*operation);

                return Scm::KEYMINT_ERROR_VERIFICATION_FAILED;
            }

            for (Types::U32 index = 0; index < macBytes; ++index)
            {
                difference = static_cast<Types::U8>(difference | (request.bin1.data[index] ^ mac[index]));
            }

            ReleaseOperation(*operation);

            if (difference != 0) return Scm::KEYMINT_ERROR_VERIFICATION_FAILED;

            response.hasBin0 = true;
            response.bin0Length = 0;

            return Scm::KEYMINT_ERROR_OK;
        }

        std::memcpy(gKeyMintBin0, mac, macBytes);
        ReleaseOperation(*operation);
        response.hasBin0 = true;
        response.bin0Length = macBytes;

        return Scm::KEYMINT_ERROR_OK;
    }

    if (operation->blockMode == Scm::KM_BLOCK_MODE_GCM)
    {
        Crypto::AesKeySchedule schedule;
        Types::U8 tag[AES_BLOCK_BYTES];
        const Types::U32 tagBytes = operation->macBits / 8;

        if (!Crypto::AesExpandKey(operation->key, operation->keyLength, schedule))
        {
            ReleaseOperation(*operation);

            return Scm::KEYMINT_ERROR_UNKNOWN;
        }

        GcmComputeTag(*operation, schedule, tag);

        if (operation->purpose == Scm::KM_PURPOSE_DECRYPT)
        {
            Types::U8 difference = 0;

            if (operation->holdLength != tagBytes)
            {
                ReleaseOperation(*operation);

                return Scm::KEYMINT_ERROR_VERIFICATION_FAILED;
            }

            for (Types::U32 index = 0; index < tagBytes; ++index)
            {
                difference = static_cast<Types::U8>(difference | (operation->hold[index] ^ tag[index]));
            }

            ReleaseOperation(*operation);

            if (difference != 0) return Scm::KEYMINT_ERROR_VERIFICATION_FAILED;

            response.hasBin0 = true;
            response.bin0Length = produced;

            return Scm::KEYMINT_ERROR_OK;
        }

        std::memcpy(gKeyMintBin0 + produced, tag, tagBytes);
        produced += tagBytes;
    }

    ReleaseOperation(*operation);
    response.hasBin0 = true;
    response.bin0Length = produced;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 KeyMintAbort(const KmIndata& request)
{
    KmOperation* operation = FindOperation(request.long0);

    if (!request.hasLong0 || operation == nullptr) return Scm::KEYMINT_ERROR_INVALID_OPERATION_HANDLE;

    ReleaseOperation(*operation);

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 KeyMintSharedSecretParameters(KmOutdata& response)
{
    Types::U8 nonce[Scm::KEYMINT_SHARED_SECRET_NONCE_BYTES];

    Sha256(gMasterKey, Scm::KEYMINT_MASTER_KEY_BYTES, nonce);
    std::memcpy(gKeyMintBin1, nonce, sizeof(nonce));

    response.hasBin0 = true;
    response.bin0Length = 0;
    response.hasBin1 = true;
    response.bin1Length = sizeof(nonce);

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 KeyMintComputeSharedSecret(const KmIndata& request, KmOutdata& response)
{
    Sha256Context context;
    Types::U8 digest[Scm::SHA256_DIGEST_BYTES];

    HmacSha256Start(context, gMasterKey, Scm::KEYMINT_MASTER_KEY_BYTES);

    if (request.bin0.present) Sha256Update(context, request.bin0.data, request.bin0.length);
    if (request.bin1.present) Sha256Update(context, request.bin1.data, request.bin1.length);

    HmacSha256Finish(context, gMasterKey, Scm::KEYMINT_MASTER_KEY_BYTES, digest);
    std::memcpy(gKeyMintBin0, digest, sizeof(digest));

    LOG_INFO(Log::Category::Smc, "scm: keymint computed the shared secret over %u and %u parameter bytes, check %02x%02x%02x%02x",
             request.bin0.present ? request.bin0.length : 0u, request.bin1.present ? request.bin1.length : 0u, digest[0], digest[1],
             digest[2], digest[3]);
    std::memcpy(gSessionKey, digest, Scm::KEYMINT_MASTER_KEY_BYTES);

    response.hasBin0 = true;
    response.bin0Length = sizeof(digest);

    return Scm::KEYMINT_ERROR_OK;
}

struct GatekeeperFailure
{
    Types::U64 secureId;
    Types::U32 count;
    Types::U64 lastMs;
};

static GatekeeperFailure gGatekeeperFailures[Scm::GATEKEEPER_FAILURE_SLOTS];

static Types::U64 GatekeeperNowMs()
{
    return Clock::GuestNanos() / 1000000ull;
}

static void GatekeeperSign(const Types::U8* handle, const Types::U8* password, Types::U32 length, Types::U8* signature)
{
    Types::U8 key[Scm::SHA256_DIGEST_BYTES];
    Sha256Context context;
    const Types::U8* label = reinterpret_cast<const Types::U8*>(Scm::GATEKEEPER_KEY_LABEL);

    HmacSha256Start(context, gMasterKey, Scm::KEYMINT_MASTER_KEY_BYTES);
    Sha256Update(context, label, std::strlen(Scm::GATEKEEPER_KEY_LABEL));
    HmacSha256Finish(context, gMasterKey, Scm::KEYMINT_MASTER_KEY_BYTES, key);

    HmacSha256Start(context, key, sizeof(key));
    Sha256Update(context, handle + Scm::GATEKEEPER_HANDLE_SALT_OFFSET, Scm::GATEKEEPER_SALT_BYTES);
    Sha256Update(context, handle, Scm::GATEKEEPER_HANDLE_METADATA_BYTES);
    if (length != 0) Sha256Update(context, password, length);
    HmacSha256Finish(context, key, sizeof(key), signature);
}

static GatekeeperFailure* GatekeeperFailureFor(Types::U64 secureId, bool create)
{
    GatekeeperFailure* oldest = &gGatekeeperFailures[0];

    for (Types::U32 index = 0; index < Scm::GATEKEEPER_FAILURE_SLOTS; ++index)
    {
        GatekeeperFailure& slot = gGatekeeperFailures[index];

        if (slot.count != 0 && slot.secureId == secureId) return &slot;
        if (slot.count == 0 || slot.lastMs < oldest->lastMs) oldest = &slot;
    }

    if (!create) return nullptr;

    oldest->secureId = secureId;
    oldest->count = 0;
    oldest->lastMs = 0;

    return oldest;
}

static Types::U64 GatekeeperTimeoutMs(Types::U32 count)
{
    if (count < Scm::GATEKEEPER_FREE_ATTEMPTS) return 0;
    if ((count % Scm::GATEKEEPER_FREE_ATTEMPTS) != 0) return 0;

    return Scm::GATEKEEPER_THROTTLE_MS;
}

static Types::I32 GatekeeperCheck(const Types::U8* handle, const DerValue& password, KmOutdata& response)
{
    const Types::U64 secureId = ReadLe64(handle + 1);
    const Types::U64 now = GatekeeperNowMs();
    GatekeeperFailure* failure = GatekeeperFailureFor(secureId, false);

    if (failure != nullptr)
    {
        const Types::U64 timeout = GatekeeperTimeoutMs(failure->count);

        if (timeout != 0 && now < failure->lastMs + timeout)
        {
            response.hasLong0 = true;
            response.long0 = failure->lastMs + timeout - now;

            return Scm::GATEKEEPER_ERROR_RETRY;
        }
    }

    Types::U8 signature[Scm::SHA256_DIGEST_BYTES];
    const Types::U32 length = password.present ? password.length : 0;

    if (length > Scm::GATEKEEPER_MAX_PASSWORD_BYTES) return Scm::GATEKEEPER_ERROR_INVALID;

    GatekeeperSign(handle, password.data, length, signature);

    Types::U8 difference = 0;

    for (Types::U32 index = 0; index < Scm::SHA256_DIGEST_BYTES; ++index)
    {
        difference |= signature[index] ^ handle[Scm::GATEKEEPER_HANDLE_SIGNATURE_OFFSET + index];
    }

    if (difference == 0)
    {
        if (failure != nullptr) failure->count = 0;

        return Scm::KEYMINT_ERROR_OK;
    }

    failure = GatekeeperFailureFor(secureId, true);
    failure->count = failure->count + 1u;
    failure->lastMs = now;

    const Types::U64 timeout = GatekeeperTimeoutMs(failure->count);

    if (timeout == 0) return Scm::GATEKEEPER_ERROR_INVALID;

    response.hasLong0 = true;
    response.long0 = timeout;

    return Scm::GATEKEEPER_ERROR_RETRY;
}

static bool GatekeeperHandleValid(const DerValue& handle)
{
    return handle.present && handle.length == Scm::GATEKEEPER_HANDLE_BYTES && handle.data[0] == Scm::GATEKEEPER_HANDLE_VERSION;
}

static Types::I32 GatekeeperEnroll(const KmIndata& request, KmOutdata& response)
{
    if (!request.bin1.present || request.bin1.length == 0 || request.bin1.length > Scm::GATEKEEPER_MAX_PASSWORD_BYTES)
    {
        return Scm::GATEKEEPER_ERROR_INVALID;
    }

    Types::U64 secureId = 0;

    if (request.key.present && request.key.length != 0)
    {
        if (!GatekeeperHandleValid(request.key)) return Scm::GATEKEEPER_ERROR_INVALID;

        const Types::I32 checked = GatekeeperCheck(request.key.data, request.bin0, response);

        if (checked != Scm::KEYMINT_ERROR_OK) return checked;

        secureId = ReadLe64(request.key.data + 1);
    }

    while (secureId == 0)
    {
        Types::U8 random[8];

        FillRandom(random, sizeof(random));
        secureId = ReadLe64(random);
    }

    Types::U8* handle = gKeyMintBin0;

    std::memset(handle, 0, Scm::GATEKEEPER_HANDLE_BYTES);
    handle[0] = Scm::GATEKEEPER_HANDLE_VERSION;
    WriteLe64(handle + 1, secureId);
    FillRandom(handle + Scm::GATEKEEPER_HANDLE_SALT_OFFSET, Scm::GATEKEEPER_SALT_BYTES);
    GatekeeperSign(handle, request.bin1.data, request.bin1.length, handle + Scm::GATEKEEPER_HANDLE_SIGNATURE_OFFSET);
    handle[Scm::GATEKEEPER_HANDLE_HARDWARE_OFFSET] = 1;

    GatekeeperFailure* failure = GatekeeperFailureFor(secureId, false);

    if (failure != nullptr) failure->count = 0;

    response.hasBin0 = true;
    response.bin0Length = Scm::GATEKEEPER_HANDLE_BYTES;

    LOG_INFO(Log::Category::Smc, "scm: gatekeeper enrolled user %llu with secure id 0x%016llx",
             static_cast<unsigned long long>(request.int0), static_cast<unsigned long long>(secureId));

    return Scm::KEYMINT_ERROR_OK;
}

struct CborWriter
{
    Types::U8* bytes;
    Types::U32 capacity;
    Types::U32 length;
    bool overflow;
};

static void CborByte(CborWriter& writer, Types::U8 value)
{
    if (writer.length >= writer.capacity)
    {
        writer.overflow = true;
        return;
    }

    writer.bytes[writer.length] = value;
    writer.length = writer.length + 1u;
}

static void CborHead(CborWriter& writer, Types::U8 major, Types::U64 value)
{
    const Types::U8 type = static_cast<Types::U8>(major << 5);

    if (value < 24)
    {
        CborByte(writer, static_cast<Types::U8>(type | value));
        return;
    }

    Types::U32 bytes = 8;
    Types::U8 info = 27;

    if (value <= 0xFFu)
    {
        bytes = 1;
        info = 24;
    }
    else if (value <= 0xFFFFu)
    {
        bytes = 2;
        info = 25;
    }
    else if (value <= 0xFFFFFFFFull)
    {
        bytes = 4;
        info = 26;
    }

    CborByte(writer, static_cast<Types::U8>(type | info));

    for (Types::U32 index = bytes; index > 0; --index) CborByte(writer, static_cast<Types::U8>(value >> ((index - 1u) * 8u)));
}

static void CborBytes(CborWriter& writer, const Types::U8* data, Types::U32 length)
{
    CborHead(writer, 2, length);

    for (Types::U32 index = 0; index < length; ++index) CborByte(writer, data[index]);
}

static Types::U32 BuildRootOfTrustPayload(Types::U8* out, Types::U32 capacity)
{
    CborWriter writer = { out, capacity, 0, false };

    CborHead(writer, 6, Scm::CBOR_TAG_ROOT_OF_TRUST);
    CborHead(writer, 4, 5);
    CborBytes(writer, VerifiedBoot::BootKey(), VerifiedBoot::DIGEST_BYTES);
    CborByte(writer, VerifiedBoot::Locked() ? 0xF5u : 0xF4u);
    CborHead(writer, 0, VerifiedBoot::BootState());
    CborBytes(writer, VerifiedBoot::BootHash(), VerifiedBoot::DIGEST_BYTES);
    CborHead(writer, 0, gReportedBootPatchlevel);

    return writer.overflow ? 0 : writer.length;
}

static Types::I32 KeyMintGetRootOfTrust(const KmIndata& request, KmOutdata& response)
{
    if (!request.bin0.present || request.bin0.length != Scm::ROOT_OF_TRUST_CHALLENGE_BYTES) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;

    Types::U8 payload[Scm::ROOT_OF_TRUST_CAPACITY];
    const Types::U32 payloadLength = BuildRootOfTrustPayload(payload, sizeof(payload));

    if (payloadLength == 0) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;

    const Types::U8 protectedHeader[3] = { 0xA1, 0x01, Scm::COSE_ALGORITHM_HMAC_256 };
    Types::U8 macInput[Scm::ROOT_OF_TRUST_CAPACITY * 2];
    CborWriter structure = { macInput, sizeof(macInput), 0, false };
    const Types::U32 contextLength = static_cast<Types::U32>(std::strlen(Scm::COSE_MAC0_CONTEXT));

    CborHead(structure, 4, 4);
    CborHead(structure, 3, contextLength);

    for (Types::U32 index = 0; index < contextLength; ++index) CborByte(structure, static_cast<Types::U8>(Scm::COSE_MAC0_CONTEXT[index]));

    CborBytes(structure, protectedHeader, sizeof(protectedHeader));
    CborBytes(structure, request.bin0.data, request.bin0.length);
    CborBytes(structure, payload, payloadLength);

    if (structure.overflow) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;

    Types::U8 tag[Scm::SHA256_DIGEST_BYTES];
    Sha256Context context;

    HmacSha256Start(context, gSessionKey, Scm::KEYMINT_MASTER_KEY_BYTES);
    Sha256Update(context, macInput, structure.length);
    HmacSha256Finish(context, gSessionKey, Scm::KEYMINT_MASTER_KEY_BYTES, tag);

    CborWriter mac = { gKeyMintBin0, KEYMINT_OUTPUT_CAPACITY, 0, false };

    CborHead(mac, 4, 4);
    CborBytes(mac, protectedHeader, sizeof(protectedHeader));
    CborHead(mac, 5, 0);
    CborBytes(mac, payload, payloadLength);
    CborBytes(mac, tag, sizeof(tag));

    if (mac.overflow) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;

    response.hasBin0 = true;
    response.bin0Length = mac.length;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 GatekeeperVerify(const KmIndata& request, KmOutdata& response)
{
    if (!GatekeeperHandleValid(request.key)) return Scm::GATEKEEPER_ERROR_INVALID;

    const Types::I32 checked = GatekeeperCheck(request.key.data, request.bin0, response);

    if (checked != Scm::KEYMINT_ERROR_OK) return checked;

    Types::U8* token = gKeyMintBin0;
    const Types::U64 secureId = ReadLe64(request.key.data + 1);

    std::memset(token, 0, Scm::AUTH_TOKEN_BYTES);
    WriteLe64(token + 1, request.long0);
    WriteLe64(token + 9, secureId);
    WriteLe64(token + 17, 0);
    token[25] = static_cast<Types::U8>(Scm::HW_AUTH_PASSWORD >> 24);
    token[26] = static_cast<Types::U8>(Scm::HW_AUTH_PASSWORD >> 16);
    token[27] = static_cast<Types::U8>(Scm::HW_AUTH_PASSWORD >> 8);
    token[28] = static_cast<Types::U8>(Scm::HW_AUTH_PASSWORD);
    WriteBe64(token + 29, GatekeeperNowMs());

    Sha256Context context;

    HmacSha256Start(context, gSessionKey, Scm::KEYMINT_MASTER_KEY_BYTES);
    Sha256Update(context, token, Scm::AUTH_TOKEN_MAC_OFFSET);
    HmacSha256Finish(context, gSessionKey, Scm::KEYMINT_MASTER_KEY_BYTES, token + Scm::AUTH_TOKEN_MAC_OFFSET);

    response.hasBin0 = true;
    response.bin0Length = Scm::AUTH_TOKEN_BYTES;
    response.hasInt0 = true;
    response.int0 = 0;
    response.hasLong0 = true;
    response.long0 = 0;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 KeyMintAttestExistingKey(const KmIndata& request, const KmParamSet& params, KmOutdata& response,
                                           KmParamSet& characteristics)
{
    static AsymmetricKey key;
    static Types::U8 material[Scm::KEYMINT_MAX_KEY_BYTES];
    Types::U32 materialLength = 0;
    const Types::I32 loaded = LoadKeyBlob(request.key, material, materialLength, characteristics);

    if (loaded != Scm::KEYMINT_ERROR_OK) return loaded;

    const Types::U64 algorithm = ParamsIntegerOr(characteristics, Scm::KM_TAG_ALGORITHM, 0);

    if (!IsAsymmetric(algorithm)) return Scm::KEYMINT_ERROR_INCOMPATIBLE_ALGORITHM;
    if (ParamsFind(params, Scm::KM_TAG_ATTESTATION_CHALLENGE) == nullptr) return Scm::KEYMINT_ERROR_INVALID_ARGUMENT;
    if (!DecodeAsymmetricKey(static_cast<Types::U32>(algorithm), material, materialLength, key)) return Scm::KEYMINT_ERROR_INVALID_KEY_BLOB;

    const Types::I32 built = BuildKeyCertificate(key, params, response, characteristics);

    if (built != Scm::KEYMINT_ERROR_OK) return built;

    response.hasParams = true;

    return Scm::KEYMINT_ERROR_OK;
}

static Types::I32 KeyMintDispatch(const KmIndata& request, KmOutdata& response, KmParamSet& outputParams)
{
    switch (request.command)
    {
        case Scm::KEYMINT_CMD_OPEN_CONNECTION:
            AdoptHostPatchlevels(gRequestParams);

            return Scm::KEYMINT_ERROR_OK;

        case Scm::KEYMINT_CMD_ADD_RNG_ENTROPY:
        case Scm::KEYMINT_CMD_EARLY_BOOT_ENDED:
        case Scm::KEYMINT_CMD_DEVICE_LOCKED:
        case Scm::KEYMINT_CMD_DELETE_KEY:
        case Scm::KEYMINT_CMD_DELETE_ALL_KEYS:
            return Scm::KEYMINT_ERROR_OK;

        case Scm::KEYMINT_CMD_GEN_KEY:
            return KeyMintGenerateKey(gRequestParams, response, outputParams);

        case Scm::KEYMINT_CMD_IMPORT_KEY:
            return KeyMintImportKey(request, gRequestParams, response, outputParams);

        case Scm::KEYMINT_CMD_GET_KEY_CHARACTERISTICS:
        {
            Types::U8 key[Scm::KEYMINT_MAX_KEY_BYTES];
            Types::U32 keyLength = 0;
            const Types::I32 loaded = LoadKeyBlob(request.key, key, keyLength, outputParams);

            if (loaded != Scm::KEYMINT_ERROR_OK) return loaded;

            response.hasParams = true;

            return Scm::KEYMINT_ERROR_OK;
        }

        case Scm::KEYMINT_CMD_UPGRADE_KEY:
        {
            Types::U8 key[Scm::KEYMINT_MAX_KEY_BYTES];
            Types::U32 keyLength = 0;
            const Types::I32 loaded = LoadKeyBlob(request.key, key, keyLength, outputParams);

            if (loaded != Scm::KEYMINT_ERROR_OK) return loaded;

            const Types::I32 stored = StoreGeneratedKey(key, keyLength, outputParams, response);

            response.hasParams = false;

            return stored;
        }

        case Scm::KEYMINT_CMD_EXPORT_KEY:
            return KeyMintExportStorageKey(request, response);

        case Scm::KEYMINT_CMD_BEGIN:
            return KeyMintBegin(request, gRequestParams, response, gKeyCharacteristics, outputParams);

        case Scm::KEYMINT_CMD_UPDATE:
            return KeyMintUpdate(request, gRequestParams, response);

        case Scm::KEYMINT_CMD_FINISH:
            return KeyMintFinish(request, gRequestParams, response);

        case Scm::KEYMINT_CMD_ABORT:
            return KeyMintAbort(request);

        case Scm::KEYMINT_CMD_GET_SHARED_SECRET_PARAMS:
            return KeyMintSharedSecretParameters(response);

        case Scm::KEYMINT_CMD_COMPUTE_SHARED_SECRET:
            return KeyMintComputeSharedSecret(request, response);

        case Scm::KEYMINT_CMD_GET_ROOT_OF_TRUST:
            return KeyMintGetRootOfTrust(request, response);

        case Scm::KEYMINT_CMD_ATTEST_EXISTING_KEY:
            if (!gStrongBoxDomain) break;

            return KeyMintAttestExistingKey(request, gRequestParams, response, outputParams);

        case Scm::GATEKEEPER_CMD_ENROLL:
            return GatekeeperEnroll(request, response);

        case Scm::GATEKEEPER_CMD_VERIFY:
            return GatekeeperVerify(request, response);

        default:
            break;
    }

    return Scm::KEYMINT_ERROR_UNIMPLEMENTED;
}

bool Scm::WrapAttestationKey(Types::U32 algorithm, const Types::U8* der, Types::U32 length, Types::U8* blob, Types::U32 capacity,
                             Types::U32& blobLength)
{
    static KmParamSet params;
    Types::U8 paramsDer[KM_PARAMS_CAPACITY];

    if (!IsAsymmetric(algorithm)) return false;
    if (!DecodeAsymmetricKey(algorithm, der, length, gAsymmetricKey)) return false;

    ParamsClear(params);

    if (!ParamsAddInteger(params, Scm::KM_TAG_ALGORITHM, algorithm)) return false;

    const Types::U32 paramsLength = BuildKmParamSet(paramsDer, sizeof(paramsDer), params);

    if (paramsLength == 0) return false;

    return KeyBlobPack(der, length, paramsDer, paramsLength, blob, capacity, blobLength);
}

bool Scm::BuildDeviceIds(const DeviceIds::Values& values, Types::U8* blob, Types::U32 capacity, Types::U32& blobLength)
{
    Types::U8 key[Scm::SHA256_DIGEST_BYTES];
    Types::U8 mac[Scm::SHA256_DIGEST_BYTES];
    Types::U8 wrapped[Scm::KEYMINT_BLOB_HEADER_BYTES + DeviceIds::MAX_VALUE_BYTES + Scm::SHA256_DIGEST_BYTES];
    Types::U8 body[Scm::KM_MAX_DEVICE_IDS_BYTES];
    Types::U8 content[KM_DER_INTEGER_CAPACITY];
    Types::U32 used = 0;

    ParamsClear(gDeviceIdParams);
    ParamsClear(gDeviceIdWrapped);
    DeviceIdsKey(key);

    for (Types::U32 slot = 0; slot < DeviceIds::SLOT_COUNT; ++slot)
    {
        const char* value = DeviceIds::Get(values, static_cast<DeviceIds::Slot>(slot));
        const Types::U32 length = static_cast<Types::U32>(strnlen(value, DeviceIds::MAX_VALUE_BYTES));
        Types::U32 wrappedLength = 0;

        if (length == 0) continue;

        DeviceIdMac(key, reinterpret_cast<const Types::U8*>(value), length, mac);

        if (!ParamsAddBytes(gDeviceIdParams, Scm::KM_TAG_SAMSUNG_DEVICE_ID_FIRST + slot, mac, sizeof(mac))) return false;
        if (!KeyBlobPack(reinterpret_cast<const Types::U8*>(value), length, nullptr, 0, wrapped, sizeof(wrapped), wrappedLength)) return false;
        if (!ParamsAddBytes(gDeviceIdWrapped, Scm::KM_TAG_SAMSUNG_DEVICE_ID_FIRST + slot, wrapped, wrappedLength)) return false;
    }

    if (!DeviceIdsMacOfParams(key, gDeviceIdParams, mac)) return false;

    const Types::U32 contentLength = DerIntegerContent(content, Scm::KM_DEVICE_IDS_VERSION);
    Types::U32 written = Asn1PutTlv(body, sizeof(body), ASN1_INTEGER, content, contentLength);

    if (written == 0) return false;

    used += written;
    written = Asn1PutTlv(body + used, sizeof(body) - used, ASN1_OCTET_STRING, mac, sizeof(mac));

    if (written == 0) return false;

    used += written;
    written = PutContextSet(body + used, sizeof(body) - used, 0, gDeviceIdParams);

    if (written == 0) return false;

    used += written;
    written = PutContextSet(body + used, sizeof(body) - used, 1, gDeviceIdWrapped);

    if (written == 0) return false;

    used += written;
    blobLength = Asn1PutTlv(blob, capacity, ASN1_SEQUENCE, body, used);

    return blobLength != 0;
}

bool Scm::KeyMintServeRequest(const Types::U8* request, Types::U32 requestLength, Types::U8* response,
                              Types::U32 responseCapacity, Types::U32& responseLength)
{
    KmIndata decoded;
    KmOutdata reply;

    responseLength = 0;
    std::memset(&reply, 0, sizeof(reply));

    if (!ParseKmIndata(request, requestLength, decoded, gRequestParams)) return false;

    ParamsClear(gResponseParams);

    reply.error = KeyMintDispatch(decoded, reply, gResponseParams);
    gLastKeyMintCommand = decoded.command;
    gLastKeyMintError = reply.error;

    if (reply.error != Scm::KEYMINT_ERROR_OK)
    {
        reply.hasInt0 = false;
        if (reply.error != Scm::GATEKEEPER_ERROR_RETRY) reply.hasLong0 = false;
        reply.hasBin0 = false;
        reply.hasBin1 = false;
        reply.hasParams = false;
    }

    const Types::U32 encoded = BuildKmOutdata(response, responseCapacity, decoded.version, decoded.command,
                                              decoded.processId, reply, gResponseParams);

    if (encoded == 0) return false;

    responseLength = encoded;

    LOG_DEBUG(Log::Category::Smc,
              "scm: keymint version %lld keymaster %lld command %lld input %u output %u error %lld encoded %u",
              static_cast<long long>(decoded.version), static_cast<long long>(decoded.keymasterVersion),
              static_cast<long long>(decoded.command), decoded.bin0.length, reply.bin0Length,
              static_cast<long long>(reply.error), encoded);

    return true;
}

Types::U32 Scm::KeyMintLiveOperations()
{
    Types::U32 live = 0;

    for (Types::U32 index = 0; index < Scm::KEYMINT_MAX_OPERATIONS; ++index)
    {
        if (gOperations[index].active) live = live + 1;
    }

    return live;
}

void Scm::KeyMintAbortAllOperations()
{
    for (Types::U32 index = 0; index < Scm::KEYMINT_MAX_OPERATIONS; ++index)
    {
        ReleaseOperation(gOperations[index]);
    }
}

static bool HandleLegacyKeymasterCommand(const Types::U8* request, Types::U32 requestSize, Types::U8* response,
                                         Types::U32 responseSize, Types::U32& responseUsed)
{
    if (requestSize < 4) return false;
    if (responseSize < 4) return false;

    const Types::U32 command = ReadLe32(request);

    std::memset(response, 0, responseSize);
    responseUsed = 4;

    if (command == LEGACY_KM_GET_VERSION)
    {
        if (responseSize < LEGACY_KM_VERSION_RESPONSE_BYTES) return false;

        WriteLe32(response + 0, 0);
        WriteLe32(response + 4, 4);
        WriteLe32(response + 8, 1);
        WriteLe32(response + 12, 0);
        WriteLe32(response + 16, 1);
        responseUsed = LEGACY_KM_VERSION_RESPONSE_BYTES;

        return true;
    }

    if (command == LEGACY_KM_SET_VERSION || command == LEGACY_KM_GET_DATE_SUPPORT)
    {
        WriteLe32(response, 0);
        responseUsed = 4;

        return true;
    }

    if (command == LEGACY_KM_SPU_INIT || command == LEGACY_KM_SPU_SSR_RESET_FLAGS ||
        command == LEGACY_KM_KEYMINT_SET_VERSION || command == LEGACY_KM_KEYMINT_CONFIGURE)
    {
        if (responseSize < LEGACY_KM_STATUS_RESPONSE_BYTES) return false;

        WriteLe32(response + 0, 0);
        WriteLe32(response + 4, 0);
        responseUsed = LEGACY_KM_STATUS_RESPONSE_BYTES;

        return true;
    }

    if (responseSize >= LEGACY_KM_STATUS_RESPONSE_BYTES)
    {
        WriteLe32(response + 0, Scm::KEYMINT_LEGACY_ERROR);
        WriteLe32(response + 4, 0);
        responseUsed = LEGACY_KM_STATUS_RESPONSE_BYTES;
    }
    else
    {
        WriteLe32(response, Scm::KEYMINT_LEGACY_ERROR);
        responseUsed = 4;
    }

    LOG_DEBUG(Log::Category::Smc, "scm: keymaster legacy command 0x%x is not implemented, answering a trusted application error",
              command);

    return true;
}

static Types::I32 HandleRootObject(Types::U8* buffer, Types::U32 bufferSize, Types::U32 operation, const SmcinvokeCounts& counts,
                                   Scm::ObjectType openFallback)
{
    const Types::U32 objectOutIndex = counts.bufferIn + counts.bufferOut + counts.objectIn;

    if (operation == Scm::CLIENT_ENV_OP_OPEN)
    {
        Types::U32 uid = 0;
        const bool haveUid = ReadOpenUid(buffer, bufferSize, counts, uid);
        const char* uidName = nullptr;
        const Scm::ObjectType type = TypeForUid(uid, haveUid, openFallback, uidName);
        const Types::U32 handle = AllocateHandle(type);

        if (handle == Scm::SMCINVOKE_TZ_OBJ_NULL)
        {
            ClearOutputs(buffer, counts);

            return Scm::OBJECT_ERROR_NOSLOTS;
        }

        LOG_DEBUG(Log::Category::Smc, "scm: smcinvoke root open uid %u (%s) handle %u", uid, uidName, handle);

        if (counts.objectOut >= 1) SetArgumentHandle(buffer, objectOutIndex, handle);

        for (Types::U32 index = 0; index < counts.bufferOut; ++index)
        {
            SetArgumentSize(buffer, counts.bufferIn + index, 0);
        }

        for (Types::U32 index = 1; index < counts.objectOut; ++index)
        {
            SetArgumentHandle(buffer, objectOutIndex + index, Scm::SMCINVOKE_TZ_OBJ_NULL);
        }

        return Scm::OBJECT_OK;
    }

    if (operation == Scm::CLIENT_ENV_OP_REGISTER || operation == Scm::CLIENT_ENV_OP_REGISTER_LEGACY ||
        operation == Scm::CLIENT_ENV_OP_REGISTER_WITH_WHITELIST || operation == Scm::CLIENT_ENV_OP_REGISTER_WITH_CREDS)
    {
        if (counts.objectOut >= 1)
        {
            const Types::U32 handle = AllocateHandle(Scm::ObjectType::ClientEnv);

            if (handle == Scm::SMCINVOKE_TZ_OBJ_NULL)
            {
                ClearOutputs(buffer, counts);

                return Scm::OBJECT_ERROR_NOSLOTS;
            }

            SetArgumentHandle(buffer, objectOutIndex, handle);

            for (Types::U32 index = 1; index < counts.objectOut; ++index)
            {
                SetArgumentHandle(buffer, objectOutIndex + index, Scm::SMCINVOKE_TZ_OBJ_NULL);
            }
        }

        for (Types::U32 index = 0; index < counts.bufferOut; ++index)
        {
            SetArgumentSize(buffer, counts.bufferIn + index, 0);
        }

        return Scm::OBJECT_OK;
    }

    if (operation == Scm::CLIENT_ENV_OP_NOTIFY_DOMAIN_CHANGE || operation == Scm::CLIENT_ENV_OP_LOAD_CMNLIB ||
        operation == Scm::CLIENT_ENV_OP_CONFIG_TA_REGION || operation == Scm::CLIENT_ENV_OP_ADCI_ACCEPT ||
        operation == Scm::CLIENT_ENV_OP_ADCI_SHUTDOWN)
    {
        LOG_TRACE(Log::Category::Smc, "scm: smcinvoke root operation %u accepted", operation);
        ClearOutputs(buffer, counts);

        return Scm::OBJECT_OK;
    }

    if (LogBudget(gInvokeErrorsLogged))
    {
        LOG_WARN(Log::Category::Smc, "scm: smcinvoke root operation %u is not implemented", operation);
    }

    ClearOutputs(buffer, counts);

    return Scm::OBJECT_ERROR_INVALID;
}

static Types::I32 HandleKeyMintTa(Types::U8* buffer, Types::U32 bufferSize, Types::U32 operation, const SmcinvokeCounts& counts)
{
    const Types::U32 objectOutIndex = counts.bufferIn + counts.bufferOut + counts.objectIn;
    Types::I32 result = Scm::OBJECT_OK;

    if (operation == 0 && counts.bufferIn >= 2 && counts.bufferOut >= 2)
    {
        const Types::U32 requestOffset = ArgumentOffset(buffer, 0);
        const Types::U32 requestSize = ArgumentSize(buffer, 0);
        const Types::U32 echoIndex = counts.bufferIn;
        const Types::U32 echoOffset = ArgumentOffset(buffer, echoIndex);
        const Types::U32 echoCapacity = ArgumentSize(buffer, echoIndex);
        const Types::U32 replyIndex = counts.bufferIn + 1;
        const Types::U32 replyOffset = ArgumentOffset(buffer, replyIndex);
        const Types::U32 replyCapacity = ArgumentSize(buffer, replyIndex);

        const Types::U32 requestRoom = RoomFor(requestOffset, requestSize, bufferSize);
        const Types::U32 echoRoom = RoomFor(echoOffset, echoCapacity, bufferSize);
        const Types::U32 replyRoom = RoomFor(replyOffset, replyCapacity, bufferSize);
        const Types::U32 echoed = requestRoom < echoRoom ? requestRoom : echoRoom;

        if (echoed != 0) std::memmove(buffer + echoOffset, buffer + requestOffset, echoed);

        SetArgumentSize(buffer, echoIndex, echoed);

        const Types::U8* requestDer = nullptr;
        Types::U32 requestDerLength = 0;

        for (Types::U32 index = 0; index < counts.bufferIn && requestDer == nullptr; ++index)
        {
            const Types::U32 offset = ArgumentOffset(buffer, index);
            const Types::U32 size = ArgumentSize(buffer, index);
            const Types::U32 room = RoomFor(offset, size, bufferSize);

            if (room == 0 || room != size) continue;

            Types::U32 payloadLength = 0;
            const Types::U8* payload = SharedBufferPayload(buffer + offset, size, payloadLength);

            if (payloadLength < 2 || payload[0] != ASN1_SEQUENCE) continue;

            requestDer = payload;
            requestDerLength = payloadLength;
        }

        if (requestDer != nullptr && replyRoom >= KM_MINIMUM_RESPONSE_BYTES)
        {
            Types::U32 encoded = 0;

            std::memset(buffer + replyOffset, 0, replyRoom);

            const bool served = Scm::KeyMintServeRequest(requestDer, requestDerLength,
                                                         buffer + replyOffset + KM_SHARED_LENGTH_PREFIX,
                                                         replyRoom - KM_SHARED_LENGTH_PREFIX, encoded);

            if (!served || encoded == 0)
            {
                SetArgumentSize(buffer, replyIndex, 0);

                if (LogBudget(gInvokeErrorsLogged))
                {
                    LOG_WARN(Log::Category::Smc, "scm: keymint could not answer a %u byte request inside %u reply bytes",
                             requestDerLength, replyRoom);
                }

                result = Scm::OBJECT_ERROR_SIZE_OUT;
            }
            else
            {
                WriteLe64(buffer + replyOffset, encoded);
                SetArgumentSize(buffer, replyIndex, KM_SHARED_LENGTH_PREFIX + encoded);

                LOG_DEBUG(Log::Category::Smc, "scm: keymint command %lld answered with error %lld in %u encoded bytes",
                          static_cast<long long>(gLastKeyMintCommand), static_cast<long long>(gLastKeyMintError), encoded);
            }
        }
        else if (replyRoom == 0)
        {
            SetArgumentSize(buffer, replyIndex, 0);

            if (LogBudget(gInvokeErrorsLogged))
            {
                LOG_WARN(Log::Category::Smc, "scm: keymint reply buffer at offset %u lies outside the %u byte request",
                         replyOffset, bufferSize);
            }

            result = Scm::OBJECT_ERROR_SIZE_OUT;
        }
        else
        {
            Types::U32 responseUsed = 0;

            if (requestRoom == requestSize &&
                HandleLegacyKeymasterCommand(buffer + requestOffset, requestSize, buffer + replyOffset, replyRoom, responseUsed))
            {
                SetArgumentSize(buffer, replyIndex, responseUsed);
            }
            else
            {
                std::memset(buffer + replyOffset, 0, replyRoom);
                SetArgumentSize(buffer, replyIndex, 0);

                if (LogBudget(gInvokeErrorsLogged))
                {
                    LOG_WARN(Log::Category::Smc, "scm: keymint request carried neither a key request nor a legacy command");
                }

                result = Scm::OBJECT_ERROR_INVALID;
            }
        }
    }

    for (Types::U32 index = 0; index < counts.objectOut; ++index)
    {
        SetArgumentHandle(buffer, objectOutIndex + index, Scm::SMCINVOKE_TZ_OBJ_NULL);
    }

    return result;
}

static Scm::ObjectType ApplicationForRequest(const Types::U8* buffer, Types::U32 bufferSize, const SmcinvokeCounts& counts)
{
    const Types::U32 nameLength = static_cast<Types::U32>(std::strlen(HwVault::APP_NAME));
    const Types::U32 qtiNameLength = static_cast<Types::U32>(std::strlen(QtiKeymaster::APP_NAME));

    for (Types::U32 index = 0; index < counts.bufferIn; ++index)
    {
        const Types::U32 offset = ArgumentOffset(buffer, index);
        Types::U32 size = ArgumentSize(buffer, index);

        if (RoomFor(offset, size, bufferSize) != size) continue;

        Types::U32 qtiSize = size;

        if (qtiSize == qtiNameLength + 1 && buffer[offset + qtiNameLength] == 0) qtiSize = qtiNameLength;

        if (qtiSize == qtiNameLength && std::memcmp(buffer + offset, QtiKeymaster::APP_NAME, qtiNameLength) == 0)
        {
            LOG_DEBUG(Log::Category::Smc, "scm: smcinvoke application '%s' is served by the qti keymaster trusted application model",
                      QtiKeymaster::APP_NAME);

            return Scm::ObjectType::QtiKeymasterTa;
        }

        if (size == nameLength + 1 && buffer[offset + nameLength] == 0) size = nameLength;
        if (size != nameLength || std::memcmp(buffer + offset, HwVault::APP_NAME, nameLength) != 0) continue;

        LOG_DEBUG(Log::Category::Smc, "scm: smcinvoke application '%s' is served by the hwvault trusted application model",
                  HwVault::APP_NAME);

        return Scm::ObjectType::HwVaultTa;
    }

    return Scm::ObjectType::KeyMintTa;
}

static Types::I32 HandleQtiKeymasterTa(Types::U8* buffer, Types::U32 bufferSize, Types::U32 operation, const SmcinvokeCounts& counts)
{
    const Types::U32 objectOutIndex = counts.bufferIn + counts.bufferOut + counts.objectIn;

    for (Types::U32 index = 0; index < counts.objectOut; ++index)
    {
        SetArgumentHandle(buffer, objectOutIndex + index, Scm::SMCINVOKE_TZ_OBJ_NULL);
    }

    if (operation != 0 && counts.total == 0)
    {
        LOG_DEBUG(Log::Category::Smc, "scm: qti keymaster operation %u without arguments accepted", operation);

        return Scm::OBJECT_OK;
    }

    if (operation != 0 || counts.bufferIn < 1 || counts.bufferOut < 2)
    {
        if (LogBudget(gInvokeErrorsLogged))
        {
            LOG_WARN(Log::Category::Smc, "scm: qti keymaster operation %u with %u inputs, %u outputs and %u objects is not implemented",
                     operation, counts.bufferIn, counts.bufferOut, counts.objectIn);
        }

        ClearOutputs(buffer, counts);

        return Scm::OBJECT_ERROR_INVALID;
    }

    const Types::U32 requestOffset = ArgumentOffset(buffer, 0);
    const Types::U32 requestSize = ArgumentSize(buffer, 0);
    const Types::U32 echoIndex = counts.bufferIn;
    const Types::U32 replyIndex = counts.bufferIn + 1;
    const Types::U32 echoOffset = ArgumentOffset(buffer, echoIndex);
    const Types::U32 replyOffset = ArgumentOffset(buffer, replyIndex);
    const Types::U32 requestRoom = RoomFor(requestOffset, requestSize, bufferSize);
    const Types::U32 echoRoom = RoomFor(echoOffset, ArgumentSize(buffer, echoIndex), bufferSize);
    const Types::U32 replyRoom = RoomFor(replyOffset, ArgumentSize(buffer, replyIndex), bufferSize);

    if (requestRoom != requestSize || replyRoom == 0)
    {
        ClearOutputs(buffer, counts);

        return Scm::OBJECT_ERROR_SIZE_OUT;
    }

    Types::U32 responseBytes = 0;

    if (!QtiKeymaster::Serve(buffer + requestOffset, requestSize, buffer + replyOffset, replyRoom, responseBytes))
    {
        ClearOutputs(buffer, counts);

        return Scm::OBJECT_ERROR_SIZE_OUT;
    }

    const Types::U32 echoed = requestRoom < echoRoom ? requestRoom : echoRoom;

    if (echoed != 0 && echoOffset != requestOffset) std::memmove(buffer + echoOffset, buffer + requestOffset, echoed);

    SetArgumentSize(buffer, echoIndex, echoed);
    SetArgumentSize(buffer, replyIndex, responseBytes);

    for (Types::U32 index = 2; index < counts.bufferOut; ++index)
    {
        SetArgumentSize(buffer, counts.bufferIn + index, 0);
    }

    return Scm::OBJECT_OK;
}

static Types::I32 HandleHwVaultTa(Types::U8* buffer, Types::U32 bufferSize, Types::U32 operation, const SmcinvokeCounts& counts)
{
    const Types::U32 objectOutIndex = counts.bufferIn + counts.bufferOut + counts.objectIn;

    for (Types::U32 index = 0; index < counts.objectOut; ++index)
    {
        SetArgumentHandle(buffer, objectOutIndex + index, Scm::SMCINVOKE_TZ_OBJ_NULL);
    }

    if (operation != 0 || counts.bufferIn < 1 || counts.bufferOut < 2)
    {
        if (LogBudget(gInvokeErrorsLogged))
        {
            LOG_WARN(Log::Category::Smc, "scm: hwvault operation %u with %u inputs and %u outputs is not implemented", operation,
                     counts.bufferIn, counts.bufferOut);
        }

        ClearOutputs(buffer, counts);

        return Scm::OBJECT_ERROR_INVALID;
    }

    const Types::U32 requestOffset = ArgumentOffset(buffer, 0);
    const Types::U32 requestSize = ArgumentSize(buffer, 0);
    const Types::U32 echoIndex = counts.bufferIn;
    const Types::U32 replyIndex = counts.bufferIn + 1;
    const Types::U32 echoOffset = ArgumentOffset(buffer, echoIndex);
    const Types::U32 replyOffset = ArgumentOffset(buffer, replyIndex);
    const Types::U32 requestRoom = RoomFor(requestOffset, requestSize, bufferSize);
    const Types::U32 echoRoom = RoomFor(echoOffset, ArgumentSize(buffer, echoIndex), bufferSize);
    const Types::U32 replyRoom = RoomFor(replyOffset, ArgumentSize(buffer, replyIndex), bufferSize);

    if (requestRoom != requestSize || replyRoom == 0)
    {
        ClearOutputs(buffer, counts);

        return Scm::OBJECT_ERROR_SIZE_OUT;
    }

    Types::U32 responseBytes = 0;

    if (!HwVault::Serve(buffer + requestOffset, requestSize, buffer + replyOffset, replyRoom, responseBytes))
    {
        ClearOutputs(buffer, counts);

        return Scm::OBJECT_ERROR_SIZE_OUT;
    }

    const Types::U32 echoed = requestRoom < echoRoom ? requestRoom : echoRoom;

    if (echoed != 0 && echoOffset != requestOffset) std::memmove(buffer + echoOffset, buffer + requestOffset, echoed);

    SetArgumentSize(buffer, echoIndex, echoed);
    SetArgumentSize(buffer, replyIndex, responseBytes);

    for (Types::U32 index = 2; index < counts.bufferOut; ++index)
    {
        SetArgumentSize(buffer, counts.bufferIn + index, 0);
    }

    return Scm::OBJECT_OK;
}

static Types::I32 HandleAppController(Types::U8* buffer, Types::U32 bufferSize, Types::U32 operation,
                                      const SmcinvokeCounts& counts)
{
    const Types::U32 objectOutIndex = counts.bufferIn + counts.bufferOut + counts.objectIn;

    const Scm::ObjectType application = ApplicationForRequest(buffer, bufferSize, counts);

    LOG_TRACE(Log::Category::Smc, "scm: smcinvoke application controller operation %u", operation);

    for (Types::U32 index = 0; index < counts.objectOut; ++index)
    {
        const Types::U32 handle = AllocateHandle(application);

        if (handle == Scm::SMCINVOKE_TZ_OBJ_NULL)
        {
            ClearOutputs(buffer, counts);

            return Scm::OBJECT_ERROR_NOSLOTS;
        }

        SetArgumentHandle(buffer, objectOutIndex + index, handle);
    }

    for (Types::U32 index = 0; index < counts.bufferOut; ++index)
    {
        SetArgumentSize(buffer, counts.bufferIn + index, 0);
    }

    return Scm::OBJECT_OK;
}

static Types::I32 HandleListenerRegistrar(Types::U8* buffer, Types::U32 bufferSize, Types::U32 operation, Types::U32 counts,
                                          const SmcinvokeCounts& decoded)
{
    if (operation == Scm::LISTENER_REG_OP_REGISTER && counts == Scm::PackCounts(1, 0, 2, 0))
    {
        Types::U32 listenerId = 0;
        const bool haveId = ReadOpenUid(buffer, bufferSize, decoded, listenerId);

        LOG_DEBUG(Log::Category::Smc, "scm: smcinvoke listener registration for id %u%s, callbacks are not modelled", listenerId,
                  haveId ? "" : " (absent)");

        return Scm::OBJECT_OK;
    }

    if (LogBudget(gInvokeErrorsLogged))
    {
        LOG_WARN(Log::Category::Smc, "scm: smcinvoke listener registrar operation %u counts 0x%x is not implemented", operation,
                 counts);
    }

    ClearOutputs(buffer, decoded);

    return Scm::OBJECT_ERROR_INVALID;
}

static Types::I32 SmcinvokeDispatch(Types::U8* buffer, Types::U32 bufferSize, Types::U32 handle, Types::U32 operation,
                                    Types::U32 counts, const SmcinvokeCounts& decoded)
{
    if (operation == Scm::OBJECT_OP_RELEASE)
    {
        if (handle > Scm::SMCINVOKE_TZ_ROOT_OBJ && handle < Scm::SMCINVOKE_MAX_OBJECTS && gObjects[handle].active)
        {
            if (gObjects[handle].refCount > 0) gObjects[handle].refCount -= 1;

            if (gObjects[handle].refCount == 0)
            {
                gObjects[handle].active = false;
                gObjects[handle].type = Scm::ObjectType::None;
            }
        }

        return Scm::OBJECT_OK;
    }

    if (operation == Scm::OBJECT_OP_RETAIN)
    {
        if (handle > 0 && handle < Scm::SMCINVOKE_MAX_OBJECTS && gObjects[handle].active) gObjects[handle].refCount += 1;

        return Scm::OBJECT_OK;
    }

    Scm::ObjectType type = Scm::ObjectType::None;

    if (handle == Scm::SMCINVOKE_TZ_ROOT_OBJ)
    {
        type = Scm::ObjectType::Root;
    }
    else if (handle < Scm::SMCINVOKE_MAX_OBJECTS && gObjects[handle].active)
    {
        type = gObjects[handle].type;
    }
    else
    {
        if (LogBudget(gInvokeErrorsLogged))
        {
            LOG_WARN(Log::Category::Smc, "scm: smcinvoke call on the unknown object handle %u operation %u", handle, operation);
        }

        return Scm::OBJECT_ERROR_BADOBJ;
    }

    if (type == Scm::ObjectType::Root) return HandleRootObject(buffer, bufferSize, operation, decoded, Scm::ObjectType::KeyMintTa);

    if (type == Scm::ObjectType::ClientEnv)
    {
        return HandleRootObject(buffer, bufferSize, operation, decoded, Scm::ObjectType::AppController);
    }

    if (type == Scm::ObjectType::KeyMintTa) return HandleKeyMintTa(buffer, bufferSize, operation, decoded);
    if (type == Scm::ObjectType::HwVaultTa) return HandleHwVaultTa(buffer, bufferSize, operation, decoded);
    if (type == Scm::ObjectType::QtiKeymasterTa) return HandleQtiKeymasterTa(buffer, bufferSize, operation, decoded);
    if (type == Scm::ObjectType::ListenerRegistrar) return HandleListenerRegistrar(buffer, bufferSize, operation, counts, decoded);
    if (type == Scm::ObjectType::AppController) return HandleAppController(buffer, bufferSize, operation, decoded);

    LOG_TRACE(Log::Category::Smc, "scm: smcinvoke generic object %u operation %u", handle, operation);
    ClearOutputs(buffer, decoded);

    return Scm::OBJECT_OK;
}

static void SetInvokeResult(CpuState::Core& core, Types::I32 objectResult)
{
    core.x[0] = static_cast<Types::U64>(Scm::RET_SUCCESS);
    core.x[1] = Scm::SMCINVOKE_RESULT_DONE;
    core.x[2] = SignExtend(objectResult);
    core.x[3] = 0;
}

static void ServiceSmcinvokeInvoke(CpuState::Core& core, Types::U64 requestAddress, Types::U64 requestSize)
{
    const Types::U32 bufferSize = static_cast<Types::U32>(requestSize);

    if (requestAddress == 0 || bufferSize < Scm::SMCINVOKE_HEADER_BYTES)
    {
        SetInvokeResult(core, Scm::OBJECT_ERROR_INVALID);
        return;
    }

    if (requestSize > Scm::SMCINVOKE_MAX_BUFFER_BYTES)
    {
        LOG_WARN(Log::Category::Smc, "scm: smcinvoke request of %llu bytes exceeds the modelled maximum",
                 static_cast<unsigned long long>(requestSize));
        SetInvokeResult(core, Scm::OBJECT_ERROR_SIZE_IN);
        return;
    }

    if (!Types::IsOk(Memory::ReadBlock(requestAddress, gInvokeBuffer, bufferSize)))
    {
        LOG_WARN(Log::Category::Smc, "scm: smcinvoke request buffer at 0x%llx is not readable",
                 static_cast<unsigned long long>(requestAddress));
        SetInvokeResult(core, Scm::OBJECT_ERROR_INVALID);
        return;
    }

    const Types::U32 handle = ReadLe32(gInvokeBuffer);
    const Types::U32 operation = ReadLe32(gInvokeBuffer + 4);
    const Types::U32 counts = ReadLe32(gInvokeBuffer + 8);
    const SmcinvokeCounts decoded = DecodeCounts(counts);
    const Types::U64 argumentsEnd = Types::U64(Scm::SMCINVOKE_HEADER_BYTES) + Types::U64(decoded.total) * Scm::SMCINVOKE_ARG_BYTES;

    if (bufferSize < argumentsEnd)
    {
        if (LogBudget(gInvokeErrorsLogged))
        {
            LOG_WARN(Log::Category::Smc, "scm: smcinvoke request of %u bytes cannot hold %u arguments", bufferSize, decoded.total);
        }

        SetInvokeResult(core, Scm::OBJECT_ERROR_SIZE_IN);
        return;
    }

    LOG_TRACE(Log::Category::Smc, "scm: smcinvoke handle %u operation %u counts 0x%x size %u", handle, operation, counts,
              bufferSize);

    const Types::I32 objectResult = SmcinvokeDispatch(gInvokeBuffer, bufferSize, handle, operation, counts, decoded);

    if (!Types::IsOk(Memory::WriteBlock(requestAddress, gInvokeBuffer, bufferSize)))
    {
        LOG_WARN(Log::Category::Smc, "scm: smcinvoke reply buffer at 0x%llx is not writable",
                 static_cast<unsigned long long>(requestAddress));
        SetInvokeResult(core, Scm::OBJECT_ERROR_INVALID);
        return;
    }

    SetInvokeResult(core, objectResult);
}

static QseeAppEntry* FindAppByName(const char* name)
{
    for (Types::U32 index = 0; index < QSEE_APP_COUNT; ++index)
    {
        if (std::strcmp(gAppTable[index].name, name) == 0) return &gAppTable[index];
    }

    return nullptr;
}

static QseeAppEntry* FindAppById(Types::U32 appId)
{
    for (Types::U32 index = 0; index < QSEE_APP_COUNT; ++index)
    {
        if (gAppTable[index].appId == appId) return &gAppTable[index];
    }

    return nullptr;
}

static void ServiceAppManager(CpuState::Core& core, Types::U32 command, const Types::U64* arguments)
{
    core.x[1] = Scm::QSEE_RESULT_SUCCESS;
    core.x[2] = 0;
    core.x[3] = 0;

    if (command == Scm::TOS_APP_START)
    {
        QseeAppEntry* app = gPendingLoad != nullptr ? gPendingLoad : &gAppTable[0];

        app->loaded = true;
        gPendingLoad = nullptr;

        LOG_DEBUG(Log::Category::Smc, "scm: trusted application '%s' started with id %u", app->name, app->appId);

        core.x[2] = Scm::QSEE_RESP_TYPE_APP_ID;
        core.x[3] = app->appId;
    }
    else if (command == Scm::TOS_APP_LOOKUP)
    {
        char name[APP_NAME_CAPACITY];
        Types::U32 length = static_cast<Types::U32>(arguments[1]);

        if (length > APP_NAME_CAPACITY - 1) length = APP_NAME_CAPACITY - 1;

        std::memset(name, 0, sizeof(name));

        if (arguments[0] != 0 && length != 0)
        {
            if (!Types::IsOk(Memory::ReadBlock(arguments[0], name, length)))
            {
                LOG_WARN(Log::Category::Smc, "scm: trusted application name at 0x%llx is not readable",
                         static_cast<unsigned long long>(arguments[0]));
                SetResult(core, Scm::RET_EINVAL_ADDR);
                return;
            }
        }

        QseeAppEntry* app = FindAppByName(name);

        LOG_DEBUG(Log::Category::Smc, "scm: trusted application lookup of '%s' -> %s", name,
                  (app != nullptr && app->loaded) ? "loaded" : "not loaded");

        if (app != nullptr && app->loaded)
        {
            core.x[2] = Scm::QSEE_RESP_TYPE_APP_ID;
            core.x[3] = app->appId;
        }
        else
        {
            gPendingLoad = app;
            core.x[1] = Scm::QSEE_RESULT_FAILURE;
        }
    }
    else if (command == Scm::TOS_APP_GET_STATE)
    {
        const QseeAppEntry* app = FindAppById(static_cast<Types::U32>(arguments[0]));

        core.x[1] = Scm::QSEE_RESULT_SUCCESS;
        core.x[3] = (app != nullptr && app->loaded) ? 1 : 0;
    }
    else if (command == Scm::TOS_APP_SHUTDOWN)
    {
        QseeAppEntry* app = FindAppById(static_cast<Types::U32>(arguments[0]));

        LOG_DEBUG(Log::Category::Smc, "scm: trusted application shutdown of id %llu ('%s')",
                  static_cast<unsigned long long>(arguments[0]), app != nullptr ? app->name : "unknown");

        if (app != nullptr) app->loaded = false;
    }
    else
    {
        LOG_DEBUG(Log::Category::Smc, "scm: trusted operating system application manager command 0x%x accepted with no payload",
                  command);
    }

    SetResult(core, Scm::RET_SUCCESS);
}

static bool IceSlotValid(Types::U32 slot)
{
    return slot < Scm::ICE_MAX_SLOTS;
}

static void ServiceIceSetKey(CpuState::Core& core, const Types::U64* arguments, bool legacy)
{
    const Types::U32 guestSlot = static_cast<Types::U32>(arguments[0]);
    const Types::U32 slot = legacy ? Scm::IceMapSlot(guestSlot) : guestSlot;
    const Types::U64 keyAddress = arguments[1];
    Types::U32 keySize = static_cast<Types::U32>(arguments[2]);
    const Types::U64 extendedAddress = arguments[3];

    if (!IceSlotValid(slot) || (legacy && guestSlot >= Scm::ICE_NUM_KEYSLOTS))
    {
        LOG_WARN(Log::Category::Smc, "scm: inline crypto engine key slot %u is out of range", slot);
        SetResult(core, Scm::RET_EINVAL_ARG);
        return;
    }

    if (keySize != 32 && keySize != Scm::ICE_KEY_BYTES && keySize != Scm::WRAPPED_KEY_BYTES)
    {
        SetResult(core, Scm::RET_EINVAL_ARG);
        return;
    }

    Types::U8 extended[ICE_EXT_ARGUMENT_WORDS * 8];
    Types::U32 cipher = 0;
    Types::U32 dataUnitSize = 0;

    std::memset(extended, 0, sizeof(extended));

    if (extendedAddress != 0 && Types::IsOk(Memory::ReadBlock(extendedAddress, extended, sizeof(extended))))
    {
        cipher = static_cast<Types::U32>(ReadLe64(extended));
        dataUnitSize = static_cast<Types::U32>(ReadLe64(extended + 8));
    }

    Types::U8 key[Scm::ICE_KEY_BYTES] = {};
    Types::U8 wrapped[Scm::WRAPPED_KEY_BYTES];
    Types::U8* input = keySize == Scm::WRAPPED_KEY_BYTES ? wrapped : key;

    if (!Types::IsOk(Memory::ReadBlock(keyAddress, input, keySize)))
    {
        SetResult(core, Scm::RET_EINVAL_ADDR);
        return;
    }

    if (keySize == Scm::WRAPPED_KEY_BYTES && !StorageUnwrapKey(wrapped, keySize, key))
    {
        SetResult(core, Scm::RET_EINVAL_ARG);
        return;
    }

    if (keySize == Scm::WRAPPED_KEY_BYTES) keySize = Scm::ICE_KEY_BYTES;

    {
        std::lock_guard<std::mutex> guard(gIceMutex);
        gIceSlots[slot].active = true;
        gIceSlots[slot].keySize = keySize;
        gIceSlots[slot].cipher = cipher;
        gIceSlots[slot].dataUnitSize = dataUnitSize;
        std::memcpy(gIceSlots[slot].key, key, Scm::ICE_KEY_BYTES);
    }

    LOG_DEBUG(Log::Category::Smc, "scm: inline crypto engine slot %u programmed with %u key bytes", slot, keySize);

    SetResult(core, Scm::RET_SUCCESS);
}

static void ServiceIceClearKey(CpuState::Core& core, const Types::U64* arguments, bool legacy)
{
    const Types::U32 guestSlot = static_cast<Types::U32>(arguments[0]);
    const Types::U32 slot = legacy ? Scm::IceMapSlot(guestSlot) : guestSlot;

    if (!IceSlotValid(slot) || (legacy && guestSlot >= Scm::ICE_NUM_KEYSLOTS))
    {
        LOG_WARN(Log::Category::Smc, "scm: inline crypto engine clear of out of range slot %u", slot);
        SetResult(core, Scm::RET_EINVAL_ARG);
        return;
    }

    {
        std::lock_guard<std::mutex> guard(gIceMutex);
        std::memset(&gIceSlots[slot], 0, sizeof(gIceSlots[slot]));
    }

    LOG_DEBUG(Log::Category::Smc, "scm: inline crypto engine slot %u cleared", slot);

    SetResult(core, Scm::RET_SUCCESS);
}

static void ServiceIceDeriveRawSecret(CpuState::Core& core, const Types::U64* arguments)
{
    const Types::U64 keyAddress = arguments[0];
    const Types::U32 keySize = static_cast<Types::U32>(arguments[1]);
    const Types::U64 secretAddress = arguments[2];
    const Types::U32 secretSize = static_cast<Types::U32>(arguments[3]);

    if (keySize != Scm::WRAPPED_KEY_BYTES || secretSize != Scm::SHA256_DIGEST_BYTES)
    {
        SetResult(core, Scm::RET_EINVAL_ARG);
        return;
    }

    Types::U8 wrapped[Scm::WRAPPED_KEY_BYTES];
    Types::U8 key[Scm::ICE_KEY_BYTES];
    Types::U8 digest[Scm::SHA256_DIGEST_BYTES];

    if (!Types::IsOk(Memory::ReadBlock(keyAddress, wrapped, keySize)))
    {
        SetResult(core, Scm::RET_EINVAL_ADDR);
        return;
    }

    if (!StorageUnwrapKey(wrapped, keySize, key))
    {
        SetResult(core, Scm::RET_EINVAL_ARG);
        return;
    }

    StorageDeriveKey(key, sizeof(key), 3, digest);
    const Types::U32 written = sizeof(digest);

    if (!Types::IsOk(Memory::WriteBlock(secretAddress, digest, written)))
    {
        LOG_WARN(Log::Category::Smc, "scm: derived secret buffer at 0x%llx is not writable",
                 static_cast<unsigned long long>(secretAddress));
        SetResult(core, Scm::RET_EINVAL_ADDR);
        return;
    }

    LOG_DEBUG(Log::Category::Smc, "scm: derived %u secret bytes from a %u byte wrapped key", written, keySize);

    SetResult(core, Scm::RET_SUCCESS);
}

static bool SipServiceClaimed(Types::U32 service)
{
    switch (service)
    {
        case Scm::SVC_BOOT:
        case Scm::SVC_PIL:
        case Scm::SVC_UTIL:
        case Scm::SVC_TZ:
        case Scm::SVC_IO:
        case Scm::SVC_INFO:
        case Scm::SVC_PWR:
        case Scm::SVC_MP:
        case Scm::SVC_DCVS:
        case Scm::SVC_OCMEM:
        case Scm::SVC_ES:
        case Scm::SVC_HDCP:
        case Scm::SVC_LMH:
        case Scm::SVC_SMMU_PROGRAM:
        case Scm::SVC_QDSS:
        case Scm::SVC_CAMERA:
        case Scm::SVC_RTIC:
        case Scm::SVC_TSENS:
        case Scm::SVC_WAITQ:
            return true;
        default:
            return false;
    }
}

static bool MpCommandImplemented(Types::U32 command)
{
    switch (command)
    {
        case Scm::MP_RESTORE_SEC_CFG:
        case Scm::MP_IOMMU_SECURE_PTBL_SIZE:
        case Scm::MP_IOMMU_SECURE_PTBL_INIT:
        case Scm::MP_VIDEO_VAR:
        case Scm::MP_MEM_PROTECT_REGION_ID:
        case Scm::MP_MEM_PROTECT_LOCK_ID2_FLAT:
        case Scm::MP_IOMMU_SECURE_MAP2_FLAT:
        case Scm::MP_IOMMU_SECURE_UNMAP2_FLAT:
        case Scm::MP_ASSIGN:
        case Scm::MP_CMD_SD_CTRL:
        case Scm::MP_CP_SMMU_APERTURE_ID:
        case Scm::MP_SHM_BRIDGE_ENABLE:
        case Scm::MP_SHM_BRIDGE_DELETE:
        case Scm::MP_SHM_BRIDGE_CREATE:
        case Scm::MP_SMMU_PREPARE_ATOS_ID:
        case Scm::MP_MPU_LOCK_NS_REGION:
            return true;
        default:
            return false;
    }
}

static bool DcvsCommandImplemented(Types::U32 command)
{
    switch (command)
    {
        case Scm::DCVS_RESET:
        case Scm::DCVS_UPDATE:
        case Scm::DCVS_INIT:
        case Scm::DCVS_UPDATE_V2:
        case Scm::DCVS_INIT_V2:
        case Scm::DCVS_INIT_CA_V2:
        case Scm::DCVS_UPDATE_CA_V2:
            return true;
        default:
            return false;
    }
}

static bool AppManagerCommandImplemented(Types::U32 command)
{
    if (command >= Scm::TOS_APP_START && command <= Scm::TOS_APP_UNLOAD_SERVICES) return true;
    if (command == Scm::TOS_QUERY_ENCR_LOG_FEAT_ID) return true;
    if (command == Scm::TOS_REQUEST_ENCR_LOG_ID) return true;

    return false;
}

static bool CommandImplemented(Types::U32 owner, Types::U32 service, Types::U32 command)
{
    if (owner == Scm::OWNER_OEM)
    {
        if (service != Scm::OEM_SVC_POWER) return false;

        return command == Scm::OEM_POWER_REBOOT || command == Scm::OEM_POWER_CUSTOM_REBOOT;
    }

    if (owner >= Scm::OWNER_TRUSTED_OS && owner <= Scm::OWNER_MAX)
    {
        if (service == Scm::TOS_SVC_APP_MGR) return AppManagerCommandImplemented(command);

        if (service == Scm::TOS_SVC_SMCINVOKE)
        {
            return command == Scm::TOS_SMCINVOKE_INVOKE || command == Scm::TOS_SMCINVOKE_INVOKE_LEGACY ||
                   command == Scm::TOS_SMCINVOKE_CB_RSP;
        }

        return false;
    }

    if (owner != Scm::OWNER_SIP) return false;
    if (!SipServiceClaimed(service)) return false;

    if (service == Scm::SVC_INFO) return command == Scm::INFO_IS_CALL_AVAIL || command == Scm::INFO_GET_FEAT_VERSION;
    if (service == Scm::SVC_MP) return MpCommandImplemented(command);
    if (service == Scm::SVC_DCVS) return DcvsCommandImplemented(command);
    if (service == Scm::SVC_TSENS) return command == Scm::TSENS_INIT_ID;

    if (service == Scm::SVC_ES)
    {
        return command == Scm::ES_INVALIDATE_ICE_KEY || command == Scm::ES_SET_ICE_KEY ||
               command == Scm::ES_CONFIG_SET_ICE_KEY_V2 || command == Scm::ES_CLEAR_ICE_KEY ||
               command == Scm::ES_DERIVE_RAW_SECRET;
    }

    return true;
}

static void ReportUnsupported(CpuState::Core& core, Types::U32 owner, Types::U32 service, Types::U32 command)
{
    if (LogBudget(gUnsupportedLogged))
    {
        LOG_WARN(Log::Category::Smc, "scm: owner 0x%x service 0x%x command 0x%x is not implemented, answering not supported",
                 owner, service, command);
    }

    SetResult(core, Scm::RET_EOPNOTSUPP);
}

static void ServiceInfo(CpuState::Core& core, Types::U32 command, const Types::U64* arguments)
{
    if (command == Scm::INFO_IS_CALL_AVAIL)
    {
        core.x[1] = Scm::IsCallAvailable(arguments[0]) ? 1 : 0;

        LOG_TRACE(Log::Category::Smc, "scm: availability query for 0x%llx answered %llu",
                  static_cast<unsigned long long>(arguments[0]), static_cast<unsigned long long>(core.x[1]));

        SetResult(core, Scm::RET_SUCCESS);
        return;
    }

    core.x[1] = Scm::FeatureVersion(arguments[0]);

    SetResult(core, Scm::RET_SUCCESS);
}

static void ServicePil(CpuState::Core& core, Types::U32 command, const Types::U64* arguments)
{
    if (command == Scm::PIL_PAS_IS_SUPPORTED)
    {
        core.x[1] = 1;
        SetResult(core, Scm::RET_SUCCESS);
        return;
    }

    if (command == Scm::PIL_PAS_AUTH_AND_RESET || command == Scm::PIL_PAS_SHUTDOWN)
    {
        LOG_DEBUG(Log::Category::Smc, "scm: peripheral image loader %s for identifier %llu",
                  command == Scm::PIL_PAS_AUTH_AND_RESET ? "authenticate and reset" : "shutdown",
                  static_cast<unsigned long long>(arguments[0]));

        const Types::U32 pasId = static_cast<Types::U32>(arguments[0]);
        const bool start = command == Scm::PIL_PAS_AUTH_AND_RESET;

        for (Types::U32 index = 0; index < gPasSinkCount; ++index)
        {
            if (!gPasSinks[index].sink) continue;

            gPasSinks[index].sink(gPasSinks[index].context, pasId, start);
        }

        SetResult(core, Scm::RET_SUCCESS);
        return;
    }

    LOG_TRACE(Log::Category::Smc, "scm: peripheral image loader command 0x%x for identifier %llu", command,
              static_cast<unsigned long long>(arguments[0]));

    SetResult(core, Scm::RET_SUCCESS);
}

static void ServiceMemoryProtection(CpuState::Core& core, Types::U32 command, const Types::U64* arguments)
{
    if (command == Scm::MP_IOMMU_SECURE_PTBL_SIZE)
    {
        core.x[1] = Scm::MP_IOMMU_SECURE_PTBL_SIZE_BYTES;
        SetResult(core, Scm::RET_SUCCESS);
        return;
    }

    if (command == Scm::MP_SHM_BRIDGE_CREATE)
    {
        core.x[1] = static_cast<Types::U64>(Scm::RET_SUCCESS);
        core.x[2] = gNextShmBridgeHandle;
        gNextShmBridgeHandle += 1;
        SetResult(core, Scm::RET_SUCCESS);
        return;
    }

    if (command == Scm::MP_ASSIGN)
    {
        LOG_DEBUG(Log::Category::Smc, "scm: memory assignment of the region described at 0x%llx accepted without a transfer",
                  static_cast<unsigned long long>(arguments[0]));
    }

    SetResult(core, Scm::RET_SUCCESS);
}

static void ServiceSip(CpuState::Core& core, Types::U32 service, Types::U32 command, const Types::U64* arguments)
{
    if (!CommandImplemented(Scm::OWNER_SIP, service, command))
    {
        ReportUnsupported(core, Scm::OWNER_SIP, service, command);
        return;
    }

    if (service == Scm::SVC_INFO)
    {
        ServiceInfo(core, command, arguments);
        return;
    }

    if (service == Scm::SVC_PIL)
    {
        ServicePil(core, command, arguments);
        return;
    }

    if (service == Scm::SVC_MP)
    {
        ServiceMemoryProtection(core, command, arguments);
        return;
    }

    if (service == Scm::SVC_ES)
    {
        if (command == Scm::ES_CONFIG_SET_ICE_KEY_V2 || command == Scm::ES_SET_ICE_KEY)
            ServiceIceSetKey(core, arguments, command == Scm::ES_SET_ICE_KEY);
        else if (command == Scm::ES_CLEAR_ICE_KEY || command == Scm::ES_INVALIDATE_ICE_KEY)
            ServiceIceClearKey(core, arguments, command == Scm::ES_INVALIDATE_ICE_KEY);
        else ServiceIceDeriveRawSecret(core, arguments);

        return;
    }

    if (service == Scm::SVC_RTIC && command == Scm::RTIC_NOTIFY_KERNEL_BOOTUP)
    {
        LOG_INFO(Log::Category::Smc, "scm: the guest reported that the kernel has finished booting");
    }

    SetResult(core, Scm::RET_SUCCESS);
}

static void ServiceOem(CpuState::Core& core, Types::U32 service, Types::U32 command, const Types::U64* arguments)
{
    if (!CommandImplemented(Scm::OWNER_OEM, service, command))
    {
        ReportUnsupported(core, Scm::OWNER_OEM, service, command);
        return;
    }

    LOG_INFO(Log::Category::Smc, "scm: the guest requested a system reset through command 0x%x with argument 0x%llx", command,
             static_cast<unsigned long long>(arguments[0]));

    Machine::PowerOffCore(core.coreIndex);

    SetResult(core, Scm::RET_SUCCESS);

    core.exitRequest |= Types::EXIT_HALT;
}

static void ServiceTrustedOs(CpuState::Core& core, Types::U32 owner, Types::U32 service, Types::U32 command,
                             const Types::U64* arguments)
{
    if (!CommandImplemented(owner, service, command))
    {
        ReportUnsupported(core, owner, service, command);
        return;
    }

    if (service == Scm::TOS_SVC_APP_MGR)
    {
        ServiceAppManager(core, command, arguments);
        return;
    }

    if (command == Scm::TOS_SMCINVOKE_CB_RSP)
    {
        SetInvokeResult(core, Scm::OBJECT_OK);
        return;
    }

    ServiceSmcinvokeInvoke(core, arguments[0], arguments[1]);
}

static void ServiceTrustedApp(CpuState::Core& core, Types::U32 owner, Types::U32 appId, Types::U32 command)
{
    LOG_WARN(Log::Category::Smc, "scm: owner 0x%x carries a call for application 0x%x command 0x%x, no application is loaded",
             owner, appId, command);

    core.x[1] = Scm::QSEE_RESULT_FAILURE;

    SetResult(core, Scm::RET_SUCCESS);
}

Types::Status Scm::Initialise()
{
    std::memset(gIceSlots, 0, sizeof(gIceSlots));
    std::memset(gObjects, 0, sizeof(gObjects));
    std::memset(gMasterKey, Scm::KEYMINT_MASTER_KEY_FILL, sizeof(gMasterKey));
    std::memset(gGatekeeperFailures, 0, sizeof(gGatekeeperFailures));

    gObjects[Scm::SMCINVOKE_TZ_ROOT_OBJ].type = Scm::ObjectType::Root;
    gObjects[Scm::SMCINVOKE_TZ_ROOT_OBJ].active = true;
    gObjects[Scm::SMCINVOKE_TZ_ROOT_OBJ].refCount = 1;

    gNextHandle = Scm::SMCINVOKE_FIRST_HANDLE;
    gNextShmBridgeHandle = Scm::MP_FIRST_SHM_BRIDGE_HANDLE;
    gRandomState = RANDOM_SEED;
    gCallCount = 0;
    gLastFunctionId = 0;
    gUnsupportedLogged = 0;
    gInvokeErrorsLogged = 0;
    gPendingLoad = nullptr;

    for (Types::U32 index = 0; index < QSEE_APP_COUNT; ++index)
    {
        gAppTable[index].loaded = false;
    }

    FillRandom(gSessionKey, sizeof(gSessionKey));

    Scm::KeyMintAbortAllOperations();
    gNextOperationHandle = KEYMINT_FIRST_OPERATION_HANDLE;
    gLastKeyMintCommand = 0;
    gLastKeyMintError = 0;
    gReportedOsVersion = Scm::KEYMINT_OS_VERSION;
    gReportedOsPatchlevel = Scm::KEYMINT_OS_PATCHLEVEL;
    gReportedVendorPatchlevel = Scm::KEYMINT_VENDOR_PATCHLEVEL;
    gReportedBootPatchlevel = Scm::KEYMINT_BOOT_PATCHLEVEL;
    HwVault::Reset();
    gInitialised = true;

    return Types::Status::Ok;
}

void Scm::Shutdown()
{
    std::memset(gIceSlots, 0, sizeof(gIceSlots));
    std::memset(gObjects, 0, sizeof(gObjects));
    std::memset(gGatekeeperFailures, 0, sizeof(gGatekeeperFailures));
    Crypto::SecureZero(gSessionKey, sizeof(gSessionKey));
    Scm::KeyMintAbortAllOperations();

    gNextHandle = Scm::SMCINVOKE_FIRST_HANDLE;
    gNextShmBridgeHandle = Scm::MP_FIRST_SHM_BRIDGE_HANDLE;
    gCallCount = 0;
    gLastFunctionId = 0;
    gPendingLoad = nullptr;
    gInitialised = false;
}

Types::Status Scm::AddPasSink(Scm::PasSink sink, void* context)
{
    if (!sink) return Types::Status::InvalidArgument;

    for (Types::U32 index = 0; index < gPasSinkCount; ++index)
    {
        if (gPasSinks[index].sink == sink && gPasSinks[index].context == context) return Types::Status::Ok;
    }

    if (gPasSinkCount >= Scm::PAS_SINK_SLOTS)
    {
        LOG_ERROR(Log::Category::Smc, "scm: no free pas sink slot, %u subscribers already registered", gPasSinkCount);

        return Types::Status::OutOfMemory;
    }

    gPasSinks[gPasSinkCount].sink = sink;
    gPasSinks[gPasSinkCount].context = context;
    gPasSinkCount = gPasSinkCount + 1u;

    return Types::Status::Ok;
}

void Scm::RemovePasSink(Scm::PasSink sink, void* context)
{
    for (Types::U32 index = 0; index < gPasSinkCount; ++index)
    {
        if (gPasSinks[index].sink != sink) continue;
        if (gPasSinks[index].context != context) continue;

        for (Types::U32 shift = index + 1u; shift < gPasSinkCount; ++shift)
        {
            gPasSinks[shift - 1u] = gPasSinks[shift];
        }

        gPasSinkCount = gPasSinkCount - 1u;
        gPasSinks[gPasSinkCount].sink = nullptr;
        gPasSinks[gPasSinkCount].context = nullptr;

        return;
    }
}

Types::U32 Scm::PasSinkCount()
{
    return gPasSinkCount;
}

Types::U32 Scm::OwnerOf(Types::U64 functionId)
{
    return static_cast<Types::U32>((functionId >> Scm::OWNER_SHIFT) & Scm::OWNER_MASK);
}

Types::U32 Scm::ServiceOf(Types::U64 functionId)
{
    return static_cast<Types::U32>((functionId >> Scm::SERVICE_SHIFT) & Scm::SERVICE_MASK);
}

Types::U32 Scm::CommandOf(Types::U64 functionId)
{
    return static_cast<Types::U32>(functionId & Scm::COMMAND_MASK);
}

bool Scm::Owns(Types::U64 functionId)
{
    if ((functionId >> 32) != 0) return false;

    const Types::U32 owner = Scm::OwnerOf(functionId);
    const Types::U32 service = Scm::ServiceOf(functionId);

    if (owner >= Scm::OWNER_TRUSTED_APP && owner <= Scm::OWNER_MAX) return true;
    if (owner == Scm::OWNER_OEM) return service == Scm::OEM_SVC_POWER;
    if (owner != Scm::OWNER_SIP) return false;

    return SipServiceClaimed(service);
}

bool Scm::IsCallAvailable(Types::U64 functionId)
{
    if (!Scm::Owns(functionId)) return false;

    return CommandImplemented(Scm::OwnerOf(functionId), Scm::ServiceOf(functionId), Scm::CommandOf(functionId));
}

Types::U64 Scm::FeatureVersion(Types::U64 featureId)
{
    if (featureId == Scm::FEAT_LOG_ID) return Scm::FEAT_LOG_VERSION;

    return Scm::FEAT_ABSENT_VERSION;
}

Types::U32 Scm::IceMapSlot(Types::U32 guestSlot)
{
    return guestSlot * 2;
}

bool Scm::ReadIceSlot(Types::U32 slot, Scm::IceKeySlot& slotOut)
{
    if (!IceSlotValid(slot)) return false;

    std::lock_guard<std::mutex> guard(gIceMutex);
    slotOut = gIceSlots[slot];

    return slotOut.active;
}

void Scm::ClearIceSlots()
{
    std::lock_guard<std::mutex> guard(gIceMutex);
    std::memset(gIceSlots, 0, sizeof(gIceSlots));
}

Scm::ObjectType Scm::ObjectTypeOf(Types::U32 handle)
{
    if (handle >= Scm::SMCINVOKE_MAX_OBJECTS) return Scm::ObjectType::None;
    if (!gObjects[handle].active) return Scm::ObjectType::None;

    return gObjects[handle].type;
}

bool Scm::ObjectActive(Types::U32 handle)
{
    if (handle >= Scm::SMCINVOKE_MAX_OBJECTS) return false;

    return gObjects[handle].active;
}

Types::U32 Scm::PackCounts(Types::U32 bufferIn, Types::U32 bufferOut, Types::U32 objectIn, Types::U32 objectOut)
{
    return (bufferIn & 0xF) | ((bufferOut & 0xF) << 4) | ((objectIn & 0xF) << 8) | ((objectOut & 0xF) << 12);
}

bool Scm::Service(CpuState::Core& core)
{
    if (Rkp::Service(core)) return true;
    if (Kdp::Service(core)) return true;
    const Types::U64 functionId = core.x[0];

    if (!Scm::Owns(functionId)) return false;

    EnsureInitialised();

    Types::U64 arguments[Scm::ARGUMENTS_IN_REGISTERS];

    arguments[0] = core.x[2];
    arguments[1] = core.x[3];
    arguments[2] = core.x[4];
    arguments[3] = core.x[5];

    const Types::U32 owner = Scm::OwnerOf(functionId);
    const Types::U32 service = Scm::ServiceOf(functionId);
    const Types::U32 command = Scm::CommandOf(functionId);

    core.x[1] = 0;
    core.x[2] = 0;
    core.x[3] = 0;

    gCallCount += 1;
    gLastFunctionId = functionId;

    LOG_TRACE(Log::Category::Smc, "scm: core %u owner 0x%x service 0x%x command 0x%x args 0x%llx 0x%llx 0x%llx 0x%llx",
              core.coreIndex, owner, service, command, static_cast<unsigned long long>(arguments[0]),
              static_cast<unsigned long long>(arguments[1]), static_cast<unsigned long long>(arguments[2]),
              static_cast<unsigned long long>(arguments[3]));

    if (owner >= Scm::OWNER_TRUSTED_OS && owner <= Scm::OWNER_MAX)
    {
        ServiceTrustedOs(core, owner, service, command, arguments);
        return true;
    }

    if (owner == Scm::OWNER_TRUSTED_APP || owner == Scm::OWNER_TRUSTED_APP_RESERVED)
    {
        ServiceTrustedApp(core, owner, service, command);
        return true;
    }

    if (owner == Scm::OWNER_OEM)
    {
        ServiceOem(core, service, command, arguments);
        return true;
    }

    ServiceSip(core, service, command, arguments);

    return true;
}

Types::U64 Scm::CallCount()
{
    return gCallCount;
}

Types::U64 Scm::LastFunctionId()
{
    return gLastFunctionId;
}

bool Scm::IsInitialised()
{
    return gInitialised;
}

static_assert(Scm::SNAPSHOT_QSEE_APP_COUNT == QSEE_APP_COUNT,
    "Scm::SavedState carries one loaded flag per trusted application, so a change to QSEE_APP_COUNT must bump the Scm "
    "snapshot module version and this constant together");

void Scm::SaveState(Scm::SavedState& saved)
{
    saved.nextShmBridgeHandle = gNextShmBridgeHandle;
    saved.randomState = gRandomState;
    saved.callCount = gCallCount;
    saved.lastFunctionId = gLastFunctionId;
    saved.nextHandle = gNextHandle;
    saved.unsupportedLogged = gUnsupportedLogged;
    saved.invokeErrorsLogged = gInvokeErrorsLogged;
    saved.pendingLoadIndex = Scm::SNAPSHOT_NO_PENDING_APP;
    saved.initialised = gInitialised ? 1u : 0u;

    for (Types::U32 index = 0; index < QSEE_APP_COUNT; ++index)
    {
        saved.appLoaded[index] = gAppTable[index].loaded ? 1u : 0u;

        if (gPendingLoad == &gAppTable[index]) saved.pendingLoadIndex = index;
    }

    for (Types::U32 index = 0; index < Scm::ICE_MAX_SLOTS; ++index)
    {
        saved.iceSlots[index].active = gIceSlots[index].active ? 1u : 0u;
        saved.iceSlots[index].keySize = gIceSlots[index].keySize;
        saved.iceSlots[index].cipher = gIceSlots[index].cipher;
        saved.iceSlots[index].dataUnitSize = gIceSlots[index].dataUnitSize;

        for (Types::U32 byte = 0; byte < Scm::ICE_KEY_BYTES; ++byte)
        {
            saved.iceSlots[index].key[byte] = gIceSlots[index].key[byte];
        }
    }

    for (Types::U32 index = 0; index < Scm::SMCINVOKE_MAX_OBJECTS; ++index)
    {
        saved.objects[index].refCount = gObjects[index].refCount;
        saved.objects[index].type = static_cast<Types::U32>(gObjects[index].type);
        saved.objects[index].active = gObjects[index].active ? 1u : 0u;
        saved.objects[index].reserved = 0;
    }

    for (Types::U32 index = 0; index < Scm::KEYMINT_MASTER_KEY_BYTES; ++index)
    {
        saved.masterKey[index] = gMasterKey[index];
        saved.sessionKey[index] = gSessionKey[index];
    }

    saved.nextOperationHandle = gNextOperationHandle;
    saved.reportedOsVersion = gReportedOsVersion;
    saved.reportedOsPatchlevel = gReportedOsPatchlevel;
    saved.reportedVendorPatchlevel = gReportedVendorPatchlevel;
    saved.reportedBootPatchlevel = gReportedBootPatchlevel;

    HwVault::SaveState(saved.hwVault);

    for (Types::U32 index = 0; index < Scm::KEYMINT_MAX_OPERATIONS; ++index)
    {
        const KmOperation& operation = gOperations[index];
        Scm::SavedOperation& target = saved.operations[index];

        const bool asymmetric = operation.algorithm == Scm::KM_ALGORITHM_EC || operation.algorithm == Scm::KM_ALGORITHM_RSA;

        target.handle = operation.handle;
        target.aadLength = operation.aadLength;
        target.dataLength = operation.dataLength;
        target.hashLength = operation.hash.length;
        target.active = operation.active && !asymmetric ? 1u : 0u;
        target.purpose = operation.purpose;
        target.algorithm = operation.algorithm;
        target.blockMode = operation.blockMode;
        target.padding = operation.padding;
        target.digest = operation.digest;
        target.macBits = operation.macBits;
        target.keyLength = operation.keyLength;
        target.blockLength = operation.blockLength;
        target.holdLength = operation.holdLength;
        target.aadFinished = operation.aadFinished ? 1u : 0u;
        target.hashBufferLength = operation.hash.bufferLength;

        for (Types::U32 word = 0; word < 8; ++word)
        {
            target.hashState[word] = operation.hash.state[word];
        }

        std::memcpy(target.key, operation.key, sizeof(target.key));
        std::memcpy(target.hashSubkey, operation.hashSubkey, sizeof(target.hashSubkey));
        std::memcpy(target.initialCounter, operation.initialCounter, sizeof(target.initialCounter));
        std::memcpy(target.counter, operation.counter, sizeof(target.counter));
        std::memcpy(target.ghash, operation.ghash, sizeof(target.ghash));
        std::memcpy(target.block, operation.block, sizeof(target.block));
        std::memcpy(target.hold, operation.hold, sizeof(target.hold));
        std::memcpy(target.hashBuffer, operation.hash.buffer, sizeof(target.hashBuffer));
    }

    for (Types::U32 index = 0; index < Scm::SMCINVOKE_MAX_BUFFER_BYTES; ++index)
    {
        saved.invokeBuffer[index] = gInvokeBuffer[index];
    }
}

bool Scm::RestoreState(const Scm::SavedState& saved)
{
    if (saved.pendingLoadIndex > Scm::SNAPSHOT_NO_PENDING_APP) return false;
    if (saved.nextHandle > Scm::SMCINVOKE_MAX_OBJECTS) return false;

    for (Types::U32 index = 0; index < Scm::ICE_MAX_SLOTS; ++index)
    {
        if (saved.iceSlots[index].keySize > Scm::ICE_KEY_BYTES) return false;
    }

    for (Types::U32 index = 0; index < Scm::SMCINVOKE_MAX_OBJECTS; ++index)
    {
        if (saved.objects[index].type > static_cast<Types::U32>(Scm::ObjectType::QtiKeymasterTa)) return false;
    }

    for (Types::U32 index = 0; index < Scm::KEYMINT_MAX_OPERATIONS; ++index)
    {
        const Scm::SavedOperation& source = saved.operations[index];

        if (source.keyLength > Scm::KEYMINT_MAX_KEY_BYTES) return false;
        if (source.blockLength > AES_BLOCK_BYTES) return false;
        if (source.holdLength > AES_BLOCK_BYTES) return false;
        if (source.hashBufferLength > SHA256_BLOCK_BYTES) return false;

        if (source.active != 0)
        {
            if (source.algorithm == Scm::KM_ALGORITHM_HMAC)
            {
                if (source.macBits == 0 || (source.macBits & 7u) != 0 || source.macBits / 8u > Scm::SHA256_DIGEST_BYTES) return false;
            }
            else if (source.blockMode == Scm::KM_BLOCK_MODE_GCM)
            {
                if (source.macBits == 0 || (source.macBits & 7u) != 0 || source.macBits / 8u > AES_BLOCK_BYTES) return false;
            }
        }
    }

    if (!HwVault::RestoreState(saved.hwVault)) return false;

    gNextShmBridgeHandle = saved.nextShmBridgeHandle;
    gRandomState = saved.randomState;
    gCallCount = saved.callCount;
    gLastFunctionId = saved.lastFunctionId;
    gNextHandle = saved.nextHandle;
    gUnsupportedLogged = saved.unsupportedLogged;
    gInvokeErrorsLogged = saved.invokeErrorsLogged;
    gInitialised = saved.initialised != 0;
    gPendingLoad = nullptr;
    std::memset(gGatekeeperFailures, 0, sizeof(gGatekeeperFailures));

    for (Types::U32 index = 0; index < QSEE_APP_COUNT; ++index)
    {
        gAppTable[index].loaded = saved.appLoaded[index] != 0;

        if (saved.pendingLoadIndex == index) gPendingLoad = &gAppTable[index];
    }

    std::unique_lock<std::mutex> iceGuard(gIceMutex);
    for (Types::U32 index = 0; index < Scm::ICE_MAX_SLOTS; ++index)
    {
        gIceSlots[index].active = saved.iceSlots[index].active != 0;
        gIceSlots[index].keySize = saved.iceSlots[index].keySize;
        gIceSlots[index].cipher = saved.iceSlots[index].cipher;
        gIceSlots[index].dataUnitSize = saved.iceSlots[index].dataUnitSize;

        for (Types::U32 byte = 0; byte < Scm::ICE_KEY_BYTES; ++byte)
        {
            gIceSlots[index].key[byte] = saved.iceSlots[index].key[byte];
        }
    }
    iceGuard.unlock();

    for (Types::U32 index = 0; index < Scm::SMCINVOKE_MAX_OBJECTS; ++index)
    {
        gObjects[index].refCount = saved.objects[index].refCount;
        gObjects[index].type = static_cast<Scm::ObjectType>(saved.objects[index].type);
        gObjects[index].active = saved.objects[index].active != 0;
    }

    for (Types::U32 index = 0; index < Scm::KEYMINT_MASTER_KEY_BYTES; ++index)
    {
        gMasterKey[index] = saved.masterKey[index];
        gSessionKey[index] = saved.sessionKey[index];
    }

    gNextOperationHandle = saved.nextOperationHandle;
    gReportedOsVersion = saved.reportedOsVersion;
    gReportedOsPatchlevel = saved.reportedOsPatchlevel;
    gReportedVendorPatchlevel = saved.reportedVendorPatchlevel;
    gReportedBootPatchlevel = saved.reportedBootPatchlevel;

    for (Types::U32 index = 0; index < Scm::KEYMINT_MAX_OPERATIONS; ++index)
    {
        KmOperation& operation = gOperations[index];
        const Scm::SavedOperation& source = saved.operations[index];

        std::memset(&operation, 0, sizeof(operation));
        operation.handle = source.handle;
        operation.aadLength = source.aadLength;
        operation.dataLength = source.dataLength;
        operation.hash.length = source.hashLength;
        operation.active = source.active != 0;
        operation.purpose = source.purpose;
        operation.algorithm = source.algorithm;
        operation.blockMode = source.blockMode;
        operation.padding = source.padding;
        operation.digest = source.digest;
        operation.macBits = source.macBits;
        operation.keyLength = source.keyLength;
        operation.blockLength = source.blockLength;
        operation.holdLength = source.holdLength;
        operation.aadFinished = source.aadFinished != 0;
        operation.hash.bufferLength = source.hashBufferLength;
        operation.holdTarget = operation.purpose == Scm::KM_PURPOSE_DECRYPT && operation.blockMode == Scm::KM_BLOCK_MODE_GCM
                                   ? operation.macBits / 8
                                   : 0;

        for (Types::U32 word = 0; word < 8; ++word)
        {
            operation.hash.state[word] = source.hashState[word];
        }

        std::memcpy(operation.key, source.key, sizeof(operation.key));
        std::memcpy(operation.hashSubkey, source.hashSubkey, sizeof(operation.hashSubkey));
        std::memcpy(operation.initialCounter, source.initialCounter, sizeof(operation.initialCounter));
        std::memcpy(operation.counter, source.counter, sizeof(operation.counter));
        std::memcpy(operation.ghash, source.ghash, sizeof(operation.ghash));
        std::memcpy(operation.block, source.block, sizeof(operation.block));
        std::memcpy(operation.hold, source.hold, sizeof(operation.hold));
        std::memcpy(operation.hash.buffer, source.hashBuffer, sizeof(operation.hash.buffer));
    }

    for (Types::U32 index = 0; index < Scm::SMCINVOKE_MAX_BUFFER_BYTES; ++index)
    {
        gInvokeBuffer[index] = saved.invokeBuffer[index];
    }

    return true;
}

void Scm::StrongBoxEnter(const Types::U8* deviceKey)
{
    if (gStrongBoxDomain) return;

    std::memcpy(gTeeMasterKey, gMasterKey, sizeof(gMasterKey));
    std::memcpy(gMasterKey, deviceKey, sizeof(gMasterKey));
    gStrongBoxDomain = true;
}

void Scm::StrongBoxLeave()
{
    if (!gStrongBoxDomain) return;

    std::memcpy(gMasterKey, gTeeMasterKey, sizeof(gMasterKey));
    Crypto::SecureZero(gTeeMasterKey, sizeof(gTeeMasterKey));
    gStrongBoxDomain = false;
}

bool Scm::InStrongBoxDomain()
{
    return gStrongBoxDomain;
}

void Scm::KeyMintPresharedSecret(Types::U8* secret)
{
    std::memcpy(secret, gStrongBoxDomain ? gTeeMasterKey : gMasterKey, Scm::KEYMINT_MASTER_KEY_BYTES);
}
