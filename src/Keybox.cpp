#include "Keybox.hpp"

#include "Crypto.hpp"
#include "KeyFormats.hpp"
#include "Log.hpp"
#include "SoftAttestation.hpp"

#include <cstdio>
#include <cstring>
#include <vector>

static const char* Find(const char* begin, const char* end, const char* needle)
{
    const Types::U64 needleLength = std::strlen(needle);

    if (needleLength == 0) return begin;

    for (const char* cursor = begin; cursor + needleLength <= end; ++cursor)
    {
        if (std::memcmp(cursor, needle, needleLength) == 0) return cursor;
    }

    return nullptr;
}

static Types::I32 Base64Value(char character)
{
    if (character >= 'A' && character <= 'Z') return character - 'A';
    if (character >= 'a' && character <= 'z') return character - 'a' + 26;
    if (character >= '0' && character <= '9') return character - '0' + 52;
    if (character == '+') return 62;
    if (character == '/') return 63;

    return -1;
}

bool Keybox::Base64Decode(const char* text, Types::U64 length, Types::U8* output, Types::U32 capacity, Types::U32& written)
{
    Types::U32 accumulator = 0;
    Types::U32 bits = 0;
    bool padding = false;

    written = 0;

    for (Types::U64 index = 0; index < length; ++index)
    {
        const char character = text[index];

        if (character == ' ' || character == '\n' || character == '\r' || character == '\t') continue;

        if (character == '=')
        {
            padding = true;
            continue;
        }

        const Types::I32 value = Base64Value(character);

        if (value < 0 || padding) return false;

        accumulator = (accumulator << 6) | static_cast<Types::U32>(value);
        bits += 6;

        if (bits < 8) continue;

        bits -= 8;

        if (written >= capacity) return false;

        output[written] = static_cast<Types::U8>((accumulator >> bits) & 0xFFu);
        written = written + 1u;
    }

    return written != 0;
}

static bool FindPem(const char* text, const char* end, char* label, Types::U32 labelCapacity, const char*& body, const char*& bodyEnd)
{
    const char* begin = Find(text, end, Keybox::PEM_BEGIN);

    if (begin == nullptr) return false;

    const char* labelStart = begin + std::strlen(Keybox::PEM_BEGIN);
    const char* labelEnd = Find(labelStart, end, Keybox::PEM_DASHES);

    if (labelEnd == nullptr) return false;

    const Types::U64 labelLength = static_cast<Types::U64>(labelEnd - labelStart);

    if (labelLength + 1 > labelCapacity) return false;

    std::memcpy(label, labelStart, labelLength);
    label[labelLength] = 0;
    body = labelEnd + std::strlen(Keybox::PEM_DASHES);
    bodyEnd = Find(body, end, Keybox::PEM_END);

    return bodyEnd != nullptr;
}

bool Keybox::DecodePem(const char* text, Types::U64 length, const char* label, Types::U8* output, Types::U32 capacity,
                       Types::U32& written)
{
    char found[32];
    const char* body = nullptr;
    const char* bodyEnd = nullptr;

    if (!FindPem(text, text + length, found, sizeof(found), body, bodyEnd)) return false;
    if (label != nullptr && std::strcmp(found, label) != 0) return false;

    return Keybox::Base64Decode(body, static_cast<Types::U64>(bodyEnd - body), output, capacity, written);
}

static bool DecodePrivateKey(const char* begin, const char* end, KeyFormats::KeyType expectedType, Keybox::Key& key)
{
    char label[32];
    const char* body = nullptr;
    const char* bodyEnd = nullptr;
    static Types::U8 decoded[Keybox::MAX_KEY_BYTES];
    Types::U32 decodedLength = 0;

    if (!FindPem(begin, end, label, sizeof(label), body, bodyEnd)) return false;
    if (!Keybox::Base64Decode(body, static_cast<Types::U64>(bodyEnd - body), decoded, sizeof(decoded), decodedLength)) return false;

    if (std::strcmp(label, Keybox::PEM_PRIVATE_KEY) == 0)
    {
        KeyFormats::KeyType type = KeyFormats::KeyType::Ec;
        Ec::Curve curve = Ec::Curve::P256;
        const Types::U8* inner = nullptr;
        Types::U32 innerLength = 0;

        if (!KeyFormats::DecodePkcs8(decoded, decodedLength, type, curve, inner, innerLength)) return false;
        if (type != expectedType) return false;

        if (type == KeyFormats::KeyType::Ec)
        {
            KeyFormats::EcKey ecKey;

            if (!KeyFormats::DecodeEcPrivate(inner, innerLength, true, curve, ecKey)) return false;

            return KeyFormats::EncodeEcPrivate(ecKey, key.privateKey, sizeof(key.privateKey), key.privateKeyLength);
        }

        if (innerLength > sizeof(key.privateKey)) return false;

        std::memmove(key.privateKey, inner, innerLength);
        key.privateKeyLength = innerLength;

        return true;
    }

    const char* expectedLabel = expectedType == KeyFormats::KeyType::Ec ? Keybox::PEM_EC_PRIVATE_KEY : Keybox::PEM_RSA_PRIVATE_KEY;

    if (std::strcmp(label, expectedLabel) != 0) return false;

    std::memcpy(key.privateKey, decoded, decodedLength);
    key.privateKeyLength = decodedLength;

    return true;
}

static bool ParseKey(const char* begin, const char* end, KeyFormats::KeyType expectedType, Keybox::Key& key)
{
    const char* privateStart = Find(begin, end, Keybox::PRIVATE_KEY_TAG);
    const char* privateEnd = privateStart != nullptr ? Find(privateStart, end, Keybox::PRIVATE_KEY_END_TAG) : nullptr;

    if (privateEnd == nullptr || !DecodePrivateKey(privateStart, privateEnd, expectedType, key)) return false;

    key.certificateCount = 0;

    const char* cursor = begin;

    while (key.certificateCount < Keybox::MAX_CERTIFICATES)
    {
        const char* start = Find(cursor, end, Keybox::CERTIFICATE_TAG);

        if (start == nullptr) break;

        const char* stop = Find(start, end, Keybox::CERTIFICATE_END_TAG);

        if (stop == nullptr) return false;

        Types::U32 written = 0;

        if (!Keybox::DecodePem(start, static_cast<Types::U64>(stop - start), Keybox::PEM_CERTIFICATE,
                               key.certificates[key.certificateCount], Keybox::MAX_CERTIFICATE_BYTES, written))
        {
            return false;
        }

        key.certificateLengths[key.certificateCount] = written;
        key.certificateCount = key.certificateCount + 1u;
        cursor = stop;
    }

    key.present = key.certificateCount != 0;

    return key.present;
}

bool Keybox::Parse(const char* text, Types::U64 length, Keybox::Data& data)
{
    const char* end = text + length;

    std::memset(&data, 0, sizeof(data));

    const char* device = Find(text, end, Keybox::DEVICE_ID_ATTRIBUTE);

    if (device != nullptr)
    {
        const char* value = device + std::strlen(Keybox::DEVICE_ID_ATTRIBUTE);
        const char* close = Find(value, end, "\"");
        Types::U64 valueLength = close != nullptr ? static_cast<Types::U64>(close - value) : 0;

        if (valueLength >= sizeof(data.deviceId)) valueLength = sizeof(data.deviceId) - 1;

        std::memcpy(data.deviceId, value, valueLength);
    }

    const char* cursor = text;

    while (true)
    {
        const char* start = Find(cursor, end, Keybox::KEY_TAG);

        if (start == nullptr) break;

        const char* stop = Find(start, end, Keybox::KEY_END_TAG);

        if (stop == nullptr) return false;

        const char* attribute = Find(start, stop, Keybox::ALGORITHM_ATTRIBUTE);

        if (attribute == nullptr) return false;

        const char* value = attribute + std::strlen(Keybox::ALGORITHM_ATTRIBUTE);
        Keybox::Key* key = nullptr;
        KeyFormats::KeyType expectedType = KeyFormats::KeyType::Ec;

        if (std::strncmp(value, Keybox::ALGORITHM_EC, std::strlen(Keybox::ALGORITHM_EC)) == 0)
        {
            key = &data.ec;
            expectedType = KeyFormats::KeyType::Ec;
        }
        if (std::strncmp(value, Keybox::ALGORITHM_RSA, std::strlen(Keybox::ALGORITHM_RSA)) == 0)
        {
            key = &data.rsa;
            expectedType = KeyFormats::KeyType::Rsa;
        }

        if (key != nullptr && !ParseKey(start, stop, expectedType, *key)) return false;

        cursor = stop + std::strlen(Keybox::KEY_END_TAG);
    }

    Crypto::Hash(Crypto::Digest::Sha256, reinterpret_cast<const Types::U8*>(text), length, data.digest);

    return data.ec.present || data.rsa.present;
}

bool Keybox::Load(const char* path, Keybox::Data& data)
{
    FILE* file = std::fopen(path, "rb");

    if (file == nullptr)
    {
        LOG_ERROR(Log::Category::General, "keybox: cannot open %s", path);
        return false;
    }

    std::vector<char> text(Keybox::MAX_FILE_BYTES);
    const Types::U64 length = std::fread(text.data(), 1, text.size(), file);
    const bool complete = std::feof(file) != 0;

    std::fclose(file);

    if (!complete)
    {
        LOG_ERROR(Log::Category::General, "keybox: %s is larger than %u bytes", path, Keybox::MAX_FILE_BYTES);
        return false;
    }

    if (!Keybox::Parse(text.data(), length, data))
    {
        LOG_ERROR(Log::Category::General, "keybox: %s is not a keybox with an ecdsa or rsa key and its certificate chain", path);
        return false;
    }

    return true;
}

static void CopyBuiltInKey(const SoftAttestation::Blob& privateKey, bool ec, Keybox::Key& key)
{
    std::memcpy(key.privateKey, privateKey.data, privateKey.length);
    key.privateKeyLength = privateKey.length;
    key.certificateCount = SoftAttestation::CHAIN_LENGTH;

    for (Types::U32 index = 0; index < SoftAttestation::CHAIN_LENGTH; ++index)
    {
        const SoftAttestation::Blob certificate = ec ? SoftAttestation::EcCertificate(index) : SoftAttestation::RsaCertificate(index);

        std::memcpy(key.certificates[index], certificate.data, certificate.length);
        key.certificateLengths[index] = certificate.length;
    }

    key.present = true;
}

void Keybox::BuiltIn(Keybox::Data& data)
{
    std::memset(&data, 0, sizeof(data));
    CopyBuiltInKey(SoftAttestation::EcPrivateKey(), true, data.ec);
    CopyBuiltInKey(SoftAttestation::RsaPrivateKey(), false, data.rsa);
    data.builtIn = true;

    Crypto::HashContext context;

    Crypto::HashInit(context, Crypto::Digest::Sha256);
    Crypto::HashUpdate(context, data.ec.privateKey, data.ec.privateKeyLength);
    Crypto::HashUpdate(context, data.rsa.privateKey, data.rsa.privateKeyLength);
    Crypto::HashFinal(context, data.digest);
}
