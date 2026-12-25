#include "KeyFormats.hpp"

#include "BigNum.hpp"
#include "Der.hpp"

#include <cstring>

static bool WriteNumber(Der::Writer& writer, const BigNum::Number& value)
{
    Types::U8 bytes[BigNum::MAX_BYTES];
    const Types::U32 length = BigNum::ByteLength(value) == 0 ? 1 : BigNum::ByteLength(value);

    if (!BigNum::ToBytes(value, bytes, length)) return false;

    return Der::UnsignedInteger(writer, bytes, length);
}

static bool ReadNumber(Der::Cursor& cursor, BigNum::Number& value)
{
    Der::Element element;
    const Types::U8* bytes = nullptr;
    Types::U32 length = 0;

    if (!Der::Next(cursor, element) || !Der::IsUniversal(element, Der::INTEGER)) return false;
    if (!Der::ReadUnsigned(element, bytes, length)) return false;

    return BigNum::FromBytes(value, bytes, length);
}

static bool ReadCurveOid(const Der::Element& element, Ec::Curve& curve)
{
    if (!Der::IsUniversal(element, Der::OBJECT_IDENTIFIER)) return false;

    return Ec::CurveFromOid(element.content, element.length, curve);
}

bool KeyFormats::EncodeEcPrivate(const KeyFormats::EcKey& key, Types::U8* output, Types::U32 capacity, Types::U32& length)
{
    Der::Writer writer;

    Der::Init(writer, output, capacity);
    Der::Begin(writer, Der::SEQUENCE);
    Der::Integer(writer, 1);
    Der::OctetString(writer, key.privateKey, Ec::FieldBytes(key.curve));
    Der::BeginContext(writer, 0);
    Der::Oid(writer, Ec::CurveOid(key.curve));
    Der::End(writer);
    Der::BeginContext(writer, 1);
    Der::BitString(writer, key.publicPoint, Ec::PointBytes(key.curve));
    Der::End(writer);
    Der::End(writer);

    if (!Der::Ok(writer)) return false;

    length = writer.length;

    return true;
}

bool KeyFormats::DecodeEcPrivate(const Types::U8* der, Types::U32 length, bool haveCurve, Ec::Curve curve, KeyFormats::EcKey& key)
{
    Der::Cursor outer;
    Der::Cursor body;
    Der::Element element;
    Types::I64 version = 0;
    const Types::U8* scalar = nullptr;
    Types::U32 scalarLength = 0;
    bool havePoint = false;

    std::memset(&key, 0, sizeof(key));
    Der::Open(outer, der, length);

    if (!Der::Next(outer, element) || !Der::IsUniversal(element, Der::SEQUENCE)) return false;
    if (!Der::Enter(element, body)) return false;
    if (!Der::Next(body, element) || !Der::ReadInteger(element, version) || version != 1) return false;
    if (!Der::Next(body, element) || !Der::IsUniversal(element, Der::OCTET_STRING)) return false;

    scalar = element.content;
    scalarLength = element.length;

    while (!Der::AtEnd(body))
    {
        Der::Cursor inner;
        Der::Element child;

        if (!Der::Next(body, element) || !Der::Enter(element, inner) || !Der::Next(inner, child)) return false;

        if (Der::IsContext(element, 0))
        {
            Ec::Curve innerCurve = Ec::Curve::P256;

            if (!ReadCurveOid(child, innerCurve)) return false;
            if (haveCurve && innerCurve != curve) return false;

            curve = innerCurve;
            haveCurve = true;
            continue;
        }

        if (!Der::IsContext(element, 1)) continue;

        const Types::U8* point = nullptr;
        Types::U32 pointLength = 0;

        if (!Der::ReadBitString(child, point, pointLength)) return false;
        if (!haveCurve || pointLength != Ec::PointBytes(curve)) return false;

        std::memcpy(key.publicPoint, point, pointLength);
        havePoint = true;
    }

    if (!haveCurve || !Ec::IsWeierstrass(curve)) return false;

    const Types::U32 fieldBytes = Ec::FieldBytes(curve);

    while (scalarLength > fieldBytes && scalar[0] == 0)
    {
        ++scalar;
        --scalarLength;
    }

    if (scalarLength == 0 || scalarLength > fieldBytes) return false;

    key.curve = curve;
    std::memcpy(key.privateKey + fieldBytes - scalarLength, scalar, scalarLength);

    if (!Ec::ValidatePrivate(curve, key.privateKey, fieldBytes)) return false;

    Types::U8 derived[Ec::MAX_POINT_BYTES];

    if (!Ec::PublicFromPrivate(curve, key.privateKey, derived)) return false;

    if (havePoint)
    {
        const Types::U32 pointBytes = Ec::PointBytes(curve);

        return Ec::ValidatePublic(curve, key.publicPoint, pointBytes) && std::memcmp(derived, key.publicPoint, pointBytes) == 0;
    }

    std::memcpy(key.publicPoint, derived, Ec::PointBytes(curve));

    return true;
}

bool KeyFormats::EncodeRsaPrivate(const Rsa::PrivateKey& key, Types::U8* output, Types::U32 capacity, Types::U32& length)
{
    Der::Writer writer;

    Der::Init(writer, output, capacity);
    Der::Begin(writer, Der::SEQUENCE);
    Der::Integer(writer, 0);

    if (!WriteNumber(writer, key.modulus)) return false;
    if (!WriteNumber(writer, key.publicExponent)) return false;
    if (!WriteNumber(writer, key.privateExponent)) return false;
    if (!WriteNumber(writer, key.primeP)) return false;
    if (!WriteNumber(writer, key.primeQ)) return false;
    if (!WriteNumber(writer, key.exponentP)) return false;
    if (!WriteNumber(writer, key.exponentQ)) return false;
    if (!WriteNumber(writer, key.coefficient)) return false;

    Der::End(writer);

    if (!Der::Ok(writer)) return false;

    length = writer.length;

    return true;
}

bool KeyFormats::DecodeRsaPrivate(const Types::U8* der, Types::U32 length, Rsa::PrivateKey& key)
{
    Der::Cursor outer;
    Der::Cursor body;
    Der::Element element;
    Types::I64 version = 0;

    std::memset(&key, 0, sizeof(key));
    Der::Open(outer, der, length);

    if (!Der::Next(outer, element) || !Der::IsUniversal(element, Der::SEQUENCE)) return false;
    if (!Der::Enter(element, body)) return false;
    if (!Der::Next(body, element) || !Der::ReadInteger(element, version) || version != 0) return false;
    if (!ReadNumber(body, key.modulus)) return false;
    if (!ReadNumber(body, key.publicExponent)) return false;
    if (!ReadNumber(body, key.privateExponent)) return false;
    if (!ReadNumber(body, key.primeP)) return false;
    if (!ReadNumber(body, key.primeQ)) return false;
    if (!Rsa::CompleteKey(key)) return false;

    return Rsa::KeySizeSupported(key.bits);
}

bool KeyFormats::DecodePkcs8(const Types::U8* der, Types::U32 length, KeyFormats::KeyType& type, Ec::Curve& curve,
                             const Types::U8*& inner, Types::U32& innerLength)
{
    Der::Cursor outer;
    Der::Cursor body;
    Der::Cursor algorithm;
    Der::Element element;
    Types::I64 version = 0;

    Der::Open(outer, der, length);

    if (!Der::Next(outer, element) || !Der::IsUniversal(element, Der::SEQUENCE)) return false;
    if (!Der::Enter(element, body)) return false;
    if (!Der::Next(body, element) || !Der::ReadInteger(element, version) || version != 0) return false;
    if (!Der::Next(body, element) || !Der::IsUniversal(element, Der::SEQUENCE)) return false;
    if (!Der::Enter(element, algorithm)) return false;
    if (!Der::Next(algorithm, element)) return false;

    if (Der::OidEquals(element, KeyFormats::OID_RSA_ENCRYPTION))
    {
        type = KeyFormats::KeyType::Rsa;
    }
    else if (Der::OidEquals(element, KeyFormats::OID_EC_PUBLIC_KEY))
    {
        type = KeyFormats::KeyType::Ec;

        if (!Der::Next(algorithm, element) || !ReadCurveOid(element, curve)) return false;
    }
    else
    {
        return false;
    }

    if (!Der::Next(body, element) || !Der::IsUniversal(element, Der::OCTET_STRING)) return false;

    inner = element.content;
    innerLength = element.length;

    return true;
}

bool KeyFormats::EncodeEcPublicInfo(Ec::Curve curve, const Types::U8* point, Types::U8* output, Types::U32 capacity,
                                    Types::U32& length)
{
    Der::Writer writer;

    Der::Init(writer, output, capacity);
    Der::Begin(writer, Der::SEQUENCE);
    Der::Begin(writer, Der::SEQUENCE);
    Der::Oid(writer, KeyFormats::OID_EC_PUBLIC_KEY);
    Der::Oid(writer, Ec::CurveOid(curve));
    Der::End(writer);
    Der::BitString(writer, point, Ec::PointBytes(curve));
    Der::End(writer);

    if (!Der::Ok(writer)) return false;

    length = writer.length;

    return true;
}

bool KeyFormats::EncodeRsaPublicInfo(const Rsa::PublicKey& key, Types::U8* output, Types::U32 capacity, Types::U32& length)
{
    Types::U8 inner[KeyFormats::MAX_PUBLIC_INFO_BYTES];
    Der::Writer keyWriter;

    Der::Init(keyWriter, inner, sizeof(inner));
    Der::Begin(keyWriter, Der::SEQUENCE);

    if (!WriteNumber(keyWriter, key.modulus)) return false;
    if (!WriteNumber(keyWriter, key.exponent)) return false;

    Der::End(keyWriter);

    if (!Der::Ok(keyWriter)) return false;

    Der::Writer writer;

    Der::Init(writer, output, capacity);
    Der::Begin(writer, Der::SEQUENCE);
    Der::Begin(writer, Der::SEQUENCE);
    Der::Oid(writer, KeyFormats::OID_RSA_ENCRYPTION);
    Der::Null(writer);
    Der::End(writer);
    Der::BitString(writer, inner, keyWriter.length);
    Der::End(writer);

    if (!Der::Ok(writer)) return false;

    length = writer.length;

    return true;
}

bool KeyFormats::DecodeEcPublicInfo(const Types::U8* der, Types::U32 length, Ec::Curve& curve, const Types::U8*& point,
                                    Types::U32& pointLength)
{
    Der::Cursor outer;
    Der::Cursor body;
    Der::Cursor algorithm;
    Der::Element element;

    Der::Open(outer, der, length);

    if (!Der::Next(outer, element) || !Der::IsUniversal(element, Der::SEQUENCE)) return false;
    if (!Der::Enter(element, body)) return false;
    if (!Der::Next(body, element) || !Der::IsUniversal(element, Der::SEQUENCE)) return false;
    if (!Der::Enter(element, algorithm)) return false;
    if (!Der::Next(algorithm, element) || !Der::OidEquals(element, KeyFormats::OID_EC_PUBLIC_KEY)) return false;
    if (!Der::Next(algorithm, element) || !ReadCurveOid(element, curve)) return false;
    if (!Der::Next(body, element) || !Der::IsUniversal(element, Der::BIT_STRING)) return false;
    if (!Der::ReadBitString(element, point, pointLength)) return false;

    return pointLength == Ec::PointBytes(curve) && Ec::ValidatePublic(curve, point, pointLength);
}
