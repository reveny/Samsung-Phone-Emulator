#include "Der.hpp"

#include <cstring>

static constexpr Types::U32 SET_SCRATCH_BYTES = 8192;
static constexpr Types::I64 SECONDS_PER_DAY = 86400;
static constexpr Types::I64 UTC_TIME_FIRST_YEAR = 1950;
static constexpr Types::I64 UTC_TIME_LAST_YEAR = 2049;

static Types::U8 gSetScratch[SET_SCRATCH_BYTES];

static Types::U32 IdentifierBytes(Types::U8 tagClass, Types::U32 number, Types::U8* output)
{
    if (number <= Der::SHORT_TAG_LIMIT)
    {
        output[0] = static_cast<Types::U8>(tagClass | number);

        return 1;
    }

    Types::U8 digits[5];
    Types::U32 count = 0;

    while (number != 0 || count == 0)
    {
        digits[count++] = static_cast<Types::U8>(number & 0x7F);
        number >>= 7;
    }

    output[0] = static_cast<Types::U8>(tagClass | Der::SHORT_TAG_MASK);

    for (Types::U32 index = 0; index < count; ++index)
    {
        const Types::U8 digit = digits[count - 1 - index];

        output[1 + index] = static_cast<Types::U8>(index + 1 < count ? (digit | 0x80) : digit);
    }

    return count + 1;
}

static Types::U32 LengthBytes(Types::U32 length, Types::U8* output)
{
    if (length < 0x80)
    {
        output[0] = static_cast<Types::U8>(length);

        return 1;
    }

    Types::U32 count = 0;

    for (Types::U32 probe = length; probe != 0; probe >>= 8) ++count;

    output[0] = static_cast<Types::U8>(0x80 | count);

    for (Types::U32 index = 0; index < count; ++index)
    {
        output[1 + index] = static_cast<Types::U8>(length >> (8 * (count - 1 - index)));
    }

    return count + 1;
}

static bool Fail(Der::Writer& writer)
{
    writer.failed = true;

    return false;
}

static bool Append(Der::Writer& writer, const Types::U8* data, Types::U32 length)
{
    if (writer.failed) return false;
    if (length > writer.capacity - writer.length) return Fail(writer);

    if (length != 0) std::memcpy(writer.buffer + writer.length, data, length);

    writer.length += length;

    return true;
}

static bool AppendHeader(Der::Writer& writer, Types::U8 tagClass, Types::U32 number, Types::U32 length)
{
    Types::U8 header[Der::MAX_HEADER_BYTES];
    const Types::U32 identifier = IdentifierBytes(tagClass, number, header);
    const Types::U32 size = identifier + LengthBytes(length, header + identifier);

    return Append(writer, header, size);
}

static int CompareEncodings(const Types::U8* left, Types::U32 leftLength, const Types::U8* right, Types::U32 rightLength)
{
    const Types::U32 common = leftLength < rightLength ? leftLength : rightLength;
    const int order = std::memcmp(left, right, common);

    if (order != 0) return order;
    if (leftLength == rightLength) return 0;

    return leftLength < rightLength ? -1 : 1;
}

static bool SortChildren(Der::Writer& writer, Types::U32 start)
{
    const Types::U32 contentLength = writer.length - start;

    if (contentLength > SET_SCRATCH_BYTES) return false;

    const Types::U8* children[Der::MAX_SET_ELEMENTS];
    Types::U32 lengths[Der::MAX_SET_ELEMENTS];
    Types::U32 count = 0;

    std::memcpy(gSetScratch, writer.buffer + start, contentLength);

    Der::Cursor cursor;
    Der::Element element;

    Der::Open(cursor, gSetScratch, contentLength);

    while (!Der::AtEnd(cursor))
    {
        if (count == Der::MAX_SET_ELEMENTS) return false;
        if (!Der::Next(cursor, element)) return false;

        children[count] = element.encoded;
        lengths[count] = element.encodedLength;
        ++count;
    }

    for (Types::U32 outer = 1; outer < count; ++outer)
    {
        for (Types::U32 inner = outer; inner > 0; --inner)
        {
            if (CompareEncodings(children[inner - 1], lengths[inner - 1], children[inner], lengths[inner]) <= 0) break;

            const Types::U8* child = children[inner];
            const Types::U32 childLength = lengths[inner];

            children[inner] = children[inner - 1];
            lengths[inner] = lengths[inner - 1];
            children[inner - 1] = child;
            lengths[inner - 1] = childLength;
        }
    }

    Types::U32 offset = start;

    for (Types::U32 index = 0; index < count; ++index)
    {
        std::memcpy(writer.buffer + offset, children[index], lengths[index]);
        offset += lengths[index];
    }

    return true;
}

void Der::Init(Der::Writer& writer, Types::U8* buffer, Types::U32 capacity)
{
    std::memset(&writer, 0, sizeof(writer));

    writer.buffer = buffer;
    writer.capacity = capacity;
}

bool Der::Ok(const Der::Writer& writer)
{
    return !writer.failed && writer.depth == 0;
}

static bool BeginNested(Der::Writer& writer, Types::U8 tagClass, Types::U32 number, bool sort)
{
    if (writer.failed) return false;
    if (writer.depth == Der::MAX_DEPTH) return Fail(writer);

    writer.starts[writer.depth] = writer.length;
    writer.classes[writer.depth] = tagClass;
    writer.numbers[writer.depth] = number;
    writer.sortChildren[writer.depth] = sort;
    ++writer.depth;

    return true;
}

bool Der::Begin(Der::Writer& writer, Types::U8 tag)
{
    return BeginNested(writer, static_cast<Types::U8>(tag & (Der::CLASS_MASK | Der::CONSTRUCTED)), tag & Der::SHORT_TAG_MASK,
                       false);
}

bool Der::BeginSetOf(Der::Writer& writer)
{
    return BeginNested(writer, Der::CONSTRUCTED, Der::SET & Der::SHORT_TAG_MASK, true);
}

bool Der::BeginContext(Der::Writer& writer, Types::U32 number)
{
    return BeginNested(writer, Der::CLASS_CONTEXT | Der::CONSTRUCTED, number, false);
}

bool Der::End(Der::Writer& writer)
{
    if (writer.failed) return false;
    if (writer.depth == 0) return Fail(writer);

    --writer.depth;

    const Types::U32 start = writer.starts[writer.depth];
    const Types::U32 contentLength = writer.length - start;

    if (writer.sortChildren[writer.depth] && !SortChildren(writer, start)) return Fail(writer);

    Types::U8 header[Der::MAX_HEADER_BYTES];
    const Types::U32 identifier = IdentifierBytes(writer.classes[writer.depth], writer.numbers[writer.depth], header);
    const Types::U32 headerLength = identifier + LengthBytes(contentLength, header + identifier);

    if (headerLength > writer.capacity - writer.length) return Fail(writer);

    std::memmove(writer.buffer + start + headerLength, writer.buffer + start, contentLength);
    std::memcpy(writer.buffer + start, header, headerLength);

    writer.length += headerLength;

    return true;
}

bool Der::Raw(Der::Writer& writer, const Types::U8* data, Types::U32 length)
{
    return Append(writer, data, length);
}

bool Der::Primitive(Der::Writer& writer, Types::U8 tag, const Types::U8* data, Types::U32 length)
{
    if (!AppendHeader(writer, static_cast<Types::U8>(tag & Der::CLASS_MASK), tag & Der::SHORT_TAG_MASK, length)) return false;

    return Append(writer, data, length);
}

bool Der::ContextPrimitive(Der::Writer& writer, Types::U32 number, const Types::U8* data, Types::U32 length)
{
    if (!AppendHeader(writer, Der::CLASS_CONTEXT, number, length)) return false;

    return Append(writer, data, length);
}

static Types::U32 SignedContent(Types::I64 value, Types::U8* output)
{
    Types::U8 bytes[8];

    for (Types::U32 index = 0; index < 8; ++index) bytes[index] = static_cast<Types::U8>(static_cast<Types::U64>(value) >> (56 - 8 * index));

    Types::U32 start = 0;

    while (start < 7)
    {
        const bool redundantZero = bytes[start] == 0x00 && (bytes[start + 1] & 0x80) == 0;
        const bool redundantOnes = bytes[start] == 0xFF && (bytes[start + 1] & 0x80) != 0;

        if (!redundantZero && !redundantOnes) break;

        ++start;
    }

    std::memcpy(output, bytes + start, 8 - start);

    return 8 - start;
}

bool Der::Integer(Der::Writer& writer, Types::I64 value)
{
    Types::U8 content[8];
    const Types::U32 length = SignedContent(value, content);

    return Der::Primitive(writer, Der::INTEGER, content, length);
}

bool Der::Enumerated(Der::Writer& writer, Types::I64 value)
{
    Types::U8 content[8];
    const Types::U32 length = SignedContent(value, content);

    return Der::Primitive(writer, Der::ENUMERATED, content, length);
}

bool Der::UnsignedInteger(Der::Writer& writer, const Types::U8* bigEndian, Types::U32 length)
{
    Types::U32 start = 0;

    while (start + 1 < length && bigEndian[start] == 0) ++start;

    const Types::U32 significant = length == 0 ? 0 : length - start;
    const bool padded = significant == 0 || (bigEndian[start] & 0x80) != 0;
    const Types::U32 contentLength = significant + (padded ? 1u : 0u);

    if (!AppendHeader(writer, Der::CLASS_UNIVERSAL, Der::INTEGER, contentLength)) return false;

    if (padded)
    {
        const Types::U8 zero = 0;

        if (!Append(writer, &zero, 1)) return false;
    }

    return significant == 0 ? true : Append(writer, bigEndian + start, significant);
}

bool Der::Boolean(Der::Writer& writer, bool value)
{
    const Types::U8 content = value ? 0xFF : 0x00;

    return Der::Primitive(writer, Der::BOOLEAN, &content, 1);
}

bool Der::Null(Der::Writer& writer)
{
    return Der::Primitive(writer, Der::NULL_VALUE, nullptr, 0);
}

Types::U32 Der::EncodeOid(const char* dotted, Types::U8* output, Types::U32 capacity)
{
    Types::U64 arcs[Der::MAX_OID_BYTES];
    Types::U32 arcCount = 0;
    Types::U64 current = 0;
    bool haveDigit = false;

    for (const char* cursor = dotted;; ++cursor)
    {
        if (*cursor >= '0' && *cursor <= '9')
        {
            current = current * 10 + static_cast<Types::U64>(*cursor - '0');
            haveDigit = true;

            continue;
        }

        if (*cursor != '.' && *cursor != '\0') return 0;
        if (!haveDigit || arcCount == Der::MAX_OID_BYTES) return 0;

        arcs[arcCount++] = current;
        current = 0;
        haveDigit = false;

        if (*cursor == '\0') break;
    }

    if (arcCount < 2 || arcs[0] > 2) return 0;

    Types::U32 length = 0;

    for (Types::U32 arc = 1; arc < arcCount; ++arc)
    {
        Types::U64 value = arc == 1 ? arcs[0] * 40 + arcs[1] : arcs[arc];
        Types::U8 digits[10];
        Types::U32 count = 0;

        do
        {
            digits[count++] = static_cast<Types::U8>(value & 0x7F);
            value >>= 7;
        } while (value != 0);

        if (length + count > capacity) return 0;

        for (Types::U32 index = 0; index < count; ++index)
        {
            const Types::U8 digit = digits[count - 1 - index];

            output[length++] = static_cast<Types::U8>(index + 1 < count ? (digit | 0x80) : digit);
        }
    }

    return length;
}

bool Der::Oid(Der::Writer& writer, const char* dotted)
{
    Types::U8 content[Der::MAX_OID_BYTES];
    const Types::U32 length = Der::EncodeOid(dotted, content, sizeof(content));

    if (length == 0) return Fail(writer);

    return Der::Primitive(writer, Der::OBJECT_IDENTIFIER, content, length);
}

bool Der::BitString(Der::Writer& writer, const Types::U8* data, Types::U32 length)
{
    if (!AppendHeader(writer, Der::CLASS_UNIVERSAL, Der::BIT_STRING, length + 1)) return false;

    const Types::U8 unusedBits = 0;

    if (!Append(writer, &unusedBits, 1)) return false;

    return Append(writer, data, length);
}

bool Der::OctetString(Der::Writer& writer, const Types::U8* data, Types::U32 length)
{
    return Der::Primitive(writer, Der::OCTET_STRING, data, length);
}

bool Der::Utf8String(Der::Writer& writer, const char* text)
{
    return Der::Primitive(writer, Der::UTF8_STRING, reinterpret_cast<const Types::U8*>(text),
                          static_cast<Types::U32>(std::strlen(text)));
}

bool Der::PrintableString(Der::Writer& writer, const char* text)
{
    return Der::Primitive(writer, Der::PRINTABLE_STRING, reinterpret_cast<const Types::U8*>(text),
                          static_cast<Types::U32>(std::strlen(text)));
}

static void CivilFromDays(Types::I64 days, Types::I64& year, Types::U32& month, Types::U32& day)
{
    days += 719468;

    const Types::I64 era = (days >= 0 ? days : days - 146096) / 146097;
    const Types::U32 dayOfEra = static_cast<Types::U32>(days - era * 146097);
    const Types::U32 yearOfEra = (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524 - dayOfEra / 146096) / 365;
    const Types::U32 dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
    const Types::U32 shiftedMonth = (5 * dayOfYear + 2) / 153;

    day = dayOfYear - (153 * shiftedMonth + 2) / 5 + 1;
    month = shiftedMonth < 10 ? shiftedMonth + 3 : shiftedMonth - 9;
    year = static_cast<Types::I64>(yearOfEra) + era * 400 + (month <= 2 ? 1 : 0);
}

static void PutDigits(Types::U8* output, Types::U32 value, Types::U32 count)
{
    for (Types::U32 index = count; index > 0; --index)
    {
        output[index - 1] = static_cast<Types::U8>('0' + value % 10);
        value /= 10;
    }
}

bool Der::Time(Der::Writer& writer, Types::I64 unixSeconds)
{
    Types::I64 days = unixSeconds / SECONDS_PER_DAY;
    Types::I64 remainder = unixSeconds % SECONDS_PER_DAY;

    if (remainder < 0)
    {
        remainder += SECONDS_PER_DAY;
        --days;
    }

    Types::I64 year = 0;
    Types::U32 month = 0;
    Types::U32 day = 0;

    CivilFromDays(days, year, month, day);

    const Types::U32 secondOfDay = static_cast<Types::U32>(remainder);

    if (year < 0 || year > 9999) return Fail(writer);

    Types::U8 text[16];
    Types::U32 length = 0;
    const bool utc = year >= UTC_TIME_FIRST_YEAR && year <= UTC_TIME_LAST_YEAR;

    if (utc)
    {
        PutDigits(text, static_cast<Types::U32>(year % 100), 2);
        length = 2;
    }
    else
    {
        PutDigits(text, static_cast<Types::U32>(year), 4);
        length = 4;
    }

    PutDigits(text + length, month, 2);
    PutDigits(text + length + 2, day, 2);
    PutDigits(text + length + 4, secondOfDay / 3600, 2);
    PutDigits(text + length + 6, (secondOfDay / 60) % 60, 2);
    PutDigits(text + length + 8, secondOfDay % 60, 2);

    length += 10;
    text[length++] = 'Z';

    return Der::Primitive(writer, utc ? Der::UTC_TIME : Der::GENERALIZED_TIME, text, length);
}

void Der::Open(Der::Cursor& cursor, const Types::U8* data, Types::U32 length)
{
    cursor.data = data;
    cursor.length = length;
    cursor.offset = 0;
}

bool Der::AtEnd(const Der::Cursor& cursor)
{
    return cursor.offset >= cursor.length;
}

bool Der::Peek(const Der::Cursor& cursor, Der::Element& element)
{
    if (cursor.offset >= cursor.length) return false;

    const Types::U8* data = cursor.data + cursor.offset;
    const Types::U32 available = cursor.length - cursor.offset;

    if (available < 2) return false;

    Types::U32 position = 0;
    const Types::U8 first = data[position++];

    element.tagClass = static_cast<Types::U8>(first & Der::CLASS_MASK);
    element.constructed = (first & Der::CONSTRUCTED) != 0;
    element.number = first & Der::SHORT_TAG_MASK;

    if (element.number == Der::SHORT_TAG_MASK)
    {
        Types::U32 number = 0;
        Types::U32 digits = 0;

        while (true)
        {
            if (position >= available || digits == 4) return false;

            const Types::U8 digit = data[position++];

            number = (number << 7) | (digit & 0x7F);
            ++digits;

            if ((digit & 0x80) == 0) break;
        }

        element.number = number;
    }

    if (position >= available) return false;

    const Types::U8 lengthByte = data[position++];
    Types::U32 length = lengthByte;

    if ((lengthByte & 0x80) != 0)
    {
        const Types::U32 count = lengthByte & 0x7F;

        if (count == 0 || count > 4 || position + count > available) return false;

        length = 0;

        for (Types::U32 index = 0; index < count; ++index) length = (length << 8) | data[position++];
    }

    if (length > available - position) return false;

    element.content = data + position;
    element.length = length;
    element.encoded = data;
    element.encodedLength = position + length;

    return true;
}

bool Der::Next(Der::Cursor& cursor, Der::Element& element)
{
    if (!Der::Peek(cursor, element)) return false;

    cursor.offset += element.encodedLength;

    return true;
}

bool Der::Enter(const Der::Element& element, Der::Cursor& cursor)
{
    if (!element.constructed) return false;

    Der::Open(cursor, element.content, element.length);

    return true;
}

bool Der::IsUniversal(const Der::Element& element, Types::U8 tag)
{
    if (element.tagClass != Der::CLASS_UNIVERSAL) return false;
    if (element.constructed != ((tag & Der::CONSTRUCTED) != 0)) return false;

    return element.number == (tag & Der::SHORT_TAG_MASK);
}

bool Der::IsContext(const Der::Element& element, Types::U32 number)
{
    return element.tagClass == Der::CLASS_CONTEXT && element.number == number;
}

bool Der::ReadInteger(const Der::Element& element, Types::I64& value)
{
    if (element.length == 0 || element.length > 8) return false;

    Types::U64 accumulated = (element.content[0] & 0x80) != 0 ? ~0ull : 0ull;

    for (Types::U32 index = 0; index < element.length; ++index) accumulated = (accumulated << 8) | element.content[index];

    value = static_cast<Types::I64>(accumulated);

    return true;
}

bool Der::ReadUnsigned(const Der::Element& element, const Types::U8*& bytes, Types::U32& length)
{
    if (element.length == 0) return false;
    if ((element.content[0] & 0x80) != 0) return false;

    bytes = element.content;
    length = element.length;

    if (length > 1 && bytes[0] == 0)
    {
        ++bytes;
        --length;
    }

    return true;
}

bool Der::ReadBoolean(const Der::Element& element, bool& value)
{
    if (element.length != 1) return false;

    value = element.content[0] != 0;

    return true;
}

bool Der::ReadBitString(const Der::Element& element, const Types::U8*& bytes, Types::U32& length)
{
    if (element.length == 0 || element.content[0] != 0) return false;

    bytes = element.content + 1;
    length = element.length - 1;

    return true;
}

bool Der::OidEquals(const Der::Element& element, const char* dotted)
{
    Types::U8 encoded[Der::MAX_OID_BYTES];
    const Types::U32 length = Der::EncodeOid(dotted, encoded, sizeof(encoded));

    if (length == 0 || length != element.length) return false;

    return std::memcmp(encoded, element.content, length) == 0;
}
