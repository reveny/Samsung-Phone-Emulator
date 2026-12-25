#include "VerifiedBoot.hpp"

#include "Crypto.hpp"
#include "Log.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

struct Partition
{
    Types::U64 start;
    Types::U64 bytes;
};

struct Walk
{
    VerifiedBoot::ReadFunction read;
    VerifiedBoot::Measurement* measurement;
    Crypto::HashContext hash;
    Types::U8 entries[VerifiedBoot::GPT_MAX_ENTRIES * VerifiedBoot::GPT_ENTRY_BYTES];
    Types::U32 entryCount;
};

static Types::U8 gImageBuffers[VerifiedBoot::MAX_DEPTH][VerifiedBoot::VBMETA_MAX_BYTES];
static Walk gWalk;
static int gDiskFd = -1;
static VerifiedBoot::LockState gState = VerifiedBoot::LockState::Locked;
static VerifiedBoot::Measurement gMeasurement = {};
static const Types::U8 ZERO_DIGEST[VerifiedBoot::DIGEST_BYTES] = {};

static Types::U32 Big32(const Types::U8* bytes)
{
    return (Types::U32(bytes[0]) << 24) | (Types::U32(bytes[1]) << 16) | (Types::U32(bytes[2]) << 8) | Types::U32(bytes[3]);
}

static Types::U64 Big64(const Types::U8* bytes)
{
    return (Types::U64(Big32(bytes)) << 32) | Big32(bytes + 4);
}

static Types::U32 Little32(const Types::U8* bytes)
{
    return Types::U32(bytes[0]) | (Types::U32(bytes[1]) << 8) | (Types::U32(bytes[2]) << 16) | (Types::U32(bytes[3]) << 24);
}

static Types::U64 Little64(const Types::U8* bytes)
{
    return Types::U64(Little32(bytes)) | (Types::U64(Little32(bytes + 4)) << 32);
}

static void StoreLittle32(Types::U8* bytes, Types::U32 value)
{
    for (Types::U32 index = 0; index < 4; ++index) bytes[index] = static_cast<Types::U8>(value >> (index * 8));
}

static bool RangeInside(Types::U64 offset, Types::U64 length, Types::U64 limit)
{
    return offset <= limit && length <= limit - offset;
}

static bool LoadEntries(Walk& walk)
{
    Types::U8 header[VerifiedBoot::GPT_BLOCK_BYTES];

    if (!walk.read(VerifiedBoot::GPT_BLOCK_BYTES, header, sizeof(header))) return false;
    if (std::memcmp(header, "EFI PART", 8) != 0) return false;

    const Types::U64 entriesLba = Little64(header + 72);
    const Types::U32 entryCount = Little32(header + 80);
    const Types::U32 entryBytes = Little32(header + 84);

    if (entryBytes != VerifiedBoot::GPT_ENTRY_BYTES || entryCount > VerifiedBoot::GPT_MAX_ENTRIES ||
        entriesLba > ~Types::U64(0) / VerifiedBoot::GPT_BLOCK_BYTES)
        return false;
    if (!walk.read(entriesLba * VerifiedBoot::GPT_BLOCK_BYTES, walk.entries, Types::U64(entryCount) * entryBytes)) return false;

    walk.entryCount = entryCount;

    return true;
}

static bool EntryNameIs(const Types::U8* entry, const char* name)
{
    const Types::U8* text = entry + 56;
    Types::U32 index = 0;

    for (; index < VerifiedBoot::GPT_NAME_CHARACTERS; ++index)
    {
        const Types::U32 character = Types::U32(text[index * 2]) | (Types::U32(text[index * 2 + 1]) << 8);

        if (name[index] == 0) return character == 0;
        if (character != static_cast<Types::U8>(name[index])) return false;
    }

    return name[index] == 0;
}

static bool FindPartition(const Walk& walk, const char* name, Partition& partition)
{
    for (Types::U32 index = 0; index < walk.entryCount; ++index)
    {
        const Types::U8* entry = walk.entries + index * VerifiedBoot::GPT_ENTRY_BYTES;
        const Types::U64 firstLba = Little64(entry + 32);
        const Types::U64 lastLba = Little64(entry + 40);

        if (firstLba == 0 || lastLba < firstLba || lastLba >= (~Types::U64(0) / VerifiedBoot::GPT_BLOCK_BYTES)) continue;
        if (!EntryNameIs(entry, name)) continue;

        partition.start = firstLba * VerifiedBoot::GPT_BLOCK_BYTES;
        partition.bytes = (lastLba - firstLba + 1) * VerifiedBoot::GPT_BLOCK_BYTES;

        return true;
    }

    return false;
}

static bool LocateImage(const Walk& walk, const Partition& partition, bool main, Types::U64& offset, Types::U64& limit)
{
    offset = 0;
    limit = partition.bytes < VerifiedBoot::VBMETA_MAX_BYTES ? partition.bytes : VerifiedBoot::VBMETA_MAX_BYTES;

    if (main || partition.bytes < VerifiedBoot::FOOTER_BYTES) return true;

    Types::U8 footer[VerifiedBoot::FOOTER_BYTES];

    if (!walk.read(partition.start + partition.bytes - VerifiedBoot::FOOTER_BYTES, footer, sizeof(footer))) return false;
    if (std::memcmp(footer, "AVBf", 4) != 0) return true;

    offset = Big64(footer + 20);
    limit = Big64(footer + 28);

    return RangeInside(offset, limit, partition.bytes - VerifiedBoot::FOOTER_BYTES) && limit <= VerifiedBoot::VBMETA_MAX_BYTES;
}

static bool LoadImage(Walk& walk, const char* name, Types::U32 depth);

static Types::U32 ParsePatchLevel(const Types::U8* text, Types::U64 length)
{
    Types::U32 value = 0;
    Types::U32 digits = 0;

    for (Types::U64 index = 0; index < length; ++index)
    {
        if (text[index] == '-') continue;
        if (text[index] < '0' || text[index] > '9') return 0;

        value = value * 10u + static_cast<Types::U32>(text[index] - '0');
        digits = digits + 1u;
    }

    return digits == 8 ? value : 0;
}

static void ReadProperty(Walk& walk, const Types::U8* cursor, Types::U64 following)
{
    const Types::U64 headerTail = VerifiedBoot::PROPERTY_DESCRIPTOR_BYTES - VerifiedBoot::DESCRIPTOR_HEADER_BYTES;

    if (following < headerTail) return;

    const Types::U64 bodyBytes = following - headerTail;
    const Types::U64 keyBytes = Big64(cursor + 16);
    const Types::U64 valueBytes = Big64(cursor + 24);
    const Types::U64 nameLength = std::strlen(VerifiedBoot::BOOT_SECURITY_PATCH_PROPERTY);

    if (keyBytes != nameLength || bodyBytes < keyBytes + 2 || valueBytes > bodyBytes - keyBytes - 2) return;
    if (std::memcmp(cursor + VerifiedBoot::PROPERTY_DESCRIPTOR_BYTES, VerifiedBoot::BOOT_SECURITY_PATCH_PROPERTY, nameLength) != 0) return;

    const Types::U32 level = ParsePatchLevel(cursor + VerifiedBoot::PROPERTY_DESCRIPTOR_BYTES + keyBytes + 1, valueBytes);

    if (level != 0) walk.measurement->bootPatchLevel = level;
}

static bool WalkDescriptors(Walk& walk, const Types::U8* aux, Types::U64 auxBytes, Types::U64 offset, Types::U64 bytes, Types::U32 depth)
{
    if (!RangeInside(offset, bytes, auxBytes)) return false;

    const Types::U8* cursor = aux + offset;
    Types::U64 remaining = bytes;

    while (remaining >= VerifiedBoot::DESCRIPTOR_HEADER_BYTES)
    {
        const Types::U64 tag = Big64(cursor);
        const Types::U64 following = Big64(cursor + 8);

        if (following > remaining - VerifiedBoot::DESCRIPTOR_HEADER_BYTES) return false;
        if (tag == VerifiedBoot::DESCRIPTOR_TAG_PROPERTY) ReadProperty(walk, cursor, following);

        if (tag == VerifiedBoot::DESCRIPTOR_TAG_CHAIN_PARTITION)
        {
            const Types::U64 chainTail = VerifiedBoot::CHAIN_DESCRIPTOR_BYTES - VerifiedBoot::DESCRIPTOR_HEADER_BYTES;

            if (depth != 0 || following < chainTail) return false;

            const Types::U32 nameBytes = Big32(cursor + 20);

            if (nameBytes == 0 || nameBytes >= VerifiedBoot::PARTITION_NAME_BYTES) return false;
            if (nameBytes > following - chainTail) return false;

            char name[VerifiedBoot::PARTITION_NAME_BYTES];

            std::memcpy(name, cursor + VerifiedBoot::CHAIN_DESCRIPTOR_BYTES, nameBytes);
            name[nameBytes] = 0;

            if (!LoadImage(walk, name, depth + 1)) return false;
        }

        cursor += VerifiedBoot::DESCRIPTOR_HEADER_BYTES + following;
        remaining -= VerifiedBoot::DESCRIPTOR_HEADER_BYTES + following;
    }

    return true;
}

static bool LoadImage(Walk& walk, const char* name, Types::U32 depth)
{
    VerifiedBoot::Measurement& measurement = *walk.measurement;
    Partition partition = {};
    Types::U64 offset = 0;
    Types::U64 limit = 0;

    if (depth >= VerifiedBoot::MAX_DEPTH || measurement.imageCount >= VerifiedBoot::MAX_IMAGES) return false;
    if (!FindPartition(walk, name, partition)) return false;
    if (!LocateImage(walk, partition, depth == 0, offset, limit)) return false;
    if (limit < VerifiedBoot::VBMETA_HEADER_BYTES) return false;

    Types::U8* buffer = gImageBuffers[depth];

    if (!walk.read(partition.start + offset, buffer, VerifiedBoot::VBMETA_HEADER_BYTES)) return false;
    if (std::memcmp(buffer, "AVB0", 4) != 0) return false;

    const Types::U64 authBytes = Big64(buffer + 12);
    const Types::U64 auxBytes = Big64(buffer + 20);

    if (authBytes > limit || auxBytes > limit || VerifiedBoot::VBMETA_HEADER_BYTES + authBytes + auxBytes > limit) return false;

    const Types::U32 imageBytes = static_cast<Types::U32>(VerifiedBoot::VBMETA_HEADER_BYTES + authBytes + auxBytes);

    if (!walk.read(partition.start + offset, buffer, imageBytes)) return false;

    VerifiedBoot::Image& image = measurement.images[measurement.imageCount];

    std::snprintf(image.partition, sizeof(image.partition), "%s", name);
    image.offset = partition.start + offset;
    image.bytes = imageBytes;
    measurement.imageCount = measurement.imageCount + 1;
    measurement.totalBytes = measurement.totalBytes + imageBytes;
    Crypto::HashUpdate(walk.hash, buffer, imageBytes);

    const Types::U32 major = Big32(buffer + 4);
    const Types::U32 minor = Big32(buffer + 8);

    if (major > measurement.requiredMajor || (major == measurement.requiredMajor && minor > measurement.requiredMinor))
    {
        measurement.requiredMajor = major;
        measurement.requiredMinor = minor;
    }

    const Types::U8* aux = buffer + VerifiedBoot::VBMETA_HEADER_BYTES + authBytes;

    if (depth == 0)
    {
        const Types::U64 keyOffset = Big64(buffer + 64);
        const Types::U64 keyBytes = Big64(buffer + 72);

        measurement.flags = Big32(buffer + 120);

        if (!RangeInside(keyOffset, keyBytes, auxBytes)) return false;
        if (keyBytes != 0) Crypto::Hash(Crypto::Digest::Sha256, aux + keyOffset, keyBytes, measurement.keyDigest);
    }

    return WalkDescriptors(walk, aux, auxBytes, Big64(buffer + 96), Big64(buffer + 104), depth);
}

bool VerifiedBoot::Measure(VerifiedBoot::ReadFunction read, VerifiedBoot::Measurement& measurement)
{
    std::memset(&measurement, 0, sizeof(measurement));
    std::memset(&gWalk, 0, sizeof(gWalk));

    if (!read) return false;

    gWalk.read = read;
    gWalk.measurement = &measurement;

    if (!LoadEntries(gWalk)) return false;
    if (!Crypto::HashInit(gWalk.hash, Crypto::Digest::Sha256)) return false;

    if (!LoadImage(gWalk, VerifiedBoot::MAIN_PARTITION, 0))
    {
        std::memset(&measurement, 0, sizeof(measurement));

        return false;
    }

    Crypto::HashFinal(gWalk.hash, measurement.digest);
    measurement.valid = true;

    return true;
}

static bool DiskRead(Types::U64 offset, void* destination, Types::U64 length)
{
    Types::U8* target = static_cast<Types::U8*>(destination);

    while (length != 0)
    {
        const ssize_t got = pread(gDiskFd, target, length, static_cast<off_t>(offset));

        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;

        target += got;
        offset += static_cast<Types::U64>(got);
        length -= static_cast<Types::U64>(got);
    }

    return true;
}

bool VerifiedBoot::MeasureDisk(const char* path, VerifiedBoot::Measurement& measurement)
{
    std::memset(&measurement, 0, sizeof(measurement));

    if (path == nullptr) return false;

    gDiskFd = open(path, O_RDONLY);

    if (gDiskFd < 0) return false;

    const bool measured = VerifiedBoot::Measure(DiskRead, measurement);

    close(gDiskFd);
    gDiskFd = -1;

    return measured;
}

void VerifiedBoot::Configure(VerifiedBoot::LockState state, const VerifiedBoot::Measurement& measurement)
{
    gState = state;
    gMeasurement = measurement;

    char digest[VerifiedBoot::DIGEST_BYTES * 2 + 1] = {};

    for (Types::U32 index = 0; index < VerifiedBoot::DIGEST_BYTES; ++index)
        std::snprintf(digest + index * 2, 3, "%02x", measurement.digest[index]);

    if (!measurement.valid)
    {
        LOG_WARN(Log::Category::General, "abl: the vbmeta chain could not be measured, the boot is %s without a vbmeta digest",
                 state == VerifiedBoot::LockState::Locked ? "locked" : "unlocked");

        return;
    }

    LOG_INFO(Log::Category::General, "abl: %s boot, %u vbmeta images, %llu bytes, digest %s, boot patch level %u",
             state == VerifiedBoot::LockState::Locked ? "locked" : "unlocked", measurement.imageCount,
             static_cast<unsigned long long>(measurement.totalBytes), digest, measurement.bootPatchLevel);
}

void VerifiedBoot::Reset()
{
    gState = VerifiedBoot::LockState::Locked;
    std::memset(&gMeasurement, 0, sizeof(gMeasurement));
}

bool VerifiedBoot::IsOwnedArgument(const char* argument, Types::U64 length)
{
    for (Types::U32 index = 0; index < VerifiedBoot::OWNED_PREFIX_COUNT; ++index)
    {
        const char* prefix = VerifiedBoot::OWNED_PREFIXES[index];
        const Types::U64 prefixLength = std::strlen(prefix);

        if (length >= prefixLength && std::strncmp(argument, prefix, prefixLength) == 0) return true;
    }

    return false;
}

bool VerifiedBoot::StripOwnedArguments(const char* source, char* destination, Types::U64 capacity)
{
    if (destination == nullptr || capacity == 0) return false;

    Types::U64 written = 0;
    const char* cursor = source ? source : "";

    destination[0] = 0;

    while (*cursor != 0)
    {
        while (*cursor == ' ') ++cursor;

        const char* end = cursor;

        while (*end != 0 && *end != ' ') ++end;

        const Types::U64 length = static_cast<Types::U64>(end - cursor);

        if (length != 0 && !VerifiedBoot::IsOwnedArgument(cursor, length))
        {
            const Types::U64 separator = written == 0 ? 0 : 1;

            if (separator + 1 > capacity - written || length > capacity - written - separator - 1) return false;
            if (separator != 0) destination[written++] = ' ';

            std::memcpy(destination + written, cursor, length);
            written += length;
            destination[written] = 0;
        }

        cursor = end;
    }

    return true;
}

static bool AppendText(char* buffer, Types::U64 capacity, const char* text)
{
    if (buffer == nullptr || text == nullptr || capacity == 0) return false;

    const Types::U64 used = std::strlen(buffer);
    const Types::U64 length = std::strlen(text);
    const Types::U64 separator = used == 0 ? 0 : 1;

    if (used >= capacity || separator + 1 > capacity - used || length > capacity - used - separator - 1) return false;
    if (separator != 0) buffer[used] = ' ';

    std::memcpy(buffer + used + separator, text, length + 1);

    return true;
}

bool VerifiedBoot::AppendArguments(char* buffer, Types::U64 capacity)
{
    const bool locked = gState == VerifiedBoot::LockState::Locked;

    if (!AppendText(buffer, capacity, locked ? "androidboot.verifiedbootstate=green" : "androidboot.verifiedbootstate=orange")) return false;
    if (!AppendText(buffer, capacity, locked ? "androidboot.vbmeta.device_state=locked" : "androidboot.vbmeta.device_state=unlocked")) return false;
    if (!AppendText(buffer, capacity, "androidboot.warranty_bit=0")) return false;
    if (!gMeasurement.valid) return true;

    char text[512];
    char digest[VerifiedBoot::DIGEST_BYTES * 2 + 1] = {};
    Types::U32 major = VerifiedBoot::ABL_AVB_MAJOR;
    Types::U32 minor = VerifiedBoot::ABL_AVB_MINOR;

    if (gMeasurement.requiredMajor > major || (gMeasurement.requiredMajor == major && gMeasurement.requiredMinor > minor))
    {
        major = gMeasurement.requiredMajor;
        minor = gMeasurement.requiredMinor;
    }

    for (Types::U32 index = 0; index < VerifiedBoot::DIGEST_BYTES; ++index)
        std::snprintf(digest + index * 2, 3, "%02x", gMeasurement.digest[index]);

    const int printed = std::snprintf(text, sizeof(text),
                                      "androidboot.vbmeta.hash_alg=sha256 androidboot.vbmeta.size=%llu androidboot.vbmeta.digest=%s "
                                      "androidboot.vbmeta.invalidate_on_error=yes androidboot.veritymode=enforcing androidboot.vbmeta.avb_version=%u.%u",
                                      static_cast<unsigned long long>(gMeasurement.totalBytes), digest, major, minor);

    if (printed < 0 || static_cast<Types::U64>(printed) >= sizeof(text)) return false;

    return AppendText(buffer, capacity, text);
}

bool VerifiedBoot::ComposeCommandLine(const char* source, char* destination, Types::U64 capacity)
{
    if (!VerifiedBoot::StripOwnedArguments(source, destination, capacity)) return false;

    return VerifiedBoot::AppendArguments(destination, capacity);
}

static bool BootconfigLineOwned(const Types::U8* line, Types::U32 length)
{
    char key[128];
    Types::U32 keyLength = 0;
    Types::U32 index = 0;

    while (index < length && (line[index] == ' ' || line[index] == '\t')) ++index;

    while (index < length && line[index] != ' ' && line[index] != '\t' && line[index] != '=' && keyLength + 2 < sizeof(key))
    {
        key[keyLength++] = static_cast<char>(line[index++]);
    }

    while (index < length && (line[index] == ' ' || line[index] == '\t')) ++index;

    if (index >= length || line[index] != '=') return false;

    key[keyLength++] = '=';
    key[keyLength] = 0;

    return VerifiedBoot::IsOwnedArgument(key, keyLength);
}

Types::U32 VerifiedBoot::FilterBootconfig(Types::U8* block, Types::U32 bytes)
{
    if (bytes < VerifiedBoot::BOOTCONFIG_TRAILER_BYTES) return bytes;

    Types::U8* trailer = block + bytes - VerifiedBoot::BOOTCONFIG_TRAILER_BYTES;

    if (std::memcmp(trailer + 8, VerifiedBoot::BOOTCONFIG_MAGIC, VerifiedBoot::BOOTCONFIG_MAGIC_BYTES) != 0) return bytes;

    const Types::U32 paramBytes = Little32(trailer);

    if (paramBytes != bytes - VerifiedBoot::BOOTCONFIG_TRAILER_BYTES) return bytes;

    Types::U32 read = 0;
    Types::U32 written = 0;
    bool removed = false;

    while (read < paramBytes)
    {
        Types::U32 end = read;

        while (end < paramBytes && block[end] != '\n' && block[end] != 0) ++end;

        const Types::U32 lineBytes = end < paramBytes ? end - read + 1 : end - read;

        if (BootconfigLineOwned(block + read, end - read))
        {
            removed = true;
        }
        else
        {
            std::memmove(block + written, block + read, lineBytes);
            written += lineBytes;
        }

        read += lineBytes;
    }

    if (!removed) return bytes;

    std::memset(block + written, 0, paramBytes - written);

    Types::U32 checksum = 0;

    for (Types::U32 index = 0; index < paramBytes; ++index) checksum += block[index];

    StoreLittle32(trailer + 4, checksum);

    return bytes;
}

bool VerifiedBoot::Locked()
{
    return gState == VerifiedBoot::LockState::Locked;
}

Types::U32 VerifiedBoot::BootState()
{
    return gState == VerifiedBoot::LockState::Locked ? VerifiedBoot::BOOT_STATE_GREEN : VerifiedBoot::BOOT_STATE_ORANGE;
}

const Types::U8* VerifiedBoot::BootKey()
{
    return gMeasurement.valid ? gMeasurement.keyDigest : ZERO_DIGEST;
}

const Types::U8* VerifiedBoot::BootHash()
{
    return gMeasurement.valid ? gMeasurement.digest : ZERO_DIGEST;
}

const VerifiedBoot::Measurement& VerifiedBoot::Current()
{
    return gMeasurement;
}
