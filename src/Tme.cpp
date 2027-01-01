#include "Tme.hpp"

#include "Crypto.hpp"
#include "Log.hpp"
#include "Memory.hpp"
#include "Mmio.hpp"
#include "SocMap.hpp"
#include "Xpu.hpp"

#include <cstring>

static Types::U8 shared[Tme::SHARED_SIZE];
static Types::U8 buffer[Tme::BUFFER_SIZE];
static Types::U32 serviced = 0;
static Tme::AuthenticatedImage authenticated;
static Tme::AuthenticatedImage bufferImage;
static Crypto::HashContext segmentContext;

static Types::U32 Load32(const Types::U8* bytes, Types::U64 offset)
{
    Types::U32 value = 0;
    std::memcpy(&value, bytes + offset, sizeof(value));

    return value;
}

static void Store32(Types::U8* bytes, Types::U64 offset, Types::U32 value)
{
    std::memcpy(bytes + offset, &value, sizeof(value));
}

static Types::U64 LoadSized(const Types::U8* bytes, Types::U64 limit, Types::U64 offset, Types::AccessSize size)
{
    const Types::U64 length = static_cast<Types::U64>(size);
    if (offset > limit || length > limit - offset) return 0;

    Types::U64 value = 0;
    std::memcpy(&value, bytes + offset, length);

    return value;
}

static void StoreSized(Types::U8* bytes, Types::U64 limit, Types::U64 offset, Types::U64 value, Types::AccessSize size)
{
    const Types::U64 length = static_cast<Types::U64>(size);
    if (offset > limit || length > limit - offset) return;

    std::memcpy(bytes + offset, &value, length);
}

static Types::U32 QueueCount(Types::U64 queue)
{
    const Types::U32 count = Load32(shared, queue + Tme::QUEUE_COUNT);
    if (count == 0 || count > Tme::QUEUE_ENTRIES) return Tme::QUEUE_ENTRIES;

    return count;
}

static Types::U32 ServiceXpuList(Types::U32 address, Types::U32 length)
{
    if (address != SocMap::TME_BUFFER_BASE || length < 4 || length > Tme::BUFFER_SIZE) return Tme::RESPONSE_UNSUPPORTED;

    const Types::U32 count = Load32(buffer, 0);
    if (count * 4u + 4u > length) return Tme::RESPONSE_UNSUPPORTED;

    LOG_INFO(Log::Category::Device, "tme: xpu list of %u access protection units registered for violation reporting", count);

    return Tme::RESPONSE_OK;
}

static Types::U32 ServiceAuthenticate(Types::U32 argument, Types::U32 length)
{
    if (argument != SocMap::TME_BUFFER_BASE || length < Tme::AUTH_REQUEST_BYTES) return Tme::RESPONSE_UNSUPPORTED;

    const Types::U32 image = Load32(buffer, 0x00);
    const Types::U32 headerAddress = Load32(buffer, 0x04);
    const Types::U32 headerBytes = Load32(buffer, 0x08);
    const Types::U32 programAddress = Load32(buffer, 0x10);
    const Types::U32 programBytes = Load32(buffer, 0x14);
    const Types::U32 hashAddress = Load32(buffer, 0x18);
    const Types::U32 hashBytes = Load32(buffer, 0x1C);
    const Types::U32 regionCount = Load32(buffer, Tme::AUTH_REGION_COUNT_OFFSET);

    if (headerBytes == 0 || headerBytes > Tme::AUTH_MAX_HEADER_BYTES) return Tme::RESPONSE_AUTH_FAILED;
    if (programBytes > Tme::AUTH_MAX_PROGRAM_HEADER_BYTES) return Tme::RESPONSE_AUTH_FAILED;
    if (hashBytes < Tme::HASH_SEGMENT_HEADER_BYTES || hashBytes > Tme::AUTH_MAX_HASH_SEGMENT_BYTES) return Tme::RESPONSE_AUTH_FAILED;
    if (regionCount > Tme::AUTH_MAX_REGIONS) return Tme::RESPONSE_AUTH_FAILED;

    static Types::U8 metadata[Tme::AUTH_MAX_HEADER_BYTES + Tme::AUTH_MAX_PROGRAM_HEADER_BYTES];
    static Types::U8 hashSegment[Tme::AUTH_MAX_HASH_SEGMENT_BYTES];

    if (!Types::IsOk(Memory::ReadBlock(headerAddress, metadata, headerBytes))) return Tme::RESPONSE_AUTH_FAILED;
    if (programBytes != 0 && !Types::IsOk(Memory::ReadBlock(programAddress, metadata + headerBytes, programBytes))) return Tme::RESPONSE_AUTH_FAILED;
    if (!Types::IsOk(Memory::ReadBlock(hashAddress, hashSegment, hashBytes))) return Tme::RESPONSE_AUTH_FAILED;

    const Types::U32 version = Load32(hashSegment, 4);
    if (version < Tme::HASH_SEGMENT_MIN_VERSION || version > Tme::HASH_SEGMENT_MAX_VERSION)
    {
        LOG_WARN(Log::Category::Device, "tme: image 0x%x carries hash segment version %u", image, version);
        return Tme::RESPONSE_AUTH_FAILED;
    }

    const Types::U64 tableOffset = Tme::HASH_SEGMENT_HEADER_BYTES + static_cast<Types::U64>(Load32(hashSegment, 8)) + Load32(hashSegment, 12) +
                                   Load32(hashSegment, 16);
    const Types::U64 tableBytes = Load32(hashSegment, 20);

    if (tableBytes < Crypto::SHA384_DIGEST_BYTES || tableOffset + tableBytes > hashBytes) return Tme::RESPONSE_AUTH_FAILED;

    Types::U8 digest[Crypto::SHA384_DIGEST_BYTES];
    if (!Crypto::Hash(Crypto::Digest::Sha384, metadata, headerBytes + programBytes, digest)) return Tme::RESPONSE_AUTH_FAILED;

    if (std::memcmp(digest, hashSegment + tableOffset, sizeof(digest)) != 0)
    {
        LOG_WARN(Log::Category::Device, "tme: image 0x%x header hash does not match its hash table", image);
        return Tme::RESPONSE_AUTH_FAILED;
    }

    Types::U64 entries = tableBytes / Crypto::SHA384_DIGEST_BYTES;
    if (entries > Tme::MAX_HASH_ENTRIES) entries = Tme::MAX_HASH_ENTRIES;

    authenticated = {};
    authenticated.image = image;
    authenticated.entryCount = static_cast<Types::U32>(entries);
    std::memcpy(authenticated.hashes, hashSegment + tableOffset, entries * Crypto::SHA384_DIGEST_BYTES);
    authenticated.valid = true;

    LOG_INFO(Log::Category::Device, "tme: image 0x%x metadata verified (hash segment v%u, %llu hash entries, secure boot fuse not blown)", image,
             version, static_cast<unsigned long long>(entries));

    return Tme::RESPONSE_OK;
}

static bool HashRange(Crypto::HashContext& context, Types::U64 address, Types::U64 bytes)
{
    if (bytes > Tme::MAX_SEGMENT_CHUNK_BYTES) return false;

    static Types::U8 chunk[0x10000];
    Types::U64 done = 0;

    while (done < bytes)
    {
        const Types::U64 step = (bytes - done) < sizeof(chunk) ? (bytes - done) : sizeof(chunk);
        if (!Types::IsOk(Memory::ReadBlock(address + done, chunk, step))) return false;

        Crypto::HashUpdate(context, chunk, step);
        done = done + step;
    }

    return true;
}

static Types::U32 ServiceSegmentHash(Types::U32 argument, Types::U32 length)
{
    if (argument != SocMap::TME_BUFFER_BASE || length < Tme::SEGMENT_REQUEST_BYTES) return Tme::RESPONSE_UNSUPPORTED;

    const Types::U32 image = Load32(buffer, 0x00);
    const Types::U32 operation = Load32(buffer, 0x04);
    const Types::U32 address = Load32(buffer, 0x08);
    const Types::U32 bytes = Load32(buffer, 0x0C);
    const Types::U32 segment = Load32(buffer, 0x10);

    if (!authenticated.valid || authenticated.image != image) return Tme::RESPONSE_AUTH_FAILED;
    if (segment >= authenticated.entryCount) return Tme::RESPONSE_AUTH_FAILED;

    if (operation == Tme::SEGMENT_OP_BEGIN)
    {
        if (!Crypto::HashInit(segmentContext, Crypto::Digest::Sha384)) return Tme::RESPONSE_AUTH_FAILED;

        authenticated.hashing = true;
        authenticated.hashingSegment = segment;
        return Tme::RESPONSE_OK;
    }

    if (!authenticated.hashing || authenticated.hashingSegment != segment) return Tme::RESPONSE_AUTH_FAILED;

    if (operation == Tme::SEGMENT_OP_UPDATE)
    {
        authenticated.protectedStart = Load32(buffer, Tme::SEGMENT_PROTECTED_START_OFFSET);
        authenticated.protectedEnd = Load32(buffer, Tme::SEGMENT_PROTECTED_END_OFFSET);

        return HashRange(segmentContext, address, bytes) ? Tme::RESPONSE_OK : Tme::RESPONSE_AUTH_FAILED;
    }

    if (operation == Tme::SEGMENT_OP_VERIFY)
    {
        Types::U8 digest[Crypto::SHA384_DIGEST_BYTES];
        Crypto::HashFinal(segmentContext, digest);
        authenticated.hashing = false;

        if (std::memcmp(digest, authenticated.hashes[segment], sizeof(digest)) != 0)
        {
            LOG_WARN(Log::Category::Device, "tme: image 0x%x segment %u does not match its hash table entry", image, segment);
            return Tme::RESPONSE_AUTH_FAILED;
        }

        if (authenticated.protectedEnd > authenticated.protectedStart) Xpu::ReleaseRange(authenticated.protectedStart, authenticated.protectedEnd);
        authenticated.protectedStart = 0;
        authenticated.protectedEnd = 0;

        return Tme::RESPONSE_OK;
    }

    if (operation == Tme::SEGMENT_OP_RELEASE)
    {
        authenticated.hashing = false;
        return Tme::RESPONSE_OK;
    }

    LOG_WARN(Log::Category::Device, "tme: segment hash operation %u is not implemented", operation);

    return Tme::RESPONSE_UNSUPPORTED;
}

static Types::U32 ServiceBufferVerify(Types::U32 argument, Types::U32 length)
{
    if (argument != SocMap::TME_BUFFER_BASE || length < Tme::BUFFER_VERIFY_REQUEST_BYTES) return Tme::RESPONSE_UNSUPPORTED;

    const Types::U32 operation = Load32(buffer, 0x00);
    const Types::U32 source = Load32(buffer, 0x04);
    const Types::U32 sourceBytes = Load32(buffer, 0x08);
    const Types::U32 segment = Load32(buffer, 0x14);

    if (!bufferImage.valid && authenticated.valid) bufferImage = authenticated;
    if (!bufferImage.valid || segment >= bufferImage.entryCount) return Tme::RESPONSE_AUTH_FAILED;

    if (operation == Tme::BUFFER_OP_VERIFY)
    {
        Crypto::HashContext context = {};
        if (!Crypto::HashInit(context, Crypto::Digest::Sha384)) return Tme::RESPONSE_AUTH_FAILED;
        if (!HashRange(context, source, sourceBytes)) return Tme::RESPONSE_AUTH_FAILED;

        Types::U8 digest[Crypto::SHA384_DIGEST_BYTES];
        Crypto::HashFinal(context, digest);

        if (std::memcmp(digest, bufferImage.hashes[segment], sizeof(digest)) != 0)
        {
            LOG_WARN(Log::Category::Device, "tme: image 0x%x buffer 0x%x+0x%x does not match segment %u", bufferImage.image, source, sourceBytes,
                     segment);
            return Tme::RESPONSE_AUTH_FAILED;
        }

        return Tme::RESPONSE_OK;
    }

    if (operation == Tme::BUFFER_OP_LOCK || operation == Tme::BUFFER_OP_UNLOCK || operation == Tme::BUFFER_OP_RELEASE)
    {
        const Types::GuestPhys workStart = Load32(buffer, Tme::BUFFER_WORK_START_OFFSET);
        const Types::GuestPhys workBytes = Load32(buffer, Tme::BUFFER_WORK_BYTES_OFFSET);

        if ((operation == Tme::BUFFER_OP_UNLOCK || operation == Tme::BUFFER_OP_RELEASE) && workBytes != 0)
        {
            Xpu::ReleaseRange(workStart, workStart + workBytes);
        }

        LOG_DEBUG(Log::Category::Device, "tme: buffer operation %u for image 0x%x segment %u work 0x%llx+0x%llx", operation, bufferImage.image,
                  segment, static_cast<unsigned long long>(workStart), static_cast<unsigned long long>(workBytes));
        return Tme::RESPONSE_OK;
    }

    LOG_WARN(Log::Category::Device, "tme: buffer verify operation %u is not implemented", operation);

    return Tme::RESPONSE_UNSUPPORTED;
}

static Types::U32 ServiceEndAuthentication(Types::U32 argument, Types::U32 length)
{
    if (argument != SocMap::TME_BUFFER_BASE || length < Tme::END_AUTHENTICATION_REQUEST_BYTES) return Tme::RESPONSE_UNSUPPORTED;

    LOG_DEBUG(Log::Category::Device, "tme: authentication session for image 0x%x ended (flag %u)", authenticated.image, buffer[0] & 1u);

    authenticated = {};

    return Tme::RESPONSE_OK;
}

static Types::U32 ServiceMinidumpContext(Types::U32 argument, Types::U32 length)
{
    if (argument != SocMap::TME_BUFFER_BASE || length < Tme::MINIDUMP_CONTEXT_REQUEST_BYTES) return Tme::RESPONSE_UNSUPPORTED;

    const char* name = reinterpret_cast<const char*>(buffer + 0x54);

    LOG_INFO(Log::Category::Device, "tme: minidump context '%.32s' registered (operation %u, %u bytes)", name, Load32(buffer, 0),
             Load32(buffer, 0x44));

    return Tme::RESPONSE_OK;
}

static Types::U32 ServiceQuery(Types::U32 argument, Types::U32 length)
{
    if (argument != SocMap::TME_BUFFER_BASE || length < 4) return Tme::RESPONSE_UNSUPPORTED;

    const Types::U32 query = Load32(buffer, 0);

    if (query == Tme::QUERY_BOOT_COMPLETE)
    {
        Store32(buffer, Tme::RESPONSE_LENGTH_OFFSET, 0);
        return Tme::RESPONSE_OK;
    }

    if (query == Tme::QUERY_PIMEM_INIT)
    {
        LOG_INFO(Log::Category::Device, "tme: pimem region set up (parameters 0x%x 0x%x 0x%x 0x%x)", Load32(buffer, 8), Load32(buffer, 12),
                 Load32(buffer, 16), Load32(buffer, 20));
        Store32(buffer, Tme::RESPONSE_LENGTH_OFFSET, 0);
        return Tme::RESPONSE_OK;
    }

    if (query != Tme::QUERY_BOOT_PROCESSING)
    {
        LOG_WARN(Log::Category::Device, "tme: query 0x%x is not implemented", query);
        return Tme::RESPONSE_UNSUPPORTED;
    }

    std::memset(buffer + Tme::RESPONSE_DATA_OFFSET, 0, Tme::BOOT_PROCESSING_REPORT_BYTES);
    Store32(buffer, Tme::RESPONSE_LENGTH_OFFSET, Tme::BOOT_PROCESSING_REPORT_BYTES);

    LOG_INFO(Log::Category::Device, "tme: boot processing report: no rom patch, debug policy or fuse overwrite was applied");

    return Tme::RESPONSE_OK;
}

static Types::U32 ServiceSegmentZero(Types::U32 argument, Types::U32 length)
{
    if (argument != SocMap::TME_BUFFER_BASE || length < Tme::SEGMENT_ZERO_REQUEST_BYTES) return Tme::RESPONSE_UNSUPPORTED;

    const Types::U32 image = Load32(buffer, 0);
    const Types::U32 segment = Load32(buffer, 4);
    const Types::GuestPhys start = Load32(buffer, 8);
    const Types::GuestPhys end = Load32(buffer, 12);
    static const Types::U8 ZERO_CHUNK[Tme::SEGMENT_ZERO_CHUNK] = {};

    if (end < start) return Tme::RESPONSE_UNSUPPORTED;

    for (Types::GuestPhys address = start; address < end; address += Tme::SEGMENT_ZERO_CHUNK)
    {
        const Types::U64 bytes = end - address < Tme::SEGMENT_ZERO_CHUNK ? end - address : Tme::SEGMENT_ZERO_CHUNK;
        if (!Types::IsOk(Memory::WriteBlock(address, ZERO_CHUNK, bytes))) return Tme::RESPONSE_UNSUPPORTED;
    }

    LOG_DEBUG(Log::Category::Device, "tme: image 0x%x segment %u zero-initialised 0x%llx-0x%llx", image, segment,
              static_cast<unsigned long long>(start), static_cast<unsigned long long>(end));

    Xpu::ReleaseRange(start, end);

    return Tme::RESPONSE_OK;
}

static void DumpRequest(Types::U32 command, Types::U32 argument, Types::U32 length)
{
    if (argument != SocMap::TME_BUFFER_BASE) return;

    LOG_DEBUG(Log::Category::Device, "tme: command 0x%x request of 0x%x bytes", command, length);

    for (Types::U32 word = 0; word < length / 4 && word < 48; word += 8)
    {
        LOG_DEBUG(Log::Category::Device, "tme:   +0x%02x %08x %08x %08x %08x %08x %08x %08x %08x", word * 4, Load32(buffer, word * 4),
                  Load32(buffer, word * 4 + 4), Load32(buffer, word * 4 + 8), Load32(buffer, word * 4 + 12), Load32(buffer, word * 4 + 16),
                  Load32(buffer, word * 4 + 20), Load32(buffer, word * 4 + 24), Load32(buffer, word * 4 + 28));
    }
}

static Types::U32 Service(Types::U32 command, Types::U32 argument, Types::U32 length)
{
    DumpRequest(command, argument, length);

    if (command == Tme::COMMAND_AUTHENTICATE) return ServiceAuthenticate(argument, length);
    if (command == Tme::COMMAND_SEGMENT_HASH) return ServiceSegmentHash(argument, length);
    if (command == Tme::COMMAND_BUFFER_VERIFY) return ServiceBufferVerify(argument, length);
    if (command == Tme::COMMAND_END_AUTHENTICATION) return ServiceEndAuthentication(argument, length);
    if (command == Tme::COMMAND_XPU_LIST) return ServiceXpuList(argument, length);
    if (command == Tme::COMMAND_SEGMENT_ZERO) return ServiceSegmentZero(argument, length);
    if (command == Tme::COMMAND_QUERY) return ServiceQuery(argument, length);
    if (command == Tme::COMMAND_MINIDUMP_CONTEXT) return ServiceMinidumpContext(argument, length);

    const Types::U32 first = argument == SocMap::TME_BUFFER_BASE ? Load32(buffer, 0) : 0;

    LOG_WARN(Log::Category::Device, "tme: command 0x%x (argument 0x%x, length 0x%x, first word 0x%x) is not implemented", command, argument,
             length, first);

    return Tme::RESPONSE_UNSUPPORTED;
}

static void ServicePending()
{
    const Types::U64 apps = Tme::APPS_QUEUE_OFFSET;
    const Types::U64 tme = Tme::TME_QUEUE_OFFSET;

    if (Load32(shared, apps + Tme::QUEUE_MAGIC) != Tme::MAGIC_APPS_XBL) return;

    const Types::U32 produced = Load32(shared, apps + Tme::QUEUE_PRODUCED);
    const Types::U32 appsCount = QueueCount(apps);
    const Types::U32 tmeCount = QueueCount(tme);

    const Types::U32 pending = produced - serviced;

    if (pending == 0) return;
    if (pending > appsCount)
    {
        LOG_WARN(Log::Category::Device, "tme: ignoring unreasonable pending count %u (queue holds %u entries)", pending, appsCount);
        return;
    }

    for (Types::U32 count = 0; count < pending; ++count)
    {
        const Types::U32 sequence = serviced + 1;
        const Types::U64 request = apps + Tme::APPS_ENTRIES + static_cast<Types::U64>((sequence - 1) % appsCount) * Tme::ENTRY_BYTES;
        const Types::U64 reply = tme + Tme::TME_ENTRIES + static_cast<Types::U64>((sequence - 1) % tmeCount) * Tme::ENTRY_BYTES;

        if (Load32(shared, request + Tme::ENTRY_SEQUENCE) != sequence)
        {
            LOG_WARN(Log::Category::Device, "tme: request slot for sequence %u holds sequence %u", sequence,
                     Load32(shared, request + Tme::ENTRY_SEQUENCE));
            break;
        }

        serviced = sequence;

        const Types::U32 command = Load32(shared, request + Tme::ENTRY_COMMAND);
        const Types::U32 argument = Load32(shared, request + Tme::ENTRY_ARGUMENT);
        const Types::U32 length = Load32(shared, request + Tme::ENTRY_LENGTH);
        const Types::U32 response = Service(command, argument, length);

        Store32(shared, reply + Tme::ENTRY_SEQUENCE, sequence);
        Store32(shared, reply + Tme::ENTRY_COMMAND, command);
        Store32(shared, reply + Tme::TME_ENTRY_RESPONSE, response);
        Store32(shared, reply + Tme::TME_ENTRY_STATE, Tme::STATE_DONE);
        Store32(shared, tme + Tme::QUEUE_PRODUCED, sequence);

        LOG_INFO(Log::Category::Device, "tme: request %u command 0x%x answered with 0x%x", sequence, command, response);
    }
}

static Types::U64 SharedRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    return LoadSized(shared, Tme::SHARED_SIZE, offset, size);
}

static void SharedWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    StoreSized(shared, Tme::SHARED_SIZE, offset, value, size);

    LOG_DEBUG(Log::Category::Device, "tme: shared +0x%llx = 0x%llx", static_cast<unsigned long long>(offset),
              static_cast<unsigned long long>(value));

    if (offset == Tme::APPS_QUEUE_OFFSET + Tme::QUEUE_PRODUCED) ServicePending();
}

static Types::U64 BufferRead(void* context, Types::U64 offset, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    return LoadSized(buffer, Tme::BUFFER_SIZE, offset, size);
}

static void BufferWrite(void* context, Types::U64 offset, Types::U64 value, Types::AccessSize size, Types::Status& status)
{
    status = Types::Status::Ok;

    StoreSized(buffer, Tme::BUFFER_SIZE, offset, value, size);
}

static void ResetState()
{
    std::memset(shared, 0, sizeof(shared));
    std::memset(buffer, 0, sizeof(buffer));
    serviced = 0;
    authenticated = {};
    bufferImage = {};
    segmentContext = {};

    Store32(shared, Tme::TME_QUEUE_OFFSET + Tme::QUEUE_MAGIC, Tme::MAGIC_TME_FIRMWARE);
    Store32(shared, Tme::TME_QUEUE_OFFSET + Tme::QUEUE_COUNT, Tme::QUEUE_ENTRIES);
}

Types::Status Tme::Initialise()
{
    ResetState();

    const Mmio::Region sharedRegion = { SocMap::TME_SHARED_BASE, Tme::SHARED_SIZE, SharedRead, SharedWrite, nullptr, "tme-shared" };
    Types::Status status = Mmio::Register(sharedRegion);
    if (!Types::IsOk(status)) return status;

    const Mmio::Region bufferRegion = { SocMap::TME_BUFFER_BASE, Tme::BUFFER_SIZE, BufferRead, BufferWrite, nullptr, "tme-buffer" };
    status = Mmio::Register(bufferRegion);
    if (!Types::IsOk(status)) return status;

    LOG_INFO(Log::Category::Device, "tme: firmware queue at 0x%llx, request buffer at 0x%llx",
             static_cast<unsigned long long>(SocMap::TME_SHARED_BASE), static_cast<unsigned long long>(SocMap::TME_BUFFER_BASE));

    return Types::Status::Ok;
}

void Tme::Shutdown()
{
    ResetState();
}

Types::U32 Tme::RegionCount()
{
    return 2;
}

Types::U32 Tme::RequestsServiced()
{
    return serviced;
}

void Tme::SaveState(Tme::SavedState& destination)
{
    std::memcpy(destination.shared, shared, sizeof(shared));
    std::memcpy(destination.buffer, buffer, sizeof(buffer));
    destination.serviced = serviced;
}

bool Tme::RestoreState(const Tme::SavedState& source)
{
    std::memcpy(shared, source.shared, sizeof(shared));
    std::memcpy(buffer, source.buffer, sizeof(buffer));
    serviced = source.serviced;
    authenticated = {};
    bufferImage = {};
    segmentContext = {};

    return true;
}
