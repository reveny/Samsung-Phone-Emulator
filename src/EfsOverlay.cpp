#include "EfsOverlay.hpp"

#include "Crypto.hpp"
#include "Ext4.hpp"
#include "Log.hpp"
#include "Scm.hpp"
#include "UfsLayout.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <mutex>
#include <unistd.h>
#include <vector>

static std::mutex gLock;
static Keybox::Data gKeybox;
static bool gKeyboxLoaded = false;
static std::atomic<bool> gProvisioning{true};
static bool gActive = false;
static bool gReadOnly = false;
static int gFd = -1;
static char gPath[EfsOverlay::MAX_PATH_BYTES];
static EfsOverlay::Header gHeader;
static EfsOverlay::BaseRead gBaseRead = nullptr;
static std::vector<Types::U8> gData;
static std::vector<Types::U8> gPresent;
static Types::U64 gBlocks = 0;
static Types::U64 gBitmapBytes = 0;

static Types::U64 BitmapOffset()
{
    return EfsOverlay::BLOCK_BYTES;
}

static Types::U64 DataOffset()
{
    return EfsOverlay::BLOCK_BYTES + gBitmapBytes;
}

static bool WriteAll(Types::U64 offset, const void* source, Types::U64 length)
{
    if (gFd < 0) return true;

    const Types::U8* cursor = static_cast<const Types::U8*>(source);
    Types::U64 done = 0;

    while (done < length)
    {
        const ssize_t put = pwrite(gFd, cursor + done, static_cast<std::size_t>(length - done), static_cast<off_t>(offset + done));

        if (put < 0 && errno == EINTR) continue;
        if (put <= 0)
        {
            LOG_ERROR(Log::Category::Device, "efs overlay: write of %llu bytes at %llu in %s failed (%s)",
                      static_cast<unsigned long long>(length - done), static_cast<unsigned long long>(offset + done), gPath,
                      put < 0 ? std::strerror(errno) : "no progress");
            return false;
        }

        done += static_cast<Types::U64>(put);
    }

    return true;
}

static bool ReadAll(Types::U64 offset, void* destination, Types::U64 length)
{
    Types::U8* cursor = static_cast<Types::U8*>(destination);
    Types::U64 done = 0;

    while (done < length)
    {
        const ssize_t got = pread(gFd, cursor + done, static_cast<std::size_t>(length - done), static_cast<off_t>(offset + done));

        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;

        done += static_cast<Types::U64>(got);
    }

    return true;
}

static bool PersistHeader()
{
    Types::U8 block[EfsOverlay::BLOCK_BYTES] = {};

    std::memcpy(block, &gHeader, sizeof(gHeader));

    return WriteAll(0, block, sizeof(block));
}

static bool PersistBlock(Types::U64 index)
{
    if (!WriteAll(DataOffset() + index * EfsOverlay::BLOCK_BYTES, gData.data() + index * EfsOverlay::BLOCK_BYTES, EfsOverlay::BLOCK_BYTES))
        return false;

    return WriteAll(BitmapOffset() + index, &gPresent[index], 1);
}

static bool SeedBlock(Types::U64 index)
{
    if (gPresent[index]) return true;

    Types::U8* block = gData.data() + index * EfsOverlay::BLOCK_BYTES;

    if (gBaseRead == nullptr || !gBaseRead(gHeader.partitionOffset + index * EfsOverlay::BLOCK_BYTES, block, EfsOverlay::BLOCK_BYTES))
        std::memset(block, 0, EfsOverlay::BLOCK_BYTES);

    return true;
}

static bool Store(Types::U64 offset, const Types::U8* source, Types::U64 length)
{
    const Types::U64 start = gHeader.partitionOffset;
    const Types::U64 end = start + gHeader.partitionLength;

    if (offset < start || offset > end || length > end - offset) return false;

    Types::U64 done = 0;

    while (done < length)
    {
        const Types::U64 relative = offset + done - start;
        const Types::U64 index = relative / EfsOverlay::BLOCK_BYTES;
        const Types::U64 within = relative % EfsOverlay::BLOCK_BYTES;
        const Types::U64 chunk = EfsOverlay::BLOCK_BYTES - within < length - done ? EfsOverlay::BLOCK_BYTES - within : length - done;
        Types::U8* block = gData.data() + index * EfsOverlay::BLOCK_BYTES;

        if (chunk != EfsOverlay::BLOCK_BYTES) SeedBlock(index);

        if (source != nullptr) std::memcpy(block + within, source + done, chunk);
        if (source == nullptr) std::memset(block + within, 0, chunk);

        gPresent[index] = 1;

        if (!gReadOnly && !PersistBlock(index)) return false;

        done += chunk;
    }

    return true;
}

static bool DeviceRead(void*, Types::U64 block, Types::U8* data)
{
    if (block >= gBlocks) return false;

    SeedBlock(block);
    std::memcpy(data, gData.data() + block * EfsOverlay::BLOCK_BYTES, EfsOverlay::BLOCK_BYTES);

    return true;
}

static bool DeviceWrite(void*, Types::U64 block, const Types::U8* data)
{
    if (block >= gBlocks) return false;

    return Store(gHeader.partitionOffset + block * EfsOverlay::BLOCK_BYTES, data, EfsOverlay::BLOCK_BYTES);
}

static Ext4::Device MakeDevice()
{
    Ext4::Device device = {};

    device.read = DeviceRead;
    device.write = DeviceWrite;
    device.context = nullptr;
    device.blocks = gBlocks;

    return device;
}

static bool OpenSidecar(const char* diskPath)
{
    const int count = std::snprintf(gPath, sizeof(gPath), "%s%s", diskPath, EfsOverlay::SUFFIX);

    if (count < 0 || static_cast<Types::U32>(count) >= sizeof(gPath)) return false;

    gFd = open(gPath, gReadOnly ? O_RDONLY : O_RDWR | O_CREAT, 0644);

    if (gFd < 0 && gReadOnly && errno == ENOENT) return true;

    if (gFd < 0)
    {
        LOG_ERROR(Log::Category::Device, "efs overlay: cannot open %s (%s)", gPath, std::strerror(errno));
        return false;
    }

    Types::U8 block[EfsOverlay::BLOCK_BYTES] = {};
    EfsOverlay::Header stored = {};
    const bool readable = ReadAll(0, block, sizeof(block));

    std::memcpy(&stored, block, sizeof(stored));

    const bool matches = readable && std::memcmp(stored.magic, EfsOverlay::MAGIC, sizeof(stored.magic)) == 0 &&
                         stored.version == EfsOverlay::VERSION && stored.blockBytes == EfsOverlay::BLOCK_BYTES &&
                         stored.partitionOffset == gHeader.partitionOffset && stored.partitionLength == gHeader.partitionLength;

    if (matches && ReadAll(BitmapOffset(), gPresent.data(), gBlocks))
    {
        gHeader = stored;

        for (Types::U64 index = 0; index < gBlocks; ++index)
        {
            if (gPresent[index] > 1) gPresent[index] = 0;
            if (!gPresent[index]) continue;
            if (!ReadAll(DataOffset() + index * EfsOverlay::BLOCK_BYTES, gData.data() + index * EfsOverlay::BLOCK_BYTES, EfsOverlay::BLOCK_BYTES))
                gPresent[index] = 0;
        }

        return true;
    }

    std::fill(gPresent.begin(), gPresent.end(), 0);

    if (readable) LOG_WARN(Log::Category::Device, "efs overlay: %s does not describe this disk's efs partition, starting it again", gPath);

    if (gReadOnly) return true;
    if (ftruncate(gFd, 0) != 0) return false;

    return PersistHeader() && WriteAll(BitmapOffset(), gPresent.data(), gBlocks);
}

bool EfsOverlay::SetKeybox(const char* path)
{
    std::lock_guard<std::mutex> guard(gLock);

    gKeyboxLoaded = Keybox::Load(path, gKeybox);

    return gKeyboxLoaded;
}

void EfsOverlay::SetProvisioning(bool enabled)
{
    gProvisioning.store(enabled, std::memory_order_release);
}

const Keybox::Data& EfsOverlay::CurrentKeybox()
{
    std::lock_guard<std::mutex> guard(gLock);

    if (!gKeyboxLoaded)
    {
        Keybox::BuiltIn(gKeybox);
        gKeyboxLoaded = true;
    }

    return gKeybox;
}

bool EfsOverlay::Attach(const char* diskPath, bool readOnly, Types::U64 partitionOffset, Types::U64 partitionLength,
                        EfsOverlay::BaseRead read)
{
    EfsOverlay::Detach();

    if (partitionLength == 0 || partitionLength % EfsOverlay::BLOCK_BYTES != 0 || partitionOffset % EfsOverlay::BLOCK_BYTES != 0 ||
        partitionOffset > ~Types::U64(0) - partitionLength)
        return false;

    Types::U64 present = 0;
    char pathCopy[EfsOverlay::MAX_PATH_BYTES] = {};

    {
        std::lock_guard<std::mutex> guard(gLock);

        gReadOnly = readOnly;
        gBaseRead = read;
        gBlocks = partitionLength / EfsOverlay::BLOCK_BYTES;
        gBitmapBytes = (gBlocks + EfsOverlay::BLOCK_BYTES - 1) / EfsOverlay::BLOCK_BYTES * EfsOverlay::BLOCK_BYTES;
        gData.assign(partitionLength, 0);
        gPresent.assign(gBlocks, 0);
        std::memset(&gHeader, 0, sizeof(gHeader));
        std::memcpy(gHeader.magic, EfsOverlay::MAGIC, sizeof(gHeader.magic));
        gHeader.version = EfsOverlay::VERSION;
        gHeader.blockBytes = EfsOverlay::BLOCK_BYTES;
        gHeader.partitionOffset = partitionOffset;
        gHeader.partitionLength = partitionLength;

        if (diskPath != nullptr && !OpenSidecar(diskPath))
        {
            if (gFd >= 0) close(gFd);
            gFd = -1;
            gData.clear();
            gPresent.clear();
            return false;
        }

        if (diskPath == nullptr) gPath[0] = 0;

        gActive = true;

        for (Types::U8 bit : gPresent) present += bit;

        std::memcpy(pathCopy, gPath, sizeof(pathCopy));
    }

    LOG_INFO(Log::Category::Device, "efs overlay: efs at %llu (%llu bytes) is served from %s, %llu blocks already written%s",
             static_cast<unsigned long long>(partitionOffset), static_cast<unsigned long long>(partitionLength),
             pathCopy[0] ? pathCopy : "memory", static_cast<unsigned long long>(present), readOnly ? " (read only)" : "");

    if (gProvisioning.load(std::memory_order_acquire)) EfsOverlay::Provision();

    return true;
}

void EfsOverlay::Detach()
{
    std::lock_guard<std::mutex> guard(gLock);

    if (gFd >= 0) close(gFd);

    gFd = -1;
    gActive = false;
    gBaseRead = nullptr;
    gBlocks = 0;
    gBitmapBytes = 0;
    gData.clear();
    gPresent.clear();
    gPath[0] = 0;
}

bool EfsOverlay::Active()
{
    std::lock_guard<std::mutex> guard(gLock);

    return gActive;
}

const char* EfsOverlay::Path()
{
    return gPath;
}

Types::U64 EfsOverlay::Offset()
{
    std::lock_guard<std::mutex> guard(gLock);

    return gActive ? gHeader.partitionOffset : 0;
}

Types::U64 EfsOverlay::Length()
{
    std::lock_guard<std::mutex> guard(gLock);

    return gActive ? gHeader.partitionLength : 0;
}

Types::U64 EfsOverlay::OverlayBlocks()
{
    std::lock_guard<std::mutex> guard(gLock);
    Types::U64 present = 0;

    for (Types::U8 bit : gPresent) present += bit;

    return present;
}

void EfsOverlay::Patch(Types::U64 offset, void* destination, Types::U64 length)
{
    if (length == 0 || destination == nullptr) return;

    std::lock_guard<std::mutex> guard(gLock);

    if (!gActive) return;

    const Types::U64 start = gHeader.partitionOffset;
    const Types::U64 end = start + gHeader.partitionLength;
    const Types::U64 low = offset > start ? offset : start;
    const Types::U64 reqEnd = length > ~Types::U64(0) - offset ? ~Types::U64(0) : offset + length;
    const Types::U64 high = reqEnd < end ? reqEnd : end;
    Types::U8* output = static_cast<Types::U8*>(destination);

    for (Types::U64 position = low; position < high;)
    {
        const Types::U64 index = (position - start) / EfsOverlay::BLOCK_BYTES;
        const Types::U64 blockEnd = start + (index + 1) * EfsOverlay::BLOCK_BYTES;
        const Types::U64 stop = blockEnd < high ? blockEnd : high;

        if (gPresent[index]) std::memcpy(output + (position - offset), gData.data() + (position - start), stop - position);

        position = stop;
    }
}

bool EfsOverlay::Write(Types::U64 offset, const void* source, Types::U64 length)
{
    std::lock_guard<std::mutex> guard(gLock);

    if (!gActive) return false;

    return Store(offset, static_cast<const Types::U8*>(source), length);
}

bool EfsOverlay::Discard(Types::U64 offset, Types::U64 length)
{
    std::lock_guard<std::mutex> guard(gLock);

    if (!gActive) return false;

    return Store(offset, nullptr, length);
}

static bool HasFile(const Ext4::Device& device, const char* name)
{
    char path[128];
    Types::U32 inode = 0;

    std::snprintf(path, sizeof(path), "/%s/%s", EfsOverlay::DAK_DIRECTORY, name);

    return Ext4::Lookup(device, path, inode);
}

static bool ProvisionKey(const Ext4::Device& device, Types::U32 directory, Types::U32 algorithm, const Keybox::Key& key, const char* keyName,
                         const char* certificatePrefix, Types::U32 timestamp)
{
    if (!key.present) return true;

    static Types::U8 wrapped[Scm::KEYMINT_MAX_BLOB_BYTES];
    Types::U32 wrappedLength = 0;
    const Ext4::Owner owner = { EfsOverlay::DAK_UID, EfsOverlay::DAK_GID, EfsOverlay::FILE_MODE, EfsOverlay::DAK_LABEL };

    if (!Scm::IsInitialised()) Scm::Initialise();

    if (!Scm::WrapAttestationKey(algorithm, key.privateKey, key.privateKeyLength, wrapped, sizeof(wrapped), wrappedLength))
    {
        LOG_ERROR(Log::Category::Device, "efs overlay: the keybox %s key could not be wrapped for the trusted application",
                  algorithm == Scm::KM_ALGORITHM_EC ? "ecdsa" : "rsa");
        return false;
    }

    if (!Ext4::WriteFile(device, directory, keyName, wrapped, wrappedLength, owner, timestamp)) return false;

    for (Types::U32 index = 0; index < key.certificateCount; ++index)
    {
        char name[64];

        std::snprintf(name, sizeof(name), "%s%u.der", certificatePrefix, index);

        if (!Ext4::WriteFile(device, directory, name, key.certificates[index], key.certificateLengths[index], owner, timestamp)) return false;
    }

    return true;
}

static bool ProvisionDeviceIds(const Ext4::Device& device, Types::U32 directory, const DeviceIds::Values& ids, Types::U32 timestamp)
{
    static Types::U8 record[Scm::KM_MAX_DEVICE_IDS_BYTES];
    Types::U32 recordLength = 0;
    const Ext4::Owner owner = { EfsOverlay::DAK_UID, EfsOverlay::DAK_GID, EfsOverlay::FILE_MODE, EfsOverlay::DAK_LABEL };

    if (!Scm::IsInitialised()) Scm::Initialise();

    if (!Scm::BuildDeviceIds(ids, record, sizeof(record), recordLength))
    {
        LOG_ERROR(Log::Category::Device, "efs overlay: the device ids could not be sealed for the trusted application");
        return false;
    }

    if (!Ext4::WriteFile(device, directory, EfsOverlay::DEVICE_IDS_FILE, record, recordLength, owner, timestamp)) return false;

    LOG_INFO(Log::Category::Device,
             "efs overlay: /%s/%s provisioned for brand \"%s\" device \"%s\" product \"%s\" manufacturer \"%s\" model \"%s\" serial \"%s\"%s",
             EfsOverlay::DAK_DIRECTORY, EfsOverlay::DEVICE_IDS_FILE, DeviceIds::Get(ids, DeviceIds::Slot::Brand),
             DeviceIds::Get(ids, DeviceIds::Slot::Device), DeviceIds::Get(ids, DeviceIds::Slot::Product),
             DeviceIds::Get(ids, DeviceIds::Slot::Manufacturer), DeviceIds::Get(ids, DeviceIds::Slot::Model),
             DeviceIds::Get(ids, DeviceIds::Slot::Serial), DeviceIds::Get(ids, DeviceIds::Slot::Imei)[0] ? "" : ", no imei");

    return true;
}

bool EfsOverlay::CollectDeviceIds(DeviceIds::Values& values)
{
    Types::U64 superOffset = 0;
    Types::U64 superLength = 0;
    EfsOverlay::BaseRead baseRead = nullptr;

    {
        std::lock_guard<std::mutex> guard(gLock);
        baseRead = gBaseRead;
    }

    values = DeviceIds::CommandLineValues();

    if (baseRead != nullptr && UfsLayout::FindRange(DeviceIds::SUPER_PARTITION, superOffset, superLength) &&
        !DeviceIds::ReadVendorProperties(baseRead, superOffset, superLength, values))
    {
        LOG_WARN(Log::Category::Device, "efs overlay: the vendor build.prop in super could not be read, its device ids are not provisioned");
    }

    return !DeviceIds::Empty(values);
}

bool EfsOverlay::Provision()
{
    if (!EfsOverlay::Active()) return false;

    const Keybox::Data& keybox = EfsOverlay::CurrentKeybox();
    DeviceIds::Values ids = {};
    Types::U8 idsDigest[DeviceIds::DIGEST_BYTES];
    const bool haveIds = EfsOverlay::CollectDeviceIds(ids);

    DeviceIds::Digest(ids, idsDigest);

    std::lock_guard<std::mutex> guard(gLock);
    if (!gActive) return false;
    const Ext4::Device device = MakeDevice();
    const std::time_t now = std::time(nullptr);
    const Types::U32 timestamp = now > 0 ? static_cast<Types::U32>(now) : 0u;

    if (!Ext4::Probe(device))
    {
        Types::U8 hash[Crypto::MAX_DIGEST_BYTES];
        Types::U8 uuid[16];
        const Ext4::Owner root = { EfsOverlay::ROOT_UID, EfsOverlay::ROOT_GID, EfsOverlay::ROOT_MODE, EfsOverlay::ROOT_LABEL };

        Crypto::Hash(Crypto::Digest::Sha256, keybox.digest, sizeof(keybox.digest), hash);
        std::memcpy(uuid, hash, sizeof(uuid));
        uuid[6] = static_cast<Types::U8>((uuid[6] & 0x0F) | 0x40);
        uuid[8] = static_cast<Types::U8>((uuid[8] & 0x3F) | 0x80);

        if (!Ext4::Format(device, root, timestamp, uuid))
        {
            LOG_ERROR(Log::Category::Device, "efs overlay: formatting a fresh efs failed");
            return false;
        }

        gHeader.provisioned = 0;
        LOG_INFO(Log::Category::Device, "efs overlay: the disk's efs is blank, presenting a freshly formatted ext4 efs");
    }

    const bool sameKeybox = gHeader.provisioned != 0 && std::memcmp(gHeader.keyboxDigest, keybox.digest, sizeof(keybox.digest)) == 0;
    const bool complete = (!keybox.ec.present || HasFile(device, EfsOverlay::EC_KEY_FILE)) &&
                          (!keybox.rsa.present || HasFile(device, EfsOverlay::RSA_KEY_FILE));

    const bool idsCurrent = !haveIds || (gHeader.provisioned >= EfsOverlay::PROVISION_REVISION &&
                                         std::memcmp(gHeader.deviceIdsDigest, idsDigest, sizeof(idsDigest)) == 0 &&
                                         HasFile(device, EfsOverlay::DEVICE_IDS_FILE));

    if (sameKeybox && complete && idsCurrent) return true;

    if (!Ext4::Writable(device))
    {
        LOG_WARN(Log::Category::Device, "efs overlay: efs uses ext4 features the provisioner does not write, /%s left as it is",
                 EfsOverlay::DAK_DIRECTORY);
        return false;
    }

    const Ext4::Owner dak = { EfsOverlay::DAK_UID, EfsOverlay::DAK_GID, EfsOverlay::DAK_MODE, EfsOverlay::DAK_LABEL };
    Types::U32 directory = 0;

    if (!Ext4::MakeDirectory(device, Ext4::ROOT_INODE, EfsOverlay::DAK_DIRECTORY, dak, timestamp, directory)) return false;
    if (haveIds && !ProvisionDeviceIds(device, directory, ids, timestamp)) return false;

    std::memcpy(gHeader.deviceIdsDigest, idsDigest, sizeof(idsDigest));

    if (sameKeybox && complete)
    {
        gHeader.provisioned = EfsOverlay::PROVISION_REVISION;

        return gReadOnly || PersistHeader();
    }

    if (!ProvisionKey(device, directory, Scm::KM_ALGORITHM_EC, keybox.ec, EfsOverlay::EC_KEY_FILE, EfsOverlay::EC_CERTIFICATE_PREFIX, timestamp))
        return false;
    if (!ProvisionKey(device, directory, Scm::KM_ALGORITHM_RSA, keybox.rsa, EfsOverlay::RSA_KEY_FILE, EfsOverlay::RSA_CERTIFICATE_PREFIX,
                      timestamp))
        return false;

    std::memcpy(gHeader.keyboxDigest, keybox.digest, sizeof(keybox.digest));
    gHeader.provisioned = EfsOverlay::PROVISION_REVISION;

    if (!gReadOnly && !PersistHeader()) return false;

    LOG_INFO(Log::Category::Device, "efs overlay: /%s provisioned from the %s keybox (%u ecdsa and %u rsa certificates)",
             EfsOverlay::DAK_DIRECTORY, keybox.builtIn ? "built-in AOSP" : "supplied", keybox.ec.certificateCount,
             keybox.rsa.certificateCount);

    return true;
}
