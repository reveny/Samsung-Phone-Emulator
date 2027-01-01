#include "Snapshot.hpp"

#include "Clock.hpp"
#include "ClockController.hpp"
#include "CpuState.hpp"
#include "Devices.hpp"
#include "Exception.hpp"
#include "GeniI2c.hpp"
#include "Touchscreen.hpp"
#include "Pdc.hpp"
#include "Refgen.hpp"
#include "Qtimer.hpp"
#include "Ddrss.hpp"
#include "Qca6490.hpp"
#include "UsbHost.hpp"
#include "Shrm.hpp"
#include "Tme.hpp"
#include "Xpu.hpp"
#include "Gic.hpp"
#include "Glink.hpp"
#include "Gpu.hpp"
#include "I2c.hpp"
#include "KgslSmmu.hpp"
#include "AdbPipe.hpp"
#include "Interpreter.hpp"
#include "Irq.hpp"
#include "Kdp.hpp"
#include "Rkp.hpp"
#include "Log.hpp"
#include "Machine.hpp"
#include "Mdss.hpp"
#include "Memory.hpp"
#include "Mmu.hpp"
#include "Peripherals.hpp"
#include "Gpr.hpp"
#include "Psci.hpp"
#include "Scm.hpp"
#include "Smem.hpp"
#include "Smmu.hpp"
#include "Spmi.hpp"
#include "Spss.hpp"
#include "StubRegions.hpp"
#include "SysReg.hpp"
#include "Timer.hpp"
#include "Tlmm.hpp"
#include "Uart.hpp"
#include "Ufs.hpp"
#include "Video.hpp"
#include "Camera.hpp"
#include "Wlan.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <vector>

#include <fcntl.h>
#include "HostCompression.hpp"
#ifdef __APPLE__
#include <sys/clonefile.h>
#else
#include <linux/fs.h>
#include <sys/ioctl.h>
#endif
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static constexpr Types::U64 HASH_OFFSET_BASIS = 1469598103934665603ULL;
static constexpr Types::U64 HASH_PRIME = 1099511628211ULL;
static constexpr Types::U64 HEADER_BYTES = 128;
static constexpr Types::U64 DIRECTORY_ENTRY_BYTES = 40;
static constexpr Types::U32 ERROR_CAPACITY = 512;
static constexpr Types::U32 PATH_CAPACITY = 1024;
static constexpr Types::U64 RAM_SCAN_BYTES = static_cast<Types::U64>(Snapshot::RAM_CHUNK_PAGES) * Types::PAGE_SIZE;
static constexpr Types::U32 TIMER_CHANNEL_COUNT = static_cast<Types::U32>(Timer::Id::Count);
static constexpr Types::U64 RAM_PAGE_TERMINATOR = ~Types::U64(0);
static constexpr Types::U64 RAM_PAGE_COMPRESSED = 1ULL << 63;
static constexpr Types::U32 MEMORY_FORMAT_VERSION = 2;

static constexpr Types::U64 CORE_STATE_BYTES = 1080;

static_assert(sizeof(CpuState::Core) == CORE_STATE_BYTES,
    "CpuState::Core changed size: a snapshot written by an older build can no longer be trusted, so bump the Cpu module "
    "version in Machine.cpp and update CORE_STATE_BYTES here in the same change");

struct Registration
{
    Types::U32 version;
    Types::U64 declaredBytes;
    Snapshot::SaveFunction save;
    Snapshot::LoadFunction load;
    bool present;
};

struct DirectoryEntry
{
    Types::U32 moduleId;
    Types::U32 version;
    Types::U64 offset;
    Types::U64 payloadBytes;
    Types::U64 declaredBytes;
    Types::U64 digest;
};

struct DiskMarker
{
    Types::U64 sizeBytes;
    Types::U64 deviceId;
    Types::U64 inode;
    Types::U64 modifiedNanos;
    Types::U64 sampleDigest;
    Types::U64 sampleCount;
    Types::U64 pathDigest;
    Types::U64 attached;
    Types::U64 cloneDeviceId;
    Types::U64 cloneInode;
    Types::U64 cloneModifiedNanos;
    Types::U64 reserved;
};

using LivenessFunction = bool (*)();

struct ModuleRow
{
    const char* name;
    LivenessFunction live;
};

static bool LiveMemory()
{
    return Memory::BankCount() != 0;
}

static bool LiveAlways()
{
    return true;
}

static bool LiveInterruptFabric()
{
    return Gic::CoreCount() != 0;
}

static bool LiveUart()
{
    return Uart::InterruptLine() != Irq::INVALID_LINE;
}

static bool LiveDeviceModule(Devices::Module module)
{
    if (!Devices::IsInitialised()) return false;

    return Devices::ModuleIsPresent(module);
}

static bool LiveClockController()
{
    return LiveDeviceModule(Devices::Module::ClockController);
}

static bool LiveStubRegions()
{
    return LiveDeviceModule(Devices::Module::StubRegions);
}

static bool LiveTlmm()
{
    return LiveDeviceModule(Devices::Module::Tlmm);
}

static bool LiveSpmi()
{
    return LiveDeviceModule(Devices::Module::Spmi);
}

static bool LivePeripherals()
{
    return LiveDeviceModule(Devices::Module::Peripherals);
}

static bool LiveUfs()
{
    return LiveDeviceModule(Devices::Module::Ufs);
}

static bool LiveMdss()
{
    return LiveDeviceModule(Devices::Module::Mdss);
}

static bool LiveSmem()
{
    return LiveDeviceModule(Devices::Module::Smem);
}

static bool LiveGlink()
{
    return LiveDeviceModule(Devices::Module::Glink);
}

static bool LiveSpss()
{
    return LiveDeviceModule(Devices::Module::Spss);
}

static bool LiveScm()
{
    return true;
}

static bool LiveVideo()
{
    return LiveDeviceModule(Devices::Module::Video);
}

static bool LiveGpr()
{
    return Gpr::IsInitialised();
}

static bool LiveSmmu()
{
    return LiveDeviceModule(Devices::Module::Smmu);
}

static bool LiveI2c()
{
    return LiveDeviceModule(Devices::Module::I2c);
}

static bool LiveAdbPipe()
{
    return LiveDeviceModule(Devices::Module::AdbPipe);
}

static bool LiveKgslSmmu()
{
    return LiveDeviceModule(Devices::Module::KgslSmmu);
}

static bool LiveGpu()
{
    return LiveDeviceModule(Devices::Module::Gpu);
}

static bool LivePdc()
{
    return LiveDeviceModule(Devices::Module::Pdc);
}

static bool LiveTouchscreen()
{
    return LiveDeviceModule(Devices::Module::Touchscreen);
}

static bool LiveHvf()
{
    return Snapshot::ModuleRegistered(Snapshot::Module::Hvf);
}

static bool LiveGeniI2c()
{
    return LiveDeviceModule(Devices::Module::GeniI2c);
}

static bool LiveWlan()
{
    return LiveDeviceModule(Devices::Module::Wlan);
}

static bool LiveCamera()
{
    return LiveDeviceModule(Devices::Module::Camera);
}

static bool LiveRefgen()
{
    return LiveDeviceModule(Devices::Module::Refgen);
}

static bool LiveXpu()
{
    return LiveDeviceModule(Devices::Module::Xpu);
}

static bool LiveTme()
{
    return LiveDeviceModule(Devices::Module::Tme);
}

static bool LiveQtimer()
{
    return LiveDeviceModule(Devices::Module::Qtimer);
}

static bool LiveShrm()
{
    return LiveDeviceModule(Devices::Module::Shrm);
}

static bool LiveDdrss()
{
    return LiveDeviceModule(Devices::Module::Ddrss);
}

static bool LiveBluetooth()
{
    return LiveDeviceModule(Devices::Module::Bluetooth);
}

static bool LiveUsb()
{
    return LiveDeviceModule(Devices::Module::Usb);
}

static constexpr Snapshot::Module DEVICE_BACKED_MODULES[] =
{
    Snapshot::Module::StubRegions,
    Snapshot::Module::ClockController,
    Snapshot::Module::Tlmm,
    Snapshot::Module::Spmi,
    Snapshot::Module::Peripherals,
    Snapshot::Module::Ufs,
    Snapshot::Module::Mdss,
    Snapshot::Module::Smem,
    Snapshot::Module::Glink,
    Snapshot::Module::Spss,
    Snapshot::Module::Video,
    Snapshot::Module::Smmu,
    Snapshot::Module::I2c,
    Snapshot::Module::AdbPipe,
    Snapshot::Module::KgslSmmu,
    Snapshot::Module::Gpu,
    Snapshot::Module::GeniI2c,
    Snapshot::Module::Touchscreen,
    Snapshot::Module::Pdc,
    Snapshot::Module::Wlan,
    Snapshot::Module::Camera,
    Snapshot::Module::Refgen,
    Snapshot::Module::Xpu,
    Snapshot::Module::Tme,
    Snapshot::Module::Qtimer,
    Snapshot::Module::Shrm,
    Snapshot::Module::Ddrss,
    Snapshot::Module::Bluetooth,
    Snapshot::Module::Usb
};

static_assert(sizeof(DEVICE_BACKED_MODULES) / sizeof(DEVICE_BACKED_MODULES[0]) == Devices::MODULE_COUNT,
    "every Devices::Module needs a Snapshot::Module of its own, listed here in the same order. A device that owns "
    "guest-visible state and has no enumerator is invisible to Snapshot::Save, so the 'complete or refused' rule cannot "
    "see it and the machine silently restores that device at power-on values. Three modules reached the tree that way "
    "before this assertion existed");

static const ModuleRow MODULE_ROWS[Snapshot::MODULE_COUNT] =
{
    { "Memory", LiveMemory },
    { "Cpu", LiveAlways },
    { "Clock", LiveAlways },
    { "SysReg", LiveAlways },
    { "Mmu", LiveAlways },
    { "Exception", LiveAlways },
    { "Interpreter", LiveAlways },
    { "Psci", LiveAlways },
    { "Timer", LiveInterruptFabric },
    { "Irq", LiveInterruptFabric },
    { "Gic", LiveInterruptFabric },
    { "Uart", LiveUart },
    { "ClockController", LiveClockController },
    { "StubRegions", LiveStubRegions },
    { "Tlmm", LiveTlmm },
    { "Spmi", LiveSpmi },
    { "Peripherals", LivePeripherals },
    { "Ufs", LiveUfs },
    { "Mdss", LiveMdss },
    { "Smem", LiveSmem },
    { "Glink", LiveGlink },
    { "Spss", LiveSpss },
    { "Scm", LiveScm },
    { "Video", LiveVideo },
    { "Gpr", LiveGpr },
    { "Smmu", LiveSmmu },
    { "I2c", LiveI2c },
    { "AdbPipe", LiveAdbPipe },
    { "KgslSmmu", LiveKgslSmmu },
    { "Gpu", LiveGpu },
    { "GeniI2c", LiveGeniI2c },
    { "Touchscreen", LiveTouchscreen },
    { "Pdc", LivePdc },
    { "Rkp", LiveAlways },
    { "Kdp", LiveAlways },
    { "Hvf", LiveHvf },
    { "Wlan", LiveWlan },
    { "Camera", LiveCamera },
    { "Refgen", LiveRefgen },
    { "Xpu", LiveXpu },
    { "Tme", LiveTme },
    { "Qtimer", LiveQtimer },
    { "Shrm", LiveShrm },
    { "Ddrss", LiveDdrss },
    { "Bluetooth", LiveBluetooth },
    { "Usb", LiveUsb }
};

static_assert(sizeof(MODULE_ROWS) / sizeof(MODULE_ROWS[0]) == Snapshot::MODULE_COUNT,
    "every Snapshot::Module needs a name and a liveness test, otherwise a live module with no handler would be skipped "
    "in silence and the restored machine would be subtly wrong");

static Registration gRegistrations[Snapshot::MODULE_COUNT];
static bool gInitialised = false;

static Snapshot::Info gLastInfo = {};
static Types::U64 gLastSaveNanos = 0;
static Types::U64 gLastLoadNanos = 0;
static char gLastError[ERROR_CAPACITY] = {};

static Snapshot::Module gMissing[Snapshot::MODULE_COUNT];
static Types::U32 gMissingCount = 0;

static Types::U64 gRamPagesStored = 0;

static void SetError(const char* text)
{
    if (!text)
    {
        gLastError[0] = 0;
        return;
    }

    std::snprintf(gLastError, ERROR_CAPACITY, "%s", text);
}

static void SetErrorModule(const char* prefix, Snapshot::Module module)
{
    std::snprintf(gLastError, ERROR_CAPACITY, "%s: %s", prefix, Snapshot::ModuleName(module));
}

static Types::U64 MonotonicNanos()
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;

    return static_cast<Types::U64>(now.tv_sec) * 1000000000ULL + static_cast<Types::U64>(now.tv_nsec);
}

static Types::U64 ModifiedNanos(const struct stat& info)
{
#ifdef __APPLE__
    return static_cast<Types::U64>(info.st_mtimespec.tv_sec) * 1000000000ULL + static_cast<Types::U64>(info.st_mtimespec.tv_nsec);
#else
    return static_cast<Types::U64>(info.st_mtim.tv_sec) * 1000000000ULL + static_cast<Types::U64>(info.st_mtim.tv_nsec);
#endif
}

static bool IsValidModule(Snapshot::Module module)
{
    return static_cast<Types::U32>(module) < Snapshot::MODULE_COUNT;
}

static void StoreLittle64(Types::U8* destination, Types::U64 value)
{
    for (Types::U32 index = 0; index < 8; ++index)
    {
        destination[index] = static_cast<Types::U8>((value >> (index * 8)) & 0xFF);
    }
}

static Types::U64 LoadLittle64(const Types::U8* source)
{
    Types::U64 value = 0;

    for (Types::U32 index = 0; index < 8; ++index)
    {
        value |= static_cast<Types::U64>(source[index]) << (index * 8);
    }

    return value;
}

static void StoreLittle32(Types::U8* destination, Types::U32 value)
{
    for (Types::U32 index = 0; index < 4; ++index)
    {
        destination[index] = static_cast<Types::U8>((value >> (index * 8)) & 0xFF);
    }
}

static Types::U32 LoadLittle32(const Types::U8* source)
{
    Types::U32 value = 0;

    for (Types::U32 index = 0; index < 4; ++index)
    {
        value |= static_cast<Types::U32>(source[index]) << (index * 8);
    }

    return value;
}

Types::U64 Snapshot::HashBytes(Types::U64 seed, const void* bytes, Types::U64 length)
{
    const Types::U8* raw = static_cast<const Types::U8*>(bytes);
    Types::U64 hash = seed;

    for (Types::U64 index = 0; index < length; ++index)
    {
        hash ^= raw[index];
        hash *= HASH_PRIME;
    }

    return hash;
}

static Types::U64 HashWord(Types::U64 seed, Types::U64 value)
{
    Types::U8 bytes[8];

    StoreLittle64(bytes, value);

    return Snapshot::HashBytes(seed, bytes, 8);
}

static bool PageIsZero(const Types::U8* page, Types::U64 length)
{
    const Types::U64* words = reinterpret_cast<const Types::U64*>(page);
    const Types::U64 count = length / 8;

    for (Types::U64 index = 0; index < count; ++index)
    {
        if (words[index] != 0) return false;
    }

    return true;
}

static bool WriteAllFd(int descriptor, const void* source, Types::U64 length)
{
    const Types::U8* raw = static_cast<const Types::U8*>(source);
    Types::U64 sent = 0;

    while (sent < length)
    {
        const ssize_t written = write(descriptor, raw + sent, static_cast<size_t>(length - sent));

        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return false;

        sent = sent + static_cast<Types::U64>(written);
    }

    return true;
}

static bool PwriteAllFd(int descriptor, const void* source, Types::U64 length, Types::U64 offset)
{
    const Types::U8* raw = static_cast<const Types::U8*>(source);
    Types::U64 sent = 0;

    while (sent < length)
    {
        const ssize_t written = pwrite(descriptor, raw + sent, static_cast<size_t>(length - sent), static_cast<off_t>(offset + sent));

        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return false;

        sent = sent + static_cast<Types::U64>(written);
    }

    return true;
}

static bool PreadAllFd(int descriptor, void* destination, Types::U64 length, Types::U64 offset)
{
    Types::U8* raw = static_cast<Types::U8*>(destination);
    Types::U64 received = 0;

    while (received < length)
    {
        const ssize_t got = pread(descriptor, raw + received, static_cast<size_t>(length - received), static_cast<off_t>(offset + received));

        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;

        received = received + static_cast<Types::U64>(got);
    }

    return true;
}

bool Snapshot::Writer::WriteBytes(const void* source, Types::U64 length)
{
    if (failed) return false;
    if (length == 0) return true;

    digest = Snapshot::HashBytes(digest, source, length);

    const Types::U8* raw = static_cast<const Types::U8*>(source);

    if (used <= Snapshot::STREAM_BUFFER_BYTES && length <= Snapshot::STREAM_BUFFER_BYTES - used)
    {
        std::memcpy(buffer + used, raw, length);
        used = used + length;
        position = position + length;

        return true;
    }

    if (!WriteAllFd(descriptor, buffer, used))
    {
        failed = true;
        return false;
    }

    used = 0;

    if (!WriteAllFd(descriptor, raw, length))
    {
        failed = true;
        return false;
    }

    position = position + length;

    return true;
}

bool Snapshot::Writer::WriteU64(Types::U64 value)
{
    Types::U8 bytes[8];

    StoreLittle64(bytes, value);

    return WriteBytes(bytes, 8);
}

bool Snapshot::Writer::WriteU32(Types::U32 value)
{
    Types::U8 bytes[4];

    StoreLittle32(bytes, value);

    return WriteBytes(bytes, 4);
}

bool Snapshot::Writer::Failed() const
{
    return failed;
}

bool Snapshot::Reader::ReadBytes(void* destination, Types::U64 length)
{
    const Types::U8* taken = Take(length);

    if (!taken) return false;

    std::memcpy(destination, taken, length);

    return true;
}

bool Snapshot::Reader::ReadU64(Types::U64& value)
{
    const Types::U8* taken = Take(8);

    if (!taken) return false;

    value = LoadLittle64(taken);

    return true;
}

bool Snapshot::Reader::ReadU32(Types::U32& value)
{
    const Types::U8* taken = Take(4);

    if (!taken) return false;

    value = LoadLittle32(taken);

    return true;
}

const Types::U8* Snapshot::Reader::Take(Types::U64 length)
{
    if (failed) return nullptr;

    if (position + length > limit || position + length < position)
    {
        failed = true;
        return nullptr;
    }

    const Types::U8* result = base + position;

    position = position + length;

    return result;
}

Types::U64 Snapshot::Reader::Remaining() const
{
    if (position > limit) return 0;

    return limit - position;
}

bool Snapshot::Reader::Failed() const
{
    return failed;
}

static Types::U64 HostPageBytes()
{
    static const Types::U64 bytes = static_cast<Types::U64>(getpagesize());

    return bytes;
}

static bool ResidentPages(Types::U8* host, Types::U64 length, std::vector<char>& resident)
{
    resident.resize(static_cast<size_t>((length + HostPageBytes() - 1) / HostPageBytes()));

    return mincore(reinterpret_cast<caddr_t>(host), static_cast<size_t>(length),
#ifdef __APPLE__
                   resident.data()
#else
                   reinterpret_cast<unsigned char*>(resident.data())
#endif
                   ) == 0;
}

static bool SaveMemory(Snapshot::Writer& writer)
{
    const Types::U32 bankCount = Memory::BankCount();
    std::vector<char> resident;
    Types::U8 compressed[Types::PAGE_SIZE];
    bool ok = writer.WriteU64(bankCount);

    gRamPagesStored = 0;

    for (Types::U32 bank = 0; bank < bankCount && ok; ++bank)
    {
        Types::U64 base = 0;
        Types::U64 size = 0;

        Memory::BankAt(bank, base, size);

        Types::U8* host = static_cast<Types::U8*>(Memory::HostPointer(base));

        if (!host || (size & Types::PAGE_MASK) != 0)
        {
            SetError("a guest RAM bank has no host mapping or is not a whole number of pages");
            return false;
        }

        ok = writer.WriteU64(base) && writer.WriteU64(size) && writer.WriteU64(Types::PAGE_SIZE);

        for (Types::U64 chunk = 0; chunk < size && ok; chunk += RAM_SCAN_BYTES)
        {
            const Types::U64 span = std::min<Types::U64>(RAM_SCAN_BYTES, size - chunk);

            if (!ResidentPages(host + chunk, span, resident))
            {
                SetError("guest RAM residency could not be queried");
                return false;
            }

            for (Types::U64 page = 0; page < span && ok; page += Types::PAGE_SIZE)
            {
                if (resident[page / HostPageBytes()] == 0) continue;
                if (PageIsZero(host + chunk + page, Types::PAGE_SIZE)) continue;

                const Types::U8* source = host + chunk + page;
                const size_t packed = compression_encode_buffer(compressed, sizeof(compressed), source, Types::PAGE_SIZE, nullptr,
                                                                COMPRESSION_LZ4_RAW);
                const Types::U64 number = (chunk + page) >> Types::PAGE_SHIFT;

                if (packed != 0 && packed < Types::PAGE_SIZE)
                {
                    ok = writer.WriteU64(number | RAM_PAGE_COMPRESSED) && writer.WriteU32(static_cast<Types::U32>(packed)) &&
                         writer.WriteBytes(compressed, packed);
                }
                else
                {
                    ok = writer.WriteU64(number) && writer.WriteBytes(source, Types::PAGE_SIZE);
                }

                ++gRamPagesStored;
            }
        }

        if (ok) ok = writer.WriteU64(RAM_PAGE_TERMINATOR);
    }

    return ok && !writer.Failed();
}

static bool LoadMemory(Snapshot::Reader& reader)
{
    Types::U64 bankCount = 0;
    std::vector<char> resident;

    if (!reader.ReadU64(bankCount)) return false;
    if (bankCount != Memory::BankCount())
    {
        SetError("the snapshot was taken with a different number of guest RAM banks");
        return false;
    }

    for (Types::U64 bank = 0; bank < bankCount; ++bank)
    {
        Types::U64 base = 0;
        Types::U64 size = 0;
        Types::U64 pageSize = 0;
        Types::U64 liveBase = 0;
        Types::U64 liveSize = 0;

        if (!reader.ReadU64(base) || !reader.ReadU64(size) || !reader.ReadU64(pageSize)) return false;

        Memory::BankAt(static_cast<Types::U32>(bank), liveBase, liveSize);

        Types::U8* host = static_cast<Types::U8*>(Memory::HostPointer(liveBase));

        if (!host || liveBase != base || liveSize != size || pageSize != Types::PAGE_SIZE || (size & Types::PAGE_MASK) != 0)
        {
            SetError("the snapshot was taken with a different guest RAM layout");
            return false;
        }

        for (Types::U64 chunk = 0; chunk < size; chunk += RAM_SCAN_BYTES)
        {
            const Types::U64 span = std::min<Types::U64>(RAM_SCAN_BYTES, size - chunk);

            if (!ResidentPages(host + chunk, span, resident))
            {
                SetError("guest RAM residency could not be queried");
                return false;
            }

            for (Types::U64 page = 0; page < span; page += Types::PAGE_SIZE)
            {
                if (resident[page / HostPageBytes()] != 0) std::memset(host + chunk + page, 0, Types::PAGE_SIZE);
            }
        }

        while (true)
        {
            Types::U64 pageNumber = 0;

            if (!reader.ReadU64(pageNumber)) return false;
            if (pageNumber == RAM_PAGE_TERMINATOR) break;

            const bool packed = (pageNumber & RAM_PAGE_COMPRESSED) != 0;
            Types::U32 packedBytes = Types::PAGE_SIZE;

            pageNumber &= ~RAM_PAGE_COMPRESSED;

            if (packed && !reader.ReadU32(packedBytes)) return false;

            const Types::U8* payload = reader.Take(packedBytes);

            if (!payload) return false;

            if (pageNumber >= (size >> Types::PAGE_SHIFT))
            {
                SetError("the snapshot holds a guest RAM page outside the bank");
                return false;
            }

            Types::U8* target = host + (pageNumber << Types::PAGE_SHIFT);

            if (!packed)
            {
                std::memcpy(target, payload, Types::PAGE_SIZE);
                continue;
            }

            if (compression_decode_buffer(target, Types::PAGE_SIZE, payload, packedBytes, nullptr, COMPRESSION_LZ4_RAW) != Types::PAGE_SIZE)
            {
                SetError("a compressed guest RAM page could not be expanded");
                return false;
            }
        }
    }

    return !reader.Failed();
}

static bool SaveClock(Snapshot::Writer& writer)
{
    Clock::SavedState state = {};

    if (!Clock::SaveState(state))
    {
        SetError("the clock refused to report its state, snapshots need Clock::Mode::InstructionDriven");
        return false;
    }

    return writer.WriteBytes(&state, sizeof(state));
}

static bool LoadClock(Snapshot::Reader& reader)
{
    Clock::SavedState state = {};

    if (!reader.ReadBytes(&state, sizeof(state))) return false;

    if (!Clock::RestoreState(state))
    {
        SetError("the clock refused the saved state, the guest time base does not match this machine");
        return false;
    }

    return true;
}

static bool SaveSysReg(Snapshot::Writer& writer)
{
    const Types::U64 bytes = SysReg::StateBytes();
    Types::U8* scratch = static_cast<Types::U8*>(std::malloc(static_cast<size_t>(bytes)));

    if (!scratch) return false;

    bool ok = SysReg::SaveState(scratch, bytes);

    if (ok) ok = writer.WriteU64(bytes);
    if (ok) ok = writer.WriteBytes(scratch, bytes);

    std::free(scratch);

    return ok;
}

static bool LoadSysReg(Snapshot::Reader& reader)
{
    Types::U64 bytes = 0;

    if (!reader.ReadU64(bytes)) return false;

    if (bytes != SysReg::StateBytes())
    {
        SetError("the system register file changed size since the snapshot was taken");
        return false;
    }

    const Types::U8* payload = reader.Take(bytes);

    if (!payload) return false;

    return SysReg::RestoreState(payload, bytes);
}

static bool SaveMmu(Snapshot::Writer& writer)
{
    if (!writer.WriteU64(Types::NUM_CORES)) return false;

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        const Mmu::Context& context = Mmu::GetContext(index);

        if (!writer.WriteBytes(&context, sizeof(context))) return false;
    }

    return true;
}

static bool LoadMmu(Snapshot::Reader& reader)
{
    Types::U64 count = 0;

    if (!reader.ReadU64(count)) return false;

    if (count != Types::NUM_CORES)
    {
        SetError("the snapshot was taken with a different core count");
        return false;
    }

    for (Types::U32 index = 0; index < Types::NUM_CORES; ++index)
    {
        Mmu::Context context = {};

        if (!reader.ReadBytes(&context, sizeof(context))) return false;

        Mmu::SetContext(index, context);
    }

    Mmu::InvalidateAll();

    return true;
}

static bool SaveException(Snapshot::Writer& writer)
{
    Exception::SavedState state = {};

    Exception::SaveState(state);

    return writer.WriteBytes(&state, sizeof(state));
}

static bool LoadException(Snapshot::Reader& reader)
{
    Exception::SavedState state = {};

    if (!reader.ReadBytes(&state, sizeof(state))) return false;

    Exception::RestoreState(state);

    return true;
}

static bool SaveInterpreter(Snapshot::Writer& writer)
{
    Interpreter::SavedState state = {};

    Interpreter::SaveState(state);

    return writer.WriteBytes(&state, sizeof(state));
}

static bool LoadInterpreter(Snapshot::Reader& reader)
{
    Interpreter::SavedState state = {};

    if (!reader.ReadBytes(&state, sizeof(state))) return false;

    Interpreter::RestoreState(state);

    return true;
}

static bool SavePsci(Snapshot::Writer& writer)
{
    Psci::SavedState state = {};

    Psci::SaveState(state);

    return writer.WriteBytes(&state, sizeof(state));
}

static bool LoadPsci(Snapshot::Reader& reader)
{
    Psci::SavedState state = {};

    if (!reader.ReadBytes(&state, sizeof(state))) return false;

    Psci::RestoreState(state);

    return true;
}

static bool SaveTimer(Snapshot::Writer& writer)
{
    if (!writer.WriteU64(Types::NUM_CORES)) return false;
    if (!writer.WriteU64(TIMER_CHANNEL_COUNT)) return false;

    for (Types::U32 core = 0; core < Types::NUM_CORES; ++core)
    {
        if (!writer.WriteU64(Timer::VirtualOffset(core))) return false;

        for (Types::U32 channel = 0; channel < TIMER_CHANNEL_COUNT; ++channel)
        {
            const Timer::Id id = static_cast<Timer::Id>(channel);

            if (!writer.WriteU64(Timer::ReadControl(core, id))) return false;
            if (!writer.WriteU64(Timer::ReadCompare(core, id))) return false;
        }
    }

    return true;
}

static bool RestoreVirtualOffset(Types::U32 coreIndex, Types::U64 value)
{
    if (Timer::VirtualOffset(coreIndex) == value) return true;

    if (Timer::SetVirtualOffset(coreIndex, value) && Timer::VirtualOffset(coreIndex) == value) return true;

    SetError("CNTVOFF_EL2 could not be restored, Timer::SetVirtualOffset refused the saved value");

    return false;
}

static bool LoadTimer(Snapshot::Reader& reader)
{
    Types::U64 coreCount = 0;
    Types::U64 channelCount = 0;

    if (!reader.ReadU64(coreCount) || !reader.ReadU64(channelCount)) return false;

    if (coreCount != Types::NUM_CORES || channelCount != TIMER_CHANNEL_COUNT)
    {
        SetError("the snapshot was taken with a different timer geometry");
        return false;
    }

    for (Types::U32 core = 0; core < Types::NUM_CORES; ++core)
    {
        Types::U64 offset = 0;

        if (!reader.ReadU64(offset)) return false;
        if (!RestoreVirtualOffset(core, offset)) return false;

        for (Types::U32 channel = 0; channel < TIMER_CHANNEL_COUNT; ++channel)
        {
            const Timer::Id id = static_cast<Timer::Id>(channel);
            Types::U64 control = 0;
            Types::U64 compare = 0;

            if (!reader.ReadU64(control) || !reader.ReadU64(compare)) return false;

            Timer::WriteCompare(core, id, compare);
            Timer::WriteControl(core, id, control);

            if (Timer::ReadCompare(core, id) != compare)
            {
                SetError("the generic timer refused a restored compare value");
                return false;
            }
        }
    }

    Timer::Update();

    return true;
}

static bool SaveIrq(Snapshot::Writer& writer)
{
    const Types::U32 count = Irq::LineCount();

    if (!writer.WriteU64(sizeof(Irq::SavedLine))) return false;
    if (!writer.WriteU64(count)) return false;

    if (count == 0) return true;

    Irq::SavedLine* lines = static_cast<Irq::SavedLine*>(std::calloc(count, sizeof(Irq::SavedLine)));

    if (!lines) return false;

    bool ok = Irq::SaveState(lines, count);

    if (!ok) SetError("the interrupt line table refused to report its state");
    if (ok) ok = writer.WriteBytes(lines, static_cast<Types::U64>(count) * sizeof(Irq::SavedLine));

    std::free(lines);

    return ok;
}

static bool LoadIrq(Snapshot::Reader& reader)
{
    Types::U64 recordBytes = 0;
    Types::U64 count = 0;

    if (!reader.ReadU64(recordBytes) || !reader.ReadU64(count)) return false;

    if (recordBytes != sizeof(Irq::SavedLine))
    {
        SetError("the interrupt line record changed size since the snapshot was taken");
        return false;
    }

    if (count != Irq::LineCount())
    {
        SetError("this build allocates a different number of interrupt lines than the snapshot was taken with");
        return false;
    }

    if (count == 0) return true;

    const Types::U8* payload = reader.Take(count * recordBytes);

    if (!payload) return false;

    Irq::SavedLine* lines = static_cast<Irq::SavedLine*>(std::calloc(static_cast<size_t>(count), sizeof(Irq::SavedLine)));

    if (!lines) return false;

    std::memcpy(lines, payload, static_cast<size_t>(count * recordBytes));

    const bool ok = Irq::RestoreState(lines, static_cast<Types::U32>(count));

    std::free(lines);

    if (!ok) SetError("the interrupt line table does not match the one the snapshot was taken with");

    return ok;
}

static bool SaveGic(Snapshot::Writer& writer)
{
    Gic::SavedState* state = static_cast<Gic::SavedState*>(std::calloc(1, sizeof(Gic::SavedState)));

    if (!state) return false;

    bool ok = Gic::SaveState(*state);

    if (!ok) SetError("the interrupt controller refused to report its state");
    if (ok) ok = writer.WriteBytes(state, sizeof(Gic::SavedState));

    std::free(state);

    return ok;
}

static bool LoadGic(Snapshot::Reader& reader)
{
    Gic::SavedState* state = static_cast<Gic::SavedState*>(std::calloc(1, sizeof(Gic::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Gic::SavedState));

    if (ok) ok = Gic::RestoreState(*state);
    if (!ok) SetError("the interrupt controller refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveUart(Snapshot::Writer& writer)
{
    Uart::SavedState state = {};

    Uart::SaveState(state);

    return writer.WriteBytes(&state, sizeof(state));
}

static bool LoadUart(Snapshot::Reader& reader)
{
    Uart::SavedState state = {};

    if (!reader.ReadBytes(&state, sizeof(state))) return false;

    if (!Uart::RestoreState(state))
    {
        SetError("the console uart refused the saved state, its latched interrupt disagrees with the restored line");
        return false;
    }

    return true;
}

static bool SaveClockController(Snapshot::Writer& writer)
{
    const Types::U64 bytes = ClockController::StateBytes();
    Types::U8* scratch = static_cast<Types::U8*>(std::malloc(static_cast<size_t>(bytes)));

    if (!scratch) return false;

    bool ok = ClockController::SaveState(scratch, bytes);

    if (ok) ok = writer.WriteU64(bytes);
    if (ok) ok = writer.WriteBytes(scratch, bytes);

    std::free(scratch);

    return ok;
}

static bool LoadClockController(Snapshot::Reader& reader)
{
    Types::U64 bytes = 0;

    if (!reader.ReadU64(bytes)) return false;

    if (bytes != ClockController::StateBytes())
    {
        SetError("the clock controller register file changed size since the snapshot was taken");
        return false;
    }

    const Types::U8* payload = reader.Take(bytes);

    if (!payload) return false;

    if (!ClockController::RestoreState(payload, bytes))
    {
        SetError("the clock controller refused the saved state");
        return false;
    }

    return true;
}

static bool SaveStubRegions(Snapshot::Writer& writer)
{
    const Types::U64 bytes = StubRegions::StateBytes();
    Types::U8* scratch = static_cast<Types::U8*>(std::malloc(static_cast<size_t>(bytes)));

    if (!scratch) return false;

    bool ok = StubRegions::SaveState(scratch, bytes);

    if (ok) ok = writer.WriteU64(bytes);
    if (ok) ok = writer.WriteBytes(scratch, bytes);

    std::free(scratch);

    return ok;
}

static bool LoadStubRegions(Snapshot::Reader& reader)
{
    Types::U64 bytes = 0;

    if (!reader.ReadU64(bytes)) return false;

    if (bytes != StubRegions::StateBytes())
    {
        SetError("the stub region storage changed size since the snapshot was taken");
        return false;
    }

    const Types::U8* payload = reader.Take(bytes);

    if (!payload) return false;

    if (!StubRegions::RestoreState(payload, bytes))
    {
        SetError("the stub regions refused the saved state");
        return false;
    }

    return true;
}

static bool SaveTlmm(Snapshot::Writer& writer)
{
    Tlmm::SavedState* state = static_cast<Tlmm::SavedState*>(std::calloc(1, sizeof(Tlmm::SavedState)));

    if (!state) return false;

    Tlmm::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Tlmm::SavedState));

    std::free(state);

    return ok;
}

static bool LoadTlmm(Snapshot::Reader& reader)
{
    Tlmm::SavedState* state = static_cast<Tlmm::SavedState*>(std::calloc(1, sizeof(Tlmm::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Tlmm::SavedState));

    if (ok) ok = Tlmm::RestoreState(*state);
    if (!ok) SetError("the pin controller refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveSpmi(Snapshot::Writer& writer)
{
    Spmi::SavedState* state = static_cast<Spmi::SavedState*>(std::calloc(1, sizeof(Spmi::SavedState)));

    if (!state) return false;

    Spmi::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Spmi::SavedState));

    std::free(state);

    return ok;
}

static bool LoadSpmi(Snapshot::Reader& reader)
{
    Spmi::SavedState* state = static_cast<Spmi::SavedState*>(std::calloc(1, sizeof(Spmi::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Spmi::SavedState));

    if (ok) ok = Spmi::RestoreState(*state);
    if (!ok) SetError("the pmic bus refused the saved state");

    std::free(state);

    return ok;
}

static bool SavePeripherals(Snapshot::Writer& writer)
{
    Peripherals::SavedState* state = static_cast<Peripherals::SavedState*>(std::calloc(1, sizeof(Peripherals::SavedState)));

    if (!state) return false;

    Peripherals::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Peripherals::SavedState));

    std::free(state);

    return ok;
}

static bool LoadPeripherals(Snapshot::Reader& reader)
{
    Peripherals::SavedState* state = static_cast<Peripherals::SavedState*>(std::calloc(1, sizeof(Peripherals::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Peripherals::SavedState));

    if (ok) ok = Peripherals::RestoreState(*state);
    if (!ok) SetError("the peripheral block refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveUfs(Snapshot::Writer& writer)
{
    Ufs::SavedState state = {};

    Ufs::SaveState(state);

    return writer.WriteBytes(&state, sizeof(state));
}

static bool LoadUfs(Snapshot::Reader& reader)
{
    Ufs::SavedState state = {};

    if (!reader.ReadBytes(&state, sizeof(state))) return false;

    if (!Ufs::RestoreState(state))
    {
        SetError("the ufs controller refused the saved state, its logical unit geometry or latched interrupt disagrees");
        return false;
    }

    return true;
}

static bool SaveMdss(Snapshot::Writer& writer)
{
    Mdss::SavedState* state = static_cast<Mdss::SavedState*>(std::calloc(1, sizeof(Mdss::SavedState)));

    if (!state) return false;

    Mdss::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Mdss::SavedState));

    std::free(state);

    return ok;
}

static bool LoadMdss(Snapshot::Reader& reader)
{
    Mdss::SavedState* state = static_cast<Mdss::SavedState*>(std::calloc(1, sizeof(Mdss::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Mdss::SavedState));

    if (ok) ok = Mdss::RestoreState(*state);
    if (!ok) SetError("the display subsystem refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveSmem(Snapshot::Writer& writer)
{
    Smem::SavedState state = {};

    Smem::SaveState(state);

    return writer.WriteBytes(&state, sizeof(state));
}

static bool LoadSmem(Snapshot::Reader& reader)
{
    Smem::SavedState state = {};

    if (!reader.ReadBytes(&state, sizeof(state))) return false;

    if (!Smem::RestoreState(state))
    {
        SetError("the shared memory region refused the saved state, its base or size does not match this machine");
        return false;
    }

    return true;
}

static bool SaveGlink(Snapshot::Writer& writer)
{
    Glink::SavedState* state = static_cast<Glink::SavedState*>(std::calloc(1, sizeof(Glink::SavedState)));

    if (!state) return false;

    Glink::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Glink::SavedState));

    std::free(state);

    return ok;
}

static bool LoadGlink(Snapshot::Reader& reader)
{
    Glink::SavedState* state = static_cast<Glink::SavedState*>(std::calloc(1, sizeof(Glink::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Glink::SavedState));

    if (ok) ok = Glink::RestoreState(*state);
    if (!ok) SetError("the glink edges refused the saved state, their channel layout does not match this machine");

    std::free(state);

    return ok;
}

static bool SaveSpss(Snapshot::Writer& writer)
{
    Spss::SavedState state = {};

    Spss::SaveState(state);

    return writer.WriteBytes(&state, sizeof(state));
}

static bool LoadSpss(Snapshot::Reader& reader)
{
    Spss::SavedState state = {};

    if (!reader.ReadBytes(&state, sizeof(state))) return false;

    if (!Spss::RestoreState(state))
    {
        SetError("the secure processor refused the saved state, its latched interrupt disagrees with the restored line");
        return false;
    }

    return true;
}

static bool SaveScm(Snapshot::Writer& writer)
{
    Scm::SavedState* state = static_cast<Scm::SavedState*>(std::calloc(1, sizeof(Scm::SavedState)));

    if (!state) return false;

    Scm::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Scm::SavedState));

    std::free(state);

    return ok;
}

static bool LoadScm(Snapshot::Reader& reader)
{
    Scm::SavedState* state = static_cast<Scm::SavedState*>(std::calloc(1, sizeof(Scm::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Scm::SavedState));

    if (ok) ok = Scm::RestoreState(*state);
    if (!ok) SetError("the trustzone monitor refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveVideo(Snapshot::Writer& writer)
{
    Video::SavedState* state = static_cast<Video::SavedState*>(std::calloc(1, sizeof(Video::SavedState)));

    if (!state) return false;

    Video::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Video::SavedState));

    std::free(state);

    return ok;
}

static bool LoadVideo(Snapshot::Reader& reader)
{
    Video::SavedState* state = static_cast<Video::SavedState*>(std::calloc(1, sizeof(Video::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Video::SavedState));

    if (ok) ok = Video::RestoreState(*state);
    if (!ok) SetError("the video accelerator refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveGpr(Snapshot::Writer& writer)
{
    Gpr::SavedState* state = static_cast<Gpr::SavedState*>(std::calloc(1, sizeof(Gpr::SavedState)));

    if (!state) return false;

    Gpr::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Gpr::SavedState));

    std::free(state);

    return ok;
}

static bool LoadGpr(Snapshot::Reader& reader)
{
    Gpr::SavedState* state = static_cast<Gpr::SavedState*>(std::calloc(1, sizeof(Gpr::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Gpr::SavedState));

    if (ok) ok = Gpr::RestoreState(*state);
    if (!ok) SetError("the audio gpr responder refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveSmmu(Snapshot::Writer& writer)
{
    Smmu::SavedState* state = static_cast<Smmu::SavedState*>(std::calloc(1, sizeof(Smmu::SavedState)));

    if (!state) return false;

    Smmu::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Smmu::SavedState));

    std::free(state);

    return ok;
}

static bool LoadSmmu(Snapshot::Reader& reader)
{
    Smmu::SavedState* state = static_cast<Smmu::SavedState*>(std::calloc(1, sizeof(Smmu::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Smmu::SavedState));

    if (ok) ok = Smmu::RestoreState(*state);
    if (!ok) SetError("the system mmu refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveI2c(Snapshot::Writer& writer)
{
    I2c::SavedState* state = static_cast<I2c::SavedState*>(std::calloc(1, sizeof(I2c::SavedState)));

    if (!state) return false;

    I2c::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(I2c::SavedState));

    std::free(state);

    return ok;
}

static bool LoadI2c(Snapshot::Reader& reader)
{
    I2c::SavedState* state = static_cast<I2c::SavedState*>(std::calloc(1, sizeof(I2c::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(I2c::SavedState));

    if (ok) ok = I2c::RestoreState(*state);
    if (!ok) SetError("the bit-bang i2c bus refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveGeniI2c(Snapshot::Writer& writer)
{
    GeniI2c::SavedState* state = static_cast<GeniI2c::SavedState*>(std::calloc(1, sizeof(GeniI2c::SavedState)));

    if (!state) return false;

    GeniI2c::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(GeniI2c::SavedState));

    std::free(state);

    return ok;
}

static bool LoadGeniI2c(Snapshot::Reader& reader)
{
    GeniI2c::SavedState* state = static_cast<GeniI2c::SavedState*>(std::calloc(1, sizeof(GeniI2c::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(GeniI2c::SavedState));

    if (ok) ok = GeniI2c::RestoreState(*state);
    if (!ok) SetError("the geni i2c serial engine refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveTouchscreen(Snapshot::Writer& writer)
{
    Touchscreen::SavedState* state = static_cast<Touchscreen::SavedState*>(std::calloc(1, sizeof(Touchscreen::SavedState)));

    if (!state) return false;

    Touchscreen::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Touchscreen::SavedState));

    std::free(state);

    return ok;
}

static bool LoadTouchscreen(Snapshot::Reader& reader)
{
    Touchscreen::SavedState* state = static_cast<Touchscreen::SavedState*>(std::calloc(1, sizeof(Touchscreen::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Touchscreen::SavedState));

    if (ok) ok = Touchscreen::RestoreState(*state);
    if (!ok) SetError("the geni i2c serial engine refused the saved state");

    std::free(state);

    return ok;
}

static bool SavePdc(Snapshot::Writer& writer)
{
    Pdc::SavedState* state = static_cast<Pdc::SavedState*>(std::calloc(1, sizeof(Pdc::SavedState)));

    if (!state) return false;

    Pdc::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Pdc::SavedState));

    std::free(state);

    return ok;
}

static bool LoadPdc(Snapshot::Reader& reader)
{
    Pdc::SavedState* state = static_cast<Pdc::SavedState*>(std::calloc(1, sizeof(Pdc::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Pdc::SavedState));

    if (ok) ok = Pdc::RestoreState(*state);
    if (!ok) SetError("the geni i2c serial engine refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveRefgen(Snapshot::Writer& writer)
{
    Refgen::SavedState* state = static_cast<Refgen::SavedState*>(std::calloc(1, sizeof(Refgen::SavedState)));

    if (!state) return false;

    Refgen::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Refgen::SavedState));

    std::free(state);

    return ok;
}

static bool LoadRefgen(Snapshot::Reader& reader)
{
    Refgen::SavedState* state = static_cast<Refgen::SavedState*>(std::calloc(1, sizeof(Refgen::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Refgen::SavedState));

    if (ok) ok = Refgen::RestoreState(*state);
    if (!ok) SetError("the reference generators refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveXpu(Snapshot::Writer& writer)
{
    Xpu::SavedState* state = static_cast<Xpu::SavedState*>(std::calloc(1, sizeof(Xpu::SavedState)));

    if (!state) return false;

    Xpu::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Xpu::SavedState));

    std::free(state);

    return ok;
}

static bool LoadXpu(Snapshot::Reader& reader)
{
    Xpu::SavedState* state = static_cast<Xpu::SavedState*>(std::calloc(1, sizeof(Xpu::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Xpu::SavedState));

    if (ok) ok = Xpu::RestoreState(*state);
    if (!ok) SetError("the access protection units refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveTme(Snapshot::Writer& writer)
{
    Tme::SavedState* state = static_cast<Tme::SavedState*>(std::calloc(1, sizeof(Tme::SavedState)));

    if (!state) return false;

    Tme::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Tme::SavedState));

    std::free(state);

    return ok;
}

static bool LoadTme(Snapshot::Reader& reader)
{
    Tme::SavedState* state = static_cast<Tme::SavedState*>(std::calloc(1, sizeof(Tme::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Tme::SavedState));

    if (ok) ok = Tme::RestoreState(*state);
    if (!ok) SetError("the trust management engine refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveQtimer(Snapshot::Writer& writer)
{
    Qtimer::SavedState state = {};
    Qtimer::SaveState(state);

    return writer.WriteBytes(&state, sizeof(state));
}

static bool LoadQtimer(Snapshot::Reader& reader)
{
    Qtimer::SavedState state = {};

    bool ok = reader.ReadBytes(&state, sizeof(state));

    if (ok) ok = Qtimer::RestoreState(state);
    if (!ok) SetError("the memory mapped timer refused the saved state");

    return ok;
}

static bool SaveShrm(Snapshot::Writer& writer)
{
    Shrm::SavedState* state = static_cast<Shrm::SavedState*>(std::calloc(1, sizeof(Shrm::SavedState)));

    if (!state) return false;

    Shrm::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Shrm::SavedState));

    std::free(state);

    return ok;
}

static bool LoadShrm(Snapshot::Reader& reader)
{
    Shrm::SavedState* state = static_cast<Shrm::SavedState*>(std::calloc(1, sizeof(Shrm::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Shrm::SavedState));

    if (ok) ok = Shrm::RestoreState(*state);
    if (!ok) SetError("the shared memory controller refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveDdrss(Snapshot::Writer& writer)
{
    Ddrss::SavedState* state = static_cast<Ddrss::SavedState*>(std::calloc(1, sizeof(Ddrss::SavedState)));

    if (!state) return false;

    Ddrss::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Ddrss::SavedState));

    std::free(state);

    return ok;
}

static bool LoadDdrss(Snapshot::Reader& reader)
{
    Ddrss::SavedState* state = static_cast<Ddrss::SavedState*>(std::calloc(1, sizeof(Ddrss::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Ddrss::SavedState));

    if (ok) ok = Ddrss::RestoreState(*state);
    if (!ok) SetError("the ddr subsystem refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveBluetooth(Snapshot::Writer& writer)
{
    Qca6490::SavedState* state = static_cast<Qca6490::SavedState*>(std::calloc(1, sizeof(Qca6490::SavedState)));

    if (!state) return false;

    Qca6490::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Qca6490::SavedState));

    std::free(state);

    return ok;
}

static bool LoadBluetooth(Snapshot::Reader& reader)
{
    Qca6490::SavedState* state = static_cast<Qca6490::SavedState*>(std::calloc(1, sizeof(Qca6490::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Qca6490::SavedState));

    if (ok) ok = Qca6490::RestoreState(*state);
    if (!ok) SetError("the bluetooth hs uart or qca6490 controller refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveUsb(Snapshot::Writer& writer)
{
    UsbHost::SavedState* state = static_cast<UsbHost::SavedState*>(std::calloc(1, sizeof(UsbHost::SavedState)));

    if (!state) return false;

    UsbHost::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(UsbHost::SavedState));

    std::free(state);

    return ok;
}

static bool LoadUsb(Snapshot::Reader& reader)
{
    UsbHost::SavedState* state = static_cast<UsbHost::SavedState*>(std::calloc(1, sizeof(UsbHost::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(UsbHost::SavedState));

    if (ok) ok = UsbHost::RestoreState(*state);
    if (!ok) SetError("the dwc3 controller or the virtual usb host refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveWlan(Snapshot::Writer& writer)
{
    std::vector<Types::U8> state;

    Wlan::SaveState(state);

    return writer.WriteU64(state.size()) && writer.WriteBytes(state.data(), state.size());
}

static bool SaveCamera(Snapshot::Writer& writer)
{
    std::vector<Types::U8> state;

    Camera::SaveState(state);

    return writer.WriteU64(state.size()) && writer.WriteBytes(state.data(), state.size());
}

static bool LoadCamera(Snapshot::Reader& reader)
{
    Types::U64 length = 0;

    if (!reader.ReadU64(length)) return false;

    const Types::U8* bytes = reader.Take(length);

    if (!bytes || !Camera::RestoreState(bytes, length))
    {
        SetError("the camera subsystem refused the saved state");
        return false;
    }

    return true;
}

static bool LoadWlan(Snapshot::Reader& reader)
{
    Types::U64 length = 0;

    if (!reader.ReadU64(length)) return false;

    const Types::U8* bytes = reader.Take(length);

    if (!bytes || !Wlan::RestoreState(bytes, length))
    {
        SetError("the wlan chip refused the saved state");
        return false;
    }

    return true;
}

static bool SaveAdbPipe(Snapshot::Writer& writer)
{
    AdbPipe::SavedState* state = static_cast<AdbPipe::SavedState*>(std::calloc(1, sizeof(AdbPipe::SavedState)));

    if (!state) return false;

    AdbPipe::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(AdbPipe::SavedState));

    std::free(state);

    return ok;
}

static bool LoadAdbPipe(Snapshot::Reader& reader)
{
    AdbPipe::SavedState* state = static_cast<AdbPipe::SavedState*>(std::calloc(1, sizeof(AdbPipe::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(AdbPipe::SavedState));

    if (ok) ok = AdbPipe::RestoreState(*state);
    if (!ok) SetError("the adb pipe serial ports refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveKgslSmmu(Snapshot::Writer& writer)
{
    KgslSmmu::SavedState* state = static_cast<KgslSmmu::SavedState*>(std::calloc(1, sizeof(KgslSmmu::SavedState)));

    if (!state) return false;

    KgslSmmu::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(KgslSmmu::SavedState));

    std::free(state);

    return ok;
}

static bool LoadKgslSmmu(Snapshot::Reader& reader)
{
    KgslSmmu::SavedState* state = static_cast<KgslSmmu::SavedState*>(std::calloc(1, sizeof(KgslSmmu::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(KgslSmmu::SavedState));

    if (ok) ok = KgslSmmu::RestoreState(*state);
    if (!ok) SetError("the adreno system mmu refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveGpu(Snapshot::Writer& writer)
{
    Gpu::SavedState* state = static_cast<Gpu::SavedState*>(std::calloc(1, sizeof(Gpu::SavedState)));

    if (!state) return false;

    Gpu::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Gpu::SavedState));

    std::free(state);

    return ok;
}

static bool LoadGpu(Snapshot::Reader& reader)
{
    Gpu::SavedState* state = static_cast<Gpu::SavedState*>(std::calloc(1, sizeof(Gpu::SavedState)));

    if (!state) return false;

    bool ok = reader.ReadBytes(state, sizeof(Gpu::SavedState));

    if (ok) ok = Gpu::RestoreState(*state);
    if (!ok) SetError("the graphics management unit refused the saved state");

    std::free(state);

    return ok;
}

static bool SaveRkp(Snapshot::Writer& writer)
{
    Rkp::SavedState* state = static_cast<Rkp::SavedState*>(std::calloc(1, sizeof(Rkp::SavedState)));

    if (!state) return false;

    Rkp::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Rkp::SavedState));

    std::free(state);

    return ok;
}

static bool LoadRkp(Snapshot::Reader& reader)
{
    Rkp::SavedState* state = static_cast<Rkp::SavedState*>(std::calloc(1, sizeof(Rkp::SavedState)));

    if (!state) return false;

    const bool ok = reader.ReadBytes(state, sizeof(Rkp::SavedState));

    if (ok) Rkp::RestoreState(*state);

    std::free(state);

    return ok;
}

static bool SaveKdp(Snapshot::Writer& writer)
{
    Kdp::SavedState* state = static_cast<Kdp::SavedState*>(std::calloc(1, sizeof(Kdp::SavedState)));

    if (!state) return false;

    Kdp::SaveState(*state);

    const bool ok = writer.WriteBytes(state, sizeof(Kdp::SavedState));

    std::free(state);

    return ok;
}

static bool LoadKdp(Snapshot::Reader& reader)
{
    Kdp::SavedState* state = static_cast<Kdp::SavedState*>(std::calloc(1, sizeof(Kdp::SavedState)));

    if (!state) return false;

    const bool ok = reader.ReadBytes(state, sizeof(Kdp::SavedState));

    if (ok) Kdp::RestoreState(*state);

    std::free(state);

    return ok;
}

static void HashDisk(const char* path, DiskMarker& marker)
{
    marker = {};

    if (!path || path[0] == 0) return;

    marker.pathDigest = Snapshot::HashBytes(HASH_OFFSET_BASIS, path, std::strlen(path));

    const int descriptor = open(path, O_RDONLY | O_CLOEXEC);

    if (descriptor < 0) return;

    struct stat info;

    if (fstat(descriptor, &info) == 0)
    {
        marker.sizeBytes = static_cast<Types::U64>(info.st_size);
        marker.deviceId = static_cast<Types::U64>(info.st_dev);
        marker.inode = static_cast<Types::U64>(info.st_ino);
        marker.modifiedNanos = ModifiedNanos(info);
        marker.attached = 1;
    }

    Types::U64 digest = HASH_OFFSET_BASIS;
    Types::U64 sampled = 0;

    if (marker.sizeBytes >= Types::PAGE_SIZE)
    {
        Types::U8 page[Types::PAGE_SIZE];
        const Types::U64 usable = marker.sizeBytes - Types::PAGE_SIZE;
        const Types::U64 stride = usable < Snapshot::DISK_SAMPLE_COUNT ? 1 : usable / Snapshot::DISK_SAMPLE_COUNT;

        for (Types::U32 sample = 0; sample < Snapshot::DISK_SAMPLE_COUNT; ++sample)
        {
            Types::U64 offset = (static_cast<Types::U64>(sample) * stride) & ~Types::PAGE_MASK;

            if (sample + 1 == Snapshot::DISK_SAMPLE_COUNT) offset = usable & ~Types::PAGE_MASK;

            if (pread(descriptor, page, Types::PAGE_SIZE, static_cast<off_t>(offset)) != static_cast<ssize_t>(Types::PAGE_SIZE))
            {
                break;
            }

            digest = HashWord(digest, offset);
            digest = Snapshot::HashBytes(digest, page, Types::PAGE_SIZE);
            sampled = sampled + 1;
        }
    }

    marker.sampleDigest = digest;
    marker.sampleCount = sampled;

    close(descriptor);
}

static bool NoteClone(const char* path, DiskMarker& marker)
{
    struct stat info;

    if (stat(path, &info) != 0) return false;

    marker.cloneDeviceId = static_cast<Types::U64>(info.st_dev);
    marker.cloneInode = static_cast<Types::U64>(info.st_ino);
    marker.cloneModifiedNanos = ModifiedNanos(info);

    return true;
}

static bool DiskMatches(const DiskMarker& saved, const DiskMarker& live)
{
    if (saved.attached != live.attached) return false;
    if (saved.attached == 0) return true;
    if (saved.sizeBytes != live.sizeBytes) return false;

    if (live.deviceId == saved.deviceId && live.inode == saved.inode)
    {
        return live.modifiedNanos == saved.modifiedNanos;
    }

    if (saved.cloneInode != 0 && live.deviceId == saved.cloneDeviceId && live.inode == saved.cloneInode)
    {
        return live.modifiedNanos == saved.cloneModifiedNanos;
    }

    if (saved.sampleCount != live.sampleCount) return false;

    return saved.sampleDigest == live.sampleDigest;
}

Types::Status Snapshot::Initialise()
{
    Snapshot::Shutdown();

    SetError(nullptr);

    Snapshot::RegisterModule(Snapshot::Module::Memory, MEMORY_FORMAT_VERSION, Snapshot::VARIABLE_SIZE, SaveMemory, LoadMemory);
    Snapshot::RegisterModule(Snapshot::Module::Clock, 1, sizeof(Clock::SavedState), SaveClock, LoadClock);
    Snapshot::RegisterModule(Snapshot::Module::SysReg, 1, Snapshot::VARIABLE_SIZE, SaveSysReg, LoadSysReg);
    Snapshot::RegisterModule(Snapshot::Module::Mmu, 1, Snapshot::VARIABLE_SIZE, SaveMmu, LoadMmu);
    Snapshot::RegisterModule(Snapshot::Module::Exception, 1, sizeof(Exception::SavedState), SaveException, LoadException);
    Snapshot::RegisterModule(Snapshot::Module::Interpreter, 1, sizeof(Interpreter::SavedState), SaveInterpreter, LoadInterpreter);
    Snapshot::RegisterModule(Snapshot::Module::Psci, 1, sizeof(Psci::SavedState), SavePsci, LoadPsci);
    Snapshot::RegisterModule(Snapshot::Module::Rkp, 1, sizeof(Rkp::SavedState), SaveRkp, LoadRkp);
    Snapshot::RegisterModule(Snapshot::Module::Kdp, 1, sizeof(Kdp::SavedState), SaveKdp, LoadKdp);

    if (LiveInterruptFabric())
    {
        Snapshot::RegisterModule(Snapshot::Module::Timer, 1, Snapshot::VARIABLE_SIZE, SaveTimer, LoadTimer);
        Snapshot::RegisterModule(Snapshot::Module::Irq, 1, Snapshot::VARIABLE_SIZE, SaveIrq, LoadIrq);
        Snapshot::RegisterModule(Snapshot::Module::Gic, 1, sizeof(Gic::SavedState), SaveGic, LoadGic);
    }

    if (LiveUart())
    {
        Snapshot::RegisterModule(Snapshot::Module::Uart, 1, sizeof(Uart::SavedState), SaveUart, LoadUart);
    }

    if (LiveClockController())
    {
        Snapshot::RegisterModule(Snapshot::Module::ClockController, 1, Snapshot::VARIABLE_SIZE, SaveClockController,
                                 LoadClockController);
    }

    if (LiveStubRegions())
    {
        Snapshot::RegisterModule(Snapshot::Module::StubRegions, 1, Snapshot::VARIABLE_SIZE, SaveStubRegions, LoadStubRegions);
    }

    if (LiveTlmm())
    {
        Snapshot::RegisterModule(Snapshot::Module::Tlmm, 1, sizeof(Tlmm::SavedState), SaveTlmm, LoadTlmm);
    }

    if (LiveSpmi())
    {
        Snapshot::RegisterModule(Snapshot::Module::Spmi, 2, sizeof(Spmi::SavedState), SaveSpmi, LoadSpmi);
    }

    if (LivePeripherals())
    {
        Snapshot::RegisterModule(Snapshot::Module::Peripherals, 2, sizeof(Peripherals::SavedState), SavePeripherals,
                                 LoadPeripherals);
    }

    if (LiveUfs())
    {
        Snapshot::RegisterModule(Snapshot::Module::Ufs, 4, sizeof(Ufs::SavedState), SaveUfs, LoadUfs);
    }

    if (LiveMdss())
    {
        Snapshot::RegisterModule(Snapshot::Module::Mdss, 5, sizeof(Mdss::SavedState), SaveMdss, LoadMdss);
    }

    if (LiveSmem())
    {
        Snapshot::RegisterModule(Snapshot::Module::Smem, 1, sizeof(Smem::SavedState), SaveSmem, LoadSmem);
    }

    if (LiveGlink())
    {
        Snapshot::RegisterModule(Snapshot::Module::Glink, 4, sizeof(Glink::SavedState), SaveGlink, LoadGlink);
    }

    if (LiveSpss())
    {
        Snapshot::RegisterModule(Snapshot::Module::Spss, 2, sizeof(Spss::SavedState), SaveSpss, LoadSpss);
    }

    Snapshot::RegisterModule(Snapshot::Module::Scm, 4, sizeof(Scm::SavedState), SaveScm, LoadScm);

    if (LiveVideo())
    {
        Snapshot::RegisterModule(Snapshot::Module::Video, 2, sizeof(Video::SavedState), SaveVideo, LoadVideo);
    }

    if (LiveGpr())
    {
        Snapshot::RegisterModule(Snapshot::Module::Gpr, 1, sizeof(Gpr::SavedState), SaveGpr, LoadGpr);
    }

    if (LiveSmmu())
    {
        Snapshot::RegisterModule(Snapshot::Module::Smmu, 1, sizeof(Smmu::SavedState), SaveSmmu, LoadSmmu);
    }

    if (LiveI2c())
    {
        Snapshot::RegisterModule(Snapshot::Module::I2c, 1, sizeof(I2c::SavedState), SaveI2c, LoadI2c);
    }

    if (LiveAdbPipe())
    {
        Snapshot::RegisterModule(Snapshot::Module::AdbPipe, 1, sizeof(AdbPipe::SavedState), SaveAdbPipe, LoadAdbPipe);
    }

    if (LiveKgslSmmu())
    {
        Snapshot::RegisterModule(Snapshot::Module::KgslSmmu, 1, sizeof(KgslSmmu::SavedState), SaveKgslSmmu,
                                 LoadKgslSmmu);
    }

    if (LiveGpu())
    {
        Snapshot::RegisterModule(Snapshot::Module::Gpu, 1, sizeof(Gpu::SavedState), SaveGpu, LoadGpu);
    }

    if (LiveGeniI2c())
    {
        Snapshot::RegisterModule(Snapshot::Module::GeniI2c, 6, sizeof(GeniI2c::SavedState), SaveGeniI2c,
                                 LoadGeniI2c);
    }
    if (LiveTouchscreen())
    {
        Snapshot::RegisterModule(Snapshot::Module::Touchscreen, 1, sizeof(Touchscreen::SavedState), SaveTouchscreen,
                                 LoadTouchscreen);
    }
    if (LivePdc())
    {
        Snapshot::RegisterModule(Snapshot::Module::Pdc, 1, sizeof(Pdc::SavedState), SavePdc,
                                 LoadPdc);
    }
    if (LiveWlan())
    {
        Snapshot::RegisterModule(Snapshot::Module::Wlan, 1, Snapshot::VARIABLE_SIZE, SaveWlan, LoadWlan);
    }
    if (LiveCamera())
    {
        Snapshot::RegisterModule(Snapshot::Module::Camera, 1, Snapshot::VARIABLE_SIZE, SaveCamera, LoadCamera);
    }
    if (LiveRefgen())
    {
        Snapshot::RegisterModule(Snapshot::Module::Refgen, 1, sizeof(Refgen::SavedState), SaveRefgen, LoadRefgen);
    }
    if (LiveXpu())
    {
        Snapshot::RegisterModule(Snapshot::Module::Xpu, 1, sizeof(Xpu::SavedState), SaveXpu, LoadXpu);
    }
    if (LiveTme())
    {
        Snapshot::RegisterModule(Snapshot::Module::Tme, 1, sizeof(Tme::SavedState), SaveTme, LoadTme);
    }
    if (LiveQtimer())
    {
        Snapshot::RegisterModule(Snapshot::Module::Qtimer, 1, sizeof(Qtimer::SavedState), SaveQtimer, LoadQtimer);
    }
    if (LiveShrm())
    {
        Snapshot::RegisterModule(Snapshot::Module::Shrm, 1, sizeof(Shrm::SavedState), SaveShrm, LoadShrm);
    }
    if (LiveDdrss())
    {
        Snapshot::RegisterModule(Snapshot::Module::Ddrss, 2, sizeof(Ddrss::SavedState), SaveDdrss, LoadDdrss);
    }
    if (LiveBluetooth())
    {
        Snapshot::RegisterModule(Snapshot::Module::Bluetooth, 1, sizeof(Qca6490::SavedState), SaveBluetooth, LoadBluetooth);
    }
    if (LiveUsb())
    {
        Snapshot::RegisterModule(Snapshot::Module::Usb, 1, sizeof(UsbHost::SavedState), SaveUsb, LoadUsb);
    }

    gInitialised = true;

    return Types::Status::Ok;
}

void Snapshot::Shutdown()
{
    for (Types::U32 index = 0; index < Snapshot::MODULE_COUNT; ++index)
    {
        gRegistrations[index] = {};
    }

    gMissingCount = 0;
    gRamPagesStored = 0;
    gInitialised = false;
}

bool Snapshot::IsInitialised()
{
    return gInitialised;
}

Types::Status Snapshot::RegisterModule(Snapshot::Module module, Types::U32 version, Types::U64 declaredBytes,
                                       Snapshot::SaveFunction save, Snapshot::LoadFunction load)
{
    if (!IsValidModule(module)) return Types::Status::InvalidArgument;
    if (!save || !load) return Types::Status::InvalidArgument;

    Registration& entry = gRegistrations[static_cast<Types::U32>(module)];

    entry.version = version;
    entry.declaredBytes = declaredBytes;
    entry.save = save;
    entry.load = load;
    entry.present = true;

    return Types::Status::Ok;
}

void Snapshot::UnregisterModule(Snapshot::Module module)
{
    if (!IsValidModule(module)) return;

    gRegistrations[static_cast<Types::U32>(module)] = {};
}

bool Snapshot::ModuleRegistered(Snapshot::Module module)
{
    if (!IsValidModule(module)) return false;

    return gRegistrations[static_cast<Types::U32>(module)].present;
}

bool Snapshot::ModuleIsLive(Snapshot::Module module)
{
    if (!IsValidModule(module)) return false;

    return MODULE_ROWS[static_cast<Types::U32>(module)].live();
}

const char* Snapshot::ModuleName(Snapshot::Module module)
{
    if (!IsValidModule(module)) return "unknown";

    return MODULE_ROWS[static_cast<Types::U32>(module)].name;
}

Types::U32 Snapshot::MissingModuleCount()
{
    return gMissingCount;
}

Snapshot::Module Snapshot::MissingModuleAt(Types::U32 index)
{
    if (index >= gMissingCount) return Snapshot::Module::Count;

    return gMissing[index];
}

static void CollectMissing()
{
    gMissingCount = 0;

    for (Types::U32 index = 0; index < Snapshot::MODULE_COUNT; ++index)
    {
        const Snapshot::Module module = static_cast<Snapshot::Module>(index);

        if (Snapshot::ModuleRegistered(module)) continue;
        if (!Snapshot::ModuleIsLive(module)) continue;

        gMissing[gMissingCount] = module;
        gMissingCount = gMissingCount + 1;
    }
}

static void ReportMissing(const char* verb)
{
    for (Types::U32 index = 0; index < gMissingCount; ++index)
    {
        LOG_ERROR(Log::Category::Machine, "snapshot: %s without %s state, every experiment run on this image inherits that gap",
                  verb, Snapshot::ModuleName(gMissing[index]));
    }
}

Types::Status Snapshot::Save(const Snapshot::SaveOptions& options)
{
    SetError(nullptr);

    if (!options.path || options.path[0] == 0) return Types::Status::InvalidArgument;

    const Types::U64 started = MonotonicNanos();

    CollectMissing();

    if (gMissingCount != 0 && !options.allowIncomplete)
    {
        SetErrorModule("no save handler is registered for a live module", gMissing[0]);
        ReportMissing("refusing to save");

        return Types::Status::Unsupported;
    }

    const int descriptor = open(options.path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

    if (descriptor < 0)
    {
        SetError("the snapshot file could not be created");
        return Types::Status::NotFound;
    }

    Types::U8* buffer = static_cast<Types::U8*>(std::malloc(Snapshot::STREAM_BUFFER_BYTES));

    if (!buffer)
    {
        close(descriptor);
        return Types::Status::OutOfMemory;
    }

    Types::U8 header[HEADER_BYTES] = {};

    if (!WriteAllFd(descriptor, header, HEADER_BYTES))
    {
        std::free(buffer);
        close(descriptor);
        SetError("the snapshot header could not be written");

        return Types::Status::Fault;
    }

    Snapshot::Writer writer = {};

    writer.descriptor = descriptor;
    writer.buffer = buffer;
    writer.used = 0;
    writer.position = HEADER_BYTES;
    writer.digest = HASH_OFFSET_BASIS;
    writer.failed = false;

    DirectoryEntry directory[Snapshot::MODULE_COUNT + 1];
    Types::U32 directoryCount = 0;
    bool ok = true;

    for (Types::U32 index = 0; index < Snapshot::MODULE_COUNT && ok; ++index)
    {
        const Snapshot::Module module = static_cast<Snapshot::Module>(index);

        if (!Snapshot::ModuleRegistered(module)) continue;
        if (!Snapshot::ModuleIsLive(module)) continue;

        const Registration& entry = gRegistrations[index];
        const Types::U64 payloadStart = writer.position;
        const Types::U64 digestBefore = writer.digest;

        if (!entry.save(writer))
        {
            if (gLastError[0] == 0) SetErrorModule("a module refused to save its state", module);
            ok = false;
            break;
        }

        const Types::U64 payloadBytes = writer.position - payloadStart;

        if (entry.declaredBytes != Snapshot::VARIABLE_SIZE && payloadBytes != entry.declaredBytes)
        {
            SetErrorModule("a module wrote a different number of bytes than it declared", module);
            ok = false;
            break;
        }

        directory[directoryCount].moduleId = index;
        directory[directoryCount].version = entry.version;
        directory[directoryCount].offset = payloadStart;
        directory[directoryCount].payloadBytes = payloadBytes;
        directory[directoryCount].declaredBytes = entry.declaredBytes;
        directory[directoryCount].digest = writer.digest ^ digestBefore;
        directoryCount = directoryCount + 1;
    }

    DiskMarker marker = {};

    if (ok)
    {
        const char* diskPath = options.diskPath;

        if (!diskPath || diskPath[0] == 0) diskPath = Devices::DiskAttached() ? Devices::DiskPath() : nullptr;

        HashDisk(diskPath, marker);

        if (options.bindDisk && marker.attached != 0)
        {
            char clonePath[PATH_CAPACITY];
            const int cloneLen = std::snprintf(clonePath, PATH_CAPACITY, "%s.disk", options.path);

            if (cloneLen > 0 && static_cast<Types::U64>(cloneLen) < PATH_CAPACITY &&
                Types::IsOk(Snapshot::CloneFile(diskPath, clonePath)))
            {
                NoteClone(clonePath, marker);
            }
            else
            {
                LOG_WARN(Log::Category::Machine, "snapshot: the backing disk could not be cloned to %s", clonePath);
            }
        }

        if (!writer.WriteBytes(&marker, sizeof(marker))) ok = false;
    }

    const Types::U64 markerOffset = writer.position - sizeof(marker);
    const Types::U64 directoryOffset = writer.position;

    for (Types::U32 index = 0; index < directoryCount && ok; ++index)
    {
        Types::U8 encoded[DIRECTORY_ENTRY_BYTES];

        StoreLittle32(encoded + 0, directory[index].moduleId);
        StoreLittle32(encoded + 4, directory[index].version);
        StoreLittle64(encoded + 8, directory[index].offset);
        StoreLittle64(encoded + 16, directory[index].payloadBytes);
        StoreLittle64(encoded + 24, directory[index].declaredBytes);
        StoreLittle64(encoded + 32, directory[index].digest);

        if (!writer.WriteBytes(encoded, DIRECTORY_ENTRY_BYTES)) ok = false;
    }

    if (ok && !WriteAllFd(descriptor, buffer, writer.used)) ok = false;

    writer.used = 0;

    if (ok)
    {
        Types::U32 flags = 0;

        if (gMissingCount != 0) flags |= Snapshot::FLAG_INCOMPLETE;
        if (marker.attached != 0) flags |= Snapshot::FLAG_DISK_BOUND;

        StoreLittle64(header + 0, Snapshot::FILE_MAGIC);
        StoreLittle32(header + 8, Snapshot::FORMAT_VERSION);
        StoreLittle32(header + 12, flags);
        StoreLittle64(header + 16, directoryOffset);
        StoreLittle64(header + 24, directoryCount);
        StoreLittle64(header + 32, Clock::GuestNanos());
        StoreLittle64(header + 40, *Clock::RetiredCounterStorage());
        StoreLittle64(header + 48, writer.digest);
        StoreLittle64(header + 56, writer.position);
        StoreLittle64(header + 64, gRamPagesStored);
        StoreLittle64(header + 72, markerOffset);
        StoreLittle64(header + 80, gMissingCount);

        if (!PwriteAllFd(descriptor, header, HEADER_BYTES, 0))
        {
            SetError("the snapshot header could not be finalised");
            ok = false;
        }

        gLastInfo.formatVersion = Snapshot::FORMAT_VERSION;
        gLastInfo.flags = flags;
        gLastInfo.fileBytes = writer.position;
        gLastInfo.guestNanos = Clock::GuestNanos();
        gLastInfo.instructionsRetired = *Clock::RetiredCounterStorage();
        gLastInfo.ramPagesStored = gRamPagesStored;
        gLastInfo.moduleCount = directoryCount;
        gLastInfo.missingCount = gMissingCount;
    }

    std::free(buffer);
    close(descriptor);

    if (!ok)
    {
        unlink(options.path);
        return Types::Status::Fault;
    }

    gLastSaveNanos = MonotonicNanos() - started;

    if (gMissingCount != 0) ReportMissing("saved");

    return Types::Status::Ok;
}

Types::Status Snapshot::Load(const Snapshot::LoadOptions& options)
{
    SetError(nullptr);

    if (!options.path || options.path[0] == 0) return Types::Status::InvalidArgument;

    const Types::U64 started = MonotonicNanos();
    const int descriptor = open(options.path, O_RDONLY | O_CLOEXEC);

    if (descriptor < 0)
    {
        SetError("the snapshot file could not be opened");
        return Types::Status::NotFound;
    }

    struct stat info;

    if (fstat(descriptor, &info) != 0 || info.st_size < 0 || static_cast<Types::U64>(info.st_size) < HEADER_BYTES)
    {
        close(descriptor);
        SetError("the snapshot file is too short to hold a header");

        return Types::Status::InvalidArgument;
    }

    const Types::U64 fileBytes = static_cast<Types::U64>(info.st_size);
    void* mapping = mmap(nullptr, static_cast<size_t>(fileBytes), PROT_READ, MAP_PRIVATE, descriptor, 0);

    close(descriptor);

    if (mapping == MAP_FAILED)
    {
        SetError("the snapshot file could not be mapped");

        return Types::Status::Fault;
    }

    Types::U8* image = static_cast<Types::U8*>(mapping);

    if (LoadLittle64(image + 0) != Snapshot::FILE_MAGIC)
    {
        munmap(image, static_cast<size_t>(fileBytes));
        SetError("this file is not a dm2q snapshot");

        return Types::Status::InvalidArgument;
    }

    if (LoadLittle32(image + 8) != Snapshot::FORMAT_VERSION)
    {
        munmap(image, static_cast<size_t>(fileBytes));
        SetError("the snapshot format version does not match this build");

        return Types::Status::Unsupported;
    }

    const Types::U32 flags = LoadLittle32(image + 12);
    const Types::U64 directoryOffset = LoadLittle64(image + 16);
    const Types::U64 directoryCount = LoadLittle64(image + 24);
    const Types::U64 storedDigest = LoadLittle64(image + 48);
    const Types::U64 storedBytes = LoadLittle64(image + 56);
    const Types::U64 markerOffset = LoadLittle64(image + 72);

    if (storedBytes != fileBytes)
    {
        munmap(image, static_cast<size_t>(fileBytes));
        SetError("the snapshot is truncated");

        return Types::Status::InvalidArgument;
    }

    if (directoryOffset < HEADER_BYTES || directoryOffset > fileBytes || directoryCount > Snapshot::MODULE_COUNT + 1 ||
        directoryCount * DIRECTORY_ENTRY_BYTES > fileBytes - directoryOffset)
    {
        munmap(image, static_cast<size_t>(fileBytes));
        SetError("the snapshot directory is out of range");

        return Types::Status::InvalidArgument;
    }

    if ((flags & Snapshot::FLAG_INCOMPLETE) != 0 && !options.allowIncomplete)
    {
        munmap(image, static_cast<size_t>(fileBytes));
        SetError("this snapshot was saved without every live module, restoring it would produce a machine that runs and is "
                 "subtly wrong");

        return Types::Status::Unsupported;
    }

    if (markerOffset < HEADER_BYTES || markerOffset > fileBytes || sizeof(DiskMarker) > fileBytes - markerOffset)
    {
        munmap(image, static_cast<size_t>(fileBytes));
        SetError("the snapshot disk marker is out of range");

        return Types::Status::InvalidArgument;
    }

    {
        DiskMarker saved = {};
        DiskMarker live = {};

        std::memcpy(&saved, image + markerOffset, sizeof(saved));

        const char* diskPath = options.diskPath;

        if (!diskPath || diskPath[0] == 0) diskPath = Devices::DiskAttached() ? Devices::DiskPath() : nullptr;

        HashDisk(diskPath, live);

        if (!DiskMatches(saved, live) && !options.ignoreDisk)
        {
            munmap(image, static_cast<size_t>(fileBytes));
            SetError("the backing disk has diverged from the one this snapshot was taken with");

            return Types::Status::Unsupported;
        }
    }

    const Types::U64 digest = Snapshot::HashBytes(HASH_OFFSET_BASIS, image + HEADER_BYTES, fileBytes - HEADER_BYTES);

    if (digest != storedDigest)
    {
        munmap(image, static_cast<size_t>(fileBytes));
        SetError("the snapshot body does not match its recorded digest");

        return Types::Status::Fault;
    }

    Mmu::InvalidateAll();

    bool ok = true;
    Types::U32 restored = 0;
    bool seenModules[Snapshot::MODULE_COUNT] = {};

    for (Types::U64 index = 0; index < directoryCount && ok; ++index)
    {
        const Types::U8* row = image + directoryOffset + index * DIRECTORY_ENTRY_BYTES;
        const Types::U32 moduleId = LoadLittle32(row + 0);
        const Types::U32 version = LoadLittle32(row + 4);
        const Types::U64 offset = LoadLittle64(row + 8);
        const Types::U64 payloadBytes = LoadLittle64(row + 16);
        const Types::U64 declaredBytes = LoadLittle64(row + 24);

        if (moduleId >= Snapshot::MODULE_COUNT)
        {
            SetError("the snapshot names a module this build does not know");
            ok = false;
            break;
        }

        const Snapshot::Module module = static_cast<Snapshot::Module>(moduleId);

        if (seenModules[moduleId])
        {
            SetErrorModule("the snapshot lists a module more than once", module);
            ok = false;
            break;
        }

        seenModules[moduleId] = true;

        if (!Snapshot::ModuleRegistered(module))
        {
            SetErrorModule("the snapshot holds state for a module with no load handler", module);
            ok = false;
            break;
        }

        const Registration& entry = gRegistrations[moduleId];

        if (entry.version != version)
        {
            SetErrorModule("the snapshot holds a different state version for a module", module);
            ok = false;
            break;
        }

        if (entry.declaredBytes != declaredBytes)
        {
            SetErrorModule("the snapshot holds a different state size for a module", module);
            ok = false;
            break;
        }

        if (offset < HEADER_BYTES || offset > fileBytes || payloadBytes > fileBytes - offset)
        {
            SetErrorModule("a module chunk runs past the end of the snapshot", module);
            ok = false;
            break;
        }

        Snapshot::Reader reader = {};

        reader.base = image;
        reader.position = offset;
        reader.limit = offset + payloadBytes;
        reader.failed = false;

        if (!entry.load(reader) || reader.Failed())
        {
            if (gLastError[0] == 0) SetErrorModule("a module refused the saved state", module);
            ok = false;
            break;
        }

        if (reader.position != offset + payloadBytes)
        {
            SetErrorModule("a module consumed a different number of bytes than the snapshot holds", module);
            ok = false;
            break;
        }

        restored = restored + 1;
    }

    if (ok)
    {
        for (Types::U32 index = 0; index < Snapshot::MODULE_COUNT && ok; ++index)
        {
            const Snapshot::Module module = static_cast<Snapshot::Module>(index);

            if (!Snapshot::ModuleRegistered(module)) continue;
            if (!Snapshot::ModuleIsLive(module)) continue;

            bool seen = false;

            for (Types::U64 row = 0; row < directoryCount && !seen; ++row)
            {
                seen = LoadLittle32(image + directoryOffset + row * DIRECTORY_ENTRY_BYTES) == index;
            }

            if (seen) continue;

            SetErrorModule("a live module has no state in this snapshot, its current state would survive the restore", module);
            ok = false;
        }
    }

    gLastInfo.formatVersion = Snapshot::FORMAT_VERSION;
    gLastInfo.flags = flags;
    gLastInfo.fileBytes = fileBytes;
    gLastInfo.guestNanos = LoadLittle64(image + 32);
    gLastInfo.instructionsRetired = LoadLittle64(image + 40);
    gLastInfo.ramPagesStored = LoadLittle64(image + 64);
    gLastInfo.moduleCount = restored;
    gLastInfo.missingCount = static_cast<Types::U32>(LoadLittle64(image + 80));

    munmap(image, static_cast<size_t>(fileBytes));

    if (!ok) return Types::Status::Fault;

    gLastLoadNanos = MonotonicNanos() - started;

    return Types::Status::Ok;
}

Types::Status Snapshot::Describe(const char* path, Snapshot::Info& info)
{
    info = {};

    if (!path || path[0] == 0) return Types::Status::InvalidArgument;

    const int descriptor = open(path, O_RDONLY | O_CLOEXEC);

    if (descriptor < 0) return Types::Status::NotFound;

    Types::U8 header[HEADER_BYTES] = {};
    const bool readOk = PreadAllFd(descriptor, header, HEADER_BYTES, 0);

    close(descriptor);

    if (!readOk) return Types::Status::InvalidArgument;
    if (LoadLittle64(header + 0) != Snapshot::FILE_MAGIC) return Types::Status::InvalidArgument;

    info.formatVersion = LoadLittle32(header + 8);
    info.flags = LoadLittle32(header + 12);
    info.moduleCount = static_cast<Types::U32>(LoadLittle64(header + 24));
    info.guestNanos = LoadLittle64(header + 32);
    info.instructionsRetired = LoadLittle64(header + 40);
    info.fileBytes = LoadLittle64(header + 56);
    info.ramPagesStored = LoadLittle64(header + 64);
    info.missingCount = static_cast<Types::U32>(LoadLittle64(header + 80));

    return Types::Status::Ok;
}

const Snapshot::Info& Snapshot::LastInfo()
{
    return gLastInfo;
}

Types::U64 Snapshot::LastSaveNanos()
{
    return gLastSaveNanos;
}

Types::U64 Snapshot::LastLoadNanos()
{
    return gLastLoadNanos;
}

Types::U64 Snapshot::LastFileBytes()
{
    return gLastInfo.fileBytes;
}

const char* Snapshot::LastError()
{
    return gLastError;
}

Types::Status Snapshot::CloneFile(const char* sourcePath, const char* destinationPath)
{
    if (!sourcePath || !sourcePath[0] || !destinationPath || !destinationPath[0]) return Types::Status::InvalidArgument;
    if (std::strcmp(sourcePath, destinationPath) == 0) return Types::Status::InvalidArgument;

    struct stat sourceInfo = {};
    if (stat(sourcePath, &sourceInfo) != 0) return Types::Status::NotFound;

    struct stat destinationInfo = {};
    if (stat(destinationPath, &destinationInfo) == 0 && sourceInfo.st_dev == destinationInfo.st_dev &&
        sourceInfo.st_ino == destinationInfo.st_ino)
    {
        return Types::Status::InvalidArgument;
    }

    unlink(destinationPath);

#ifdef __APPLE__
    if (clonefile(sourcePath, destinationPath, 0) == 0) return Types::Status::Ok;
#else
    const int source = open(sourcePath, O_RDONLY);
    if (source < 0) return Types::Status::NotFound;
    const int destination = open(destinationPath, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (destination < 0) { close(source); return Types::Status::Fault; }
    const int result = ioctl(destination, FICLONE, source);
    close(source);
    close(destination);
    if (result == 0) return Types::Status::Ok;
    unlink(destinationPath);
#endif

    LOG_ERROR(Log::Category::Machine, "snapshot: %s could not be cloned to %s; a filesystem supporting copy-on-write cloning is required",
              sourcePath, destinationPath);

    return Types::Status::Unsupported;
}
