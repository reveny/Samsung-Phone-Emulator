#include "Machine.hpp"
#include "Memory.hpp"
#include "Touchscreen.hpp"
#include "HostDisplay.hpp"
#include "Hvf.hpp"
#include <csignal>

#include "Clock.hpp"
#include "ConsoleInput.hpp"
#include "ControlInput.hpp"
#include "Devices.hpp"
#include "DisplayOut.hpp"
#include "EfsOverlay.hpp"
#include "FactoryKeys.hpp"
#include "NetStack.hpp"
#include "RamDump.hpp"
#include "Scm.hpp"
#include "Snapshot.hpp"
#include "Spmi.hpp"
#include "Types.hpp"
#include "Uart.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static const char* gProvisionPath = nullptr;

struct SnapshotSettings
{
    const char* loadPath;
    const char* infoPath;
    bool allowIncomplete;
    bool ignoreDisk;
};

struct DisplaySettings
{
    const char* directory;
    Types::U64 intervalNanos;
};

static SnapshotSettings gSnapshot = {};
static DisplaySettings gDisplay = {};
static Types::U64 gRunNanos = 0;
static Types::U64 gRunStart = 0;
static volatile std::sig_atomic_t gInterrupted = 0;
static const char* gConsoleInputPath = nullptr;
static const char* gControlInputPath = nullptr;
static const char* gControlSocketPath = nullptr;
static void InterruptRun(int) { gInterrupted = 1; }

static void RequestWindowSnapshot(int) { HostDisplay::RequestSnapshot(); }

static constexpr Types::U64 POWER_TAP_NANOS = 150000000ull;
static volatile std::sig_atomic_t gPowerTapRequested = 0;
static Types::U64 gPowerTapStart = 0;

static void RequestPowerTap(int) { gPowerTapRequested = 1; }

static void ServicePowerTap()
{
    if (gPowerTapStart == 0 && gPowerTapRequested)
    {
        gPowerTapRequested = 0;
        Spmi::SetPowerKey(true);
        gPowerTapStart = Clock::HostNanos();
        return;
    }
    if (gPowerTapStart == 0 || Clock::HostNanos() - gPowerTapStart < POWER_TAP_NANOS) return;
    Spmi::SetPowerKey(false);
    gPowerTapStart = 0;
}

static bool MainSliceHook(void* context, Types::U32 coreIndex)
{
    if (gInterrupted || (gRunNanos && Clock::HostNanos() - gRunStart >= gRunNanos)) return false;
    Touchscreen::Poll();
    ServicePowerTap();
    if (!HostDisplay::Capture()) return false;
    DisplayOut::Poll();

    return true;
}

static const char* USAGE =
    "usage: dm2q-emu [options]\n"
    "  --backend NAME     auto, hvf (macOS), kvm (Linux), or interpreter\n"
    "  --display MODE     window (macOS default) or headless\n"
    "  --run-seconds N    stop after N wall-clock seconds, 0 means unlimited\n"
    "  --arm32            interpret ARM32 userspace (native backend with Samsung RKP)\n"
    "  --samsung-rkp      enable the experimental Samsung RKP firmware model on the native backend\n"
    "  --boot-tz          cold-boot the real TrustZone image directly on the interpreter, bypassing XBL (implies --boot-chain);\n"
    "  --boot-chain       boot the real firmware from --disk, starting after the boot rom, instead of loading a kernel;\n"
    "                     uses the SM8550 DDR map at 0x80000000 and the interpreter backend\n"
    "  --break-pc ADDR    DIAGNOSTIC: stop a software-backend core when it reaches ADDR; add --dump for its registers\n"
    "  --break-dump xN    DIAGNOSTIC: at the --break-pc stop, print memory at the address held in register xN, or at a literal ADDR\n"
    "  --break-dump-bytes N  DIAGNOSTIC: how many bytes --break-dump prints (default 128)\n"
    "  --watch ADDR       DIAGNOSTIC: log every software-backend store that touches the word at ADDR\n"
    "  --trace-from ADDR  DIAGNOSTIC: start logging every instruction when a software-backend core first reaches ADDR\n"
    "  --break-hit N      DIAGNOSTIC: stop on the Nth arrival at --break-pc instead of the first\n"
    "  --break-reg xN=V   DIAGNOSTIC: only count --break-pc arrivals where register xN holds V\n"
    "  --kernel PATH      arm64 Image to boot\n"
    "  --dtb PATH         flattened devicetree blob\n"
    "  --initrd PATH      initramfs image loaded into guest RAM and announced in /chosen\n"
    "  --disk PATH        raw image backing the ufs device\n"
    "  --disk-read-only   open the ufs backing image without write access\n"
    "  --adb              bring the adb debug transport up: two geni serial engines are added to the\n"
    "                     devicetree, a generated initramfs segment carries the debug properties, and\n"
    "                     adb reaches the guest at 127.0.0.1:5663. The guest relay itself comes from\n"
    "                     tools/adb-relay-inject.py, run once against your own disk clone. A debug\n"
    "                     instrument, off by default; see docs/Observability.md\n"
    "  --allow-host-loopback\n"
    "                     allow guest traffic to reach host loopback (127.0.0.1 via 10.0.2.2/10.0.2.3\n"
    "                     or direct 127.0.0.0/8 and 0.0.0.0/8). Off by default to isolate host services;\n"
    "                     UDP DNS to 10.0.2.3:53 stays enabled. Also controlled by DM2Q_NET_ALLOW_HOST_LOOPBACK=1\n"
    "  --append TEXT      kernel command line written to /chosen/bootargs in the dtb\n"
    "  --lock-state S     bootloader lock state the emulated ABL reports, locked (default) or unlocked. The ABL\n"
    "                     owns verifiedbootstate, vbmeta.* and veritymode and replaces any copies in --append;\n"
    "                     it measures the vbmeta chain on --disk for the vbmeta digest and the KeyMint root of trust\n"
    "  --ram SIZE         guest ram size, suffix K/M/G accepted\n"
    "  --ram-base ADDR    guest ram base address\n"
    "  --dtb-addr ADDR    guest physical address for the devicetree\n"
    "  --cores N          number of guest cores, default 1. HVF runs each core on a host thread;\n"
    "                     the software backends time-slice cores on one host thread\n"
    "  --max N            instruction budget, 0 means unlimited\n"
    "  --exception-limit N  stop after N exceptions, 0 disables the fault loop guard\n"
    "  --log LEVEL        error, warn, info, debug or trace\n"
    "  --trace            log every instruction as it executes\n"
    "  --dump             dump core state and the trace ring on an unexpected stop\n"
    "  --ram-dump PATH    write raw main RAM after the run stops; refuses existing files\n"
    "  --survey-cpu-gaps  DIAGNOSTIC, off by default, and it makes the guest execute wrongly. An instruction the\n"
    "                     interpreter refuses no longer stops the machine: the guest is given an undefined\n"
    "                     instruction exception instead, so that one guest process dies on SIGILL and the boot\n"
    "                     carries on. Every refused and every undecodable encoding is counted and printed as a\n"
    "                     table at the end of the run, so one run enumerates the remaining cpu gaps. Never use\n"
    "                     this mode to judge whether the guest works; see docs/Contracts.md\n"
    "  --snapshot-load PATH        restore a snapshot before the run starts\n"
    "  --snapshot-info PATH        print a snapshot header and exit\n"
    "  --snapshot-ignore-disk      restore even though the backing image has diverged\n"
    "  --snapshot-allow-incomplete restore although a live module has no handler\n"
    "  --provision-attestation DIR write the factory attestation keys for efs/DAK into DIR and exit\n"
    "  --keybox PATH               attestation keybox XML (<AndroidAttestation> with ecdsa and rsa <Key> entries, PEM\n"
    "                              private keys and certificate chains). The disk's efs partition is served from the\n"
    "                              copy-on-write sidecar DISK.efs-overlay, never from the image file, and its /DAK\n"
    "                              is provisioned from this keybox whenever the keybox changes. Without it the\n"
    "                              public AOSP soft attestation keys are used (tools/macos/aosp-keybox.xml); their\n"
    "                              certificates chain to the AOSP test root, not to Google's attestation root\n"
    "  --display-out DIR           write the frame the display controller scans out to DIR as numbered PNG files,\n"
    "                              composed from the SSPP pipes and layer mixers the guest latched at its last\n"
    "                              commit, plus DIR/frames.tsv describing every capture. No host window is opened\n"
    "  --display-out-interval MS   capture at most once per MS milliseconds of guest time, default 1000. The last\n"
    "                              commit before the run ends is always captured\n"
    "  --window-snapshot PATH      with --display window, write what the window shows to PATH as a PNG each time\n"
    "                              the process receives SIGUSR1\n"
    "  --console-input FIFO        feed bytes written to the named pipe FIFO into the console uart receive fifo.\n"
    "                              With --adb the ROM's own debug console shell runs there; its output is the console log\n"
    "  --control FIFO              read input commands from the named pipe FIFO, one per line, in panel pixels:\n"
    "                              tap X Y, hold X Y MS, swipe X1 Y1 X2 Y2 [MS], down X Y, up X Y, power [MS], sleep MS,\n"
    "                              snapshot PATH (HVF: pause, write PATH, clone the disk to PATH.disk, resume),\n"
    "                              volup [MS], voldown [MS], ram-dump PATH, screenshot PATH, ping\n"
    "  --control-socket PATH       accept the --control commands on a unix socket at PATH, answering each line with\n"
    "                              ok or error: REASON; tools/dm2q-ctl.py drives it\n"
    "  power key                   the P key in the window is the phone's side power key (hold it for a long press);\n"
    "                              SIGUSR2 taps it once\n"
    "  --help             print this text\n";

static Types::U64 ParseNumber(const char* text, bool& valid)
{
    valid = false;

    if (!text || text[0] == 0) return 0;

    const char* scan = text;
    while (*scan == ' ' || *scan == '\t') ++scan;
    if (*scan == '-' || *scan == 0) return 0;

    char* end = nullptr;
    errno = 0;
    const unsigned long long value = std::strtoull(text, &end, 0);

    if (end == text || errno == ERANGE) return 0;

    Types::U64 scale = 1;

    if (*end == 'k' || *end == 'K')
    {
        if (end[1] != 0) return 0;
        scale = 1024ULL;
    }
    else if (*end == 'm' || *end == 'M')
    {
        if (end[1] != 0) return 0;
        scale = 1024ULL * 1024ULL;
    }
    else if (*end == 'g' || *end == 'G')
    {
        if (end[1] != 0) return 0;
        scale = 1024ULL * 1024ULL * 1024ULL;
    }
    else if (*end != 0)
    {
        return 0;
    }

    if (static_cast<Types::U64>(value) > ~Types::U64(0) / scale) return 0;

    valid = true;

    return static_cast<Types::U64>(value) * scale;
}

static bool ParseLevel(const char* text, Log::Level& level)
{
    if (!text) return false;

    static const char* NAMES[] = { "error", "warn", "info", "debug", "trace" };
    static const Log::Level LEVELS[] = { Log::Level::Error, Log::Level::Warn, Log::Level::Info, Log::Level::Debug, Log::Level::Trace };

    for (Types::U32 index = 0; index < 5; ++index)
    {
        if (std::strcmp(text, NAMES[index]) != 0) continue;

        level = LEVELS[index];

        return true;
    }

    std::fprintf(stderr, "dm2q-emu: unknown log level %s\n", text);

    return false;
}

static bool NeedsValue(const char* name, int index, int count)
{
    if (index + 1 < count) return true;

    std::fprintf(stderr, "dm2q-emu: %s needs a value\n", name);

    return false;
}

static bool WriteRamDump(const char* path, const Machine::Config& config)
{
    const bool ok = RamDump::Write(path, config.ramBase, config.ramSize);
    if (ok) std::printf("ram-dump  %s base=0x%llx bytes=0x%llx\n", path,
                        static_cast<unsigned long long>(config.ramBase), static_cast<unsigned long long>(config.ramSize));
    return ok;
}

int main(int argc, char** argv)
{
    Machine::Config config = Machine::DefaultConfig();
    bool autoBackend = true;
    bool window = HostDisplay::Available();
    bool allowHostLoopback = false;
    Types::U64 budget = 0;
    bool valid = false;
    const char* ramDumpPath = nullptr;

    gSnapshot = {};
    gDisplay = {};
    gDisplay.intervalNanos = DisplayOut::DEFAULT_INTERVAL_NANOS;

    for (int index = 1; index < argc; ++index)
    {
        const char* argument = argv[index];

        if (std::strcmp(argument, "--ram-dump") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            ramDumpPath = argv[++index];
            continue;
        }
        if (std::strcmp(argument, "--backend") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            const char* backend = argv[++index];
            autoBackend = std::strcmp(backend, "auto") == 0;
            config.useHvf = std::strcmp(backend, Hvf::BackendName()) == 0;
            if (!autoBackend && !config.useHvf && std::strcmp(backend, "interpreter") != 0) return 2;
            continue;
        }
        if (std::strcmp(argument, "--display") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            const char* display = argv[++index];
            if (std::strcmp(display, "window") == 0) window = true;
            else if (std::strcmp(display, "headless") == 0) window = false;
            else return 2;
            continue;
        }
        if (std::strcmp(argument, "--arm32") == 0)
        {
            config.interpretArm32 = true;
            continue;
        }
        if (std::strcmp(argument, "--samsung-rkp") == 0)
        {
            config.samsungRkp = true;
            continue;
        }
        if (std::strcmp(argument, "--boot-chain") == 0)
        {
            config.bootChain = true;
            continue;
        }
        if (std::strcmp(argument, "--boot-tz") == 0)
        {
            config.bootChain = true;
            config.bootTz = true;
            continue;
        }
        if (std::strcmp(argument, "--break-pc") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.breakPc = ParseNumber(argv[++index], valid);
            if (!valid) return 2;
            continue;
        }
        if (std::strcmp(argument, "--break-dump") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            const char* name = argv[++index];
            if (name[0] == 'x')
            {
                const Types::U64 reg = ParseNumber(name + 1, valid);
                if (!valid || reg > 30) return 2;
                config.breakDumpRegister = static_cast<Types::I32>(reg);
            }
            else
            {
                config.breakDumpAddress = ParseNumber(name, valid);
                if (!valid) return 2;
            }
            continue;
        }
        if (std::strcmp(argument, "--break-dump-bytes") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.breakDumpBytes = ParseNumber(argv[++index], valid);
            if (!valid) return 2;
            continue;
        }
        if (std::strcmp(argument, "--watch") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.watchAddress = ParseNumber(argv[++index], valid);
            if (!valid) return 2;
            continue;
        }
        if (std::strcmp(argument, "--trace-from") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.traceFromPc = ParseNumber(argv[++index], valid);
            if (!valid) return 2;
            continue;
        }
        if (std::strcmp(argument, "--break-hit") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.breakHit = ParseNumber(argv[++index], valid);
            if (!valid || config.breakHit == 0) return 2;
            continue;
        }
        if (std::strcmp(argument, "--break-reg") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            const char* name = argv[++index];
            const char* equals = std::strchr(name, '=');
            if (name[0] != 'x' || equals == nullptr || equals == name + 1) return 2;
            Types::U32 reg = 0;
            for (const char* p = name + 1; p < equals; ++p)
            {
                if (*p < '0' || *p > '9') return 2;
                reg = reg * 10u + static_cast<Types::U32>(*p - '0');
                if (reg > 30u) return 2;
            }
            config.breakRegister = static_cast<Types::I32>(reg);
            config.breakRegisterValue = ParseNumber(equals + 1, valid);
            if (!valid) return 2;
            continue;
        }
        if (std::strcmp(argument, "--run-seconds") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            const Types::U64 seconds = ParseNumber(argv[++index], valid);
            if (!valid || seconds > ~Types::U64(0) / 1000000000ULL) return 2;
            gRunNanos = seconds * 1000000000ULL;
            continue;
        }
        if (std::strcmp(argument, "--help") == 0)
        {
            std::fputs(USAGE, stdout);
            return 0;
        }

        if (std::strcmp(argument, "--trace") == 0)
        {
            config.traceInstructions = true;
            config.traceRing = true;
            continue;
        }

        if (std::strcmp(argument, "--dump") == 0)
        {
            config.dumpOnStop = true;
            config.traceRing = true;
            continue;
        }

        if (std::strcmp(argument, "--survey-cpu-gaps") == 0)
        {
            config.surveyCpuGaps = true;
            continue;
        }

        if (std::strcmp(argument, "--kernel") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.kernelPath = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--dtb") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.dtbPath = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--initrd") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.initrdPath = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--disk") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.diskPath = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--disk-read-only") == 0)
        {
            config.diskReadOnly = true;
            continue;
        }

        if (std::strcmp(argument, "--adb") == 0)
        {
            config.adbTransport = true;
            continue;
        }

        if (std::strcmp(argument, "--allow-host-loopback") == 0)
        {
            allowHostLoopback = true;
            continue;
        }

        if (std::strcmp(argument, "--lock-state") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;

            const char* value = argv[++index];

            if (std::strcmp(value, "locked") == 0)
            {
                config.bootloaderUnlocked = false;
            }
            else if (std::strcmp(value, "unlocked") == 0)
            {
                config.bootloaderUnlocked = true;
            }
            else
            {
                std::fprintf(stderr, "--lock-state takes locked or unlocked, not %s\n", value);
                return 2;
            }

            continue;
        }

        if (std::strcmp(argument, "--append") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.commandLine = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--ram") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.ramSize = ParseNumber(argv[++index], valid);
            if (!valid) return 2;
            continue;
        }

        if (std::strcmp(argument, "--ram-base") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.ramBase = ParseNumber(argv[++index], valid);
            if (!valid) return 2;
            continue;
        }

        if (std::strcmp(argument, "--dtb-addr") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            config.dtbAddress = ParseNumber(argv[++index], valid);
            if (!valid) return 2;
            continue;
        }

        if (std::strcmp(argument, "--cores") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            const Types::U64 parsed = ParseNumber(argv[++index], valid);
            if (!valid || parsed > 0xFFFFFFFFULL) return 2;
            config.coreCount = static_cast<Types::U32>(parsed);
            continue;
        }

        if (std::strcmp(argument, "--max") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            budget = ParseNumber(argv[++index], valid);
            if (!valid) return 2;
            continue;
        }

        if (std::strcmp(argument, "--exception-limit") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            const Types::U64 parsed = ParseNumber(argv[++index], valid);
            if (!valid || parsed > 0xFFFFFFFFULL) return 2;
            config.exceptionLimit = static_cast<Types::U32>(parsed);
            continue;
        }

        if (std::strcmp(argument, "--log") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            if (!ParseLevel(argv[++index], config.logLevel)) return 2;
            continue;
        }

        if (std::strcmp(argument, "--snapshot-load") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            gSnapshot.loadPath = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--snapshot-info") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            gSnapshot.infoPath = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--provision-attestation") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            gProvisionPath = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--keybox") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;

            const char* keybox = argv[++index];

            if (!EfsOverlay::SetKeybox(keybox))
            {
                std::fprintf(stderr, "dm2q-emu: --keybox %s is not a readable keybox XML with an ecdsa or rsa key\n", keybox);
                return 2;
            }

            continue;
        }

        if (std::strcmp(argument, "--display-out") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            gDisplay.directory = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--console-input") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            gConsoleInputPath = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--control") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            gControlInputPath = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--control-socket") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            gControlSocketPath = argv[++index];
            continue;
        }

        if (std::strcmp(argument, "--window-snapshot") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            HostDisplay::SetSnapshotPath(argv[++index]);
            continue;
        }

        if (std::strcmp(argument, "--display-out-interval") == 0)
        {
            if (!NeedsValue(argument, index, argc)) return 2;
            const Types::U64 ms = ParseNumber(argv[++index], valid);
            if (!valid || ms > ~Types::U64(0) / 1000000ULL) return 2;
            gDisplay.intervalNanos = ms * 1000000ULL;
            continue;
        }

        if (std::strcmp(argument, "--snapshot-ignore-disk") == 0)
        {
            gSnapshot.ignoreDisk = true;
            continue;
        }

        if (std::strcmp(argument, "--snapshot-allow-incomplete") == 0)
        {
            gSnapshot.allowIncomplete = true;
            continue;
        }

        std::fprintf(stderr, "dm2q-emu: unknown argument %s\n", argument);
        std::fputs(USAGE, stderr);

        return 2;
    }

    NetStack::SetAllowHostLoopback(allowHostLoopback);

    if (gProvisionPath != nullptr)
    {
        if (!Types::IsOk(Scm::Initialise()) || !FactoryKeys::WriteAttestationFiles(gProvisionPath))
        {
            std::fprintf(stderr, "dm2q-emu: cannot write the attestation keys into %s\n", gProvisionPath);
            return 1;
        }

        std::printf("attestation keys written to %s\n", gProvisionPath);

        return 0;
    }

    if (gSnapshot.infoPath != nullptr)
    {
        Snapshot::Info info = {};

        if (!Types::IsOk(Snapshot::Describe(gSnapshot.infoPath, info)))
        {
            std::fprintf(stderr, "dm2q-emu: %s is not a readable snapshot\n", gSnapshot.infoPath);
            return 1;
        }

        std::printf("snapshot  %s\n", gSnapshot.infoPath);
        std::printf("format    %u\n", info.formatVersion);
        std::printf("modules   %u stored, %u live modules had no handler\n", info.moduleCount, info.missingCount);
        std::printf("ram       %llu pages stored\n", static_cast<unsigned long long>(info.ramPagesStored));
        std::printf("guest     %llu ns, %llu instructions retired\n", static_cast<unsigned long long>(info.guestNanos),
                    static_cast<unsigned long long>(info.instructionsRetired));
        std::printf("bytes     %llu\n", static_cast<unsigned long long>(info.fileBytes));
        std::printf("flags     %s%s\n", (info.flags & Snapshot::FLAG_INCOMPLETE) != 0 ? "incomplete " : "",
                    (info.flags & Snapshot::FLAG_DISK_BOUND) != 0 ? "disk-bound" : "");

        return (info.flags & Snapshot::FLAG_INCOMPLETE) != 0 ? 3 : 0;
    }

    if (autoBackend) config.useHvf = Hvf::Available();
    if (config.useHvf && (budget || config.traceInstructions || (config.traceRing && !config.dumpOnStop) || config.surveyCpuGaps))
    {
        std::fprintf(stderr, "dm2q-emu: instruction budgets/tracing/surveys require a software backend; use --run-seconds with a native backend\n");
        return 2;
    }
    if (window && !HostDisplay::Available())
    {
        std::fprintf(stderr, "dm2q-emu: this build has no window display; use --display headless\n");
        return 2;
    }
    EfsOverlay::SetProvisioning(gSnapshot.loadPath == nullptr);
    const Types::Status status = Machine::Initialise(config);

    if (!Types::IsOk(status))
    {
        std::fprintf(stderr, "dm2q-emu: bring-up failed at stage %s: %s (%s)\n", Machine::StageName(Machine::FailedStage()),
                     Machine::FailureReason(), Types::StatusName(status));
        Machine::Shutdown();

        return 1;
    }

    const Machine::BootInfo& boot = Machine::Boot();

    std::printf("entry     0x%016llx\n", static_cast<unsigned long long>(boot.entryPoint));
    std::printf("dtb       0x%016llx (%llu bytes)\n", static_cast<unsigned long long>(boot.dtbAddress),
                static_cast<unsigned long long>(boot.dtbBytes));
    std::printf("cmdline   %s\n", config.commandLine ? config.commandLine : "");

    if (Devices::DiskAttached()) std::printf("disk      %s\n", Devices::DiskPath());

    if (boot.initrdBytes != 0)
    {
        std::printf("initrd    0x%016llx-0x%016llx (%llu bytes)\n", static_cast<unsigned long long>(boot.initrdAddress),
                    static_cast<unsigned long long>(boot.initrdAddress + boot.initrdBytes),
                    static_cast<unsigned long long>(boot.initrdBytes));
    }

    if (gSnapshot.loadPath != nullptr)
    {
        Snapshot::LoadOptions loadOptions = {};

        loadOptions.path = gSnapshot.loadPath;
        loadOptions.diskPath = nullptr;
        loadOptions.allowIncomplete = gSnapshot.allowIncomplete;
        loadOptions.ignoreDisk = gSnapshot.ignoreDisk;

        const Types::Status loaded = Snapshot::Load(loadOptions);

        if (!Types::IsOk(loaded))
        {
            std::fprintf(stderr, "dm2q-emu: snapshot %s refused: %s (%s)\n", gSnapshot.loadPath, Snapshot::LastError(),
                         Types::StatusName(loaded));
            Machine::Shutdown();

            return 1;
        }

        std::printf("restored  %s in %llu ms, %llu pages of guest RAM, %llu ns of guest time\n", gSnapshot.loadPath,
                    static_cast<unsigned long long>(Snapshot::LastLoadNanos() / 1000000ULL),
                    static_cast<unsigned long long>(Snapshot::LastInfo().ramPagesStored),
                    static_cast<unsigned long long>(Snapshot::LastInfo().guestNanos));
    }

    if (gDisplay.directory != nullptr && !Types::IsOk(DisplayOut::Start(gDisplay.directory, gDisplay.intervalNanos)))
    {
        std::fprintf(stderr, "dm2q-emu: --display-out %s could not be opened for writing\n", gDisplay.directory);
        Machine::Shutdown();

        return 1;
    }

    Machine::SetSliceHook(MainSliceHook, nullptr);

    std::signal(SIGPIPE, SIG_IGN);
    std::signal(SIGINT, InterruptRun);
    std::signal(SIGTERM, InterruptRun);
    std::signal(SIGUSR1, RequestWindowSnapshot);
    std::signal(SIGUSR2, RequestPowerTap);
    gRunStart = Clock::HostNanos();
    if (window && !HostDisplay::Start())
    {
        std::fprintf(stderr, "dm2q-emu: cannot open desktop window; use --display headless over SSH\n");
        Machine::Shutdown();
        return 1;
    }
    std::printf("backend   %s\n", config.useHvf ? Hvf::BackendName() : "interpreter");
    if (gConsoleInputPath && !ConsoleInput::Start(gConsoleInputPath))
        std::fprintf(stderr, "dm2q-emu: --console-input %s could not be opened\n", gConsoleInputPath);
    if ((gControlInputPath || gControlSocketPath) &&
        !ControlInput::Start(gControlInputPath, gControlSocketPath, config.ramBase, config.ramSize))
        std::fprintf(stderr, "dm2q-emu: the control fifo or socket could not be opened\n");
    const Machine::RunResult result = HostDisplay::Run(budget);
    ControlInput::Stop();
    ConsoleInput::Stop();

    Machine::ClearSliceHook();
    DisplayOut::Stop();
    HostDisplay::Stop();

    const Types::U32 ratio = Clock::AchievedRatioPerMille();

    std::printf("\n");
    std::printf("retired   %llu instructions\n", static_cast<unsigned long long>(result.instructionsRetired));
    std::printf("guest     %llu ns\n", static_cast<unsigned long long>(result.guestNanos));
    std::printf("ratio     %u.%03u x real time\n", ratio / 1000, ratio % 1000);
    std::printf("exception %llu taken\n", static_cast<unsigned long long>(result.exceptionsTaken));
    std::printf("idle      %llu waits, %llu ns skipped\n", static_cast<unsigned long long>(result.idleEvents),
                static_cast<unsigned long long>(result.idleNanos));
    std::printf("schedule  %llu rounds, %llu core slices, %u cores powered, stopped on core %u\n",
                static_cast<unsigned long long>(result.schedulerRounds), static_cast<unsigned long long>(result.coreSlices),
                result.poweredCores, result.stoppedCore);
    std::printf("furthest  0x%016llx\n", static_cast<unsigned long long>(result.furthestPc));
    std::printf("stopped   0x%016llx raw=0x%08x exit=%s status=%s\n", static_cast<unsigned long long>(result.lastPc),
                result.lastEncoding, Machine::ExitReasonName(result.exitReason), Types::StatusName(result.status));
    std::printf("reason    %s\n", result.stopReason);
    std::printf("console   %llu bytes transmitted\n", static_cast<unsigned long long>(Uart::BytesTransmitted()));

    if (config.surveyCpuGaps)
    {
        const Types::U32 gaps = Machine::CpuGapCount();

        std::printf("\n");
        std::printf("cpu-gaps  %u distinct encodings, %llu executions, %llu encodings dropped past the %u entry table\n", gaps,
                    static_cast<unsigned long long>(Machine::CpuGapEvents()),
                    static_cast<unsigned long long>(Machine::CpuGapsDropped()), Machine::CPU_GAP_CAPACITY);
        std::printf("cpu-gaps  survey mode was on: every line below became a guest SIGILL, so this run is not a\n");
        std::printf("cpu-gaps  statement about whether the guest boots\n");

        if (gaps == 0)
        {
            std::printf("cpu-gaps  none reached\n");
        }
        else
        {
            std::printf("%-11s %-10s %-20s %10s %4s %-18s %-18s %14s %s\n", "gap", "encoding", "mnemonic", "count", "el", "first pc",
                        "first ttbr0", "first guest ns", "first retired");
        }

        for (Types::U32 index = 0; index < gaps; ++index)
        {
            const Machine::CpuGap& gap = Machine::CpuGapAt(index);

            std::printf("%-11s 0x%08x %-20s %10llu  el%u 0x%016llx 0x%016llx %14llu %llu\n", gap.refused ? "refused" : "undecodable",
                        gap.encoding, Machine::CpuGapMnemonic(gap.encoding), static_cast<unsigned long long>(gap.count),
                        gap.exceptionLevel, static_cast<unsigned long long>(gap.firstPc),
                        static_cast<unsigned long long>(gap.firstTtbr0), static_cast<unsigned long long>(gap.firstGuestNanos),
                        static_cast<unsigned long long>(gap.firstRetired));
        }
    }

    const bool dumped = !ramDumpPath || WriteRamDump(ramDumpPath, config);
    if (!dumped) std::fprintf(stderr, "dm2q-emu: could not write RAM dump %s\n", ramDumpPath);
    Machine::Shutdown();

    return Types::IsOk(result.status) && dumped ? 0 : 1;
}
