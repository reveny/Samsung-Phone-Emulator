#include "ControlInput.hpp"

#include "FrameStats.hpp"
#include "Gpu.hpp"
#include "HostDisplay.hpp"
#include "Hvf.hpp"
#include "Log.hpp"
#include "Mdss.hpp"
#include "RamDump.hpp"
#include "ResetGate.hpp"
#include "Scanout.hpp"
#include "Spmi.hpp"
#include "Ssc.hpp"
#include "Touchscreen.hpp"
#include "Types.hpp"
#include "UsbHost.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

static constexpr int POLL_INTERVAL_MS = 50;
static constexpr int SOCKET_BACKLOG = 4;
static constexpr Types::U32 READ_CHUNK_BYTES = 256;
static constexpr size_t MAX_PENDING_BYTES = 65536;
static constexpr size_t MAX_CLIENTS = 64;
static constexpr Types::U32 PAUSE_SLICE_MS = 50;
#ifdef MSG_NOSIGNAL
static constexpr int SEND_FLAGS = MSG_NOSIGNAL;
#else
static constexpr int SEND_FLAGS = 0;
#endif
static constexpr Types::U32 TOUCH_RANGE = 4095;
static constexpr Types::U32 SCREEN_WIDTH = 1080;
static constexpr Types::U32 SCREEN_HEIGHT = Mdss::DCS_PANEL_HEIGHT;
static constexpr Types::U32 TAP_MS = 80;
static constexpr Types::U32 POWER_TAP_MS = 150;
static constexpr Types::U32 SWIPE_STEP_MS = 16;
static constexpr Types::U32 DEFAULT_SWIPE_MS = 300;
static constexpr const char* SNAPSHOT_COMMAND = "snapshot ";
static constexpr const char* GPU_RECORD_COMMAND = "gpu-record ";
static constexpr const char* GPU_RECORD_STOP_COMMAND = "gpu-record-stop";
static constexpr const char* RAM_DUMP_COMMAND = "ram-dump ";
static constexpr const char* CONNECT_USB_COMMAND = "connect-usb";
static constexpr const char* DISCONNECT_USB_COMMAND = "disconnect-usb";
static constexpr const char* SCREENSHOT_COMMAND = "screenshot ";
static constexpr const char* STATS_COMMAND = "stats";
static constexpr const char* PANEL_COMMAND = "panel";
static constexpr const char* LAYER_DUMP_COMMAND = "layer-dump ";
static constexpr float GRAVITY = 9.80665f;

struct Orientation
{
    const char* name;
    float gravity[3];
};

static constexpr Orientation ORIENTATIONS[] = {
    { "portrait", { 0.0f, GRAVITY, 0.0f } },
    { "reverse-portrait", { 0.0f, -GRAVITY, 0.0f } },
    { "landscape", { GRAVITY, 0.0f, 0.0f } },
    { "reverse-landscape", { -GRAVITY, 0.0f, 0.0f } },
    { "flat", { 0.0f, 0.0f, GRAVITY } },
};

struct Client
{
    int descriptor;
    std::string pending;
};

static std::atomic<bool> running{false};
static std::thread worker;
static int descriptor = -1;
static int listener = -1;
static std::string socketFile;
static std::vector<Client> clients;
static Types::U64 dumpBase = 0;
static Types::U64 dumpSize = 0;

static void Pause(Types::U32 milliseconds)
{
    while (milliseconds > 0 && running.load())
    {
        const Types::U32 slice = milliseconds < PAUSE_SLICE_MS ? milliseconds : PAUSE_SLICE_MS;
        std::this_thread::sleep_for(std::chrono::milliseconds(slice));
        milliseconds -= slice;
    }
}

static Types::U32 ScaleX(int x)
{
    if (x <= 0) return 0;
    if (static_cast<Types::U32>(x) >= SCREEN_WIDTH) return TOUCH_RANGE;

    return static_cast<Types::U32>(x) * TOUCH_RANGE / (SCREEN_WIDTH - 1);
}

static Types::U32 ScaleY(int y)
{
    if (y <= 0) return 0;
    if (static_cast<Types::U32>(y) >= SCREEN_HEIGHT) return TOUCH_RANGE;

    return static_cast<Types::U32>(y) * TOUCH_RANGE / (SCREEN_HEIGHT - 1);
}

static void Touch(int x, int y, bool down)
{
    Touchscreen::Contact(ScaleX(x), ScaleY(y), down);
}

static void Swipe(int fromX, int fromY, int toX, int toY, Types::U32 milliseconds)
{
    const Types::U32 steps = milliseconds / SWIPE_STEP_MS == 0 ? 1 : milliseconds / SWIPE_STEP_MS;

    Touch(fromX, fromY, true);

    for (Types::U32 step = 1; step <= steps && running.load(); ++step)
    {
        Pause(SWIPE_STEP_MS);
        if (!running.load()) break;
        const int x = static_cast<int>(Types::I64(fromX) + (Types::I64(toX) - fromX) * step / steps);
        const int y = static_cast<int>(Types::I64(fromY) + (Types::I64(toY) - fromY) * step / steps);
        Touch(x, y, true);
    }

    Touch(toX, toY, false);
}

static void Press(void (*key)(bool), Types::U32 milliseconds)
{
    key(true);
    Pause(milliseconds);
    key(false);
}

static bool KeyCommand(const char* line, const char* name, void (*key)(bool))
{
    const size_t length = std::strlen(name);
    int milliseconds = 0;

    if (std::strncmp(line, name, length) != 0) return false;
    if (line[length] == 0)
    {
        Press(key, POWER_TAP_MS);
        return true;
    }

    if (line[length] != ' ' || std::sscanf(line + length, "%d", &milliseconds) != 1 || milliseconds <= 0) return false;

    Press(key, static_cast<Types::U32>(milliseconds));
    return true;
}

static const char* Argument(const char* line, const char* command)
{
    const size_t length = std::strlen(command);

    if (std::strncmp(line, command, length) != 0 || line[length] == 0) return nullptr;

    return line + length;
}

static bool SetVector(const char* line, const char* format, float* target)
{
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;

    if (std::sscanf(line, format, &x, &y, &z) != 3) return false;

    target[0] = x;
    target[1] = y;
    target[2] = z;
    return true;
}

static bool SetOrientation(const char* name, Ssc::Environment& environment)
{
    for (const Orientation& orientation : ORIENTATIONS)
    {
        if (std::strcmp(name, orientation.name) != 0) continue;

        std::memcpy(environment.acceleration, orientation.gravity, sizeof(environment.acceleration));
        return true;
    }

    return false;
}

static bool SensorCommand(const char* line)
{
    Ssc::Environment environment = Ssc::CurrentEnvironment();
    char word[32] = {};
    float value = 0.0f;
    bool changed = SetVector(line, "accel %f %f %f", environment.acceleration) || SetVector(line, "gyro %f %f %f", environment.rotation)
        || SetVector(line, "mag %f %f %f", environment.magnetic);

    if (!changed && std::sscanf(line, "pressure %f", &value) == 1)
    {
        environment.pressure = value;
        changed = true;
    }

    if (!changed && std::sscanf(line, "light %f", &value) == 1)
    {
        environment.light = value;
        changed = true;
    }

    if (!changed && std::sscanf(line, "temperature %f", &value) == 1)
    {
        environment.temperature = value;
        changed = true;
    }

    if (!changed && std::sscanf(line, "proximity %31s", word) == 1 && (std::strcmp(word, "near") == 0 || std::strcmp(word, "far") == 0))
    {
        environment.near = std::strcmp(word, "near") == 0;
        changed = true;
    }

    if (!changed && std::sscanf(line, "orientation %31s", word) == 1) changed = SetOrientation(word, environment);
    if (!changed) return false;

    Ssc::SetEnvironment(environment);
    return true;
}

static std::string Execute(const char* line, std::string& output)
{
    if (line[0] == 0 || std::strcmp(line, "ping") == 0) return "";
    if (std::strcmp(line, STATS_COMMAND) == 0)
    {
        output = FrameStats::Report();
        return "";
    }
    if (std::strcmp(line, PANEL_COMMAND) == 0)
    {
        output = Mdss::PanelPowerReport();
        return "";
    }
    if (SensorCommand(line)) return "";
    if (KeyCommand(line, "power", Spmi::SetPowerKey)) return "";
    if (KeyCommand(line, "volup", Spmi::SetVolumeUpKey)) return "";
    if (KeyCommand(line, "voldown", Spmi::SetVolumeDownKey)) return "";

    int a = 0;
    int b = 0;
    int c = 0;
    int d = 0;
    int e = 0;

    if (std::sscanf(line, "tap %d %d", &a, &b) == 2)
    {
        Touch(a, b, true);
        Pause(TAP_MS);
        Touch(a, b, false);
        return "";
    }

    if (std::sscanf(line, "hold %d %d %d", &a, &b, &c) == 3 && c > 0)
    {
        Touch(a, b, true);
        Pause(static_cast<Types::U32>(c));
        Touch(a, b, false);
        return "";
    }

    const int swipeFields = std::sscanf(line, "swipe %d %d %d %d %d", &a, &b, &c, &d, &e);

    if (swipeFields >= 4)
    {
        Swipe(a, b, c, d, swipeFields == 5 && e > 0 ? static_cast<Types::U32>(e) : DEFAULT_SWIPE_MS);
        return "";
    }

    if (std::sscanf(line, "down %d %d", &a, &b) == 2)
    {
        Touch(a, b, true);
        return "";
    }

    if (std::sscanf(line, "up %d %d", &a, &b) == 2)
    {
        Touch(a, b, false);
        return "";
    }

    if (std::sscanf(line, "sleep %d", &a) == 1 && a > 0)
    {
        Pause(static_cast<Types::U32>(a));
        return "";
    }

    if (std::strcmp(line, CONNECT_USB_COMMAND) == 0 || std::strcmp(line, DISCONNECT_USB_COMMAND) == 0)
    {
        if (!UsbHost::IsInitialised()) return "the usb controller is not running";
        UsbHost::RequestCable(std::strcmp(line, CONNECT_USB_COMMAND) == 0);
        return "";
    }

    if (std::strcmp(line, GPU_RECORD_STOP_COMMAND) == 0)
    {
        Gpu::RequestRecordingStop();
        return "";
    }

    if (const char* path = Argument(line, GPU_RECORD_COMMAND))
    {
        Gpu::RequestRecording(path);
        return "";
    }

    if (const char* path = Argument(line, SNAPSHOT_COMMAND))
    {
        if (!Hvf::RequestSnapshot(path)) return "snapshot needs the hvf backend and a shorter path";
        return "";
    }

    if (const char* prefix = Argument(line, LAYER_DUMP_COMMAND))
    {
        Mdss::Composition composition = {};
        if (!Mdss::LatchedComposition(composition)) return "no display commit is latched";
        output = "commit=" + std::to_string(composition.commitCount) + " layers=" + std::to_string(composition.layerCount);
        for (Types::U32 index = 0; index < composition.layerCount && index < Mdss::MAX_LAYERS; ++index)
        {
            const std::string summary = Scanout::DumpLayer(composition.layers[index], std::string(prefix) + "-L" + std::to_string(index));
            output += "\nL" + std::to_string(index) + " " + summary + " pipe_regs=" + Mdss::PipeRegisterReport(composition.layers[index].pipe);
            LOG_INFO(Log::Category::Device, "control: layer dump L%u %s", index, summary.c_str());
        }
        return "";
    }

    if (const char* path = Argument(line, RAM_DUMP_COMMAND))
    {
        if (dumpSize == 0) return "no guest ram is mapped";
        if (!RamDump::Write(path, dumpBase, dumpSize)) return "cannot write the ram dump (does the file already exist?)";
        return "";
    }

    if (const char* path = Argument(line, SCREENSHOT_COMMAND))
    {
        if (!HostDisplay::Active()) return "screenshot needs --display window";
        LOG_INFO(Log::Category::Device, "control: screenshot %s panel %s", path, Mdss::PanelPowerReport().c_str());
        HostDisplay::SetSnapshotPath(path);
        HostDisplay::RequestSnapshot();
        return "";
    }

    return "unknown command";
}

static void Run(const std::string& line, int reply)
{
    std::string output;
    ResetGate::Enter();
    const std::string error = Execute(line.c_str(), output);
    ResetGate::Leave();

    if (!error.empty()) LOG_WARN(Log::Category::Device, "control: \"%s\": %s", line.c_str(), error.c_str());
    if (!output.empty()) LOG_INFO(Log::Category::Device, "control: %s", output.c_str());
    if (reply < 0) return;

    const std::string answer = error.empty() ? (output.empty() ? "" : output + "\n") + "ok\n" : "error: " + error + "\n";

    size_t sent = 0;

    while (sent < answer.size())
    {
        const ssize_t result = send(reply, answer.data() + sent, answer.size() - sent, SEND_FLAGS);

        if (result > 0)
        {
            sent += static_cast<size_t>(result);
            continue;
        }

        if (result < 0 && errno == EINTR) continue;

        break;
    }
}

static bool Consume(int source, std::string& pending, int reply)
{
    char buffer[READ_CHUNK_BYTES];
    const ssize_t length = read(source, buffer, sizeof(buffer));

    if (length < 0) return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK;
    if (length == 0) return false;

    if (pending.size() + static_cast<size_t>(length) > MAX_PENDING_BYTES)
    {
        pending.clear();
        return false;
    }

    pending.append(buffer, static_cast<size_t>(length));

    size_t end = pending.find('\n');

    while (end != std::string::npos && running.load())
    {
        std::string line = pending.substr(0, end);

        pending.erase(0, end + 1);

        if (!line.empty() && line.back() == '\r') line.pop_back();

        Run(line, reply);
        end = pending.find('\n');
    }

    return true;
}

static bool Listen(const char* path)
{
    sockaddr_un address = {};

    if (!path || path[0] == 0 || std::strlen(path) >= sizeof(address.sun_path)) return false;

    address.sun_family = AF_UNIX;
    std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
    unlink(path);

    listener = socket(AF_UNIX, SOCK_STREAM, 0);

    if (listener < 0) return false;

    fcntl(listener, F_SETFD, FD_CLOEXEC);

    if (bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 || listen(listener, SOCKET_BACKLOG) != 0)
    {
        close(listener);
        listener = -1;
        return false;
    }

    socketFile = path;
    return true;
}

static void Accept()
{
    const int client = accept(listener, nullptr, nullptr);

    if (client < 0) return;

    if (clients.size() >= MAX_CLIENTS)
    {
        close(client);
        return;
    }

    fcntl(client, F_SETFD, FD_CLOEXEC);

#ifdef SO_NOSIGPIPE
    int quiet = 1;

    setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &quiet, sizeof(quiet));
#endif
    clients.push_back({ client, std::string() });
}

static void Pump()
{
    std::string pending;

    while (running.load())
    {
        std::vector<pollfd> requests;

        if (descriptor >= 0) requests.push_back({ descriptor, POLLIN, 0 });
        if (listener >= 0) requests.push_back({ listener, POLLIN, 0 });
        for (const Client& client : clients) requests.push_back({ client.descriptor, POLLIN, 0 });

        if (poll(requests.data(), static_cast<nfds_t>(requests.size()), POLL_INTERVAL_MS) <= 0) continue;

        size_t index = 0;

        if (descriptor >= 0 && (requests[index++].revents & POLLIN) != 0) Consume(descriptor, pending, -1);
        if (listener >= 0 && (requests[index++].revents & POLLIN) != 0) Accept();

        for (size_t slot = 0; slot < clients.size() && index < requests.size(); ++index)
        {
            const short events = requests[index].revents;
            Client& client = clients[slot];

            if (events == 0)
            {
                ++slot;
                continue;
            }

            if ((events & POLLIN) != 0 && Consume(client.descriptor, client.pending, client.descriptor) && (events & POLLHUP) == 0)
            {
                ++slot;
                continue;
            }

            close(client.descriptor);
            clients.erase(clients.begin() + static_cast<std::ptrdiff_t>(slot));
        }
    }
}

bool ControlInput::Start(const char* fifoPath, const char* socketPath, Types::U64 ramBase, Types::U64 ramSize)
{
    const bool hasFifo = fifoPath && fifoPath[0] != 0;
    const bool hasSocket = socketPath && socketPath[0] != 0;

    if (running.load() || (!hasFifo && !hasSocket)) return false;

    dumpBase = ramBase;
    dumpSize = ramSize;
    FrameStats::Reset();

    if (hasFifo)
    {
        descriptor = open(fifoPath, O_RDWR | O_NONBLOCK | O_CLOEXEC);

        if (descriptor < 0) return false;
    }

    if (hasSocket && !Listen(socketPath))
    {
        if (descriptor >= 0) close(descriptor);
        descriptor = -1;
        return false;
    }

    running.store(true);
    worker = std::thread(Pump);

    return true;
}

void ControlInput::Stop()
{
    if (!running.exchange(false)) return;
    if (worker.joinable()) worker.join();

    for (const Client& client : clients) close(client.descriptor);
    clients.clear();

    if (descriptor >= 0) close(descriptor);
    descriptor = -1;

    if (listener >= 0) close(listener);
    listener = -1;

    if (!socketFile.empty()) unlink(socketFile.c_str());
    socketFile.clear();
}
