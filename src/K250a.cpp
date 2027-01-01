#include "K250a.hpp"

#include "Log.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <sys/stat.h>
#include <unistd.h>

static K250a::State gState;
static char gPath[4096];
static bool gReadOnly;

static bool Persist()
{
    if (!gPath[0]) return true;
    if (gReadOnly) return false;
    char temporary[4112];
    std::snprintf(temporary, sizeof(temporary), "%s.tmp", gPath);
    FILE* file = std::fopen(temporary, "wb");
    if (!file) return false;
    const Types::U8 header[] = {'D', 'M', '2', 'Q', 'K', '2', '5', 1};
    bool ok = fchmod(fileno(file), 0600) == 0 && std::fwrite(header, 1, sizeof(header), file) == sizeof(header) &&
              std::fwrite(gState.slots, 1, sizeof(gState.slots), file) == sizeof(gState.slots);
    if (ok) ok = std::fflush(file) == 0 && fsync(fileno(file)) == 0;
    if (std::fclose(file)) ok = false;
    if (ok) ok = std::rename(temporary, gPath) == 0;
    if (!ok) std::remove(temporary);
    return ok;
}

static void Reply(Types::U8 control, const Types::U8* payload, Types::U32 length)
{
    gState.response[0] = 0x21;
    gState.response[1] = control;
    gState.response[2] = static_cast<Types::U8>(length);
    if (length) std::memcpy(gState.response + 3, payload, length);
    Types::U8 checksum = 0;
    for (Types::U32 index = 0; index < length + 3; ++index) checksum ^= gState.response[index];
    gState.response[length + 3] = checksum;
    gState.responseBytes = length + 4;
    gState.responseRead = 0;
}

static void Command()
{
    const Types::U8* command = gState.command;
    const Types::U32 length = gState.commandBytes;
    Types::U8 payload[254] = {};
    Types::U32 bytes = 0;
    Types::U16 status = 0x6D00;
    if (length >= 4)
    {
        const Types::U32 dataBytes = length > 5 ? command[4] : 0;
        const Types::U8* data = command + 5;
        const Types::U32 slot = command[3];
        LOG_DEBUG(Log::Category::Device, "k250a: APDU cla=%02x ins=%02x p1=%02x p2=%02x bytes=%u",
                 command[0], command[1], command[2], command[3], length);
        if (length > 5 && dataBytes + 5 > length) status = 0x6700;
        else if (command[0] == 0 && command[1] == 0xFC && !command[2] && !command[3])
        {
            gState.selected = 0;
            status = 0x9000;
        }
        else if (command[1] == 0xA4 && command[2] == 4 && dataBytes == 16)
        {
            static constexpr Types::U8 AID[16] = {'i', 'W', 'E', 'A', 'V', 'E', 'R'};
            gState.selected = command[0] == 1 && std::memcmp(data, AID, sizeof(AID)) == 0;
            status = gState.selected ? 0x9000 : 0x6A82;
        }
        else if (command[0] == 0x81 && gState.selected)
        {
            if (command[1] == 0x35 && !command[2] && !command[3])
            {
                payload[0] = K250a::SLOT_COUNT;
                payload[1] = K250a::KEY_BYTES;
                payload[2] = K250a::VALUE_BYTES;
                bytes = 3;
                status = 0x9000;
            }
            else if (command[1] == 0xE1 && !command[2] && !command[3])
            {
                const Types::U64 now = static_cast<Types::U64>(std::time(nullptr));
                Types::U64 timeout = 0;
                for (const auto& entry : gState.slots)
                    if (entry.retryAfter > now && entry.retryAfter - now > timeout) timeout = entry.retryAfter - now;
                if (timeout > 0xFFFFFFFF) timeout = 0xFFFFFFFF;
                for (Types::U32 index = 0; index < 4; ++index)
                    payload[index] = static_cast<Types::U8>(timeout >> ((3 - index) * 8));
                bytes = 4;
                status = 0x9000;
            }
            else if (command[1] == 0xDF && !command[2] && !command[3]) status = 0x9000;
            else if (slot >= K250a::SLOT_COUNT) status = 0x6A86;
            else if (command[1] == 0xDB && command[2] == 0x10)
            {
                if (dataBytes != K250a::KEY_BYTES + K250a::VALUE_BYTES + 2 || data[0] != K250a::KEY_BYTES || data[1] != K250a::VALUE_BYTES)
                    status = 0x6700;
                else
                {
                    const K250a::Slot previous = gState.slots[slot];
                    auto& entry = gState.slots[slot];
                    std::memcpy(entry.key, data + 2, K250a::KEY_BYTES);
                    std::memcpy(entry.value, data + 2 + K250a::KEY_BYTES, K250a::VALUE_BYTES);
                    entry.written = 1;
                    entry.failures = 0;
                    entry.retryAfter = 0;
                    status = Persist() ? 0x9000 : 0x6581;
                    if (status != 0x9000) entry = previous;
                }
            }
            else if (command[1] == 0xCB && command[2] == 0x10)
            {
                if (dataBytes != K250a::KEY_BYTES) status = 0x6700;
                else
                {
                    auto& entry = gState.slots[slot];
                    Types::U8 difference = 0;
                    for (Types::U32 index = 0; index < K250a::KEY_BYTES; ++index) difference |= entry.key[index] ^ data[index];
                    const K250a::Slot previous = entry;
                    const std::time_t rawNow = std::time(nullptr);
                    const Types::U64 now = rawNow > 0 ? static_cast<Types::U64>(rawNow) : 0ull;
                    Types::U32 timeout = 0;
                    if (entry.retryAfter > now)
                    {
                        payload[0] = 3;
                        const Types::U64 remaining = entry.retryAfter - now;
                        timeout = remaining > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<Types::U32>(remaining);
                    }
                    else if (!entry.written) payload[0] = 1;
                    else if (difference)
                    {
                        if (entry.failures != 0xFFFFFFFF) ++entry.failures;
                        payload[0] = 2;
                        if (entry.failures >= 5)
                        {
                            const Types::U32 exponent = (entry.failures - 5) / 5;
                            timeout = exponent >= 12 ? 86400 : 30U << exponent;
                            if (timeout > 86400) timeout = 86400;
                            entry.retryAfter = now + timeout;
                            payload[0] = 3;
                        }
                    }
                    else
                    {
                        entry.failures = 0;
                        entry.retryAfter = 0;
                    }
                    bytes = payload[0] ? 5 : K250a::VALUE_BYTES + 1;
                    if (!payload[0]) std::memcpy(payload + 1, entry.value, K250a::VALUE_BYTES);
                    else
                    {
                        for (Types::U32 index = 0; index < 4; ++index)
                            payload[index + 1] = static_cast<Types::U8>(entry.failures >> ((3 - index) * 8));
                        if (payload[0] == 3)
                        {
                            bytes = 9;
                            for (Types::U32 index = 0; index < 4; ++index)
                                payload[index + 5] = static_cast<Types::U8>(timeout >> ((3 - index) * 8));
                        }
                    }
                    const bool changed = entry.failures != previous.failures || entry.retryAfter != previous.retryAfter;
                    status = (!changed || Persist()) ? 0x9000 : 0x6581;
                    if (status != 0x9000)
                    {
                        entry = previous;
                        bytes = 0;
                    }
                }
            }
        }
    }
    payload[bytes++] = static_cast<Types::U8>(status >> 8);
    payload[bytes++] = static_cast<Types::U8>(status);
    Reply(static_cast<Types::U8>(gState.sequence << 6), payload, bytes);
    gState.sequence ^= 1;
    if (length >= 4 && command[0] == 0 && command[1] == 0xFC && !command[2] && !command[3])
    {
        gState.sequence = 0;
        gState.expectedSequence = 0;
    }
    gState.commandBytes = 0;
}

bool K250a::Attach(const char* diskPath, bool readOnly)
{
    gState = {};
    gPath[0] = 0;
    gReadOnly = readOnly;
    if (!diskPath) return true;
    const int count = std::snprintf(gPath, sizeof(gPath), "%s.k250a", diskPath);
    if (count < 0 || static_cast<Types::U32>(count) >= sizeof(gPath)) return false;
    FILE* file = std::fopen(gPath, "rb");
    if (!file && errno == ENOENT)
    {
        LOG_WARN(Log::Category::Device,
                 "k250a: %s does not exist, so the secure element starts blank. Weaver slots written by earlier boots of this disk "
                 "are lost and Android cannot unwrap the synthetic password of an existing user, so user 0 stays locked. When "
                 "the disk is a clone, copy the source disk's .k250a and .hwvault sidecars next to it before booting",
                 gPath);
        return true;
    }
    if (!file) return false;
    Types::U8 header[8] = {};
    bool ok = std::fread(header, 1, sizeof(header), file) == sizeof(header) && std::memcmp(header, "DM2QK25\1", sizeof(header)) == 0 &&
              std::fread(gState.slots, 1, sizeof(gState.slots), file) == sizeof(gState.slots) && std::fgetc(file) == EOF;
    if (std::fclose(file)) ok = false;
    for (const auto& slot : gState.slots) if (slot.written > 1) ok = false;
    return ok;
}

void K250a::Reset()
{
    gState.commandBytes = 0;
    gState.responseBytes = 0;
    gState.responseRead = 0;
    gState.sequence = 0;
    gState.expectedSequence = 0;
    gState.selected = 0;
}

void K250a::Write(const Types::U8* bytes, Types::U32 length)
{
    if (length < 4 || bytes[0] != 0x12 || length != Types::U32(bytes[2]) + 4) return;
    Types::U8 checksum = 0;
    for (Types::U32 index = 0; index < length; ++index) checksum ^= bytes[index];
    if (checksum)
    {
        Reply(static_cast<Types::U8>(0x81 | (gState.expectedSequence << 4)), nullptr, 0);
        return;
    }
    const Types::U8 control = bytes[1];
    LOG_DEBUG(Log::Category::Device, "k250a: T=1 nad=%02x pcb=%02x bytes=%u", bytes[0], control, length);
    if (control == 0xC0 && !bytes[2])
    {
        Reset();
        Reply(0xE0, nullptr, 0);
        return;
    }
    if (control & 0x80)
    {
        if ((control & 0xC0) == 0x80) gState.responseRead = 0;
        return;
    }
    if (control == 0 && bytes[2] == 4 && !bytes[3] && bytes[4] == 0xFC && !bytes[5] && !bytes[6]) Reset();
    if (((control >> 6) & 1) != gState.expectedSequence)
    {
        gState.responseRead = 0;
        return;
    }
    if (gState.commandBytes + bytes[2] > COMMAND_BYTES)
    {
        Reply(static_cast<Types::U8>(0x82 | (gState.expectedSequence << 4)), nullptr, 0);
        return;
    }
    std::memcpy(gState.command + gState.commandBytes, bytes + 3, bytes[2]);
    gState.commandBytes += bytes[2];
    gState.expectedSequence ^= 1;
    if (control & 0x20) Reply(static_cast<Types::U8>(0x80 | (gState.expectedSequence << 4)), nullptr, 0);
    else Command();
}

void K250a::Read(Types::U8* bytes, Types::U32 length)
{
    for (Types::U32 index = 0; index < length; ++index)
        bytes[index] = gState.responseRead < gState.responseBytes ? gState.response[gState.responseRead++] : 0;
}

void K250a::SaveState(K250a::State& state)
{
    state = gState;
}

bool K250a::RestoreState(const K250a::State& state)
{
    if (state.commandBytes > COMMAND_BYTES || state.responseBytes > PACKET_BYTES || state.responseRead > state.responseBytes ||
        state.sequence > 1 || state.expectedSequence > 1 || state.selected > 1) return false;
    for (const auto& slot : state.slots) if (slot.written > 1) return false;
    gState = state;
    return true;
}
