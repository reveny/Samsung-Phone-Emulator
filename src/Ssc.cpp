#include "Ssc.hpp"

#include "Clock.hpp"
#include "Log.hpp"
#include "Protobuf.hpp"
#include "Qmi.hpp"

#include <cstring>
#include <mutex>

namespace
{
    constexpr Types::U16 QMI_CLIENT_REQUEST = 0x20;
    constexpr Types::U16 QMI_REPORT_INDICATION = 0x21;
    constexpr Types::U16 QMI_JUMBO_INDICATION = 0x22;
    constexpr Types::U8 TLV_REQUEST_PAYLOAD = 0x01;
    constexpr Types::U8 TLV_RESPONSE_CLIENT_ID = 0x10;
    constexpr Types::U8 TLV_RESPONSE_RESULT = 0x11;
    constexpr Types::U8 TLV_INDICATION_CLIENT_ID = 0x01;
    constexpr Types::U8 TLV_INDICATION_PAYLOAD = 0x02;
    constexpr Types::U32 REPORT_PAYLOAD_LIMIT = 1000;
    constexpr Types::U16 QMI_ERROR_INVALID_MESSAGE = 0x0030;

    constexpr Types::U32 MSG_ATTR_REQ = 1;
    constexpr Types::U32 MSG_FLUSH_REQ = 2;
    constexpr Types::U32 MSG_DISABLE_REQ = 10;
    constexpr Types::U32 MSG_ATTR_EVENT = 128;
    constexpr Types::U32 MSG_FLUSH_EVENT = 129;
    constexpr Types::U32 MSG_SUID_REQ = 512;
    constexpr Types::U32 MSG_SENSOR_CONFIG = 513;
    constexpr Types::U32 MSG_ON_CHANGE_CONFIG = 514;
    constexpr Types::U32 MSG_SUID_EVENT = 768;
    constexpr Types::U32 MSG_PHYSICAL_CONFIG_EVENT = 768;
    constexpr Types::U32 MSG_PROXIMITY_EVENT = 769;
    constexpr Types::U32 MSG_CAL_EVENT = 1022;
    constexpr Types::U32 MSG_SENSOR_EVENT = 1025;
    constexpr Types::U32 MSG_REGISTRY_READ_REQ = 512;
    constexpr Types::U32 MSG_REGISTRY_WRITE_REQ = 513;
    constexpr Types::U32 MSG_REGISTRY_READ_EVENT = 514;
    constexpr Types::U32 MSG_REGISTRY_WRITE_EVENT = 768;

    constexpr Types::U32 ATTR_NAME = 0;
    constexpr Types::U32 ATTR_VENDOR = 1;
    constexpr Types::U32 ATTR_TYPE = 2;
    constexpr Types::U32 ATTR_AVAILABLE = 3;
    constexpr Types::U32 ATTR_VERSION = 4;
    constexpr Types::U32 ATTR_API = 5;
    constexpr Types::U32 ATTR_RATES = 6;
    constexpr Types::U32 ATTR_RESOLUTIONS = 7;
    constexpr Types::U32 ATTR_FIFO_SIZE = 8;
    constexpr Types::U32 ATTR_ACTIVE_CURRENT = 9;
    constexpr Types::U32 ATTR_SLEEP_CURRENT = 10;
    constexpr Types::U32 ATTR_RANGES = 11;
    constexpr Types::U32 ATTR_OP_MODES = 12;
    constexpr Types::U32 ATTR_DRI = 13;
    constexpr Types::U32 ATTR_STREAM_SYNC = 14;
    constexpr Types::U32 ATTR_STREAM_TYPE = 16;
    constexpr Types::U32 ATTR_DYNAMIC = 17;
    constexpr Types::U32 ATTR_HW_ID = 18;
    constexpr Types::U32 ATTR_RIGID_BODY = 19;
    constexpr Types::U32 ATTR_PHYSICAL_SENSOR = 21;
    constexpr Types::U32 ATTR_SELECTED_RESOLUTION = 23;
    constexpr Types::U32 ATTR_SELECTED_RANGE = 24;

    constexpr Types::U32 STREAM_STREAMING = 0;
    constexpr Types::U32 STREAM_ON_CHANGE = 1;
    constexpr Types::U32 STREAM_SINGLE_OUTPUT = 2;
    constexpr Types::U32 STATUS_ACCURACY_HIGH = 3;
    constexpr Types::U32 PROXIMITY_FAR = 0;
    constexpr Types::U32 PROXIMITY_NEAR = 1;
    constexpr Types::U32 PROXIMITY_RAW_NEAR = 200;
    constexpr Types::U32 PROXIMITY_RAW_FAR = 5;

    constexpr Types::U64 LOOKUP_SUID = 0xABABABABABABABABull;
    constexpr Types::U64 SUID_LOW_BASE = 0x5353430000000000ull;
    constexpr Types::U64 SUID_HIGH = 0x454D554C41544F52ull;
    constexpr Types::U32 MAX_RATES = 8;
    constexpr Types::U32 QUEUE_SLOTS = 128;

    enum class Kind : Types::U32
    {
        Accel,
        Gyro,
        Mag,
        Pressure,
        Light,
        Proximity,
        Temperature,
        Calibration,
        Registry
    };

    struct SensorInfo
    {
        const char* dataType;
        const char* name;
        const char* vendor;
        const char* api;
        Kind kind;
        Types::U32 streamType;
        bool physical;
        float rates[MAX_RATES];
        Types::U32 rateCount;
        float rangeMin;
        float rangeMax;
        float resolution;
        Types::U32 activeCurrent;
        Types::U32 fifoSize;
    };

    const SensorInfo SENSORS[] = {
        { "accel", "lsm6dsv", "STMicro", "sns_accel.proto", Kind::Accel, STREAM_STREAMING, true,
          { 12.5f, 25.0f, 50.0f, 100.0f, 200.0f, 400.0f }, 6, -78.4532f, 78.4532f, 0.0023942f, 180, 3000 },
        { "gyro", "lsm6dsv", "STMicro", "sns_gyro.proto", Kind::Gyro, STREAM_STREAMING, true,
          { 12.5f, 25.0f, 50.0f, 100.0f, 200.0f, 400.0f }, 6, -34.906586f, 34.906586f, 0.0012217f, 550, 3000 },
        { "mag", "ak0991x", "AKM", "sns_mag.proto", Kind::Mag, STREAM_STREAMING, true,
          { 10.0f, 20.0f, 50.0f, 100.0f }, 4, -4912.0f, 4912.0f, 0.15f, 1100, 0 },
        { "pressure", "lps22hh", "STMicro", "sns_pressure.proto", Kind::Pressure, STREAM_STREAMING, true,
          { 1.0f, 10.0f, 25.0f, 50.0f }, 4, 260.0f, 1260.0f, 0.0002f, 12, 0 },
        { "ambient_light", "stk3a9x", "Sitronix", "sns_ambient_light.proto", Kind::Light, STREAM_ON_CHANGE,
          true, {}, 0, 0.0f, 60000.0f, 1.0f, 100, 0 },
        { "proximity", "stk3a9x", "Sitronix", "sns_proximity.proto", Kind::Proximity, STREAM_ON_CHANGE, true,
          {}, 0, 0.0f, 5.0f, 5.0f, 100, 0 },
        { "sensor_temperature", "lsm6dsv", "STMicro", "sns_sensor_temperature.proto", Kind::Temperature,
          STREAM_STREAMING, true, { 1.0f, 5.0f, 10.0f }, 3, -40.0f, 85.0f, 0.004f, 10, 0 },
        { "accel_cal", "Accel Calibration", "QTI", "sns_cal.proto", Kind::Calibration, STREAM_ON_CHANGE, false,
          {}, 0, 0.0f, 0.0f, 0.0f, 0, 0 },
        { "gyro_cal", "Gyro Calibration", "QTI", "sns_cal.proto", Kind::Calibration, STREAM_ON_CHANGE, false,
          {}, 0, 0.0f, 0.0f, 0.0f, 0, 0 },
        { "mag_cal", "Mag Calibration", "QTI", "sns_cal.proto", Kind::Calibration, STREAM_ON_CHANGE, false,
          {}, 0, 0.0f, 0.0f, 0.0f, 0, 0 },
        { "registry", "Registry", "QTI", "sns_registry.proto", Kind::Registry, STREAM_SINGLE_OUTPUT, false,
          {}, 0, 0.0f, 0.0f, 0.0f, 0, 0 },
    };

    constexpr Types::U32 SENSOR_COUNT = sizeof(SENSORS) / sizeof(SENSORS[0]);

    constexpr Ssc::Environment DEFAULT_ENVIRONMENT = {
        { 0.0f, 9.77f, 0.81f },
        { 0.0f, 0.0f, 0.0f },
        { 22.0f, -5.0f, -40.0f },
        1013.25f,
        250.0f,
        30.0f,
        false,
    };

    struct State
    {
        Ssc::SavedState saved;
        Ssc::Outbound queue[QUEUE_SLOTS];
        Types::U32 queueHead;
        Types::U32 queueCount;
    };

    std::recursive_mutex gLock;
    State* gState = nullptr;

    State& Current()
    {
        if (!gState)
        {
            gState = new State();
            gState->saved.nextClientId = 1;
            gState->saved.noise = 0x2545F4914F6CDD1Dull;
            gState->saved.environment = DEFAULT_ENVIRONMENT;
        }

        return *gState;
    }

    Types::U64 SensorSuidLow(Types::U32 sensor)
    {
        return SUID_LOW_BASE + sensor + 1;
    }

    bool SensorBySuid(Types::U64 low, Types::U64 high, Types::U32& sensor)
    {
        if (high != SUID_HIGH || low <= SUID_LOW_BASE || low > SUID_LOW_BASE + SENSOR_COUNT) return false;

        sensor = static_cast<Types::U32>(low - SUID_LOW_BASE - 1);
        return true;
    }

    float Noise(float scale)
    {
        Types::U64& x = Current().saved.noise;

        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;

        return (static_cast<float>(x & 0xFFFF) / 65535.0f - 0.5f) * 2.0f * scale;
    }

    Ssc::SavedClient* FindClient(Types::U32 node, Types::U32 port)
    {
        for (Ssc::SavedClient& client : Current().saved.clients)
        {
            if (client.active && client.node == node && client.port == port) return &client;
        }

        return nullptr;
    }

    Ssc::SavedClient* ClientFor(Types::U32 node, Types::U32 port)
    {
        Ssc::SavedClient* client = FindClient(node, port);

        if (client) return client;

        for (Ssc::SavedClient& slot : Current().saved.clients)
        {
            if (slot.active) continue;

            slot = {};
            slot.active = 1;
            slot.node = node;
            slot.port = port;
            slot.clientId = Current().saved.nextClientId++;
            return &slot;
        }

        return nullptr;
    }

    void Enqueue(Types::U32 node, Types::U32 port, const Qmi::Message& message)
    {
        State& state = Current();

        if (state.queueCount >= QUEUE_SLOTS || message.bytes.size() > Ssc::MAX_MESSAGE_BYTES)
        {
            ++state.saved.stats.dropped;
            return;
        }

        Ssc::Outbound& slot = state.queue[(state.queueHead + state.queueCount) % QUEUE_SLOTS];
        slot.node = node;
        slot.port = port;
        slot.length = static_cast<Types::U32>(message.bytes.size());
        std::memcpy(slot.bytes, message.bytes.data(), slot.length);
        ++state.queueCount;
    }

    void PutSuid(Protobuf::Buffer& buffer, Types::U32 field, Types::U64 low, Types::U64 high)
    {
        Protobuf::Buffer suid;
        Protobuf::PutFixed64(suid, 1, low);
        Protobuf::PutFixed64(suid, 2, high);
        Protobuf::PutMessage(buffer, field, suid);
    }

    bool BuildIndication(const Ssc::SavedClient& client, Types::U64 low, Types::U64 high, Types::U32 messageId, const Protobuf::Buffer& payload,
                         Types::U64 nowTicks, Qmi::Message& message)
    {
        Protobuf::Buffer event;
        Protobuf::PutFixed32(event, 1, messageId);
        Protobuf::PutFixed64(event, 2, nowTicks);
        Protobuf::PutMessage(event, 3, payload);

        Protobuf::Buffer body;
        PutSuid(body, 1, low, high);
        Protobuf::PutMessage(body, 2, event);

        const Types::U32 size = static_cast<Types::U32>(body.size());
        const Types::U16 id = size > REPORT_PAYLOAD_LIMIT ? QMI_JUMBO_INDICATION : QMI_REPORT_INDICATION;
        Protobuf::Buffer value;

        value.push_back(static_cast<Types::U8>(size));
        value.push_back(static_cast<Types::U8>(size >> 8));
        value.insert(value.end(), body.begin(), body.end());

        Qmi::Begin(message, Qmi::TYPE_INDICATION, 0, id);
        Qmi::AddU64(message, TLV_INDICATION_CLIENT_ID, client.clientId);
        Qmi::AddBytes(message, TLV_INDICATION_PAYLOAD, value.data(), static_cast<Types::U32>(value.size()));
        Qmi::Finish(message);

        return message.bytes.size() <= Ssc::MAX_MESSAGE_BYTES;
    }

    void QueueEvent(const Ssc::SavedClient& client, Types::U64 low, Types::U64 high, Types::U32 messageId, const Protobuf::Buffer& payload,
                    Types::U64 nowTicks)
    {
        Qmi::Message message;

        if (!BuildIndication(client, low, high, messageId, payload, nowTicks, message))
        {
            ++Current().saved.stats.dropped;
            return;
        }

        Enqueue(client.node, client.port, message);
        ++Current().saved.stats.events;
    }

    Protobuf::Buffer ValueString(const char* text)
    {
        Protobuf::Buffer value;
        Protobuf::PutString(value, 2, text);
        return value;
    }

    Protobuf::Buffer ValueFloat(float number)
    {
        Protobuf::Buffer value;
        Protobuf::PutFloat(value, 3, number);
        return value;
    }

    Protobuf::Buffer ValueInt(Types::I64 number)
    {
        Protobuf::Buffer value;
        Protobuf::PutFixed64(value, 4, static_cast<Types::U64>(number));
        return value;
    }

    Protobuf::Buffer ValueBool(bool flag)
    {
        Protobuf::Buffer value;
        Protobuf::PutBool(value, 5, flag);
        return value;
    }

    Protobuf::Buffer ValueRange(float minimum, float maximum)
    {
        Protobuf::Buffer inner;
        Protobuf::PutMessage(inner, 1, ValueFloat(minimum));
        Protobuf::PutMessage(inner, 1, ValueFloat(maximum));

        Protobuf::Buffer value;
        Protobuf::PutMessage(value, 1, inner);
        return value;
    }

    void PutAttribute(Protobuf::Buffer& event, Types::U32 id, const Protobuf::Buffer* values, Types::U32 count)
    {
        Protobuf::Buffer array;

        for (Types::U32 index = 0; index < count; ++index) Protobuf::PutMessage(array, 1, values[index]);

        Protobuf::Buffer attribute;
        Protobuf::PutUInt(attribute, 1, id);
        Protobuf::PutMessage(attribute, 2, array);
        Protobuf::PutMessage(event, 1, attribute);
    }

    void PutAttribute(Protobuf::Buffer& event, Types::U32 id, const Protobuf::Buffer& value)
    {
        PutAttribute(event, id, &value, 1);
    }

    Protobuf::Buffer Attributes(const SensorInfo& sensor)
    {
        Protobuf::Buffer event;

        PutAttribute(event, ATTR_NAME, ValueString(sensor.name));
        PutAttribute(event, ATTR_VENDOR, ValueString(sensor.vendor));
        PutAttribute(event, ATTR_TYPE, ValueString(sensor.dataType));
        PutAttribute(event, ATTR_AVAILABLE, ValueBool(true));
        PutAttribute(event, ATTR_VERSION, ValueInt(1));
        PutAttribute(event, ATTR_API, ValueString(sensor.api));
        PutAttribute(event, ATTR_STREAM_TYPE, ValueInt(sensor.streamType));
        PutAttribute(event, ATTR_PHYSICAL_SENSOR, ValueBool(sensor.physical));
        PutAttribute(event, ATTR_DYNAMIC, ValueBool(false));
        PutAttribute(event, ATTR_HW_ID, ValueInt(0));
        PutAttribute(event, ATTR_RIGID_BODY, ValueInt(0));

        if (!sensor.physical) return event;

        Protobuf::Buffer rates[MAX_RATES];

        for (Types::U32 index = 0; index < sensor.rateCount; ++index) rates[index] = ValueFloat(sensor.rates[index]);

        if (sensor.rateCount) PutAttribute(event, ATTR_RATES, rates, sensor.rateCount);

        PutAttribute(event, ATTR_RESOLUTIONS, ValueFloat(sensor.resolution));
        PutAttribute(event, ATTR_SELECTED_RESOLUTION, ValueFloat(sensor.resolution));
        PutAttribute(event, ATTR_RANGES, ValueRange(sensor.rangeMin, sensor.rangeMax));
        PutAttribute(event, ATTR_SELECTED_RANGE, ValueRange(sensor.rangeMin, sensor.rangeMax));
        PutAttribute(event, ATTR_FIFO_SIZE, ValueInt(sensor.fifoSize));
        PutAttribute(event, ATTR_ACTIVE_CURRENT, ValueInt(sensor.activeCurrent));
        PutAttribute(event, ATTR_SLEEP_CURRENT, ValueInt(1));
        PutAttribute(event, ATTR_OP_MODES, ValueString("NORMAL"));
        PutAttribute(event, ATTR_DRI, ValueBool(true));
        PutAttribute(event, ATTR_STREAM_SYNC, ValueBool(false));
        return event;
    }

    Protobuf::Buffer PhysicalConfig(const SensorInfo& sensor, float rate)
    {
        Protobuf::Buffer event;

        Protobuf::PutFloat(event, 1, rate);
        Protobuf::PutUInt(event, 2, 1);
        Protobuf::PutFloat(event, 3, sensor.rangeMin);
        Protobuf::PutFloat(event, 3, sensor.rangeMax);
        Protobuf::PutFloat(event, 4, sensor.resolution);
        Protobuf::PutString(event, 5, "NORMAL");
        Protobuf::PutUInt(event, 6, sensor.activeCurrent);
        Protobuf::PutBool(event, 7, false);
        Protobuf::PutBool(event, 8, true);
        return event;
    }

    void PutSamples(Protobuf::Buffer& event, const float* values, Types::U32 count)
    {
        for (Types::U32 index = 0; index < count; ++index) Protobuf::PutFloat(event, 1, values[index]);

        Protobuf::PutUInt(event, 2, STATUS_ACCURACY_HIGH);
    }

    Types::U32 Sample(const SensorInfo& sensor, Protobuf::Buffer& event)
    {
        const Ssc::Environment& environment = Current().saved.environment;
        float values[3] = {};

        switch (sensor.kind)
        {
            case Kind::Accel:
                for (Types::U32 axis = 0; axis < 3; ++axis) values[axis] = environment.acceleration[axis] + Noise(0.02f);
                PutSamples(event, values, 3);
                return MSG_SENSOR_EVENT;
            case Kind::Gyro:
                for (Types::U32 axis = 0; axis < 3; ++axis) values[axis] = environment.rotation[axis] + Noise(0.001f);
                PutSamples(event, values, 3);
                return MSG_SENSOR_EVENT;
            case Kind::Mag:
                for (Types::U32 axis = 0; axis < 3; ++axis) values[axis] = environment.magnetic[axis] + Noise(0.2f);
                PutSamples(event, values, 3);
                return MSG_SENSOR_EVENT;
            case Kind::Pressure:
                values[0] = environment.pressure + Noise(0.01f);
                PutSamples(event, values, 1);
                return MSG_SENSOR_EVENT;
            case Kind::Temperature:
                values[0] = environment.temperature;
                PutSamples(event, values, 1);
                return MSG_SENSOR_EVENT;
            case Kind::Light:
                values[0] = environment.light;
                PutSamples(event, values, 1);
                return MSG_SENSOR_EVENT;
            case Kind::Proximity:
                Protobuf::PutUInt(event, 1, environment.near ? PROXIMITY_NEAR : PROXIMITY_FAR);
                Protobuf::PutUInt(event, 2, environment.near ? PROXIMITY_RAW_NEAR : PROXIMITY_RAW_FAR);
                Protobuf::PutUInt(event, 4, STATUS_ACCURACY_HIGH);
                return MSG_PROXIMITY_EVENT;
            case Kind::Calibration:
                for (Types::U32 axis = 0; axis < 3; ++axis) Protobuf::PutFloat(event, 1, 0.0f);
                Protobuf::PutUInt(event, 4, STATUS_ACCURACY_HIGH);
                return MSG_CAL_EVENT;
            case Kind::Registry:
                return 0;
        }

        return 0;
    }

    Ssc::SavedStream* StreamFor(Ssc::SavedClient& client, Types::U32 sensor, bool create)
    {
        for (Ssc::SavedStream& stream : client.streams)
        {
            if (stream.active && stream.sensor == sensor) return &stream;
        }

        if (!create) return nullptr;

        for (Ssc::SavedStream& stream : client.streams)
        {
            if (stream.active) continue;

            stream = {};
            stream.active = 1;
            stream.sensor = sensor;
            return &stream;
        }

        return nullptr;
    }

    void HandleLookup(Ssc::SavedClient& client, const Types::U8* payload, Types::U32 length, Types::U64 nowTicks)
    {
        Protobuf::Field field;
        char dataType[64] = {};

        if (Protobuf::Find(payload, length, 1, field) && field.wire == Protobuf::WIRE_BYTES)
        {
            std::memcpy(dataType, field.data, field.length < sizeof(dataType) - 1 ? field.length : sizeof(dataType) - 1);
        }

        Protobuf::Buffer event;
        Protobuf::PutString(event, 1, dataType);

        Types::U32 matches = 0;

        for (Types::U32 index = 0; index < SENSOR_COUNT; ++index)
        {
            if (dataType[0] && std::strcmp(SENSORS[index].dataType, dataType) != 0) continue;

            PutSuid(event, 2, SensorSuidLow(index), SUID_HIGH);
            ++matches;
        }

        ++Current().saved.stats.lookups;
        LOG_INFO(Log::Category::Device, "ssc: lookup '%s' -> %u sensors", dataType, matches);
        QueueEvent(client, LOOKUP_SUID, LOOKUP_SUID, MSG_SUID_EVENT, event, nowTicks);
    }

    void HandleRegistry(Ssc::SavedClient& client, Types::U32 sensor, Types::U32 messageId, const Types::U8* payload, Types::U32 length,
                        Types::U64 nowTicks)
    {
        Protobuf::Buffer event;

        if (messageId == MSG_REGISTRY_READ_REQ)
        {
            Protobuf::Field field;
            char name[128] = {};

            if (Protobuf::Find(payload, length, 1, field) && field.wire == Protobuf::WIRE_BYTES)
            {
                std::memcpy(name, field.data, field.length < sizeof(name) - 1 ? field.length : sizeof(name) - 1);
            }

            Protobuf::PutString(event, 1, name);
            Protobuf::PutMessage(event, 2, Protobuf::Buffer());
            QueueEvent(client, SensorSuidLow(sensor), SUID_HIGH, MSG_REGISTRY_READ_EVENT, event, nowTicks);
            return;
        }

        if (messageId == MSG_REGISTRY_WRITE_REQ)
        {
            Protobuf::PutUInt(event, 1, 0);
            QueueEvent(client, SensorSuidLow(sensor), SUID_HIGH, MSG_REGISTRY_WRITE_EVENT, event, nowTicks);
        }
    }

    void HandleEnable(Ssc::SavedClient& client, Types::U32 sensor, Types::U32 messageId, const Types::U8* payload, Types::U32 length,
                      Types::U64 nowTicks)
    {
        const SensorInfo& info = SENSORS[sensor];
        Ssc::SavedStream* stream = StreamFor(client, sensor, true);

        if (!stream)
        {
            ++Current().saved.stats.dropped;
            return;
        }

        ++Current().saved.stats.enables;

        if (info.streamType != STREAM_STREAMING)
        {
            stream->onChange = 1;
            stream->emittedSerial = Current().saved.serial - 1;
            return;
        }

        if (info.rateCount == 0) return;

        float rate = info.rates[0];
        Protobuf::Field field;

        if (messageId == MSG_SENSOR_CONFIG && Protobuf::Find(payload, length, 1, field) && field.wire == Protobuf::WIRE_FIXED32)
        {
            rate = Protobuf::AsFloat(field);
        }

        if (!(rate >= info.rates[0])) rate = info.rates[0];
        if (rate > info.rates[info.rateCount - 1]) rate = info.rates[info.rateCount - 1];

        stream->onChange = 0;
        const Types::U64 period = static_cast<Types::U64>(static_cast<double>(Clock::CNTFRQ_HZ) / rate);
        stream->periodTicks = period != 0 ? period : 1ull;
        stream->nextTicks = nowTicks > ~Types::U64(0) - stream->periodTicks ? ~Types::U64(0) : nowTicks + stream->periodTicks;

        QueueEvent(client, SensorSuidLow(sensor), SUID_HIGH, MSG_PHYSICAL_CONFIG_EVENT, PhysicalConfig(info, rate), nowTicks);
        LOG_INFO(Log::Category::Device, "ssc: %s streaming at %.1f Hz for client %llu", info.dataType, rate,
                 static_cast<unsigned long long>(client.clientId));
    }

    void HandleClientRequest(Ssc::SavedClient& client, const Types::U8* data, Types::U32 length, Types::U64 nowTicks)
    {
        Protobuf::Reader reader = Protobuf::Open(data, length);
        Protobuf::Field field;
        Types::U64 low = 0;
        Types::U64 high = 0;
        Types::U32 messageId = 0;
        const Types::U8* payload = nullptr;
        Types::U32 payloadLength = 0;

        while (Protobuf::Next(reader, field))
        {
            if (field.number == 1 && field.wire == Protobuf::WIRE_BYTES)
            {
                Protobuf::Field part;

                if (Protobuf::Find(field.data, field.length, 1, part)) low = part.value;
                if (Protobuf::Find(field.data, field.length, 2, part)) high = part.value;
            }

            if (field.number == 2) messageId = static_cast<Types::U32>(field.value);

            if (field.number == 4 && field.wire == Protobuf::WIRE_BYTES)
            {
                Protobuf::Field part;

                if (Protobuf::Find(field.data, field.length, 2, part) && part.wire == Protobuf::WIRE_BYTES)
                {
                    payload = part.data;
                    payloadLength = part.length;
                }
            }
        }

        if (low == LOOKUP_SUID && high == LOOKUP_SUID)
        {
            if (messageId == MSG_SUID_REQ) HandleLookup(client, payload, payloadLength, nowTicks);
            return;
        }

        Types::U32 sensor = 0;

        if (!SensorBySuid(low, high, sensor))
        {
            ++Current().saved.stats.unknownMessages;
            return;
        }

        if (messageId == MSG_ATTR_REQ)
        {
            const Protobuf::Buffer attributes = Attributes(SENSORS[sensor]);

            ++Current().saved.stats.attributeRequests;
            LOG_INFO(Log::Category::Device, "ssc: attributes for %s (%u bytes) to client %llu", SENSORS[sensor].dataType,
                     static_cast<unsigned>(attributes.size()), static_cast<unsigned long long>(client.clientId));
            QueueEvent(client, low, high, MSG_ATTR_EVENT, attributes, nowTicks);
            return;
        }

        if (SENSORS[sensor].kind == Kind::Registry)
        {
            HandleRegistry(client, sensor, messageId, payload, payloadLength, nowTicks);
            return;
        }

        if (messageId == MSG_SENSOR_CONFIG || messageId == MSG_ON_CHANGE_CONFIG)
        {
            HandleEnable(client, sensor, messageId, payload, payloadLength, nowTicks);
            return;
        }

        if (messageId == MSG_DISABLE_REQ)
        {
            Ssc::SavedStream* stream = StreamFor(client, sensor, false);

            if (stream) *stream = {};

            ++Current().saved.stats.disables;
            return;
        }

        if (messageId == MSG_FLUSH_REQ)
        {
            QueueEvent(client, low, high, MSG_FLUSH_EVENT, Protobuf::Buffer(), nowTicks);
            return;
        }

        ++Current().saved.stats.unknownMessages;
        LOG_INFO(Log::Category::Device, "ssc: unhandled message %u for %s", messageId, SENSORS[sensor].dataType);
    }

    bool EmitDue(Types::U64 nowTicks)
    {
        State& state = Current();

        for (Ssc::SavedClient& client : state.saved.clients)
        {
            if (!client.active) continue;

            for (Ssc::SavedStream& stream : client.streams)
            {
                if (!stream.active) continue;
                if (stream.sensor >= SENSOR_COUNT) continue;

                const bool due = stream.onChange ? stream.emittedSerial != state.saved.serial
                                                 : (stream.nextTicks != ~Types::U64(0) && stream.nextTicks <= nowTicks);

                if (!due) continue;

                if (stream.onChange)
                {
                    stream.emittedSerial = state.saved.serial;
                }
                else
                {
                    const Types::U64 period = stream.periodTicks != 0 ? stream.periodTicks : 1ull;
                    const Types::U64 next = stream.nextTicks > ~Types::U64(0) - period ? ~Types::U64(0) : stream.nextTicks + period;

                    if (next < nowTicks && nowTicks - next > period)
                    {
                        stream.nextTicks = nowTicks > ~Types::U64(0) - period ? ~Types::U64(0) : nowTicks + period;
                    }
                    else
                    {
                        stream.nextTicks = next;
                    }
                }

                Protobuf::Buffer event;
                const Types::U32 messageId = Sample(SENSORS[stream.sensor], event);

                if (messageId == 0) continue;

                QueueEvent(client, SensorSuidLow(stream.sensor), SUID_HIGH, messageId, event, nowTicks);
                return true;
            }
        }

        return false;
    }
}

void Ssc::Reset()
{
    std::lock_guard<std::recursive_mutex> guard(gLock);

    const Environment environment = Current().saved.environment;

    *gState = State();
    gState->saved.nextClientId = 1;
    gState->saved.noise = 0x2545F4914F6CDD1Dull;
    gState->saved.environment = environment;
}

bool Ssc::HandleRequest(Types::U32 node, Types::U32 port, const Types::U8* message, Types::U32 length, Types::U64 nowTicks)
{
    std::lock_guard<std::recursive_mutex> guard(gLock);

    if (!message && length != 0) return false;

    Qmi::Header header = {};

    if (!Qmi::ParseHeader(message, length, header) || header.type != Qmi::TYPE_REQUEST)
    {
        LOG_INFO(Log::Category::Device, "ssc: malformed qmi packet (%u bytes, type %u) from %u:%u", length, length ? message[0] : 0, node, port);
        return false;
    }

    ++Current().saved.stats.requests;

    SavedClient* client = ClientFor(node, port);
    Qmi::Message response;

    Qmi::Begin(response, Qmi::TYPE_RESPONSE, header.transaction, header.message);

    if (header.message != QMI_CLIENT_REQUEST || !client)
    {
        LOG_INFO(Log::Category::Device, "ssc: rejected qmi message 0x%x (%u bytes) from %u:%u", header.message, length, node, port);
        Qmi::AddResult(response, false, QMI_ERROR_INVALID_MESSAGE);
        Qmi::Finish(response);
        Enqueue(node, port, response);
        ++Current().saved.stats.unknownMessages;
        return true;
    }

    Qmi::AddResult(response, true, 0);
    Qmi::AddU64(response, TLV_RESPONSE_CLIENT_ID, client->clientId);
    Qmi::AddU32(response, TLV_RESPONSE_RESULT, 0);
    Qmi::Finish(response);
    Enqueue(node, port, response);

    const Types::U8* value = nullptr;
    Types::U16 valueLength = 0;

    if (!Qmi::FindTlv(message, length, TLV_REQUEST_PAYLOAD, value, valueLength) || valueLength < 2) return true;

    const Types::U32 payloadLength = static_cast<Types::U32>(value[0]) | (static_cast<Types::U32>(value[1]) << 8);

    if (payloadLength + 2 > valueLength) return true;

    HandleClientRequest(*client, value + 2, payloadLength, nowTicks);
    return true;
}

void Ssc::ClientGone(Types::U32 node, Types::U32 port)
{
    std::lock_guard<std::recursive_mutex> guard(gLock);

    SavedClient* client = FindClient(node, port);

    if (client) *client = {};
}

void Ssc::NodeGone(Types::U32 node)
{
    std::lock_guard<std::recursive_mutex> guard(gLock);

    for (SavedClient& client : Current().saved.clients)
    {
        if (client.active && client.node == node) client = {};
    }
}

bool Ssc::NextDue(Types::U64 nowTicks, Outbound& outbound)
{
    std::lock_guard<std::recursive_mutex> guard(gLock);

    State& state = Current();

    if (state.queueCount == 0) EmitDue(nowTicks);
    if (state.queueCount == 0) return false;

    outbound = state.queue[state.queueHead];
    state.queueHead = (state.queueHead + 1) % QUEUE_SLOTS;
    --state.queueCount;
    return true;
}

Ssc::Environment Ssc::CurrentEnvironment()
{
    std::lock_guard<std::recursive_mutex> guard(gLock);

    return Current().saved.environment;
}

void Ssc::SetEnvironment(const Environment& environment)
{
    std::lock_guard<std::recursive_mutex> guard(gLock);

    Current().saved.environment = environment;
    ++Current().saved.serial;
}

Ssc::Stats Ssc::Snapshot()
{
    std::lock_guard<std::recursive_mutex> guard(gLock);

    return Current().saved.stats;
}

void Ssc::SaveState(SavedState& state)
{
    std::lock_guard<std::recursive_mutex> guard(gLock);

    state = Current().saved;
}

bool Ssc::RestoreState(const SavedState& state)
{
    std::lock_guard<std::recursive_mutex> guard(gLock);

    for (const Ssc::SavedClient& client : state.clients)
    {
        if (client.active == 0) continue;

        for (const Ssc::SavedStream& stream : client.streams)
        {
            if (stream.active == 0) continue;
            if (stream.sensor >= SENSOR_COUNT) return false;
            if (stream.onChange == 0 && stream.periodTicks == 0) return false;
        }
    }

    Current().saved = state;
    if (gState->saved.noise == 0) gState->saved.noise = 0x2545F4914F6CDD1Dull;
    gState->queueHead = 0;
    gState->queueCount = 0;
    return true;
}
