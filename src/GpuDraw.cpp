#include "GpuDraw.hpp"

#include "Clock.hpp"
#include "GpuBands.hpp"
#include "GpuDump.hpp"
#include "GpuMetal.hpp"
#include "GpuRegs.hpp"
#include "GpuState.hpp"
#include "GpuSurface.hpp"
#include "GpuTexture.hpp"
#include "Ir3.hpp"
#include "Ir3Isa.hpp"
#include "Log.hpp"

#include "Ir3Msl.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using Decode = GpuState::Decode;
using Output = GpuState::Output;
using Rect = GpuState::Rect;
using Vertex = GpuState::Vertex;
using Triangle = GpuState::Triangle;
using Prefetch = GpuState::Prefetch;
using Setup = GpuState::Setup;

static constexpr Types::U32 NO_LOCATION = 0xFFFFFFFFu;
static constexpr Types::U32 MAX_PROGRAM_UNITS = 0x10000u;
static constexpr Types::U64 MAX_STAGING_BYTES = 256ull * 1024ull * 1024ull;
static constexpr Types::U32 MAX_CPU_DRAW_INDICES = 1u << 22;
static constexpr Types::U64 MAX_CPU_DRAW_JOBS = 2ull << 20;
static constexpr Types::U32 MAX_WORKGROUP_THREADS = 1024u;
static constexpr Types::U64 MAX_COMPUTE_SCRATCH_BYTES = 64ull * 1024ull * 1024ull;
static constexpr Types::U64 MAX_CPU_COMPUTE_GROUPS = 1ull << 20;

struct TargetState
{
    bool enabled;
    GpuSurface::Target target;
    Surface::View view;
    Types::U32 bytes;
    Types::U32 format;
    Types::U32 swap;
    Types::U32 control;
    Types::U32 blend;
    Types::U32 outputRegid;
    bool outputHalf;
    Types::U32 secondRegid;
    bool secondHalf;
    Types::I32 offsetX;
    Types::I32 offsetY;
    Types::U32 samples;
    bool sysmem;
    Rect rect;
    std::vector<Types::U8> pixels;
    std::atomic<bool> dirty;
};

struct SharedTextures
{
    std::mutex mutex;
    GpuTexture::Bound bound[GpuTexture::CACHE_SLOTS];
    Types::U64 boundKey[GpuTexture::CACHE_SLOTS];
    bool boundValid[GpuTexture::CACHE_SLOTS];
    bool boundOk[GpuTexture::CACHE_SLOTS];
};

struct ShaderScope
{
    SharedTextures* shared;
    const GpuMemory::Space* space;
    Types::U64 textures;
    Types::U64 samplers;
    const Types::U64* ubos;
    const Types::U64* bindlessBases;
    Types::U32 windowOffset;
    Types::U64 uavs;
    std::unordered_map<Types::U64, Surface::View>* images;
    bool fragment;
    bool failed;
    GpuTexture::Bound bound[GpuTexture::CACHE_SLOTS];
    Types::U64 boundKey[GpuTexture::CACHE_SLOTS];
    bool boundValid[GpuTexture::CACHE_SLOTS];
};

struct ProgramKey
{
    Types::U64 hash;
};

static GpuDraw::Counters counters;
static std::unordered_map<Types::U64, std::unique_ptr<Ir3::Program>> programs;
static Ir3::Group vertexGroup;
static thread_local Ir3::Group fragmentGroup;
static std::mutex reportMutex;
static Types::U32 failureLog;
static Types::U32 shaderLog;

static const char* const FAILURE_NAMES[GpuDraw::FAILURE_COUNT] = {
    "none", "unsupported primitive", "unsupported index source", "unsupported vertex format", "vertex program unreadable",
    "fragment program unreadable", "vertex shader failed", "fragment shader failed", "render target refused", "multisampling",
    "unsupported blend", "unsupported fragment input", "texture unavailable", "unsupported stencil buffer",
};

static const char* const GEOMETRY_DECLINE_NAMES[GpuDraw::GEOMETRY_DECLINE_COUNT] = {
    "setup kernel unavailable", "not a triangle topology", "empty or output-free draw", "refused earlier in the pass", "targets undecodable",
    "fragment program unreadable", "unsupported fragment input", "stencil buffer missing", "geometry build failed", "metal draw refused", "small draw",
};

static float AsFloat(Types::U32 bits)
{
    float value = 0.0f;

    std::memcpy(&value, &bits, 4u);

    return value;
}

static Types::U32 AsBits(float value)
{
    Types::U32 bits = 0;

    std::memcpy(&bits, &value, 4u);

    return bits;
}

static Types::U64 Join(const Types::U32* regs, Types::U32 low)
{
    return static_cast<Types::U64>(regs[low]) | (static_cast<Types::U64>(regs[low + 1u]) << 32);
}

static bool Fail(GpuDraw::Failure failure, const GpuExec::Draw& draw, Types::U32 detail)
{
    std::lock_guard<std::mutex> lock(reportMutex);

    ++counters.failures[static_cast<Types::U32>(failure)];

    if (failureLog < 32u)
    {
        ++failureLog;

        LOG_WARN(Log::Category::Device, "gpu: submission %u draw %u not rendered: %s (0x%x)", draw.submission, draw.ordinal,
                 FAILURE_NAMES[static_cast<Types::U32>(failure)], detail);
    }

    return false;
}

static Types::U64 HashWords(const Types::U32* words, Types::U32 count, bool merged)
{
    Types::U64 hash = merged ? 0x9E3779B97F4A7C15ull : 0xCBF29CE484222325ull;

    for (Types::U32 index = 0; index < count; ++index)
    {
        hash ^= words[index];
        hash *= 0x100000001B3ull;
    }

    return hash ^ count;
}

static const Ir3::Program* LoadProgram(const GpuMemory::Space& space, Types::U64 base, Types::U32 offset, Types::U32 size, bool merged,
                                       Types::U64& key)
{
    key = 0;

    if (base == 0ull || size == 0u || size > MAX_PROGRAM_UNITS) return nullptr;

    const Types::U32 dwords = size * 32u;

    static thread_local std::vector<Types::U32> words;

    words.resize(dwords);

    if (!GpuMemory::Read(space, base + static_cast<Types::U64>(offset) * 4ull, words.data(), static_cast<Types::U64>(dwords) * 4ull))
    {
        return nullptr;
    }

    key = HashWords(words.data(), dwords, merged);

    auto found = programs.find(key);

    if (found != programs.end()) return found->second.get();

    std::unique_ptr<Ir3::Program> program(new Ir3::Program());

    if (!Ir3::Load(words.data(), dwords, Ir3Isa::GEN_A7XX, merged, *program)) return nullptr;

    const Ir3::Program* loaded = program.get();
    programs.emplace(key, std::move(program));

    return loaded;
}

static void ReportShader(const char* stage, Types::U64 key, const Ir3::Result& result, const GpuExec::Draw& draw)
{
    std::lock_guard<std::mutex> lock(reportMutex);

    ++counters.shaderFailures;

    if (shaderLog >= 32u) return;

    ++shaderLog;

    LOG_WARN(Log::Category::Device, "gpu: submission %u draw %u %s shader %016llx stopped at pc %u (%s): %s (%s)", draw.submission,
             draw.ordinal, stage, static_cast<unsigned long long>(key), result.pc, Ir3Isa::OpName(result.op), Ir3::StatusName(result.status),
             result.reason != nullptr ? result.reason : "no reason");
}

static Rect ReadRect(Types::U32 topLeft, Types::U32 bottomRight)
{
    Rect rect;
    rect.x1 = static_cast<Types::I32>(topLeft & 0xFFFFu);
    rect.y1 = static_cast<Types::I32>((topLeft >> 16) & 0xFFFFu);
    rect.x2 = static_cast<Types::I32>(bottomRight & 0xFFFFu);
    rect.y2 = static_cast<Types::I32>((bottomRight >> 16) & 0xFFFFu);

    return rect;
}

static Rect Intersect(const Rect& a, const Rect& b)
{
    Rect rect;
    rect.x1 = std::max(a.x1, b.x1);
    rect.y1 = std::max(a.y1, b.y1);
    rect.x2 = std::min(a.x2, b.x2);
    rect.y2 = std::min(a.y2, b.y2);

    return rect;
}

static bool Empty(const Rect& rect)
{
    return rect.x2 < rect.x1 || rect.y2 < rect.y1;
}

static bool IsPointPrimitive(Types::U32 primitive)
{
    return primitive == GpuDraw::PRIM_POINTLIST || primitive == GpuDraw::PRIM_POINTLIST_PSIZE;
}

static bool IsLinePrimitive(Types::U32 primitive)
{
    return primitive == GpuDraw::PRIM_LINELIST || primitive == GpuDraw::PRIM_LINESTRIP || primitive == GpuDraw::PRIM_LINELOOP;
}

static bool DecodeSetup(const GpuExec::Context& context, const GpuExec::Draw& draw, Setup& setup)
{
    const Types::U32* regs = context.regs;

    setup.primitive = draw.initiator & 0x3Fu;

    const Types::U32 source = (draw.initiator >> 6) & 3u;

    const bool points = IsPointPrimitive(setup.primitive);
    const bool lines = IsLinePrimitive(setup.primitive);

    if (setup.primitive != GpuDraw::PRIM_TRILIST && setup.primitive != GpuDraw::PRIM_TRISTRIP && setup.primitive != GpuDraw::PRIM_TRIFAN &&
        setup.primitive != GpuDraw::PRIM_RECTLIST && !points && !lines)
    {
        return Fail(GpuDraw::Failure::Primitive, draw, draw.initiator);
    }

    if (points)
    {
        for (Types::U32 index = 0; index < 8u; ++index)
        {
            if (regs[GpuRegs::VPC_VARYING_REPLACE_MODE + index] != 0u) return Fail(GpuDraw::Failure::Primitive, draw, draw.initiator);
        }
    }

    const Types::U32 surface = regs[GpuRegs::GRAS_SU_CNTL];
    const Types::U32 halfWidth = (surface >> 3) & 0xFFu;
    const Types::U32 minmax = regs[GpuRegs::GRAS_SU_POINT_MINMAX];

    setup.alwaysFront = points || lines;
    setup.rectangularLines = ((surface >> 13) & 1u) != 0u;
    setup.lineHalfWidth = static_cast<float>(static_cast<Types::I32>(halfWidth << 24) >> 24) / 4.0f;
    setup.pointSize = static_cast<float>(static_cast<Types::I32>(regs[GpuRegs::GRAS_SU_POINT_SIZE] << 16) >> 16) / 16.0f;
    setup.pointMin = static_cast<float>(minmax & 0xFFFFu) / 16.0f;
    setup.pointMax = static_cast<float>(minmax >> 16) / 16.0f;
    setup.pointSizeLocation = ((regs[GpuRegs::PC_VS_CNTL] >> 8) & 1u) != 0u ? (regs[GpuRegs::VPC_VS_CNTL] >> 16) & 0xFFu : NO_LOCATION;

    if (source != 0u && source != 2u) return Fail(GpuDraw::Failure::IndexSource, draw, draw.initiator);

    setup.indexed = source == 0u;

    const Types::U32 indexSize = (draw.initiator >> 10) & 3u;

    setup.indexBytes = indexSize == 0u ? 1u : (indexSize == 1u ? 2u : 4u);
    setup.decodeCount = std::min((regs[GpuRegs::VFD_CNTL_0] >> 8) & 0x3Fu, GpuDraw::MAX_DECODES);

    for (Types::U32 index = 0; index < setup.decodeCount; ++index)
    {
        const Types::U32 instruction = regs[GpuRegs::VFD_FETCH_INSTR + GpuRegs::VFD_FETCH_INSTR_STRIDE * index];
        const Types::U32 destination = regs[GpuRegs::VFD_DEST_CNTL + index];
        Decode& decode = setup.decodes[index];

        decode.buffer = instruction & 0x1Fu;
        decode.offset = (instruction >> 5) & 0xFFFu;
        decode.instanced = ((instruction >> 17) & 1u) != 0u;
        decode.format = (instruction >> 20) & 0xFFu;
        decode.swap = (instruction >> 28) & 3u;
        decode.normalize = ((instruction >> 31) & 1u) != 0u;
        decode.stepRate = regs[GpuRegs::VFD_FETCH_INSTR + GpuRegs::VFD_FETCH_INSTR_STRIDE * index + 1u];
        decode.mask = destination & 0xFu;
        decode.regid = (destination >> 4) & 0xFFu;
    }

    setup.vertexIdRegid = regs[GpuRegs::VFD_CNTL_1] & 0xFFu;
    setup.instanceIdRegid = (regs[GpuRegs::VFD_CNTL_1] >> 8) & 0xFFu;
    setup.indexOffset = draw.offsetsFromPacket ? draw.vertexOffset : regs[GpuRegs::VFD_INDEX_OFFSET];
    setup.instanceStart = draw.offsetsFromPacket ? draw.firstInstance : regs[GpuRegs::VFD_INSTANCE_START_OFFSET];
    setup.outputCount = std::min(regs[GpuRegs::SP_VS_OUTPUT_CNTL] & 0x3Fu, GpuDraw::MAX_OUTPUTS);
    setup.locationCount = 0u;

    for (Types::U32 index = 0; index < setup.outputCount; ++index)
    {
        const Types::U32 pair = regs[GpuRegs::SP_VS_OUTPUT_REG + index / 2u] >> (16u * (index & 1u));
        const Types::U32 location = (regs[GpuRegs::SP_VS_VPC_DEST_REG + index / 4u] >> (8u * (index & 3u))) & 0xFFu;
        Output& output = setup.outputs[index];

        output.regid = pair & 0xFFu;
        output.mask = (pair >> 8) & 0xFu;
        output.location = location;

        if (location + 4u <= GpuDraw::MAX_LOCATIONS) setup.locationCount = std::max(setup.locationCount, location + 4u);
    }

    setup.positionLocation = (regs[GpuRegs::VPC_VS_CNTL] >> 8) & 0xFFu;

    for (Types::U32 index = 0; index < 6u; ++index) setup.viewport[index] = AsFloat(regs[GpuRegs::GRAS_CL_VIEWPORT_XOFFSET + index]);

    setup.scissor = ReadRect(regs[GpuRegs::GRAS_SC_SCREEN_SCISSOR_TL], regs[GpuRegs::GRAS_SC_SCREEN_SCISSOR_BR]);
    setup.scissor = Intersect(setup.scissor, ReadRect(regs[GpuRegs::GRAS_SC_VIEWPORT_SCISSOR_TL], regs[GpuRegs::GRAS_SC_VIEWPORT_SCISSOR_BR]));
    setup.scissor = Intersect(setup.scissor, ReadRect(regs[GpuRegs::GRAS_SC_WINDOW_SCISSOR_TL], regs[GpuRegs::GRAS_SC_WINDOW_SCISSOR_BR]));
    setup.provokingLast = (regs[GpuRegs::PC_CNTL] & 2u) != 0u;

    const Types::U32 ids1 = regs[GpuRegs::SP_REG_PROG_ID_1];
    const Types::U32 ids2 = regs[GpuRegs::SP_REG_PROG_ID_2];

    setup.ij[0] = ids1 & 0xFFu;
    setup.ij[1] = (ids1 >> 8) & 0xFFu;
    setup.ij[2] = (ids1 >> 16) & 0xFFu;
    setup.ij[3] = (ids1 >> 24) & 0xFFu;
    setup.ij[4] = ids2 & 0xFFu;
    setup.ij[5] = (ids2 >> 8) & 0xFFu;
    setup.fragCoordRegid = (ids2 >> 16) & 0xFFu;
    setup.fragDepthRegid = (ids2 >> 24) & 0xFFu;
    setup.faceRegid = regs[GpuRegs::SP_REG_PROG_ID_0] & 0xFFu;

    for (Types::U32 location = 0; location < GpuDraw::MAX_LOCATIONS; ++location)
    {
        setup.interpMode[location] = (regs[GpuRegs::VPC_VARYING_INTERP_MODE + location / 16u] >> (2u * (location % 16u))) & 3u;
    }

    const Types::U32 prefetch = regs[GpuRegs::SP_PS_INITIAL_TEX_LOAD_CNTL];

    setup.prefetchCount = std::min(prefetch & 7u, GpuDraw::MAX_PREFETCHES);

    for (Types::U32 index = 0; index < setup.prefetchCount; ++index)
    {
        const Types::U32 command = regs[GpuRegs::SP_PS_INITIAL_TEX_LOAD_CMD + index];
        Prefetch& entry = setup.prefetches[index];

        entry.source = command & 0x7Fu;
        entry.sampler = (command >> 7) & 7u;
        entry.texture = (command >> 10) & 7u;
        entry.destination = (command >> 13) & 0x3Fu;
        entry.mask = (command >> 19) & 0xFu;
        entry.half = ((command >> 23) & 1u) != 0u;
        entry.bindless = ((command >> 25) & 1u) != 0u;
        entry.command = (command >> 26) & 0xFu;
        entry.textureIndex = regs[GpuRegs::SP_PS_INITIAL_TEX_INDEX_CMD + index] >> 16;
        entry.samplerIndex = regs[GpuRegs::SP_PS_INITIAL_TEX_INDEX_CMD + index] & 0xFFFFu;
    }

    setup.targetCount = std::min(regs[GpuRegs::RB_PS_MRT_CNTL] & 0xFu, GpuDraw::MAX_TARGETS);
    setup.fragmentDisabled = (regs[GpuRegs::RB_RENDER_CNTL] & 0x80u) != 0u;

    for (Types::U32 index = 0; index < 4u; ++index) setup.blendConstant[index] = AsFloat(regs[GpuRegs::RB_BLEND_CONSTANT_RED_FP32 + index]);

    static constexpr Types::I32 POSITIONS_1[1][2] = { { 128, 128 } };
    static constexpr Types::I32 POSITIONS_2[2][2] = { { 192, 192 }, { 64, 64 } };
    static constexpr Types::I32 POSITIONS_4[4][2] = { { 96, 32 }, { 224, 96 }, { 32, 160 }, { 160, 224 } };

    setup.samples = 1u << (regs[GpuRegs::RB_RAS_MSAA_CNTL] & 3u);

    if (setup.samples > 4u) return Fail(GpuDraw::Failure::Multisample, draw, setup.samples);

    for (Types::U32 sample = 0; sample < 4u; ++sample)
    {
        const Types::I32* position = setup.samples == 4u ? POSITIONS_4[sample] : (setup.samples == 2u ? POSITIONS_2[sample & 1u] : POSITIONS_1[0]);

        setup.sampleX[sample] = position[0];
        setup.sampleY[sample] = position[1];
    }

    setup.frontClockwise = ((regs[GpuRegs::GRAS_SU_CNTL] >> 2) & 1u) != 0u;
    setup.cullFront = (regs[GpuRegs::GRAS_SU_CNTL] & 1u) != 0u;
    setup.cullBack = ((regs[GpuRegs::GRAS_SU_CNTL] >> 1) & 1u) != 0u;
    setup.polygonOffset = ((regs[GpuRegs::GRAS_SU_CNTL] >> 11) & 1u) != 0u;
    setup.polygonOffsetScale = AsFloat(regs[GpuRegs::GRAS_SU_POLY_OFFSET_SCALE]);
    setup.polygonOffsetUnits = AsFloat(regs[GpuRegs::GRAS_SU_POLY_OFFSET_OFFSET]);
    setup.polygonOffsetClamp = AsFloat(regs[GpuRegs::GRAS_SU_POLY_OFFSET_OFFSET_CLAMP]);
    setup.depthControl = regs[GpuRegs::RB_DEPTH_CNTL];
    setup.depthFormat = regs[GpuRegs::RB_DEPTH_BUFFER_INFO] & 7u;
    setup.depthOutputRegid = (regs[GpuRegs::SP_PS_OUTPUT_CNTL] >> 8) & 0xFFu;
    setup.depthClampMin = AsFloat(regs[GpuRegs::RB_VIEWPORT_ZCLAMP_MIN]);
    setup.depthClampMax = AsFloat(regs[GpuRegs::RB_VIEWPORT_ZCLAMP_MAX]);
    setup.stencilControl = regs[GpuRegs::RB_STENCIL_CNTL];
    setup.stencilReference = regs[GpuRegs::RB_STENCIL_REF_CNTL];
    setup.stencilMask = regs[GpuRegs::RB_STENCIL_MASK];
    setup.stencilWriteMask = regs[GpuRegs::RB_STENCIL_WRITE_MASK];

    setup.vsTextures = Join(regs, GpuRegs::SP_VS_TEXMEMOBJ_BASE);
    setup.vsSamplers = Join(regs, GpuRegs::SP_VS_SAMPLER_BASE);
    setup.psTextures = Join(regs, GpuRegs::SP_PS_TEXMEMOBJ_BASE);
    setup.psSamplers = Join(regs, GpuRegs::SP_PS_SAMPLER_BASE);

    std::memcpy(setup.vsUbos, context.ubos[GpuExec::STAGE_VS], sizeof(setup.vsUbos));
    std::memcpy(setup.psUbos, context.ubos[GpuExec::STAGE_PS], sizeof(setup.psUbos));

    for (Types::U32 set = 0; set < GpuExec::BINDLESS_SETS; ++set)
    {
        setup.bindlessBases[set] = Join(regs, GpuRegs::SP_GFX_BINDLESS_BASE + set * 2u);
    }

    setup.textureWindowOffset = regs[GpuRegs::TPL1_WINDOW_OFFSET];

    return true;
}

enum class Numeric : Types::U8
{
    Unorm,
    Snorm,
    Uint,
    Sint,
    Float,
    Fixed
};

struct VertexFormat
{
    Types::U32 format;
    Types::U32 components;
    Types::U32 bits;
    Numeric numeric;
    bool packed;
};

static constexpr VertexFormat VERTEX_FORMATS[] = {
    { GpuRegs::FMT6_8_UNORM, 1u, 8u, Numeric::Unorm, false },
    { GpuRegs::FMT6_8_SNORM, 1u, 8u, Numeric::Snorm, false },
    { GpuRegs::FMT6_8_UINT, 1u, 8u, Numeric::Uint, false },
    { GpuRegs::FMT6_8_SINT, 1u, 8u, Numeric::Sint, false },
    { GpuRegs::FMT6_8_8_UNORM, 2u, 8u, Numeric::Unorm, false },
    { GpuRegs::FMT6_8_8_SNORM, 2u, 8u, Numeric::Snorm, false },
    { GpuRegs::FMT6_8_8_UINT, 2u, 8u, Numeric::Uint, false },
    { GpuRegs::FMT6_8_8_SINT, 2u, 8u, Numeric::Sint, false },
    { GpuRegs::FMT6_8_8_8_UNORM, 3u, 8u, Numeric::Unorm, false },
    { GpuRegs::FMT6_8_8_8_SNORM, 3u, 8u, Numeric::Snorm, false },
    { GpuRegs::FMT6_8_8_8_UINT, 3u, 8u, Numeric::Uint, false },
    { GpuRegs::FMT6_8_8_8_SINT, 3u, 8u, Numeric::Sint, false },
    { GpuRegs::FMT6_8_8_8_8_UNORM, 4u, 8u, Numeric::Unorm, false },
    { GpuRegs::FMT6_8_8_8_8_SNORM, 4u, 8u, Numeric::Snorm, false },
    { GpuRegs::FMT6_8_8_8_8_UINT, 4u, 8u, Numeric::Uint, false },
    { GpuRegs::FMT6_8_8_8_8_SINT, 4u, 8u, Numeric::Sint, false },
    { GpuRegs::FMT6_16_UNORM, 1u, 16u, Numeric::Unorm, false },
    { GpuRegs::FMT6_16_SNORM, 1u, 16u, Numeric::Snorm, false },
    { GpuRegs::FMT6_16_FLOAT, 1u, 16u, Numeric::Float, false },
    { GpuRegs::FMT6_16_UINT, 1u, 16u, Numeric::Uint, false },
    { GpuRegs::FMT6_16_SINT, 1u, 16u, Numeric::Sint, false },
    { GpuRegs::FMT6_16_16_UNORM, 2u, 16u, Numeric::Unorm, false },
    { GpuRegs::FMT6_16_16_SNORM, 2u, 16u, Numeric::Snorm, false },
    { GpuRegs::FMT6_16_16_FLOAT, 2u, 16u, Numeric::Float, false },
    { GpuRegs::FMT6_16_16_UINT, 2u, 16u, Numeric::Uint, false },
    { GpuRegs::FMT6_16_16_SINT, 2u, 16u, Numeric::Sint, false },
    { GpuRegs::FMT6_16_16_16_UNORM, 3u, 16u, Numeric::Unorm, false },
    { GpuRegs::FMT6_16_16_16_SNORM, 3u, 16u, Numeric::Snorm, false },
    { GpuRegs::FMT6_16_16_16_FLOAT, 3u, 16u, Numeric::Float, false },
    { GpuRegs::FMT6_16_16_16_UINT, 3u, 16u, Numeric::Uint, false },
    { GpuRegs::FMT6_16_16_16_SINT, 3u, 16u, Numeric::Sint, false },
    { GpuRegs::FMT6_16_16_16_16_UNORM, 4u, 16u, Numeric::Unorm, false },
    { GpuRegs::FMT6_16_16_16_16_SNORM, 4u, 16u, Numeric::Snorm, false },
    { GpuRegs::FMT6_16_16_16_16_FLOAT, 4u, 16u, Numeric::Float, false },
    { GpuRegs::FMT6_16_16_16_16_UINT, 4u, 16u, Numeric::Uint, false },
    { GpuRegs::FMT6_16_16_16_16_SINT, 4u, 16u, Numeric::Sint, false },
    { GpuRegs::FMT6_32_UNORM, 1u, 32u, Numeric::Unorm, false },
    { GpuRegs::FMT6_32_SNORM, 1u, 32u, Numeric::Snorm, false },
    { GpuRegs::FMT6_32_FLOAT, 1u, 32u, Numeric::Float, false },
    { GpuRegs::FMT6_32_UINT, 1u, 32u, Numeric::Uint, false },
    { GpuRegs::FMT6_32_SINT, 1u, 32u, Numeric::Sint, false },
    { GpuRegs::FMT6_32_FIXED, 1u, 32u, Numeric::Fixed, false },
    { GpuRegs::FMT6_32_32_UNORM, 2u, 32u, Numeric::Unorm, false },
    { GpuRegs::FMT6_32_32_SNORM, 2u, 32u, Numeric::Snorm, false },
    { GpuRegs::FMT6_32_32_FLOAT, 2u, 32u, Numeric::Float, false },
    { GpuRegs::FMT6_32_32_UINT, 2u, 32u, Numeric::Uint, false },
    { GpuRegs::FMT6_32_32_SINT, 2u, 32u, Numeric::Sint, false },
    { GpuRegs::FMT6_32_32_FIXED, 2u, 32u, Numeric::Fixed, false },
    { GpuRegs::FMT6_32_32_32_UNORM, 3u, 32u, Numeric::Unorm, false },
    { GpuRegs::FMT6_32_32_32_SNORM, 3u, 32u, Numeric::Snorm, false },
    { GpuRegs::FMT6_32_32_32_FLOAT, 3u, 32u, Numeric::Float, false },
    { GpuRegs::FMT6_32_32_32_UINT, 3u, 32u, Numeric::Uint, false },
    { GpuRegs::FMT6_32_32_32_SINT, 3u, 32u, Numeric::Sint, false },
    { GpuRegs::FMT6_32_32_32_FIXED, 3u, 32u, Numeric::Fixed, false },
    { GpuRegs::FMT6_32_32_32_32_UNORM, 4u, 32u, Numeric::Unorm, false },
    { GpuRegs::FMT6_32_32_32_32_SNORM, 4u, 32u, Numeric::Snorm, false },
    { GpuRegs::FMT6_32_32_32_32_FLOAT, 4u, 32u, Numeric::Float, false },
    { GpuRegs::FMT6_32_32_32_32_UINT, 4u, 32u, Numeric::Uint, false },
    { GpuRegs::FMT6_32_32_32_32_SINT, 4u, 32u, Numeric::Sint, false },
    { GpuRegs::FMT6_32_32_32_32_FIXED, 4u, 32u, Numeric::Fixed, false },
    { GpuRegs::FMT6_10_10_10_2_UNORM, 4u, 32u, Numeric::Unorm, true },
    { GpuRegs::FMT6_10_10_10_2_SNORM, 4u, 32u, Numeric::Snorm, true },
    { GpuRegs::FMT6_10_10_10_2_UINT, 4u, 32u, Numeric::Uint, true },
    { GpuRegs::FMT6_10_10_10_2_SINT, 4u, 32u, Numeric::Sint, true },
};

static constexpr Types::U32 PACKED_WIDTHS[4] = { 10u, 10u, 10u, 2u };
static constexpr Types::U32 SWAPS[4][4] = { { 0u, 1u, 2u, 3u }, { 2u, 1u, 0u, 3u }, { 1u, 2u, 3u, 0u }, { 3u, 2u, 1u, 0u } };
static constexpr double FIXED_SCALE = 65536.0;
static constexpr Types::U16 FACE_FRONT = 0u;
static constexpr Types::U16 FACE_BACK = 0xFFFFu;
static constexpr Types::U64 BINDLESS_SIZE_MASK = 3ull;
static constexpr Types::U64 TEXTURE_DESCRIPTOR_BYTES = 64ull;
static constexpr Types::U32 COMPUTE_SHARED_BYTES = 32768u;
static constexpr Types::U64 SAMPLER_DESCRIPTOR_BYTES = 16ull;
static constexpr Types::U32 DESC_MODE_BINDLESS_A1_UNIFORM = 1u;
static constexpr Types::U32 DESC_MODE_BINDLESS_NONUNIFORM = 2u;
static constexpr Types::U32 DESC_MODE_BINDLESS_A1_NONUNIFORM = 3u;
static constexpr Types::U32 BINDLESS_A1_BASE_MASK = 7u;
static constexpr Types::U32 BINDLESS_A1_INDEX_SHIFT = 3u;
static constexpr Types::U32 DESC_MODE_BINDLESS_UNIFORM = 5u;
static constexpr Types::U32 DESC_MODE_BINDLESS_IMM = 6u;
static constexpr Types::U32 DESC_MODE_BINDLESS_A1_IMM = 7u;
static constexpr Types::U64 UBO_ADDRESS_MASK = (1ull << 49) - 1ull;
static constexpr Types::U32 UBO_SIZE_SHIFT = 49u;
static constexpr Types::U64 UBO_SIZE_UNIT = 16ull;

static const VertexFormat* FindVertexFormat(Types::U32 format)
{
    for (const VertexFormat& entry : VERTEX_FORMATS)
    {
        if (entry.format == format) return &entry;
    }

    return nullptr;
}

static Types::U32 ComponentBits(const VertexFormat& format, Types::U32 component)
{
    return format.packed ? PACKED_WIDTHS[component] : format.bits;
}

static Types::U32 RawComponent(const VertexFormat& format, const Types::U8* data, Types::U32 component)
{
    if (format.packed)
    {
        Types::U32 word = 0;
        Types::U32 shift = 0;

        std::memcpy(&word, data, 4u);

        for (Types::U32 index = 0; index < component; ++index) shift += PACKED_WIDTHS[index];

        return (word >> shift) & ((1u << PACKED_WIDTHS[component]) - 1u);
    }

    const Types::U32 bytes = format.bits / 8u;
    Types::U32 value = 0;

    std::memcpy(&value, data + component * bytes, bytes);

    return value;
}

static Types::U32 ConvertComponent(const VertexFormat& format, Types::U32 raw, Types::U32 bits, bool toFloat)
{
    const Types::U64 range = (1ull << bits) - 1ull;
    const Types::I64 signedRaw = bits == 32u ? static_cast<Types::I32>(raw)
                                             : (static_cast<Types::I64>(raw) ^ (1ll << (bits - 1u))) - (1ll << (bits - 1u));

    switch (format.numeric)
    {
        case Numeric::Float:
            return bits == 16u ? AsBits(Ir3::HalfToFloat(static_cast<Types::U16>(raw))) : raw;
        case Numeric::Fixed:
            return AsBits(static_cast<float>(static_cast<double>(static_cast<Types::I32>(raw)) / FIXED_SCALE));
        case Numeric::Unorm:
            return toFloat ? AsBits(static_cast<float>(static_cast<double>(raw) / static_cast<double>(range))) : raw;
        case Numeric::Snorm:
            return toFloat ? AsBits(static_cast<float>(std::max(static_cast<double>(signedRaw) / static_cast<double>(range >> 1), -1.0)))
                           : static_cast<Types::U32>(signedRaw);
        case Numeric::Uint:
            return toFloat ? AsBits(static_cast<float>(raw)) : raw;
        case Numeric::Sint:
            return toFloat ? AsBits(static_cast<float>(signedRaw)) : static_cast<Types::U32>(signedRaw);
    }

    return raw;
}

static bool FetchAttribute(const Decode& decode, const Types::U8* data, Types::U32 out[4])
{
    const VertexFormat* format = FindVertexFormat(decode.format);

    if (format == nullptr) return false;

    const bool toFloat = decode.normalize || format->numeric == Numeric::Float || format->numeric == Numeric::Fixed;
    Types::U32 values[4] = { 0u, 0u, 0u, toFloat ? AsBits(1.0f) : 1u };

    for (Types::U32 component = 0; component < format->components; ++component)
    {
        values[component] = ConvertComponent(*format, RawComponent(*format, data, component), ComponentBits(*format, component), toFloat);
    }

    for (Types::U32 component = 0; component < 4u; ++component) out[component] = values[SWAPS[decode.swap & 3u][component]];

    return true;
}

static Types::U32 FormatBytes(Types::U32 format)
{
    const VertexFormat* entry = FindVertexFormat(format);

    if (entry == nullptr) return 0u;

    return entry->packed ? 4u : entry->components * entry->bits / 8u;
}

static bool QuadDerivatives(const Ir3::SampleRequest& request, Types::U32 lane, float width, float height, bool half, float& lod)
{
    const Types::U32 quad = lane & ~3u;

    lod = 0.0f;

    if ((request.laneMask >> quad & 0x7ull) != 0x7ull) return false;

    float u[3];
    float v[3];

    for (Types::U32 index = 0; index < 3u; ++index)
    {
        const Types::U32 at = quad + index;

        u[index] = half ? Ir3::HalfToFloat(request.src1[0][at]) : AsFloat(request.src1[0][at]);
        v[index] = half ? Ir3::HalfToFloat(request.src1[1][at]) : AsFloat(request.src1[1][at]);
    }

    const float dudx = (u[1] - u[0]) * width;
    const float dvdx = (v[1] - v[0]) * height;
    const float dudy = (u[2] - u[0]) * width;
    const float dvdy = (v[2] - v[0]) * height;
    const float rho = std::max(std::sqrt(dudx * dudx + dvdx * dvdx), std::sqrt(dudy * dudy + dvdy * dvdy));

    lod = rho > 0.0f ? std::log2(rho) : -128.0f;

    return true;
}

static GpuTexture::Bound* BindTexture(ShaderScope& scope, Types::U64 textureIova, Types::U64 samplerIova)
{
    const Types::U64 key = textureIova ^ (samplerIova * 0x9E3779B97F4A7C15ull);
    const Types::U32 slot = static_cast<Types::U32>((key ^ (key >> 29)) % GpuTexture::CACHE_SLOTS);

    if (scope.boundValid[slot] && scope.boundKey[slot] == key) return scope.bound[slot].open ? &scope.bound[slot] : nullptr;

    scope.boundValid[slot] = true;
    scope.boundKey[slot] = key;

    if (scope.shared == nullptr)
    {
        if (!GpuTexture::Bind(*scope.space, textureIova, samplerIova, scope.windowOffset, scope.bound[slot])) return nullptr;

        return &scope.bound[slot];
    }

    SharedTextures& shared = *scope.shared;
    std::lock_guard<std::mutex> lock(shared.mutex);

    if (!shared.boundValid[slot] || shared.boundKey[slot] != key)
    {
        shared.boundValid[slot] = true;
        shared.boundKey[slot] = key;
        shared.boundOk[slot] = GpuTexture::Bind(*scope.space, textureIova, samplerIova, scope.windowOffset, shared.bound[slot]);
    }

    scope.bound[slot] = shared.bound[slot];

    return shared.boundOk[slot] ? &scope.bound[slot] : nullptr;
}

static bool DescriptorIovas(const ShaderScope& scope, const Ir3::SampleRequest& request, Types::U32 lane, Types::U64& textureIova,
                            Types::U64& samplerIova)
{
    if (!request.bindless)
    {
        if (request.indirect) return false;

        textureIova = scope.textures + static_cast<Types::U64>(request.texIndex) * TEXTURE_DESCRIPTOR_BYTES;
        samplerIova = scope.samplers + static_cast<Types::U64>(request.sampIndex) * SAMPLER_DESCRIPTOR_BYTES;

        return true;
    }

    if (request.base >= GpuExec::BINDLESS_SETS || scope.bindlessBases == nullptr) return false;

    const Types::U32 mode = request.instr->descMode;
    Types::U32 texture = request.texIndex;
    Types::U32 sampler = request.sampIndex;
    Types::U32 samplerBase = request.base;

    if (mode == DESC_MODE_BINDLESS_A1_IMM)
    {
        samplerBase = request.a1[lane] & BINDLESS_A1_BASE_MASK;

        if (request.instr->gen >= 7u) sampler = request.a1[lane] >> BINDLESS_A1_INDEX_SHIFT;
        else texture = request.a1[lane] >> BINDLESS_A1_INDEX_SHIFT;
    }
    else if (mode == DESC_MODE_BINDLESS_A1_UNIFORM || mode == DESC_MODE_BINDLESS_A1_NONUNIFORM)
    {
        samplerBase = request.a1[lane] & BINDLESS_A1_BASE_MASK;
        texture = request.indirectValue[lane] & 0xFFFFu;
        sampler = request.indirectValue[lane] >> 16;
    }
    else if (mode == DESC_MODE_BINDLESS_UNIFORM || mode == DESC_MODE_BINDLESS_NONUNIFORM)
    {
        texture = request.indirectValue[lane] & 0xFFFFu;
        sampler = request.indirectValue[lane] >> 16;
    }
    else if (mode != DESC_MODE_BINDLESS_IMM)
    {
        return false;
    }

    if (samplerBase >= GpuExec::BINDLESS_SETS) return false;

    const Types::U64 textureSet = scope.bindlessBases[request.base];
    const Types::U64 samplerSet = scope.bindlessBases[samplerBase];

    textureIova = (textureSet & ~BINDLESS_SIZE_MASK) + static_cast<Types::U64>(texture) * ((2ull << (textureSet & BINDLESS_SIZE_MASK)) * 4ull);
    samplerIova = (samplerSet & ~BINDLESS_SIZE_MASK) + static_cast<Types::U64>(sampler) * ((2ull << (samplerSet & BINDLESS_SIZE_MASK)) * 4ull);

    return true;
}

static bool SampleCallback(void* opaque, const Ir3::SampleRequest& request, Ir3::SampleResult& result)
{
    ShaderScope& scope = *static_cast<ShaderScope*>(opaque);
    const Ir3Isa::Op op = request.op;

    const bool fetch = op == Ir3Isa::Op::Isam || op == Ir3Isa::Op::Isaml;

    const bool gather = op == Ir3Isa::Op::Gather4r || op == Ir3Isa::Op::Gather4g || op == Ir3Isa::Op::Gather4b || op == Ir3Isa::Op::Gather4a;

    if (op != Ir3Isa::Op::Sam && op != Ir3Isa::Op::Samb && op != Ir3Isa::Op::Saml && !fetch && !gather) return false;
    if (request.src1Count < 2u) return false;

    const bool resultHalf = Ir3Isa::TypeIsHalf(request.type);

    if (fetch)
    {
        for (Types::U32 lane = 0; lane < request.laneCount; ++lane)
        {
            if (((request.laneMask >> lane) & 1ull) == 0ull) continue;

            Types::U64 textureIova = 0;
            Types::U64 samplerIova = 0;

            if (!DescriptorIovas(scope, request, lane, textureIova, samplerIova)) return false;

            GpuTexture::Bound* bound = BindTexture(scope, textureIova, samplerIova);

            if (bound == nullptr)
            {
                scope.failed = true;

                return false;
            }

            const auto integer = [&](Types::U32 value) {
                return request.srcHalf ? static_cast<Types::I32>(static_cast<Types::I16>(value & 0xFFFFu)) : static_cast<Types::I32>(value);
            };
            const Types::U32 level = op == Ir3Isa::Op::Isaml && request.src2Count > 0u ? static_cast<Types::U32>(integer(request.src2[0][lane])) : 0u;
            const bool integerResult = request.type != Ir3Isa::TYPE_F16 && request.type != Ir3Isa::TYPE_F32;
            float rgba[4];
            Types::U32 integers[4];

            if (request.instr->svFlag)
            {
                const Types::I64 index = static_cast<Types::I64>(integer(request.src1[0][lane])) + request.immOffset;

                if (!GpuTexture::FetchElements(*bound, index, resultHalf ? 2u : 4u, integers))
                {
                    scope.failed = true;

                    return false;
                }

                for (Types::U32 component = 0; component < 4u; ++component) result.value[component][lane] = integers[component];

                continue;
            }

            const bool layered = (request.instr->is3d || request.instr->isArray) && request.src1Count > 2u;
            const Types::I32 z = layered ? integer(request.src1[2][lane]) : 0;

            if (!GpuTexture::Fetch(*bound, integer(request.src1[0][lane]), integer(request.src1[1][lane]), z, level, rgba, integers))
            {
                scope.failed = true;

                return false;
            }

            for (Types::U32 component = 0; component < 4u; ++component)
            {
                if (integerResult) result.value[component][lane] = resultHalf ? (integers[component] & 0xFFFFu) : integers[component];
                else result.value[component][lane] = resultHalf ? Ir3::FloatToHalf(rgba[component], 0u, false) : AsBits(rgba[component]);
            }
        }

        return true;
    }

    for (Types::U32 lane = 0; lane < request.laneCount; ++lane)
    {
        if (((request.laneMask >> lane) & 1ull) == 0ull) continue;

        Types::U64 textureIova = 0;
        Types::U64 samplerIova = 0;

        if (!DescriptorIovas(scope, request, lane, textureIova, samplerIova)) return false;

        GpuTexture::Bound* bound = BindTexture(scope, textureIova, samplerIova);

        if (bound == nullptr)
        {
            scope.failed = true;

            return false;
        }

        const float width = static_cast<float>(bound->descriptor.desc.width);
        const float height = static_cast<float>(bound->descriptor.desc.height);
        const float s = request.srcHalf ? Ir3::HalfToFloat(request.src1[0][lane]) : AsFloat(request.src1[0][lane]);
        const float t = request.srcHalf ? Ir3::HalfToFloat(request.src1[1][lane]) : AsFloat(request.src1[1][lane]);
        float lod = 0.0f;
        float extra = 0.0f;

        if (request.src2Count > 0u) extra = request.srcHalf ? Ir3::HalfToFloat(request.src2[0][lane]) : AsFloat(request.src2[0][lane]);

        if (op == Ir3Isa::Op::Saml) lod = extra;
        else
        {
            if (scope.fragment) QuadDerivatives(request, lane, width, height, request.srcHalf, lod);
            if (op == Ir3Isa::Op::Samb) lod += extra;
        }

        const bool layered = (request.instr->is3d || request.instr->isArray) && request.src1Count > 2u;
        const float r = !layered ? 0.0f : (request.srcHalf ? Ir3::HalfToFloat(request.src1[2][lane]) : AsFloat(request.src1[2][lane]));
        const bool cubeArray = request.instr->is3d && request.instr->isArray && request.src1Count > 3u;
        const float a = !cubeArray ? 0.0f : (request.srcHalf ? Ir3::HalfToFloat(request.src1[3][lane]) : AsFloat(request.src1[3][lane]));
        float rgba[4];

        const Types::U32 component = static_cast<Types::U32>(op) - static_cast<Types::U32>(Ir3Isa::Op::Gather4r);
        const bool sampled = gather ? GpuTexture::Gather(*bound, s, t, r, a, component, rgba) : GpuTexture::Sample(*bound, s, t, r, a, lod, rgba);

        if (!sampled)
        {
            scope.failed = true;

            return false;
        }

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            result.value[component][lane] = resultHalf ? Ir3::FloatToHalf(rgba[component], 0u, false) : AsBits(rgba[component]);
        }
    }

    return true;
}

static bool ReadGlobalCallback(void* opaque, Types::U64 iova, void* out, Types::U32 bytes)
{
    const ShaderScope& scope = *static_cast<const ShaderScope*>(opaque);

    return GpuMemory::Read(*scope.space, iova, out, bytes);
}

static bool WriteGlobalCallback(void* opaque, Types::U64 iova, const void* data, Types::U32 bytes)
{
    const ShaderScope& scope = *static_cast<const ShaderScope*>(opaque);

    return GpuMemory::Write(*scope.space, iova, data, bytes);
}

static bool BindlessIova(const ShaderScope& scope, Types::U32 base, Types::U32 index, Types::U64& iova)
{
    if (base >= GpuExec::BINDLESS_SETS || scope.bindlessBases == nullptr) return false;

    const Types::U64 set = scope.bindlessBases[base];
    const Types::U64 stride = (2ull << (set & BINDLESS_SIZE_MASK)) * 4ull;

    iova = (set & ~BINDLESS_SIZE_MASK) + static_cast<Types::U64>(index) * stride;

    return true;
}

static bool UboDescriptor(const ShaderScope& scope, bool bindless, Types::U32 base, Types::U32 index, Types::U64& descriptor)
{
    if (!bindless)
    {
        if (index >= GpuExec::UBO_SLOTS || scope.ubos == nullptr) return false;

        descriptor = scope.ubos[index];

        return true;
    }

    if (base >= GpuExec::BINDLESS_SETS || scope.bindlessBases == nullptr) return false;

    const Types::U64 set = scope.bindlessBases[base];
    const Types::U64 stride = (2ull << (set & BINDLESS_SIZE_MASK)) * 4ull;
    Types::U32 words[2] = {};

    if (!GpuMemory::Read(*scope.space, (set & ~BINDLESS_SIZE_MASK) + static_cast<Types::U64>(index) * stride, words, sizeof(words))) return false;

    descriptor = static_cast<Types::U64>(words[0]) | (static_cast<Types::U64>(words[1]) << 32);

    return true;
}

static bool ReadUboCallback(void* opaque, bool bindless, Types::U32 base, Types::U32 index, Types::U32 byteOffset, Types::U32* out,
                            Types::U32 dwords)
{
    const ShaderScope& scope = *static_cast<const ShaderScope*>(opaque);
    Types::U64 descriptor = 0;

    if (!UboDescriptor(scope, bindless, base, index, descriptor)) return false;

    const Types::U64 address = descriptor & UBO_ADDRESS_MASK;
    const Types::U64 size = (descriptor >> UBO_SIZE_SHIFT) * UBO_SIZE_UNIT;

    for (Types::U32 dword = 0; dword < dwords; ++dword)
    {
        const Types::U64 offset = static_cast<Types::U64>(byteOffset) + dword * 4ull;

        out[dword] = 0u;

        if (address == 0u || offset + 4ull > size) continue;
        if (!GpuMemory::Read(*scope.space, address + offset, out + dword, 4ull)) return false;
    }

    return true;
}

static void InitScope(ShaderScope& scope, const GpuMemory::Space& space, Types::U64 textures, Types::U64 samplers, const Setup& setup,
                      const Types::U64* ubos, bool fragment, SharedTextures* shared)
{
    scope.ubos = ubos;
    scope.bindlessBases = setup.bindlessBases;
    scope.windowOffset = setup.textureWindowOffset;
    scope.shared = shared;
    scope.space = &space;
    scope.textures = textures;
    scope.samplers = samplers;
    scope.fragment = fragment;
    scope.failed = false;
    scope.uavs = 0u;
    scope.images = nullptr;

    for (Types::U32 slot = 0; slot < GpuTexture::CACHE_SLOTS; ++slot) scope.boundValid[slot] = false;
}

static Ir3::Environment MakeEnvironment(std::vector<Types::U32>& consts, ShaderScope& scope, Types::U32 booleanMask)
{
    Ir3::Environment environment = {};
    environment.consts = consts.data();
    environment.constCount = static_cast<Types::U32>(consts.size());
    environment.varyings = nullptr;
    environment.varyingCount = 0u;
    environment.localMemory = nullptr;
    environment.localSize = 0u;
    environment.privateMemory = nullptr;
    environment.privateStride = 0u;
    environment.stepLimit = 0u;
    environment.booleanCfMask = booleanMask;
    environment.skipPreamble = false;
    environment.callbacks.opaque = &scope;
    environment.callbacks.sample = SampleCallback;
    environment.callbacks.readUbo = ReadUboCallback;
    environment.callbacks.readGlobal = ReadGlobalCallback;
    environment.callbacks.writeGlobal = WriteGlobalCallback;

    return environment;
}

static bool ImageDescriptor(const ShaderScope& scope, const Ir3::ImageAccess& access, GpuTexture::Descriptor& descriptor)
{
    Types::U64 iova = scope.uavs + static_cast<Types::U64>(access.index) * TEXTURE_DESCRIPTOR_BYTES;

    if (access.bindless && !BindlessIova(scope, access.base, access.index, iova)) return false;
    if (!access.bindless && scope.uavs == 0u) return false;

    Types::U32 words[GpuTexture::DESCRIPTOR_DWORDS] = {};

    if (!GpuMemory::Read(*scope.space, iova, words, sizeof(words))) return false;

    GpuTexture::DecodeDescriptor(words, descriptor);

    return descriptor.desc.address != 0u;
}

static Surface::View* ImageView(ShaderScope& scope, const GpuTexture::Descriptor& descriptor)
{
    if (scope.images == nullptr) return nullptr;

    const Types::U64 key = descriptor.desc.address ^ (descriptor.desc.flagAddress << 7) ^ (static_cast<Types::U64>(descriptor.desc.format) << 56) ^
                           (static_cast<Types::U64>(descriptor.desc.width) << 32) ^ (static_cast<Types::U64>(descriptor.desc.height) << 44);
    const auto found = scope.images->find(key);

    if (found != scope.images->end()) return &found->second;

    GpuSurface::Target target = {};
    Surface::View view;

    target.desc = descriptor.desc;
    target.gmem = false;

    if (!GpuSurface::Open(target, *scope.space, view, "compute image")) return nullptr;

    return &scope.images->emplace(key, view).first->second;
}

static bool AtomicOperation(Ir3Isa::Op op)
{
    return op != Ir3Isa::Op::LdibB && op != Ir3Isa::Op::StibB && op != Ir3Isa::Op::ResinfoB;
}

static Types::U32 AtomicResult(Ir3Isa::Op op, Types::U32 type, Types::U32 old, const Types::U32* values)
{
    const bool signedType = type == Ir3Isa::TYPE_S32;
    const Types::I32 oldSigned = static_cast<Types::I32>(old);
    const Types::I32 valueSigned = static_cast<Types::I32>(values[0]);

    switch (op)
    {
        case Ir3Isa::Op::AtomicBAdd: return old + values[0];
        case Ir3Isa::Op::AtomicBSub: return old - values[0];
        case Ir3Isa::Op::AtomicBXchg: return values[0];
        case Ir3Isa::Op::AtomicBCmpxchg: return old == values[0] ? values[1] : old;
        case Ir3Isa::Op::AtomicBMin: return signedType ? static_cast<Types::U32>(std::min(oldSigned, valueSigned)) : std::min(old, values[0]);
        case Ir3Isa::Op::AtomicBMax: return signedType ? static_cast<Types::U32>(std::max(oldSigned, valueSigned)) : std::max(old, values[0]);
        case Ir3Isa::Op::AtomicBAnd: return old & values[0];
        case Ir3Isa::Op::AtomicBOr: return old | values[0];
        case Ir3Isa::Op::AtomicBXor: return old ^ values[0];
        default: return old;
    }
}

static bool AtomicAt(const ShaderScope& scope, Ir3::ImageAccess& access, Types::U64 address)
{
    Types::U32 old = 0u;

    if (!GpuMemory::Read(*scope.space, address, &old, 4u)) return false;

    const Types::U32 updated = AtomicResult(access.op, access.type, old, access.values);

    if (updated != old && !GpuMemory::Write(*scope.space, address, &updated, 4u)) return false;

    access.values[0] = old;

    return true;
}

static void TexelToValues(const Surface::Texel& texel, Types::U32 format, Types::U32 type, Types::U32* values)
{
    const bool integer = Surface::IsIntegerFormat(format);

    for (Types::U32 component = 0; component < 4u; ++component)
    {
        if (type == Ir3Isa::TYPE_F32) values[component] = AsBits(texel.rgba[component]);
        else if (type == Ir3Isa::TYPE_F16) values[component] = Ir3::FloatToHalf(texel.rgba[component], 0u, false);
        else if (integer) values[component] = texel.raw[component];
        else values[component] = static_cast<Types::U32>(static_cast<Types::I32>(texel.rgba[component]));
    }
}

static void ValuesToTexel(const Types::U32* values, Types::U32 format, Types::U32 type, Types::U8* bytes)
{
    if (Surface::IsIntegerFormat(format) && type != Ir3Isa::TYPE_F32 && type != Ir3Isa::TYPE_F16)
    {
        Surface::PackInteger(format, values, bytes);

        return;
    }

    float rgba[4];

    for (Types::U32 component = 0; component < 4u; ++component)
    {
        if (type == Ir3Isa::TYPE_F32) rgba[component] = AsFloat(values[component]);
        else if (type == Ir3Isa::TYPE_F16) rgba[component] = Ir3::HalfToFloat(values[component] & 0xFFFFu);
        else rgba[component] = static_cast<float>(static_cast<Types::I32>(values[component]));
    }

    Surface::PackColor(format, rgba, bytes);
}

static bool UntypedAccess(ShaderScope& scope, Ir3::ImageAccess& access, const GpuTexture::Descriptor& descriptor, Types::U32 formatBytes)
{
    const bool buffer = descriptor.type == GpuTexture::TYPE_BUFFER;
    const Types::U32 bytes = Ir3Isa::TypeIsHalf(access.type) ? 2u : 4u;
    const Types::U64 limit = buffer ? static_cast<Types::U64>(descriptor.elements) * formatBytes : ~0ull;
    const Types::U64 first = static_cast<Types::U64>(descriptor.startOffset) * formatBytes + static_cast<Types::U64>(access.coords[0]) * bytes;
    const Types::U32 count = AtomicOperation(access.op) ? 1u : std::min(access.components, 4u);

    for (Types::U32 component = 0; component < count; ++component)
    {
        const Types::U64 offset = first + static_cast<Types::U64>(component) * bytes;
        const bool inside = offset + bytes <= limit;
        const Types::U64 address = descriptor.desc.address + offset;

        if (AtomicOperation(access.op))
        {
            if (!inside)
            {
                access.values[0] = 0u;

                return true;
            }

            return AtomicAt(scope, access, address);
        }

        if (access.op == Ir3Isa::Op::LdibB)
        {
            Types::U32 value = 0u;

            if (inside && !GpuMemory::Read(*scope.space, address, &value, bytes)) return false;

            access.values[component] = value;
        }
        else if (inside && !GpuMemory::Write(*scope.space, address, &access.values[component], bytes))
        {
            return false;
        }
    }

    return true;
}

static bool ImageCallback(void* opaque, Ir3::ImageAccess& access)
{
    ShaderScope& scope = *static_cast<ShaderScope*>(opaque);
    GpuTexture::Descriptor descriptor = {};

    if (!ImageDescriptor(scope, access, descriptor)) return false;

    const bool buffer = descriptor.type == GpuTexture::TYPE_BUFFER;
    const Types::U32 formatBytes = Surface::BytesPerPixel(descriptor.desc.format);

    if (access.op == Ir3Isa::Op::ResinfoB)
    {
        access.values[0] = buffer ? descriptor.elements : descriptor.desc.width;
        access.values[1] = buffer ? 1u : descriptor.desc.height;
        access.values[2] = 1u;

        return true;
    }

    if (formatBytes == 0u) return false;
    if (!access.typed) return UntypedAccess(scope, access, descriptor, formatBytes);

    Types::U8 bytes[16] = {};

    if (buffer)
    {
        const Types::U64 element = static_cast<Types::U64>(descriptor.startOffset) + access.coords[0];
        const bool inside = access.coords[0] < descriptor.elements;
        const Types::U64 address = descriptor.desc.address + element * formatBytes;

        if (AtomicOperation(access.op))
        {
            if (inside) return AtomicAt(scope, access, address);

            access.values[0] = 0u;

            return true;
        }

        if (access.op == Ir3Isa::Op::StibB)
        {
            ValuesToTexel(access.values, descriptor.desc.format, access.type, bytes);

            return !inside || GpuMemory::Write(*scope.space, address, bytes, formatBytes);
        }

        Surface::Texel texel = {};

        if (inside && !GpuMemory::Read(*scope.space, address, bytes, formatBytes)) return false;

        Surface::UnpackColor(descriptor.desc.format, descriptor.desc.swap, bytes, texel);
        TexelToValues(texel, descriptor.desc.format, access.type, access.values);

        return true;
    }

    const Types::U32 x = access.coords[0];
    const Types::U32 y = access.dimensions >= 2u ? access.coords[1] : 0u;
    const Types::U32 z = access.dimensions >= 3u ? access.coords[2] : 0u;
    const bool inside = x < descriptor.desc.width && y < descriptor.desc.height && z < descriptor.depth;

    if (z != 0u && inside)
    {
        if (descriptor.arrayPitch == 0u || (descriptor.desc.ubwc && descriptor.flagArrayPitch == 0u)) return false;

        descriptor.desc.address += static_cast<Types::U64>(z) * descriptor.arrayPitch;

        if (descriptor.desc.ubwc) descriptor.desc.flagAddress += static_cast<Types::U64>(z) * descriptor.flagArrayPitch;
    }

    Surface::View* view = ImageView(scope, descriptor);

    if (view == nullptr) return false;

    if (AtomicOperation(access.op))
    {
        Types::U64 offset = 0u;

        if (!inside)
        {
            access.values[0] = 0u;

            return true;
        }

        if (descriptor.desc.ubwc || !Types::IsOk(Surface::PixelOffset(descriptor.desc, x, y, offset))) return false;

        return AtomicAt(scope, access, descriptor.desc.address + offset);
    }

    if (access.op == Ir3Isa::Op::StibB)
    {
        if (!inside) return true;

        ValuesToTexel(access.values, descriptor.desc.format, access.type, bytes);

        return Types::IsOk(Surface::StoreRaw(*view, x, y, bytes));
    }

    Surface::Texel texel = {};

    if (inside && !Types::IsOk(Surface::FetchTexel(*view, x, y, texel))) return false;

    TexelToValues(texel, descriptor.desc.format, access.type, access.values);

    return true;
}

struct VertexJob
{
    Types::U32 index;
    Types::U32 instance;
};

struct VertexWork
{
    const Types::U32* regs;
    const GpuMemory::Space* space;
    const GpuExec::Draw* draw;
    const Setup* setup;
    const std::vector<VertexJob>* jobs;
    const Ir3::Program* program;
    Types::U64 key;
    bool merged;
    std::vector<Types::U32>* consts;
    std::vector<Vertex>* vertices;
    Types::U32 waves;
    Types::U32 bands;
    bool privateConsts;
    std::atomic<bool> failed;
    std::atomic<Types::U64> outOfBounds;
};

static bool ShadeWave(VertexWork& work, ShaderScope& scope, Ir3::Environment& environment, Ir3::Group& group, Types::U32 wave)
{
    const Setup& setup = *work.setup;
    const GpuExec::Draw& draw = *work.draw;
    const Types::U32* regs = work.regs;
    const std::vector<VertexJob>& jobs = *work.jobs;
    const std::size_t first = static_cast<std::size_t>(wave) * Ir3::MAX_LANES;
    const Types::U32 lanes = static_cast<Types::U32>(std::min<std::size_t>(Ir3::MAX_LANES, jobs.size() - first));

    Ir3::InitGroup(group, lanes, work.merged);

    for (Types::U32 lane = 0; lane < lanes; ++lane)
    {
        const VertexJob& job = jobs[first + lane];

        for (Types::U32 index = 0; index < setup.decodeCount; ++index)
        {
            const Decode& decode = setup.decodes[index];
            const Types::U32 bytes = FormatBytes(decode.format);
            Types::U32 values[4] = { 0u, 0u, 0u, 0u };
            Types::U8 data[16] = {};

            if (bytes == 0u) return Fail(GpuDraw::Failure::VertexFormat, draw, decode.format);

            const Types::U32 buffer = GpuRegs::VFD_VERTEX_BUFFER_BASE + GpuRegs::VFD_VERTEX_BUFFER_STRIDE * decode.buffer;
            const Types::U64 base = Join(regs, buffer);
            const Types::U32 size = regs[buffer + 2u];
            const Types::U32 stride = regs[buffer + 3u];
            const Types::U32 element = decode.instanced ? job.instance / std::max(decode.stepRate, 1u) + setup.instanceStart : job.index;
            const Types::U64 offset = static_cast<Types::U64>(element) * stride + decode.offset;

            if (offset + bytes > size || !GpuMemory::Read(*work.space, base + offset, data, bytes)) work.outOfBounds.fetch_add(1u);

            if (!FetchAttribute(decode, data, values)) return Fail(GpuDraw::Failure::VertexFormat, draw, decode.format);

            for (Types::U32 component = 0; component < 4u; ++component)
            {
                if (((decode.mask >> component) & 1u) != 0u) Ir3::SetFull(group, lane, decode.regid + component, values[component]);
            }
        }

        if (setup.vertexIdRegid != GpuRegs::REGID_NONE) Ir3::SetFull(group, lane, setup.vertexIdRegid, job.index);
        if (setup.instanceIdRegid != GpuRegs::REGID_NONE) Ir3::SetFull(group, lane, setup.instanceIdRegid, job.instance);
    }

    environment.skipPreamble = wave != 0u;

    const Ir3::Result result = Ir3::Run(*work.program, group, environment);

    if (result.status != Ir3::Status::Ok || scope.failed)
    {
        ReportShader("vertex", work.key, result, draw);

        return Fail(GpuDraw::Failure::VertexShader, draw, result.pc);
    }

    for (Types::U32 lane = 0; lane < lanes; ++lane)
    {
        Vertex& vertex = (*work.vertices)[first + lane];

        std::memset(vertex.locations, 0, sizeof(vertex.locations));

        for (Types::U32 index = 0; index < setup.outputCount; ++index)
        {
            const Output& output = setup.outputs[index];

            for (Types::U32 component = 0; component < 4u; ++component)
            {
                if (((output.mask >> component) & 1u) == 0u || output.location + component >= GpuDraw::MAX_LOCATIONS) continue;

                vertex.locations[output.location + component] = AsFloat(Ir3::GetFull(group, lane, output.regid + component));
            }
        }

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            const Types::U32 location = setup.positionLocation + component;

            vertex.clip[component] = location < GpuDraw::MAX_LOCATIONS ? vertex.locations[location] : 0.0f;
        }
    }

    return true;
}

static void ShadeVertexBand(void* opaque, Types::U32 band)
{
    VertexWork& work = *static_cast<VertexWork*>(opaque);
    static thread_local Ir3::Group group;
    static thread_local ShaderScope scope;
    static thread_local std::vector<Types::U32> privateConsts;
    const Setup& setup = *work.setup;

    InitScope(scope, *work.space, setup.vsTextures, setup.vsSamplers, setup, setup.vsUbos, false, nullptr);

    if (work.privateConsts) privateConsts = *work.consts;

    Ir3::Environment environment = MakeEnvironment(work.privateConsts ? privateConsts : *work.consts, scope, work.regs[GpuRegs::SP_VS_BOOLEAN_CF_MASK]);

    for (Types::U32 wave = 1u + band; wave < work.waves; wave += work.bands)
    {
        if (work.failed.load(std::memory_order_relaxed)) return;

        if (!ShadeWave(work, scope, environment, group, wave))
        {
            work.failed.store(true);

            return;
        }
    }
}

static bool ShadeVerticesMetal(const GpuExec::Context& context, const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup,
                               const std::vector<VertexJob>& jobs, const Ir3::Program& program, Types::U64 key, bool merged,
                               std::vector<Vertex>& vertices);

static bool ShadeVertices(const GpuExec::Context& context, const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup,
                          const std::vector<VertexJob>& jobs, std::vector<Vertex>& vertices)
{
    const Types::U32* regs = context.regs;
    const bool merged = ((regs[GpuRegs::SP_VS_CNTL_0] >> 20) & 1u) != 0u;
    Types::U64 key = 0;
    const Ir3::Program* program = LoadProgram(space, Join(regs, GpuRegs::SP_VS_BASE), regs[GpuRegs::SP_VS_PROGRAM_COUNTER_OFFSET],
                                              regs[GpuRegs::SP_VS_INSTR_SIZE], merged, key);

    if (program == nullptr) return Fail(GpuDraw::Failure::VertexProgram, draw, regs[GpuRegs::SP_VS_BASE]);

    if (ShadeVerticesMetal(context, space, draw, setup, jobs, *program, key, merged, vertices)) return true;

    std::vector<Types::U32> consts(context.consts[GpuExec::STAGE_VS], context.consts[GpuExec::STAGE_VS] + GpuExec::CONST_DWORDS);
    ShaderScope scope;

    InitScope(scope, space, setup.vsTextures, setup.vsSamplers, setup, setup.vsUbos, false, nullptr);

    Ir3::Environment environment = MakeEnvironment(consts, scope, regs[GpuRegs::SP_VS_BOOLEAN_CF_MASK]);
    VertexWork work;

    work.regs = regs;
    work.space = &space;
    work.draw = &draw;
    work.setup = &setup;
    work.jobs = &jobs;
    work.program = program;
    work.key = key;
    work.merged = merged;
    work.consts = &consts;
    work.vertices = &vertices;
    work.waves = static_cast<Types::U32>((jobs.size() + Ir3::MAX_LANES - 1u) / Ir3::MAX_LANES);
    work.bands = 1u;
    work.privateConsts = program->writesConsts;
    work.failed.store(false);
    work.outOfBounds.store(0u);

    vertices.resize(jobs.size());

    if (work.waves == 0u) return true;

    if (!ShadeWave(work, scope, environment, vertexGroup, 0u)) return false;

    const Types::U32 bands = GpuMemory::IsRecording() ? 1u : std::min(GpuBands::Count(), work.waves - 1u);

    if (bands > 1u)
    {
        work.bands = bands;
        GpuBands::Run(bands, ShadeVertexBand, &work);
    }
    else
    {
        for (Types::U32 wave = 1u; wave < work.waves && !work.failed.load(); ++wave)
        {
            if (!ShadeWave(work, scope, environment, vertexGroup, wave)) work.failed.store(true);
        }
    }

    counters.vertexFetchOutOfBounds += work.outOfBounds.load();

    if (work.failed.load()) return false;

    counters.vertices += jobs.size();

    return true;
}

static void ToWindow(const Setup& setup, Vertex& vertex)
{
    const float w = vertex.clip[3];
    const float x = vertex.clip[0] / w;
    const float y = vertex.clip[1] / w;
    const float z = vertex.clip[2] / w;
    const float wx = x * setup.viewport[1] + setup.viewport[0];
    const float wy = y * setup.viewport[3] + setup.viewport[2];

    vertex.window[0] = std::isnan(wx) ? 0.0f : std::clamp(wx, -GpuDraw::WINDOW_LIMIT, GpuDraw::WINDOW_LIMIT);
    vertex.window[1] = std::isnan(wy) ? 0.0f : std::clamp(wy, -GpuDraw::WINDOW_LIMIT, GpuDraw::WINDOW_LIMIT);
    vertex.window[2] = z * setup.viewport[5] + setup.viewport[4];
}

static Vertex Lerp(const Vertex& a, const Vertex& b, float t)
{
    Vertex out;

    for (Types::U32 component = 0; component < 4u; ++component) out.clip[component] = a.clip[component] + (b.clip[component] - a.clip[component]) * t;
    for (Types::U32 location = 0; location < GpuDraw::MAX_LOCATIONS; ++location)
    {
        out.locations[location] = a.locations[location] + (b.locations[location] - a.locations[location]) * t;
    }

    return out;
}

static void EmitTriangle(const Setup& setup, const Vertex& a, const Vertex& b, const Vertex& c, Types::U32 provoking,
                         std::vector<Triangle>& triangles)
{
    ++counters.primitives;

    if (a.clip[3] > GpuDraw::W_EPSILON && b.clip[3] > GpuDraw::W_EPSILON && c.clip[3] > GpuDraw::W_EPSILON)
    {
        Triangle triangle;
        triangle.vertex[0] = a;
        triangle.vertex[1] = b;
        triangle.vertex[2] = c;
        triangle.provoking = provoking;

        for (Types::U32 index = 0; index < 3u; ++index) ToWindow(setup, triangle.vertex[index]);

        triangles.push_back(triangle);

        return;
    }

    ++counters.clippedPrimitives;

    if (a.clip[3] <= GpuDraw::W_EPSILON && b.clip[3] <= GpuDraw::W_EPSILON && c.clip[3] <= GpuDraw::W_EPSILON) return;

    const Vertex* input[3] = { &a, &b, &c };
    std::vector<Vertex> polygon;

    for (Types::U32 index = 0; index < 3u; ++index)
    {
        const Vertex& current = *input[index];
        const Vertex& next = *input[(index + 1u) % 3u];
        const bool currentInside = current.clip[3] > GpuDraw::W_EPSILON;
        const bool nextInside = next.clip[3] > GpuDraw::W_EPSILON;

        if (currentInside) polygon.push_back(current);

        if (currentInside != nextInside)
        {
            const float t = (GpuDraw::W_EPSILON - current.clip[3]) / (next.clip[3] - current.clip[3]);

            polygon.push_back(Lerp(current, next, t));
            polygon.back().clip[3] = GpuDraw::W_EPSILON * 2.0f;
        }
    }

    for (std::size_t index = 1; index + 1u < polygon.size(); ++index)
    {
        Triangle triangle;
        triangle.vertex[0] = polygon[0];
        triangle.vertex[1] = polygon[index];
        triangle.vertex[2] = polygon[index + 1u];
        triangle.provoking = 2u;

        for (Types::U32 vertex = 0; vertex < 3u; ++vertex) ToWindow(setup, triangle.vertex[vertex]);

        triangles.push_back(triangle);
    }
}

static Rect TriangleBounds(const Triangle& triangle)
{
    float minX = triangle.vertex[0].window[0];
    float maxX = minX;
    float minY = triangle.vertex[0].window[1];
    float maxY = minY;

    for (Types::U32 index = 1; index < 3u; ++index)
    {
        minX = std::min(minX, triangle.vertex[index].window[0]);
        maxX = std::max(maxX, triangle.vertex[index].window[0]);
        minY = std::min(minY, triangle.vertex[index].window[1]);
        maxY = std::max(maxY, triangle.vertex[index].window[1]);
    }

    Rect rect;
    rect.x1 = static_cast<Types::I32>(std::floor(minX)) - 1;
    rect.y1 = static_cast<Types::I32>(std::floor(minY)) - 1;
    rect.x2 = static_cast<Types::I32>(std::ceil(maxX)) + 1;
    rect.y2 = static_cast<Types::I32>(std::ceil(maxY)) + 1;

    return rect;
}

static bool OpenBuffer(TargetState& state, const GpuMemory::Space& space, const Rect& area, Types::U32 samples, const char* purpose)
{
    state.samples = samples;

    if (!GpuSurface::Open(state.target, space, state.view, purpose)) return false;

    Rect bounds;
    bounds.x1 = state.offsetX;
    bounds.y1 = state.offsetY;
    bounds.x2 = state.offsetX + static_cast<Types::I32>(state.target.desc.width / samples) - 1;
    bounds.y2 = state.offsetY + static_cast<Types::I32>(state.target.desc.height) - 1;
    state.rect = Intersect(area, bounds);

    if (Empty(state.rect))
    {
        state.enabled = false;

        return true;
    }

    const Types::U32 rectWidth = static_cast<Types::U32>(state.rect.x2 - state.rect.x1 + 1);
    const Types::U32 rectHeight = static_cast<Types::U32>(state.rect.y2 - state.rect.y1 + 1);
    const Types::U64 bufferBytes = static_cast<Types::U64>(rectWidth) * samples * rectHeight * state.bytes;

    if (bufferBytes > MAX_STAGING_BYTES) return false;

    state.pixels.assign(static_cast<std::size_t>(bufferBytes), 0u);

    const Types::Status status = Surface::ReadPixels(state.view, static_cast<Types::U32>(state.rect.x1 - state.offsetX) * samples,
                                                     static_cast<Types::U32>(state.rect.y1 - state.offsetY), rectWidth * samples, rectHeight,
                                                     state.pixels.data(), static_cast<Types::U64>(rectWidth) * samples * state.bytes);

    return Types::IsOk(status);
}

static Types::U8* BufferAt(TargetState& state, Types::I32 x, Types::I32 y, Types::U32 sample)
{
    if (x < state.rect.x1 || x > state.rect.x2 || y < state.rect.y1 || y > state.rect.y2) return nullptr;

    const std::size_t rectWidth = static_cast<std::size_t>(state.rect.x2 - state.rect.x1 + 1);
    const std::size_t index = (static_cast<std::size_t>(y - state.rect.y1) * rectWidth + static_cast<std::size_t>(x - state.rect.x1)) *
                              state.samples + sample;

    return state.pixels.data() + index * state.bytes;
}

static bool DecodeTargets(const GpuExec::Context& context, const GpuExec::Draw& draw, const Setup& setup, TargetState* targets)
{
    const Types::U32* regs = context.regs;
    const Types::U32 bin = regs[GpuRegs::GRAS_SC_BIN_CNTL];
    const Types::U32 binWidth = (bin & 0x3Fu) << 5;
    const Types::U32 binHeight = ((bin >> 8) & 0x7Fu) << 4;
    const Types::U32 windowOffset = regs[GpuRegs::RB_WINDOW_OFFSET];

    for (Types::U32 index = 0; index < setup.targetCount; ++index)
    {
        TargetState& state = targets[index];
        const Types::U32 mrt = GpuRegs::RB_MRT_STRIDE * index;
        const Types::U32 info = regs[GpuRegs::RB_MRT_BUF_INFO + mrt];
        const Types::U32 output = regs[GpuRegs::SP_PS_OUTPUT_REG + index];
        const bool sysmem = ((regs[GpuRegs::RB_BUFFER_CNTL] >> (2u + index)) & 1u) != 0u;
        const Types::U32 width = ((regs[GpuRegs::GRAS_SC_WINDOW_SCISSOR_BR] >> 0) & 0x3FFFu) + 1u;
        const Types::U32 height = ((regs[GpuRegs::GRAS_SC_WINDOW_SCISSOR_BR] >> 16) & 0x3FFFu) + 1u;

        state.control = regs[GpuRegs::RB_MRT_CONTROL + mrt];
        state.blend = regs[GpuRegs::RB_MRT_BLEND_CONTROL + mrt];
        state.format = info & 0xFFu;
        state.swap = (info >> 13) & 3u;
        state.bytes = GpuSurface::BytesPerPixel(state.format);
        state.outputRegid = output & 0xFFu;
        state.outputHalf = ((output >> 8) & 1u) != 0u;
        state.secondRegid = index == 0u ? regs[GpuRegs::SP_PS_OUTPUT_REG + 1u] & 0xFFu : GpuRegs::REGID_NONE;
        state.secondHalf = index == 0u && ((regs[GpuRegs::SP_PS_OUTPUT_REG + 1u] >> 8) & 1u) != 0u;
        state.enabled = ((state.control >> 7) & 0xFu) != 0u && state.outputRegid != GpuRegs::REGID_NONE && !setup.fragmentDisabled;
        state.dirty = false;

        if (!state.enabled) continue;

        if ((state.control & 4u) != 0u && ((state.control >> 3) & 0xFu) != 12u) return Fail(GpuDraw::Failure::Blend, draw, state.control);

        if (sysmem)
        {
            if (setup.samples != 1u) return Fail(GpuDraw::Failure::Multisample, draw, regs[GpuRegs::RB_RAS_MSAA_CNTL]);

            state.target = GpuDump::DrawTarget(context, index);
            state.offsetX = 0;
            state.offsetY = 0;
            state.target.desc.height = std::max(state.target.desc.height, height);

            if (state.target.desc.width < width) return Fail(GpuDraw::Failure::Target, draw, width);
        }
        else
        {
            state.target = GpuSurface::GmemTarget(state.format, regs[GpuRegs::RB_MRT_BASE_GMEM + mrt] & ~0xFFFu, binWidth * setup.samples,
                                                  binHeight);
            state.offsetX = static_cast<Types::I32>(windowOffset & 0x3FFFu);
            state.offsetY = static_cast<Types::I32>((windowOffset >> 16) & 0x3FFFu);
        }

        state.sysmem = sysmem;
        state.samples = sysmem ? 1u : setup.samples;
    }

    return true;
}

static bool OpenTargets(const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup, const Rect& area,
                        TargetState* targets)
{
    for (Types::U32 index = 0; index < setup.targetCount; ++index)
    {
        TargetState& state = targets[index];

        if (!state.enabled) continue;

        if (!OpenBuffer(state, space, area, state.samples, state.sysmem ? "render target" : "gmem render target"))
        {
            return Fail(GpuDraw::Failure::Target, draw, state.format);
        }
    }

    return true;
}

static bool DepthEnabled(const Setup& setup)
{
    return (setup.depthControl & 3u) != 0u && setup.depthFormat != GpuRegs::DEPTH6_NONE;
}

static bool DepthFormat(Types::U32 depthFormat, Types::U32& format, Types::U32& bytes)
{
    switch (depthFormat)
    {
        case GpuRegs::DEPTH6_16:
            format = GpuRegs::FMT6_16_UNORM;
            bytes = 2u;
            return true;
        case GpuRegs::DEPTH6_24_8:
            format = GpuRegs::FMT6_8_8_8_8_UNORM;
            bytes = 4u;
            return true;
        case GpuRegs::DEPTH6_32:
            format = GpuRegs::FMT6_32_FLOAT;
            bytes = 4u;
            return true;
        default:
            return false;
    }
}

struct BufferPlacement
{
    bool sysmem;
    Types::U32 gmemBase;
    Types::U32 tileMode;
    bool ubwc;
    Types::U64 base;
    Types::U32 pitch;
    Types::U64 flagBase;
    Types::U32 flagPitch;
};

static bool PlaceBuffer(const Types::U32* regs, const GpuExec::Draw& draw, const Setup& setup, const BufferPlacement& placement,
                        TargetState& state)
{
    state.dirty = false;
    state.sysmem = placement.sysmem;

    if (!placement.sysmem)
    {
        const Types::U32 bin = regs[GpuRegs::GRAS_SC_BIN_CNTL];
        const Types::U32 windowOffset = regs[GpuRegs::RB_WINDOW_OFFSET];

        state.target = GpuSurface::GmemTarget(state.format, placement.gmemBase & ~0xFFFu, ((bin & 0x3Fu) << 5) * setup.samples,
                                              ((bin >> 8) & 0x7Fu) << 4);
        state.offsetX = static_cast<Types::I32>(windowOffset & 0x3FFFu);
        state.offsetY = static_cast<Types::I32>((windowOffset >> 16) & 0x3FFFu);
        state.samples = setup.samples;
        state.enabled = true;

        return true;
    }

    if (setup.samples != 1u) return Fail(GpuDraw::Failure::Multisample, draw, regs[GpuRegs::RB_RAS_MSAA_CNTL]);
    if (placement.pitch == 0u) return Fail(GpuDraw::Failure::Stencil, draw, placement.pitch);

    const Types::U32 windowBottom = (regs[GpuRegs::GRAS_SC_WINDOW_SCISSOR_BR] >> 16) & 0x3FFFu;
    const Types::U32 screenBottom = (regs[GpuRegs::GRAS_SC_SCREEN_SCISSOR_BR] >> 16) & 0x3FFFu;

    state.target = GpuSurface::SystemTarget(state.format, placement.tileMode, 0u, placement.ubwc, 0u, placement.base, placement.pitch,
                                            placement.flagBase, placement.flagPitch, placement.pitch / state.bytes,
                                            std::max(windowBottom, screenBottom) + 1u);
    state.offsetX = 0;
    state.offsetY = 0;
    state.samples = 1u;
    state.enabled = true;

    return true;
}

static bool DecodeDepthStencil(const GpuExec::Context& context, const GpuExec::Draw& draw, const Setup& setup, TargetState& depth,
                               TargetState& stencil)
{
    const Types::U32* regs = context.regs;
    const Types::U32 depthInfo = regs[GpuRegs::RB_DEPTH_BUFFER_INFO];
    const Types::U32 stencilInfo = regs[GpuRegs::RB_STENCIL_BUFFER_INFO];
    const bool separate = (stencilInfo & 1u) != 0u;
    const bool stencilOn = (setup.stencilControl & 1u) != 0u;

    depth.enabled = false;
    depth.dirty = false;
    stencil.enabled = false;
    stencil.dirty = false;

    if (DepthEnabled(setup) || (stencilOn && !separate))
    {
        if (!DepthFormat(setup.depthFormat, depth.format, depth.bytes)) return Fail(GpuDraw::Failure::Stencil, draw, depthInfo);
        if (stencilOn && !separate && setup.depthFormat != GpuRegs::DEPTH6_24_8) return Fail(GpuDraw::Failure::Stencil, draw, depthInfo);

        const Types::U32 flagPitch = regs[GpuRegs::RB_DEPTH_FLAG_BUFFER_PITCH];
        const BufferPlacement placement = { (regs[GpuRegs::RB_BUFFER_CNTL] & 1u) != 0u, regs[GpuRegs::RB_DEPTH_GMEM_BASE], (depthInfo >> 5) & 3u,
                                            ((depthInfo >> 7) & 1u) != 0u, Join(regs, GpuRegs::RB_DEPTH_BUFFER_BASE),
                                            (regs[GpuRegs::RB_DEPTH_BUFFER_PITCH] & 0x3FFFu) << 6, Join(regs, GpuRegs::RB_DEPTH_FLAG_BUFFER_BASE),
                                            (flagPitch & 0x7Fu) << 6 };

        if (!PlaceBuffer(regs, draw, setup, placement, depth)) return false;
    }

    if (stencilOn && separate)
    {
        stencil.format = GpuRegs::FMT6_8_UNORM;
        stencil.bytes = 1u;

        const BufferPlacement placement = { ((regs[GpuRegs::RB_BUFFER_CNTL] >> 1) & 1u) != 0u, regs[GpuRegs::RB_STENCIL_GMEM_BASE],
                                            (stencilInfo >> 2) & 3u, false, Join(regs, GpuRegs::RB_STENCIL_BUFFER_BASE),
                                            (regs[GpuRegs::RB_STENCIL_BUFFER_PITCH] & 0xFFFu) << 6, 0u, 0u };

        if (!PlaceBuffer(regs, draw, setup, placement, stencil)) return false;
    }

    return true;
}

static bool OpenDepthStencil(const GpuMemory::Space& space, const GpuExec::Draw& draw, const Rect& area, TargetState& depth, TargetState& stencil)
{
    if (depth.enabled && !OpenBuffer(depth, space, area, depth.samples, "depth buffer")) return Fail(GpuDraw::Failure::Stencil, draw, depth.format);
    if (stencil.enabled && !OpenBuffer(stencil, space, area, stencil.samples, "stencil buffer")) return Fail(GpuDraw::Failure::Stencil, draw, stencil.format);

    return true;
}

static bool FlushBuffer(TargetState& state)
{
    if (!state.enabled || !state.dirty) return true;

    const Types::U32 rectWidth = static_cast<Types::U32>(state.rect.x2 - state.rect.x1 + 1);
    const Types::U32 rectHeight = static_cast<Types::U32>(state.rect.y2 - state.rect.y1 + 1);
    const Types::Status status = Surface::WritePixels(state.view, static_cast<Types::U32>(state.rect.x1 - state.offsetX) * state.samples,
                                                      static_cast<Types::U32>(state.rect.y1 - state.offsetY), rectWidth * state.samples,
                                                      rectHeight, state.pixels.data(),
                                                      static_cast<Types::U64>(rectWidth) * state.samples * state.bytes);

    return Types::IsOk(status);
}

static bool FlushTargets(const GpuExec::Draw& draw, TargetState* targets, Types::U32 count, TargetState& stencil)
{
    for (Types::U32 index = 0; index < count; ++index)
    {
        if (!FlushBuffer(targets[index])) return Fail(GpuDraw::Failure::Target, draw, targets[index].format);
    }

    if (!FlushBuffer(stencil)) return Fail(GpuDraw::Failure::Stencil, draw, stencil.format);

    return true;
}

static float Factor(Types::U32 factor, Types::U32 component, const float* source, const float* second, const float* destination,
                    const float* constant, bool& supported)
{
    switch (factor)
    {
        case 0u: return 0.0f;
        case 1u: return 1.0f;
        case 4u: return source[component];
        case 5u: return 1.0f - source[component];
        case 6u: return source[3];
        case 7u: return 1.0f - source[3];
        case 8u: return destination[component];
        case 9u: return 1.0f - destination[component];
        case 10u: return destination[3];
        case 11u: return 1.0f - destination[3];
        case 12u: return constant[component];
        case 13u: return 1.0f - constant[component];
        case 14u: return constant[3];
        case 15u: return 1.0f - constant[3];
        case 16u: return component == 3u ? 1.0f : std::min(source[3], 1.0f - destination[3]);
        case 20u: return second[component];
        case 21u: return 1.0f - second[component];
        case 22u: return second[3];
        case 23u: return 1.0f - second[3];
        default:
            supported = false;
            return 0.0f;
    }
}

static float Combine(Types::U32 operation, float source, float sourceFactor, float destination, float destinationFactor, bool& supported)
{
    switch (operation)
    {
        case 0u: return source * sourceFactor + destination * destinationFactor;
        case 1u: return source * sourceFactor - destination * destinationFactor;
        case 2u: return destination * destinationFactor - source * sourceFactor;
        case 3u: return std::min(source, destination);
        case 4u: return std::max(source, destination);
        default:
            supported = false;
            return source;
    }
}

static float Clamp01(float value)
{
    if (!(value > 0.0f)) return 0.0f;
    if (value > 1.0f) return 1.0f;

    return value;
}

static void MarkDirty(TargetState& state)
{
    if (!state.dirty.load(std::memory_order_relaxed)) state.dirty.store(true, std::memory_order_relaxed);
}

static void OutputColor(const Ir3::Group& group, Types::U32 lane, Types::U32 target, Types::U32 regid, bool half, float color[4])
{
    for (Types::U32 component = 0; component < 4u; ++component)
    {
        const Types::U32 alias = target * 4u + component;

        if (alias < Ir3::RT_ALIAS_SLOTS && group.rtAliasValid[alias])
        {
            const Types::U32 value = group.rtAliasValue[alias];

            color[component] = half ? Ir3::HalfToFloat(value & 0xFFFFu) : AsFloat(value);
        }
        else
        {
            color[component] = half ? Ir3::HalfToFloat(Ir3::GetHalf(group, lane, regid + component))
                                    : AsFloat(Ir3::GetFull(group, lane, regid + component));
        }
    }
}

static bool WriteFragment(TargetState& state, const Setup& setup, Types::I32 x, Types::I32 y, Types::U32 sample, const float color[4],
                          const float second[4])
{
    Types::U8* pixel = BufferAt(state, x, y, sample);

    if (pixel == nullptr) return true;

    const Types::U32 enable = (state.control >> 7) & 0xFu;

    if (Surface::IsIntegerFormat(state.format))
    {
        if ((state.control & 3u) != 0u) return false;

        Surface::Texel texel = {};
        Types::U32 values[4];

        Surface::UnpackColor(state.format, pixel, texel);

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            std::memcpy(&values[component], &color[component], 4u);

            if (((enable >> component) & 1u) == 0u) values[component] = texel.raw[component];
        }

        Surface::PackInteger(state.format, values, pixel);
        MarkDirty(state);

        return true;
    }

    const bool unclamped = Surface::IsFloatFormat(state.format);
    float destination[4] = { 0.0f, 0.0f, 0.0f, 1.0f };
    float source[4];
    float secondSource[4];

    for (Types::U32 component = 0; component < 4u; ++component)
    {
        source[component] = unclamped ? color[component] : Clamp01(color[component]);
        secondSource[component] = unclamped ? second[component] : Clamp01(second[component]);
    }

    const bool tenBit = state.format == GpuRegs::FMT6_10_10_10_2_UNORM || state.format == GpuRegs::FMT6_10_10_10_2_UNORM_DEST;
    const bool eightBit = state.format == GpuRegs::FMT6_8_8_8_8_UNORM || state.format == GpuRegs::FMT6_8_8_8_X8_UNORM ||
                          state.format == GpuRegs::FMT6_8_UNORM;

    if (!tenBit && !eightBit)
    {
        Surface::Texel texel = {};

        Surface::UnpackColor(state.format, state.swap, pixel, texel);

        for (Types::U32 component = 0; component < 4u; ++component) destination[component] = texel.rgba[component];
    }
    else if (tenBit)
    {
        Surface::Texel texel = {};

        Surface::UnpackColor(Surface::FMT6_10_10_10_2_UNORM, state.swap, pixel, texel);

        for (Types::U32 component = 0; component < 4u; ++component) destination[component] = texel.rgba[component];
    }
    else if (state.bytes == 4u)
    {
        for (Types::U32 component = 0; component < 4u; ++component)
        {
            destination[component] = static_cast<float>(pixel[Surface::SwapSource(state.swap, component)]) / 255.0f;
        }
    }
    else
    {
        destination[0] = static_cast<float>(pixel[0]) / 255.0f;
    }

    float result[4] = { source[0], source[1], source[2], source[3] };
    bool supported = true;

    if ((state.control & 3u) != 0u)
    {
        const Types::U32 rgbSource = state.blend & 0x1Fu;
        const Types::U32 rgbOperation = (state.blend >> 5) & 7u;
        const Types::U32 rgbDestination = (state.blend >> 8) & 0x1Fu;
        const Types::U32 alphaSource = (state.blend >> 16) & 0x1Fu;
        const Types::U32 alphaOperation = (state.blend >> 21) & 7u;
        const Types::U32 alphaDestination = (state.blend >> 24) & 0x1Fu;

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            const bool alpha = component == 3u;

            if (alpha && (state.control & 2u) == 0u) continue;
            if (!alpha && (state.control & 1u) == 0u) continue;

            const Types::U32 sourceFactor = alpha ? alphaSource : rgbSource;
            const Types::U32 destinationFactor = alpha ? alphaDestination : rgbDestination;
            const Types::U32 operation = alpha ? alphaOperation : rgbOperation;

            const float blended = Combine(operation, source[component],
                                          Factor(sourceFactor, component, source, secondSource, destination, setup.blendConstant, supported),
                                          destination[component],
                                          Factor(destinationFactor, component, source, secondSource, destination, setup.blendConstant,
                                                 supported),
                                          supported);

            result[component] = unclamped ? blended : Clamp01(blended);
        }
    }

    if (!supported) return false;

    Types::U8 packed[4];

    if (!tenBit && !eightBit)
    {
        for (Types::U32 component = 0; component < 4u; ++component)
        {
            if (((enable >> component) & 1u) == 0u) result[component] = destination[component];
        }

        Surface::PackColor(state.format, state.swap, result, pixel);
        MarkDirty(state);

        return true;
    }

    if (tenBit)
    {
        static const Types::U32 FIELD_MASKS[4] = { 0x3FFu, 0x3FFu << 10, 0x3FFu << 20, 0x3u << 30 };
        Types::U32 oldWord = 0;
        Types::U32 newWord = 0;
        Types::U32 mask = 0;

        Surface::PackColor(Surface::FMT6_10_10_10_2_UNORM, state.swap, result, packed);
        std::memcpy(&oldWord, pixel, 4u);
        std::memcpy(&newWord, packed, 4u);

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            if (((enable >> component) & 1u) != 0u) mask |= FIELD_MASKS[Surface::SwapSource(state.swap, component)];
        }

        const Types::U32 merged = (oldWord & ~mask) | (newWord & mask);

        std::memcpy(pixel, &merged, 4u);
        MarkDirty(state);

        return true;
    }

    if (state.format == GpuRegs::FMT6_8_UNORM)
    {
        Surface::PackColor(Surface::FMT6_8_UNORM, result, packed);

        if ((enable & 1u) != 0u) pixel[0] = packed[0];

        MarkDirty(state);

        return true;
    }

    Surface::PackColor(Surface::FMT6_8_8_8_8_UNORM, state.swap, result, packed);

    for (Types::U32 component = 0; component < 4u; ++component)
    {
        const Types::U32 stored = Surface::SwapSource(state.swap, component);

        if (((enable >> component) & 1u) != 0u) pixel[stored] = packed[stored];
    }

    MarkDirty(state);

    return true;
}

struct Coverage
{
    Types::I32 x;
    Types::I32 y;
    Types::U32 mask;
    Types::U8 sampleMask[4];
    double lambda[4][3];
    float depth[4];
};

struct RasterState
{
    const Ir3::Program* program;
    Types::U64 key;
    bool merged;
    Ir3::Environment* environment;
    ShaderScope* scope;
    TargetState* targets;
    TargetState* stencil;
    TargetState* depth;
    float depthScale[3];
    bool preambleDone;
    bool backFacing;
    Types::U64 fragments;
    Types::U64 fragmentsWritten;
};

struct BandWork
{
    const GpuMemory::Space* space;
    const GpuExec::Draw* draw;
    const Setup* setup;
    const Ir3::Program* program;
    Types::U64 key;
    bool merged;
    Types::U32* consts;
    Types::U32 booleanMask;
    TargetState* targets;
    TargetState* stencil;
    TargetState* depth;
    const std::vector<Triangle>* triangles;
    SharedTextures* textures;
    Rect area;
    Types::U32 bands;
    std::atomic<bool> failed;
    std::atomic<Types::U64> fragments;
    std::atomic<Types::U64> fragmentsWritten;
};

static bool StencilCompare(Types::U32 function, Types::U32 reference, Types::U32 value)
{
    switch (function)
    {
        case 0u: return false;
        case 1u: return reference < value;
        case 2u: return reference == value;
        case 3u: return reference <= value;
        case 4u: return reference > value;
        case 5u: return reference != value;
        case 6u: return reference >= value;
        default: return true;
    }
}

static Types::U32 StencilOperation(Types::U32 operation, Types::U32 value, Types::U32 reference)
{
    switch (operation)
    {
        case 1u: return 0u;
        case 2u: return reference;
        case 3u: return value < 0xFFu ? value + 1u : 0xFFu;
        case 4u: return value > 0u ? value - 1u : 0u;
        case 5u: return ~value & 0xFFu;
        case 6u: return (value + 1u) & 0xFFu;
        case 7u: return (value - 1u) & 0xFFu;
        default: return value;
    }
}

static bool StencilTest(TargetState& stencil, const Setup& setup, Types::I32 x, Types::I32 y, Types::U32 sample, bool backFacing)
{
    const Types::U8* texel = BufferAt(stencil, x, y, sample);

    if (texel == nullptr) return false;

    const bool back = backFacing && (setup.stencilControl & 2u) != 0u;
    const Types::U32 function = back ? (setup.stencilControl >> 20) & 7u : (setup.stencilControl >> 8) & 7u;
    const Types::U32 reference = back ? (setup.stencilReference >> 8) & 0xFFu : setup.stencilReference & 0xFFu;
    const Types::U32 mask = back ? (setup.stencilMask >> 8) & 0xFFu : setup.stencilMask & 0xFFu;

    return StencilCompare(function, reference & mask, texel[stencil.bytes - 1u] & mask);
}

static void StencilUpdate(TargetState& stencil, const Setup& setup, Types::I32 x, Types::I32 y, Types::U32 sample, bool backFacing,
                          bool stencilPassed, bool depthPassed)
{
    Types::U8* texel = BufferAt(stencil, x, y, sample);

    if (texel == nullptr) return;

    const bool back = backFacing && (setup.stencilControl & 2u) != 0u;
    const Types::U32 control = back ? setup.stencilControl >> 12 : setup.stencilControl;
    const Types::U32 shift = !stencilPassed ? 11u : (depthPassed ? 14u : 17u);
    const Types::U32 operation = (control >> shift) & 7u;
    const Types::U32 reference = back ? (setup.stencilReference >> 8) & 0xFFu : setup.stencilReference & 0xFFu;
    const Types::U32 writeMask = back ? (setup.stencilWriteMask >> 8) & 0xFFu : setup.stencilWriteMask & 0xFFu;
    Types::U8& stored = texel[stencil.bytes - 1u];
    const Types::U32 value = stored;
    const Types::U32 written = (value & ~writeMask) | (StencilOperation(operation, value, reference) & writeMask);

    if (written != value)
    {
        stored = static_cast<Types::U8>(written);
        MarkDirty(stencil);
    }
}

static bool DepthCompare(Types::U32 function, double fragment, double stored)
{
    switch (function)
    {
        case 0u: return false;
        case 1u: return fragment < stored;
        case 2u: return fragment == stored;
        case 3u: return fragment <= stored;
        case 4u: return fragment > stored;
        case 5u: return fragment != stored;
        case 6u: return fragment >= stored;
        default: return true;
    }
}

static double DepthMaximum(const TargetState& depth)
{
    if (depth.format == GpuRegs::FMT6_16_UNORM) return 65535.0;
    if (depth.format == GpuRegs::FMT6_32_FLOAT) return 0.0;

    return 16777215.0;
}

static double StoredDepth(const TargetState& depth, const Types::U8* texel)
{
    if (depth.format == GpuRegs::FMT6_16_UNORM) return static_cast<double>(texel[0] | (texel[1] << 8));

    Types::U32 word = 0u;

    std::memcpy(&word, texel, 4u);

    if (depth.format == GpuRegs::FMT6_32_FLOAT) return static_cast<double>(AsFloat(word));

    return static_cast<double>(word & 0xFFFFFFu);
}

static double QuantizeDepth(const TargetState& depth, double z)
{
    const double maximum = DepthMaximum(depth);

    if (maximum == 0.0) return static_cast<double>(static_cast<float>(z));

    const float clamped = std::isnan(z) ? 0.0f : static_cast<float>(std::clamp(z, 0.0, 1.0));

    return static_cast<double>(std::floor(std::fma(clamped, static_cast<float>(maximum), 0.5f)));
}

static void StoreDepth(TargetState& depth, Types::U8* texel, double quantized)
{
    if (depth.format == GpuRegs::FMT6_16_UNORM)
    {
        const Types::U32 value = static_cast<Types::U32>(quantized);

        texel[0] = static_cast<Types::U8>(value & 0xFFu);
        texel[1] = static_cast<Types::U8>(value >> 8);
    }
    else if (depth.format == GpuRegs::FMT6_32_FLOAT)
    {
        const Types::U32 word = AsBits(static_cast<float>(quantized));

        std::memcpy(texel, &word, 4u);
    }
    else
    {
        const Types::U32 value = static_cast<Types::U32>(quantized);

        texel[0] = static_cast<Types::U8>(value & 0xFFu);
        texel[1] = static_cast<Types::U8>((value >> 8) & 0xFFu);
        texel[2] = static_cast<Types::U8>((value >> 16) & 0xFFu);
    }

    MarkDirty(depth);
}

static bool DepthSample(TargetState& depth, const Setup& setup, Types::I32 x, Types::I32 y, Types::U32 sample, double z, bool write)
{
    Types::U8* texel = BufferAt(depth, x, y, sample);

    if (texel == nullptr) return false;

    if (((setup.depthControl >> 5) & 1u) != 0u && !std::isnan(z) &&
        !std::isnan(setup.depthClampMin) && !std::isnan(setup.depthClampMax))
    {
        const double low = static_cast<double>(std::min(setup.depthClampMin, setup.depthClampMax));
        const double high = static_cast<double>(std::max(setup.depthClampMin, setup.depthClampMax));

        z = std::clamp(z, low, high);
    }

    const double quantized = QuantizeDepth(depth, z);
    const bool tested = (setup.depthControl & 1u) != 0u;
    const bool passed = !tested || DepthCompare((setup.depthControl >> 2) & 7u, quantized, StoredDepth(depth, texel));

    if (passed && write && (setup.depthControl & 2u) != 0u) StoreDepth(depth, texel, quantized);

    return passed;
}

static __int128 EdgeValue(Types::I64 ax, Types::I64 ay, Types::I64 bx, Types::I64 by, Types::I64 px, Types::I64 py)
{
    return static_cast<__int128>(bx - ax) * static_cast<__int128>(py - ay) -
           static_cast<__int128>(by - ay) * static_cast<__int128>(px - ax);
}

static void DepthScaleWide(const float z[3], __int128 area, float scaled[3])
{
    const float divisor = area != 0 ? static_cast<float>(area) : 1.0f;

    scaled[0] = z[0];
    scaled[1] = (z[1] - z[0]) / divisor;
    scaled[2] = (z[2] - z[0]) / divisor;
}

static float InterpolateDepthWide(const float scaled[3], __int128 edge1, __int128 edge2)
{
    return std::fma(static_cast<float>(edge1), scaled[1], std::fma(static_cast<float>(edge2), scaled[2], scaled[0]));
}

static __int128 WindowArea(const Triangle& triangle)
{
    const double scale = static_cast<double>(1u << GpuDraw::SUBPIXEL_BITS);
    Types::I64 vx[3];
    Types::I64 vy[3];

    for (Types::U32 index = 0; index < 3u; ++index)
    {
        vx[index] = static_cast<Types::I64>(std::llround(static_cast<double>(triangle.vertex[index].window[0]) * scale));
        vy[index] = static_cast<Types::I64>(std::llround(static_cast<double>(triangle.vertex[index].window[1]) * scale));
    }

    return EdgeValue(vx[0], vy[0], vx[1], vy[1], vx[2], vy[2]);
}

static bool FaceCulled(const Setup& setup, const Triangle& triangle)
{
    const __int128 area2 = WindowArea(triangle);

    if (area2 == 0) return false;

    const bool backFacing = (area2 > 0) != setup.frontClockwise;

    return backFacing ? setup.cullBack : setup.cullFront;
}

static double PolygonOffset(const Setup& setup, const TargetState* depth, const Triangle& triangle)
{
    if (!setup.polygonOffset || depth == nullptr) return 0.0;

    const double z[3] = { triangle.vertex[0].window[2], triangle.vertex[1].window[2], triangle.vertex[2].window[2] };
    const double x0 = triangle.vertex[0].window[0];
    const double y0 = triangle.vertex[0].window[1];
    const double ex1 = triangle.vertex[1].window[0] - x0;
    const double ey1 = triangle.vertex[1].window[1] - y0;
    const double ex2 = triangle.vertex[2].window[0] - x0;
    const double ey2 = triangle.vertex[2].window[1] - y0;
    const double ez1 = z[1] - z[0];
    const double ez2 = z[2] - z[0];
    const double determinant = ex1 * ey2 - ex2 * ey1;
    double slope = 0.0;

    if (determinant != 0.0)
    {
        const double dzdx = (ez1 * ey2 - ez2 * ey1) / determinant;
        const double dzdy = (ex1 * ez2 - ex2 * ez1) / determinant;

        slope = std::max(std::fabs(dzdx), std::fabs(dzdy));
    }

    const double maximum = DepthMaximum(*depth);
    double unit = maximum != 0.0 ? 1.0 / (maximum + 1.0) : 0.0;

    if (maximum == 0.0)
    {
        const double largest = std::max({ std::fabs(z[0]), std::fabs(z[1]), std::fabs(z[2]) });
        int exponent = 0;

        std::frexp(largest, &exponent);
        unit = std::ldexp(1.0, exponent - 24);
    }

    double offset = static_cast<double>(setup.polygonOffsetScale) * slope + static_cast<double>(setup.polygonOffsetUnits) * unit;
    const double clamp = setup.polygonOffsetClamp;

    if (clamp > 0.0) offset = std::min(offset, clamp);
    if (clamp < 0.0) offset = std::max(offset, clamp);

    return offset;
}

static void EarlyDepth(const Setup& setup, const RasterState& raster, Coverage& quad)
{
    for (Types::U32 pixel = 0; pixel < 4u; ++pixel)
    {
        if (((quad.mask >> pixel) & 1u) == 0u) continue;

        const Types::I32 x = quad.x + static_cast<Types::I32>(pixel & 1u);
        const Types::I32 y = quad.y + static_cast<Types::I32>(pixel >> 1);
        const double z = static_cast<double>(quad.depth[pixel]);

        for (Types::U32 sample = 0; sample < setup.samples; ++sample)
        {
            if (((quad.sampleMask[pixel] >> sample) & 1u) == 0u) continue;
            if (!DepthSample(*raster.depth, setup, x, y, sample, z, false)) quad.sampleMask[pixel] &= static_cast<Types::U8>(~(1u << sample));
        }

        if (quad.sampleMask[pixel] == 0u) quad.mask &= ~(1u << pixel);
    }
}

static void BuildPlanes(const Setup& setup, const Triangle& triangle, std::vector<Types::U32>& planes)
{
    const Types::U32 count = std::max(setup.locationCount, 1u);

    planes.assign(static_cast<std::size_t>(count) * Ir3::VARYING_WORDS, 0u);

    const Vertex& flat = triangle.vertex[setup.provokingLast ? 2u : 0u];

    for (Types::U32 location = 0; location < count && location < GpuDraw::MAX_LOCATIONS; ++location)
    {
        const Types::U32 mode = setup.interpMode[location];
        Types::U32* plane = planes.data() + location * Ir3::VARYING_WORDS;

        if (mode == 0u)
        {
            const float a = triangle.vertex[0].locations[location];

            plane[0] = AsBits(a);
            plane[1] = AsBits(triangle.vertex[1].locations[location] - a);
            plane[2] = AsBits(triangle.vertex[2].locations[location] - a);
        }
        else if (mode == 1u)
        {
            plane[0] = AsBits(flat.locations[location]);
        }
        else if (mode == 3u)
        {
            plane[0] = AsBits(1.0f);
        }
    }
}

static bool DebugTarget(Types::U32& submission, Types::I32& x, Types::I32& y)
{
    static bool parsed = false;
    static bool enabled = false;
    static Types::U32 wantedSubmission = 0;
    static Types::I32 wantedX = 0;
    static Types::I32 wantedY = 0;

    if (!parsed)
    {
        parsed = true;

        const char* text = std::getenv(GpuDraw::DEBUG_PIXEL_ENV);

        enabled = text != nullptr && std::sscanf(text, "%u,%d,%d", &wantedSubmission, &wantedX, &wantedY) == 3;
    }

    submission = wantedSubmission;
    x = wantedX;
    y = wantedY;

    return enabled;
}

static bool DebugWanted(const GpuExec::Draw& draw, const Coverage* quads, Types::U32 count)
{
    Types::U32 submission = 0;
    Types::I32 x = 0;
    Types::I32 y = 0;

    if (!DebugTarget(submission, x, y) || submission != draw.submission) return false;

    for (Types::U32 quad = 0; quad < count; ++quad)
    {
        if (quads[quad].x == (x & ~1) && quads[quad].y == (y & ~1)) return true;
    }

    return false;
}

static void DebugPixel(const GpuExec::Draw& draw, const Setup& setup, const Coverage* quads, Types::U32 count,
                       const std::vector<Types::U32>& inputs, const Ir3::Environment& environment)
{
    Types::U32 submission = 0;
    Types::I32 x = 0;
    Types::I32 y = 0;

    DebugTarget(submission, x, y);

    for (Types::U32 quad = 0; quad < count; ++quad)
    {
        if (quads[quad].x != (x & ~1) || quads[quad].y != (y & ~1)) continue;

        const Types::U32 lane = quad * 4u + static_cast<Types::U32>(x & 1) + 2u * static_cast<Types::U32>(y & 1);
        const Types::U32 lanes = fragmentGroup.laneCount;

        LOG_INFO(Log::Category::Device, "gpu debug: submission %u draw %u pixel (%d,%d) lane %u covered %u", draw.submission, draw.ordinal, x,
                 y, lane, (quads[quad].mask >> (lane & 3u)) & 1u);

        for (Types::U32 reg = 0; reg < 16u; ++reg)
        {
            LOG_INFO(Log::Category::Device, "gpu debug:   r%u in %08x %08x %08x %08x out %08x %08x %08x %08x", reg,
                     inputs[(reg * 4u) * lanes + lane], inputs[(reg * 4u + 1u) * lanes + lane], inputs[(reg * 4u + 2u) * lanes + lane],
                     inputs[(reg * 4u + 3u) * lanes + lane], Ir3::GetFull(fragmentGroup, lane, reg * 4u),
                     Ir3::GetFull(fragmentGroup, lane, reg * 4u + 1u), Ir3::GetFull(fragmentGroup, lane, reg * 4u + 2u),
                     Ir3::GetFull(fragmentGroup, lane, reg * 4u + 3u));
        }

        for (Types::U32 index = 0; index < 32u; ++index)
        {
            LOG_INFO(Log::Category::Device, "gpu debug:   c%u %g %g %g %g", index, AsFloat(environment.consts[index * 4u]),
                     AsFloat(environment.consts[index * 4u + 1u]), AsFloat(environment.consts[index * 4u + 2u]),
                     AsFloat(environment.consts[index * 4u + 3u]));
        }

        for (Types::U32 location = 0; location < environment.varyingCount && location < 16u; ++location)
        {
            const Types::U32* plane = environment.varyings + location * Ir3::VARYING_WORDS;

            LOG_INFO(Log::Category::Device, "gpu debug:   varying %u mode %u plane %g %g %g", location, setup.interpMode[location],
                     AsFloat(plane[0]), AsFloat(plane[1]), AsFloat(plane[2]));
        }
    }
}

static bool WriteQuads(const GpuExec::Draw& draw, const Setup& setup, RasterState& raster, const Coverage* quads, Types::U32 count,
                       const Ir3::Result* result);

static bool ShadeQuads(const GpuExec::Draw& draw, const Setup& setup, RasterState& raster, const Triangle& triangle, const Coverage* quads,
                       Types::U32 count)
{
    if (raster.program == nullptr) return WriteQuads(draw, setup, raster, quads, count, nullptr);

    Ir3::Environment& environment = *raster.environment;
    ShaderScope& scope = *raster.scope;

    Ir3::InitGroup(fragmentGroup, count * 4u, raster.merged, raster.program->fullComponents);

    for (Types::U32 quad = 0; quad < count; ++quad)
    {
        for (Types::U32 pixel = 0; pixel < 4u; ++pixel)
        {
            const Types::U32 lane = quad * 4u + pixel;
            const double* lambda = quads[quad].lambda[pixel];
            const double inverse[3] = { 1.0 / triangle.vertex[0].clip[3], 1.0 / triangle.vertex[1].clip[3], 1.0 / triangle.vertex[2].clip[3] };
            const double weight = lambda[0] * inverse[0] + lambda[1] * inverse[1] + lambda[2] * inverse[2];
            const double perspectiveI = weight != 0.0 ? lambda[1] * inverse[1] / weight : lambda[1];
            const double perspectiveJ = weight != 0.0 ? lambda[2] * inverse[2] / weight : lambda[2];

            for (Types::U32 kind = 0; kind < 6u; ++kind)
            {
                const Types::U32 regid = setup.ij[kind];

                if (regid == GpuRegs::REGID_NONE) continue;

                const bool perspective = kind == 0u || kind == 2u || kind == 4u;

                Ir3::SetFull(fragmentGroup, lane, regid, AsBits(static_cast<float>(perspective ? perspectiveI : lambda[1])));
                Ir3::SetFull(fragmentGroup, lane, regid + 1u, AsBits(static_cast<float>(perspective ? perspectiveJ : lambda[2])));
            }

            if (setup.fragCoordRegid != GpuRegs::REGID_NONE)
            {
                const Types::U32 pixelX = static_cast<Types::U32>(quads[quad].x + static_cast<Types::I32>(pixel & 1u));
                const Types::U32 pixelY = static_cast<Types::U32>(quads[quad].y + static_cast<Types::I32>(pixel >> 1));

                Ir3::SetFull(fragmentGroup, lane, setup.fragCoordRegid, (pixelX << GpuDraw::FRAG_COORD_SUBPIXEL_SHIFT) + GpuDraw::FRAG_COORD_CENTER);
                Ir3::SetFull(fragmentGroup, lane, setup.fragCoordRegid + 1u,
                             (pixelY << GpuDraw::FRAG_COORD_SUBPIXEL_SHIFT) + GpuDraw::FRAG_COORD_CENTER);
            }

            if (setup.faceRegid != GpuRegs::REGID_NONE)
            {
                Ir3::SetHalf(fragmentGroup, lane, setup.faceRegid, raster.backFacing ? FACE_BACK : FACE_FRONT);
            }

            if (setup.fragDepthRegid != GpuRegs::REGID_NONE)
            {
                const double depth = lambda[0] * triangle.vertex[0].window[2] + lambda[1] * triangle.vertex[1].window[2] +
                                     lambda[2] * triangle.vertex[2].window[2];

                Ir3::SetFull(fragmentGroup, lane, setup.fragDepthRegid, AsBits(static_cast<float>(depth)));
                Ir3::SetFull(fragmentGroup, lane, setup.fragDepthRegid + 1u, AsBits(static_cast<float>(weight)));
            }

            for (Types::U32 index = 0; index < setup.prefetchCount; ++index)
            {
                const Prefetch& prefetch = setup.prefetches[index];
                const Types::U32* planes = environment.varyings;

                if (prefetch.command != 1u || prefetch.source + 1u >= environment.varyingCount) return Fail(GpuDraw::Failure::FragmentInput, draw, prefetch.command);

                const Types::U32* sPlane = planes + prefetch.source * Ir3::VARYING_WORDS;
                const Types::U32* tPlane = planes + (prefetch.source + 1u) * Ir3::VARYING_WORDS;
                const float s = AsFloat(sPlane[0]) + static_cast<float>(perspectiveI) * AsFloat(sPlane[1]) +
                                static_cast<float>(perspectiveJ) * AsFloat(sPlane[2]);
                const float t = AsFloat(tPlane[0]) + static_cast<float>(perspectiveI) * AsFloat(tPlane[1]) +
                                static_cast<float>(perspectiveJ) * AsFloat(tPlane[2]);
                Types::U64 textureIova = scope.textures + static_cast<Types::U64>(prefetch.texture) * TEXTURE_DESCRIPTOR_BYTES;
                Types::U64 samplerIova = scope.samplers + static_cast<Types::U64>(prefetch.sampler) * SAMPLER_DESCRIPTOR_BYTES;

                if (prefetch.bindless && (!BindlessIova(scope, prefetch.texture, prefetch.textureIndex, textureIova) ||
                                          !BindlessIova(scope, prefetch.sampler, prefetch.samplerIndex, samplerIova)))
                {
                    return Fail(GpuDraw::Failure::Texture, draw, prefetch.texture);
                }

                GpuTexture::Bound* bound = BindTexture(scope, textureIova, samplerIova);
                float rgba[4];

                if (bound == nullptr || !GpuTexture::Sample(*bound, s, t, 0.0f, rgba)) return Fail(GpuDraw::Failure::Texture, draw, prefetch.texture);

                for (Types::U32 component = 0; component < 4u; ++component)
                {
                    if (((prefetch.mask >> component) & 1u) == 0u) continue;

                    if (prefetch.half) Ir3::SetHalf(fragmentGroup, lane, prefetch.destination + component,
                                                    static_cast<Types::U16>(Ir3::FloatToHalf(rgba[component], 0u, false)));
                    else Ir3::SetFull(fragmentGroup, lane, prefetch.destination + component, AsBits(rgba[component]));
                }
            }
        }
    }

    environment.skipPreamble = raster.preambleDone;

    std::vector<Types::U32> inputs;

    if (DebugWanted(draw, quads, count)) inputs = fragmentGroup.regs;

    const Ir3::Result result = Ir3::Run(*raster.program, fragmentGroup, environment);

    if (!inputs.empty()) DebugPixel(draw, setup, quads, count, inputs, environment);

    raster.preambleDone = true;

    if (result.status != Ir3::Status::Ok || scope.failed)
    {
        ReportShader("fragment", raster.key, result, draw);

        return Fail(GpuDraw::Failure::FragmentShader, draw, result.pc);
    }

    return WriteQuads(draw, setup, raster, quads, count, &result);
}

static bool WriteQuads(const GpuExec::Draw& draw, const Setup& setup, RasterState& raster, const Coverage* quads, Types::U32 count,
                       const Ir3::Result* result)
{
    for (Types::U32 quad = 0; quad < count; ++quad)
    {
        for (Types::U32 pixel = 0; pixel < 4u; ++pixel)
        {
            const Types::U32 lane = quad * 4u + pixel;

            if (((quads[quad].mask >> pixel) & 1u) == 0u) continue;

            ++raster.fragments;

            if (result != nullptr && ((result->killedMask >> lane) & 1ull) != 0ull) continue;

            const Types::I32 x = quads[quad].x + static_cast<Types::I32>(pixel & 1u);
            const Types::I32 y = quads[quad].y + static_cast<Types::I32>(pixel >> 1);
            Types::U32 passed = quads[quad].sampleMask[pixel];

            if (raster.stencil != nullptr || raster.depth != nullptr)
            {
                const bool shaderDepth = result != nullptr && setup.depthOutputRegid != GpuRegs::REGID_NONE;
                const double z = shaderDepth ? static_cast<double>(AsFloat(Ir3::GetFull(fragmentGroup, lane, setup.depthOutputRegid)))
                                             : static_cast<double>(quads[quad].depth[pixel]);

                passed = 0u;

                for (Types::U32 sample = 0; sample < setup.samples; ++sample)
                {
                    if (((quads[quad].sampleMask[pixel] >> sample) & 1u) == 0u) continue;

                    const bool stencilPassed = raster.stencil == nullptr || StencilTest(*raster.stencil, setup, x, y, sample, raster.backFacing);
                    const bool depthPassed = stencilPassed && (raster.depth == nullptr || DepthSample(*raster.depth, setup, x, y, sample, z, true));

                    if (raster.stencil != nullptr) StencilUpdate(*raster.stencil, setup, x, y, sample, raster.backFacing, stencilPassed, depthPassed);
                    if (depthPassed) passed |= 1u << sample;
                }
            }

            if (passed == 0u || result == nullptr) continue;

            for (Types::U32 index = 0; index < setup.targetCount; ++index)
            {
                TargetState& state = raster.targets[index];

                if (!state.enabled) continue;

                float color[4];
                float second[4] = { 0.0f, 0.0f, 0.0f, 0.0f };

                OutputColor(fragmentGroup, lane, index, state.outputRegid, state.outputHalf, color);

                if (state.secondRegid != GpuRegs::REGID_NONE)
                {
                    OutputColor(fragmentGroup, lane, index + 1u, state.secondRegid, state.secondHalf, second);
                }

                for (Types::U32 sample = 0; sample < state.samples; ++sample)
                {
                    if (((passed >> sample) & 1u) == 0u) continue;
                    if (!WriteFragment(state, setup, x, y, sample, color, second)) return Fail(GpuDraw::Failure::Blend, draw, state.blend);
                }
            }

            ++raster.fragmentsWritten;
        }
    }

    return true;
}

static bool Rasterize(const GpuExec::Draw& draw, const Setup& setup, RasterState& raster, const Triangle& triangle, const Rect& area)
{
    Ir3::Environment& environment = *raster.environment;

    const double scale = static_cast<double>(1u << GpuDraw::SUBPIXEL_BITS);
    Types::I64 vx[3];
    Types::I64 vy[3];

    for (Types::U32 index = 0; index < 3u; ++index)
    {
        vx[index] = static_cast<Types::I64>(std::llround(static_cast<double>(triangle.vertex[index].window[0]) * scale));
        vy[index] = static_cast<Types::I64>(std::llround(static_cast<double>(triangle.vertex[index].window[1]) * scale));
    }

    const __int128 area2 = EdgeValue(vx[0], vy[0], vx[1], vy[1], vx[2], vy[2]);

    if (area2 == 0) return true;

    raster.backFacing = !setup.alwaysFront && (area2 > 0) != setup.frontClockwise;

    if (!setup.alwaysFront && (raster.backFacing ? setup.cullBack : setup.cullFront)) return true;

    const float depthOffset = static_cast<float>(PolygonOffset(setup, raster.depth, triangle));
    const float depthZ[3] = { triangle.vertex[0].window[2] + depthOffset, triangle.vertex[1].window[2] + depthOffset,
                              triangle.vertex[2].window[2] + depthOffset };

    DepthScaleWide(depthZ, area2, raster.depthScale);

    const bool earlyDepth = raster.depth != nullptr && (setup.depthControl & 1u) != 0u && raster.stencil == nullptr &&
                            setup.depthOutputRegid == GpuRegs::REGID_NONE;

    const Types::U32 order[3] = { 0u, area2 > 0 ? 1u : 2u, area2 > 0 ? 2u : 1u };
    const double areaAbs = static_cast<double>(area2 > 0 ? area2 : -area2);
    Types::I64 bias[3];

    for (Types::U32 edge = 0; edge < 3u; ++edge)
    {
        const Types::U32 from = order[(edge + 1u) % 3u];
        const Types::U32 to = order[(edge + 2u) % 3u];
        const Types::I64 dx = vx[to] - vx[from];
        const Types::I64 dy = vy[to] - vy[from];
        const bool topLeft = dy < 0 || (dy == 0 && dx > 0);

        bias[edge] = topLeft ? 0 : -1;
    }

    Rect bounds = Intersect(TriangleBounds(triangle), area);

    if (Empty(bounds)) return true;

    bounds.x1 &= ~1;
    bounds.y1 &= ~1;

    std::vector<Types::U32> planes;
    BuildPlanes(setup, triangle, planes);
    environment.varyings = planes.data();
    environment.varyingCount = static_cast<Types::U32>(planes.size() / Ir3::VARYING_WORDS);

    Coverage batch[GpuDraw::QUADS_PER_GROUP];
    Types::U32 batched = 0;

    for (Types::I32 y = bounds.y1; y <= bounds.y2; y += 2)
    {
        for (Types::I32 x = bounds.x1; x <= bounds.x2; x += 2)
        {
            Coverage& quad = batch[batched];

            quad.x = x;
            quad.y = y;
            quad.mask = 0u;

            for (Types::U32 pixel = 0; pixel < 4u; ++pixel)
            {
                const Types::I32 px = x + static_cast<Types::I32>(pixel & 1u);
                const Types::I32 py = y + static_cast<Types::I32>(pixel >> 1);
                const Types::I64 cx = static_cast<Types::I64>(px) * (1 << GpuDraw::SUBPIXEL_BITS) + (1 << (GpuDraw::SUBPIXEL_BITS - 1u));
                const Types::I64 cy = static_cast<Types::I64>(py) * (1 << GpuDraw::SUBPIXEL_BITS) + (1 << (GpuDraw::SUBPIXEL_BITS - 1u));
                const bool scissored = px >= area.x1 && px <= area.x2 && py >= area.y1 && py <= area.y2;

                for (Types::U32 edge = 0; edge < 3u; ++edge)
                {
                    const Types::U32 from = order[(edge + 1u) % 3u];
                    const Types::U32 to = order[(edge + 2u) % 3u];

                    quad.lambda[pixel][order[edge]] = static_cast<double>(EdgeValue(vx[from], vy[from], vx[to], vy[to], cx, cy)) / areaAbs;
                }

                quad.depth[pixel] = InterpolateDepthWide(raster.depthScale, EdgeValue(vx[2], vy[2], vx[0], vy[0], cx, cy),
                                                         EdgeValue(vx[0], vy[0], vx[1], vy[1], cx, cy));

                quad.sampleMask[pixel] = 0u;

                for (Types::U32 sample = 0; sample < setup.samples && scissored; ++sample)
                {
                    const Types::I64 sx = static_cast<Types::I64>(px) * (1 << GpuDraw::SUBPIXEL_BITS) + setup.sampleX[sample];
                    const Types::I64 sy = static_cast<Types::I64>(py) * (1 << GpuDraw::SUBPIXEL_BITS) + setup.sampleY[sample];
                    bool inside = true;

                    for (Types::U32 edge = 0; edge < 3u && inside; ++edge)
                    {
                        const Types::U32 from = order[(edge + 1u) % 3u];
                        const Types::U32 to = order[(edge + 2u) % 3u];

                        if (EdgeValue(vx[from], vy[from], vx[to], vy[to], sx, sy) + bias[edge] < 0) inside = false;
                    }

                    if (inside) quad.sampleMask[pixel] |= static_cast<Types::U8>(1u << sample);
                }

                if (quad.sampleMask[pixel] != 0u) quad.mask |= 1u << pixel;
            }

            if (earlyDepth && quad.mask != 0u) EarlyDepth(setup, raster, quad);
            if (quad.mask == 0u) continue;

            ++batched;

            if (batched == GpuDraw::QUADS_PER_GROUP)
            {
                if (!ShadeQuads(draw, setup, raster, triangle, batch, batched)) return false;

                batched = 0;
            }
        }
    }

    if (batched != 0u) return ShadeQuads(draw, setup, raster, triangle, batch, batched);

    return true;
}

static bool GatherJobs(const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup, Types::U32 instance,
                       std::vector<Types::U32>& indices, std::vector<VertexJob>& jobs, std::vector<Types::U32>& slots)
{
    if (draw.indices > MAX_CPU_DRAW_INDICES) return Fail(GpuDraw::Failure::IndexSource, draw, draw.indices);

    indices.resize(draw.indices);

    for (Types::U32 index = 0; index < draw.indices; ++index)
    {
        Types::U32 value = index;

        if (setup.indexed)
        {
            value = 0u;

            if (draw.maxIndices != 0u && draw.firstIndex + index >= draw.maxIndices) ++counters.vertexFetchOutOfBounds;

            if (!GpuMemory::Read(space, draw.indexBase + static_cast<Types::U64>(draw.firstIndex + index) * setup.indexBytes, &value,
                                 setup.indexBytes))
            {
                return Fail(GpuDraw::Failure::IndexSource, draw, index);
            }
        }

        indices[index] = value + setup.indexOffset;
    }

    std::unordered_map<Types::U32, Types::U32> seen;
    const Types::U32 first = static_cast<Types::U32>(jobs.size());

    slots.resize(draw.indices);

    for (Types::U32 index = 0; index < draw.indices; ++index)
    {
        auto found = seen.find(indices[index]);

        if (found != seen.end())
        {
            slots[index] = found->second;
            continue;
        }

        const Types::U32 slot = static_cast<Types::U32>(jobs.size()) - first;
        VertexJob job;
        job.index = indices[index];
        job.instance = instance;
        jobs.push_back(job);
        seen.emplace(indices[index], slot);
        slots[index] = slot;
    }

    return true;
}

static Vertex OffsetInWindow(const Setup& setup, const Vertex& vertex, float dx, float dy)
{
    Vertex out = vertex;

    out.clip[0] += setup.viewport[1] != 0.0f ? dx / setup.viewport[1] * vertex.clip[3] : 0.0f;
    out.clip[1] += setup.viewport[3] != 0.0f ? dy / setup.viewport[3] * vertex.clip[3] : 0.0f;

    return out;
}

static void EmitSegment(const Setup& setup, const Vertex& first, const Vertex& last, std::vector<Triangle>& triangles)
{
    if (first.clip[3] <= GpuDraw::W_EPSILON && last.clip[3] <= GpuDraw::W_EPSILON) return;

    Vertex a = first;
    Vertex b = last;

    if (a.clip[3] <= GpuDraw::W_EPSILON) a = Lerp(first, last, (GpuDraw::W_EPSILON * 2.0f - first.clip[3]) / (last.clip[3] - first.clip[3]));
    if (b.clip[3] <= GpuDraw::W_EPSILON) b = Lerp(last, first, (GpuDraw::W_EPSILON * 2.0f - last.clip[3]) / (first.clip[3] - last.clip[3]));

    const float dx = (b.clip[0] / b.clip[3] - a.clip[0] / a.clip[3]) * setup.viewport[1];
    const float dy = (b.clip[1] / b.clip[3] - a.clip[1] / a.clip[3]) * setup.viewport[3];
    const float length = std::sqrt(dx * dx + dy * dy);
    const float half = setup.lineHalfWidth;
    float offsetX = 0.0f;
    float offsetY = 0.0f;

    if (length == 0.0f || half <= 0.0f) return;

    if (setup.rectangularLines)
    {
        offsetX = -dy / length * half;
        offsetY = dx / length * half;
    }
    else if (std::fabs(dx) >= std::fabs(dy))
    {
        offsetY = half;
    }
    else
    {
        offsetX = half;
    }

    const Vertex a0 = OffsetInWindow(setup, a, offsetX, offsetY);
    const Vertex a1 = OffsetInWindow(setup, a, -offsetX, -offsetY);
    const Vertex b0 = OffsetInWindow(setup, b, offsetX, offsetY);
    const Vertex b1 = OffsetInWindow(setup, b, -offsetX, -offsetY);

    EmitTriangle(setup, a0, a1, b0, setup.provokingLast ? 2u : 0u, triangles);
    EmitTriangle(setup, b0, a1, b1, setup.provokingLast ? 2u : 1u, triangles);
}

static void EmitPoint(const Setup& setup, const Vertex& vertex, std::vector<Triangle>& triangles)
{
    if (vertex.clip[3] <= GpuDraw::W_EPSILON) return;

    float size = setup.pointSizeLocation < GpuDraw::MAX_LOCATIONS ? vertex.locations[setup.pointSizeLocation] : setup.pointSize;

    if (setup.pointMax > 0.0f) size = std::max(setup.pointMin, std::min(setup.pointMax, size));

    const float half = size * 0.5f;

    if (!(half > 0.0f)) return;

    const Vertex topLeft = OffsetInWindow(setup, vertex, -half, -half);
    const Vertex topRight = OffsetInWindow(setup, vertex, half, -half);
    const Vertex bottomLeft = OffsetInWindow(setup, vertex, -half, half);
    const Vertex bottomRight = OffsetInWindow(setup, vertex, half, half);

    EmitTriangle(setup, topLeft, topRight, bottomLeft, 0u, triangles);
    EmitTriangle(setup, topRight, bottomRight, bottomLeft, 0u, triangles);
}

static void Assemble(const Setup& setup, const std::vector<Vertex>& vertices, const std::vector<Types::U32>& slots, std::size_t base,
                     std::vector<Triangle>& triangles)
{
    const Types::U32 count = static_cast<Types::U32>(slots.size());

    if (IsPointPrimitive(setup.primitive))
    {
        for (Types::U32 index = 0; index < count; ++index) EmitPoint(setup, vertices[base + slots[index]], triangles);

        return;
    }

    if (setup.primitive == GpuDraw::PRIM_LINELIST)
    {
        for (Types::U32 index = 0; index + 1u < count; index += 2u)
        {
            EmitSegment(setup, vertices[base + slots[index]], vertices[base + slots[index + 1u]], triangles);
        }

        return;
    }

    if (setup.primitive == GpuDraw::PRIM_LINESTRIP || setup.primitive == GpuDraw::PRIM_LINELOOP)
    {
        for (Types::U32 index = 0; index + 1u < count; ++index)
        {
            EmitSegment(setup, vertices[base + slots[index]], vertices[base + slots[index + 1u]], triangles);
        }

        if (setup.primitive == GpuDraw::PRIM_LINELOOP && count > 2u)
        {
            EmitSegment(setup, vertices[base + slots[count - 1u]], vertices[base + slots[0]], triangles);
        }

        return;
    }

    if (setup.primitive == GpuDraw::PRIM_RECTLIST)
    {
        for (Types::U32 index = 0; index + 1u < count; index += 2u)
        {
            const Vertex& first = vertices[base + slots[index]];
            const Vertex& last = vertices[base + slots[index + 1u]];
            Vertex right = first;
            Vertex below = first;

            right.clip[0] = last.clip[0];
            below.clip[1] = last.clip[1];

            for (Types::U32 location = 0; location < GpuDraw::MAX_LOCATIONS; ++location)
            {
                const bool alongX = (location & 1u) == 0u;

                right.locations[location] = alongX ? last.locations[location] : first.locations[location];
                below.locations[location] = alongX ? first.locations[location] : last.locations[location];
            }

            EmitTriangle(setup, first, right, below, 0u, triangles);
            EmitTriangle(setup, right, last, below, 0u, triangles);
        }

        return;
    }

    if (setup.primitive == GpuDraw::PRIM_TRILIST)
    {
        for (Types::U32 index = 0; index + 2u < count; index += 3u)
        {
            EmitTriangle(setup, vertices[base + slots[index]], vertices[base + slots[index + 1u]], vertices[base + slots[index + 2u]],
                         setup.provokingLast ? 2u : 0u, triangles);
        }

        return;
    }

    if (setup.primitive == GpuDraw::PRIM_TRISTRIP)
    {
        for (Types::U32 index = 0; index + 2u < count; ++index)
        {
            const Types::U32 a = (index & 1u) != 0u ? index + 1u : index;
            const Types::U32 b = (index & 1u) != 0u ? index : index + 1u;

            EmitTriangle(setup, vertices[base + slots[a]], vertices[base + slots[b]], vertices[base + slots[index + 2u]],
                         setup.provokingLast ? 2u : 0u, triangles);
        }

        return;
    }

    for (Types::U32 index = 1; index + 1u < count; ++index)
    {
        EmitTriangle(setup, vertices[base + slots[0]], vertices[base + slots[index]], vertices[base + slots[index + 1u]],
                     setup.provokingLast ? 2u : 0u, triangles);
    }
}

static bool RasterizeArea(BandWork& work, const Rect& area)
{
    static thread_local std::vector<Types::U32> privateConsts;
    static thread_local ShaderScope scope;
    const bool writesConsts = work.program == nullptr || work.program->writesConsts;

    if (writesConsts) privateConsts.assign(work.consts, work.consts + GpuExec::CONST_DWORDS);

    InitScope(scope, *work.space, work.setup->psTextures, work.setup->psSamplers, *work.setup, work.setup->psUbos, true, work.textures);

    Ir3::Environment environment = MakeEnvironment(privateConsts, scope, work.booleanMask);

    if (!writesConsts)
    {
        environment.consts = work.consts;
        environment.constCount = GpuExec::CONST_DWORDS;
    }
    RasterState raster = {};
    raster.program = work.program;
    raster.key = work.key;
    raster.merged = work.merged;
    raster.environment = &environment;
    raster.scope = &scope;
    raster.targets = work.targets;
    raster.stencil = work.stencil;
    raster.depth = work.depth;

    bool ok = true;

    for (const Triangle& triangle : *work.triangles)
    {
        if (Rasterize(*work.draw, *work.setup, raster, triangle, area)) continue;

        ok = false;

        break;
    }

    work.fragments.fetch_add(raster.fragments, std::memory_order_relaxed);
    work.fragmentsWritten.fetch_add(raster.fragmentsWritten, std::memory_order_relaxed);

    return ok;
}

static Rect BandArea(const Rect& area, Types::U32 band, Types::U32 bands)
{
    const Types::I32 top = area.y1 & ~1;
    const Types::I32 rows = area.y2 - top + 1;
    const Types::I32 height = ((rows + static_cast<Types::I32>(bands) - 1) / static_cast<Types::I32>(bands) + 1) & ~1;
    Rect result = area;

    result.y1 = std::max(area.y1, top + static_cast<Types::I32>(band) * height);
    result.y2 = std::min(area.y2, top + static_cast<Types::I32>(band + 1u) * height - 1);

    return result;
}

static void RasterizeBand(void* opaque, Types::U32 band)
{
    BandWork& work = *static_cast<BandWork*>(opaque);
    const Rect area = BandArea(work.area, band, work.bands);

    if (Empty(area) || work.failed.load(std::memory_order_relaxed)) return;
    if (!RasterizeArea(work, area)) work.failed.store(true, std::memory_order_relaxed);
}

static Types::U32 BandsFor(const Rect& area)
{
    const Types::U32 threads = GpuBands::Count();
    const Types::U32 rows = static_cast<Types::U32>(area.y2 - area.y1 + 1);

    if (threads <= 1u || GpuMemory::IsRecording() || rows < GpuDraw::MIN_BAND_ROWS * 2u) return 1u;

    return std::min(threads * GpuDraw::BANDS_PER_THREAD, rows / GpuDraw::MIN_BAND_ROWS);
}

static Types::U64 MixWord(Types::U64 hash, Types::U64 word)
{
    hash ^= word;

    return hash * 0x100000001B3ull;
}

static Types::U64 MixWords(Types::U64 hash, const Types::U32* words, Types::U32 count)
{
    for (Types::U32 index = 0; index < count; ++index) hash = MixWord(hash, words[index]);

    return hash;
}

static Types::U64 MixFloats(Types::U64 hash, const float* values, Types::U32 count)
{
    for (Types::U32 index = 0; index < count; ++index) hash = MixWord(hash, AsBits(values[index]));

    return hash;
}

struct CachedDraw
{
    bool valid;
    Types::U64 signature;
    std::vector<Triangle> triangles;
    Rect used;
    Types::U32 planeStride;
    std::vector<Types::U32> planes;
    std::vector<float> depthBias;
};

static Types::U32 UploadedConsts(Types::U32 constDwords, const Ir3::Program* program)
{
    const Types::U32 used = program != nullptr ? program->constLimit : 0u;

    if (used == Ir3::CONST_LIMIT_ALL) return GpuExec::CONST_DWORDS;

    const Types::U32 wanted = std::max(constDwords, used);
    const Types::U32 aligned = (wanted + GpuDraw::CONST_UPLOAD_ALIGNMENT - 1u) & ~(GpuDraw::CONST_UPLOAD_ALIGNMENT - 1u);

    return std::min(std::max(aligned, GpuDraw::CONST_UPLOAD_ALIGNMENT), GpuExec::CONST_DWORDS);
}

static void BuildDrawPlanes(const Setup& setup, const std::vector<Triangle>& triangles, const TargetState* depth, Types::U32 stride,
                            std::vector<Types::U32>& planes, std::vector<float>& depthBias)
{
    static std::vector<Types::U32> single;

    depthBias.assign(triangles.size(), 0.0f);

    for (std::size_t index = 0; depth != nullptr && setup.polygonOffset && index < triangles.size(); ++index)
    {
        depthBias[index] = static_cast<float>(PolygonOffset(setup, depth, triangles[index]));
    }

    planes.resize(triangles.size() * stride);

    for (std::size_t index = 0; index < triangles.size(); ++index)
    {
        BuildPlanes(setup, triangles[index], single);
        std::copy(single.begin(), single.end(), planes.begin() + static_cast<std::ptrdiff_t>(index * stride));
    }
}

static bool PreambleOnCpu(const GpuMemory::Space& space, const Setup& setup, const Ir3::Program& program, bool merged, const Types::U32* consts,
                          Types::U32 booleanMask, const GpuMetal::DrawRequest& request, std::vector<Types::U32>& output)
{
    static ShaderScope scope;
    static Ir3::Group group;
    bool preamble = false;

    for (const Ir3Isa::Instr& instr : program.decoded)
    {
        if (instr.op == Ir3Isa::Op::Shps) preamble = true;
        if (instr.op == Ir3Isa::Op::Shpe) break;
        if (preamble && (instr.cat == 5 || (instr.cat == 6 && instr.op != Ir3Isa::Op::Ldc && instr.op != Ir3Isa::Op::LdcK && instr.op != Ir3Isa::Op::Stc)))
        {
            return false;
        }
    }

    if (!preamble) return false;

    for (Types::U32 slot = 0; slot < request.uboCount; ++slot)
    {
        if (GpuMetal::PendingWrites(request.uboAddress[slot], request.uboSize[slot])) return false;
    }

    output.assign(consts, consts + GpuExec::CONST_DWORDS);
    InitScope(scope, space, setup.psTextures, setup.psSamplers, setup, setup.psUbos, true, nullptr);

    Ir3::Environment environment = MakeEnvironment(output, scope, booleanMask);

    environment.preambleOnly = true;
    Ir3::InitGroup(group, 1u, merged);

    const Ir3::Result result = Ir3::Run(program, group, environment);

    return result.status == Ir3::Status::Ok && !scope.failed;
}

static bool DrawOnMetal(const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup, const std::vector<Triangle>& triangles,
                        CachedDraw* cached, const Rect& area, const Ir3::Program* program, Types::U64 key, bool merged, const Types::U32* consts,
                        Types::U32 constDwords, Types::U32 booleanMask, const TargetState* targets, const TargetState* stencil,
                        const TargetState* depth, Types::U64 gpuGeometry)
{
    static std::vector<Types::U32> freshPlanes;
    static std::vector<float> freshBias;
    const Types::U32 stride = std::max(setup.locationCount, 1u) * Ir3::VARYING_WORDS;
    std::vector<Types::U32>& planes = cached != nullptr ? cached->planes : freshPlanes;
    std::vector<float>& depthBias = cached != nullptr ? cached->depthBias : freshBias;

    if (gpuGeometry == 0u && (cached == nullptr || cached->planeStride != stride || depthBias.size() != triangles.size() || triangles.empty()))
    {
        BuildDrawPlanes(setup, triangles, depth, stride, planes, depthBias);

        if (cached != nullptr) cached->planeStride = stride;
    }

    GpuMetal::DrawRequest request = {};

    request.submission = draw.submission;
    request.ordinal = draw.ordinal;
    request.setup = &setup;
    request.triangles = &triangles;
    request.planes = &planes;
    request.planeStride = stride;
    request.area = area;
    request.program = program;
    request.programKey = key;
    request.merged = merged;
    request.consts = consts;
    request.constDwords = UploadedConsts(constDwords, program);
    request.geometryKey = cached != nullptr ? MixWord(MixWord(cached->signature, draw.pass), draw.binOrdinal) | 1ull : 0u;
    request.gpuGeometry = gpuGeometry;
    request.booleanMask = booleanMask;
    const bool colorEnabled = !setup.fragmentDisabled && setup.targetCount != 0u;
    const TargetState* sized = depth != nullptr ? depth : stencil;

    request.targetCount = colorEnabled ? setup.targetCount : 0u;
    request.passWidth = sized != nullptr ? sized->target.desc.width : 0u;
    request.passHeight = sized != nullptr ? sized->target.desc.height : 0u;
    request.passOffsetX = sized != nullptr ? sized->offsetX : 0;
    request.passOffsetY = sized != nullptr ? sized->offsetY : 0;

    if (sized != nullptr)
    {
        request.depthStencilPlan.enabled = true;
        request.depthStencilPlan.sysmem = sized->sysmem;
        request.depthStencilPlan.target = sized->target;
        request.depthStencilPlan.bytes = sized->bytes;
        request.depthStencilPlan.format = sized->format;
        request.depthStencilPlan.swap = Surface::SWAP_WZYX;
        request.depthStencilPlan.offsetX = sized->offsetX;
        request.depthStencilPlan.offsetY = sized->offsetY;
        request.depthStencilPlan.samples = sized->samples;
    }
    request.stencil = stencil != nullptr;
    request.stencilSysmem = stencil != nullptr && stencil->sysmem;
    request.stencilAddress = stencil != nullptr ? stencil->target.desc.address : 0u;
    request.stencilPitch = stencil != nullptr ? stencil->target.desc.pitch : 0u;
    request.stencilBytes = stencil != nullptr ? stencil->bytes : 0u;
    request.depth = depth != nullptr;
    request.depthSysmem = depth != nullptr && depth->sysmem;
    request.depthFormat = depth != nullptr ? depth->format : 0u;
    request.depthAddress = depth != nullptr ? depth->target.desc.address : 0u;
    request.depthPitch = depth != nullptr ? depth->target.desc.pitch : 0u;
    request.depthBias = &depthBias;

    if (program != nullptr)
    {
        static Ir3Msl::Bindings bindings;
        static ShaderScope scope;

        if (!Ir3Msl::AssignBindings(*program, bindings)) return false;

        InitScope(scope, space, setup.psTextures, setup.psSamplers, setup, setup.psUbos, true, nullptr);

        for (Types::U32 slot = 0; slot < bindings.uboCount; ++slot)
        {
            const Ir3Msl::UboBinding& ubo = bindings.ubos[slot];
            Types::U64 descriptor = 0;

            if (!UboDescriptor(scope, ubo.bindless, ubo.base, ubo.index, descriptor)) return false;

            request.uboAddress[slot] = descriptor & UBO_ADDRESS_MASK;
            request.uboSize[slot] = (descriptor >> UBO_SIZE_SHIFT) * UBO_SIZE_UNIT;
        }

        request.uboCount = bindings.uboCount;

        static std::vector<Types::U32> preambleConsts;

        if (PreambleOnCpu(space, setup, *program, merged, consts, booleanMask, request, preambleConsts))
        {
            request.consts = preambleConsts.data();
            request.preambleDone = true;
        }
    }

    for (Types::U32 index = 0; index < request.targetCount && index < GpuDraw::MAX_TARGETS; ++index)
    {
        const TargetState& state = targets[index];
        GpuState::TargetPlan& plan = request.targets[index];

        plan.enabled = state.enabled;
        plan.sysmem = state.sysmem;
        plan.target = state.target;
        plan.bytes = state.bytes;
        plan.format = state.format;
        plan.swap = state.swap;
        plan.control = state.control;
        plan.blend = state.blend;
        plan.outputRegid = state.outputRegid;
        plan.outputHalf = state.outputHalf;
        plan.offsetX = state.offsetX;
        plan.offsetY = state.offsetY;
        plan.samples = state.samples;
    }

    return GpuMetal::Draw(space, request);
}

static bool ShapesCoverage(const Ir3::Program& program, const Setup& setup)
{
    if (setup.depthOutputRegid != GpuRegs::REGID_NONE) return true;

    for (const Ir3Isa::Instr& instr : program.decoded)
    {
        if (instr.op == Ir3Isa::Op::Kill) return true;
    }

    return false;
}

struct PassCache
{
    Types::U32 pass;
    Types::U64 bytes;
    std::vector<CachedDraw> draws;
};

static PassCache passCache;

static Types::U32 ConstDwords(const Types::U32* regs, Types::U32 reg)
{
    const Types::U32 length = (regs[reg] & GpuDraw::CONSTLEN_MASK) * GpuDraw::CONSTLEN_DWORDS;

    return length == 0u ? GpuExec::CONST_DWORDS : std::min(length, GpuExec::CONST_DWORDS);
}

static Types::U64 VertexSignature(const GpuExec::Context& context, const GpuExec::Draw& draw, const Setup& setup)
{
    const Types::U32* regs = context.regs;
    Types::U64 hash = 0xCBF29CE484222325ull;
    const Types::U32 drawWords[] = { draw.opcode, draw.initiator, draw.instances, draw.indices, draw.firstIndex,
                                     static_cast<Types::U32>(draw.indexBase), static_cast<Types::U32>(draw.indexBase >> 32), draw.maxIndices,
                                     draw.offsetsFromPacket ? 1u : 0u, draw.vertexOffset, draw.firstInstance, draw.drawIndex,
                                     static_cast<Types::U32>(draw.indirectIova), static_cast<Types::U32>(draw.indirectIova >> 32) };

    hash = MixWords(hash, drawWords, static_cast<Types::U32>(sizeof(drawWords) / sizeof(drawWords[0])));
    hash = MixWords(hash, regs + GpuRegs::VFD_CNTL_0, GpuDraw::VFD_REGISTER_SPAN);
    hash = MixWords(hash, regs + GpuRegs::SP_VS_BOOLEAN_CF_MASK, GpuDraw::SP_VS_REGISTER_SPAN);
    hash = MixWord(hash, regs[GpuRegs::PC_RESTART_INDEX]);
    hash = MixWords(hash, context.consts[GpuExec::STAGE_VS], ConstDwords(regs, GpuRegs::SP_VS_CONST_CONFIG));

    for (Types::U32 slot = 0; slot < GpuExec::UBO_SLOTS; ++slot) hash = MixWord(hash, context.ubos[GpuExec::STAGE_VS][slot]);

    const Types::U32 setupWords[] = { setup.primitive, setup.indexed ? 1u : 0u, setup.indexBytes, setup.decodeCount, setup.vertexIdRegid,
                                      setup.instanceIdRegid, setup.indexOffset, setup.instanceStart, setup.outputCount,
                                      setup.positionLocation, setup.locationCount, setup.provokingLast ? 1u : 0u,
                                      setup.frontClockwise ? 1u : 0u, setup.cullFront ? 1u : 0u, setup.cullBack ? 1u : 0u,
                                      setup.alwaysFront ? 1u : 0u, setup.rectangularLines ? 1u : 0u, setup.pointSizeLocation,
                                      static_cast<Types::U32>(setup.vsTextures), static_cast<Types::U32>(setup.vsTextures >> 32),
                                      static_cast<Types::U32>(setup.vsSamplers), static_cast<Types::U32>(setup.vsSamplers >> 32) };
    const float setupFloats[] = { setup.lineHalfWidth, setup.pointSize, setup.pointMin, setup.pointMax };

    hash = MixWords(hash, setupWords, static_cast<Types::U32>(sizeof(setupWords) / sizeof(setupWords[0])));
    hash = MixFloats(hash, setupFloats, static_cast<Types::U32>(sizeof(setupFloats) / sizeof(setupFloats[0])));
    hash = MixFloats(hash, setup.viewport, 6u);
    hash = MixWords(hash, setup.interpMode, std::min(setup.locationCount, GpuDraw::MAX_LOCATIONS));
    hash = MixWord(hash, (setup.polygonOffset ? 1ull : 0ull) | (static_cast<Types::U64>(setup.depthFormat) << 8));

    const float offsets[] = { setup.polygonOffsetScale, setup.polygonOffsetUnits, setup.polygonOffsetClamp };

    hash = MixFloats(hash, offsets, 3u);

    for (Types::U32 index = 0; index < setup.decodeCount && index < GpuDraw::MAX_DECODES; ++index)
    {
        const GpuState::Decode& decode = setup.decodes[index];
        const Types::U32 words[] = { decode.buffer, decode.offset, decode.format, decode.swap, decode.instanced ? 1u : 0u,
                                     decode.normalize ? 1u : 0u, decode.stepRate, decode.regid, decode.mask };

        hash = MixWords(hash, words, static_cast<Types::U32>(sizeof(words) / sizeof(words[0])));
    }

    for (Types::U32 index = 0; index < setup.outputCount && index < GpuDraw::MAX_OUTPUTS; ++index)
    {
        const Types::U32 words[] = { setup.outputs[index].regid, setup.outputs[index].mask, setup.outputs[index].location };

        hash = MixWords(hash, words, 3u);
    }

    for (Types::U32 slot = 0; slot < GpuExec::UBO_SLOTS; ++slot) hash = MixWord(hash, setup.vsUbos[slot]);
    for (Types::U32 set = 0; set < GpuExec::BINDLESS_SETS; ++set) hash = MixWord(hash, setup.bindlessBases[set]);

    return hash;
}

static bool BuildTriangles(const GpuExec::Context& context, const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup,
                           std::vector<Triangle>& triangles, Rect& used)
{
    std::vector<Types::U32> indices;
    std::vector<Types::U32> slots;
    std::vector<VertexJob> jobs;
    std::vector<Vertex> vertices;
    const Types::U32 instances = std::max(draw.instances, 1u);

    if (!GatherJobs(space, draw, setup, 0u, indices, jobs, slots)) return false;

    const Types::U32 unique = static_cast<Types::U32>(jobs.size());

    if (static_cast<Types::U64>(unique) * instances > MAX_CPU_DRAW_JOBS)
    {
        return Fail(GpuDraw::Failure::IndexSource, draw, instances);
    }

    jobs.reserve(static_cast<std::size_t>(unique) * instances);

    for (Types::U32 instance = 1; instance < instances; ++instance)
    {
        for (Types::U32 job = 0; job < unique; ++job)
        {
            VertexJob copy = jobs[job];

            copy.instance = instance;
            jobs.push_back(copy);
        }
    }

    if (!ShadeVertices(context, space, draw, setup, jobs, vertices)) return false;

    for (Types::U32 instance = 0; instance < instances; ++instance) Assemble(setup, vertices, slots, static_cast<std::size_t>(instance) * unique, triangles);

    if (!setup.alwaysFront && (setup.cullFront || setup.cullBack))
    {
        triangles.erase(std::remove_if(triangles.begin(), triangles.end(), [&](const Triangle& triangle) { return FaceCulled(setup, triangle); }),
                        triangles.end());
    }

    used = { 0x7FFFFFFF, 0x7FFFFFFF, -0x7FFFFFFF, -0x7FFFFFFF };

    for (const Triangle& triangle : triangles)
    {
        const Rect bounds = TriangleBounds(triangle);

        used.x1 = std::min(used.x1, bounds.x1);
        used.y1 = std::min(used.y1, bounds.y1);
        used.x2 = std::max(used.x2, bounds.x2);
        used.y2 = std::max(used.y2, bounds.y2);
    }

    return true;
}

static std::unordered_set<Types::U64> gpuGeometryRefused;

static bool DrawGpuGeometry(GpuExec::Context& context, const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup, bool binned,
                            Types::U64 signature);

static CachedDraw* PassEntry(const GpuExec::Draw& draw)
{
    if (passCache.pass != draw.pass)
    {
        passCache.pass = draw.pass;
        passCache.bytes = 0u;
        passCache.draws.clear();
        gpuGeometryRefused.clear();
        GpuMetal::ReleaseAllGeometry();
    }

    if (draw.bins <= 1u) return nullptr;

    if (draw.binOrdinal >= passCache.draws.size()) passCache.draws.resize(draw.binOrdinal + 1u);

    return &passCache.draws[draw.binOrdinal];
}

bool GpuDraw::Execute(GpuExec::Context& context, const GpuMemory::Space& space, const GpuExec::Draw& draw)
{
    ++counters.draws;

    static Setup setup;

    if (!DecodeSetup(context, draw, setup))
    {
        ++counters.failed;

        return false;
    }

    const Types::U32* regs = context.regs;

    if ((regs[GpuRegs::RB_DEPTH_CNTL] & 3u) != 0u) ++counters.depthIgnored;
    if ((regs[GpuRegs::RB_STENCIL_CNTL] & 1u) != 0u) ++counters.stencilIgnored;

    const bool stencilEnabled = (setup.stencilControl & 1u) != 0u;
    const bool colorEnabled = !setup.fragmentDisabled && setup.targetCount != 0u;
    const bool depthWrites = DepthEnabled(setup) && (setup.depthControl & 2u) != 0u;

    if (!colorEnabled) ++counters.fragmentShaderDisabled;

    if (!colorEnabled && !stencilEnabled && !depthWrites)
    {
        ++counters.completed;

        return true;
    }

    CachedDraw* cached = PassEntry(draw);
    const Types::U64 signature = cached != nullptr ? VertexSignature(context, draw, setup) : 0u;

    if (DrawGpuGeometry(context, space, draw, setup, cached != nullptr, signature))
    {
        ++counters.completed;

        return true;
    }

    std::vector<Triangle> built;
    const std::vector<Triangle>* shaded = &built;
    Rect used = {};

    if (cached != nullptr && cached->valid && cached->signature == signature)
    {
        shaded = &cached->triangles;
        used = cached->used;
        ++counters.passCached;
    }
    else
    {
        const Types::U64 vertexStart = Clock::HostNanos();

        if (!BuildTriangles(context, space, draw, setup, built, used))
        {
            ++counters.failed;

            return false;
        }

        counters.vertexNanos += Clock::HostNanos() - vertexStart;

        if (cached != nullptr)
        {
            passCache.bytes -= cached->valid ? cached->triangles.size() * sizeof(Triangle) : 0u;
            cached->valid = false;
            cached->planes.clear();
            cached->depthBias.clear();

            if (passCache.bytes + built.size() * sizeof(Triangle) <= GpuDraw::PASS_CACHE_BYTES)
            {
                cached->valid = true;
                cached->signature = signature;
                cached->used = used;
                cached->triangles = std::move(built);
                passCache.bytes += cached->triangles.size() * sizeof(Triangle);
                shaded = &cached->triangles;
            }
        }
    }

    if (cached != nullptr && !cached->valid) cached = nullptr;

    const std::vector<Triangle>& triangles = *shaded;
    const Rect area = Intersect(setup.scissor, used);

    if (Empty(area))
    {
        ++counters.completed;

        return true;
    }

    static TargetState targets[GpuDraw::MAX_TARGETS];

    for (Types::U32 index = 0; index < GpuDraw::MAX_TARGETS; ++index) targets[index].enabled = false;

    static TargetState stencil;
    static TargetState depth;

    if (!DecodeTargets(context, draw, setup, targets) || !DecodeDepthStencil(context, draw, setup, depth, stencil))
    {
        ++counters.failed;

        return false;
    }

    const bool merged = ((regs[GpuRegs::SP_PS_CNTL_0] >> 31) & 1u) != 0u;
    Types::U64 key = 0;
    const Ir3::Program* program = nullptr;

    if (!setup.fragmentDisabled)
    {
        program = LoadProgram(space, Join(regs, GpuRegs::SP_PS_BASE), regs[GpuRegs::SP_PS_PROGRAM_COUNTER_OFFSET], regs[GpuRegs::SP_PS_INSTR_SIZE],
                              merged, key);

        if (program == nullptr)
        {
            ++counters.failed;

            return Fail(GpuDraw::Failure::FragmentProgram, draw, regs[GpuRegs::SP_PS_BASE]);
        }

        if (!colorEnabled && !ShapesCoverage(*program, setup)) program = nullptr;
    }

    const Types::U32 inputs0 = regs[GpuRegs::SP_REG_PROG_ID_0];
    const bool unsupportedInput = ((inputs0 >> 8) & 0xFFu) != GpuRegs::REGID_NONE ||
                                  ((inputs0 >> 16) & 0xFFu) != GpuRegs::REGID_NONE || ((inputs0 >> 24) & 0xFFu) != GpuRegs::REGID_NONE;

    if (program != nullptr && unsupportedInput)
    {
        ++counters.failed;

        return Fail(GpuDraw::Failure::FragmentInput, draw, regs[GpuRegs::SP_REG_PROG_ID_0]);
    }

    const TargetState* stencilBuffer = !stencilEnabled ? nullptr : (stencil.enabled ? &stencil : (depth.enabled ? &depth : nullptr));

    if (GpuMetal::Enabled() && (colorEnabled || depthWrites || stencilEnabled) && (!stencilEnabled || stencilBuffer != nullptr) &&
        DrawOnMetal(space, draw, setup, triangles, cached, area, program, key, merged, context.consts[GpuExec::STAGE_PS],
                    ConstDwords(regs, GpuRegs::SP_PS_CONST_CONFIG), regs[GpuRegs::SP_PS_BOOLEAN_CF_MASK], targets, stencilBuffer,
                    depth.enabled && DepthEnabled(setup) ? &depth : nullptr, 0u))
    {
        ++counters.completed;

        return true;
    }

    GpuMetal::Flush();

    if (!OpenTargets(space, draw, setup, area, targets) || !OpenDepthStencil(space, draw, area, depth, stencil))
    {
        ++counters.failed;

        return false;
    }

    Types::U32 debugSubmission = 0;
    Types::I32 debugX = 0;
    Types::I32 debugY = 0;

    DebugTarget(debugSubmission, debugX, debugY);

    static SharedTextures textures;

    for (Types::U32 slot = 0; slot < GpuTexture::CACHE_SLOTS; ++slot) textures.boundValid[slot] = false;

    BandWork work;
    work.textures = &textures;
    work.space = &space;
    work.draw = &draw;
    work.setup = &setup;
    work.program = program;
    work.key = key;
    work.merged = merged;
    work.consts = context.consts[GpuExec::STAGE_PS];
    work.booleanMask = regs[GpuRegs::SP_PS_BOOLEAN_CF_MASK];
    work.targets = targets;
    work.stencil = stencilEnabled ? (stencil.enabled ? &stencil : (depth.enabled ? &depth : nullptr)) : nullptr;
    work.depth = depth.enabled && DepthEnabled(setup) ? &depth : nullptr;
    work.triangles = &triangles;
    work.area = area;
    work.bands = BandsFor(area);
    work.failed.store(false);
    work.fragments.store(0u);
    work.fragmentsWritten.store(0u);

    const Types::U64 rasterStart = Clock::HostNanos();

    if (work.bands > 1u) GpuBands::Run(work.bands, RasterizeBand, &work);
    else if (!RasterizeArea(work, area)) work.failed.store(true);

    counters.rasterNanos += Clock::HostNanos() - rasterStart;

    counters.fragments += work.fragments.load();
    counters.fragmentsWritten += work.fragmentsWritten.load();

    if (work.failed.load())
    {
        ++counters.failed;

        return false;
    }

    if (!FlushTargets(draw, targets, setup.targetCount, stencil) || !FlushBuffer(depth))
    {
        ++counters.failed;

        return false;
    }

    ++counters.completed;

    return true;
}

static bool FailDispatch(const GpuExec::Dispatch& dispatch, const char* why, Types::U64 detail)
{
    ++counters.dispatchFailures;

    std::lock_guard<std::mutex> lock(reportMutex);

    if (failureLog < 64u)
    {
        ++failureLog;
        LOG_WARN(Log::Category::Device, "gpu: submission %u dispatch %u not executed: %s (0x%llx)", dispatch.submission, dispatch.ordinal, why,
                 static_cast<unsigned long long>(detail));
    }

    return false;
}

static bool DispatchBindings(const ShaderScope& scope, const Ir3::Program& program, Setup& setup, GpuMetal::DispatchRequest& request)
{
    static Ir3Msl::Bindings bindings;

    setup = {};
    setup.psTextures = scope.textures;
    setup.psSamplers = scope.samplers;

    for (Types::U32 set = 0; set < GpuExec::BINDLESS_SETS; ++set) setup.bindlessBases[set] = scope.bindlessBases[set];

    if (!Ir3Msl::AssignBindings(program, bindings)) return false;

    for (Types::U32 slot = 0; slot < bindings.uboCount; ++slot)
    {
        const Ir3Msl::UboBinding& ubo = bindings.ubos[slot];
        Types::U64 descriptor = 0;

        if (!UboDescriptor(scope, ubo.bindless, ubo.base, ubo.index, descriptor)) return false;

        request.uboAddress[slot] = descriptor & UBO_ADDRESS_MASK;
        request.uboSize[slot] = (descriptor >> UBO_SIZE_SHIFT) * UBO_SIZE_UNIT;
    }

    for (Types::U32 slot = 0; slot < bindings.imageCount; ++slot)
    {
        const Ir3Msl::ImageBinding& image = bindings.images[slot];
        Types::U64 iova = scope.uavs + static_cast<Types::U64>(image.index) * TEXTURE_DESCRIPTOR_BYTES;

        if (image.bindless && !BindlessIova(scope, image.base, image.index, iova)) return false;
        if (!image.bindless && scope.uavs == 0u) return false;

        request.imageDescriptors[slot] = iova;
    }

    request.setup = &setup;
    request.program = &program;
    request.constDwords = UploadedConsts(0u, &program);
    request.uboCount = bindings.uboCount;
    request.imageCount = bindings.imageCount;

    return true;
}

static bool DispatchOnMetal(const GpuMemory::Space& space, const GpuExec::Context& context, const GpuExec::Dispatch& dispatch, const ShaderScope& scope,
                            const Ir3::Program& program, Types::U64 key, bool merged, const GpuMetalMsl::ComputeLayout& layout)
{
    static Setup setup;
    const Types::U32* regs = context.regs;
    GpuMetal::DispatchRequest request = {};

    if (!DispatchBindings(scope, program, setup, request)) return false;

    request.submission = dispatch.submission;
    request.ordinal = dispatch.ordinal;
    request.programKey = key;
    request.merged = merged;
    request.consts = context.consts[GpuExec::STAGE_CS];
    request.booleanMask = regs[GpuRegs::SP_CS_BOOLEAN_CF_MASK];
    request.layout = layout;

    for (Types::U32 axis = 0; axis < 3u; ++axis) request.groups[axis] = dispatch.groups[axis];

    return GpuMetal::Dispatch(space, request);
}

struct VertexFetchWork
{
    const Types::U32* regs;
    const GpuMemory::Space* space;
    const Setup* setup;
    const std::vector<VertexJob>* jobs;
    Types::U32 inputs;
    Types::U32* values;
    Types::U32 bands;
    std::atomic<bool> failed;
    std::atomic<Types::U64> outOfBounds;
};

static bool FetchVertexInputs(VertexFetchWork& work, std::size_t job)
{
    const Setup& setup = *work.setup;
    const VertexJob& vertexJob = (*work.jobs)[job];
    Types::U32* slot = work.values + job * work.inputs;
    Types::U32 next = 0u;

    for (Types::U32 index = 0; index < setup.decodeCount; ++index)
    {
        const Decode& decode = setup.decodes[index];
        const Types::U32 bytes = FormatBytes(decode.format);
        Types::U32 values[4] = { 0u, 0u, 0u, 0u };
        Types::U8 data[16] = {};

        if (bytes == 0u) return false;

        const Types::U32 buffer = GpuRegs::VFD_VERTEX_BUFFER_BASE + GpuRegs::VFD_VERTEX_BUFFER_STRIDE * decode.buffer;
        const Types::U64 base = Join(work.regs, buffer);
        const Types::U32 size = work.regs[buffer + 2u];
        const Types::U32 stride = work.regs[buffer + 3u];
        const Types::U32 element = decode.instanced ? vertexJob.instance / std::max(decode.stepRate, 1u) + setup.instanceStart : vertexJob.index;
        const Types::U64 offset = static_cast<Types::U64>(element) * stride + decode.offset;

        if (offset + bytes > size || !GpuMemory::Read(*work.space, base + offset, data, bytes)) work.outOfBounds.fetch_add(1u, std::memory_order_relaxed);
        if (!FetchAttribute(decode, data, values)) return false;

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            if (((decode.mask >> component) & 1u) != 0u) slot[next++] = values[component];
        }
    }

    if (setup.vertexIdRegid != GpuRegs::REGID_NONE) slot[next++] = vertexJob.index;
    if (setup.instanceIdRegid != GpuRegs::REGID_NONE) slot[next++] = vertexJob.instance;

    return true;
}

static void FetchVertexBand(void* opaque, Types::U32 band)
{
    VertexFetchWork& work = *static_cast<VertexFetchWork*>(opaque);
    const std::size_t count = work.jobs->size();

    for (std::size_t job = band; job < count; job += work.bands)
    {
        if (!FetchVertexInputs(work, job))
        {
            work.failed.store(true);

            return;
        }
    }
}

struct VertexDispatch
{
    Setup bindingSetup;
    std::vector<Types::U32> io;
    std::vector<Types::U32> inputs;
    std::vector<Types::U32> locations;
    GpuMetal::DispatchRequest request;
    Types::U32 outputCount;
    Types::U64 outOfBounds;
};

static bool PrepareVertexDispatch(const GpuExec::Context& context, const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup,
                                  const std::vector<VertexJob>& jobs, const Ir3::Program& program, Types::U64 key, bool merged,
                                  VertexDispatch& prepared)
{
    std::vector<Types::U32>& io = prepared.io;
    std::vector<Types::U32>& inputs = prepared.inputs;
    std::vector<Types::U32>& locations = prepared.locations;
    GpuMetal::DispatchRequest& request = prepared.request;
    const Types::U32* regs = context.regs;
    const Types::U32 full = std::max(program.fullComponents, 1u);

    io.assign(GpuMetalMsl::VERTEX_IO_HEADER, 0u);
    locations.clear();
    request = {};

    for (Types::U32 index = 0; index < setup.decodeCount; ++index)
    {
        const Decode& decode = setup.decodes[index];

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            if (((decode.mask >> component) & 1u) != 0u) io.push_back(decode.regid + component);
        }
    }

    if (setup.vertexIdRegid != GpuRegs::REGID_NONE) io.push_back(setup.vertexIdRegid);
    if (setup.instanceIdRegid != GpuRegs::REGID_NONE) io.push_back(setup.instanceIdRegid);

    const Types::U32 inputCount = static_cast<Types::U32>(io.size()) - GpuMetalMsl::VERTEX_IO_HEADER;

    for (Types::U32 index = 0; index < setup.outputCount; ++index)
    {
        const Output& output = setup.outputs[index];

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            if (((output.mask >> component) & 1u) == 0u || output.location + component >= GpuDraw::MAX_LOCATIONS) continue;

            io.push_back(output.regid + component);
            locations.push_back(output.location + component);
        }
    }

    const Types::U32 outputCount = static_cast<Types::U32>(locations.size());

    if (inputCount + outputCount > GpuMetalMsl::VERTEX_IO_REGISTERS) return false;

    for (std::size_t index = GpuMetalMsl::VERTEX_IO_HEADER; index < io.size(); ++index)
    {
        if (io[index] >= full) return false;
    }

    io[0] = inputCount;
    io[1] = outputCount;
    io[2] = static_cast<Types::U32>(jobs.size());

    ShaderScope scope;

    InitScope(scope, space, setup.vsTextures, setup.vsSamplers, setup, setup.vsUbos, false, nullptr);

    if (!DispatchBindings(scope, program, prepared.bindingSetup, request)) return false;

    inputs.resize(jobs.size() * inputCount);

    VertexFetchWork work;

    work.regs = regs;
    work.space = &space;
    work.setup = &setup;
    work.jobs = &jobs;
    work.inputs = inputCount;
    work.values = inputs.data();
    work.bands = GpuMemory::IsRecording() ? 1u : std::max(GpuBands::Count(), 1u);
    work.failed.store(false);
    work.outOfBounds.store(0u);

    if (work.bands > 1u) GpuBands::Run(work.bands, FetchVertexBand, &work);
    else FetchVertexBand(&work, 0u);

    if (work.failed.load()) return false;

    request.submission = draw.submission;
    request.ordinal = draw.ordinal;
    request.programKey = key;
    request.merged = merged;
    request.consts = context.consts[GpuExec::STAGE_VS];
    request.booleanMask = regs[GpuRegs::SP_VS_BOOLEAN_CF_MASK];
    request.layout = { GpuRegs::REGID_NONE, GpuRegs::REGID_NONE, GpuRegs::REGID_NONE, GpuRegs::REGID_NONE, GpuRegs::REGID_NONE, GpuRegs::REGID_NONE,
                       { GpuDraw::METAL_VERTEX_GROUP, 1u, 1u }, 0u, 1u };
    request.groups[0] = static_cast<Types::U32>((jobs.size() + GpuDraw::METAL_VERTEX_GROUP - 1u) / GpuDraw::METAL_VERTEX_GROUP);
    request.groups[1] = 1u;
    request.groups[2] = 1u;
    request.vertexIo = io.data();
    request.vertexIn = inputs.data();
    request.vertexOut = nullptr;
    prepared.outputCount = outputCount;
    prepared.outOfBounds = work.outOfBounds.load();

    return true;
}

static bool ShadeVerticesMetal(const GpuExec::Context& context, const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup,
                               const std::vector<VertexJob>& jobs, const Ir3::Program& program, Types::U64 key, bool merged,
                               std::vector<Vertex>& vertices)
{
    static VertexDispatch prepared;
    static std::vector<Types::U32> outputs;

    if (!GpuMetal::Enabled() || jobs.size() < GpuDraw::METAL_VERTEX_MIN_JOBS) return false;
    if (!PrepareVertexDispatch(context, space, draw, setup, jobs, program, key, merged, prepared)) return false;

    const Types::U32 outputCount = prepared.outputCount;

    outputs.resize(jobs.size() * outputCount);
    prepared.request.vertexOut = outputs.data();

    if (!GpuMetal::Dispatch(space, prepared.request)) return false;

    vertices.resize(jobs.size());

    for (std::size_t job = 0; job < jobs.size(); ++job)
    {
        Vertex& vertex = vertices[job];
        const Types::U32* slot = outputs.data() + job * outputCount;

        std::memset(vertex.locations, 0, sizeof(vertex.locations));

        for (Types::U32 index = 0; index < outputCount; ++index) vertex.locations[prepared.locations[index]] = AsFloat(slot[index]);

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            const Types::U32 location = setup.positionLocation + component;

            vertex.clip[component] = location < GpuDraw::MAX_LOCATIONS ? vertex.locations[location] : 0.0f;
        }
    }

    counters.vertexFetchOutOfBounds += prepared.outOfBounds;
    counters.vertices += jobs.size();
    counters.verticesGpu += jobs.size();

    return true;
}

struct FetchDispatch
{
    Setup bindingSetup;
    std::vector<Types::U32> io;
    std::vector<Types::U32> locations;
    GpuMetal::DispatchRequest request;
    GpuMetalMsl::VertexFetch fetch;
    Types::U32 outputCount;
};

static bool PrepareFetchDispatch(const GpuExec::Context& context, const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup,
                                 const Ir3::Program& program, Types::U64 key, bool merged, Types::U32 count, Types::U32 instances,
                                 FetchDispatch& prepared)
{
    std::vector<Types::U32>& io = prepared.io;
    std::vector<Types::U32>& locations = prepared.locations;
    GpuMetal::DispatchRequest& request = prepared.request;
    GpuMetalMsl::VertexFetch& fetch = prepared.fetch;
    const Types::U32* regs = context.regs;
    const Types::U32 full = std::max(program.fullComponents, 1u);

    io.assign(GpuMetalMsl::VERTEX_IO_HEADER, 0u);
    locations.clear();
    request = {};
    fetch = {};

    if (setup.decodeCount > GpuMetalMsl::FETCH_ATTRIBUTES) return false;
    if (setup.vertexIdRegid != GpuRegs::REGID_NONE && setup.vertexIdRegid >= full) return false;
    if (setup.instanceIdRegid != GpuRegs::REGID_NONE && setup.instanceIdRegid >= full) return false;

    for (Types::U32 index = 0; index < setup.decodeCount; ++index)
    {
        const Decode& decode = setup.decodes[index];
        const VertexFormat* format = FindVertexFormat(decode.format);
        GpuMetalMsl::VertexAttribute& attribute = fetch.attributes[index];

        if (format == nullptr) return false;

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            if (((decode.mask >> component) & 1u) != 0u && decode.regid + component >= full) return false;
        }

        const Types::U32 buffer = GpuRegs::VFD_VERTEX_BUFFER_BASE + GpuRegs::VFD_VERTEX_BUFFER_STRIDE * decode.buffer;

        attribute.base = Join(regs, buffer);
        attribute.size = regs[buffer + 2u];
        attribute.stride = regs[buffer + 3u];
        attribute.offset = decode.offset;
        attribute.regid = decode.regid;
        attribute.mask = decode.mask;
        attribute.components = format->components;
        attribute.bits = format->bits;
        attribute.numeric = static_cast<Types::U32>(format->numeric);
        attribute.packed = format->packed ? 1u : 0u;
        attribute.toFloat = decode.normalize || format->numeric == Numeric::Float || format->numeric == Numeric::Fixed ? 1u : 0u;
        attribute.swap = decode.swap;
        attribute.instanced = decode.instanced ? 1u : 0u;
        attribute.stepRate = decode.stepRate;
    }

    for (Types::U32 index = 0; index < setup.outputCount; ++index)
    {
        const Output& output = setup.outputs[index];

        for (Types::U32 component = 0; component < 4u; ++component)
        {
            if (((output.mask >> component) & 1u) == 0u || output.location + component >= GpuDraw::MAX_LOCATIONS) continue;
            if (output.regid + component >= full) return false;

            io.push_back(output.regid + component);
            locations.push_back(output.location + component);
        }
    }

    prepared.outputCount = static_cast<Types::U32>(locations.size());

    if (prepared.outputCount > GpuMetalMsl::VERTEX_IO_REGISTERS) return false;

    io[0] = 0u;
    io[1] = prepared.outputCount;
    io[2] = count * instances;

    fetch.indexBase = draw.indexBase + static_cast<Types::U64>(draw.firstIndex) * setup.indexBytes;
    fetch.count = count;
    fetch.instances = instances;
    fetch.indexed = setup.indexed ? 1u : 0u;
    fetch.indexBytes = setup.indexBytes;
    fetch.indexOffset = setup.indexOffset;
    fetch.instanceStart = setup.instanceStart;
    fetch.vertexIdRegid = setup.vertexIdRegid;
    fetch.instanceIdRegid = setup.instanceIdRegid;
    fetch.attributeCount = setup.decodeCount;

    ShaderScope scope;

    InitScope(scope, space, setup.vsTextures, setup.vsSamplers, setup, setup.vsUbos, false, nullptr);

    if (!DispatchBindings(scope, program, prepared.bindingSetup, request)) return false;

    request.submission = draw.submission;
    request.ordinal = draw.ordinal;
    request.programKey = key;
    request.merged = merged;
    request.consts = context.consts[GpuExec::STAGE_VS];
    request.booleanMask = regs[GpuRegs::SP_VS_BOOLEAN_CF_MASK];
    request.layout = { GpuRegs::REGID_NONE, GpuRegs::REGID_NONE, GpuRegs::REGID_NONE, GpuRegs::REGID_NONE, GpuRegs::REGID_NONE, GpuRegs::REGID_NONE,
                       { GpuDraw::METAL_VERTEX_GROUP, 1u, 1u }, 0u, GpuMetalMsl::VERTEX_GPU_FETCH };
    request.groups[0] = static_cast<Types::U32>((static_cast<Types::U64>(count) * instances + GpuDraw::METAL_VERTEX_GROUP - 1u) /
                                                GpuDraw::METAL_VERTEX_GROUP);
    request.groups[1] = 1u;
    request.groups[2] = 1u;
    request.vertexIo = io.data();
    request.vertexFetch = &fetch;

    return true;
}

static bool BuildGpuGeometry(const GpuExec::Context& context, const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup,
                             Types::U32 topology, const TargetState* depth, Types::U64 geometryKey)
{
    static FetchDispatch prepared;
    static GpuMetalMsl::SetupTable table;
    const Types::U32* regs = context.regs;
    const bool merged = ((regs[GpuRegs::SP_VS_CNTL_0] >> 20) & 1u) != 0u;
    Types::U64 key = 0;
    const Ir3::Program* program = LoadProgram(space, Join(regs, GpuRegs::SP_VS_BASE), regs[GpuRegs::SP_VS_PROGRAM_COUNTER_OFFSET],
                                              regs[GpuRegs::SP_VS_INSTR_SIZE], merged, key);

    if (program == nullptr) return false;

    const Types::U32 instances = std::max(draw.instances, 1u);
    const Types::U32 count = draw.indices;
    const Types::U32 primitives = topology == GpuMetalMsl::SETUP_LIST ? count / 3u : (count >= 3u ? count - 2u : 0u);

    if (primitives == 0u || static_cast<Types::U64>(count) * instances > GpuDraw::METAL_VERTEX_MAX_JOBS) return false;
    if (!PrepareFetchDispatch(context, space, draw, setup, *program, key, merged, count, instances, prepared)) return false;

    for (Types::U32 location = 0; location < GpuMetalMsl::SETUP_LOCATIONS; ++location)
    {
        table.locationWord[location] = GpuMetalMsl::SETUP_NO_WORD;
        table.interpMode[location] = location < GpuDraw::MAX_LOCATIONS ? setup.interpMode[location] : 0u;
    }

    for (Types::U32 index = 0; index < prepared.outputCount; ++index)
    {
        if (prepared.locations[index] < GpuMetalMsl::SETUP_LOCATIONS) table.locationWord[prepared.locations[index]] = index;
    }

    GpuMetal::GeometryRequest request = {};
    GpuMetalMsl::SetupParams& params = request.params;

    params.primitive = topology;
    params.primitives = primitives;
    params.instances = instances;
    params.unique = count;
    params.identitySlots = 1u;
    params.outputWords = prepared.outputCount;
    params.locationCount = setup.locationCount;
    params.planeStride = std::max(setup.locationCount, 1u) * Ir3::VARYING_WORDS;
    params.provokingLast = setup.provokingLast ? 1u : 0u;
    params.cull = (setup.cullFront ? GpuMetalMsl::SETUP_CULL_FRONT : 0u) | (setup.cullBack ? GpuMetalMsl::SETUP_CULL_BACK : 0u) |
                  (setup.frontClockwise ? GpuMetalMsl::SETUP_FRONT_CLOCKWISE : 0u) | (setup.alwaysFront ? GpuMetalMsl::SETUP_ALWAYS_FRONT : 0u);
    params.polygonOffset = setup.polygonOffset && depth != nullptr ? 1u : 0u;

    for (Types::U32 component = 0; component < 4u; ++component)
    {
        const Types::U32 location = setup.positionLocation + component;

        params.positionWord[component] = location < GpuMetalMsl::SETUP_LOCATIONS ? table.locationWord[location] : GpuMetalMsl::SETUP_NO_WORD;
    }

    for (Types::U32 index = 0; index < 6u; ++index) params.viewport[index] = setup.viewport[index];

    params.offsetScale = setup.polygonOffsetScale;
    params.offsetUnits = setup.polygonOffsetUnits;
    params.offsetClamp = setup.polygonOffsetClamp;
    params.depthMaximum = depth != nullptr ? static_cast<float>(DepthMaximum(*depth)) : 0.0f;
    params.wEpsilon = GpuDraw::W_EPSILON;
    params.windowLimit = GpuDraw::WINDOW_LIMIT;
    params.subpixelScale = static_cast<float>(1u << GpuDraw::SUBPIXEL_BITS);

    request.vertex = prepared.request;
    request.slots = nullptr;
    request.slotCount = 0u;
    request.table = &table;
    request.key = geometryKey;

    if (!GpuMetal::BuildGeometry(space, request)) return false;

    counters.vertices += static_cast<Types::U64>(count) * instances;
    counters.verticesGpu += static_cast<Types::U64>(count) * instances;
    counters.primitives += static_cast<Types::U64>(primitives) * instances;

    return true;
}

static bool DeclineGeometry(GpuDraw::GeometryDecline decline)
{
    ++counters.geometryDeclines[static_cast<Types::U32>(decline)];

    return false;
}

static bool DrawGpuGeometry(GpuExec::Context& context, const GpuMemory::Space& space, const GpuExec::Draw& draw, const Setup& setup, bool binned,
                            Types::U64 signature)
{
    static TargetState targets[GpuDraw::MAX_TARGETS];
    static TargetState stencil;
    static TargetState depth;
    static const std::vector<Triangle> none;

    if (!GpuMetal::Enabled()) return false;
    if (!GpuMetal::GeometrySupported()) return DeclineGeometry(GpuDraw::GeometryDecline::Unsupported);

    Types::U32 topology = 0u;

    if (setup.primitive == GpuDraw::PRIM_TRILIST) topology = GpuMetalMsl::SETUP_LIST;
    else if (setup.primitive == GpuDraw::PRIM_TRISTRIP) topology = GpuMetalMsl::SETUP_STRIP;
    else if (setup.primitive == GpuDraw::PRIM_TRIFAN) topology = GpuMetalMsl::SETUP_FAN;
    else return DeclineGeometry(GpuDraw::GeometryDecline::Topology);

    if (static_cast<Types::U64>(draw.indices) * std::max(draw.instances, 1u) < GpuDraw::GPU_GEOMETRY_MIN_VERTICES)
    {
        return DeclineGeometry(GpuDraw::GeometryDecline::Small);
    }

    const Types::U32* regs = context.regs;
    const bool stencilEnabled = (setup.stencilControl & 1u) != 0u;
    const bool colorEnabled = !setup.fragmentDisabled && setup.targetCount != 0u;
    const bool depthWrites = DepthEnabled(setup) && (setup.depthControl & 2u) != 0u;
    const Rect area = setup.scissor;
    const bool cacheable = binned && GpuMetal::GeometryBytes() < GpuDraw::GPU_GEOMETRY_CACHE_BYTES;
    const Types::U64 geometryKey = cacheable ? MixWord(MixWord(signature, draw.pass), draw.binOrdinal) | 1ull : GpuDraw::TRANSIENT_GEOMETRY;

    if (Empty(area) || (!colorEnabled && !stencilEnabled && !depthWrites)) return DeclineGeometry(GpuDraw::GeometryDecline::Empty);
    if (cacheable && gpuGeometryRefused.count(geometryKey) != 0u) return DeclineGeometry(GpuDraw::GeometryDecline::Refused);

    for (Types::U32 index = 0; index < GpuDraw::MAX_TARGETS; ++index) targets[index].enabled = false;

    if (!DecodeTargets(context, draw, setup, targets) || !DecodeDepthStencil(context, draw, setup, depth, stencil))
    {
        return DeclineGeometry(GpuDraw::GeometryDecline::Targets);
    }

    const bool merged = ((regs[GpuRegs::SP_PS_CNTL_0] >> 31) & 1u) != 0u;
    Types::U64 key = 0;
    const Ir3::Program* program = nullptr;

    if (!setup.fragmentDisabled)
    {
        program = LoadProgram(space, Join(regs, GpuRegs::SP_PS_BASE), regs[GpuRegs::SP_PS_PROGRAM_COUNTER_OFFSET], regs[GpuRegs::SP_PS_INSTR_SIZE],
                              merged, key);

        if (program == nullptr) return DeclineGeometry(GpuDraw::GeometryDecline::Program);
        if (!colorEnabled && !ShapesCoverage(*program, setup)) program = nullptr;
    }

    const Types::U32 inputs0 = regs[GpuRegs::SP_REG_PROG_ID_0];
    const bool unsupportedInput = ((inputs0 >> 8) & 0xFFu) != GpuRegs::REGID_NONE ||
                                  ((inputs0 >> 16) & 0xFFu) != GpuRegs::REGID_NONE || ((inputs0 >> 24) & 0xFFu) != GpuRegs::REGID_NONE;
    const TargetState* stencilBuffer = !stencilEnabled ? nullptr : (stencil.enabled ? &stencil : (depth.enabled ? &depth : nullptr));
    const TargetState* depthState = depth.enabled && DepthEnabled(setup) ? &depth : nullptr;

    if (program != nullptr && unsupportedInput) return DeclineGeometry(GpuDraw::GeometryDecline::FragmentInput);
    if (stencilEnabled && stencilBuffer == nullptr) return DeclineGeometry(GpuDraw::GeometryDecline::Stencil);

    if (!GpuMetal::HasGeometry(geometryKey) && !BuildGpuGeometry(context, space, draw, setup, topology, depthState, geometryKey))
    {
        if (cacheable) gpuGeometryRefused.insert(geometryKey);

        return DeclineGeometry(GpuDraw::GeometryDecline::Build);
    }

    const bool drawn = DrawOnMetal(space, draw, setup, none, nullptr, area, program, key, merged, context.consts[GpuExec::STAGE_PS],
                                   ConstDwords(regs, GpuRegs::SP_PS_CONST_CONFIG), regs[GpuRegs::SP_PS_BOOLEAN_CF_MASK], targets, stencilBuffer,
                                   depthState, geometryKey);

    if (!cacheable) GpuMetal::ReleaseGeometry(geometryKey);
    if (!drawn && cacheable) gpuGeometryRefused.insert(geometryKey);

    return drawn || DeclineGeometry(GpuDraw::GeometryDecline::Draw);
}

void GpuDraw::TrimPrograms()
{
    if (programs.size() >= GpuDraw::PROGRAM_CACHE_LIMIT) programs.clear();
}

bool GpuDraw::Dispatch(GpuExec::Context& context, const GpuMemory::Space& space, const GpuExec::Dispatch& dispatch)
{
    ++counters.dispatches;

    const Types::U32* regs = context.regs;
    const bool merged = ((regs[GpuRegs::SP_CS_CNTL_0] >> 31) & 1u) != 0u;
    Types::U64 key = 0;
    const Ir3::Program* program = LoadProgram(space, Join(regs, GpuRegs::SP_CS_BASE), regs[GpuRegs::SP_CS_PROGRAM_COUNTER_OFFSET],
                                              regs[GpuRegs::SP_CS_INSTR_SIZE], merged, key);

    if (program == nullptr) return FailDispatch(dispatch, "compute program unreadable", Join(regs, GpuRegs::SP_CS_BASE));

    const Types::U32 range = regs[GpuRegs::SP_CS_NDRANGE_0];
    const Types::U32 local[3] = { ((range >> 2) & 0x3FFu) + 1u, ((range >> 12) & 0x3FFu) + 1u, ((range >> 22) & 0x3FFu) + 1u };
    const Types::U64 threadCount = static_cast<Types::U64>(local[0]) * local[1] * local[2];

    if (threadCount == 0ull || threadCount > MAX_WORKGROUP_THREADS)
    {
        return FailDispatch(dispatch, "compute workgroup size exceeds limit", range);
    }

    const Types::U32 threads = static_cast<Types::U32>(threadCount);
    const Types::U32 waves = (threads + Ir3::MAX_LANES - 1u) / Ir3::MAX_LANES;
    const Types::U32 identifiers = regs[GpuRegs::SP_CS_WIE_CNTL_0];
    const Types::U32 workgroupRegid = identifiers & 0xFFu;
    const Types::U32 sizeRegid = (identifiers >> 8) & 0xFFu;
    const Types::U32 offsetRegid = (identifiers >> 16) & 0xFFu;
    const Types::U32 localRegid = (identifiers >> 24) & 0xFFu;
    const Types::U32 linearRegid = regs[GpuRegs::SP_CS_WIE_CNTL_1] & 0xFFu;
    const Types::U32 sharedField = regs[GpuRegs::SP_CS_CNTL_1] & 0x1Fu;
    const Types::U32 sharedBytes = sharedField == 0u ? COMPUTE_SHARED_BYTES : (sharedField + 1u) * 1024u;
    const Types::U32 privateBytes = (regs[GpuRegs::SP_CS_PVT_MEM_PARAM] & 0xFFu) * 512u;

    if (dispatch.groups[0] == 0u || dispatch.groups[1] == 0u || dispatch.groups[2] == 0u) return true;

    const Types::U64 computeStart = Clock::HostNanos();
    std::vector<Types::U32> consts(context.consts[GpuExec::STAGE_CS], context.consts[GpuExec::STAGE_CS] + GpuExec::CONST_DWORDS);
    std::unordered_map<Types::U64, Surface::View> images;
    static ShaderScope scope;
    Types::U64 bindless[GpuExec::BINDLESS_SETS];

    for (Types::U32 set = 0; set < GpuExec::BINDLESS_SETS; ++set) bindless[set] = Join(regs, GpuRegs::SP_CS_BINDLESS_BASE + set * 2u);

    scope.shared = nullptr;
    scope.space = &space;
    scope.textures = Join(regs, GpuRegs::SP_CS_TEXMEMOBJ_BASE);
    scope.samplers = Join(regs, GpuRegs::SP_CS_SAMPLER_BASE);
    scope.ubos = context.ubos[GpuExec::STAGE_CS];
    scope.bindlessBases = bindless;
    scope.windowOffset = 0u;
    scope.uavs = Join(regs, GpuRegs::SP_CS_UAV_BASE);
    scope.images = &images;
    scope.fragment = false;
    scope.failed = false;

    for (Types::U32 slot = 0; slot < GpuTexture::CACHE_SLOTS; ++slot) scope.boundValid[slot] = false;

    if (GpuMetal::Enabled() && privateBytes == 0u)
    {
        const GpuMetalMsl::ComputeLayout layout = { GpuRegs::REGID_NONE, workgroupRegid, sizeRegid, offsetRegid, localRegid, linearRegid,
                                                    { local[0], local[1], local[2] }, sharedBytes, 0u };

        if (DispatchOnMetal(space, context, dispatch, scope, *program, key, merged, layout))
        {
            counters.computeInvocations += static_cast<Types::U64>(threads) * dispatch.groups[0] * dispatch.groups[1] * dispatch.groups[2];
            counters.computeNanos += Clock::HostNanos() - computeStart;

            return true;
        }
    }

    const Types::U64 scratchBytes = static_cast<Types::U64>(privateBytes) * Ir3::MAX_LANES * waves;

    if (scratchBytes > MAX_COMPUTE_SCRATCH_BYTES)
    {
        return FailDispatch(dispatch, "compute scratch exceeds limit", privateBytes);
    }

    if (dispatch.groups[0] > MAX_CPU_COMPUTE_GROUPS || dispatch.groups[1] > MAX_CPU_COMPUTE_GROUPS ||
        dispatch.groups[2] > MAX_CPU_COMPUTE_GROUPS ||
        static_cast<Types::U64>(dispatch.groups[0]) * dispatch.groups[1] > MAX_CPU_COMPUTE_GROUPS ||
        static_cast<Types::U64>(dispatch.groups[0]) * dispatch.groups[1] * dispatch.groups[2] > MAX_CPU_COMPUTE_GROUPS)
    {
        return FailDispatch(dispatch, "compute dispatch grid exceeds limit", dispatch.groups[0]);
    }

    GpuMetal::Flush();

    Ir3::Environment environment = MakeEnvironment(consts, scope, regs[GpuRegs::SP_CS_BOOLEAN_CF_MASK]);
    std::vector<Types::U8> shared(sharedBytes, 0u);
    std::vector<Types::U8> scratch(static_cast<std::size_t>(scratchBytes), 0u);
    static std::vector<Ir3::Group> groups;
    std::vector<bool> finished(waves);
    bool preambleDone = false;

    environment.callbacks.image = ImageCallback;
    environment.stepLimit = GpuDraw::COMPUTE_STEP_LIMIT;
    environment.yieldAtBarrier = true;
    environment.localMemory = shared.data();
    environment.localSize = sharedBytes;
    environment.privateStride = privateBytes;

    if (groups.size() < waves) groups.resize(waves);

    for (Types::U32 gz = 0; gz < dispatch.groups[2]; ++gz)
    {
        for (Types::U32 gy = 0; gy < dispatch.groups[1]; ++gy)
        {
            for (Types::U32 gx = 0; gx < dispatch.groups[0]; ++gx)
            {
                const Types::U32 workgroup[3] = { gx, gy, gz };

                for (Types::U32 wave = 0; wave < waves; ++wave)
                {
                    const Types::U32 first = wave * Ir3::MAX_LANES;
                    const Types::U32 lanes = std::min(Ir3::MAX_LANES, threads - first);
                    Ir3::Group& group = groups[wave];

                    Ir3::InitGroup(group, lanes, merged, program->fullComponents);
                    finished[wave] = false;

                    for (Types::U32 lane = 0; lane < lanes; ++lane)
                    {
                        const Types::U32 linear = first + lane;
                        const Types::U32 id[3] = { linear % local[0], (linear / local[0]) % local[1], linear / (local[0] * local[1]) };

                        for (Types::U32 axis = 0; axis < 3u; ++axis)
                        {
                            if (localRegid != GpuRegs::REGID_NONE) Ir3::SetFull(group, lane, localRegid + axis, id[axis]);
                            if (workgroupRegid != GpuRegs::REGID_NONE) Ir3::SetFull(group, lane, workgroupRegid + axis, workgroup[axis]);
                            if (sizeRegid != GpuRegs::REGID_NONE) Ir3::SetFull(group, lane, sizeRegid + axis, local[axis]);
                            if (offsetRegid != GpuRegs::REGID_NONE) Ir3::SetFull(group, lane, offsetRegid + axis, workgroup[axis] * local[axis]);
                        }

                        if (linearRegid != GpuRegs::REGID_NONE) Ir3::SetFull(group, lane, linearRegid, linear);
                    }
                }

                for (bool pending = true; pending;)
                {
                    pending = false;

                    for (Types::U32 wave = 0; wave < waves; ++wave)
                    {
                        if (finished[wave]) continue;

                        environment.skipPreamble = preambleDone;
                        environment.privateMemory = privateBytes != 0u ? scratch.data() + static_cast<std::size_t>(wave) * privateBytes * Ir3::MAX_LANES
                                                                       : nullptr;

                        const Ir3::Result result = Ir3::Run(*program, groups[wave], environment);

                        preambleDone = true;

                        if (result.status != Ir3::Status::Ok || scope.failed)
                        {
                            GpuExec::Draw report = {};

                            report.submission = dispatch.submission;
                            report.ordinal = dispatch.ordinal;
                            ReportShader("compute", key, result, report);

                            return FailDispatch(dispatch, "compute shader failed", result.pc);
                        }

                        if (result.barrier) pending = true;
                        else finished[wave] = true;
                    }
                }

                counters.computeInvocations += threads;
            }
        }
    }

    counters.computeNanos += Clock::HostNanos() - computeStart;

    return true;
}

void GpuDraw::DepthScale(const float z[3], Types::I64 area, float scaled[3])
{
    const float divisor = area != 0 ? static_cast<float>(area) : 1.0f;

    scaled[0] = z[0];
    scaled[1] = (z[1] - z[0]) / divisor;
    scaled[2] = (z[2] - z[0]) / divisor;
}

float GpuDraw::InterpolateDepth(const float scaled[3], Types::I64 edge1, Types::I64 edge2)
{
    return std::fma(static_cast<float>(edge1), scaled[1], std::fma(static_cast<float>(edge2), scaled[2], scaled[0]));
}

const char* GpuDraw::FailureName(GpuDraw::Failure failure)
{
    const Types::U32 index = static_cast<Types::U32>(failure);

    if (index >= GpuDraw::FAILURE_COUNT) return "unknown";

    return FAILURE_NAMES[index];
}

const char* GpuDraw::GeometryDeclineName(GpuDraw::GeometryDecline decline)
{
    const Types::U32 index = static_cast<Types::U32>(decline);

    if (index >= GpuDraw::GEOMETRY_DECLINE_COUNT) return "unknown";

    return GEOMETRY_DECLINE_NAMES[index];
}

const GpuDraw::Counters& GpuDraw::Totals()
{
    return counters;
}

void GpuDraw::ResetTotals()
{
    counters = {};
    failureLog = 0u;
    shaderLog = 0u;
}
