#include <algorithm>
#include "Ir3.hpp"

#include <algorithm>
#include <climits>
#include <cmath>
#include <cstring>

using Types::I32;
using Types::I64;
using Types::U16;
using Types::U32;
using Types::U64;
using Types::U8;

using Ir3::Group;
using Ir3::Inst;
using Ir3::LaneState;
using Ir3::Operand;
using Ir3::Program;
using Ir3::Status;
using Ir3Isa::Form;
using Ir3Isa::Instr;
using Ir3Isa::Op;
using Ir3Isa::Src;
using Ir3Isa::SrcKind;

enum OperandKind : U8
{
    OK_NONE = 0,
    OK_FULL,
    OK_HALF,
    OK_CONST,
    OK_CONST_HALF_F,
    OK_CONST_HALF_I,
    OK_IMM,
    OK_REL_FULL,
    OK_REL_HALF,
    OK_REL_CONST,
    OK_REL_CONST_HALF_F,
    OK_REL_CONST_HALF_I,
    OK_P0,
    OK_A0,
    OK_A1
};

static constexpr U32 OF_NEG = 1u;
static constexpr U32 OF_ABS = 2u;
static constexpr U32 OF_INC = 4u;

static constexpr U32 IF_SAT = 1u;
static constexpr U32 IF_EI = 2u;
static constexpr U32 IF_FULL = 4u;
static constexpr U32 IF_INV1 = 8u;
static constexpr U32 IF_INV2 = 16u;
static constexpr U32 IF_SIGNED = 32u;
static constexpr U32 IF_LATCH = 64u;

static constexpr U32 ATOMIC_TYPE_U64 = 6u;
static constexpr U32 GETLAST_CLUSTER = 8u;
static constexpr U32 SHFL_XOR = 1u;
static constexpr U32 SHFL_UP = 2u;
static constexpr U32 SHFL_DOWN = 3u;
static constexpr U32 SHFL_ROTATE_UP = 6u;
static constexpr U32 SHFL_ROTATE_DOWN = 7u;

enum SourceClass : U8
{
    CLS_FLOAT = 0,
    CLS_INT,
    CLS_BIT,
    CLS_ABSNEG_S,
    CLS_INDEX
};

static constexpr U32 NO_TARGET = Ir3::NO_TARGET;
static constexpr U32 SHARED_LAST_COMPONENT = Ir3::SHARED_LAST_COMPONENT;
static constexpr U32 HALF_LIMIT = Ir3::HALF_LIMIT;

static_assert(OK_NONE == Ir3::OPERAND_NONE && OK_FULL == Ir3::OPERAND_FULL && OK_HALF == Ir3::OPERAND_HALF &&
                  OK_CONST == Ir3::OPERAND_CONST && OK_CONST_HALF_F == Ir3::OPERAND_CONST_HALF_F &&
                  OK_CONST_HALF_I == Ir3::OPERAND_CONST_HALF_I && OK_IMM == Ir3::OPERAND_IMM && OK_REL_FULL == Ir3::OPERAND_REL_FULL &&
                  OK_REL_HALF == Ir3::OPERAND_REL_HALF && OK_REL_CONST == Ir3::OPERAND_REL_CONST &&
                  OK_REL_CONST_HALF_F == Ir3::OPERAND_REL_CONST_HALF_F && OK_REL_CONST_HALF_I == Ir3::OPERAND_REL_CONST_HALF_I &&
                  OK_P0 == Ir3::OPERAND_P0 && OK_A0 == Ir3::OPERAND_A0 && OK_A1 == Ir3::OPERAND_A1,
              "the shader translator reads the operand kinds through Ir3.hpp");
static_assert(OF_NEG == Ir3::OPERAND_FLAG_NEG && OF_ABS == Ir3::OPERAND_FLAG_ABS && OF_INC == Ir3::OPERAND_FLAG_INC,
              "the shader translator reads the operand flags through Ir3.hpp");
static_assert(IF_SAT == Ir3::INST_FLAG_SAT && IF_EI == Ir3::INST_FLAG_EI && IF_FULL == Ir3::INST_FLAG_FULL && IF_INV1 == Ir3::INST_FLAG_INV1 &&
                  IF_INV2 == Ir3::INST_FLAG_INV2 && IF_SIGNED == Ir3::INST_FLAG_SIGNED && IF_LATCH == Ir3::INST_FLAG_LATCH,
              "the shader translator reads the instruction flags through Ir3.hpp");

static const U32 FLUT_F32[12] = { 0x00000000u, 0x3f000000u, 0x3f800000u, 0x40000000u, 0x402df854u, 0x40490fdbu,
                                  0x3ea2f983u, 0x3f317218u, 0x3fb8aa3bu, 0x3e9a209bu, 0x40549a78u, 0x40800000u };
static const U32 FLUT_F16[12] = { 0x0000u, 0x3800u, 0x3c00u, 0x4000u, 0x4170u, 0x4248u, 0x3518u, 0x398cu, 0x3dc5u, 0x34d1u, 0x42a5u, 0x4400u };

static U32 FloatBits(float value)
{
    U32 bits;
    std::memcpy(&bits, &value, sizeof(bits));

    return bits;
}

static float BitsFloat(U32 bits)
{
    float value;
    std::memcpy(&value, &bits, sizeof(value));

    return value;
}

static U32 Flush32(U32 bits)
{
    if ((bits & 0x7f800000u) == 0u) return bits & 0x80000000u;

    return bits;
}

static U32 Flush16(U32 bits)
{
    if ((bits & 0x7c00u) == 0u) return bits & 0x8000u;

    return bits & 0xffffu;
}

static I32 SignExtend(U32 value, U32 width)
{
    const U32 shift = 32u - width;

    return static_cast<I32>(value << shift) >> shift;
}

static U32 WidthMask(bool full)
{
    return full ? 0xffffffffu : 0xffffu;
}

float Ir3::HalfToFloat(U32 bits)
{
    const U32 sign = (bits >> 15) & 1u;
    const U32 exponent = (bits >> 10) & 0x1fu;
    const U32 mantissa = bits & 0x3ffu;
    U32 out = sign << 31;

    if (exponent == 0x1fu)
    {
        out |= 0x7f800000u | (mantissa << 13);
    }
    else if (exponent != 0u)
    {
        out |= ((exponent + 112u) << 23) | (mantissa << 13);
    }
    else if (mantissa != 0u)
    {
        U32 m = mantissa;
        U32 e = 113u;

        while ((m & 0x400u) == 0u)
        {
            m <<= 1;
            --e;
        }

        out |= (e << 23) | ((m & 0x3ffu) << 13);
    }

    return BitsFloat(out);
}

enum MagnitudeRounding : U8
{
    MAG_ZERO = 0,
    MAG_EVEN,
    MAG_UP
};

static MagnitudeRounding MagnitudeMode(U32 mode, bool negative)
{
    switch (mode)
    {
        case Ir3Isa::ROUND_EVEN:
            return MAG_EVEN;
        case Ir3Isa::ROUND_POS_INF:
            return negative ? MAG_ZERO : MAG_UP;
        case Ir3Isa::ROUND_NEG_INF:
            return negative ? MAG_UP : MAG_ZERO;
        default:
            return MAG_ZERO;
    }
}

static double RoundMagnitude(double value, MagnitudeRounding mode)
{
    const double floorValue = std::floor(value);

    if (mode == MAG_ZERO) return floorValue;
    if (mode == MAG_UP) return std::ceil(value);

    const double fraction = value - floorValue;

    if (fraction > 0.5) return floorValue + 1.0;
    if (fraction < 0.5) return floorValue;

    return (std::fmod(floorValue, 2.0) == 0.0) ? floorValue : floorValue + 1.0;
}

static U32 DoubleToHalf(double value, U32 mode, bool flush)
{
    const U32 sign = std::signbit(value) ? 0x8000u : 0u;

    if (std::isnan(value)) return sign | 0x7e00u;

    if (mode == Ir3Isa::ROUND_EVEN)
    {
        const _Float16 converted = static_cast<_Float16>(value);
        Types::U16 bits = 0;

        std::memcpy(&bits, &converted, sizeof(bits));

        if (flush && (bits & 0x7c00u) == 0u) return sign;

        return bits;
    }
    if (std::isinf(value)) return sign | 0x7c00u;

    const double magnitude = std::fabs(value);

    if (magnitude == 0.0) return sign;

    const MagnitudeRounding rounding = MagnitudeMode(mode, sign != 0u);
    int exponent = 0;
    std::frexp(magnitude, &exponent);
    int unbiased = exponent - 1;

    if (unbiased < -14)
    {
        const double quantum = RoundMagnitude(std::ldexp(magnitude, 24), rounding);

        if (quantum >= 1024.0) return sign | 0x0400u;
        if (flush) return sign;

        return sign | static_cast<U32>(quantum);
    }

    double quantum = RoundMagnitude(std::ldexp(magnitude, 10 - unbiased), rounding);

    if (quantum >= 2048.0)
    {
        quantum = 1024.0;
        ++unbiased;
    }

    if (unbiased > 15) return sign | ((rounding == MAG_ZERO) ? 0x7bffu : 0x7c00u);

    return sign | (static_cast<U32>(unbiased + 15) << 10) | (static_cast<U32>(quantum) - 1024u);
}

static U32 FloatBitsToHalfTowardZero(U32 bits, bool flush)
{
    const U32 sign = (bits >> 16) & 0x8000u;
    const U32 exponent = (bits >> 23) & 0xFFu;
    const U32 mantissa = bits & 0x7FFFFFu;

    if (exponent == 0xFFu) return sign | (mantissa != 0u ? 0x7e00u : 0x7c00u);
    if (exponent == 0u) return sign;

    const int unbiased = static_cast<int>(exponent) - 127;

    if (unbiased > 15) return sign | 0x7bffu;
    if (unbiased >= -14) return sign | (static_cast<U32>(unbiased + 15) << 10) | (mantissa >> 13);
    if (flush) return sign;

    const int shift = -(unbiased + 1);

    if (shift >= 32) return sign;

    return sign | ((mantissa | 0x800000u) >> shift);
}

U32 Ir3::FloatToHalf(float value, U32 roundMode, bool flushDenormals)
{
    return DoubleToHalf(static_cast<double>(value), roundMode, flushDenormals);
}

static float DoubleToFloat(double value, U32 mode)
{
    float result = static_cast<float>(value);

    if (std::isnan(value) || static_cast<double>(result) == value || mode == Ir3Isa::ROUND_EVEN) return result;

    const MagnitudeRounding rounding = MagnitudeMode(mode, value < 0.0);

    if (rounding == MAG_ZERO && std::fabs(static_cast<double>(result)) > std::fabs(value)) return std::nextafter(result, 0.0f);

    if (rounding == MAG_UP && std::fabs(static_cast<double>(result)) < std::fabs(value))
    {
        return std::nextafter(result, value < 0.0 ? -INFINITY : INFINITY);
    }

    return result;
}

static double SaturateValue(double value)
{
    if (std::isnan(value)) return 0.0;
    if (value < 0.0) return 0.0;
    if (value > 1.0) return 1.0;

    return value;
}

struct Ctx
{
    const Program* program;
    Group* group;
    Ir3::Environment* env;
    U32 lanes;
    U32* regs;
    U16* halfRegs;
    const U32* sourceRegs;
    const U16* sourceHalfRegs;
    bool merged;
    Status status;
    const char* reason;
    U32 firstLane;
    U64 killed;
};

static void Fail(Ctx& c, Status status, const char* reason)
{
    if (c.status != Status::Ok) return;

    c.status = status;
    c.reason = reason;
}

static U32 HalfToFullComponent(U32 half)
{
    if (half < Ir3::SHARED_FIRST_COMPONENT) return half >> 1;

    return Ir3::SHARED_FIRST_COMPONENT + ((half - Ir3::SHARED_FIRST_COMPONENT) >> 1);
}

static bool IsSharedFull(U32 component)
{
    return component >= Ir3::SHARED_FIRST_COMPONENT && component <= SHARED_LAST_COMPONENT;
}

static bool IsSharedHalf(U32 half)
{
    return half >= Ir3::SHARED_FIRST_COMPONENT && half < HALF_LIMIT;
}

static U32 ReadFullReg(Ctx& c, U32 component, U32 lane)
{
    if (component >= Ir3::FULL_COMPONENTS)
    {
        Fail(c, Status::OutOfRange, "register index out of range");
        return 0u;
    }

    return c.sourceRegs[component * c.lanes + lane];
}

static U32 ReadHalfReg(Ctx& c, U32 half, U32 lane)
{
    if (half >= HALF_LIMIT)
    {
        Fail(c, Status::OutOfRange, "half register index out of range");
        return 0u;
    }

    if (!c.merged) return c.sourceHalfRegs[half * c.lanes + lane];

    const U32 value = c.sourceRegs[HalfToFullComponent(half) * c.lanes + lane];

    return (half & 1u) ? (value >> 16) : (value & 0xffffu);
}

static void StoreHalf(Ctx& c, U32 half, U32 lane, U32 value)
{
    if (!c.merged)
    {
        c.halfRegs[half * c.lanes + lane] = static_cast<U16>(value);
        return;
    }

    U32& slot = c.regs[HalfToFullComponent(half) * c.lanes + lane];

    if (half & 1u)
    {
        slot = (slot & 0x0000ffffu) | ((value & 0xffffu) << 16);
    }
    else
    {
        slot = (slot & 0xffff0000u) | (value & 0xffffu);
    }
}

static void WriteFullReg(Ctx& c, U32 component, U32 lane, U32 value)
{
    if (component >= Ir3::FULL_COMPONENTS)
    {
        Fail(c, Status::OutOfRange, "destination register index out of range");
        return;
    }

    if (!IsSharedFull(component))
    {
        c.regs[component * c.lanes + lane] = value;
        return;
    }

    if (lane != c.firstLane) return;

    for (U32 index = 0; index < c.lanes; ++index) c.regs[component * c.lanes + index] = value;
}

static void WriteHalfReg(Ctx& c, U32 half, U32 lane, U32 value)
{
    if (half >= HALF_LIMIT)
    {
        Fail(c, Status::OutOfRange, "destination half register index out of range");
        return;
    }

    if (!IsSharedHalf(half))
    {
        StoreHalf(c, half, lane, value);
        return;
    }

    if (lane != c.firstLane) return;

    for (U32 index = 0; index < c.lanes; ++index) StoreHalf(c, half, index, value);
}

static void LatchSources(Ctx& c, std::vector<U32>& regs, std::vector<U16>& halfRegs)
{
    regs.assign(c.group->regs.begin(), c.group->regs.end());
    c.sourceRegs = regs.data();

    if (c.halfRegs == nullptr) return;

    halfRegs.assign(c.group->halfRegs.begin(), c.group->halfRegs.end());
    c.sourceHalfRegs = halfRegs.data();
}

static U32 ReadConst(Ctx& c, I64 index)
{
    if (index < 0 || c.env->consts == nullptr || index >= static_cast<I64>(c.env->constCount))
    {
        Fail(c, Status::OutOfRange, "const index out of range");
        return 0u;
    }

    return c.env->consts[index];
}

static I64 RelativeBase(Ctx& c, const Operand& operand, U32 lane, U32 repeat)
{
    const I64 increment = (operand.flags & OF_INC) ? repeat : 0u;

    return static_cast<I64>(static_cast<Types::I16>(c.group->a0[lane])) + static_cast<I32>(operand.value) + increment;
}

static U32 ReadOperand(Ctx& c, const Operand& operand, U32 lane, U32 repeat)
{
    const U32 increment = (operand.flags & OF_INC) ? repeat : 0u;

    switch (operand.kind)
    {
        case OK_FULL:
            return ReadFullReg(c, operand.index + increment, lane);
        case OK_HALF:
            return ReadHalfReg(c, operand.index + increment, lane);
        case OK_CONST:
            return ReadConst(c, operand.index + increment);
        case OK_CONST_HALF_F:
            return DoubleToHalf(BitsFloat(ReadConst(c, operand.index + increment)), Ir3Isa::ROUND_EVEN, true);
        case OK_CONST_HALF_I:
            return ReadConst(c, operand.index + increment) & 0xffffu;
        case OK_IMM:
            return operand.value + increment;
        case OK_REL_FULL:
        {
            const I64 index = RelativeBase(c, operand, lane, repeat);

            if (index < 0) break;

            return ReadFullReg(c, static_cast<U32>(index), lane);
        }
        case OK_REL_HALF:
        {
            const I64 index = RelativeBase(c, operand, lane, repeat);

            if (index < 0) break;

            return ReadHalfReg(c, static_cast<U32>(index), lane);
        }
        case OK_REL_CONST:
            return ReadConst(c, RelativeBase(c, operand, lane, repeat));
        case OK_REL_CONST_HALF_F:
            return DoubleToHalf(BitsFloat(ReadConst(c, RelativeBase(c, operand, lane, repeat))), Ir3Isa::ROUND_EVEN, true);
        case OK_REL_CONST_HALF_I:
            return ReadConst(c, RelativeBase(c, operand, lane, repeat)) & 0xffffu;
        case OK_P0:
            return c.group->p0[operand.index & 3u][lane];
        case OK_A0:
            return c.group->a0[lane];
        case OK_A1:
            return c.group->a1[lane];
        default:
            break;
    }

    Fail(c, Status::OutOfRange, "operand read out of range");

    return 0u;
}

static void WriteOperand(Ctx& c, const Operand& operand, U32 lane, U32 repeat, U32 value)
{
    switch (operand.kind)
    {
        case OK_FULL:
            WriteFullReg(c, operand.index + repeat, lane, value);
            return;
        case OK_HALF:
            WriteHalfReg(c, operand.index + repeat, lane, value & 0xffffu);
            return;
        case OK_REL_FULL:
        case OK_REL_HALF:
        {
            const I64 index = static_cast<I64>(static_cast<Types::I16>(c.group->a0[lane])) + static_cast<I32>(operand.value) + repeat;

            if (index < 0)
            {
                Fail(c, Status::OutOfRange, "relative destination out of range");
                return;
            }

            if (operand.kind == OK_REL_FULL)
            {
                WriteFullReg(c, static_cast<U32>(index), lane, value);
            }
            else
            {
                WriteHalfReg(c, static_cast<U32>(index), lane, value & 0xffffu);
            }

            return;
        }
        case OK_P0:
        {
            c.group->p0[(operand.index + repeat) & 3u][lane] = value != 0u ? 1u : 0u;
            return;
        }
        case OK_A0:
            c.group->a0[lane] = static_cast<U16>(value);
            return;
        case OK_A1:
            c.group->a1[lane] = static_cast<U16>(value);
            return;
        default:
            break;
    }

    Fail(c, Status::OutOfRange, "invalid destination operand");
}

static bool DstIsFull(const Operand& dst)
{
    return dst.kind == OK_FULL || dst.kind == OK_REL_FULL;
}

static bool DstIsHalf(const Operand& dst)
{
    return dst.kind == OK_HALF || dst.kind == OK_REL_HALF;
}

static double ReadFloat(Ctx& c, const Operand& operand, U32 lane, U32 repeat, bool full)
{
    const U32 raw = ReadOperand(c, operand, lane, repeat);
    double value = full ? static_cast<double>(BitsFloat(Flush32(raw))) : static_cast<double>(Ir3::HalfToFloat(Flush16(raw & 0xffffu)));

    if (operand.flags & OF_ABS) value = std::fabs(value);
    if (operand.flags & OF_NEG) value = -value;

    return value;
}

static void WriteFloat(Ctx& c, const Inst& inst, U32 lane, U32 repeat, double value, bool full)
{
    if (inst.flags & IF_SAT) value = SaturateValue(value);

    if (full)
    {
        const U32 bits = Flush32(FloatBits(static_cast<float>(value)));

        if (DstIsHalf(inst.dst))
        {
            WriteOperand(c, inst.dst, lane, repeat, FloatBitsToHalfTowardZero(bits, true));
            return;
        }

        WriteOperand(c, inst.dst, lane, repeat, bits);
        return;
    }

    const U32 half = DoubleToHalf(value, Ir3Isa::ROUND_EVEN, true);

    if (DstIsFull(inst.dst))
    {
        WriteOperand(c, inst.dst, lane, repeat, FloatBits(Ir3::HalfToFloat(half)));
        return;
    }

    WriteOperand(c, inst.dst, lane, repeat, half);
}

static double RoundFloatResult(double value, bool full)
{
    if (full) return static_cast<double>(BitsFloat(Flush32(FloatBits(static_cast<float>(value)))));

    return static_cast<double>(Ir3::HalfToFloat(DoubleToHalf(value, Ir3Isa::ROUND_EVEN, true)));
}

static U32 ReadInt(Ctx& c, const Operand& operand, U32 lane, U32 repeat, bool full, SourceClass cls)
{
    U32 value = ReadOperand(c, operand, lane, repeat) & WidthMask(full);

    if (cls == CLS_BIT)
    {
        if (operand.flags & OF_NEG) value = ~value & WidthMask(full);
        return value;
    }

    if (cls == CLS_ABSNEG_S)
    {
        I32 signedValue = full ? static_cast<I32>(value) : SignExtend(value, 16u);

        if (operand.flags & OF_ABS) signedValue = (signedValue < 0) ? static_cast<I32>(0u - static_cast<U32>(signedValue)) : signedValue;
        if (operand.flags & OF_NEG) signedValue = static_cast<I32>(0u - static_cast<U32>(signedValue));

        return static_cast<U32>(signedValue) & WidthMask(full);
    }

    return value;
}

static void WriteInt(Ctx& c, const Inst& inst, U32 lane, U32 repeat, U32 value, bool full)
{
    if (full && DstIsHalf(inst.dst))
    {
        WriteOperand(c, inst.dst, lane, repeat, value & 0xffffu);
        return;
    }

    if (!full && DstIsFull(inst.dst))
    {
        const U32 wide = (inst.flags & IF_SIGNED) ? static_cast<U32>(SignExtend(value & 0xffffu, 16u)) : (value & 0xffffu);
        WriteOperand(c, inst.dst, lane, repeat, wide);
        return;
    }

    WriteOperand(c, inst.dst, lane, repeat, value & WidthMask(full || !DstIsHalf(inst.dst)));
}

template <typename F>
static void ForLanes(U64 mask, F&& function)
{
    while (mask != 0ull)
    {
        const U32 lane = static_cast<U32>(__builtin_ctzll(mask));
        mask &= mask - 1ull;
        function(lane);
    }
}

static bool CompareDouble(double a, double b, U32 cond)
{
    switch (cond)
    {
        case Ir3Isa::COND_LT:
            return a < b;
        case Ir3Isa::COND_LE:
            return a <= b;
        case Ir3Isa::COND_GT:
            return a > b;
        case Ir3Isa::COND_GE:
            return a >= b;
        case Ir3Isa::COND_EQ:
            return a == b;
        default:
            return a != b;
    }
}

template <typename T>
static bool CompareInt(T a, T b, U32 cond)
{
    switch (cond)
    {
        case Ir3Isa::COND_LT:
            return a < b;
        case Ir3Isa::COND_LE:
            return a <= b;
        case Ir3Isa::COND_GT:
            return a > b;
        case Ir3Isa::COND_GE:
            return a >= b;
        case Ir3Isa::COND_EQ:
            return a == b;
        default:
            return a != b;
    }
}

static double FloatMin(double a, double b)
{
    if (std::isnan(a)) return b;
    if (std::isnan(b)) return a;
    if (a == 0.0 && b == 0.0) return std::signbit(a) ? a : b;

    return (a < b) ? a : b;
}

static double FloatMax(double a, double b)
{
    if (std::isnan(a)) return b;
    if (std::isnan(b)) return a;
    if (a == 0.0 && b == 0.0) return std::signbit(a) ? b : a;

    return (a > b) ? a : b;
}

static double RoundHalfAway(double value)
{
    if (std::isnan(value) || std::isinf(value)) return value;

    return std::copysign(std::floor(std::fabs(value) + 0.5), value);
}

static double RoundEven(double value)
{
    if (std::isnan(value) || std::isinf(value)) return value;

    return std::copysign(RoundMagnitude(std::fabs(value), MAG_EVEN), value);
}

static U32 CountLeadingZeros(U32 value, U32 width)
{
    if (value == 0u) return 0xffffffffu;

    return static_cast<U32>(__builtin_clz(value)) - (32u - width);
}

static U32 BitReverse(U32 value, U32 width)
{
    U32 result = 0u;

    for (U32 bit = 0; bit < width; ++bit)
    {
        if (value & (1u << bit)) result |= 1u << (width - 1u - bit);
    }

    return result;
}

static U32 SaturateSigned(I64 value, bool full)
{
    const I64 low = full ? INT32_MIN : -32768;
    const I64 high = full ? INT32_MAX : 32767;

    if (value < low) value = low;
    if (value > high) value = high;

    return static_cast<U32>(value) & WidthMask(full);
}

static U32 SaturateUnsigned(I64 value, bool full)
{
    const I64 high = full ? static_cast<I64>(UINT32_MAX) : 65535;

    if (value < 0) value = 0;
    if (value > high) value = high;

    return static_cast<U32>(value);
}

struct LaneSource
{
    const U32* base;
    U32 stride;
    U32 flags;
    U32 value;
};

static bool FastSource(Ctx& c, const Operand& operand, U32 repeat, LaneSource& source)
{
    const U32 increment = (operand.flags & OF_INC) ? repeat : 0u;

    source.flags = operand.flags;
    source.stride = 0u;

    if (operand.kind == OK_FULL)
    {
        const U32 component = operand.index + increment;

        if (component >= Ir3::FULL_COMPONENTS) return false;

        source.base = c.sourceRegs + static_cast<std::size_t>(component) * c.lanes;
        source.stride = 1u;

        return true;
    }

    if (operand.kind == OK_CONST)
    {
        const U32 index = operand.index + increment;

        if (c.env->consts == nullptr || index >= c.env->constCount) return false;

        source.value = c.env->consts[index];
        source.base = &source.value;

        return true;
    }

    if (operand.kind == OK_IMM)
    {
        source.value = operand.value + increment;
        source.base = &source.value;

        return true;
    }

    return false;
}

static double FastFloat(const LaneSource& source, U32 lane)
{
    double value = static_cast<double>(BitsFloat(Flush32(source.base[lane * source.stride])));

    if (source.flags & OF_ABS) value = std::fabs(value);
    if (source.flags & OF_NEG) value = -value;

    return value;
}

static U32 FastRaw(const LaneSource& source, U32 lane)
{
    return source.base[lane * source.stride];
}

static U32 FastBits(const LaneSource& source, U32 lane)
{
    const U32 value = source.base[lane * source.stride];

    return (source.flags & OF_NEG) ? ~value : value;
}

template <typename F>
static bool FastLanes(Ctx& c, const Inst& inst, U64 mask, U32 repeat, U32 count, F&& function)
{
    if (inst.dst.kind != OK_FULL) return false;

    const U32 component = inst.dst.index + repeat;

    if (component >= Ir3::FULL_COMPONENTS || IsSharedFull(component)) return false;

    LaneSource sources[3];

    for (U32 index = 0; index < count; ++index)
    {
        if (!FastSource(c, inst.src[index], repeat, sources[index])) return false;
    }

    U32* destination = c.regs + static_cast<std::size_t>(component) * c.lanes;

    ForLanes(mask, [&](U32 lane) { destination[lane] = function(sources, lane); });

    return true;
}

template <typename F>
static bool FastFloatOp(Ctx& c, const Inst& inst, U64 mask, U32 repeat, U32 count, F&& function)
{
    if ((inst.flags & IF_FULL) == 0u) return false;

    const bool sat = (inst.flags & IF_SAT) != 0u;

    return FastLanes(c, inst, mask, repeat, count, [&](const LaneSource* s, U32 lane) {
        double value = function(s, lane);

        if (sat) value = SaturateValue(value);

        return Flush32(FloatBits(static_cast<float>(value)));
    });
}

static bool FastCat2(Ctx& c, const Inst& inst, U64 mask, U32 repeat)
{
    const bool plain = (inst.flags & IF_FULL) != 0u && (inst.flags & (IF_SAT | IF_EI)) == 0u;

    switch (static_cast<Op>(inst.exec))
    {
        case Op::AddF:
            return FastFloatOp(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return FastFloat(s[0], lane) + FastFloat(s[1], lane); });
        case Op::MulF:
            return FastFloatOp(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return FastFloat(s[0], lane) * FastFloat(s[1], lane); });
        case Op::MinF:
            return FastFloatOp(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return FloatMin(FastFloat(s[0], lane), FastFloat(s[1], lane)); });
        case Op::MaxF:
            return FastFloatOp(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return FloatMax(FastFloat(s[0], lane), FastFloat(s[1], lane)); });
        case Op::AddU:
        case Op::AddS:
            return plain && FastLanes(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return FastRaw(s[0], lane) + FastRaw(s[1], lane); });
        case Op::SubU:
        case Op::SubS:
            return plain && FastLanes(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return FastRaw(s[0], lane) - FastRaw(s[1], lane); });
        case Op::AndB:
            return plain && FastLanes(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return FastBits(s[0], lane) & FastBits(s[1], lane); });
        case Op::OrB:
            return plain && FastLanes(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return FastBits(s[0], lane) | FastBits(s[1], lane); });
        case Op::XorB:
            return plain && FastLanes(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return FastBits(s[0], lane) ^ FastBits(s[1], lane); });
        case Op::ShlB:
            return plain && FastLanes(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return FastBits(s[0], lane) << (FastBits(s[1], lane) & 31u); });
        case Op::ShrB:
            return plain && FastLanes(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return FastBits(s[0], lane) >> (FastBits(s[1], lane) & 31u); });
        case Op::AshrB:
            return plain && FastLanes(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) {
                return static_cast<U32>(static_cast<I32>(FastBits(s[0], lane)) >> (FastBits(s[1], lane) & 31u));
            });
        case Op::MullU:
            return plain && FastLanes(c, inst, mask, repeat, 2u, [](const LaneSource* s, U32 lane) { return (FastRaw(s[0], lane) & 0xffffu) * (FastRaw(s[1], lane) & 0xffffu); });
        default:
            return false;
    }
}

static bool FastCat3(Ctx& c, const Inst& inst, U64 mask, U32 repeat)
{
    switch (static_cast<Op>(inst.exec))
    {
        case Op::MadF32:
            return FastFloatOp(c, inst, mask, repeat, 3u, [](const LaneSource* s, U32 lane) {
                return RoundFloatResult(FastFloat(s[0], lane) * FastFloat(s[1], lane), true) + FastFloat(s[2], lane);
            });
        case Op::MadshM16:
            return FastLanes(c, inst, mask, repeat, 3u, [](const LaneSource* s, U32 lane) {
                return (((FastRaw(s[0], lane) & 0xffffu) * (FastRaw(s[1], lane) >> 16)) << 16) + FastRaw(s[2], lane);
            });
        case Op::SelB32:
            if ((inst.flags & IF_FULL) == 0u) return false;

            return FastLanes(c, inst, mask, repeat, 3u, [](const LaneSource* s, U32 lane) {
                const LaneSource& chosen = FastRaw(s[1], lane) != 0u ? s[0] : s[2];
                const U32 value = FastRaw(chosen, lane);

                return (chosen.flags & OF_NEG) ? (value ^ 0x80000000u) : value;
            });
        default:
            return false;
    }
}

static void ExecuteCat2(Ctx& c, const Inst& inst, U64 mask)
{
    const Op op = static_cast<Op>(inst.exec);
    const bool full = (inst.flags & IF_FULL) != 0u;
    const U32 width = full ? 32u : 16u;
    const U32 widthMask = WidthMask(full);
    const Operand& a = inst.src[0];
    const Operand& b = inst.src[1];

    for (U32 repeat = 0; repeat <= inst.repeat; ++repeat)
    {
        if (FastCat2(c, inst, mask, repeat)) continue;

        switch (op)
        {
            case Op::AddF:
            case Op::MulF:
            case Op::MinF:
            case Op::MaxF:
                ForLanes(mask, [&](U32 lane) {
                    const double x = ReadFloat(c, a, lane, repeat, full);
                    const double y = ReadFloat(c, b, lane, repeat, full);
                    double result;

                    if (op == Op::AddF)
                    {
                        result = x + y;
                    }
                    else if (op == Op::MulF)
                    {
                        result = x * y;
                    }
                    else if (op == Op::MinF)
                    {
                        result = FloatMin(x, y);
                    }
                    else
                    {
                        result = FloatMax(x, y);
                    }

                    WriteFloat(c, inst, lane, repeat, result, full);
                });
                break;
            case Op::SignF:
            case Op::AbsnegF:
            case Op::FloorF:
            case Op::CeilF:
            case Op::RndneF:
            case Op::RndazF:
            case Op::TruncF:
                ForLanes(mask, [&](U32 lane) {
                    const double x = ReadFloat(c, a, lane, repeat, full);
                    double result = x;

                    if (op == Op::SignF)
                    {
                        result = (x > 0.0) ? 1.0 : ((x < 0.0) ? -1.0 : x);
                    }
                    else if (op == Op::FloorF)
                    {
                        result = std::floor(x);
                    }
                    else if (op == Op::CeilF)
                    {
                        result = std::ceil(x);
                    }
                    else if (op == Op::RndneF)
                    {
                        result = RoundEven(x);
                    }
                    else if (op == Op::RndazF)
                    {
                        result = RoundHalfAway(x);
                    }
                    else if (op == Op::TruncF)
                    {
                        result = std::trunc(x);
                    }

                    WriteFloat(c, inst, lane, repeat, result, full);
                });
                break;
            case Op::CmpsF:
            case Op::CmpvF:
                ForLanes(mask, [&](U32 lane) {
                    const double x = ReadFloat(c, a, lane, repeat, full);
                    const double y = ReadFloat(c, b, lane, repeat, full);
                    const U32 truth = op == Op::CmpvF ? ~0u : 1u;
                    WriteOperand(c, inst.dst, lane, repeat, CompareDouble(x, y, inst.cond) ? truth : 0u);
                });
                break;
            case Op::CmpsU:
            case Op::CmpsS:
            case Op::CmpvU:
            case Op::CmpvS:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, a, lane, repeat, full, CLS_INT);
                    const U32 y = ReadInt(c, b, lane, repeat, full, CLS_INT);
                    const U32 truth = op == Op::CmpvU || op == Op::CmpvS ? ~0u : 1u;
                    bool result;

                    if (op == Op::CmpsU || op == Op::CmpvU)
                    {
                        result = CompareInt<U32>(x, y, inst.cond);
                    }
                    else
                    {
                        result = CompareInt<I32>(full ? static_cast<I32>(x) : SignExtend(x, 16u), full ? static_cast<I32>(y) : SignExtend(y, 16u),
                                                 inst.cond);
                    }

                    WriteOperand(c, inst.dst, lane, repeat, result ? truth : 0u);
                });
                break;
            case Op::AddU:
            case Op::AddS:
            case Op::SubU:
            case Op::SubS:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, a, lane, repeat, full, CLS_INT);
                    const U32 y = ReadInt(c, b, lane, repeat, full, CLS_INT);
                    const bool isSigned = op == Op::AddS || op == Op::SubS;
                    const I64 wideX = isSigned ? static_cast<I64>(full ? static_cast<I32>(x) : SignExtend(x, 16u)) : static_cast<I64>(x);
                    const I64 wideY = isSigned ? static_cast<I64>(full ? static_cast<I32>(y) : SignExtend(y, 16u)) : static_cast<I64>(y);
                    const I64 wide = (op == Op::AddU || op == Op::AddS) ? wideX + wideY : wideX - wideY;
                    U32 result;

                    if (inst.flags & IF_EI)
                    {
                        result = static_cast<U32>(wide >> 1) & widthMask;
                    }
                    else if (inst.flags & IF_SAT)
                    {
                        result = isSigned ? SaturateSigned(wide, full) : SaturateUnsigned(wide, full);
                    }
                    else
                    {
                        result = static_cast<U32>(wide) & widthMask;
                    }

                    WriteInt(c, inst, lane, repeat, result, full);
                });
                break;
            case Op::MinU:
            case Op::MinS:
            case Op::MaxU:
            case Op::MaxS:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, a, lane, repeat, full, CLS_INT);
                    const U32 y = ReadInt(c, b, lane, repeat, full, CLS_INT);
                    U32 result;

                    if (op == Op::MinU || op == Op::MaxU)
                    {
                        result = ((x < y) == (op == Op::MinU)) ? x : y;
                    }
                    else
                    {
                        const I32 sx = full ? static_cast<I32>(x) : SignExtend(x, 16u);
                        const I32 sy = full ? static_cast<I32>(y) : SignExtend(y, 16u);
                        result = ((sx < sy) == (op == Op::MinS)) ? x : y;
                    }

                    WriteInt(c, inst, lane, repeat, result, full);
                });
                break;
            case Op::AbsnegS:
                ForLanes(mask, [&](U32 lane) { WriteInt(c, inst, lane, repeat, ReadInt(c, a, lane, repeat, full, CLS_ABSNEG_S), full); });
                break;
            case Op::AndB:
            case Op::OrB:
            case Op::XorB:
            {
                const SourceClass bitClass = (inst.flags & IF_SAT) != 0u ? CLS_ABSNEG_S : CLS_BIT;

                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, a, lane, repeat, full, bitClass);
                    const U32 y = ReadInt(c, b, lane, repeat, full, bitClass);
                    const U32 result = (op == Op::AndB) ? (x & y) : ((op == Op::OrB) ? (x | y) : (x ^ y));
                    WriteInt(c, inst, lane, repeat, result, full);
                });
                break;
            }
            case Op::NotB:
                ForLanes(mask, [&](U32 lane) { WriteInt(c, inst, lane, repeat, ~ReadInt(c, a, lane, repeat, full, CLS_BIT) & widthMask, full); });
                break;
            case Op::ShlB:
            case Op::ShrB:
            case Op::AshrB:
            case Op::GetbitB:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, a, lane, repeat, full, CLS_BIT);
                    const U32 shift = ReadInt(c, b, lane, repeat, full, CLS_BIT) & (width - 1u);
                    U32 result;

                    if (op == Op::GetbitB)
                    {
                        result = (x >> shift) & 1u;
                    }
                    else if (op == Op::ShlB)
                    {
                        result = (x << shift) & widthMask;
                    }
                    else if (op == Op::ShrB)
                    {
                        result = x >> shift;
                    }
                    else
                    {
                        result = static_cast<U32>((full ? static_cast<I32>(x) : SignExtend(x, 16u)) >> shift) & widthMask;
                    }

                    WriteInt(c, inst, lane, repeat, result, full);
                });
                break;
            case Op::MulU24:
            case Op::MulS24:
            case Op::MullU:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, a, lane, repeat, full, CLS_INT);
                    const U32 y = ReadInt(c, b, lane, repeat, full, CLS_INT);
                    U32 result;

                    if (op == Op::MulU24)
                    {
                        result = (x & 0xffffffu) * (y & 0xffffffu);
                    }
                    else if (op == Op::MulS24)
                    {
                        result = static_cast<U32>(static_cast<I64>(SignExtend(x & 0xffffffu, 24u)) * SignExtend(y & 0xffffffu, 24u));
                    }
                    else
                    {
                        result = (x & 0xffffu) * (y & 0xffffu);
                    }

                    WriteOperand(c, inst.dst, lane, repeat, result);
                });
                break;
            case Op::BfrevB:
            case Op::ClzB:
            case Op::ClzS:
            case Op::CbitsB:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, a, lane, repeat, full, CLS_BIT);
                    U32 result;

                    if (op == Op::BfrevB)
                    {
                        result = BitReverse(x, width);
                    }
                    else if (op == Op::ClzB)
                    {
                        result = CountLeadingZeros(x, width) & widthMask;
                    }
                    else if (op == Op::ClzS)
                    {
                        const U32 signMask = (x >> (width - 1u)) ? widthMask : 0u;
                        result = CountLeadingZeros(x ^ signMask, width) & widthMask;
                    }
                    else
                    {
                        result = static_cast<U32>(__builtin_popcount(x));
                    }

                    WriteInt(c, inst, lane, repeat, result, full);
                });
                break;
            case Op::BaryF:
            case Op::FlatB:
                ForLanes(mask, [&](U32 lane) {
                    const U32 inloc = ReadOperand(c, a, lane, repeat);

                    if (c.env->varyings == nullptr || inloc >= c.env->varyingCount)
                    {
                        Fail(c, Status::OutOfRange, "varying location out of range");
                        return;
                    }

                    const U32* plane = c.env->varyings + inloc * Ir3::VARYING_WORDS;

                    if (op == Op::FlatB)
                    {
                        WriteOperand(c, inst.dst, lane, repeat, DstIsHalf(inst.dst) ? (plane[0] & 0xffffu) : plane[0]);
                        return;
                    }

                    const double i = static_cast<double>(BitsFloat(Flush32(ReadFullReg(c, b.index, lane))));
                    const double j = static_cast<double>(BitsFloat(Flush32(ReadFullReg(c, b.index + 1u, lane))));
                    const double p0 = static_cast<double>(BitsFloat(Flush32(plane[0])));
                    const double p1 = static_cast<double>(BitsFloat(Flush32(plane[1])));
                    const double p2 = static_cast<double>(BitsFloat(Flush32(plane[2])));
                    WriteFloat(c, inst, lane, repeat, p0 + i * p1 + j * p2, true);
                });
                break;
            default:
                Fail(c, Status::Unimplemented, inst.reason);
                return;
        }
    }
}

static void ExecuteCat3(Ctx& c, const Inst& inst, U64 mask)
{
    const Op op = static_cast<Op>(inst.exec);
    const bool full = (inst.flags & IF_FULL) != 0u;
    const U32 widthMask = WidthMask(full);
    const U32 width = full ? 32u : 16u;

    for (U32 repeat = 0; repeat <= inst.repeat; ++repeat)
    {
        if (FastCat3(c, inst, mask, repeat)) continue;

        switch (op)
        {
            case Op::MadF32:
            case Op::MadF16:
                ForLanes(mask, [&](U32 lane) {
                    const double x = ReadFloat(c, inst.src[0], lane, repeat, full);
                    const double y = ReadFloat(c, inst.src[1], lane, repeat, full);
                    const double z = ReadFloat(c, inst.src[2], lane, repeat, full);
                    WriteFloat(c, inst, lane, repeat, RoundFloatResult(x * y, full) + z, full);
                });
                break;
            case Op::MadU24:
            case Op::MadS24:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, inst.src[0], lane, repeat, true, CLS_INT);
                    const U32 y = ReadInt(c, inst.src[1], lane, repeat, true, CLS_INT);
                    const U32 z = ReadInt(c, inst.src[2], lane, repeat, true, CLS_INT);
                    U32 product;

                    if (op == Op::MadU24)
                    {
                        product = (x & 0xffffffu) * (y & 0xffffffu);
                    }
                    else
                    {
                        product = static_cast<U32>(static_cast<I64>(SignExtend(x & 0xffffffu, 24u)) * SignExtend(y & 0xffffffu, 24u));
                    }

                    WriteOperand(c, inst.dst, lane, repeat, product + z);
                });
                break;
            case Op::MadshM16:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, inst.src[0], lane, repeat, true, CLS_INT);
                    const U32 y = ReadInt(c, inst.src[1], lane, repeat, true, CLS_INT);
                    const U32 z = ReadInt(c, inst.src[2], lane, repeat, true, CLS_INT);
                    WriteOperand(c, inst.dst, lane, repeat, (((x & 0xffffu) * (y >> 16)) << 16) + z);
                });
                break;
            case Op::MadshU16:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, inst.src[0], lane, repeat, true, CLS_INT);
                    const U32 y = ReadInt(c, inst.src[1], lane, repeat, true, CLS_INT);
                    const U32 z = ReadInt(c, inst.src[2], lane, repeat, true, CLS_INT);
                    WriteOperand(c, inst.dst, lane, repeat, (((x >> 16) * (y & 0xffffu)) << 16) + z);
                });
                break;
            case Op::SelB16:
            case Op::SelB32:
                ForLanes(mask, [&](U32 lane) {
                    const U32 condition = ReadInt(c, inst.src[1], lane, repeat, full, CLS_INT);
                    const Operand& chosen = (condition != 0u) ? inst.src[0] : inst.src[2];
                    U32 value = ReadOperand(c, chosen, lane, repeat) & widthMask;
                    if (chosen.flags & OF_NEG) value ^= full ? 0x80000000u : 0x8000u;
                    WriteInt(c, inst, lane, repeat, value, full);
                });
                break;
            case Op::SelS16:
            case Op::SelS32:
            case Op::SelF16:
            case Op::SelF32:
                ForLanes(mask, [&](U32 lane) {
                    bool positive = false;

                    if (op == Op::SelF16 || op == Op::SelF32)
                    {
                        positive = ReadFloat(c, inst.src[1], lane, repeat, full) > 0.0;
                    }
                    else
                    {
                        const U32 condition = ReadInt(c, inst.src[1], lane, repeat, full, CLS_ABSNEG_S);

                        positive = full ? static_cast<I32>(condition) > 0 : static_cast<Types::I16>(condition & 0xffffu) > 0;
                    }

                    const Operand& chosen = positive ? inst.src[0] : inst.src[2];
                    U32 value = ReadOperand(c, chosen, lane, repeat) & widthMask;
                    if (chosen.flags & OF_NEG) value ^= full ? 0x80000000u : 0x8000u;
                    WriteInt(c, inst, lane, repeat, value, full);
                });
                break;
            case Op::SadS16:
            case Op::SadS32:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, inst.src[0], lane, repeat, full, CLS_INT);
                    const U32 y = ReadInt(c, inst.src[1], lane, repeat, full, CLS_ABSNEG_S);
                    const U32 z = ReadInt(c, inst.src[2], lane, repeat, full, CLS_INT);
                    WriteInt(c, inst, lane, repeat, (x + y + z) & widthMask, full);
                });
                break;
            case Op::Shrm:
            case Op::Shlm:
            case Op::Shrg:
            case Op::Shlg:
            case Op::Andg:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, inst.src[0], lane, repeat, full, CLS_INT);
                    const U32 y = ReadInt(c, inst.src[1], lane, repeat, full, CLS_INT);
                    const U32 z = ReadInt(c, inst.src[2], lane, repeat, full, CLS_INT);
                    const U32 shift = x & (width - 1u);
                    U32 result;

                    switch (op)
                    {
                        case Op::Shrm:
                            result = (y >> shift) & z;
                            break;
                        case Op::Shlm:
                            result = (y << shift) & z;
                            break;
                        case Op::Shrg:
                            result = (y >> shift) | z;
                            break;
                        case Op::Shlg:
                            result = (y << shift) | z;
                            break;
                        default:
                            result = (y & x) | z;
                            break;
                    }

                    WriteInt(c, inst, lane, repeat, result & widthMask, full);
                });
                break;
            case Op::Dp2acc:
            case Op::Dp4acc:
                ForLanes(mask, [&](U32 lane) {
                    const U32 x = ReadInt(c, inst.src[0], lane, repeat, true, CLS_INT);
                    const U32 y = ReadInt(c, inst.src[1], lane, repeat, true, CLS_INT);
                    const U32 z = ReadInt(c, inst.src[2], lane, repeat, true, CLS_INT);
                    const U32 count = (op == Op::Dp4acc) ? 4u : 2u;
                    const U32 first = (op == Op::Dp2acc && inst.cond != 0u) ? 2u : 0u;
                    const bool mixed = (inst.flags & IF_SIGNED) != 0u;
                    I64 sum = mixed ? static_cast<I64>(static_cast<I32>(z)) : static_cast<I64>(z);

                    for (U32 index = first; index < first + count; ++index)
                    {
                        const U32 byteX = (x >> (index * 8u)) & 0xffu;
                        const U32 byteY = (y >> (index * 8u)) & 0xffu;
                        const I64 valueX = mixed ? static_cast<I64>(static_cast<Types::I8>(byteX)) : static_cast<I64>(byteX);
                        sum += valueX * static_cast<I64>(byteY);
                    }

                    U32 result = static_cast<U32>(sum);

                    if (inst.flags & IF_SAT) result = mixed ? SaturateSigned(sum, true) : SaturateUnsigned(sum, true);

                    WriteOperand(c, inst.dst, lane, repeat, result);
                });
                break;
            default:
                Fail(c, Status::Unimplemented, inst.reason);
                return;
        }
    }
}

static void ExecuteCat4(Ctx& c, const Inst& inst, U64 mask)
{
    const Op op = static_cast<Op>(inst.exec);
    const bool full = (inst.flags & IF_FULL) != 0u;

    for (U32 repeat = 0; repeat <= inst.repeat; ++repeat)
    {
        ForLanes(mask, [&](U32 lane) {
            const double x = ReadFloat(c, inst.src[0], lane, repeat, full);
            double result;

            switch (op)
            {
                case Op::Rcp:
                    result = 1.0 / x;
                    break;
                case Op::Rsq:
                case Op::Hrsq:
                    result = 1.0 / std::sqrt(x);
                    break;
                case Op::Log2:
                case Op::Hlog2:
                    result = std::log2(x);
                    break;
                case Op::Exp2:
                case Op::Hexp2:
                    result = std::exp2(x);
                    break;
                case Op::Sin:
                    result = std::sin(x);
                    break;
                case Op::Cos:
                    result = std::cos(x);
                    break;
                default:
                    result = std::sqrt(x);
                    break;
            }

            WriteFloat(c, inst, lane, repeat, result, full);
        });
    }
}

static bool TypeIsFloat(U32 type)
{
    return type == Ir3Isa::TYPE_F16 || type == Ir3Isa::TYPE_F32;
}

static bool TypeIsSigned(U32 type)
{
    return type == Ir3Isa::TYPE_S16 || type == Ir3Isa::TYPE_S32;
}

static U32 TypeWidth(U32 type)
{
    if (type == Ir3Isa::TYPE_U8) return 8u;

    return Ir3Isa::TypeIsHalf(type) ? 16u : 32u;
}

static U32 ConvertValue(U32 raw, U32 srcType, U32 dstType, U32 round, bool sat)
{
    if (srcType == dstType)
    {
        if (!sat || !TypeIsFloat(srcType)) return raw;

        if (srcType == Ir3Isa::TYPE_F32) return Flush32(FloatBits(static_cast<float>(SaturateValue(BitsFloat(Flush32(raw))))));

        return DoubleToHalf(SaturateValue(Ir3::HalfToFloat(Flush16(raw))), Ir3Isa::ROUND_EVEN, true);
    }

    if (TypeIsFloat(srcType))
    {
        double value = (srcType == Ir3Isa::TYPE_F32) ? static_cast<double>(BitsFloat(Flush32(raw)))
                                                    : static_cast<double>(Ir3::HalfToFloat(Flush16(raw & 0xffffu)));

        if (TypeIsFloat(dstType))
        {
            if (sat) value = SaturateValue(value);
            if (dstType == Ir3Isa::TYPE_F16) return DoubleToHalf(value, round, true);

            return Flush32(FloatBits(static_cast<float>(value)));
        }

        if (std::isnan(value)) return 0u;

        double rounded = value;

        if (!std::isinf(value)) rounded = std::copysign(RoundMagnitude(std::fabs(value), MagnitudeMode(round, value < 0.0)), value);

        const U32 width = TypeWidth(dstType);
        const bool isSigned = TypeIsSigned(dstType);
        const double low = isSigned ? -std::ldexp(1.0, static_cast<int>(width) - 1) : 0.0;
        const double high = isSigned ? std::ldexp(1.0, static_cast<int>(width) - 1) - 1.0 : std::ldexp(1.0, static_cast<int>(width)) - 1.0;

        if (rounded < low) rounded = low;
        if (rounded > high) rounded = high;

        const U32 mask = (width == 32u) ? 0xffffffffu : ((1u << width) - 1u);

        return static_cast<U32>(static_cast<I64>(rounded)) & mask;
    }

    I64 value;

    if (srcType == Ir3Isa::TYPE_U8)
    {
        value = TypeIsSigned(dstType) ? static_cast<I64>(static_cast<Types::I8>(raw & 0xffu)) : static_cast<I64>(raw & 0xffu);
    }
    else if (TypeIsSigned(srcType))
    {
        value = (TypeWidth(srcType) == 16u) ? static_cast<I64>(SignExtend(raw & 0xffffu, 16u)) : static_cast<I64>(static_cast<I32>(raw));
    }
    else
    {
        value = (TypeWidth(srcType) == 16u) ? static_cast<I64>(raw & 0xffffu) : static_cast<I64>(raw);
    }

    if (TypeIsFloat(dstType))
    {
        if (dstType == Ir3Isa::TYPE_F16) return DoubleToHalf(static_cast<double>(value), round, true);

        return FloatBits(DoubleToFloat(static_cast<double>(value), round));
    }

    const U32 width = TypeWidth(dstType);
    const U32 mask = (width == 32u) ? 0xffffffffu : ((1u << width) - 1u);

    if (!sat) return static_cast<U32>(value) & mask;

    const bool isSigned = TypeIsSigned(dstType);
    const I64 low = isSigned ? -(1ll << (width - 1u)) : 0;
    const I64 high = isSigned ? (1ll << (width - 1u)) - 1 : static_cast<I64>(mask);

    if (value < low) value = low;
    if (value > high) value = high;

    return static_cast<U32>(value) & mask;
}

static void ExecuteMov(Ctx& c, const Inst& inst, U64 mask)
{
    const bool sat = (inst.flags & IF_SAT) != 0u;
    const bool copy = !sat && inst.srcType == inst.dstType && TypeWidth(inst.srcType) == 32u;

    for (U32 repeat = 0; repeat <= inst.repeat; ++repeat)
    {
        if (copy && FastLanes(c, inst, mask, repeat, 1u, [](const LaneSource* s, U32 lane) { return FastRaw(s[0], lane); })) continue;

        ForLanes(mask, [&](U32 lane) {
            const U32 raw = ReadOperand(c, inst.src[0], lane, repeat);
            const U32 value = ConvertValue(raw, inst.srcType, inst.dstType, inst.round, sat);
            WriteOperand(c, inst.dst, lane, repeat, value);
        });
    }
}

static void ExecuteParallelMov(Ctx& c, const Inst& inst, const Instr& instr, U64 mask)
{
    const bool srcHalf = Ir3Isa::TypeIsHalf(inst.srcType);
    const bool dstHalf = Ir3Isa::TypeIsHalf(inst.dstType);

    ForLanes(mask, [&](U32 lane) {
        U32 values[4] = { 0u, 0u, 0u, 0u };
        U32 dsts[4] = { 0u, 0u, 0u, 0u };
        U32 count = 0u;

        if (instr.form == Form::Cat1Swz)
        {
            values[0] = srcHalf ? ReadHalfReg(c, instr.src[0].num, lane) : ReadFullReg(c, instr.src[0].num, lane);
            values[1] = srcHalf ? ReadHalfReg(c, instr.src[1].num, lane) : ReadFullReg(c, instr.src[1].num, lane);
            dsts[0] = instr.dsts[0].num;
            dsts[1] = instr.dsts[1].num;
            count = 2u;
        }
        else if (instr.form == Form::Cat1Gat)
        {
            for (U32 index = 0; index < 4u; ++index)
            {
                values[index] = srcHalf ? ReadHalfReg(c, instr.src[index].num, lane) : ReadFullReg(c, instr.src[index].num, lane);
                dsts[index] = instr.dsts[0].num + index;
            }

            count = 4u;
        }
        else
        {
            for (U32 index = 0; index < 4u; ++index)
            {
                values[index] = srcHalf ? ReadHalfReg(c, instr.src[0].num + index, lane) : ReadFullReg(c, instr.src[0].num + index, lane);
                dsts[index] = instr.dsts[index].num;
            }

            count = 4u;
        }

        for (U32 index = 0; index < count; ++index)
        {
            const U32 value = ConvertValue(values[index], inst.srcType, inst.dstType, inst.round, (inst.flags & IF_SAT) != 0u);

            if (dstHalf)
            {
                WriteHalfReg(c, dsts[index], lane, value);
            }
            else
            {
                WriteFullReg(c, dsts[index], lane, value);
            }
        }
    });
}

static bool BranchTaken(Ctx& c, const Inst& inst, U32 lane)
{
    const U32 comp1 = inst.cond & 3u;
    const U32 comp2 = (inst.cond >> 2) & 3u;
    const bool first = (c.group->p0[comp1][lane] != 0u) != ((inst.flags & IF_INV1) != 0u);
    const bool second = (c.group->p0[comp2][lane] != 0u) != ((inst.flags & IF_INV2) != 0u);
    const Op op = static_cast<Op>(inst.exec);

    if (op == Op::Brao) return first || second;
    if (op == Op::Braa) return first && second;

    return first;
}

static void GatherSampleSources(Ctx& c, const Instr& instr, U64 mask, Ir3::SampleRequest& request)
{
    Group& group = *c.group;
    const bool half = !instr.full;

    request.srcHalf = half;
    request.src1Count = (instr.src[0].kind == SrcKind::Gpr) ? Ir3::SAMPLE_SRC_COMPONENTS : 0u;
    request.src2Count = (instr.src[1].kind == SrcKind::Gpr) ? Ir3::SAMPLE_SRC_COMPONENTS : 0u;
    request.immOffset = (instr.src[1].kind == SrcKind::Immed) ? instr.src[1].imm : 0u;

    for (U32 slot = 0; slot < 2u; ++slot)
    {
        const U32 count = slot == 0u ? request.src1Count : request.src2Count;
        const U32 first = instr.src[slot].num;

        for (U32 index = 0; index < count; ++index)
        {
            const U32 component = first + index;
            U32 (&target)[Ir3::MAX_LANES] = slot == 0u ? request.src1[index] : request.src2[index];
            const Ir3::AliasEntry* alias = nullptr;

            for (U32 entry = 0; entry < group.aliasCount; ++entry)
            {
                if (group.aliases[entry].component == component && group.aliases[entry].half == half) alias = &group.aliases[entry];
            }

            ForLanes(mask, [&](U32 lane) {
                if (alias != nullptr)
                {
                    target[lane] = alias->value[lane];
                    return;
                }

                if (half)
                {
                    target[lane] = (component < HALF_LIMIT) ? ReadHalfReg(c, component, lane) : 0u;
                }
                else
                {
                    target[lane] = (component < Ir3::FULL_COMPONENTS) ? ReadFullReg(c, component, lane) : 0u;
                }
            });
        }
    }
}

static void ExecuteSample(Ctx& c, const Instr& instr, U64 mask)
{
    Group& group = *c.group;
    Ir3::SampleRequest& request = group.sampleRequest;
    Ir3::SampleResult& result = group.sampleResult;

    if (c.env->callbacks.sample == nullptr)
    {
        Fail(c, Status::Unimplemented, "unimplemented: texture instruction without a sampler callback");
        return;
    }

    request.op = instr.op;
    request.instr = &instr;
    request.laneCount = c.lanes;
    request.laneMask = mask;
    request.type = instr.type;
    request.wrmask = instr.wrmask;
    request.bindless = instr.s2enBindless && instr.bindless;
    request.base = instr.base;
    request.texIndex = instr.tex;
    request.sampIndex = instr.samp;
    request.indirect = instr.s2enBindless && instr.descMode < 6u;
    request.usesA1 = instr.s2enBindless && (instr.descMode == 1u || instr.descMode == 3u || instr.descMode == 7u);
    GatherSampleSources(c, instr, mask, request);

    ForLanes(mask, [&](U32 lane) {
        request.a1[lane] = group.a1[lane];

        if (!request.indirect) return;

        const U32 texture = instr.src[2].half ? ReadHalfReg(c, instr.src[2].num, lane) : ReadFullReg(c, instr.src[2].num, lane);
        const U32 sampler = instr.src[2].half ? ReadHalfReg(c, instr.src[2].num + 1u, lane) : ReadFullReg(c, instr.src[2].num + 1u, lane);

        request.indirectValue[lane] = (texture & 0xFFFFu) | ((sampler & 0xFFFFu) << 16);
    });

    group.aliasCount = 0u;

    if (!c.env->callbacks.sample(c.env->callbacks.opaque, request, result))
    {
        Fail(c, Status::CallbackFailed, "sampler callback failed");
        return;
    }

    const bool half = Ir3Isa::TypeIsHalf(instr.type);

    for (U32 component = 0; component < 4u; ++component)
    {
        if ((instr.wrmask & (1u << component)) == 0u) continue;

        const U32 dst = instr.dst.num + component;

        ForLanes(mask, [&](U32 lane) {
            if (half)
            {
                WriteHalfReg(c, dst, lane, result.value[component][lane] & 0xffffu);
            }
            else
            {
                WriteFullReg(c, dst, lane, result.value[component][lane]);
            }
        });
    }
}

static void ExecuteBroadcast(Ctx& c, const Instr& instr, U64 mask)
{
    const bool srcHalf = !instr.full;
    const bool dstHalf = Ir3Isa::TypeIsHalf(instr.type);
    const U32 cluster = std::max<U32>(instr.clusterSize, 2u);
    const U32 half = cluster / 2u;

    for (U32 component = 0; component < 4u; ++component)
    {
        if ((instr.wrmask & (1u << component)) == 0u) continue;

        const U32 src = instr.src[0].num + component;
        const U32 dst = instr.dst.num + component;

        for (U32 first = 0; first < c.lanes; first += cluster)
        {
            U32 source = Ir3::MAX_LANES;

            for (U32 offset = half; offset > 0u; --offset)
            {
                const U32 lane = first + offset - 1u;

                if (lane < c.lanes && ((mask >> lane) & 1ull) != 0ull)
                {
                    source = lane;
                    break;
                }
            }

            if (source == Ir3::MAX_LANES) continue;

            const U32 value = srcHalf ? ReadHalfReg(c, src, source) : ReadFullReg(c, src, source);

            for (U32 lane = first + half; lane < first + cluster && lane < c.lanes; ++lane)
            {
                if (((mask >> lane) & 1ull) == 0ull) continue;

                if (dstHalf) WriteHalfReg(c, dst, lane, value & 0xffffu);
                else WriteFullReg(c, dst, lane, value);
            }
        }
    }
}

static void ExecuteQuadOp(Ctx& c, const Instr& instr, U64 mask)
{
    if ((c.lanes & 3u) != 0u)
    {
        Fail(c, Status::Unimplemented, "unimplemented: quad instruction in a group that is not a whole number of quads");
        return;
    }

    const bool srcHalf = !instr.full;
    const bool dstHalf = Ir3Isa::TypeIsHalf(instr.type);
    const bool isDerivative = instr.op == Op::Dsx || instr.op == Op::Dsy || instr.op == Op::Dsxpp1 || instr.op == Op::Dsypp1;
    U32 values[4][Ir3::MAX_LANES];

    for (U32 component = 0; component < 4u; ++component)
    {
        if ((instr.wrmask & (1u << component)) == 0u) continue;

        for (U32 lane = 0; lane < c.lanes; ++lane)
        {
            const U32 src = instr.src[0].num + component;
            values[component][lane] = srcHalf ? ReadHalfReg(c, src, lane) : ReadFullReg(c, src, lane);
        }
    }

    for (U32 component = 0; component < 4u; ++component)
    {
        if ((instr.wrmask & (1u << component)) == 0u) continue;

        const U32 dst = instr.dst.num + component;

        ForLanes(mask, [&](U32 lane) {
            const U32 quad = lane & ~3u;
            const U32 position = lane & 3u;
            U32 value;

            if (isDerivative)
            {
                U32 from;
                U32 to;

                if (instr.op == Op::Dsx)
                {
                    from = quad;
                    to = quad + 1u;
                }
                else if (instr.op == Op::Dsy)
                {
                    from = quad;
                    to = quad + 2u;
                }
                else if (instr.op == Op::Dsxpp1)
                {
                    from = quad + (position & 2u);
                    to = from + 1u;
                }
                else
                {
                    from = quad + (position & 1u);
                    to = from + 2u;
                }

                auto asDouble = [&](U32 raw) {
                    return srcHalf ? static_cast<double>(Ir3::HalfToFloat(Flush16(raw & 0xffffu))) : static_cast<double>(BitsFloat(Flush32(raw)));
                };
                const double difference = asDouble(values[component][to]) - asDouble(values[component][from]);
                value = dstHalf ? DoubleToHalf(difference, Ir3Isa::ROUND_EVEN, true) : Flush32(FloatBits(static_cast<float>(difference)));
            }
            else
            {
                U32 source = lane;

                if (instr.op == Op::QuadShuffleHoriz)
                {
                    source = lane ^ 1u;
                }
                else if (instr.op == Op::QuadShuffleVert)
                {
                    source = lane ^ 2u;
                }
                else if (instr.op == Op::QuadShuffleDiag)
                {
                    source = lane ^ 3u;
                }
                else
                {
                    const U32 selector = srcHalf ? ReadHalfReg(c, instr.src[1].num, lane) : ReadFullReg(c, instr.src[1].num, lane);
                    source = quad + (selector & 3u);
                }

                value = values[component][source];
            }

            if (dstHalf)
            {
                WriteHalfReg(c, dst, lane, value & 0xffffu);
            }
            else
            {
                WriteFullReg(c, dst, lane, value);
            }
        });
    }
}

static bool ReadUbo(Ctx& c, const Instr& instr, U32 index, U32 byteOffset, U32* out, U32 dwords)
{
    if (c.env->callbacks.readUbo == nullptr)
    {
        Fail(c, Status::Unimplemented, "unimplemented: ldc without a UBO callback");
        return false;
    }

    if (!c.env->callbacks.readUbo(c.env->callbacks.opaque, instr.bindless, instr.base, index, byteOffset, out, dwords))
    {
        Fail(c, Status::CallbackFailed, "UBO read callback failed");
        return false;
    }

    return true;
}

static U32 ReadCat6Value(Ctx& c, const Src& src, U32 lane)
{
    if (src.kind == SrcKind::Immed) return src.imm;

    return ReadFullReg(c, src.num, lane);
}

static void ExecuteLdc(Ctx& c, const Instr& instr, U64 mask)
{
    ForLanes(mask, [&](U32 lane) {
        const U32 vec4Offset = ReadCat6Value(c, instr.src[0], lane);
        const U32 index = ReadCat6Value(c, instr.src[1], lane);
        U32 values[4] = { 0u, 0u, 0u, 0u };

        if (!ReadUbo(c, instr, index, vec4Offset * 16u + static_cast<U32>(instr.offset) * 4u, values, instr.typeSize)) return;

        for (U32 component = 0; component < instr.typeSize; ++component) WriteFullReg(c, instr.dst.num + component, lane, values[component]);
    });
}

static void ExecuteLdcK(Ctx& c, const Instr& instr, U64 mask)
{
    if (mask == 0ull) return;

    const U32 lane = static_cast<U32>(__builtin_ctzll(mask));
    const U32 vec4Offset = ReadCat6Value(c, instr.src[0], lane);
    const U32 index = ReadCat6Value(c, instr.src[1], lane);
    const U32 destination = c.group->a1[lane];
    const U32 dwords = instr.size * 4u;

    if (c.env->consts == nullptr || static_cast<U64>(destination) + dwords > c.env->constCount)
    {
        Fail(c, Status::OutOfRange, "ldc.k destination outside the const file");
        return;
    }

    ReadUbo(c, instr, index, vec4Offset * 16u, c.env->consts + destination, dwords);
}

static void ExecuteStc(Ctx& c, const Instr& instr, U64 mask)
{
    if (mask == 0ull) return;

    const U32 lane = static_cast<U32>(__builtin_ctzll(mask));
    const U32 base = (instr.dst.kind == SrcKind::ConstA1) ? c.group->a1[lane] : 0u;
    const U32 destination = base + instr.dst.num;

    if (c.env->consts == nullptr || static_cast<U64>(destination) + instr.size > c.env->constCount)
    {
        Fail(c, Status::OutOfRange, "stc destination outside the const file");
        return;
    }

    for (U32 component = 0; component < instr.size; ++component)
    {
        c.env->consts[destination + component] = ReadFullReg(c, instr.src[0].num + component, lane);
    }
}

static U64 GlobalAddress(Ctx& c, const Src& src, U32 lane)
{
    if (src.kind == SrcKind::Const)
    {
        return static_cast<U64>(ReadConst(c, src.num)) | (static_cast<U64>(ReadConst(c, src.num + 1u)) << 32);
    }

    return static_cast<U64>(ReadFullReg(c, src.num, lane)) | (static_cast<U64>(ReadFullReg(c, src.num + 1u, lane)) << 32);
}

static void ExecuteGlobal(Ctx& c, const Instr& instr, U64 mask)
{
    const bool load = instr.op == Op::Ldg;
    const bool half = Ir3Isa::TypeIsHalf(instr.type);
    const U32 elementBytes = half ? 2u : 4u;

    if ((load && c.env->callbacks.readGlobal == nullptr) || (!load && c.env->callbacks.writeGlobal == nullptr))
    {
        Fail(c, Status::Unimplemented, "unimplemented: global memory access without a memory callback");
        return;
    }

    ForLanes(mask, [&](U32 lane) {
        const U64 address = GlobalAddress(c, instr.src[0], lane) + static_cast<U64>(static_cast<I64>(instr.offset));

        for (U32 component = 0; component < instr.size; ++component)
        {
            const U64 elementAddress = address + static_cast<U64>(component) * elementBytes;
            U32 value = 0u;

            if (load)
            {
                if (!c.env->callbacks.readGlobal(c.env->callbacks.opaque, elementAddress, &value, elementBytes))
                {
                    Fail(c, Status::CallbackFailed, "global read callback failed");
                    return;
                }

                if (half)
                {
                    WriteHalfReg(c, instr.dst.num + component, lane, value & 0xffffu);
                }
                else
                {
                    WriteFullReg(c, instr.dst.num + component, lane, value);
                }

                continue;
            }

            const U32 src = instr.src[2].num + component;
            value = half ? ReadHalfReg(c, src, lane) : ReadFullReg(c, src, lane);

            if (!c.env->callbacks.writeGlobal(c.env->callbacks.opaque, elementAddress, &value, elementBytes))
            {
                Fail(c, Status::CallbackFailed, "global write callback failed");
                return;
            }
        }
    });
}

static void ExecuteImage(Ctx& c, const Instr& instr, U64 mask)
{
    if (c.env->callbacks.image == nullptr)
    {
        Fail(c, Status::Unimplemented, "unimplemented: image access without an image callback");
        return;
    }

    const Op op = instr.op;
    const bool resinfo = op == Op::ResinfoB;
    const bool load = op == Op::LdibB;
    const bool store = op == Op::StibB;
    const bool atomic = !resinfo && !load && !store;
    const bool half = Ir3Isa::TypeIsHalf(instr.type);

    if (atomic && instr.type == ATOMIC_TYPE_U64)
    {
        Fail(c, Status::Unimplemented, "unimplemented: 64-bit image atomic");
        return;
    }

    ForLanes(mask, [&](U32 lane) {
        Ir3::ImageAccess access = {};

        access.op = op;
        access.typed = instr.typed;
        access.bindless = instr.bindless;
        access.base = instr.base;
        access.index = ReadCat6Value(c, resinfo ? instr.src[0] : instr.src[2], lane);
        access.dimensions = instr.dim;
        access.components = instr.typeSize;
        access.type = instr.type;

        if (!resinfo)
        {
            for (U32 axis = 0; axis < instr.dim && axis < 4u; ++axis) access.coords[axis] = ReadFullReg(c, instr.src[1].num + axis, lane);

            if (instr.hasOffset) access.coords[0] += static_cast<U32>(instr.offset);
        }

        if (store)
        {
            for (U32 component = 0; component < instr.typeSize && component < 4u; ++component)
            {
                const U32 source = instr.src[0].num + component;

                access.values[component] = half ? ReadHalfReg(c, source, lane) : ReadFullReg(c, source, lane);
            }
        }

        if (atomic)
        {
            access.values[0] = ReadFullReg(c, instr.src[0].num + 1u, lane);
            access.values[1] = ReadFullReg(c, instr.src[0].num + 2u, lane);
        }

        if (!c.env->callbacks.image(c.env->callbacks.opaque, access))
        {
            Fail(c, Status::CallbackFailed, "image callback failed");
            return;
        }

        if (resinfo)
        {
            for (U32 component = 0; component < 3u; ++component) WriteFullReg(c, instr.dst.num + component, lane, access.values[component]);
        }
        else if (load)
        {
            for (U32 component = 0; component < instr.typeSize && component < 4u; ++component)
            {
                const U32 destination = instr.src[0].num + component;

                if (half) WriteHalfReg(c, destination, lane, access.values[component] & 0xffffu);
                else WriteFullReg(c, destination, lane, access.values[component]);
            }
        }
        else if (atomic)
        {
            WriteFullReg(c, instr.src[0].num, lane, access.values[0]);
        }
    });
}

static U32 LocalAtomicResult(Op op, U32 type, U32 old, U32 value, U32 compare)
{
    const bool signedType = type == Ir3Isa::TYPE_S32 || type == Ir3Isa::TYPE_S16;

    switch (op)
    {
        case Op::AtomicAdd: return old + value;
        case Op::AtomicSub: return old - value;
        case Op::AtomicXchg: return value;
        case Op::AtomicInc: return old + 1u;
        case Op::AtomicDec: return old - 1u;
        case Op::AtomicCmpxchg: return old == compare ? value : old;
        case Op::AtomicMin:
            return signedType ? static_cast<U32>(std::min(static_cast<I32>(old), static_cast<I32>(value))) : std::min(old, value);
        case Op::AtomicMax:
            return signedType ? static_cast<U32>(std::max(static_cast<I32>(old), static_cast<I32>(value))) : std::max(old, value);
        case Op::AtomicAnd: return old & value;
        case Op::AtomicOr: return old | value;
        case Op::AtomicXor: return old ^ value;
        default: return old;
    }
}

static void ExecuteLocalAtomic(Ctx& c, const Instr& instr, U64 mask)
{
    ForLanes(mask, [&](U32 lane) {
        const U32 address = ReadCat6Value(c, instr.src[0], lane);

        if (c.env->localMemory == nullptr || static_cast<U64>(address) + 4u > c.env->localSize)
        {
            Fail(c, Status::OutOfRange, "local atomic out of range");
            return;
        }

        const bool pair = instr.op == Op::AtomicCmpxchg && instr.src[1].kind == SrcKind::Gpr;
        const U32 value = ReadCat6Value(c, instr.src[1], lane);
        const U32 compare = pair ? ReadFullReg(c, instr.src[1].num + 1u, lane) : 0u;
        U32 old = 0u;

        std::memcpy(&old, c.env->localMemory + address, 4u);

        const U32 updated = LocalAtomicResult(instr.op, instr.type, old, value, compare);

        std::memcpy(c.env->localMemory + address, &updated, 4u);
        WriteFullReg(c, instr.dst.num, lane, old);
    });
}

static void ExecuteShuffle(Ctx& c, const Instr& instr, U64 mask)
{
    const bool half = Ir3Isa::TypeIsHalf(instr.type);
    U32 values[Ir3::MAX_LANES];

    for (U32 lane = 0; lane < c.lanes; ++lane)
    {
        values[lane] = half ? ReadHalfReg(c, instr.src[0].num, lane) : ReadFullReg(c, instr.src[0].num, lane);
    }

    ForLanes(mask, [&](U32 lane) {
        const U32 delta = ReadCat6Value(c, instr.src[1], lane);
        I64 source = lane;

        switch (instr.shflMode)
        {
            case SHFL_XOR: source = lane ^ delta; break;
            case SHFL_UP: source = static_cast<I64>(lane) - delta; break;
            case SHFL_DOWN: source = static_cast<I64>(lane) + delta; break;
            case SHFL_ROTATE_UP: source = (static_cast<I64>(lane) - delta % c.lanes + c.lanes) % c.lanes; break;
            case SHFL_ROTATE_DOWN: source = (static_cast<I64>(lane) + delta) % c.lanes; break;
            default:
                Fail(c, Status::InvalidInstruction, "invalid shfl mode");
                return;
        }

        const U32 value = (source >= 0 && source < static_cast<I64>(c.lanes)) ? values[source] : values[lane];

        if (half) WriteHalfReg(c, instr.dst.num, lane, value & 0xffffu);
        else WriteFullReg(c, instr.dst.num, lane, value);
    });
}

static U8* ScratchPointer(Ctx& c, const Instr& instr, U32 lane, I64 address, U32 bytes)
{
    const bool privateMemory = instr.op == Op::Ldp || instr.op == Op::Stp;
    U8* base = privateMemory ? c.env->privateMemory : c.env->localMemory;
    const U32 size = privateMemory ? c.env->privateStride : c.env->localSize;

    if (base == nullptr || address < 0 || static_cast<U64>(address) + bytes > size)
    {
        Fail(c, Status::OutOfRange, privateMemory ? "private memory access out of range" : "local memory access out of range");
        return nullptr;
    }

    if (privateMemory) base += static_cast<U64>(lane) * c.env->privateStride;

    return base + address;
}

static void ExecuteScratch(Ctx& c, const Instr& instr, U64 mask)
{
    const bool load = instr.op == Op::Ldl || instr.op == Op::Ldp || instr.op == Op::Ldlw;
    const bool half = Ir3Isa::TypeIsHalf(instr.type);
    const U32 elementBytes = half ? 2u : 4u;

    ForLanes(mask, [&](U32 lane) {
        const U32 addressRegister = load ? instr.src[0].num : instr.dst.num;
        const I64 address = static_cast<I64>(ReadFullReg(c, addressRegister, lane)) + instr.offset;

        for (U32 component = 0; component < instr.size; ++component)
        {
            U8* pointer = ScratchPointer(c, instr, lane, address + static_cast<I64>(component) * elementBytes, elementBytes);

            if (pointer == nullptr) return;

            if (load)
            {
                U32 value = 0u;
                std::memcpy(&value, pointer, elementBytes);

                if (half)
                {
                    WriteHalfReg(c, instr.dst.num + component, lane, value);
                }
                else
                {
                    WriteFullReg(c, instr.dst.num + component, lane, value);
                }

                continue;
            }

            const U32 src = instr.src[0].num + component;
            const U32 value = half ? ReadHalfReg(c, src, lane) : ReadFullReg(c, src, lane);
            std::memcpy(pointer, &value, elementBytes);
        }
    });
}

static void ExecuteAlias(Ctx& c, const Instr& instr, U64 mask)
{
    Group& group = *c.group;

    if (mask == 0ull) return;

    if (instr.aliasScope == 1u)
    {
        if (instr.src[0].kind == SrcKind::Gpr)
        {
            Fail(c, Status::Unimplemented, "unimplemented: alias.rt from a GPR");
            return;
        }

        const U32 slot = instr.dst.num;
        U32 value = (instr.src[0].kind == SrcKind::Const) ? ReadConst(c, instr.src[0].num) : instr.src[0].imm;

        if (instr.aliasTypeSize == 0u) value &= 0xffffu;
        if (slot >= Ir3::RT_ALIAS_SLOTS) return;

        group.rtAliasValid[slot] = true;
        group.rtAliasValue[slot] = value;
        return;
    }

    if (group.aliasCount >= Ir3::MAX_ALIASES)
    {
        Fail(c, Status::OutOfRange, "alias.tex table overflow");
        return;
    }

    Ir3::AliasEntry& entry = group.aliases[group.aliasCount++];
    entry.component = instr.dst.num;
    entry.half = instr.aliasTypeSize == 0u;
    std::memset(entry.value, 0, sizeof(entry.value));

    ForLanes(mask, [&](U32 lane) {
        const Src& src = instr.src[0];
        U32 value;

        if (src.kind == SrcKind::Gpr)
        {
            value = entry.half ? ReadHalfReg(c, src.num, lane) : ReadFullReg(c, src.num, lane);
        }
        else if (src.kind == SrcKind::Const)
        {
            value = ReadConst(c, src.num);
            if (entry.half) value &= 0xffffu;
        }
        else
        {
            value = entry.half ? (src.imm & 0xffffu) : src.imm;
        }

        entry.value[lane] = value;
    });
}

static const char* NameReason(Op op)
{
    switch (op)
    {
        case Op::Brax: return "unimplemented: brax";
        case Op::Bkt: return "unimplemented: bkt";
        case Op::Call: return "unimplemented: call";
        case Op::Ret: return "unimplemented: ret";
        case Op::Emit: return "unimplemented: emit";
        case Op::Cut: return "unimplemented: cut";
        case Op::Chmask: return "unimplemented: chmask";
        case Op::Chsh: return "unimplemented: chsh";
        case Op::FlowRev: return "unimplemented: flow_rev";
        case Op::MulFMul2: return "unimplemented: mul.f.mul2";
        case Op::AddFMul2: return "unimplemented: add.f.mul2";
        case Op::MulFDiv2: return "unimplemented: mul.f.div2";
        case Op::AddFDiv2: return "unimplemented: add.f.div2";
        case Op::MgenB: return "unimplemented: mgen.b";
        case Op::Setrm: return "unimplemented: setrm";
        case Op::Shb: return "unimplemented: shb";
        case Op::Msad: return "unimplemented: msad";
        case Op::MadU16: return "unimplemented: mad.u16";
        case Op::MadS16: return "unimplemented: mad.s16";
        case Op::MadF16Mul2: return "unimplemented: mad.f16.mul2";
        case Op::MadF32Mul2: return "unimplemented: mad.f32.mul2";
        case Op::MadF16Div2: return "unimplemented: mad.f16.div2";
        case Op::MadF32Div2: return "unimplemented: mad.f32.div2";
        case Op::Wmm: return "unimplemented: wmm";
        case Op::WmmAccu: return "unimplemented: wmm.accu";
        case Op::LdgA: return "unimplemented: ldg.a";
        case Op::StgA: return "unimplemented: stg.a";
        case Op::LdgK: return "unimplemented: ldg.k";
        case Op::Ldlv: return "unimplemented: ldlv";
        case Op::Stsc: return "unimplemented: stsc";
        case Op::Resinfo: return "unimplemented: resinfo";
        case Op::RayIntersection: return "unimplemented: ray_intersection";
        case Op::Getspid: return "unimplemented: getspid";
        case Op::Getwid: return "unimplemented: getwid";
        case Op::Resbase: return "unimplemented: resbase";
        default: break;
    }

    if (op >= Op::AtomicGAdd && op <= Op::AtomicGXor) return "unimplemented: atomic.g";

    return nullptr;
}

static bool RegisterSlot(const Operand& operand, bool merged, U32 offset, U32& slot)
{
    if (operand.kind == OK_FULL)
    {
        slot = (operand.index + offset) * 2u;
        return true;
    }

    if (operand.kind != OK_HALF) return false;

    const U32 half = operand.index + offset;

    slot = merged ? HalfToFullComponent(half) * 2u : half * 2u + 1u;

    return true;
}

static bool RepeatReadsOwnResult(const Inst& inst, bool merged)
{
    for (U32 later = 1; later <= inst.repeat; ++later)
    {
        for (const Operand& source : inst.src)
        {
            U32 read = 0;

            if (!RegisterSlot(source, merged, (source.flags & OF_INC) ? later : 0u, read)) continue;

            for (U32 earlier = 0; earlier < later; ++earlier)
            {
                U32 written = 0;

                if (RegisterSlot(inst.dst, merged, earlier, written) && written == read) return true;
            }
        }
    }

    return false;
}

struct Compiler
{
    Inst inst;
    const char* reason;
};

static void Reject(Compiler& compiler, const char* reason)
{
    if (compiler.reason == nullptr) compiler.reason = reason;
}

static Operand MakeOperand(U8 kind, U32 index)
{
    Operand operand;
    operand.kind = kind;
    operand.flags = 0u;
    operand.index = static_cast<U16>(index);
    operand.value = 0u;

    return operand;
}

static Operand CompileGpr(Compiler& compiler, const Src& src, bool half)
{
    const U32 gpr = src.num >> 2;

    if (gpr == Ir3Isa::REG_A0 || gpr == Ir3Isa::REG_P0) Reject(compiler, "unimplemented: a0/p0 used as a general source");

    Operand operand = MakeOperand(half ? OK_HALF : OK_FULL, src.num);
    if (src.repeat) operand.flags |= OF_INC;

    return operand;
}

static Operand CompileSource(Compiler& compiler, const Src& src, bool full, SourceClass cls)
{
    Operand operand = MakeOperand(OK_NONE, 0u);
    const bool floatClass = cls == CLS_FLOAT;

    switch (src.kind)
    {
        case SrcKind::Gpr:
            operand = CompileGpr(compiler, src, !full);
            break;
        case SrcKind::Const:
            operand = MakeOperand(full ? OK_CONST : (floatClass ? OK_CONST_HALF_F : OK_CONST_HALF_I), src.num);
            break;
        case SrcKind::RelGpr:
            operand = MakeOperand(full ? OK_REL_FULL : OK_REL_HALF, 0u);
            operand.value = static_cast<U32>(src.offset);
            break;
        case SrcKind::RelConst:
            operand = MakeOperand(full ? OK_REL_CONST : (floatClass ? OK_REL_CONST_HALF_F : OK_REL_CONST_HALF_I), 0u);
            operand.value = static_cast<U32>(src.offset);
            break;
        case SrcKind::Immed:
            if (floatClass) Reject(compiler, "unimplemented: integer immediate on a float instruction");
            operand = MakeOperand(OK_IMM, 0u);
            operand.value = static_cast<U32>(src.offset) & WidthMask(full || cls == CLS_INDEX);
            break;
        case SrcKind::Flut:
            if (!floatClass) Reject(compiler, "unimplemented: float lookup immediate on an integer instruction");
            if (src.num >= 12u) Reject(compiler, "invalid float lookup immediate");
            if (src.half == full) Reject(compiler, "unimplemented: float lookup immediate precision does not match the instruction");
            operand = MakeOperand(OK_IMM, 0u);
            operand.value = (src.num < 12u) ? (full ? FLUT_F32[src.num] : FLUT_F16[src.num]) : 0u;
            break;
        default:
            Reject(compiler, "invalid source operand encoding");
            return operand;
    }

    if (src.repeat && src.kind != SrcKind::Gpr) operand.flags |= OF_INC;
    if (src.neg) operand.flags |= OF_NEG;
    if (src.abs) operand.flags |= OF_ABS;

    if (cls == CLS_INT && (src.neg || src.abs)) Reject(compiler, "unimplemented: (neg)/(abs) on an integer arithmetic source");
    if (cls == CLS_BIT && src.abs) Reject(compiler, "unimplemented: (abs) on a bitwise source");
    if (cls == CLS_INDEX && (src.neg || src.abs)) Reject(compiler, "unimplemented: (neg)/(abs) on an index source");

    return operand;
}

static Operand CompileAluDst(Compiler& compiler, const Src& dst, bool half)
{
    const U32 gpr = dst.num >> 2;

    if (gpr == Ir3Isa::REG_P0 || gpr == Ir3Isa::REG_A0) return MakeOperand(OK_P0, dst.num & 3u);

    return MakeOperand(half ? OK_HALF : OK_FULL, dst.num);
}

static SourceClass Cat2Class(Op op)
{
    switch (op)
    {
        case Op::AddF:
        case Op::MinF:
        case Op::MaxF:
        case Op::MulF:
        case Op::SignF:
        case Op::CmpsF:
        case Op::CmpvF:
        case Op::AbsnegF:
        case Op::FloorF:
        case Op::CeilF:
        case Op::RndneF:
        case Op::RndazF:
        case Op::TruncF:
            return CLS_FLOAT;
        case Op::AbsnegS:
            return CLS_ABSNEG_S;
        case Op::AndB:
        case Op::OrB:
        case Op::NotB:
        case Op::XorB:
        case Op::GetbitB:
        case Op::BfrevB:
        case Op::ClzB:
        case Op::ShlB:
        case Op::ShrB:
        case Op::AshrB:
        case Op::CbitsB:
            return CLS_BIT;
        default:
            return CLS_INT;
    }
}

static bool Cat2Signed(Op op)
{
    return op == Op::AddS || op == Op::SubS || op == Op::MinS || op == Op::MaxS || op == Op::AbsnegS || op == Op::ClzS ||
           op == Op::AshrB || op == Op::CmpsS || op == Op::CmpvS;
}

static void CompileCat2(Compiler& compiler, const Instr& instr)
{
    Inst& inst = compiler.inst;
    const Op op = instr.op;
    const bool full = instr.full;

    inst.flags = static_cast<U8>((full ? IF_FULL : 0u) | (instr.sat ? IF_SAT : 0u) | (instr.ei ? IF_EI : 0u) | (Cat2Signed(op) ? IF_SIGNED : 0u));
    inst.cond = instr.cond;
    inst.dst = CompileAluDst(compiler, instr.dst, instr.dstHalf);

    if (op == Op::BaryF || op == Op::FlatB)
    {
        inst.src[0] = CompileSource(compiler, instr.src[0], true, CLS_INDEX);

        if (op == Op::BaryF)
        {
            if (instr.src[1].kind != SrcKind::Gpr) Reject(compiler, "unimplemented: bary.f barycentrics not in a full register");
            inst.src[1] = CompileGpr(compiler, instr.src[1], false);
            if (instr.src[1].repeat) Reject(compiler, "unimplemented: (r) on bary.f barycentrics");
        }

        if (instr.sat) Reject(compiler, "unimplemented: (sat) on bary.f/flat.b");
        if (!full) Reject(compiler, "unimplemented: bary.f/flat.b with half sources");
        const bool modified = instr.src[0].neg || instr.src[0].abs || instr.src[1].neg || instr.src[1].abs;

        if (modified) Reject(compiler, "unimplemented: modifiers on bary.f/flat.b");

        return;
    }

    const SourceClass cls = Cat2Class(op);

    inst.src[0] = CompileSource(compiler, instr.src[0], full, cls);

    if (instr.form != Form::Cat2One) inst.src[1] = CompileSource(compiler, instr.src[1], full, cls);

    if (instr.ei && op != Op::AddU && op != Op::AddS) Reject(compiler, "unimplemented: (ei) on this cat2 instruction");
    if (instr.cond > Ir3Isa::COND_NE && instr.form == Form::Cat2Cond) Reject(compiler, "invalid comparison condition");

    const bool bitwise = op == Op::AndB || op == Op::OrB || op == Op::XorB || op == Op::NotB;
    const bool compare = op == Op::CmpsF || op == Op::CmpsU || op == Op::CmpsS || op == Op::CmpvF || op == Op::CmpvU || op == Op::CmpvS;
    const bool satAllowed = cls == CLS_FLOAT || op == Op::AddU || op == Op::AddS || op == Op::SubU || op == Op::SubS || bitwise || compare;

    if (instr.sat && !satAllowed) Reject(compiler, "unimplemented: (sat) on this cat2 instruction");
    if (instr.sat && instr.ei) Reject(compiler, "unimplemented: (sat) combined with (ei)");

    if (compare) inst.flags = static_cast<U8>(inst.flags & ~IF_SAT);

    const bool predicateDst = inst.dst.kind == OK_P0;

    if (predicateDst && cls == CLS_FLOAT && !compare) Reject(compiler, "unimplemented: float result written to a predicate");

    if (op == Op::MulU24 || op == Op::MulS24 || op == Op::MullU)
    {
        if (!full) Reject(compiler, "unimplemented: 24-bit/16x16 multiply with half sources");
        if (inst.dst.kind != OK_FULL) Reject(compiler, "unimplemented: 24-bit/16x16 multiply with a non-full destination");
    }
}

static SourceClass Cat3Class(Op op, U32 slot)
{
    if (op == Op::MadF32 || op == Op::MadF16) return CLS_FLOAT;
    if (op == Op::SadS16 || op == Op::SadS32) return slot == 1u ? CLS_ABSNEG_S : CLS_INT;
    if ((op == Op::SelS16 || op == Op::SelS32) && slot == 1u) return CLS_ABSNEG_S;
    if ((op == Op::SelF16 || op == Op::SelF32) && slot == 1u) return CLS_FLOAT;

    return CLS_INT;
}

static void CompileCat3(Compiler& compiler, const Instr& instr)
{
    Inst& inst = compiler.inst;
    const Op op = instr.op;
    const bool full = instr.full;

    inst.flags = static_cast<U8>((full ? IF_FULL : 0u) | (instr.sat ? IF_SAT : 0u));
    inst.dst = CompileAluDst(compiler, instr.dst, instr.dstHalf);

    if (inst.dst.kind == OK_P0) Reject(compiler, "unimplemented: cat3 with a predicate destination");

    for (U32 slot = 0; slot < 3u; ++slot)
    {
        const SourceClass cls = Cat3Class(op, slot);
        Src src = instr.src[slot];
        const bool neg = src.neg;
        src.neg = false;
        inst.src[slot] = CompileSource(compiler, src, full, cls == CLS_ABSNEG_S ? CLS_INT : cls);

        if (neg)
        {
            const bool select = op == Op::SelB16 || op == Op::SelB32 || op == Op::SelS16 || op == Op::SelS32 || op == Op::SelF16 || op == Op::SelF32;
            const bool selNeg = select && slot != 1u;
            const bool sadNeg = cls == CLS_ABSNEG_S;

            if (cls == CLS_INT && !selNeg && !sadNeg) Reject(compiler, "unimplemented: (neg) on this cat3 source");
            inst.src[slot].flags |= OF_NEG;
        }
    }

    if (instr.sat && op != Op::MadF32 && op != Op::MadF16 && op != Op::Dp2acc && op != Op::Dp4acc)
    {
        Reject(compiler, "unimplemented: (sat) on this cat3 instruction");
    }

    if (op == Op::MadU24 || op == Op::MadS24 || op == Op::MadshM16 || op == Op::MadshU16)
    {
        if (inst.dst.kind != OK_FULL) Reject(compiler, "unimplemented: 24-bit/16-bit multiply-add with a non-full destination");
    }

    if (op == Op::Dp2acc || op == Op::Dp4acc)
    {
        inst.cond = instr.pack;
        if (instr.signedness) inst.flags |= IF_SIGNED;
        if (inst.dst.kind != OK_FULL) Reject(compiler, "unimplemented: dot product with a non-full destination");
    }
}

static void CompileCat4(Compiler& compiler, const Instr& instr)
{
    Inst& inst = compiler.inst;
    const bool halfOnly = instr.op == Op::Hrsq || instr.op == Op::Hlog2 || instr.op == Op::Hexp2;

    inst.flags = static_cast<U8>(instr.full ? IF_FULL : 0u);
    inst.dst = CompileAluDst(compiler, instr.dst, instr.dstHalf);
    inst.src[0] = CompileSource(compiler, instr.src[0], instr.full, CLS_FLOAT);

    if (inst.dst.kind == OK_P0) Reject(compiler, "unimplemented: cat4 with a predicate destination");
    if (instr.sat) Reject(compiler, "unimplemented: (sat) on cat4");
    if (instr.src[0].kind != SrcKind::Gpr && instr.src[0].kind != SrcKind::RelGpr)
    {
        Reject(compiler, "unimplemented: cat4 with a const or immediate source");
    }
    if (halfOnly && instr.full) Reject(compiler, "unimplemented: half-precision SFU instruction with full sources");
}

static bool Cat1TypeSupported(U32 type)
{
    return type != Ir3Isa::TYPE_U8_32;
}

static const char* ConversionReason(U32 srcType, U32 dstType)
{
    if (!Cat1TypeSupported(srcType) || !Cat1TypeSupported(dstType)) return "unimplemented: cov with type 7 (u8_32/s8)";
    if (srcType == dstType) return nullptr;
    if (srcType == Ir3Isa::TYPE_U8 && TypeWidth(dstType) == 32u) return "unimplemented: cov from u8 to a 32-bit type";
    if (srcType == Ir3Isa::TYPE_U8 && TypeIsFloat(dstType)) return "unimplemented: cov from u8 to float";
    if (TypeIsFloat(srcType) && dstType == Ir3Isa::TYPE_U8) return "unimplemented: cov from float to u8";

    return nullptr;
}

static void CompileCat1(Compiler& compiler, const Instr& instr)
{
    Inst& inst = compiler.inst;
    const bool srcHalf = Ir3Isa::TypeIsHalf(instr.srcType);
    const bool dstHalf = Ir3Isa::TypeIsHalf(instr.dstType);

    inst.srcType = instr.srcType;
    inst.dstType = instr.dstType;
    inst.round = instr.round;
    inst.flags = static_cast<U8>(instr.sat ? IF_SAT : 0u);

    const char* reason = ConversionReason(instr.srcType, instr.dstType);
    if (reason != nullptr) Reject(compiler, reason);

    if (instr.form == Form::Cat1Swz || instr.form == Form::Cat1Gat || instr.form == Form::Cat1Sct)
    {
        for (U32 index = 0; index < 4u; ++index)
        {
            const U32 srcGpr = instr.src[index].num >> 2;
            const U32 dstGpr = instr.dsts[index].num >> 2;

            if (srcGpr == Ir3Isa::REG_A0 || srcGpr == Ir3Isa::REG_P0 || dstGpr == Ir3Isa::REG_A0 || dstGpr == Ir3Isa::REG_P0)
            {
                Reject(compiler, "unimplemented: a0/p0 in a parallel move");
            }
        }

        return;
    }

    if (instr.form == Form::Cat1Movmsk)
    {
        if (instr.dst.kind != SrcKind::Gpr) Reject(compiler, "unimplemented: movmsk with a relative destination");
        inst.dst = MakeOperand(OK_FULL, instr.dst.num);
        return;
    }

    if (instr.form != Form::Cat1Mov)
    {
        Reject(compiler, "unimplemented: movs");
        return;
    }

    if (instr.isMova || instr.isMova1)
    {
        inst.dst = MakeOperand(instr.isMova ? OK_A0 : OK_A1, 0u);
        inst.dstType = instr.srcType;
        if (instr.repeat != 0u) Reject(compiler, "unimplemented: (rpt) on mova");
    }
    else if (instr.dst.kind == SrcKind::RelGpr)
    {
        inst.dst = MakeOperand(dstHalf ? OK_REL_HALF : OK_REL_FULL, 0u);
        inst.dst.value = static_cast<U32>(instr.dst.offset);
    }
    else
    {
        const U32 gpr = instr.dst.num >> 2;

        if (gpr == Ir3Isa::REG_A0 || gpr == Ir3Isa::REG_P0) Reject(compiler, "unimplemented: cat1 write to a0/p0 outside mova/mova1");

        inst.dst = MakeOperand(dstHalf ? OK_HALF : OK_FULL, instr.dst.num);
    }

    const Src& src = instr.src[0];

    switch (src.kind)
    {
        case SrcKind::Immed:
            inst.src[0] = MakeOperand(OK_IMM, 0u);
            inst.src[0].value = srcHalf ? (src.imm & 0xffffu) : src.imm;
            break;
        case SrcKind::Const:
            inst.src[0] = MakeOperand(srcHalf ? (TypeIsFloat(instr.srcType) ? OK_CONST_HALF_F : OK_CONST_HALF_I) : OK_CONST, src.num);
            if (src.repeat) inst.src[0].flags |= OF_INC;
            break;
        case SrcKind::Gpr:
            inst.src[0] = CompileGpr(compiler, src, srcHalf);
            break;
        case SrcKind::RelGpr:
        case SrcKind::RelConst:
            if (src.kind == SrcKind::RelGpr)
            {
                inst.src[0] = MakeOperand(srcHalf ? OK_REL_HALF : OK_REL_FULL, 0u);
            }
            else
            {
                const OperandKind halfKind = TypeIsFloat(instr.srcType) ? OK_REL_CONST_HALF_F : OK_REL_CONST_HALF_I;
                inst.src[0] = MakeOperand(srcHalf ? halfKind : OK_REL_CONST, 0u);
            }

            inst.src[0].value = static_cast<U32>(src.offset);
            if (src.repeat) inst.src[0].flags |= OF_INC;
            break;
        default:
            Reject(compiler, "invalid cat1 source");
            break;
    }
}

static bool IsSampleOp(Op op)
{
    switch (op)
    {
        case Op::Isam:
        case Op::Isaml:
        case Op::Isamm:
        case Op::Sam:
        case Op::Samb:
        case Op::Saml:
        case Op::Samgq:
        case Op::Getlod:
        case Op::Conv:
        case Op::Convm:
        case Op::Getsize:
        case Op::Getbuf:
        case Op::Getpos:
        case Op::Getinfo:
        case Op::Gather4r:
        case Op::Gather4g:
        case Op::Gather4b:
        case Op::Gather4a:
        case Op::Samgp0:
        case Op::Samgp1:
        case Op::Samgp2:
        case Op::Samgp3:
        case Op::Rgetpos:
        case Op::Rgetinfo:
        case Op::ImgBindless:
        case Op::ImgBindlessHof:
        case Op::ImgBindlessPcmn:
            return true;
        default:
            return false;
    }
}

static void CompileInstruction(Compiler& compiler, const Instr& instr, U32 pc, U32 count)
{
    Inst& inst = compiler.inst;
    const Op op = instr.op;

    std::memset(&inst, 0, sizeof(inst));
    inst.exec = static_cast<U16>(op);
    inst.repeat = instr.repeat;
    inst.target = NO_TARGET;

    if (!instr.valid)
    {
        inst.exec = static_cast<U16>(Op::Invalid);
        inst.reason = "invalid instruction encoding";
        return;
    }

    const char* named = NameReason(op);

    if (named != nullptr)
    {
        Reject(compiler, named);
        return;
    }

    switch (instr.cat)
    {
        case 0:
            if (instr.form == Form::Cat0Immed || instr.form == Form::Cat0Getlast || instr.form == Form::Cat0Branch1 ||
                instr.form == Form::Cat0Branch2 || instr.form == Form::Cat0Brac)
            {
                const I64 target = static_cast<I64>(pc) + instr.immed;

                if (target < 0 || target >= static_cast<I64>(count)) Reject(compiler, "branch target outside the shader");

                inst.target = static_cast<U32>(target);
            }

            inst.cond = static_cast<U8>(instr.comp1 | (instr.comp2 << 2));
            inst.flags = static_cast<U8>((instr.inv1 ? IF_INV1 : 0u) | (instr.inv2 ? IF_INV2 : 0u));
            if (op == Op::Kill) inst.repeat = 0u;
            if (instr.repeat != 0u && op != Op::Nop) Reject(compiler, "unimplemented: (rpt) on a flow-control instruction");
            break;
        case 1:
            CompileCat1(compiler, instr);
            break;
        case 2:
            CompileCat2(compiler, instr);
            break;
        case 3:
            CompileCat3(compiler, instr);
            break;
        case 4:
            CompileCat4(compiler, instr);
            break;
        case 5:
            if (op == Op::Dsx || op == Op::Dsy || op == Op::Dsxpp1 || op == Op::Dsypp1 || op == Op::QuadShuffleBrcst ||
                op == Op::QuadShuffleHoriz || op == Op::QuadShuffleVert || op == Op::QuadShuffleDiag)
            {
                if (instr.src[0].kind != SrcKind::Gpr) Reject(compiler, "invalid quad instruction source");
                if (instr.type != Ir3Isa::TYPE_F32 && instr.type != Ir3Isa::TYPE_F16 &&
                    (op == Op::Dsx || op == Op::Dsy || op == Op::Dsxpp1 || op == Op::Dsypp1))
                {
                    Reject(compiler, "unimplemented: derivative of a non-float type");
                }
                if (instr.s2enBindless || instr.is3d || instr.isArray || instr.projFlag || instr.svFlag || instr.clp)
                {
                    Reject(compiler, "unimplemented: flags on a quad instruction");
                }
            }
            else if (op == Op::BrcstActive)
            {
                if (instr.src[0].kind != SrcKind::Gpr) Reject(compiler, "invalid brcst.active source");
            }
            else if (!IsSampleOp(op) && op != Op::Tcinv)
            {
                Reject(compiler, "unimplemented: cat5 instruction");
            }
            break;
        case 6:
            if (op == Op::Ldc && instr.typeSize > 4u) Reject(compiler, "invalid ldc size");
            if ((op == Op::Ldg || op == Op::Stg) && (instr.type == Ir3Isa::TYPE_U8 || instr.type == Ir3Isa::TYPE_U8_32))
            {
                Reject(compiler, "unimplemented: 8-bit global access");
            }
            if ((op == Op::Ldl || op == Op::Stl || op == Op::Ldlw || op == Op::Stlw || op == Op::Ldp || op == Op::Stp) &&
                (instr.type == Ir3Isa::TYPE_U8 || instr.type == Ir3Isa::TYPE_U8_32))
            {
                Reject(compiler, "unimplemented: 8-bit local/private access");
            }
            if (op == Op::Stc && Ir3Isa::TypeIsHalf(instr.type)) Reject(compiler, "unimplemented: 16-bit stc");
            break;
        default:
            if (op == Op::Alias && instr.aliasScope >= 2u) Reject(compiler, "unimplemented: alias.mem");
            break;
    }
}

static U32 SourceComponents(const Src& source, bool mergedRegs)
{
    if (source.kind == SrcKind::RelGpr) return Ir3::FULL_COMPONENTS;
    if (source.kind != SrcKind::Gpr) return 0u;

    const U32 gpr = source.num >> 2;

    if (gpr == Ir3Isa::REG_P0 || gpr == Ir3Isa::REG_A0) return 0u;
    if (source.half) return mergedRegs ? source.num / 2u + 1u : 0u;

    return source.num + 1u;
}

static U32 ConstLimit(const std::vector<Instr>& decoded)
{
    U32 limit = 0u;

    for (const Instr& instr : decoded)
    {
        if (instr.op == Op::Stc || instr.op == Op::LdcK) return Ir3::CONST_LIMIT_ALL;

        for (const Src& src : instr.src)
        {
            if (src.kind == SrcKind::RelConst || src.kind == SrcKind::ConstA1) return Ir3::CONST_LIMIT_ALL;
            if (src.kind != SrcKind::Const) continue;

            limit = std::max(limit, static_cast<U32>(src.num) + Ir3::CONST_VECTOR_SLACK * (static_cast<U32>(instr.repeat) + 1u));
        }
    }

    return limit;
}

static U32 UsedComponents(const std::vector<Instr>& decoded, bool mergedRegs)
{
    U32 used = 0u;

    for (const Instr& instr : decoded)
    {
        U32 instrUsed = SourceComponents(instr.dst, mergedRegs);

        for (const Src& destination : instr.dsts) instrUsed = std::max(instrUsed, SourceComponents(destination, mergedRegs));
        for (const Src& source : instr.src) instrUsed = std::max(instrUsed, SourceComponents(source, mergedRegs));

        used = std::max(used, instrUsed + instr.repeat);
    }

    return std::min(used + Ir3::COMPONENT_SLACK, Ir3::FULL_COMPONENTS);
}

bool Ir3::Load(const U32* dwords, U32 dwordCount, U32 gen, bool mergedRegs, Program& out)
{
    out.gen = gen;
    out.mergedRegs = mergedRegs;
    out.decoded.clear();
    out.code.clear();
    out.firstUnsupported = 0xffffffffu;
    out.firstUnsupportedReason = nullptr;

    if (dwords == nullptr || (dwordCount & 1u) != 0u) return false;
    if (gen != Ir3Isa::GEN_A6XX && gen != Ir3Isa::GEN_A7XX) return false;

    const U32 count = dwordCount / 2u;
    out.decoded.resize(count);
    out.code.resize(count);

    for (U32 pc = 0; pc < count; ++pc)
    {
        const U64 raw = static_cast<U64>(dwords[pc * 2u]) | (static_cast<U64>(dwords[pc * 2u + 1u]) << 32);
        Ir3Isa::Decode(raw, gen, out.decoded[pc]);

        Compiler compiler;
        compiler.reason = nullptr;
        CompileInstruction(compiler, out.decoded[pc], pc, count);

        if (compiler.reason != nullptr)
        {
            compiler.inst.exec = static_cast<U16>(Op::Invalid);
            compiler.inst.reason = compiler.reason;
        }

        if (RepeatReadsOwnResult(compiler.inst, mergedRegs)) compiler.inst.flags = static_cast<U8>(compiler.inst.flags | IF_LATCH);

        out.code[pc] = compiler.inst;

        if (out.code[pc].exec == static_cast<U16>(Op::Invalid) && out.firstUnsupported == 0xffffffffu)
        {
            out.firstUnsupported = pc;
            out.firstUnsupportedReason = out.code[pc].reason;
        }
    }

    out.fullComponents = UsedComponents(out.decoded, mergedRegs);
    out.writesConsts = std::any_of(out.decoded.begin(), out.decoded.end(), [](const Instr& instr) { return instr.op == Op::Stc || instr.op == Op::LdcK; });
    out.constLimit = ConstLimit(out.decoded);

    return true;
}

void Ir3::InitGroup(Group& group, U32 laneCount, bool mergedRegs, U32 fullComponents)
{
    if (laneCount == 0u) laneCount = 1u;
    if (laneCount > MAX_LANES) laneCount = MAX_LANES;
    if (fullComponents > FULL_COMPONENTS) fullComponents = FULL_COMPONENTS;

    group.laneCount = laneCount;
    group.mergedRegs = mergedRegs;

    const std::size_t size = static_cast<std::size_t>(FULL_COMPONENTS) * laneCount;

    if (group.regs.size() != size) group.regs.resize(size);

    std::fill(group.regs.begin(), group.regs.end(), 0u);

    const std::size_t halfSize = mergedRegs ? 0u : static_cast<std::size_t>(HALF_COMPONENTS) * laneCount;

    if (group.halfRegs.size() != halfSize) group.halfRegs.resize(halfSize);

    std::fill(group.halfRegs.begin(), group.halfRegs.end(), static_cast<U16>(0u));
    std::memset(group.a0, 0, sizeof(group.a0));
    std::memset(group.a1, 0, sizeof(group.a1));
    std::memset(group.p0, 0, sizeof(group.p0));
    std::memset(group.pc, 0, sizeof(group.pc));
    std::memset(group.predMask, 0, sizeof(group.predMask));
    group.predMode = 0u;
    group.aliasCount = 0u;
    std::memset(group.rtAliasValid, 0, sizeof(group.rtAliasValid));
    std::memset(group.rtAliasValue, 0, sizeof(group.rtAliasValue));

    for (U32 lane = 0; lane < MAX_LANES; ++lane) group.state[lane] = (lane < laneCount) ? LaneState::Running : LaneState::Idle;
}

void Ir3::SetFull(Group& group, U32 lane, U32 component, U32 value)
{
    if (lane >= group.laneCount || component >= FULL_COMPONENTS) return;

    group.regs[component * group.laneCount + lane] = value;
}

U32 Ir3::GetFull(const Group& group, U32 lane, U32 component)
{
    if (lane >= group.laneCount || component >= FULL_COMPONENTS) return 0u;

    return group.regs[component * group.laneCount + lane];
}

void Ir3::SetHalf(Group& group, U32 lane, U32 halfComponent, U16 value)
{
    if (lane >= group.laneCount || halfComponent >= HALF_LIMIT) return;

    if (!group.mergedRegs)
    {
        group.halfRegs[halfComponent * group.laneCount + lane] = value;
        return;
    }

    U32& slot = group.regs[HalfToFullComponent(halfComponent) * group.laneCount + lane];
    slot = (halfComponent & 1u) ? ((slot & 0xffffu) | (static_cast<U32>(value) << 16)) : ((slot & 0xffff0000u) | value);
}

U16 Ir3::GetHalf(const Group& group, U32 lane, U32 halfComponent)
{
    if (lane >= group.laneCount || halfComponent >= HALF_LIMIT) return 0u;
    if (!group.mergedRegs) return group.halfRegs[halfComponent * group.laneCount + lane];

    const U32 value = group.regs[HalfToFullComponent(halfComponent) * group.laneCount + lane];

    return static_cast<U16>((halfComponent & 1u) ? (value >> 16) : value);
}

bool Ir3::GetPredicate(const Group& group, U32 lane, U32 component)
{
    if (lane >= group.laneCount) return false;

    return group.p0[component & 3u][lane] != 0u;
}

const char* Ir3::StatusName(Status status)
{
    switch (status)
    {
        case Status::Ok: return "ok";
        case Status::Unimplemented: return "unimplemented";
        case Status::InvalidInstruction: return "invalid instruction";
        case Status::StepLimit: return "step limit";
        case Status::CallbackFailed: return "callback failed";
        case Status::OutOfRange: return "out of range";
        case Status::BadArgument: return "bad argument";
    }

    return "unknown";
}

static U64 PredicationEnable(const Group& group, U64 mask)
{
    if (group.predMode == 0u) return mask;

    U64 enabled = 0ull;

    ForLanes(mask, [&](U32 lane) {
        const bool bit = group.predMask[lane] != 0u;

        if (bit == (group.predMode == 1u)) enabled |= 1ull << lane;
    });

    return enabled;
}

static bool IsCat5Quad(Op op)
{
    return op == Op::Dsx || op == Op::Dsy || op == Op::Dsxpp1 || op == Op::Dsypp1 || op == Op::QuadShuffleBrcst || op == Op::QuadShuffleHoriz ||
           op == Op::QuadShuffleVert || op == Op::QuadShuffleDiag;
}

Ir3::Result Ir3::Run(const Program& program, Group& group, Environment& environment)
{
    Result result;
    result.status = Status::Ok;
    result.pc = 0u;
    result.op = Op::Invalid;
    result.reason = nullptr;
    result.steps = 0u;
    result.laneInstructions = 0u;
    result.killedMask = 0u;
    result.barrier = false;

    if (group.mergedRegs != program.mergedRegs || group.regs.size() != static_cast<std::size_t>(FULL_COMPONENTS) * group.laneCount)
    {
        result.status = Status::BadArgument;
        result.reason = "group was not initialised for this program";
        return result;
    }

    Ctx c;
    c.program = &program;
    c.group = &group;
    c.env = &environment;
    c.lanes = group.laneCount;
    c.regs = group.regs.data();
    c.halfRegs = group.halfRegs.empty() ? nullptr : group.halfRegs.data();
    c.sourceRegs = c.regs;
    c.sourceHalfRegs = c.halfRegs;
    c.merged = group.mergedRegs;
    c.status = Status::Ok;
    c.reason = nullptr;
    c.firstLane = 0u;
    c.killed = 0u;

    const U32 count = static_cast<U32>(program.code.size());
    std::vector<U32> latchedRegs;
    std::vector<U16> latchedHalfRegs;
    const U64 stepLimit = environment.stepLimit != 0u ? environment.stepLimit : DEFAULT_STEP_LIMIT;
    U64 running = 0ull;

    for (U32 lane = 0; lane < group.laneCount; ++lane)
    {
        if (group.state[lane] == LaneState::Running) running |= 1ull << lane;
    }

    const U32 startPc = (running != 0ull) ? group.pc[static_cast<U32>(__builtin_ctzll(running))] : 0u;
    bool divergent = false;
    U32 commonPc = startPc;

    ForLanes(running, [&](U32 lane) {
        if (group.pc[lane] != startPc) divergent = true;
    });

    U64 parked = 0ull;

    while (running != 0ull || parked != 0ull)
    {
        if (running == 0ull)
        {
            running = parked;
            parked = 0ull;
            divergent = true;
        }

        U32 pc = commonPc;
        U64 mask = running;

        if (divergent)
        {
            pc = 0xffffffffu;

            ForLanes(running, [&](U32 lane) {
                if (group.pc[lane] < pc) pc = group.pc[lane];
            });

            mask = 0ull;

            ForLanes(running, [&](U32 lane) {
                if (group.pc[lane] == pc) mask |= 1ull << lane;
            });

            if (mask == running)
            {
                divergent = false;
                commonPc = pc;
            }
        }

        if (pc >= count)
        {
            c.status = Status::OutOfRange;
            c.reason = "execution ran past the end of the shader";
            result.pc = pc;
            break;
        }

        if (++result.steps > stepLimit)
        {
            c.status = Status::StepLimit;
            c.reason = "step limit reached";
            result.pc = pc;
            break;
        }

        const Inst& inst = program.code[pc];
        const Instr& instr = program.decoded[pc];
        const Op op = static_cast<Op>(inst.exec);
        const U64 exec = PredicationEnable(group, mask);
        U64 taken = 0ull;
        U32 target = inst.target;
        bool branch = false;

        c.firstLane = (exec != 0ull) ? static_cast<U32>(__builtin_ctzll(exec)) : 0u;
        result.laneInstructions += static_cast<U64>(__builtin_popcountll(exec)) * (static_cast<U64>(inst.repeat) + 1u);

        c.sourceRegs = c.regs;
        c.sourceHalfRegs = c.halfRegs;

        if ((inst.flags & IF_LATCH) != 0u) LatchSources(c, latchedRegs, latchedHalfRegs);


        switch (op)
        {
            case Op::Invalid:
                Fail(c, instr.valid ? Status::Unimplemented : Status::InvalidInstruction, inst.reason);
                break;
            case Op::Bar:
                result.barrier = environment.yieldAtBarrier;
                break;
            case Op::Lock:
                if (__builtin_popcountll(mask) > 1)
                {
                    const U64 holder = mask & (~mask + 1ull);
                    const U64 waiting = mask & ~holder;

                    if (!divergent)
                    {
                        ForLanes(running, [&](U32 lane) { group.pc[lane] = pc; });
                        divergent = true;
                    }

                    ForLanes(waiting, [&](U32 lane) { group.pc[lane] = pc; });
                    parked |= waiting;
                    running &= ~waiting;
                    mask &= ~waiting;
                }
                break;
            case Op::Unlock:
                if (parked != 0ull && !divergent)
                {
                    ForLanes(running, [&](U32 lane) { group.pc[lane] = pc; });
                    divergent = true;
                }

                running |= parked;
                parked = 0ull;
                break;
            case Op::Shpe:
                if (!environment.preambleOnly) break;

                ForLanes(mask, [&](U32 lane) { group.state[lane] = LaneState::Ended; });
                running &= ~mask;
                break;
            case Op::Nop:
            case Op::Tcinv:
            case Op::Fence:
            case Op::Sleep:
            case Op::Icinv:
            case Op::Dccln:
            case Op::Dcinv:
            case Op::Dcflu:
            case Op::Ccinv:
                break;
            case Op::End:
                ForLanes(mask, [&](U32 lane) { group.state[lane] = LaneState::Ended; });
                running &= ~mask;
                break;
            case Op::Kill:
                ForLanes(exec, [&](U32 lane) {
                    if (BranchTaken(c, inst, lane))
                    {
                        group.state[lane] = LaneState::Killed;
                        running &= ~(1ull << lane);
                        c.killed |= 1ull << lane;
                    }
                });
                break;
            case Op::Jump:
                branch = true;
                taken = mask;
                break;
            case Op::Br:
            case Op::Brao:
            case Op::Braa:
                branch = true;
                ForLanes(mask, [&](U32 lane) {
                    if (BranchTaken(c, inst, lane)) taken |= 1ull << lane;
                });
                break;
            case Op::Bany:
            case Op::Ball:
            {
                bool any = false;
                bool all = true;

                ForLanes(mask, [&](U32 lane) {
                    const bool bit = BranchTaken(c, inst, lane);
                    any = any || bit;
                    all = all && bit;
                });

                branch = true;
                taken = ((op == Op::Bany) ? any : all) ? mask : 0ull;
                break;
            }
            case Op::Brac:
                branch = true;
                taken = ((environment.booleanCfMask >> (instr.index & 31u)) & 1u) ? mask : 0ull;
                break;
            case Op::Getone:
                branch = true;
                taken = mask & ~(1ull << static_cast<U32>(__builtin_ctzll(mask)));
                break;
            case Op::Getlast:
            {
                const U32 cluster = static_cast<U32>(__builtin_ctzll(mask)) / GETLAST_CLUSTER;
                const U64 clusterMask = mask & (0xffull << (cluster * GETLAST_CLUSTER));
                const U64 last = 1ull << (63u - static_cast<U32>(__builtin_clzll(clusterMask)));

                branch = true;
                taken = clusterMask & ~last;
                break;
            }
            case Op::Shps:
                branch = true;
                taken = environment.skipPreamble ? mask : 0ull;
                break;
            case Op::Predt:
            case Op::Predf:
                ForLanes(mask, [&](U32 lane) { group.predMask[lane] = group.p0[0][lane]; });
                group.predMode = (op == Op::Predt) ? 1u : 2u;
                break;
            case Op::Prede:
                group.predMode = 0u;
                break;
            case Op::MovImmed:
            case Op::MovConst:
            case Op::MovGpr:
            case Op::MovRelgpr:
            case Op::MovRelconst:
                ExecuteMov(c, inst, exec);
                break;
            case Op::Swz:
            case Op::Gat:
            case Op::Sct:
                ExecuteParallelMov(c, inst, instr, exec);
                break;
            case Op::Movmsk:
                ForLanes(exec, [&](U32 lane) {
                    for (U32 index = 0; index <= instr.repeat; ++index)
                    {
                        const U32 word = (index == 0u) ? static_cast<U32>(mask) : ((index == 1u) ? static_cast<U32>(mask >> 32) : 0u);
                        WriteFullReg(c, inst.dst.index + index, lane, word);
                    }
                });
                break;
            case Op::Rcp:
            case Op::Rsq:
            case Op::Log2:
            case Op::Exp2:
            case Op::Sin:
            case Op::Cos:
            case Op::Sqrt:
            case Op::Hrsq:
            case Op::Hlog2:
            case Op::Hexp2:
                ExecuteCat4(c, inst, exec);
                break;
            case Op::Ldc:
                ExecuteLdc(c, instr, exec);
                break;
            case Op::LdcK:
                ExecuteLdcK(c, instr, exec);
                break;
            case Op::Stc:
                ExecuteStc(c, instr, exec);
                break;
            case Op::Ldg:
            case Op::Stg:
                ExecuteGlobal(c, instr, exec);
                break;
            case Op::Shfl:
                ExecuteShuffle(c, instr, exec);
                break;
            case Op::AtomicAdd:
            case Op::AtomicSub:
            case Op::AtomicXchg:
            case Op::AtomicInc:
            case Op::AtomicDec:
            case Op::AtomicCmpxchg:
            case Op::AtomicMin:
            case Op::AtomicMax:
            case Op::AtomicAnd:
            case Op::AtomicOr:
            case Op::AtomicXor:
                ExecuteLocalAtomic(c, instr, exec);
                break;
            case Op::LdibB:
            case Op::StibB:
            case Op::ResinfoB:
            case Op::AtomicBAdd:
            case Op::AtomicBSub:
            case Op::AtomicBXchg:
            case Op::AtomicBCmpxchg:
            case Op::AtomicBMin:
            case Op::AtomicBMax:
            case Op::AtomicBAnd:
            case Op::AtomicBOr:
            case Op::AtomicBXor:
                ExecuteImage(c, instr, exec);
                break;
            case Op::Ldl:
            case Op::Stl:
            case Op::Ldlw:
            case Op::Stlw:
            case Op::Ldp:
            case Op::Stp:
                ExecuteScratch(c, instr, exec);
                break;
            case Op::Getfiberid:
                ForLanes(exec, [&](U32 lane) { WriteFullReg(c, instr.dst.num, lane, lane); });
                break;
            case Op::Alias:
                ExecuteAlias(c, instr, exec);
                break;
            default:
                if (instr.cat == 2)
                {
                    ExecuteCat2(c, inst, exec);
                }
                else if (instr.cat == 3)
                {
                    ExecuteCat3(c, inst, exec);
                }
                else if (op == Op::BrcstActive)
                {
                    ExecuteBroadcast(c, instr, exec);
                }
                else if (instr.cat == 5 && IsCat5Quad(op))
                {
                    ExecuteQuadOp(c, instr, exec);
                }
                else if (instr.cat == 5)
                {
                    ExecuteSample(c, instr, exec);
                }
                else
                {
                    Fail(c, Status::Unimplemented, inst.reason != nullptr ? inst.reason : "unimplemented instruction");
                }
                break;
        }

        c.sourceRegs = c.regs;
        c.sourceHalfRegs = c.halfRegs;

        if (c.status != Status::Ok)
        {
            result.pc = pc;
            break;
        }

        if (instr.cat == 5 && op != Op::Tcinv) group.aliasCount = 0u;

        const U32 fall = pc + 1u;
        mask &= running;

        if (!branch)
        {
            if (!divergent)
            {
                commonPc = fall;
            }
            else
            {
                ForLanes(mask, [&](U32 lane) { group.pc[lane] = fall; });
            }

            if (result.barrier) break;

            continue;
        }

        taken &= mask;

        if (!divergent && (taken == 0ull || taken == mask) && mask == running)
        {
            commonPc = (taken != 0ull) ? target : fall;
            continue;
        }

        if (!divergent)
        {
            ForLanes(running, [&](U32 lane) { group.pc[lane] = commonPc; });
            divergent = true;
        }

        ForLanes(mask, [&](U32 lane) { group.pc[lane] = ((taken >> lane) & 1ull) ? target : fall; });
    }

    if (!divergent)
    {
        ForLanes(running, [&](U32 lane) { group.pc[lane] = commonPc; });
    }

    result.status = c.status;
    result.reason = c.reason;
    result.killedMask = c.killed;

    if (c.status != Status::Ok && result.pc < count) result.op = program.decoded[result.pc].op;

    return result;
}
