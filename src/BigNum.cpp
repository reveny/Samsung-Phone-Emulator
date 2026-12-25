#include "BigNum.hpp"

#include <cstring>

using WideLimb = unsigned __int128;

static Types::U32 gSmallPrimes[BigNum::SMALL_PRIME_COUNT];
static bool gSmallPrimesReady = false;

static void PrepareSmallPrimes()
{
    if (gSmallPrimesReady) return;

    Types::U32 count = 0;
    Types::U32 candidate = 3;

    while (count < BigNum::SMALL_PRIME_COUNT)
    {
        bool prime = true;

        for (Types::U32 index = 0; index < count; ++index)
        {
            const Types::U32 divisor = gSmallPrimes[index];

            if (divisor * divisor > candidate) break;

            if (candidate % divisor == 0)
            {
                prime = false;

                break;
            }
        }

        if (prime) gSmallPrimes[count++] = candidate;

        candidate += 2;
    }

    gSmallPrimesReady = true;
}

static Types::U32 UsedLimbs(const BigNum::Number& value)
{
    Types::U32 used = BigNum::WIDE_LIMBS;

    while (used != 0 && value.limbs[used - 1] == 0) --used;

    return used;
}

static Types::U64 MaskFromBit(Types::U64 bit)
{
    return 0ull - (bit & 1ull);
}

void BigNum::Zero(BigNum::Number& value)
{
    std::memset(value.limbs, 0, sizeof(value.limbs));
}

void BigNum::SetU64(BigNum::Number& value, Types::U64 small)
{
    BigNum::Zero(value);

    value.limbs[0] = small;
}

bool BigNum::FromBytes(BigNum::Number& value, const Types::U8* bytes, Types::U32 length)
{
    BigNum::Zero(value);

    Types::U32 start = 0;

    while (start < length && bytes[start] == 0) ++start;

    if (length - start > BigNum::MAX_BYTES) return false;

    for (Types::U32 index = start; index < length; ++index)
    {
        const Types::U32 position = length - 1 - index;

        value.limbs[position / 8] |= static_cast<Types::U64>(bytes[index]) << ((position % 8) * 8);
    }

    return true;
}

bool BigNum::ToBytes(const BigNum::Number& value, Types::U8* bytes, Types::U32 length)
{
    if (BigNum::ByteLength(value) > length) return false;

    for (Types::U32 index = 0; index < length; ++index)
    {
        const Types::U32 position = length - 1 - index;

        bytes[index] = position / 8 < BigNum::WIDE_LIMBS ? static_cast<Types::U8>(value.limbs[position / 8] >> ((position % 8) * 8))
                                                        : 0;
    }

    return true;
}

Types::U32 BigNum::ByteLength(const BigNum::Number& value)
{
    return (BigNum::BitLength(value) + 7) / 8;
}

Types::U32 BigNum::BitLength(const BigNum::Number& value)
{
    const Types::U32 used = UsedLimbs(value);

    if (used == 0) return 0;

    const Types::U64 top = value.limbs[used - 1];

    return (used - 1) * BigNum::LIMB_BITS + (BigNum::LIMB_BITS - static_cast<Types::U32>(__builtin_clzll(top)));
}

bool BigNum::TestBit(const BigNum::Number& value, Types::U32 bit)
{
    if (bit / BigNum::LIMB_BITS >= BigNum::WIDE_LIMBS) return false;

    return ((value.limbs[bit / BigNum::LIMB_BITS] >> (bit % BigNum::LIMB_BITS)) & 1ull) != 0;
}

void BigNum::SetBit(BigNum::Number& value, Types::U32 bit)
{
    if (bit / BigNum::LIMB_BITS >= BigNum::WIDE_LIMBS) return;

    value.limbs[bit / BigNum::LIMB_BITS] |= 1ull << (bit % BigNum::LIMB_BITS);
}

bool BigNum::IsZero(const BigNum::Number& value)
{
    Types::U64 accumulated = 0;

    for (Types::U32 index = 0; index < BigNum::WIDE_LIMBS; ++index) accumulated |= value.limbs[index];

    return accumulated == 0;
}

bool BigNum::IsOdd(const BigNum::Number& value)
{
    return (value.limbs[0] & 1ull) != 0;
}

bool BigNum::EqualsU64(const BigNum::Number& value, Types::U64 small)
{
    if (value.limbs[0] != small) return false;

    for (Types::U32 index = 1; index < BigNum::WIDE_LIMBS; ++index)
    {
        if (value.limbs[index] != 0) return false;
    }

    return true;
}

int BigNum::Compare(const BigNum::Number& left, const BigNum::Number& right)
{
    for (Types::U32 index = BigNum::WIDE_LIMBS; index > 0; --index)
    {
        if (left.limbs[index - 1] > right.limbs[index - 1]) return 1;
        if (left.limbs[index - 1] < right.limbs[index - 1]) return -1;
    }

    return 0;
}

Types::U64 BigNum::Add(BigNum::Number& result, const BigNum::Number& left, const BigNum::Number& right)
{
    Types::U64 carry = 0;

    for (Types::U32 index = 0; index < BigNum::WIDE_LIMBS; ++index)
    {
        const WideLimb sum = static_cast<WideLimb>(left.limbs[index]) + right.limbs[index] + carry;

        result.limbs[index] = static_cast<Types::U64>(sum);
        carry = static_cast<Types::U64>(sum >> 64);
    }

    return carry;
}

Types::U64 BigNum::Sub(BigNum::Number& result, const BigNum::Number& left, const BigNum::Number& right)
{
    Types::U64 borrow = 0;

    for (Types::U32 index = 0; index < BigNum::WIDE_LIMBS; ++index)
    {
        const WideLimb difference = static_cast<WideLimb>(left.limbs[index]) - right.limbs[index] - borrow;

        result.limbs[index] = static_cast<Types::U64>(difference);
        borrow = static_cast<Types::U64>(difference >> 64) & 1ull;
    }

    return borrow;
}

Types::U64 BigNum::AddU64(BigNum::Number& value, Types::U64 small)
{
    Types::U64 carry = small;

    for (Types::U32 index = 0; index < BigNum::WIDE_LIMBS && carry != 0; ++index)
    {
        const WideLimb sum = static_cast<WideLimb>(value.limbs[index]) + carry;

        value.limbs[index] = static_cast<Types::U64>(sum);
        carry = static_cast<Types::U64>(sum >> 64);
    }

    return carry;
}

Types::U64 BigNum::SubU64(BigNum::Number& value, Types::U64 small)
{
    Types::U64 borrow = small;

    for (Types::U32 index = 0; index < BigNum::WIDE_LIMBS && borrow != 0; ++index)
    {
        const Types::U64 before = value.limbs[index];

        value.limbs[index] = before - borrow;
        borrow = before < borrow ? 1ull : 0ull;
    }

    return borrow;
}

bool BigNum::Mul(BigNum::Number& result, const BigNum::Number& left, const BigNum::Number& right)
{
    const Types::U32 leftLimbs = UsedLimbs(left);
    const Types::U32 rightLimbs = UsedLimbs(right);

    if (leftLimbs + rightLimbs > BigNum::WIDE_LIMBS) return false;

    BigNum::Number product;

    BigNum::Zero(product);

    for (Types::U32 outer = 0; outer < leftLimbs; ++outer)
    {
        Types::U64 carry = 0;

        for (Types::U32 inner = 0; inner < rightLimbs; ++inner)
        {
            const WideLimb term = static_cast<WideLimb>(left.limbs[outer]) * right.limbs[inner] + product.limbs[outer + inner] + carry;

            product.limbs[outer + inner] = static_cast<Types::U64>(term);
            carry = static_cast<Types::U64>(term >> 64);
        }

        product.limbs[outer + rightLimbs] = carry;
    }

    result = product;

    return true;
}

void BigNum::ShiftLeft(BigNum::Number& value, Types::U32 bits)
{
    const Types::U32 limbShift = bits / BigNum::LIMB_BITS;
    const Types::U32 bitShift = bits % BigNum::LIMB_BITS;

    for (Types::U32 index = BigNum::WIDE_LIMBS; index > 0; --index)
    {
        const Types::U32 target = index - 1;
        Types::U64 limb = 0;

        if (target >= limbShift)
        {
            const Types::U32 source = target - limbShift;

            limb = value.limbs[source] << bitShift;

            if (bitShift != 0 && source > 0) limb |= value.limbs[source - 1] >> (BigNum::LIMB_BITS - bitShift);
        }

        value.limbs[target] = limb;
    }
}

void BigNum::ShiftRight(BigNum::Number& value, Types::U32 bits)
{
    const Types::U32 limbShift = bits / BigNum::LIMB_BITS;
    const Types::U32 bitShift = bits % BigNum::LIMB_BITS;

    for (Types::U32 target = 0; target < BigNum::WIDE_LIMBS; ++target)
    {
        const Types::U32 source = target + limbShift;
        Types::U64 limb = 0;

        if (source < BigNum::WIDE_LIMBS)
        {
            limb = value.limbs[source] >> bitShift;

            if (bitShift != 0 && source + 1 < BigNum::WIDE_LIMBS) limb |= value.limbs[source + 1] << (BigNum::LIMB_BITS - bitShift);
        }

        value.limbs[target] = limb;
    }
}

bool BigNum::Mod(BigNum::Number& result, const BigNum::Number& value, const BigNum::Number& modulus)
{
    if (BigNum::IsZero(modulus)) return false;

    const Types::U32 modulusLimbs = UsedLimbs(modulus);
    const Types::U32 workLimbs = modulusLimbs + 1 < BigNum::WIDE_LIMBS ? modulusLimbs + 1 : BigNum::WIDE_LIMBS;
    const Types::U32 valueBits = BigNum::BitLength(value);

    BigNum::Number remainder;

    BigNum::Zero(remainder);

    for (Types::U32 bit = valueBits; bit > 0; --bit)
    {
        Types::U64 carry = BigNum::TestBit(value, bit - 1) ? 1ull : 0ull;

        for (Types::U32 index = 0; index < workLimbs; ++index)
        {
            const Types::U64 limb = remainder.limbs[index];

            remainder.limbs[index] = (limb << 1) | carry;
            carry = limb >> 63;
        }

        bool greaterOrEqual = true;

        for (Types::U32 index = workLimbs; index > 0; --index)
        {
            if (remainder.limbs[index - 1] == modulus.limbs[index - 1]) continue;

            greaterOrEqual = remainder.limbs[index - 1] > modulus.limbs[index - 1];

            break;
        }

        if (!greaterOrEqual) continue;

        Types::U64 borrow = 0;

        for (Types::U32 index = 0; index < workLimbs; ++index)
        {
            const WideLimb difference = static_cast<WideLimb>(remainder.limbs[index]) - modulus.limbs[index] - borrow;

            remainder.limbs[index] = static_cast<Types::U64>(difference);
            borrow = static_cast<Types::U64>(difference >> 64) & 1ull;
        }
    }

    result = remainder;

    return true;
}

Types::U64 BigNum::DivU64(BigNum::Number& quotient, const BigNum::Number& value, Types::U64 divisor)
{
    if (divisor == 0) return 0;

    BigNum::Number result;
    WideLimb remainder = 0;

    for (Types::U32 index = BigNum::WIDE_LIMBS; index > 0; --index)
    {
        const WideLimb current = (remainder << 64) | value.limbs[index - 1];

        result.limbs[index - 1] = static_cast<Types::U64>(current / divisor);
        remainder = current % divisor;
    }

    quotient = result;

    return static_cast<Types::U64>(remainder);
}

Types::U64 BigNum::ModU64(const BigNum::Number& value, Types::U64 divisor)
{
    if (divisor == 0) return 0;

    WideLimb remainder = 0;

    for (Types::U32 index = UsedLimbs(value); index > 0; --index)
    {
        remainder = ((remainder << 64) | value.limbs[index - 1]) % divisor;
    }

    return static_cast<Types::U64>(remainder);
}

bool BigNum::MontgomeryInit(BigNum::Montgomery& context, const BigNum::Number& modulus)
{
    const Types::U32 bits = BigNum::BitLength(modulus);

    if (bits < 2 || bits > BigNum::MAX_BITS) return false;
    if (!BigNum::IsOdd(modulus)) return false;

    context.modulus = modulus;
    context.bits = bits;
    context.limbs = (bits + BigNum::LIMB_BITS - 1) / BigNum::LIMB_BITS;

    Types::U64 inverse = 1;
    const Types::U64 low = modulus.limbs[0];

    for (Types::U32 iteration = 0; iteration < 6; ++iteration) inverse *= 2 - low * inverse;

    context.inverse = 0ull - inverse;

    BigNum::Number power;

    BigNum::Zero(power);
    BigNum::SetBit(power, context.limbs * BigNum::LIMB_BITS);
    BigNum::Mod(context.one, power, modulus);

    BigNum::Zero(power);
    BigNum::SetBit(power, context.limbs * BigNum::LIMB_BITS * 2);
    BigNum::Mod(context.rSquared, power, modulus);
    BigNum::MontgomeryMultiply(context, context.rCubed, context.rSquared, context.rSquared);

    return true;
}

void BigNum::MontgomeryMultiply(const BigNum::Montgomery& context, BigNum::Number& result, const BigNum::Number& left,
                                const BigNum::Number& right)
{
    const Types::U32 limbs = context.limbs;
    const Types::U64* modulus = context.modulus.limbs;

    Types::U64 accumulator[BigNum::MAX_LIMBS + 2];

    std::memset(accumulator, 0, sizeof(accumulator));

    for (Types::U32 outer = 0; outer < limbs; ++outer)
    {
        Types::U64 carry = 0;

        for (Types::U32 inner = 0; inner < limbs; ++inner)
        {
            const WideLimb term = static_cast<WideLimb>(left.limbs[inner]) * right.limbs[outer] + accumulator[inner] + carry;

            accumulator[inner] = static_cast<Types::U64>(term);
            carry = static_cast<Types::U64>(term >> 64);
        }

        WideLimb top = static_cast<WideLimb>(accumulator[limbs]) + carry;

        accumulator[limbs] = static_cast<Types::U64>(top);
        accumulator[limbs + 1] = static_cast<Types::U64>(top >> 64);

        const Types::U64 factor = accumulator[0] * context.inverse;
        WideLimb term = static_cast<WideLimb>(factor) * modulus[0] + accumulator[0];

        carry = static_cast<Types::U64>(term >> 64);

        for (Types::U32 inner = 1; inner < limbs; ++inner)
        {
            term = static_cast<WideLimb>(factor) * modulus[inner] + accumulator[inner] + carry;
            accumulator[inner - 1] = static_cast<Types::U64>(term);
            carry = static_cast<Types::U64>(term >> 64);
        }

        top = static_cast<WideLimb>(accumulator[limbs]) + carry;

        accumulator[limbs - 1] = static_cast<Types::U64>(top);
        accumulator[limbs] = accumulator[limbs + 1] + static_cast<Types::U64>(top >> 64);
    }

    Types::U64 reduced[BigNum::MAX_LIMBS + 1];
    Types::U64 borrow = 0;

    for (Types::U32 index = 0; index < limbs; ++index)
    {
        const WideLimb difference = static_cast<WideLimb>(accumulator[index]) - modulus[index] - borrow;

        reduced[index] = static_cast<Types::U64>(difference);
        borrow = static_cast<Types::U64>(difference >> 64) & 1ull;
    }

    const WideLimb topDifference = static_cast<WideLimb>(accumulator[limbs]) - borrow;

    borrow = static_cast<Types::U64>(topDifference >> 64) & 1ull;

    const Types::U64 keepOriginal = MaskFromBit(borrow);

    BigNum::Zero(result);

    for (Types::U32 index = 0; index < limbs; ++index)
    {
        result.limbs[index] = (reduced[index] & ~keepOriginal) | (accumulator[index] & keepOriginal);
    }
}

void BigNum::ToMontgomery(const BigNum::Montgomery& context, BigNum::Number& result, const BigNum::Number& value)
{
    BigNum::MontgomeryMultiply(context, result, value, context.rSquared);
}

bool BigNum::ReduceWideToMontgomery(const BigNum::Montgomery& context, BigNum::Number& result, const BigNum::Number& value)
{
    const Types::U32 limbs = context.limbs;

    for (Types::U32 index = limbs * 2; index < BigNum::WIDE_LIMBS; ++index)
    {
        if (value.limbs[index] != 0) return false;
    }

    BigNum::Number low;
    BigNum::Number high;

    BigNum::Zero(low);
    BigNum::Zero(high);

    for (Types::U32 index = 0; index < limbs; ++index)
    {
        low.limbs[index] = value.limbs[index];
        high.limbs[index] = value.limbs[limbs + index];
    }

    BigNum::Number lowPart;
    BigNum::Number highPart;

    BigNum::MontgomeryMultiply(context, lowPart, low, context.rSquared);
    BigNum::MontgomeryMultiply(context, highPart, high, context.rCubed);
    BigNum::ModAdd(context, result, lowPart, highPart);

    Crypto::SecureZero(&low, sizeof(low));
    Crypto::SecureZero(&high, sizeof(high));

    return true;
}

void BigNum::FromMontgomery(const BigNum::Montgomery& context, BigNum::Number& result, const BigNum::Number& value)
{
    BigNum::Number unit;

    BigNum::SetU64(unit, 1);
    BigNum::MontgomeryMultiply(context, result, value, unit);
}

void BigNum::ModAdd(const BigNum::Montgomery& context, BigNum::Number& result, const BigNum::Number& left,
                    const BigNum::Number& right)
{
    const Types::U32 limbs = context.limbs;

    Types::U64 sum[BigNum::MAX_LIMBS + 1];
    Types::U64 carry = 0;

    for (Types::U32 index = 0; index < limbs; ++index)
    {
        const WideLimb term = static_cast<WideLimb>(left.limbs[index]) + right.limbs[index] + carry;

        sum[index] = static_cast<Types::U64>(term);
        carry = static_cast<Types::U64>(term >> 64);
    }

    sum[limbs] = carry;

    Types::U64 reduced[BigNum::MAX_LIMBS + 1];
    Types::U64 borrow = 0;

    for (Types::U32 index = 0; index <= limbs; ++index)
    {
        const Types::U64 modulusLimb = index < limbs ? context.modulus.limbs[index] : 0;
        const WideLimb difference = static_cast<WideLimb>(sum[index]) - modulusLimb - borrow;

        reduced[index] = static_cast<Types::U64>(difference);
        borrow = static_cast<Types::U64>(difference >> 64) & 1ull;
    }

    const Types::U64 keepSum = MaskFromBit(borrow);

    BigNum::Zero(result);

    for (Types::U32 index = 0; index < limbs; ++index)
    {
        result.limbs[index] = (reduced[index] & ~keepSum) | (sum[index] & keepSum);
    }
}

void BigNum::ModSub(const BigNum::Montgomery& context, BigNum::Number& result, const BigNum::Number& left,
                    const BigNum::Number& right)
{
    const Types::U32 limbs = context.limbs;

    Types::U64 difference[BigNum::MAX_LIMBS];
    Types::U64 borrow = 0;

    for (Types::U32 index = 0; index < limbs; ++index)
    {
        const WideLimb term = static_cast<WideLimb>(left.limbs[index]) - right.limbs[index] - borrow;

        difference[index] = static_cast<Types::U64>(term);
        borrow = static_cast<Types::U64>(term >> 64) & 1ull;
    }

    const Types::U64 addModulus = MaskFromBit(borrow);
    Types::U64 carry = 0;

    BigNum::Zero(result);

    for (Types::U32 index = 0; index < limbs; ++index)
    {
        const WideLimb term = static_cast<WideLimb>(difference[index]) + (context.modulus.limbs[index] & addModulus) + carry;

        result.limbs[index] = static_cast<Types::U64>(term);
        carry = static_cast<Types::U64>(term >> 64);
    }
}

void BigNum::ModMultiply(const BigNum::Montgomery& context, BigNum::Number& result, const BigNum::Number& left,
                         const BigNum::Number& right)
{
    BigNum::Number leftMontgomery;

    BigNum::ToMontgomery(context, leftMontgomery, left);
    BigNum::MontgomeryMultiply(context, result, leftMontgomery, right);
}

void BigNum::ModExpMontgomery(const BigNum::Montgomery& context, BigNum::Number& result, const BigNum::Number& baseMontgomery,
                              const BigNum::Number& exponent, Types::U32 exponentBits)
{
    BigNum::Number table[BigNum::EXPONENT_TABLE_SIZE];

    table[0] = context.one;
    table[1] = baseMontgomery;

    for (Types::U32 index = 2; index < BigNum::EXPONENT_TABLE_SIZE; ++index)
    {
        BigNum::MontgomeryMultiply(context, table[index], table[index - 1], baseMontgomery);
    }

    const Types::U32 windows = (exponentBits + BigNum::EXPONENT_WINDOW_BITS - 1) / BigNum::EXPONENT_WINDOW_BITS;

    BigNum::Number accumulator = context.one;
    BigNum::Number selected;

    for (Types::U32 window = windows; window > 0; --window)
    {
        if (window != windows)
        {
            for (Types::U32 square = 0; square < BigNum::EXPONENT_WINDOW_BITS; ++square)
            {
                BigNum::MontgomeryMultiply(context, accumulator, accumulator, accumulator);
            }
        }

        Types::U32 digit = 0;

        for (Types::U32 bit = 0; bit < BigNum::EXPONENT_WINDOW_BITS; ++bit)
        {
            const Types::U32 position = (window - 1) * BigNum::EXPONENT_WINDOW_BITS + bit;

            if (position < exponentBits && BigNum::TestBit(exponent, position)) digit |= 1u << bit;
        }

        BigNum::Zero(selected);

        for (Types::U32 entry = 0; entry < BigNum::EXPONENT_TABLE_SIZE; ++entry)
        {
            const Types::U64 mask = MaskFromBit(entry == digit ? 1ull : 0ull);

            for (Types::U32 index = 0; index < context.limbs; ++index) selected.limbs[index] |= table[entry].limbs[index] & mask;
        }

        BigNum::MontgomeryMultiply(context, accumulator, accumulator, selected);
    }

    result = accumulator;

    Crypto::SecureZero(table, sizeof(table));
}

void BigNum::ModExp(const BigNum::Montgomery& context, BigNum::Number& result, const BigNum::Number& base,
                    const BigNum::Number& exponent, Types::U32 exponentBits)
{
    BigNum::Number reduced = base;

    if (BigNum::Compare(reduced, context.modulus) >= 0) BigNum::Mod(reduced, base, context.modulus);

    BigNum::Number baseMontgomery;
    BigNum::Number power;

    BigNum::ToMontgomery(context, baseMontgomery, reduced);
    BigNum::ModExpMontgomery(context, power, baseMontgomery, exponent, exponentBits);
    BigNum::FromMontgomery(context, result, power);
}

void BigNum::ModInversePrime(const BigNum::Montgomery& context, BigNum::Number& result, const BigNum::Number& value)
{
    BigNum::Number exponent = context.modulus;

    BigNum::SubU64(exponent, 2);
    BigNum::ModExp(context, result, value, exponent, context.bits);
}

bool BigNum::RandomBits(BigNum::Number& value, Types::U32 bits, Crypto::Drbg& drbg)
{
    if (bits == 0 || bits > BigNum::MAX_BITS * 2) return false;

    Types::U8 bytes[BigNum::MAX_BYTES];
    const Types::U32 length = (bits + 7) / 8;

    if (!Crypto::DrbgGenerate(drbg, bytes, length, nullptr, 0)) return false;

    const Types::U32 excess = length * 8 - bits;

    bytes[0] = static_cast<Types::U8>(bytes[0] & (0xFFu >> excess));

    const bool converted = BigNum::FromBytes(value, bytes, length);

    Crypto::SecureZero(bytes, length);

    return converted;
}

bool BigNum::RandomRange(BigNum::Number& value, const BigNum::Number& upper, Crypto::Drbg& drbg)
{
    const Types::U32 bits = BigNum::BitLength(upper);

    if (bits == 0) return false;

    for (Types::U32 attempt = 0; attempt < BigNum::RANDOM_RANGE_ATTEMPTS; ++attempt)
    {
        if (!BigNum::RandomBits(value, bits, drbg)) return false;
        if (BigNum::IsZero(value)) continue;
        if (BigNum::Compare(value, upper) < 0) return true;
    }

    return false;
}

static bool MillerRabin(const BigNum::Number& candidate, Types::U32 rounds, Crypto::Drbg& drbg)
{
    BigNum::Montgomery context;

    if (!BigNum::MontgomeryInit(context, candidate)) return false;

    BigNum::Number minusOne = candidate;

    BigNum::SubU64(minusOne, 1);

    Types::U32 twos = 0;

    while (!BigNum::TestBit(minusOne, twos)) ++twos;

    BigNum::Number oddPart = minusOne;

    BigNum::ShiftRight(oddPart, twos);

    BigNum::Number minusOneMontgomery;

    BigNum::ToMontgomery(context, minusOneMontgomery, minusOne);

    BigNum::Number witnessUpper = candidate;

    BigNum::SubU64(witnessUpper, 3);

    for (Types::U32 round = 0; round < rounds; ++round)
    {
        BigNum::Number witness;

        if (!BigNum::RandomRange(witness, witnessUpper, drbg)) return false;

        BigNum::AddU64(witness, 1);

        BigNum::Number witnessMontgomery;
        BigNum::Number power;

        BigNum::ToMontgomery(context, witnessMontgomery, witness);
        BigNum::ModExpMontgomery(context, power, witnessMontgomery, oddPart, BigNum::BitLength(oddPart));

        if (BigNum::Compare(power, context.one) == 0) continue;
        if (BigNum::Compare(power, minusOneMontgomery) == 0) continue;

        bool witnessed = true;

        for (Types::U32 square = 1; square < twos; ++square)
        {
            BigNum::MontgomeryMultiply(context, power, power, power);

            if (BigNum::Compare(power, minusOneMontgomery) == 0)
            {
                witnessed = false;

                break;
            }

            if (BigNum::Compare(power, context.one) == 0) return false;
        }

        if (witnessed) return false;
    }

    return true;
}

bool BigNum::IsProbablePrime(const BigNum::Number& candidate, Types::U32 rounds, Crypto::Drbg& drbg)
{
    PrepareSmallPrimes();

    if (BigNum::EqualsU64(candidate, 2)) return true;
    if (BigNum::BitLength(candidate) < 2 || !BigNum::IsOdd(candidate)) return false;

    for (Types::U32 index = 0; index < BigNum::SMALL_PRIME_COUNT; ++index)
    {
        if (BigNum::EqualsU64(candidate, gSmallPrimes[index])) return true;
        if (BigNum::ModU64(candidate, gSmallPrimes[index]) == 0) return false;
    }

    return MillerRabin(candidate, rounds, drbg);
}

Types::U32 BigNum::MillerRabinRounds(Types::U32 bits)
{
    if (bits >= 1536) return 5;
    if (bits >= 1024) return 6;
    if (bits >= 512) return 8;
    if (bits >= 256) return 16;

    return 40;
}

Types::U64 BigNum::GcdU64(Types::U64 left, Types::U64 right)
{
    while (right != 0)
    {
        const Types::U64 remainder = left % right;

        left = right;
        right = remainder;
    }

    return left;
}

bool BigNum::GeneratePrime(BigNum::Number& prime, Types::U32 bits, Types::U64 publicExponent, Crypto::Drbg& drbg)
{
    if (bits < 64 || bits > BigNum::MAX_BITS) return false;

    PrepareSmallPrimes();

    Types::U32 residues[BigNum::SMALL_PRIME_COUNT];

    for (Types::U32 attempt = 0; attempt < BigNum::PRIME_SEARCH_ATTEMPTS; ++attempt)
    {
        BigNum::Number candidate;

        if (!BigNum::RandomBits(candidate, bits, drbg)) return false;

        BigNum::SetBit(candidate, bits - 1);
        BigNum::SetBit(candidate, bits - 2);
        candidate.limbs[0] |= 1ull;

        for (Types::U32 index = 0; index < BigNum::SMALL_PRIME_COUNT; ++index)
        {
            residues[index] = static_cast<Types::U32>(BigNum::ModU64(candidate, gSmallPrimes[index]));
        }

        const Types::U64 exponentResidue = publicExponent > 1 ? BigNum::ModU64(candidate, publicExponent) : 0;

        for (Types::U32 delta = 0; delta < BigNum::PRIME_SEARCH_SPAN; delta += 2)
        {
            bool composite = false;

            for (Types::U32 index = 0; index < BigNum::SMALL_PRIME_COUNT; ++index)
            {
                if ((residues[index] + delta) % gSmallPrimes[index] != 0) continue;

                composite = true;

                break;
            }

            if (composite) continue;

            if (publicExponent > 1)
            {
                const __uint128_t exp = publicExponent;
                const Types::U64 shifted = static_cast<Types::U64>((static_cast<__uint128_t>(exponentResidue) + delta % publicExponent) % exp);
                const Types::U64 lessOne = static_cast<Types::U64>((static_cast<__uint128_t>(shifted) + (exp - 1u)) % exp);

                if (BigNum::GcdU64(lessOne, publicExponent) != 1) continue;
            }

            BigNum::Number trial = candidate;

            BigNum::AddU64(trial, delta);

            if (BigNum::BitLength(trial) != bits) break;

            if (!MillerRabin(trial, BigNum::MillerRabinRounds(bits), drbg)) continue;

            prime = trial;

            return true;
        }
    }

    return false;
}
