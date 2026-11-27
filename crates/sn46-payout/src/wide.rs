//! One 192-bit multiply-divide, for the single place where 128 bits are not enough.
//!
//! A pro-rata share is `claim x pool / total claims`. A claim has 64 bits and the pool of a short
//! epoch is below the total of up to 4,096 claims, which has up to 76: the product needs up to
//! 140 bits.

/// Bits in the product of a `u64` and a `u128`.
const PRODUCT_BITS: u32 = 192;

/// `floor(factor x multiplicand / divisor)`, exactly. `None` when the divisor is zero or has its
/// top bit set (not needed here, and it keeps the remainder shift from overflowing), or when the
/// quotient does not fit 128 bits.
pub fn mul_div_floor(factor: u64, multiplicand: u128, divisor: u128) -> Option<u128> {
    if divisor == 0 {
        return None;
    }
    if divisor >> 127 != 0 {
        return None;
    }
    // The product as three 64-bit limbs, lowest first.
    let low = u128::from(factor).checked_mul(multiplicand & u128::from(u64::MAX))?;
    let high = u128::from(factor).checked_mul(multiplicand >> 64)?.checked_add(low >> 64)?;
    let limbs = [low & u128::from(u64::MAX), high & u128::from(u64::MAX), high >> 64];
    // Schoolbook division, one bit at a time from the top. The remainder stays below the divisor,
    // so doubling it stays below 2^128.
    let (mut quotient, mut remainder) = (0u128, 0u128);
    for bit in (0..PRODUCT_BITS).rev() {
        let limb = limbs.get(usize::try_from(bit / 64).ok()?)?;
        remainder = remainder.checked_mul(2)?.checked_add((limb >> (bit % 64)) & 1)?;
        if quotient >> 127 != 0 {
            return None;
        }
        quotient = quotient.checked_mul(2)?;
        if remainder >= divisor {
            remainder = remainder.checked_sub(divisor)?;
            quotient = quotient.checked_add(1)?;
        }
    }
    debug_assert!(remainder < divisor);
    debug_assert!(
        multiplicand > divisor || quotient <= u128::from(factor),
        "a fraction of at most one never grows the factor"
    );
    Some(quotient)
}
