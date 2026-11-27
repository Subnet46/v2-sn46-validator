//! `mul_div_floor` equals the same quotient computed with arbitrary-precision integers, and says
//! `None` exactly when the divisor is out of range or the quotient does not fit 128 bits.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_payout::wide::mul_div_floor;

#[path = "../reference.rs"]
mod reference;

fuzz_target!(|input: (u64, u128, u128, u8, u8)| {
    let (factor, multiplicand, divisor, shift_m, shift_d) = input;
    let multiplicand = multiplicand >> (shift_m % 128);
    let divisor = divisor >> (shift_d % 128);
    let got = mul_div_floor(factor, multiplicand, divisor);
    if divisor == 0 || divisor >> 127 != 0 {
        assert_eq!(got, None);
    } else {
        assert_eq!(got, reference::mul_div_floor(factor, multiplicand, divisor));
    }
});
