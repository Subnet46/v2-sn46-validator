//! Structured fuzz input shared by the targets: amounts and pools skewed towards the edges that
//! matter (zero, one, one weight step, the total of the claims give or take one, the top of the
//! range), so the fuzzer does not have to find them a bit at a time.
#![allow(dead_code)]

use arbitrary::Arbitrary;

#[derive(Arbitrary, Debug, Clone, Copy)]
pub enum Amount {
    Zero,
    One,
    Tiny(u8),
    Small(u16),
    Medium(u32),
    Large(u64),
    /// `u64::MAX` less a little.
    NearMax(u8),
    /// The amount before this one, give or take one.
    Again(i8),
    /// One 65,535th of the hint (a weight step of it), give or take a little.
    StepOfHint(i8),
    /// One 65,535th of the amount before this one, give or take a little.
    StepOfLast(i8),
    /// The hint itself, give or take a little.
    Hint(i8),
}

impl Amount {
    pub fn resolve(self, last: u64, hint: u64) -> u64 {
        let nudge = |base: u64, by: i8| base.saturating_add_signed(i64::from(by));
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::Tiny(n) => u64::from(n),
            Self::Small(n) => u64::from(n),
            Self::Medium(n) => u64::from(n),
            Self::Large(n) => n,
            Self::NearMax(n) => u64::MAX - u64::from(n),
            Self::Again(by) => nudge(last, by.clamp(-1, 1)),
            Self::StepOfHint(by) => nudge(hint / 65_535, by),
            Self::StepOfLast(by) => nudge(last / 65_535, by),
            Self::Hint(by) => nudge(hint, by),
        }
    }
}

#[derive(Arbitrary, Debug, Clone, Copy)]
pub enum UidShape {
    /// A small range, so that duplicates and the burn UID are hit.
    Low(u8),
    Any(u16),
    /// The claim's position plus one: never a duplicate.
    Position,
}

#[derive(Arbitrary, Debug, Clone, Copy)]
pub enum ClaimShape {
    One(UidShape, Amount),
    /// Claims at consecutive UIDs from `first`: up to 23 of them, each `step` more than the one
    /// before.
    Run {
        first: u16,
        count: u8,
        amount: Amount,
        step: u8,
    },
    /// The same with up to 4,199 claims when `key` is 90, else up to 15: crowds are slow, so
    /// they are made rare.
    Crowd {
        key: u8,
        first: u16,
        count: u16,
        amount: Amount,
        step: u8,
    },
}

#[derive(Arbitrary, Debug, Clone, Copy)]
pub enum PoolShape {
    /// Worth exactly this many units (one unit per rao).
    Exact(Amount),
    /// The total of the claims plus this (one unit per rao), when that fits 64 bits.
    TotalPlus(i8),
    /// The total of the claims times `numerator / 16`.
    TotalTimes(u8),
    /// Any alpha at any price.
    Raw { alpha_rao: Amount, units_per_alpha: Amount },
    /// About one tempo of SN46 at a realistic price: alpha in rao, price near $0.45.
    Tempo { alpha_rao: u32, price_wobble: u16 },
}

pub const ONE_UNIT_PER_RAO: u64 = 1_000_000_000;

impl PoolShape {
    /// (alpha_rao, units_per_alpha)
    pub fn resolve(self, total_claims: u128, hint: u64) -> (u64, u64) {
        let fit = |n: u128| u64::try_from(n).unwrap_or(u64::MAX);
        match self {
            Self::Exact(amount) => (amount.resolve(fit(total_claims), hint), ONE_UNIT_PER_RAO),
            Self::TotalPlus(by) => {
                (fit(total_claims).saturating_add_signed(i64::from(by)), ONE_UNIT_PER_RAO)
            }
            Self::TotalTimes(sixteenths) => {
                (fit(total_claims * u128::from(sixteenths) / 16), ONE_UNIT_PER_RAO)
            }
            Self::Raw { alpha_rao, units_per_alpha } => {
                (alpha_rao.resolve(fit(total_claims), hint), units_per_alpha.resolve(hint, hint))
            }
            Self::Tempo { alpha_rao, price_wobble } => (
                147_000_000_000 + u64::from(alpha_rao),
                4_500_000_000 + u64::from(price_wobble) * 1_000,
            ),
        }
    }
}

/// The claims of a case, resolved in order. At most `limit` of them.
pub fn resolve_claims(shapes: &[ClaimShape], hint: u64, limit: usize) -> Vec<(u16, u64)> {
    let mut claims: Vec<(u16, u64)> = Vec::new();
    let mut last = hint;
    for shape in shapes {
        match *shape {
            ClaimShape::One(uid, amount) => {
                let uid = match uid {
                    UidShape::Low(n) => u16::from(n % 24),
                    UidShape::Any(n) => n,
                    UidShape::Position => (claims.len() as u16).wrapping_add(1),
                };
                last = amount.resolve(last, hint);
                claims.push((uid, last));
            }
            ClaimShape::Run { first, count, amount, step } => {
                run(&mut claims, &mut last, hint, (first, u16::from(count % 24), amount, step));
            }
            ClaimShape::Crowd { key, first, count, amount, step } => {
                let count = if key == 90 { count % 4_200 } else { count % 16 };
                run(&mut claims, &mut last, hint, (first, count, amount, step));
            }
        }
        if claims.len() >= limit {
            claims.truncate(limit);
            break;
        }
    }
    claims
}

fn run(claims: &mut Vec<(u16, u64)>, last: &mut u64, hint: u64, shape: (u16, u16, Amount, u8)) {
    let (first, count, amount, step) = shape;
    let start = amount.resolve(*last, hint);
    for i in 0..count {
        *last = start.saturating_add(u64::from(i) * u64::from(step));
        claims.push((first.wrapping_add(i), *last));
    }
}
