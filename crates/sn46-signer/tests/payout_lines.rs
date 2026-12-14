//! The payout lines the signer stores: whatever the claim, the credit and the write-off, a line
//! accounts for its claim to the unit, as the ledger requires of every line it stores.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use sn46_payout::carry::{CarryInputs, carry};
use sn46_payout::summary::{SettledLine, WriteOff, WriteOffReason};
use sn46_signer::cycle::settle::payout_row;
use sn46_types::ids::{Hotkey, Uid};
use sn46_types::units::{Owed, Units};

/// xorshift64: the same cases every run.
struct Cases(u64);

impl Cases {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    /// Small amounts, amounts around each other and the largest ones alike.
    fn amount(&mut self) -> u64 {
        match self.next() % 5 {
            0 => 0,
            1 => self.next() % 4,
            2 => self.next() % 1_000_000,
            3 => self.next() >> 2,
            _ => u64::MAX >> (self.next() % 3),
        }
    }
}

#[test]
fn every_payout_line_accounts_for_its_claim_to_the_unit() {
    let mut cases = Cases(0x5eed_1234_abcd_ef01);
    let (mut lines, mut written_off, mut overpaid, mut carried) = (0u32, 0u32, 0u32, 0u32);
    for _ in 0..200_000 {
        let owed = Owed::new(Units::new(cases.amount()));
        let balance_before = Owed::new(Units::new(cases.amount()));
        let near = balance_before.units().get().wrapping_add(owed.units().get());
        let credited = match cases.next() % 4 {
            0 => near,
            1 => near.wrapping_sub(1),
            2 => near.wrapping_add(1),
            _ => cases.amount(),
        };
        let inputs = CarryInputs {
            balance_before,
            owed,
            credited: Units::new(credited),
            entitled: Owed::new(Units::new(cases.amount())),
        };
        // A claim past the largest amount is refused before any line exists.
        let Ok(settled) = carry(inputs) else { continue };
        let reason =
            [WriteOffReason::Idle, WriteOffReason::Deregistered][cases.next() as usize % 2];
        // The dust rule writes a balance off whole or not at all.
        let off = (settled.balance_after != Owed::ZERO && cases.next() % 2 == 0)
            .then_some(WriteOff { amount: settled.balance_after, why: reason });
        let line = SettledLine {
            hotkey: Hotkey::from_public_key([7; 32]),
            credited: inputs.credited,
            carried: settled,
            idle_epochs: cases.next() as u32,
            written_off: off,
        };
        let row = payout_row(Uid::new(3), &line);
        assert!(row.accounts_for_its_claim(), "{inputs:?} {row:?}");
        assert_eq!(Some(row.claim), balance_before.checked_add(owed), "the signed line's claim");
        lines += 1;
        written_off += u32::from(row.dust_written_off != Owed::ZERO);
        overpaid += u32::from(row.credited > row.claim.units());
        carried += u32::from(row.carried != Owed::ZERO);
    }
    assert!(lines > 100_000 && written_off > 10_000 && overpaid > 10_000 && carried > 10_000);
}
