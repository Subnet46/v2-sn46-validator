//! Fixtures shared by the `epochs` and `summary` targets: numbered hotkeys, numbered epochs, two
//! rate cards, and a model line that justifies a given amount.
#![allow(dead_code)]

use sn46_types::epoch::ModelLine;
use sn46_types::ids::{Block, EpochId, Hotkey, Model, Netuid, Network, RateVersion, Uid};
use sn46_types::units::{Owed, PerToken, Rate, RateCard, TokenCounts, Tokens, Units};

pub const BURN_UID: u16 = 0;

pub fn hotkey(n: u16) -> Hotkey {
    let mut key = [0u8; 32];
    key[0] = (n >> 8) as u8;
    key[1] = n as u8;
    Hotkey::from_public_key(key)
}
pub fn number(hotkey: &Hotkey) -> u16 {
    let key = hotkey.public_key();
    u16::from(key[0]) << 8 | u16::from(key[1])
}
pub fn uid(n: u16) -> Uid {
    Uid::new(n)
}
pub fn owed(n: u64) -> Owed {
    Owed::new(Units::new(n))
}
pub fn epoch(n: u64) -> EpochId {
    let (start, end) = (Block::new(n * 361), Block::new(n * 361 + 360));
    EpochId::new(Network::Local, Netuid::new(46), start, end).unwrap()
}
/// Card 1 pays 3,000 / 60 / 12,000 units per token, card 2 a third more.
pub fn rate_cards() -> Vec<RateCard> {
    let card = |version, prompt, cached, completion| {
        let rate = Rate::new(PerToken { prompt, cached, completion }).unwrap();
        let payout = Rate::new(PerToken { prompt, cached, completion }).unwrap();
        RateCard::new(RateVersion::new(version), Model::DeepSeekV41Flash, rate, payout).unwrap()
    };
    vec![card(1, 3_000, 60, 12_000), card(2, 4_000, 80, 16_000)]
}
/// One model line on card 1 owed `amount`, with just enough completion tokens to justify it.
pub fn model_line(amount: u64) -> ModelLine {
    ModelLine {
        model: Model::DeepSeekV41Flash,
        rate: RateVersion::new(1),
        requests: 1,
        tokens: Tokens::new(TokenCounts {
            prompt: 0,
            cached: 0,
            completion: amount.div_ceil(12_000),
            reasoning: 0,
        })
        .unwrap(),
        owed: owed(amount),
    }
}
