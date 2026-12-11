#![no_main]

use bitcoin::Network;
use libfuzzer_sys::fuzz_target;
use satspath_handoff as handoff;

fuzz_target!(|input: &str| {
    if input.len() > 4096 {
        return;
    }
    let _ = handoff::onchain(input, Network::Bitcoin);
    let _ = handoff::silent(input, Network::Bitcoin);
    let _ = handoff::ark_address(input);
    let _ = handoff::bolt11_profile(input, Network::Bitcoin, 1_800_000_000);
    let _ = handoff::bolt12(input, Some(Network::Bitcoin), 1_800_000_000);
});
