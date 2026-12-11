#![no_main]

use dnssec_prover::{ser::parse_rr_stream, validation::verify_rr_stream};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Match the proof-size budget of the browser resolver.
    if data.len() <= 256 * 1024 {
        if let Ok(records) = parse_rr_stream(data) {
            let _ = verify_rr_stream(&records);
        }
    }
});
