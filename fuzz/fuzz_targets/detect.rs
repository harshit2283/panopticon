//! Protocol detection runs on the first payload of every new connection.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[allow(dead_code, unused_imports)]
#[path = "../../panopticon-agent/src/protocol/mod.rs"]
mod protocol;

// protocol/secrets.rs scans the decoded views of a field
// (`crate::pii::decode`); the rest of `pii` is not needed here.
#[allow(dead_code, unused_imports)]
#[path = "../../panopticon-agent/src/pii/decode.rs"]
mod pii_decode;
mod pii {
    pub(crate) use super::pii_decode as decode;
}

use protocol::Direction;
use protocol::detect::detect_protocol;

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    let sport = u16::from_le_bytes([data[0], data[1]]);
    let dport = u16::from_le_bytes([data[2], data[3]]);
    let dir = if data[4] & 1 == 0 {
        Direction::Egress
    } else {
        Direction::Ingress
    };
    // detect_protocol is pure: without black_box the optimiser deletes the
    // call and the fuzzer exercises nothing.
    std::hint::black_box(detect_protocol(&data[5..], sport, dport, dir));
});
