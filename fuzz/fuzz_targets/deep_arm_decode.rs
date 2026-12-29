// Modified by apizero for ZDA. See NOTICE.
//! libFuzzer entry for the `arm_decode` target of `fuzz-local/src/targets.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;
#[allow(unused_imports)]
use zda_fuzz::common;

#[path = "../../fuzz-local/src/targets.rs"]
mod targets;

fuzz_target!(|data: &[u8]| targets::libfuzzer("arm_decode", data));
