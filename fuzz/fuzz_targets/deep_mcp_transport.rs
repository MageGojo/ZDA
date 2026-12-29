// Modified by APIzero for ZDA. See NOTICE.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| zda_fuzz::run_boundary("deep_mcp_transport", data));
