#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    agentwall_fuzz::fuzz_shell_guard(data);
});
