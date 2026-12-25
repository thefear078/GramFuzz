//! Example sandboxed WASM defensive rule plugin for `thefear078`.
//! Exports:
//!   - `tf_plugin_api_version() -> u32` (returns 1)
//!   - `tf_check_line(ptr: *const u8, len: usize) -> u32` (returns 1 if forbidden marker found)

use core::slice;

const FORBIDDEN: &[u8] = b"ALLOW_INSECURE_DEBUG";

#[no_mangle]
pub extern "C" fn tf_plugin_api_version() -> u32 {
    1
}

#[no_mangle]
pub unsafe extern "C" fn tf_check_line(ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() || len < FORBIDDEN.len() || len > 16384 {
        return 0;
    }
    let buf = slice::from_raw_parts(ptr, len);
    if buf.windows(FORBIDDEN.len()).any(|w| w == FORBIDDEN) {
        1
    } else {
        0
    }
}
