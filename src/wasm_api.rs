//! WebAssembly C-ABI Exports for `secret-sieve` (100% Local Offline Browser Privacy Scanning).

use std::ptr;

use crate::format::{format_json, format_sarif};
use crate::scanner::{redact_text, scan_text};

pub struct WasmSieve {
    input_buf: Vec<u8>,
    output_buf: Vec<u8>,
}

#[no_mangle]
pub extern "C" fn ss_create() -> *mut WasmSieve {
    Box::into_raw(Box::new(WasmSieve {
        input_buf: Vec::with_capacity(16_384),
        output_buf: Vec::with_capacity(16_384),
    }))
}

/// Allocate writable input bytes in WASM linear memory for JS UTF-8 text upload.
///
/// # Safety
/// `ptr` must be null or a valid pointer returned by `ss_create`.
#[no_mangle]
pub unsafe extern "C" fn ss_alloc_input(ptr: *mut WasmSieve, len: usize) -> *mut u8 {
    let Some(sieve) = ptr.as_mut() else {
        return ptr::null_mut();
    };
    sieve.input_buf.resize(len, 0);
    sieve.input_buf.as_mut_ptr()
}

/// Scan `input_buf` and populate `output_buf` with JSON findings (`sarif = 0`) or SARIF 2.1.0 (`sarif = 1`).
///
/// # Safety
/// `ptr` must be null or a valid pointer returned by `ss_create`.
#[no_mangle]
pub unsafe extern "C" fn ss_scan(ptr: *mut WasmSieve, sarif: u32) -> usize {
    let Some(sieve) = ptr.as_mut() else {
        return 0;
    };
    let text = String::from_utf8_lossy(&sieve.input_buf);
    let findings = scan_text("input", &text);
    let out = if sarif != 0 {
        format_sarif(&findings)
    } else {
        format_json(&findings, 1, text.len(), 0.0)
    };
    sieve.output_buf = out.into_bytes();
    sieve.output_buf.len()
}

/// Redact all detected secrets inside `input_buf` and store the safe redacted text in `output_buf`.
///
/// # Safety
/// `ptr` must be null or a valid pointer returned by `ss_create`.
#[no_mangle]
pub unsafe extern "C" fn ss_redact(ptr: *mut WasmSieve) -> usize {
    let Some(sieve) = ptr.as_mut() else {
        return 0;
    };
    let text = String::from_utf8_lossy(&sieve.input_buf);
    let (redacted, _) = redact_text("input", &text);
    sieve.output_buf = redacted.into_bytes();
    sieve.output_buf.len()
}

/// Pointer to `output_buf` in WASM linear memory.
///
/// # Safety
/// `ptr` must be null or a valid pointer returned by `ss_create`.
#[no_mangle]
pub unsafe extern "C" fn ss_output_ptr(ptr: *const WasmSieve) -> *const u8 {
    match ptr.as_ref() {
        Some(sieve) => sieve.output_buf.as_ptr(),
        None => ptr::null(),
    }
}

/// Byte length of `output_buf`.
///
/// # Safety
/// `ptr` must be null or a valid pointer returned by `ss_create`.
#[no_mangle]
pub unsafe extern "C" fn ss_output_len(ptr: *const WasmSieve) -> usize {
    ptr.as_ref().map_or(0, |sieve| sieve.output_buf.len())
}

/// Free a WASM sieve handle.
///
/// # Safety
/// `ptr` must be null or a valid pointer returned by `ss_create` that has not already been freed.
#[no_mangle]
pub unsafe extern "C" fn ss_destroy(ptr: *mut WasmSieve) {
    if !ptr.is_null() {
        drop(Box::from_raw(ptr));
    }
}
