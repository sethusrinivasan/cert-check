//! Minimal C-ABI WASM bridge exposing `cert-check`'s pure-Rust certificate
//! inspection, scanning, blocklist, and MCP JSON-RPC 2.0 handlers to
//! Cloudflare Workers.

use cert_check::mcp::{
    handle_jsonrpc_message_at, tool_check_blocklist, tool_inspect_certificate, tool_list_policies,
    tool_scalar_sweep, tool_scan_certificates,
};
use serde_json::{json, Value};
use std::slice;

/// Allocate `len` bytes in WASM linear memory for host-to-guest UTF-8 input.
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Free a buffer previously allocated by `alloc` or returned by a `wasm_*` call.
///
/// # Safety
/// `ptr` and `len` must match an allocation returned by `alloc` or a `wasm_*` export.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = Vec::from_raw_parts(ptr, len, len);
    }
}

fn pack_json_result(val: Value) -> u64 {
    let mut bytes = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    bytes.shrink_to_fit();
    let len = bytes.len() as u64;
    let ptr = bytes.as_mut_ptr() as usize as u64;
    std::mem::forget(bytes);
    (ptr << 32) | len
}

unsafe fn read_input_json(ptr: *const u8, len: usize) -> Result<Value, String> {
    if ptr.is_null() || len == 0 {
        return Ok(json!({}));
    }
    let slice = slice::from_raw_parts(ptr, len);
    serde_json::from_slice(slice).map_err(|e| format!("invalid JSON: {e}"))
}

#[no_mangle]
pub extern "C" fn wasm_list_policies() -> u64 {
    pack_json_result(tool_list_policies())
}

#[no_mangle]
pub extern "C" fn wasm_inspect_certificate(ptr: *const u8, len: usize) -> u64 {
    let val = unsafe { read_input_json(ptr, len) };
    let out = match val.and_then(|v| tool_inspect_certificate(&v).map_err(|e| e.to_string())) {
        Ok(res) => res,
        Err(err) => json!({ "error": err }),
    };
    pack_json_result(out)
}

#[no_mangle]
pub extern "C" fn wasm_scan_certificates(ptr: *const u8, len: usize, now_unix: i64) -> u64 {
    let val = unsafe { read_input_json(ptr, len) };
    let out = match val.and_then(|mut v| {
        if let Some(obj) = v.as_object_mut() {
            obj.entry("now_unix").or_insert_with(|| json!(now_unix));
        }
        tool_scan_certificates(&v).map_err(|e| e.to_string())
    }) {
        Ok(res) => res,
        Err(err) => json!({ "error": err }),
    };
    pack_json_result(out)
}

#[no_mangle]
pub extern "C" fn wasm_check_blocklist(ptr: *const u8, len: usize) -> u64 {
    let val = unsafe { read_input_json(ptr, len) };
    let out = match val.and_then(|v| tool_check_blocklist(&v).map_err(|e| e.to_string())) {
        Ok(res) => res,
        Err(err) => json!({ "error": err }),
    };
    pack_json_result(out)
}

#[no_mangle]
pub extern "C" fn wasm_scalar_sweep(ptr: *const u8, len: usize) -> u64 {
    let val = unsafe { read_input_json(ptr, len) };
    let out = match val.and_then(|v| tool_scalar_sweep(&v).map_err(|e| e.to_string())) {
        Ok(res) => res,
        Err(err) => json!({ "error": err }),
    };
    pack_json_result(out)
}

#[no_mangle]
pub extern "C" fn wasm_handle_mcp(ptr: *const u8, len: usize, now_unix: i64) -> u64 {
    let val = unsafe { read_input_json(ptr, len) };
    let out = match val {
        Ok(msg) => match handle_jsonrpc_message_at(&msg, false, Some(now_unix)) {
            Some(resp) => resp,
            None => Value::Null,
        },
        Err(err) => json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": { "code": -32700, "message": err }
        }),
    };
    pack_json_result(out)
}
