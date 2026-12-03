import wasmModule from "../build/cert_check_wasm.wasm";
import uiHtml from "../build/ui.html";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let wasmInstancePromise = null;

async function getWasm() {
  if (!wasmInstancePromise) {
    wasmInstancePromise = WebAssembly.instantiate(wasmModule, {});
  }
  const inst = await wasmInstancePromise;
  return inst.exports;
}

function readPackedString(exports, packed) {
  const ptr = Number(packed >> 32n);
  const len = Number(packed & 0xffffffffn);
  const bytes = new Uint8Array(exports.memory.buffer, ptr, len);
  const text = decoder.decode(bytes);
  exports.dealloc(ptr, len);
  return text;
}

async function callWasm(fnName, inputText, nowUnix = null) {
  const exports = await getWasm();
  let inPtr = 0;
  let inLen = 0;
  if (inputText !== null && inputText !== undefined) {
    const encoded = encoder.encode(inputText);
    inLen = encoded.length;
    if (inLen > 0) {
      inPtr = exports.alloc(inLen);
      new Uint8Array(exports.memory.buffer, inPtr, inLen).set(encoded);
    }
  }
  try {
    const packed =
      nowUnix === null
        ? exports[fnName](inPtr, inLen)
        : exports[fnName](inPtr, inLen, BigInt(nowUnix));
    return JSON.parse(readPackedString(exports, packed));
  } finally {
    if (inPtr !== 0 && inLen > 0) {
      exports.dealloc(inPtr, inLen);
    }
  }
}

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Mcp-Session-Id",
};

const MAX_HTTP_BODY_BYTES = 1048576; // 1 MiB strict upload/payload ceiling

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
};

const HTML_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...SECURITY_HEADERS,
      ...CORS_HEADERS,
    },
  });
}

export default {
  async fetch(request) {
    try {
      const url = new URL(request.url);
      const method = request.method.toUpperCase();
      const path = url.pathname;
      const nowUnix = Math.floor(Date.now() / 1000);

      if (method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }

      if (method === "GET" && (path === "/" || path === "/index.html")) {
        return new Response(uiHtml, {
          status: 200,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Content-Security-Policy": HTML_CSP,
            ...SECURITY_HEADERS,
          },
        });
      }

      if (method === "GET" && path === "/api/health") {
        return jsonResponse({
          status: "ok",
          mode: "cloudflare-worker-wasm",
          version: "0.1.0",
          mcp_endpoint: "/mcp",
        });
      }

      if (method === "GET" && path === "/api/policies") {
        const exports = await getWasm();
        const packed = exports.wasm_list_policies();
        return jsonResponse(JSON.parse(readPackedString(exports, packed)));
      }

      if (method === "GET" && path === "/mcp") {
        return jsonResponse({
          name: "cert-check",
          transport: "streamable-http",
          protocol: "mcp-jsonrpc-2.0",
          post_endpoint: "/mcp",
        });
      }

      const contentLengthHeader = Number(request.headers.get("content-length") || "0");
      if (Number.isFinite(contentLengthHeader) && contentLengthHeader > MAX_HTTP_BODY_BYTES) {
        return jsonResponse({ error: "request body exceeds 1 MB (1048576 byte) limit" }, 413);
      }

      const bodyText = await request.text();
      if (encoder.encode(bodyText).length > MAX_HTTP_BODY_BYTES) {
        return jsonResponse({ error: "request body exceeds 1 MB (1048576 byte) limit" }, 413);
      }

      if (method === "POST" && path === "/api/inspect") {
        const out = await callWasm("wasm_inspect_certificate", bodyText);
        return jsonResponse(out, out.error ? 400 : 200);
      }

      if (method === "POST" && path === "/api/scan") {
        const out = await callWasm("wasm_scan_certificates", bodyText, nowUnix);
        return jsonResponse(out, out.error ? 400 : 200);
      }

      if (method === "POST" && path === "/api/blocklist") {
        const out = await callWasm("wasm_check_blocklist", bodyText);
        return jsonResponse(out, out.error ? 400 : 200);
      }

      if (method === "POST" && path === "/api/scalar-sweep") {
        const out = await callWasm("wasm_scalar_sweep", bodyText);
        return jsonResponse(out, out.error ? 400 : 200);
      }

      if (method === "POST" && path === "/mcp") {
        const out = await callWasm("wasm_handle_mcp", bodyText, nowUnix);
        if (out === null) {
          return new Response(null, { status: 202, headers: CORS_HEADERS });
        }
        const status = out.error && out.error.code === -32700 ? 400 : 200;
        return jsonResponse(out, status);
      }

      return jsonResponse({ error: "not found" }, 404);
    } catch (err) {
      return jsonResponse(
        { error: "Edge worker error: " + (err && err.message ? err.message : String(err)) },
        500
      );
    }
  },
};
