// Minimal host for the argon-matrix WASI engine module (the FULL engine, PCRE2
// included). The module needs only 5 trivial `wasi_snapshot_preview1` syscalls, so
// this shim is plain portable JS — it runs UNCHANGED in Node and in the browser (no
// node:wasi, no browser_wasi_shim). It marshals the C ABI (`argon_matrix_*`) across
// wasm linear memory: alloc a buffer, write the string/bytes, call, read the result.
//
//   const eng = await loadEngine(wasmBytes);
//   const rs  = eng.compile(rulesJson);          // throws on a bad ruleset
//   const out = eng.scanBytes(rs, "download.bin", u8);  // { detections, ... }
//   eng.freeRuleset(rs);

const td = new TextDecoder();
const te = new TextEncoder();

function fillRandom(buf) {
  const c = globalThis.crypto;
  if (c && c.getRandomValues) {
    for (let off = 0; off < buf.length; off += 65536) {
      c.getRandomValues(buf.subarray(off, Math.min(off + 65536, buf.length)));
    }
  } else {
    for (let i = 0; i < buf.length; i++) buf[i] = (Math.random() * 256) | 0;
  }
}

export async function loadEngine(wasmBytes, { log = console.error } = {}) {
  let memory;
  const wasi_snapshot_preview1 = {
    random_get(ptr, len) {
      fillRandom(new Uint8Array(memory.buffer, ptr, len));
      return 0;
    },
    environ_sizes_get(cntPtr, sizePtr) {
      const dv = new DataView(memory.buffer);
      dv.setUint32(cntPtr, 0, true);
      dv.setUint32(sizePtr, 0, true);
      return 0;
    },
    environ_get() {
      return 0;
    },
    fd_write(fd, iovsPtr, iovsLen, nwrittenPtr) {
      const dv = new DataView(memory.buffer);
      let total = 0;
      let text = "";
      for (let i = 0; i < iovsLen; i++) {
        const base = dv.getUint32(iovsPtr + i * 8, true);
        const len = dv.getUint32(iovsPtr + i * 8 + 4, true);
        text += td.decode(new Uint8Array(memory.buffer, base, len));
        total += len;
      }
      dv.setUint32(nwrittenPtr, total, true);
      if (text.trim()) log("[wasm fd" + fd + "] " + text.replace(/\n$/, ""));
      return 0;
    },
    proc_exit(code) {
      throw new Error("argon-matrix wasm called proc_exit(" + code + ")");
    },
  };

  const { instance } = await WebAssembly.instantiate(wasmBytes, { wasi_snapshot_preview1 });
  const ex = instance.exports;
  memory = ex.memory;

  // --- linear-memory marshalling (fresh views: alloc may grow/detach memory) ---
  const u8 = () => new Uint8Array(memory.buffer);
  const dv = () => new DataView(memory.buffer);

  function writeCString(s) {
    const bytes = te.encode(s);
    const ptr = ex.argon_matrix_alloc(bytes.length + 1);
    u8().set(bytes, ptr);
    u8()[ptr + bytes.length] = 0;
    return { ptr, len: bytes.length + 1 };
  }
  function writeBytes(bytes) {
    if (!bytes.length) return { ptr: 0, len: 0 };
    const ptr = ex.argon_matrix_alloc(bytes.length);
    u8().set(bytes, ptr);
    return { ptr, len: bytes.length };
  }
  function readCString(ptr) {
    if (!ptr) return null;
    const mem = u8();
    let end = ptr;
    while (mem[end] !== 0) end++;
    return td.decode(mem.subarray(ptr, end));
  }
  const free = (a) => a.len && ex.argon_matrix_dealloc(a.ptr, a.len);

  function readDetections(ptr, operation) {
    if (!ptr) throw new Error(operation + " failed");
    const json = readCString(ptr);
    ex.argon_matrix_string_free(ptr);
    return { detections: JSON.parse(json) };
  }

  return {
    version: () => (ex.argon_matrix_version ? readCString(ex.argon_matrix_version()) : "n/a"),

    /** Compile a ruleset (argon-matrix JSON DSL). Returns an opaque handle; throws
     *  with the engine's message on a parse/compile error. */
    compile(rulesJson) {
      const rules = writeCString(rulesJson);
      const errSlot = ex.argon_matrix_alloc(4); // *mut *mut c_char
      dv().setUint32(errSlot, 0, true);
      const handle = ex.argon_matrix_compile(rules.ptr, errSlot);
      const errPtr = dv().getUint32(errSlot, true);
      free(rules);
      ex.argon_matrix_dealloc(errSlot, 4);
      if (!handle) {
        const msg = readCString(errPtr) || "compile failed";
        if (errPtr) ex.argon_matrix_string_free(errPtr);
        throw new Error(msg);
      }
      return handle;
    },

    /** Scan raw bytes as a single-buffer document. Returns { detections } or throws on failure. */
    scanBytes(handle, name, bytes) {
      const n = writeCString(name || "");
      const d = writeBytes(bytes);
      const resPtr = ex.argon_matrix_scan_bytes(handle, n.ptr, d.ptr, d.len);
      free(n);
      free(d);
      return readDetections(resPtr, "argon_matrix_scan_bytes");
    },

    /** Scan a JSON document string. Returns { detections } or throws on failure. */
    scanJson(handle, docJson) {
      const text = String(docJson);
      // A literal NUL would truncate the document at the C ABI boundary.
      if (text.includes("\0")) {
        throw new Error("argon_matrix_scan_json failed: JSON contains a NUL character");
      }
      const doc = writeCString(text);
      const resPtr = ex.argon_matrix_scan_json(handle, doc.ptr);
      free(doc);
      return readDetections(resPtr, "argon_matrix_scan_json");
    },

    /** Perceptual-hash RGBA8 pixels (canvas ImageData.data) -> phash hex string, for
     *  a `hamming` predicate. hashSize 8 -> 64-bit / 16-hex. null on bad input. */
    phashRgba(width, height, rgba, hashSize = 8) {
      const d = writeBytes(rgba);
      const resPtr = ex.argon_matrix_phash_rgba(width, height, d.ptr, d.len, hashSize);
      const hex = readCString(resPtr);
      free(d);
      if (resPtr) ex.argon_matrix_string_free(resPtr);
      return hex;
    },

    freeRuleset(handle) {
      if (handle) ex.argon_matrix_ruleset_free(handle);
    },
  };
}
