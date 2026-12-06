/* tslint:disable */
/* eslint-disable */

/**
 * A compiled ruleset, held in wasm memory. Compile once (per worker), scan many.
 */
export class WasmRuleSet {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Compile a ruleset from the argon-matrix JSON DSL. Throws (JS exception) on a
     * parse/compile error with the engine's actionable message.
     */
    constructor(rules_json: string);
    /**
     * Scan raw bytes (e.g. a download body) as a single-buffer document named `name`.
     */
    scanBytes(name: string, bytes: Uint8Array): any;
    /**
     * Scan a JSON document (e.g. a DOM snapshot). Returns
     * `{ detections: [...], diagnostics: {...} }` — diagnostics report any fail-safe
     * cap hits (the scan was partial, not clean).
     */
    scanJson(doc_json: string): any;
}

/**
 * Perceptual-hash RGBA pixels (canvas `ImageData.data`, row-major RGBA8) into a
 * rosetta-squint phash hex string — feed the result into a document buffer matched
 * by a `hamming` predicate. `hash_size` 8 gives the standard 64-bit / 16-hex hash.
 */
export function phashRgba(width: number, height: number, rgba: Uint8Array, hash_size: number): string;

/**
 * Engine version (the argon-matrix crate version this module was built from).
 */
export function version(): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_wasmruleset_free: (a: number, b: number) => void;
    readonly phashRgba: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly version: () => [number, number];
    readonly wasmruleset_new: (a: number, b: number) => [number, number, number];
    readonly wasmruleset_scanBytes: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly wasmruleset_scanJson: (a: number, b: number, c: number) => [number, number, number];
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
