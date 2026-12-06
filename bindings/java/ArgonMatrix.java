// Thin Java wrapper over the argon-matrix C ABI (../../include/argon_matrix.h) using the JDK
// Foreign Function & Memory API (java.lang.foreign), stable since JDK 22.
//
// Build the native library first:
//     cargo build --release --features capi
// then compile and run, pointing at it:
//     javac ArgonMatrix.java
//     java -Dargon_matrix.library=../../target/release/libargon_matrix.so ArgonMatrix   # runs the demo
//
// `argon_matrix.library` may be a full path or a bare name resolvable by the OS loader.
package argonmatrix;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/** Loads libargon_matrix and exposes its C ABI. Close to unload. */
public final class ArgonMatrix implements AutoCloseable {
    private final Arena arena = Arena.ofShared();
    private final MethodHandle compile;
    private final MethodHandle scanBytes;
    private final MethodHandle scanJson;
    private final MethodHandle rulesetFree;
    private final MethodHandle stringFree;

    public ArgonMatrix(String library) {
        Linker linker = Linker.nativeLinker();
        SymbolLookup lib = SymbolLookup.libraryLookup(library, arena);
        compile = linker.downcallHandle(lib.find("argon_matrix_compile").orElseThrow(),
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
        scanBytes = linker.downcallHandle(lib.find("argon_matrix_scan_bytes").orElseThrow(),
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG));
        scanJson = linker.downcallHandle(lib.find("argon_matrix_scan_json").orElseThrow(),
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
        rulesetFree = linker.downcallHandle(lib.find("argon_matrix_ruleset_free").orElseThrow(),
                FunctionDescriptor.ofVoid(ADDRESS));
        stringFree = linker.downcallHandle(lib.find("argon_matrix_string_free").orElseThrow(),
                FunctionDescriptor.ofVoid(ADDRESS));
    }

    public ArgonMatrix() {
        this(System.getProperty("argon_matrix.library", "argon_matrix"));
    }

    /** Compile a ruleset from a JSON string. */
    public RuleSet compile(String rulesJson) {
        try (Arena call = Arena.ofConfined()) {
            MemorySegment cRules = call.allocateFrom(rulesJson);
            MemorySegment errOut = call.allocate(ADDRESS);
            MemorySegment handle = (MemorySegment) compile.invoke(cRules, errOut);
            if (isNull(handle)) {
                MemorySegment err = errOut.get(ADDRESS, 0);
                String msg = isNull(err) ? "argon_matrix_compile failed" : readAndFree(err);
                throw new IllegalArgumentException(msg);
            }
            return new RuleSet(handle);
        } catch (RuntimeException e) {
            throw e;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    /**
     * Closes this library handle, unloading the native library. The caller MUST NOT
     * close it while any of its {@link RuleSet}s are still in use on another thread —
     * doing so unloads the code the in-flight scan is executing. Close all RuleSets
     * first, then the ArgonMatrix. (Per-RuleSet calls are individually thread-safe;
     * this owner-level lifetime is the caller's to sequence.) Idempotent.
     */
    @Override
    public synchronized void close() {
        arena.close();
    }

    /** A compiled ruleset. Close to release it. Thread-safe: scans and close are
     *  serialized per instance, so the native handle is never freed mid-scan and
     *  double-close is safe. */
    public final class RuleSet implements AutoCloseable {
        private MemorySegment handle;

        RuleSet(MemorySegment handle) {
            this.handle = handle;
        }

        /** Scan a JSON document string; returns detections as JSON. */
        public synchronized String scanJson(String docJson) {
            requireOpen();
            try (Arena call = Arena.ofConfined()) {
                MemorySegment out = (MemorySegment) scanJson.invoke(handle, call.allocateFrom(docJson));
                return isNull(out) ? null : readAndFree(out);
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }

        /** Scan a raw byte buffer; returns detections as JSON. */
        public synchronized String scanBytes(String name, byte[] data) {
            requireOpen();
            try (Arena call = Arena.ofConfined()) {
                MemorySegment cName = call.allocateFrom(name);
                MemorySegment cData = MemorySegment.NULL;
                if (data.length > 0) {
                    cData = call.allocate(data.length);
                    MemorySegment.copy(data, 0, cData, JAVA_BYTE, 0, data.length);
                }
                MemorySegment out = (MemorySegment) scanBytes.invoke(handle, cName, cData, (long) data.length);
                return isNull(out) ? null : readAndFree(out);
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        }

        private void requireOpen() {
            if (isNull(handle)) {
                throw new IllegalStateException("argon-matrix: RuleSet is closed");
            }
        }

        @Override
        public synchronized void close() {
            if (!isNull(handle)) {
                try {
                    rulesetFree.invoke(handle);
                } catch (Throwable t) {
                    throw new RuntimeException(t);
                }
                handle = MemorySegment.NULL;
            }
        }
    }

    private static boolean isNull(MemorySegment s) {
        return s == null || s.address() == 0;
    }

    /** Copy a argon-matrix-owned C string into a Java String and free the original. */
    private String readAndFree(MemorySegment cstr) {
        try {
            String s = cstr.reinterpret(Long.MAX_VALUE).getString(0);
            stringFree.invoke(cstr);
            return s;
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }

    /** Tiny demo: java -Dargon_matrix.library=.../libargon_matrix.so ArgonMatrix */
    public static void main(String[] args) {
        String rules = "[{\"id\":\"x:evil\",\"name\":\"n\",\"category\":\"c\",\"severity\":50,"
                + "\"strings\":{\"m\":{\"buffer\":\"*\",\"content\":\"evil\"}},\"condition\":\"m\"}]";
        try (ArgonMatrix am = new ArgonMatrix(); ArgonMatrix.RuleSet rs = am.compile(rules)) {
            System.out.println(rs.scanBytes("f", "this is evil".getBytes()));
            System.out.println(rs.scanJson("{\"ocr\":\"evil things\"}"));
        }
    }
}
