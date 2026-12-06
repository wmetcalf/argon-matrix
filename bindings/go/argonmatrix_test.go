package argonmatrix

import (
	"strings"
	"sync"
	"testing"
)

const rules = `[{"id":"x:evil","name":"n","category":"c","severity":50,` +
	`"strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}]`

func TestCompileScan(t *testing.T) {
	rs, err := Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()

	out, err := rs.ScanBytes("f", []byte("this is evil"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"rule_id":"x:evil"`) {
		t.Fatalf("expected a hit, got %s", out)
	}

	clean, err := rs.ScanBytes("f", []byte("totally benign"))
	if err != nil {
		t.Fatal(err)
	}
	if clean != "[]" {
		t.Fatalf("expected [], got %s", clean)
	}

	doc, err := rs.ScanJSON(`{"pages":[{"ocr":"evil things"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(doc, `"rule_id":"x:evil"`) {
		t.Fatalf("expected a hit, got %s", doc)
	}
}

func TestCompileError(t *testing.T) {
	if _, err := Compile(`[{"id":"bad","condition":"missing"}]`); err == nil {
		t.Fatal("expected a compile error for an unknown predicate")
	}
}

// Concurrent scans + Close must not use-after-free the native handle. Run with
// `-race`: without the RWMutex guarding the handle this races / frees mid-scan.
func TestConcurrentScanAndClose(t *testing.T) {
	rs, err := Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				// After Close, scans return an error rather than touching a freed
				// handle — never a crash/UAF.
				_, _ = rs.ScanBytes("f", []byte("this is evil"))
			}
		}()
	}
	// Close concurrently with the in-flight scans.
	go rs.Close()
	wg.Wait()
	rs.Close() // idempotent
}
