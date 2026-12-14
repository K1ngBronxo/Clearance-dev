// Regression tests for a fail-open: a corpus that is refused at load time used
// to end the run with exit 0 and an empty stdout.
//
// The loader aborts on a malformed entry (E-CORPUS-004) and on a future-dated
// one (E-CORPUS-008). Both codes were classed WARN/DEGRADE with ExitOK in the
// taxonomy, because the same codes are also used for per-entry notices that do
// not stop a run. fail() takes its exit code from the taxonomy, so the refusal
// was reported on stderr and the process then exited 0 — with no verdict. A CI
// gate reads that as "no blocker", and gpl-distributed, which must be DO NOT
// SHIP (exit 1), passed. The tool whose whole job is to say no said nothing.
package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/clearance-dev/clearance/internal/cerr"
)

// copyCorpus copies the repository corpus into a temp dir so a test can break
// one entry without touching the shipped data.
func copyCorpus(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "corpus")
	dst := filepath.Join(t.TempDir(), "corpus")
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if info.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), data, 0o644)
	})
	if err != nil {
		t.Fatalf("copying the corpus: %v", err)
	}
	return dst
}

func runMain(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = Main(args, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func gplFixture() string { return filepath.Join("..", "..", "fixtures", "gpl-distributed") }

func TestRefusedCorpusNeverExitsZero(t *testing.T) {
	t.Run("a malformed entry (E-CORPUS-004)", func(t *testing.T) {
		dir := copyCorpus(t)
		p := filepath.Join(dir, "licences", "mit.yaml")
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		broken := regexp.MustCompile(`(?m)^confidence:.*$`).ReplaceAll(data, []byte("confidence: BOGUS"))
		if bytes.Equal(broken, data) {
			t.Fatal("the test did not break the entry; it would pass for the wrong reason")
		}
		if err := os.WriteFile(p, broken, 0o644); err != nil {
			t.Fatal(err)
		}

		code, stdout, stderr := runMain("check", gplFixture(), "--corpus", dir)
		if code != cerr.ExitCorpus {
			t.Fatalf("exit = %d, want %d (corpus error). A refused corpus produced no verdict, "+
				"and a pipeline reads exit 0 as \"no blocker\".\nstdout=%q\nstderr=%s", code, cerr.ExitCorpus, stdout, stderr)
		}
	})

	t.Run("a last_verified date after --today (E-CORPUS-008)", func(t *testing.T) {
		code, stdout, stderr := runMain("check", gplFixture(), "--today", "2020-01-01", "--corpus", filepath.Join("..", "..", "corpus"))
		if code != cerr.ExitCorpus {
			t.Fatalf("exit = %d, want %d (corpus error). A runner whose clock is behind the corpus "+
				"must not turn a DO NOT SHIP into a silent pass.\nstdout=%q\nstderr=%s", code, cerr.ExitCorpus, stdout, stderr)
		}
		if !strings.Contains(stderr, "E-CORPUS-008") {
			t.Errorf("stderr does not name E-CORPUS-008:\n%s", stderr)
		}
	})
}

// TestNoCorpusLoadErrorMapsToExitOK is the structural half: whatever code the
// loader returns, the process must not exit 0 on it. It walks the codes the
// loader is known to abort with.
func TestNoCorpusLoadErrorMapsToExitOK(t *testing.T) {
	for _, c := range []cerr.Code{cerr.ECorpus004, cerr.ECorpus008} {
		var buf bytes.Buffer
		if got := failCorpusLoad(&buf, cerr.New(c, "x")); got == cerr.ExitOK {
			t.Errorf("failCorpusLoad(%s) = %d (ExitOK): a refused corpus would pass silently", c, got)
		}
	}
	var buf bytes.Buffer
	if got := failCorpusLoad(&buf, nil); got != cerr.ExitOK {
		t.Errorf("failCorpusLoad(nil) = %d, want ExitOK", got)
	}
}
