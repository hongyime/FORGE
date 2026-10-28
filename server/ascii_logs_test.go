package server

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

var logCallLine = regexp.MustCompile(`\blog\.(Printf|Print|Println|Fatalf|Fatal)\s*\(`)

// TestLogLinesAreASCII ratchets the operator-visible invariant: runtime log calls
// should be ASCII, because Windows consoles and captured stdout decode with a
// legacy code page and render CJK as "??". The baseline records today's debt per
// file; the test fails when any file grows, or when a file not in the baseline
// starts emitting non-ASCII. Lowering the baseline is always allowed.
func TestLogLinesAreASCII(t *testing.T) {
	baseline := readNonASCIIBaseline(t, filepath.Join("testdata", "nonascii_log_baseline.txt"))
	counts := countNonASCIILogLines(t)

	for path, got := range counts {
		want, known := baseline[path]
		if !known {
			t.Errorf("%s: emits %d non-ASCII log line(s) but is not in the baseline; write ASCII log text", path, got)
			continue
		}
		if got > want {
			t.Errorf("%s: non-ASCII log lines grew from %d to %d; keep new log text ASCII", path, want, got)
		}
	}
	for path, want := range baseline {
		if counts[path] == 0 && want > 0 {
			t.Logf("%s: now clean (%d lines fixed) - lower the baseline entry", path, want)
		}
	}
}

func readNonASCIIBaseline(t *testing.T, path string) map[string]int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open baseline: %v", err)
	}
	defer f.Close()
	out := map[string]int{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("malformed baseline line: %q", line)
		}
		n, convErr := strconv.Atoi(fields[1])
		if convErr != nil {
			t.Fatalf("malformed baseline count: %q", line)
		}
		out[fields[0]] = n
	}
	return out
}

func countNonASCIILogLines(t *testing.T) map[string]int {
	t.Helper()
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "references": true, "web": true,
		"dist": true, "out": true, ".next": true, ".omo": true, "data": true,
		"extract": true, "vendor": true,
	}
	counts := map[string]int{}
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), "../")
		for _, line := range strings.Split(string(src), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") || !logCallLine.MatchString(line) {
				continue
			}
			for _, r := range line {
				if r > unicode.MaxASCII {
					counts[rel]++
					break
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return counts
}
