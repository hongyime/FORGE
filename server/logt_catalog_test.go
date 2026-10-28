package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// TestLogLinesDoNotUseLogT pins the English-only runtime policy: operator-visible
// log text is a literal English string, never a Korean catalogue key. A
// reintroduced logT call would silently bring back "??" on legacy consoles and in
// captured stdout, which the ASCII ratchet alone cannot catch (the key is Hangul in
// source, not necessarily in the emitted string).
func TestLogLinesDoNotUseLogT(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var offenders []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "logT" {
				offenders = append(offenders, fset.Position(call.Pos()).String())
			}
			return true
		})
	}
	if len(offenders) > 0 {
		t.Fatalf("log lines must be literal English, not logT catalogue keys: %v", offenders)
	}
}
