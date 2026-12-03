package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestToolGate keeps every server/*tool.go file accounted for: it is either
// referenced by production typed_*.go / tactical_*.go code, or it is named in
// the test-only allowlist below. A new tool file with no caller and no allowlist
// entry fails this test. The allowlist is the current set of tool files that have
// no such caller; it is not a license to add new tools.
//
// toolGateAllowlist and toolGateFiles together freeze the file set that existed
// before this feature (Requirement 15.5): the glob must equal toolGateFiles, so a
// removed, renamed, or added tool file is caught here.
var toolGateAllowlist = map[string]bool{
	"adadvancedtool.go":       true,
	"bloodalchemytool.go":     true,
	"cloudenum_azure_tool.go": true,
	"cloudenum_gcp_tool.go":   true,
	"customtool.go":           true,
	"edrcoveragetool.go":      true,
	"k8sreview_tool.go":       true,
	"peripheraltool.go":       true,
	"softethertool.go":        true,
	"tortool.go":              true,
	"trustgraphtool.go":       true,
	"tunneltool.go":           true,
	"webshelltool.go":         true,
}

// toolGateFiles is every server/*tool.go that exists. The allowlist plus the
// referenced files (payloadtool.go, samltool.go) must cover exactly this set.
var toolGateFiles = []string{
	"adadvancedtool.go",
	"bloodalchemytool.go",
	"cloudenum_azure_tool.go",
	"cloudenum_gcp_tool.go",
	"customtool.go",
	"edrcoveragetool.go",
	"k8sreview_tool.go",
	"payloadtool.go",
	"peripheraltool.go",
	"samltool.go",
	"softethertool.go",
	"tortool.go",
	"trustgraphtool.go",
	"tunneltool.go",
	"webshelltool.go",
}

func TestToolGate(t *testing.T) {
	tools, err := filepath.Glob("*tool.go")
	if err != nil {
		t.Fatalf("glob tool files: %v", err)
	}
	sort.Strings(tools)

	// The file set must match the frozen list exactly.
	gotBases := make([]string, 0, len(tools))
	for _, f := range tools {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		gotBases = append(gotBases, filepath.Base(f))
	}
	if strings.Join(gotBases, ",") != strings.Join(toolGateFiles, ",") {
		t.Fatalf("server/*tool.go file set changed\n got:  %v\n want: %v", gotBases, toolGateFiles)
	}

	callerIdents := productionCallerIdents(t)

	for _, base := range gotBases {
		names := toolDeclNames(t, base)
		referenced, hit := false, ""
		for n := range names {
			if callerIdents[n] {
				referenced, hit = true, n
				break
			}
		}
		if referenced {
			if toolGateAllowlist[base] {
				t.Errorf("%s is in the allowlist but is referenced by production code (via %q); remove it from the allowlist", base, hit)
			}
			continue
		}
		if !toolGateAllowlist[base] {
			t.Errorf("%s has no production typed_/tactical_ caller and is not in the test-only allowlist", base)
		}
	}

	// Every allowlist entry must still be a real tool file.
	for base := range toolGateAllowlist {
		found := false
		for _, g := range gotBases {
			if g == base {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("allowlist entry %s is not a current server/*tool.go file", base)
		}
	}
}

// productionCallerIdents collects every identifier used in non-test
// server/typed_*.go and server/tactical_*.go files.
func productionCallerIdents(t *testing.T) map[string]bool {
	t.Helper()
	ids := map[string]bool{}
	for _, pat := range []string{"typed_*.go", "tactical_*.go"} {
		files, err := filepath.Glob(pat)
		if err != nil {
			t.Fatalf("glob %s: %v", pat, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			fset := token.NewFileSet()
			parsed, err := parser.ParseFile(fset, f, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", f, err)
			}
			ast.Inspect(parsed, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					ids[id.Name] = true
				}
				return true
			})
		}
	}
	return ids
}

// toolDeclNames returns the top-level declared names of a tool file (functions,
// methods, types, consts, and vars), excluding init and the blank identifier.
func toolDeclNames(t *testing.T, path string) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	names := map[string]bool{}
	for _, d := range f.Decls {
		switch x := d.(type) {
		case *ast.FuncDecl:
			if x.Name.Name != "init" {
				names[x.Name.Name] = true
			}
		case *ast.GenDecl:
			for _, s := range x.Specs {
				switch sp := s.(type) {
				case *ast.TypeSpec:
					names[sp.Name.Name] = true
				case *ast.ValueSpec:
					for _, n := range sp.Names {
						if n.Name != "_" {
							names[n.Name] = true
						}
					}
				}
			}
		}
	}
	return names
}
