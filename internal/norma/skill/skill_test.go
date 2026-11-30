package skill

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/internal/norma/llm"
)

func TestParseFrontmatterAndLists(t *testing.T) {
	sk := parse(`---
name: deploy
description: "deploy: safely"
license: MIT
compatibility: forge
when_to_use: release work
mcps: [github, "docs"]
---
# Do it
`)
	if sk.Name != "deploy" || sk.Description != "deploy: safely" || sk.License != "MIT" || sk.Compatibility != "forge" || sk.WhenToUse != "release work" || strings.Join(sk.MCPs, ",") != "github,docs" || sk.Instructions != "# Do it" {
		t.Fatalf("parse() = %#v", sk)
	}
	if got := parse("plain instructions"); got.Name != "" || got.Instructions != "plain instructions" {
		t.Fatalf("plain parse = %#v", got)
	}
	if got := parseList(` [ "one", two, , 'three' ] `); strings.Join(got, ",") != "one,two,three" {
		t.Fatalf("parseList() = %#v", got)
	}
}

func TestRegistryToolInvocation(t *testing.T) {
	r := NewRegistry(Skill{Name: "first", Description: "first skill", Instructions: "use ${SKILL_DIR}", Dir: "/skills/first"})
	r.Add(Skill{Name: "second", WhenToUse: "legacy skill", Instructions: "second"})
	r.Add(Skill{Name: "first", Description: "replacement", Instructions: "replacement"})
	if got := r.List(); len(got) != 2 || got[0].Instructions != "replacement" || strings.Join(r.names(), ",") != "first,second" {
		t.Fatalf("registry contents = %#v / %v", got, r.names())
	}
	var invoked string
	r.OnInvoke = func(s Skill) string { invoked = s.Name; return "unlocked" }
	res, err := r.Tool().Call(context.Background(), json.RawMessage(`{"name":"first","args":"focus"}`), nil)
	if err != nil || res.IsError || invoked != "first" || !strings.Contains(res.Flatten(), "unlocked") || len(res.Extra) != 1 {
		t.Fatalf("Skill result = %#v, %v; invoked=%q", res, err, invoked)
	}
	name, ok := llm.SkillInvocationName(res.Extra[0])
	if !ok || name != "first" || !strings.Contains(res.Extra[0].Text(), "focus") || !strings.Contains(res.Extra[0].Text(), "replacement") {
		t.Fatalf("skill guidance = %#v", res.Extra)
	}
	res, err = r.Tool().Call(context.Background(), json.RawMessage(`{"name":"missing"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), `unknown skill "missing"`) || !strings.Contains(res.Flatten(), "first, second") {
		t.Fatalf("unknown Skill result = %#v, %v", res, err)
	}
}

func TestListingBudgetAndLoadDir(t *testing.T) {
	r := NewRegistry(Skill{Name: "long", Description: strings.Repeat("x", maxSkillDescChars+1)})
	if got := r.listing(); !strings.Contains(got, strings.Repeat("x", maxSkillDescChars)+"...") {
		t.Fatalf("long description was not clipped: %q", got)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bare.md"), []byte("---\nname: bare\ndescription: bare skill\n---\nbody"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nested", "SKILL.md"), []byte("---\ndescription: nested skill\nmcp: alpha, beta\n---\nnested body"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "ignored"), 0o700); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	bare, ok := loaded.Get("bare")
	if !ok || bare.Dir != dir || bare.Instructions != "body" {
		t.Fatalf("bare skill = %#v, ok=%v", bare, ok)
	}
	nested, ok := loaded.Get("nested")
	if !ok || nested.Dir != filepath.Join(dir, "nested") || strings.Join(nested.MCPs, ",") != "alpha,beta" {
		t.Fatalf("nested skill = %#v, ok=%v", nested, ok)
	}
	if _, err := LoadDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("LoadDir missing directory succeeded")
	}
}
