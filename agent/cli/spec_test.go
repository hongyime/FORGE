package cli

import (
	"reflect"
	"testing"
)

func TestKiroCLIAdapterArgv(t *testing.T) {
	spec, ok := LookupAdapter("kiro-cli")
	if !ok {
		t.Fatal("kiro-cli adapter is not registered")
	}
	got := turnArgv(spec, nil, "", "hello")
	want := []string{"chat", "--no-interactive", "--trust-tools=", "hello"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("argv = %v, want %v", got, want)
	}
}
