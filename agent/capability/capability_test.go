package capability

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDefault(t *testing.T) {
	d := Default()
	if d.Noise != 3 {
		t.Errorf("Noise = %d, want 3", d.Noise)
	}
	if d.Entry != EntryNone {
		t.Errorf("Entry = %q, want %q", d.Entry, EntryNone)
	}
	if !d.Reversible {
		t.Error("Reversible = false, want true")
	}
	if len(d.Produces) != 0 || len(d.Preconditions) != 0 {
		t.Errorf("Produces/Preconditions = %v/%v, want empty", d.Produces, d.Preconditions)
	}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name string
		meta Meta
		want string
	}{
		{"zero value", Meta{}, ""},
		{"defaults", Default(), ""},
		{"noise low bound", Meta{Noise: 0}, ""},
		{"noise high bound", Meta{Noise: 5}, ""},
		{"noise negative", Meta{Noise: -1}, "noise -1 out of range 0..5"},
		{"noise too high", Meta{Noise: 6}, "noise 6 out of range 0..5"},
		{"entry none", Meta{Entry: EntryNone}, ""},
		{"entry ssrf", Meta{Entry: EntrySSRF}, ""},
		{"entry code-exec", Meta{Entry: EntryCodeExec}, ""},
		{"entry low-priv-creds", Meta{Entry: EntryLowPrivCreds}, ""},
		{"entry admin", Meta{Entry: EntryAdmin}, ""},
		{"entry bogus", Meta{Entry: "bogus"}, `unknown entry "bogus"`},
		{"produces creds", Meta{Produces: []string{ProduceCreds}}, ""},
		{"produces foothold", Meta{Produces: []string{ProduceFoothold}}, ""},
		{"produces data", Meta{Produces: []string{ProduceData}}, ""},
		{"produces persistence", Meta{Produces: []string{ProducePersistence}}, ""},
		{"produces all", Meta{Produces: []string{ProduceCreds, ProduceFoothold, ProduceData, ProducePersistence}}, ""},
		{"produces bogus", Meta{Produces: []string{ProduceCreds, "bogus"}}, `unknown produces value "bogus"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.meta.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestApplyDefaults(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want Meta
	}{
		{
			name: "all omitted",
			yaml: "id: a\n",
			want: Default(),
		},
		{
			name: "explicit zero values survive",
			yaml: "id: a\nnoise: 0\nreversible: false\n",
			want: Meta{Noise: 0, Entry: EntryNone, Reversible: false},
		},
		{
			name: "explicit values survive",
			yaml: "id: a\nnoise: 5\nentry: admin\nproduces: [creds]\nreversible: false\npreconditions: [has_url]\n",
			want: Meta{
				Noise:         5,
				Entry:         EntryAdmin,
				Produces:      []string{"creds"},
				Reversible:    false,
				Preconditions: []string{"has_url"},
			},
		},
		{
			name: "empty produces is explicit",
			yaml: "id: a\nproduces: []\n",
			want: Meta{Noise: 3, Entry: EntryNone, Produces: []string{}, Reversible: true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var root yaml.Node
			if err := yaml.Unmarshal([]byte(tc.yaml), &root); err != nil {
				t.Fatal(err)
			}
			var m Meta
			if err := root.Content[0].Decode(&m); err != nil {
				t.Fatal(err)
			}
			m.ApplyDefaults(root.Content[0])
			if m.Noise != tc.want.Noise || m.Entry != tc.want.Entry || m.Reversible != tc.want.Reversible {
				t.Fatalf("Meta = %+v, want %+v", m, tc.want)
			}
			if len(m.Produces) != len(tc.want.Produces) {
				t.Fatalf("Produces = %v, want %v", m.Produces, tc.want.Produces)
			}
			if len(m.Preconditions) != len(tc.want.Preconditions) {
				t.Fatalf("Preconditions = %v, want %v", m.Preconditions, tc.want.Preconditions)
			}
		})
	}
}

func TestApplyDefaultsNilNode(t *testing.T) {
	var m Meta
	m.ApplyDefaults(nil)
	if m.Noise != 3 || m.Entry != EntryNone || !m.Reversible || m.Produces != nil || m.Preconditions != nil {
		t.Fatalf("Meta = %+v, want defaults", m)
	}
}
