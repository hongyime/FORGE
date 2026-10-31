package server

import "testing"

func TestAutoProvisionStatusReason(t *testing.T) {
	tests := []struct {
		name      string
		disabled  bool
		hasEnvKey bool
		profiles  int
		want      autoProvisionStatus
	}{
		{
			name:      "disabled wins over env key and profiles",
			disabled:  true,
			hasEnvKey: true,
			profiles:  3,
			want:      autoProvisionStatus{Skipped: true, Reason: "disabled", ProfileCount: 3},
		},
		{
			name:      "environment key skips before profiles",
			hasEnvKey: true,
			profiles:  2,
			want:      autoProvisionStatus{Skipped: true, Reason: "env_key", ProfileCount: 2},
		},
		{
			name:     "existing profiles skip",
			profiles: 1,
			want:     autoProvisionStatus{Skipped: true, Reason: "profiles_exist", ProfileCount: 1},
		},
		{
			name: "nothing configured stays eligible",
			want: autoProvisionStatus{ProfileCount: 0},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := autoProvisionInfo(tc.disabled, tc.hasEnvKey, tc.profiles)
			if got != tc.want {
				t.Fatalf("autoProvisionInfo() = %+v, want %+v", got, tc.want)
			}
		})
	}
}
