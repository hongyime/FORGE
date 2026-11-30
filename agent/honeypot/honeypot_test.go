package honeypot

import "testing"

func TestAssessRealHostIsNotFlagged(t *testing.T) {
	v := Assess(Observation{Host: "app.example.com", Banners: []string{"nginx/1.24"}, OpenPorts: 3, LatencyMS: 40})
	if v.Flagged {
		t.Fatalf("normal host flagged: %+v", v)
	}
}

func TestAssessHoneypotBannerFlags(t *testing.T) {
	v := Assess(Observation{Host: "10.0.0.5", Banners: []string{"SSH-2.0-OpenSSH_7.4 (Kippo)"}})
	if !v.Flagged || v.Score < threshold {
		t.Fatalf("kippo banner not flagged: %+v", v)
	}
}

func TestAssessDefaultCredsFlags(t *testing.T) {
	v := Assess(Observation{Host: "ftp.example.com", DefaultCredsAccepted: true})
	if !v.Flagged {
		t.Fatalf("default creds not flagged: %+v", v)
	}
}

func TestAssessCombinedSignals(t *testing.T) {
	v := Assess(Observation{Host: "honeypot-01", OpenPorts: 600, LatencyMS: 12000})
	if !v.Flagged || len(v.Reasons) < 3 {
		t.Fatalf("combined signals not flagged: %+v", v)
	}
}

func TestAssessPortAndLatencyThresholds(t *testing.T) {
	for _, tc := range []struct {
		name string
		obs  Observation
		want int
	}{
		{"ports-below", Observation{OpenPorts: 99}, 0},
		{"ports-many", Observation{OpenPorts: 100}, 20},
		{"ports-implausible", Observation{OpenPorts: 500}, 30},
		{"latency-below", Observation{LatencyMS: 2999}, 0},
		{"latency-high", Observation{LatencyMS: 3000}, 20},
		{"latency-tarpit", Observation{LatencyMS: 10000}, 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Assess(tc.obs); got.Score != tc.want || got.Flagged != (tc.want >= threshold) {
				t.Fatalf("Assess(%+v) = %+v, want score %d", tc.obs, got, tc.want)
			}
		})
	}
}
