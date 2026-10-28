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
