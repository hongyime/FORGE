package server

import (
	"time"
)

// campaignCTCertificate is the small crt.sh response subset needed for ranking.
// EntryTimestamp is CT's first observed time for this certificate record.
type campaignCTCertificate struct {
	ID             string
	EntryTimestamp string
}

func campaignCTFirstSeen(rows []campaignCTCertificate) map[string]time.Time {
	first := make(map[string]time.Time, len(rows))
	for _, row := range rows {
		seen, err := time.Parse("2006-01-02 15:04:05.999999-07", row.EntryTimestamp)
		if err != nil {
			seen, err = time.Parse(time.RFC3339, row.EntryTimestamp)
		}
		if err != nil || row.ID == "" {
			continue
		}
		if current, ok := first[row.ID]; !ok || seen.Before(current) {
			first[row.ID] = seen.UTC()
		}
	}
	return first
}

// campaignFreshnessFacts turns stored RDAP registration and CT observations
// into ranker inputs. Fetching remains in the existing bounded connector path.
func campaignFreshnessFacts(registeredAt time.Time, certificates []campaignCTCertificate, now time.Time) campaignReconFacts {
	facts := campaignReconFacts{}
	if !registeredAt.IsZero() && !registeredAt.After(now) {
		facts.RegistrationAge = now.Sub(registeredAt)
		facts.RegistrationKnown = true
	}
	for _, seen := range campaignCTFirstSeen(certificates) {
		if facts.CertificateFirstSeen.IsZero() || seen.Before(facts.CertificateFirstSeen) {
			facts.CertificateFirstSeen = seen
		}
	}
	return facts
}
