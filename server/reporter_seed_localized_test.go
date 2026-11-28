package server

import "testing"

func TestReporterSeedLabelsLocalized(t *testing.T) {
	assertEnglishOutput(t, "reporter_name", reporterAgentName)
	assertEnglishOutput(t, "reporter_description", reporterAgentDescription)
}
