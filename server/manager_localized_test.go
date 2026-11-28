package server

import "testing"

//

func TestSetWorkersErrorLocalized(t *testing.T) {
	err := (&Manager{}).SetWorkers(0)
	if err == nil {
		t.Fatal("\uC6CC\uD06C \uC5D0\uC774\uC804\uD2B8 \uC218 0 \uC740 \uAC70\uBD80\uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4")
	}
	assertEnglishOutput(t, "set_workers_nonpositive", err.Error())
}
