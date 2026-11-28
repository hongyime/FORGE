package server

import "testing"

//

func TestSetWorkersErrorLocalized(t *testing.T) {
	err := (&Manager{}).SetWorkers(0)
	if err == nil {
		t.Fatal("워크 에이전트 수 0 은 거부되어야 합니다")
	}
	assertEnglishOutput(t, "set_workers_nonpositive", err.Error())
}
