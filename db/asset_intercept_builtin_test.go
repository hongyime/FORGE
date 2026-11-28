package db

import (
	"fmt"
	"testing"
	"time"
)

func TestRemoveBuiltinAssetInterceptRulesKeepsOperatorRules(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()

	suffix := time.Now().UnixNano()
	builtinPattern := fmt.Sprintf("builtin-remove-%d", suffix)
	operatorPattern := fmt.Sprintf("operator-keep-%d", suffix)
	var builtinID, operatorID int64
	if err := d.QueryRow(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (true, 'fuzzy_domain', $1, 'builtin', true) RETURNING id`, builtinPattern).Scan(&builtinID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (true, 'fuzzy_domain', $1, 'operator', false) RETURNING id`, operatorPattern).Scan(&operatorID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM asset_intercept_rules WHERE id IN ($1,$2)`, builtinID, operatorID)
	})

	if err := d.removeBuiltinAssetInterceptRules(); err != nil {
		t.Fatal(err)
	}
	var builtinExists, operatorExists bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM asset_intercept_rules WHERE id=$1)`, builtinID).Scan(&builtinExists); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM asset_intercept_rules WHERE id=$1)`, operatorID).Scan(&operatorExists); err != nil {
		t.Fatal(err)
	}
	if builtinExists {
		t.Fatal("built-in rule survived removal")
	}
	if !operatorExists {
		t.Fatal("operator-created rule must not be deleted")
	}
}
