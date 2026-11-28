package server

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
)

// TestSkillZipErrorsLocalized guards the F3b skill_zip.go bundle: every user-facing
// skill-upload error response (fsUploadSkill surfaces these via
// writeErr(400, err.Error()), see server_mgmt.go) must be Korean, and no zip-method
// display name may stay Chinese. Reverting any of these literals to Chinese fails here.
func TestSkillZipErrorsLocalized(t *testing.T) {
	// Message constants rendered with sample arguments.
	assertEnglishOutput(t, "errSkillZipParse",
		fmt.Errorf(errSkillZipParse, fmt.Errorf("boom")).Error())
	assertEnglishOutput(t, "errSkillZipEncrypted",
		fmt.Sprintf(errSkillZipEncrypted, "demo/SKILL.md"))
	assertEnglishOutput(t, "errSkillZipUnsupported",
		fmt.Sprintf(errSkillZipUnsupported, "LZMA", 14, "demo/SKILL.md"))

	// A non-zip upload must reach the user as a Korean hint, not a raw stdlib error.
	if _, err := newSkillZipReader([]byte("this is not a zip archive")); err == nil {
		t.Fatal("\uBE44-zip \uC785\uB825\uC740 \uC624\uB958\uB97C \uBC18\uD658\uD574\uC57C \uD569\uB2C8\uB2E4")
	} else {
		assertEnglishOutput(t, "newSkillZipReader", err.Error())
		if !strings.Contains(err.Error(), "zip") {
			t.Fatalf("parse error = %q, want a zip-format hint", err.Error())
		}
	}

	// No zip-method display name may carry a Chinese Han ideograph; the two
	// translated ones (AES, unknown fallback) must be Korean.
	for m, name := range zipMethodNames {
		for _, r := range name {
			if unicode.Is(unicode.Han, r) {
				t.Fatalf("zipMethodNames[%d] = %q \uC5D0 \uC911\uAD6D\uC5B4 \uD55C\uC790\uAC00 \uB0A8\uC544 \uC788\uC2B5\uB2C8\uB2E4", m, name)
			}
		}
	}
	assertEnglishOutput(t, "zipMethodName(AES)", zipMethodName(zipMethodAES))
	assertEnglishOutput(t, "zipMethodName(unknown)", zipMethodName(0xffff))
}
