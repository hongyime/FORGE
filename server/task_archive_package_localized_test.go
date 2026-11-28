package server

import (
	"os"
	"path/filepath"
	"testing"
)

//

//

func TestTaskArchiveStagedAndOriginalCoexistErrorLocalized(t *testing.T) {
	dataDir := t.TempDir()
	archivePath := taskArchivePath(dataDir, 21, "42")
	if err := os.MkdirAll(filepath.Dir(archivePath), archiveDirMode); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(archivePath, []byte("original"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	staged := archivePath + ".deleting-21"
	if err := os.WriteFile(staged, []byte("archive"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	_, moved, err := stageTaskArchivePackageDelete(archivePath, 21)
	if err == nil {
		t.Fatalf("\uC6D0\uBCF8\uACFC \uC0AD\uC81C \uC784\uC2DC \uD30C\uC77C\uC774 \uACF5\uC874\uD558\uBA74 \uC624\uB958\uAC00 \uBC18\uD658\uB418\uC5B4\uC57C \uD569\uB2C8\uB2E4 (moved=%v)", moved)
	}
	if moved {
		t.Fatal("\uACF5\uC874 \uBAA8\uC21C \uC0C1\uD0DC\uC5D0\uC11C\uB294 moved \uAC00 true \uAC00 \uB418\uC5B4\uC11C\uB294 \uC548 \uB429\uB2C8\uB2E4")
	}
	assertEnglishOutput(t, "staged_and_original_coexist", err.Error())
}
