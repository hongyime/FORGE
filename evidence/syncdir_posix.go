//go:build !windows

package evidence

import "os"

// syncDir flushes a directory to durable storage so a just-renamed entry
// survives a crash. POSIX only -- see syncdir_windows.go for the Windows no-op.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
