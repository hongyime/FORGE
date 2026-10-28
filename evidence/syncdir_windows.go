//go:build windows

package evidence

// syncDir is a no-op on Windows: NTFS has no directory-fsync primitive, and
// FlushFileBuffers on a directory handle opened read-only fails with
// "Access is denied". The rename durability this guards on POSIX is already
// covered by the file-level Sync() performed on the body itself.
func syncDir(dir string) error { return nil }
