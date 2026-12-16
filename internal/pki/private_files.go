package pki

import (
	"os"
	"path/filepath"
)

// LockClientDir applies the same private directory and file locking policy
// as the CA store, without opening a CA or its state.
func LockClientDir(dir string) (*os.File, error) {
	if err := ensurePrivateDirectory(dir); err != nil {
		return nil, err
	}
	return lockStore(filepath.Join(dir, ".acme-lock"))
}

// OpenPrivate checks Unix file permissions or the Windows ACL before reading.
func OpenPrivate(path string) (*os.File, error) { return openStateFile(path) }
