//go:build !windows

package pki

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func ensurePrivateDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 || !ok || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("каталог УЦ должен принадлежать текущему пользователю и иметь права 0700")
	}
	return nil
}

func makeAuthorityDirectory(parent string) (string, error) {
	return os.MkdirTemp(parent, "ca-")
}

func openStateFile(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0) {
		err = errors.New("state.json должен быть обычным файлом с правами 0600")
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func openReadFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

func lockStore(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	file, err = flock(file)
	if err != nil {
		return nil, fmt.Errorf("каталог УЦ уже открыт или недоступен: %w", err)
	}
	return file, nil
}

func flock(file *os.File) (*os.File, error) {
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func lockPublication(path string) (*os.File, error) {
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return flock(dir)
}

func checkPublicDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || owner.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("каталог %s должен принадлежать текущему пользователю и разрешать запись только владельцу", path)
	}
	return nil
}

func replaceFile(from, to string) error { return os.Rename(from, to) }

func createTempFile(dir, prefix string, mode os.FileMode) (*os.File, error) {
	file, err := os.CreateTemp(dir, prefix+"*")
	if err != nil {
		return nil, err
	}
	if mode.Perm() != 0600 {
		if err := file.Chmod(mode); err != nil {
			file.Close()
			os.Remove(file.Name())
			return nil, err
		}
	}
	return file, nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func createPrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}
