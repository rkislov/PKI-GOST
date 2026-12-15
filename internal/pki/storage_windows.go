package pki

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func securityUser() (*windows.SID, error) {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return tokenUser.User.Sid, nil
}

func privateDescriptor(directory bool) (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := securityUser()
	if err != nil {
		return nil, err
	}
	inherit := ""
	if directory {
		inherit = "OICI"
	}
	return windows.SecurityDescriptorFromString("O:" + user.String() + "D:P(A;" + inherit + ";FA;;;" + user.String() +
		")(A;" + inherit + ";FA;;;SY)(A;" + inherit + ";FA;;;BA)")
}

func privateAttributes(directory bool) (*windows.SecurityAttributes, error) {
	sd, err := privateDescriptor(directory)
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

func createPrivateDirectory(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := privateAttributes(true)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(name, attrs)
}

func makeAuthorityDirectory(parent string) (string, error) {
	path := filepath.Join(parent, "ca-"+rand.Text())
	return path, createPrivateDirectory(path)
}

func ensurePrivateDirectory(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := createPrivateDirectory(path); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return err
		}
	}
	return checkDirectory(path, true)
}

func verifyACL(sd *windows.SECURITY_DESCRIPTOR, private bool) error {
	user, err := securityUser()
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(user) {
		return errors.New("владельцем должен быть текущий пользователь Windows")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("требуется ограниченный список доступа Windows")
	}
	// Administrators and SYSTEM can service the machine. Private objects must
	// grant no rights to other identities, and public ones may grant only read access.
	const fileDeleteChild = 0x40
	const modify = windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.FILE_WRITE_DATA |
		windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES |
		fileDeleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		switch ace.Header.AceType {
		case 1: // ACCESS_DENIED_ACE_TYPE
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if sid.Equals(user) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
				continue
			}
			if !private && ace.Mask&modify == 0 {
				continue
			}
		}
		return errors.New("права Windows разрешают доступ посторонним пользователям")
	}
	return nil
}

func checkDirectory(path string, private bool) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(name)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("ожидается обычный каталог Windows")
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if err := verifyACL(sd, private); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func checkPublicDir(path string) error { return checkDirectory(path, false) }

func openStateFile(path string) (*os.File, error) {
	file, err := openWindowsFile(path, windows.GENERIC_READ|windows.READ_CONTROL, windows.OPEN_EXISTING)
	if err != nil {
		return nil, err
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err == nil {
		err = verifyACL(sd, true)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func openReadFile(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("выберите обычный файл")
	}
	return os.Open(path)
}

func openWindowsFile(path string, access, create uint32) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, create, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		windows.CloseHandle(handle)
		return nil, errors.New("ожидается обычный файл Windows")
	}
	return os.NewFile(uintptr(handle), path), nil
}

func lockStore(path string) (*os.File, error) {
	file, err := openWindowsFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.OPEN_ALWAYS)
	if err != nil {
		return nil, err
	}
	err = windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, new(windows.Overlapped))
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("каталог УЦ уже открыт или недоступен: %w", err)
	}
	return file, nil
}

func lockPublication(path string) (*os.File, error) {
	return lockStore(filepath.Join(path, ".cus-gost.lock"))
}

func replaceFile(from, to string) error {
	a, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	b, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(a, b, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func createTempFile(dir, prefix string, mode os.FileMode) (*os.File, error) {
	if mode.Perm()&0077 != 0 {
		return os.CreateTemp(dir, prefix+"*")
	}
	return createPrivateFile(filepath.Join(dir, prefix+rand.Text()))
}

func createPrivateFile(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	attrs, err := privateAttributes(false)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, attrs, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}

// MoveFileEx with WRITE_THROUGH persists the replacement on Windows.
func syncDirectory(string) error { return nil }
