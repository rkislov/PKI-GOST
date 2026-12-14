package deployment

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"strings"
	"syscall"
)

func ReadPrivateJSON(path string, target any) error {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) ||
		!info.Mode().IsRegular() || info.Mode().Perm()&0027 != 0 || info.Size() > 1<<20 {
		return errors.New("конфигурация должна быть обычным файлом до 1 МиБ с правами 0600 или 0640")
	}
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("в файле должен быть ровно один объект JSON")
	}
	return nil
}

func HTTPS(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, " \t\r\n") {
		return nil, errors.New("требуется HTTPS URL без учётных данных, query и fragment")
	}
	return u, nil
}
