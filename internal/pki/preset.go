package pki

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

type Preset struct {
	ExtendedKeyUsages []string `json:",omitempty"`
	Name              string
	Algorithm         Algorithm
	Profile           Profile
	Days              int
	SAN               string
}

// ServicePresets are built in so they are available in existing workspaces.
func ServicePresets() []Preset {
	const days = 30
	return []Preset{
		{Name: "nginx · сервер TLS · RSA", Profile: Server, Algorithm: RSA, Days: days},
		{Name: "nginx · сервер TLS · ECDSA", Profile: Server, Algorithm: ECDSA, Days: days},
		{Name: "nginx · сервер TLS · ГОСТ 256", Profile: Server, Algorithm: GOST, Days: days},
		{Name: "nginx · клиент mTLS · RSA", Profile: Client, Algorithm: RSA, Days: days},
		{Name: "nginx · клиент mTLS · ECDSA", Profile: Client, Algorithm: ECDSA, Days: days},
		{Name: "nginx · клиент mTLS · ГОСТ 256", Profile: Client, Algorithm: GOST, Days: days},
		{Name: "OpenVPN · сервер · RSA", Profile: Server, Algorithm: RSA, Days: days},
		{Name: "OpenVPN · сервер · ECDSA", Profile: Server, Algorithm: ECDSA, Days: days},
		{Name: "OpenVPN · клиент · RSA", Profile: Client, Algorithm: RSA, Days: days},
		{Name: "OpenVPN · клиент · ECDSA", Profile: Client, Algorithm: ECDSA, Days: days},
		{Name: "nginx · сервер TLS · ГОСТ 512", Profile: Server, Algorithm: GOST512, Days: days},
		{Name: "nginx · клиент mTLS · ГОСТ 512", Profile: Client, Algorithm: GOST512, Days: days},
	}
}

func (w *Workspace) Presets() []Preset { return w.presets }

func (w *Workspace) readPresets() error {
	data, err := readFile(filepath.Join(w.dir, "presets.json"), 256*1024)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(data, &w.presets)
}

func (w *Workspace) SavePreset(previous string, item Preset) error {
	item.Name = strings.TrimSpace(item.Name)
	if item.Name == "" || len([]rune(item.Name)) > 72 || strings.ContainsFunc(item.Name, unicode.IsControl) {
		return errors.New("укажите название пресета длиной до 72 символов")
	}
	if item.Algorithm != GOST && item.Algorithm != GOST512 && item.Algorithm != RSA && item.Algorithm != ECDSA {
		return errors.New("выберите алгоритм ключа")
	}
	if item.Days < 1 || item.Days > 397 {
		return errors.New("укажите срок от 1 до 397 дней")
	}
	usages, _, err := parseEKU(DefaultEKU(item.Profile, item.ExtendedKeyUsages))
	if err != nil {
		return err
	}
	item.ExtendedKeyUsages = usages
	item.Profile = UsageProfile(usages)
	names, err := ParseNames(item.SAN)
	if err != nil {
		return err
	}
	if !AllowsSAN(usages) && names.String() != "" {
		return checkUsageSAN(usages, names)
	}
	item.SAN = names.String()
	next := append([]Preset(nil), w.presets...)
	index := -1
	for i, value := range next {
		if value.Name == previous {
			index = i
		} else if strings.EqualFold(value.Name, item.Name) {
			return errors.New("пресет с таким названием уже существует")
		}
	}
	if previous != "" && index < 0 {
		return errors.New("пресет отсутствует")
	}
	if index < 0 {
		next = append(next, item)
	} else {
		next[index] = item
	}
	return w.writePresets(next)
}

func (w *Workspace) DeletePreset(name string) error {
	for i, item := range w.presets {
		if item.Name == name {
			next := append(append([]Preset(nil), w.presets[:i]...), w.presets[i+1:]...)
			return w.writePresets(next)
		}
	}
	return errors.New("пресет отсутствует")
}

func (w *Workspace) writePresets(next []Preset) error {
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err := Save(filepath.Join(w.dir, "presets.json"), data); err != nil {
		return err
	}
	w.presets = next
	return nil
}
