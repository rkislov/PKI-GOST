package main

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestRNGAndEAB(t *testing.T) {
	b := make([]byte, 64)
	rand.Read(b)
	if checkSample(b) != nil || checkSample(b[:63]) == nil || checkSample(bytes.Repeat([]byte{0}, 64)) == nil {
		t.Fatal("invalid sample check")
	}
	copy(b[16:], b[:16])
	if checkSample(b) == nil {
		t.Fatal("repeated block accepted")
	}
	f := filepath.Join(t.TempDir(), "eab.json")
	if err := createEAB([]string{"--out", f}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(f)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("wrong file permissions")
	}
	if createEAB([]string{"--out", f}) == nil {
		t.Fatal("overwrote EAB")
	}
}
