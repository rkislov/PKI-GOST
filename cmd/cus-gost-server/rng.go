package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// rng-check and rng-mix run separately from the CA. Neither changes the
// selected driver, replaces crypto/rand nor credits unverified entropy.
func hardwareRandom(command string, args []string) error {
	if runtime.GOOS != "linux" {
		return errors.New("hw_random доступен только на Linux")
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	expected := flags.String("source", "", "exact Linux hw_random driver name")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *expected == "" || *expected == "none" {
		return errors.New("укажите ожидаемое имя rng_current через --source")
	}
	current := func() error {
		raw, err := os.ReadFile("/sys/class/misc/hw_random/rng_current")
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(raw)) != *expected {
			return errors.New("выбран другой источник hw_random")
		}
		return nil
	}
	if err := current(); err != nil {
		return err
	}
	f, err := os.OpenFile("/dev/hwrng", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, e := f.Stat(); e != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return errors.New("ожидалось символьное устройство /dev/hwrng")
	}
	sample := make([]byte, 64)
	defer clear(sample)
	deadline := time.Now().Add(4 * time.Second)
	for n := 0; n < len(sample); {
		count, e := syscall.Read(int(f.Fd()), sample[n:])
		if count > 0 {
			n += count
		}
		if e != nil && !errors.Is(e, syscall.EAGAIN) && !errors.Is(e, syscall.EINTR) {
			return e
		}
		if time.Now().After(deadline) {
			return errors.New("таймаут чтения /dev/hwrng")
		}
		if count <= 0 {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if err = current(); err != nil {
		return err
	}
	if err = checkSample(sample); err != nil {
		return err
	}
	if command == "rng-check" {
		fmt.Printf("hw_random: %s, 64 байта прочитаны, без записи в пул\n", *expected)
		return nil
	}
	pool, err := os.OpenFile("/dev/urandom", os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer pool.Close()
	if fi, e := pool.Stat(); e != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return errors.New("ожидалось символьное устройство /dev/urandom")
	}
	n, err := pool.Write(sample)
	if err != nil {
		return err
	}
	if n != len(sample) {
		return io.ErrShortWrite
	}
	fmt.Printf("hw_random: %s, в системный пул добавлено %d байт\n", *expected, n)
	return nil
}

// Basic stuck-source check only. This is not a statistical health test.
func checkSample(b []byte) error {
	if len(b) != 64 {
		return io.ErrUnexpectedEOF
	}
	for i := 0; i < len(b); i += 16 {
		block := b[i : i+16]
		if bytes.Count(block, block[:1]) == 16 || i >= 16 && bytes.Equal(block, b[i-16:i]) {
			return errors.New("обнаружен повторяющийся блок ДСЧ, данные отброшены")
		}
	}
	return nil
}
