// SPDX-License-Identifier: GPL-3.0-or-later

//go:build ignore

// Local release signing tool. Never export the signing key into a checkout.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/xalanawer/net-bridge/internal/update"
	"golang.org/x/sys/windows"
)

func protect(data []byte, encrypt bool) ([]byte, error) {
	if len(data) == 0 || len(data) > 4096 {
		return nil, errors.New("invalid key file")
	}
	src := windows.DataBlob{Data: &data[0], Size: uint32(len(data))}
	var dest windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&src, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &dest)
	} else {
		err = windows.CryptUnprotectData(&src, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &dest)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(dest.Data))))
	raw := unsafe.Slice(dest.Data, dest.Size)
	defer clear(raw)
	return append([]byte(nil), raw...), nil
}

func writeNew(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	return errors.Join(writeErr, f.Sync(), f.Close())
}

func sign() error {
	initKey := flag.Bool("init", false, "create a new signing identity for a fork, never overwrite")
	ver := flag.String("version", "", "stable version X.Y.Z")
	src := flag.String("zip", "", "verified portable ZIP")
	dir := flag.String("out", "", "new output directory")
	flag.Parse()
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	keyFile := filepath.Join(cache, "NetBridgeReleaseSigning", "windows-ed25519.dpapi")
	const pubFile = "update_key.pub"
	if *initKey {
		if _, err := os.Lstat(pubFile); !errors.Is(err, os.ErrNotExist) {
			return errors.New("public key already exists")
		}
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		defer clear(key)
		blob, err := protect(key.Seed(), true)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(keyFile), 0700); err != nil {
			return err
		}
		if err := writeNew(keyFile, blob); err != nil {
			return err
		}
		return writeNew(pubFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"))
	}
	if *dir == "" || *src == "" || *ver == "" {
		return errors.New("specify -version, -zip and -out")
	}
	pub, err := os.ReadFile(pubFile)
	if err != nil {
		return err
	}
	blob, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	seed, err := protect(blob, false)
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("cannot unlock signing key")
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	if strings.TrimSpace(string(pub)) != base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) {
		return errors.New("signing identity differs from pinned public key")
	}
	data, err := os.ReadFile(*src)
	if err != nil {
		return err
	}
	sig, err := update.Sign(key, *ver, data)
	if err != nil {
		return err
	}
	if err = os.Mkdir(*dir, 0700); err != nil {
		return err
	}
	if err = writeNew(filepath.Join(*dir, update.ArchiveName), data); err != nil {
		return err
	}
	if err = writeNew(filepath.Join(*dir, update.SignatureName), sig); err != nil {
		return err
	}
	if _, err = update.Verify(key.Public().(ed25519.PublicKey), sig, data); err != nil {
		return err
	}
	fmt.Println("Signed and verified Windows update", *ver)
	return nil
}

func main() {
	if err := sign(); err != nil {
		log.Fatal(err)
	}
}
