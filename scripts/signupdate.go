// SPDX-License-Identifier: GPL-3.0-or-later

//go:build ignore

// Local release signing tool. Never export the signing key into a checkout.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"time"
	"unsafe"

	"github.com/xalanawer/net-bridge/internal/update"
	"golang.org/x/sys/windows"
)

// normalizeUpdateArchive accepts either a canonical 7-file update ZIP or a
// release portable ZIP that additionally bundles official wintun.dll and
// LICENSE-wintun.txt, producing a deterministic 7-file NetBridge.zip compatible
// with all installed client versions.
func normalizeUpdateArchive(raw []byte) ([]byte, error) {
	if _, err := update.Unpack(raw); err == nil {
		return raw, nil
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	extras := []string{"wintun.dll", "LICENSE-wintun.txt"}
	files := make(map[string][]byte, len(update.Files))
	modes := make(map[string]os.FileMode, len(update.Files))
	for _, f := range zr.File {
		if slices.Contains(extras, f.Name) {
			continue
		}
		if !slices.Contains(update.Files, f.Name) || files[f.Name] != nil || !f.Mode().IsRegular() {
			return nil, fmt.Errorf("unexpected archive entry %q", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, readErr := io.ReadAll(io.LimitReader(rc, update.MaxArchive+1))
		closeErr := rc.Close()
		if readErr != nil || closeErr != nil {
			return nil, errors.Join(readErr, closeErr)
		}
		files[f.Name] = b
		modes[f.Name] = f.Mode()
	}
	if len(files) != len(update.Files) {
		return nil, update.ErrPackage
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fixedEpoch := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, name := range update.Files {
		hdr := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: fixedEpoch,
		}
		hdr.SetMode(modes[name])
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(files[name]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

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
	keys, err := update.ParsePublicKeys(string(pub))
	if err != nil {
		return errors.New("cannot parse pinned public keys")
	}
	signerPub := key.Public().(ed25519.PublicKey)
	matched := false
	for _, k := range keys {
		if bytes.Equal(k, signerPub) {
			matched = true
			break
		}
	}
	if !matched {
		return errors.New("signing identity differs from pinned public key")
	}
	rawData, err := os.ReadFile(*src)
	if err != nil {
		return err
	}
	data, err := normalizeUpdateArchive(rawData)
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
	digest := sha256.Sum256(data)
	if err = writeNew(filepath.Join(*dir, update.DigestName), digest[:]); err != nil {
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
