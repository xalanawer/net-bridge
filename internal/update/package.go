// SPDX-License-Identifier: GPL-3.0-or-later

// Package update defines the signed, versioned Windows portable distribution.
package update

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
)

const MaxArchive = 32 << 20
const maxExpanded = 64 << 20
const MaxSignature = 160
const ArchiveName = "NetBridge.zip"
const DigestName = "NetBridge.digest"
const SignatureName = "NetBridge.sig"

var ErrPackage = errors.New("invalid signed update")
var ErrVersion = errors.New("invalid release version")

// The executable is committed last so a failed ancillary write leaves it intact.
var Files = []string{
	"LICENSE", "THIRD_PARTY_NOTICES.md", "licenses/anyui/LICENSE", "licenses/anyui/NOTICE",
	"UpdateNetBridgeDomains.bat", "client.example.json", "NetBridge.exe",
}

func version(s string) ([3]uint16, error) {
	var v [3]uint16
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, ErrVersion
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 16)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return v, ErrVersion
		}
		v[i] = uint16(n)
	}
	return v, nil
}

func Compare(candidate, current string) (int, error) {
	a, err := version(candidate)
	if err != nil {
		return 0, err
	}
	b, err := version(current)
	if err != nil {
		return 0, err
	}
	return slices.Compare(a[:], b[:]), nil
}

func message(ver string, data []byte) []byte {
	digest := sha256.Sum256(data)
	return digestMessage(ver, digest[:])
}

func digestMessage(ver string, digest []byte) []byte {
	return []byte(fmt.Sprintf("NetBridge/windows-amd64/v1\n%s\n%x\n", ver, digest))
}

// ParsePublicKeys parses one or more base64-encoded Ed25519 public keys
// (one per line, ignoring empty lines and '#' comments) to enable zero-downtime
// trusted signing-key rotation across releases.
func ParsePublicKeys(raw string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		pub, err := base64.StdEncoding.Strict().DecodeString(s)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, ErrPackage
		}
		keys = append(keys, ed25519.PublicKey(pub))
	}
	if len(keys) == 0 {
		return nil, ErrPackage
	}
	return keys, nil
}

// VerifyDigestAny authenticates the announcement against any trusted key.
func VerifyDigestAny(keys []ed25519.PublicKey, sig, digest []byte) error {
	for _, k := range keys {
		if VerifyDigest(k, sig, digest) == nil {
			return nil
		}
	}
	return ErrPackage
}

// VerifyAny verifies the archive signature against any trusted key.
func VerifyAny(keys []ed25519.PublicKey, sig, data []byte) (string, error) {
	for _, k := range keys {
		if ver, err := Verify(k, sig, data); err == nil {
			return ver, nil
		}
	}
	return "", ErrPackage
}

// VerifyDigest authenticates only the announcement. Verify still checks the
// entire ZIP before installing, including when a digest sidecar exists.
func VerifyDigest(pub ed25519.PublicKey, sig, digest []byte) error {
	ver, err := SignatureVersion(sig)
	if err != nil || len(pub) != ed25519.PublicKeySize || len(digest) != sha256.Size {
		return ErrPackage
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(string(sig[len(ver)+1 : len(sig)-1]))
	if err != nil || !ed25519.Verify(pub, digestMessage(ver, digest), raw) {
		return ErrPackage
	}
	return nil
}

func Sign(key ed25519.PrivateKey, ver string, data []byte) ([]byte, error) {
	if _, err := version(ver); err != nil {
		return nil, err
	}
	if _, err := Unpack(data); err != nil {
		return nil, err
	}
	signature := ed25519.Sign(key, message(ver, data))
	return []byte(ver + "\n" + base64.StdEncoding.EncodeToString(signature) + "\n"), nil
}

// SignatureVersion parses and validates the version header and signature syntax
// before downloading an archive. Callers must still call Verify on the archive.
func SignatureVersion(sig []byte) (string, error) {
	if len(sig) == 0 || len(sig) > MaxSignature {
		return "", ErrPackage
	}
	ver, raw, ok := strings.Cut(string(sig), "\n")
	if !ok || !strings.HasSuffix(raw, "\n") {
		return "", ErrPackage
	}
	if _, err := version(ver); err != nil {
		return "", err
	}
	encoded := strings.TrimSuffix(raw, "\n")
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(decoded) != encoded {
		return "", ErrPackage
	}
	return ver, nil
}

// Verify before opening the ZIP. A replay must also pass Compare at install time.
func Verify(pub ed25519.PublicKey, sig, data []byte) (string, error) {
	if len(data) == 0 || len(data) > MaxArchive || len(sig) > MaxSignature || len(pub) != ed25519.PublicKeySize {
		return "", ErrPackage
	}
	ver, raw, ok := strings.Cut(string(sig), "\n")
	if !ok || !strings.HasSuffix(raw, "\n") {
		return "", ErrPackage
	}
	if _, err := version(ver); err != nil {
		return "", err
	}
	encoded := strings.TrimSuffix(raw, "\n")
	signature, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(signature) != encoded || !ed25519.Verify(pub, message(ver, data), signature) {
		return "", ErrPackage
	}
	return ver, nil
}

// Unpack uses an exact file list, never a path supplied by the archive.
func Unpack(data []byte) (map[string][]byte, error) {
	if len(data) > MaxArchive {
		return nil, ErrPackage
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) != len(Files) {
		return nil, ErrPackage
	}
	remaining := int64(maxExpanded)
	out := make(map[string][]byte, len(Files))
	for _, f := range z.File {
		if !slices.Contains(Files, f.Name) || out[f.Name] != nil || !f.Mode().IsRegular() || path.Clean(f.Name) != f.Name || f.UncompressedSize64 == 0 || f.UncompressedSize64 > uint64(remaining) {
			return nil, ErrPackage
		}
		r, err := f.Open()
		if err != nil {
			return nil, ErrPackage
		}
		b, readErr := io.ReadAll(io.LimitReader(r, remaining+1))
		closeErr := r.Close()
		if readErr != nil || closeErr != nil || uint64(len(b)) != f.UncompressedSize64 {
			return nil, ErrPackage
		}
		remaining -= int64(len(b))
		out[f.Name] = b
	}
	return out, nil
}
