// SPDX-License-Identifier: GPL-3.0-or-later
package update

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"testing"
)

func testArchive(t *testing.T, first string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for i, name := range Files {
		if i == 0 {
			name = first
		}
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write([]byte("binary")); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func TestDetachedSignature(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data := testArchive(t, Files[0])
	sig, err := Sign(key, "1.2.10", data)
	if err != nil {
		t.Fatal(err)
	}
	if ver, err := Verify(pub, sig, data); err != nil || ver != "1.2.10" {
		t.Fatal("valid signature rejected")
	}
	bad := slices.Clone(data)
	bad[20] ^= 1
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, tc := range []struct{ p, s, d []byte }{
		{pub, sig, bad}, {pub, sig[:15], data}, {other, sig, data}, {pub, bytes.Replace(sig, []byte("1.2"), []byte("1.3"), 1), data}, {pub, append(slices.Clone(sig), '\n'), data}, {nil, sig, data},
	} {
		if _, err := Verify(tc.p, tc.s, tc.d); err == nil {
			t.Fatal("accepted changed package")
		}
	}
	for _, bad := range []string{"../file", "extra.exe", "licenses\\anyui\\LICENSE", Files[1]} {
		if _, err := Unpack(testArchive(t, bad)); err == nil {
			t.Fatal("unsafe or duplicate entry accepted")
		}
	}
}
func TestStableVersionOrder(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		n    int
	}{{"0.10.0", "0.9.9", 1}, {"1.0.0", "1.0.0", 0}, {"0.2.1", "0.2.2", -1}} {
		if n, err := Compare(tc.a, tc.b); err != nil || n != tc.n {
			t.Fatal(tc.a, tc.b, n, err)
		}
	}
	for _, s := range []string{"", "dev", "1.2", "1.2.3-beta", "1.2.3+1", "01.2.3", "1.2.65536", "1.2.3\n", "1.2.-1"} {
		if _, err := Compare(s, "1.2.3"); err == nil {
			t.Fatal(s)
		}
	}
}
func FuzzUpdateSignature(f *testing.F) {
	f.Add([]byte("1.2.3\nbad\n"), []byte("zip"))
	f.Fuzz(func(t *testing.T, sig, data []byte) {
		_, _ = Verify(make([]byte, 32), sig, data)
		if len(data) < 1<<18 {
			_, _ = Unpack(data)
		}
	})
}
