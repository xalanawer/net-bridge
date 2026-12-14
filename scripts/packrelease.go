// SPDX-License-Identifier: GPL-3.0-or-later

//go:build ignore

// packrelease produces deterministic release archives (ZIP / tar.gz) and
// normalizes CycloneDX SBOM files with LF line endings, independent of
// PowerShell 5.1 vs pwsh serializer differences.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var fixedEpoch = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

type mappingList []string

func (m *mappingList) String() string { return strings.Join(*m, ",") }
func (m *mappingList) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	mode := flag.String("mode", "", "zip | targz | sbom")
	out := flag.String("out", "", "output file path")
	src := flag.String("src", "", "source file path (for sbom mode)")
	version := flag.String("version", "", "release version (for sbom mode)")
	var entries mappingList
	flag.Var(&entries, "entry", "archive entry formatted as archive/path=source/path[:exec]")
	flag.Parse()

	if *out == "" {
		log.Fatal("-out is required")
	}
	var err error
	switch *mode {
	case "zip":
		err = writeZip(*out, entries)
	case "targz":
		err = writeTarGz(*out, entries)
	case "sbom":
		err = writeSBOM(*src, *out, *version)
	default:
		log.Fatalf("unsupported -mode %q (expected zip, targz, or sbom)", *mode)
	}
	if err != nil {
		log.Fatal(err)
	}
}

type archiveEntry struct {
	name string
	src  string
	exec bool
}

func parseEntries(raw []string) ([]archiveEntry, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("at least one -entry is required")
	}
	out := make([]archiveEntry, 0, len(raw))
	for _, spec := range raw {
		name, rest, ok := strings.Cut(spec, "=")
		if !ok || name == "" || rest == "" {
			return nil, fmt.Errorf("invalid -entry %q", spec)
		}
		execMode := false
		if strings.HasSuffix(rest, ":exec") {
			execMode = true
			rest = strings.TrimSuffix(rest, ":exec")
		}
		out = append(out, archiveEntry{
			name: filepath.ToSlash(strings.TrimPrefix(name, "/")),
			src:  rest,
			exec: execMode,
		})
	}
	return out, nil
}

func writeZip(outPath string, raw []string) error {
	entries, err := parseEntries(raw)
	if err != nil {
		return err
	}
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		data, err := os.ReadFile(e.src)
		if err != nil {
			zw.Close()
			f.Close()
			return err
		}
		hdr := &zip.FileHeader{
			Name:     e.name,
			Method:   zip.Deflate,
			Modified: fixedEpoch,
		}
		if e.exec || strings.HasSuffix(strings.ToLower(e.name), ".exe") || strings.HasSuffix(strings.ToLower(e.name), ".bat") {
			hdr.SetMode(0o755)
		} else {
			hdr.SetMode(0o644)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			zw.Close()
			f.Close()
			return err
		}
		if _, err := w.Write(data); err != nil {
			zw.Close()
			f.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeTarGz(outPath string, raw []string) error {
	entries, err := parseEntries(raw)
	if err != nil {
		return err
	}
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	gw, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		f.Close()
		return err
	}
	gw.ModTime = time.Time{}
	gw.OS = 3 // Unix
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		data, err := os.ReadFile(e.src)
		if err != nil {
			tw.Close()
			gw.Close()
			f.Close()
			return err
		}
		mode := int64(0o644)
		if e.exec {
			mode = 0o755
		}
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     e.name,
			Size:     int64(len(data)),
			Mode:     mode,
			ModTime:  fixedEpoch,
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			tw.Close()
			gw.Close()
			f.Close()
			return err
		}
		if _, err := tw.Write(data); err != nil {
			tw.Close()
			gw.Close()
			f.Close()
			return err
		}
	}
	if err := tw.Close(); err != nil {
		gw.Close()
		f.Close()
		return err
	}
	if err := gw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeSBOM(srcPath, outPath, version string) error {
	if srcPath == "" || version == "" {
		return fmt.Errorf("-src and -version are required for sbom mode")
	}
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	delete(doc, "serialNumber")
	metadata, ok := doc["metadata"].(map[string]any)
	if !ok {
		return fmt.Errorf("missing metadata object in SBOM")
	}
	delete(metadata, "timestamp")
	comp, ok := metadata["component"].(map[string]any)
	if !ok {
		return fmt.Errorf("missing metadata.component object in SBOM")
	}
	prevRef, _ := comp["bom-ref"].(string)
	purl, _ := comp["purl"].(string)
	if idx := strings.LastIndex(purl, "@"); idx >= 0 {
		purl = purl[:idx+1] + url.PathEscape(version)
	}
	comp["version"] = version
	comp["purl"] = purl
	comp["bom-ref"] = purl

	if deps, ok := doc["dependencies"].([]any); ok && prevRef != "" {
		for _, item := range deps {
			dep, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if ref, _ := dep["ref"].(string); ref == prevRef {
				dep["ref"] = purl
			}
			if list, ok := dep["dependsOn"].([]any); ok {
				for i, entry := range list {
					if s, ok := entry.(string); ok && s == prevRef {
						list[i] = purl
					}
				}
			}
		}
	}

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return os.WriteFile(outPath, encoded, 0o644)
}
