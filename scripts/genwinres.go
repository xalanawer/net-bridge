// SPDX-License-Identifier: GPL-3.0-or-later

//go:build ignore

// genwinres generates a Windows amd64 COFF resource object (.syso) embedding:
//   - RT_ICON (3) & RT_GROUP_ICON (14, ID 1) from an .ico file
//   - RT_VERSION (16, ID 1) VS_VERSION_INFO metadata
//   - RT_MANIFEST (24, ID 1) Windows application manifest
//
// Zero external dependencies; deterministic output.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	rtManifest  = 24
	langENU     = 0x0409
)

type resItem struct {
	resType uint32
	resID   uint32
	langID  uint32
	data    []byte
}

func main() {
	icoPath := flag.String("ico", "ui/utils/icon.ico", "path to .ico file")
	manifestPath := flag.String("manifest", "scripts/NetBridge.manifest", "path to Windows XML manifest")
	versionStr := flag.String("version", "0.2.2", "application version (e.g. 0.2.2 or 1.2.3.4)")
	outPath := flag.String("out", "netbridge_windows_amd64.syso", "output .syso path")
	flag.Parse()

	var items []resItem
	if *icoPath != "" {
		icoBytes, err := os.ReadFile(*icoPath)
		if err != nil {
			log.Fatalf("read icon %s: %v", *icoPath, err)
		}
		iconItems, err := parseICO(icoBytes)
		if err != nil {
			log.Fatalf("parse icon %s: %v", *icoPath, err)
		}
		items = append(items, iconItems...)
	}

	verParts, displayVer, err := parseVersion(*versionStr)
	if err != nil {
		log.Fatalf("parse version %q: %v", *versionStr, err)
	}
	verBytes := buildVersionInfo(verParts, displayVer)
	items = append(items, resItem{resType: rtVersion, resID: 1, langID: langENU, data: verBytes})

	if *manifestPath != "" {
		manifestBytes, err := os.ReadFile(*manifestPath)
		if err != nil {
			log.Fatalf("read manifest %s: %v", *manifestPath, err)
		}
		items = append(items, resItem{resType: rtManifest, resID: 1, langID: langENU, data: manifestBytes})
	}

	coff, err := buildCOFF(items)
	if err != nil {
		log.Fatalf("build COFF: %v", err)
	}
	if err := os.WriteFile(*outPath, coff, 0644); err != nil {
		log.Fatalf("write %s: %v", *outPath, err)
	}
}

func parseICO(data []byte) ([]resItem, error) {
	if len(data) < 6 {
		return nil, fmt.Errorf("icon file too small")
	}
	reserved := binary.LittleEndian.Uint16(data[0:2])
	typ := binary.LittleEndian.Uint16(data[2:4])
	count := int(binary.LittleEndian.Uint16(data[4:6]))
	if reserved != 0 || typ != 1 || count == 0 {
		return nil, fmt.Errorf("invalid ICO header")
	}
	if len(data) < 6+count*16 {
		return nil, fmt.Errorf("truncated ICO directory")
	}
	var items []resItem
	var grp bytes.Buffer
	binary.Write(&grp, binary.LittleEndian, uint16(0))
	binary.Write(&grp, binary.LittleEndian, uint16(1))
	binary.Write(&grp, binary.LittleEndian, uint16(count))

	for i := 0; i < count; i++ {
		off := 6 + i*16
		entry := data[off : off+16]
		size := binary.LittleEndian.Uint32(entry[8:12])
		imgOff := binary.LittleEndian.Uint32(entry[12:16])
		if uint64(imgOff)+uint64(size) > uint64(len(data)) {
			return nil, fmt.Errorf("ICO image %d out of bounds", i)
		}
		iconID := uint16(i + 1)
		items = append(items, resItem{
			resType: rtIcon,
			resID:   uint32(iconID),
			langID:  langENU,
			data:    append([]byte(nil), data[imgOff:imgOff+size]...),
		})
		// GRPICONDIRENTRY is first 12 bytes of ICONDIRENTRY + uint16 nID.
		grp.Write(entry[:12])
		binary.Write(&grp, binary.LittleEndian, iconID)
	}
	items = append(items, resItem{
		resType: rtGroupIcon,
		resID:   1,
		langID:  langENU,
		data:    grp.Bytes(),
	})
	return items, nil
}

func parseVersion(raw string) ([4]uint16, string, error) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if trimmed == "" {
		return [4]uint16{}, "", fmt.Errorf("version must not be empty")
	}
	core, _, _ := strings.Cut(trimmed, "-")
	core, _, _ = strings.Cut(core, "+")
	parts := strings.Split(core, ".")
	if len(parts) < 3 || len(parts) > 4 {
		return [4]uint16{}, "", fmt.Errorf("expected 3 or 4 dot-separated numeric parts in %q", raw)
	}
	var nums [4]uint16
	for i := 0; i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 || n > 65535 {
			return [4]uint16{}, "", fmt.Errorf("invalid numeric version segment %q", parts[i])
		}
		nums[i] = uint16(n)
	}
	return nums, trimmed, nil
}

func pad4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func utf16z(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, (len(units)+1)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[i*2:], u)
	}
	return out
}

func makeVersionNode(key string, valueType uint16, value []byte, valueLenWords bool, children ...[]byte) []byte {
	var buf bytes.Buffer
	// Reserve wLength, wValueLength, wType
	buf.Write([]byte{0, 0, 0, 0, 0, 0})
	buf.Write(utf16z(key))
	pad4(&buf)
	var vLen uint16
	if len(value) > 0 {
		buf.Write(value)
		if valueLenWords {
			vLen = uint16(len(value) / 2)
		} else {
			vLen = uint16(len(value))
		}
	}
	for _, child := range children {
		pad4(&buf)
		buf.Write(child)
	}
	raw := buf.Bytes()
	binary.LittleEndian.PutUint16(raw[0:2], uint16(len(raw)))
	binary.LittleEndian.PutUint16(raw[2:4], vLen)
	binary.LittleEndian.PutUint16(raw[4:6], valueType)
	return raw
}

func buildVersionInfo(v [4]uint16, displayVer string) []byte {
	fileVerStr := fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3])
	var fixed bytes.Buffer
	binary.Write(&fixed, binary.LittleEndian, uint32(0xFEEF04BD))              // dwSignature
	binary.Write(&fixed, binary.LittleEndian, uint32(0x00010000))              // dwStrucVersion
	binary.Write(&fixed, binary.LittleEndian, (uint32(v[0])<<16)|uint32(v[1])) // dwFileVersionMS
	binary.Write(&fixed, binary.LittleEndian, (uint32(v[2])<<16)|uint32(v[3])) // dwFileVersionLS
	binary.Write(&fixed, binary.LittleEndian, (uint32(v[0])<<16)|uint32(v[1])) // dwProductVersionMS
	binary.Write(&fixed, binary.LittleEndian, (uint32(v[2])<<16)|uint32(v[3])) // dwProductVersionLS
	binary.Write(&fixed, binary.LittleEndian, uint32(0x0000003F))              // dwFileFlagsMask
	binary.Write(&fixed, binary.LittleEndian, uint32(0x00000000))              // dwFileFlags
	binary.Write(&fixed, binary.LittleEndian, uint32(0x00040004))              // dwFileOS (VOS_NT_WINDOWS32)
	binary.Write(&fixed, binary.LittleEndian, uint32(0x00000001))              // dwFileType (VFT_APP)
	binary.Write(&fixed, binary.LittleEndian, uint32(0x00000000))              // dwFileSubtype
	binary.Write(&fixed, binary.LittleEndian, uint32(0x00000000))              // dwFileDateMS
	binary.Write(&fixed, binary.LittleEndian, uint32(0x00000000))              // dwFileDateLS

	kv := [][2]string{
		{"CompanyName", "NetBridge Contributors"},
		{"FileDescription", "NetBridge — Selective Routing & Encrypted DNS Client"},
		{"FileVersion", fileVerStr},
		{"InternalName", "NetBridge"},
		{"LegalCopyright", "Copyright (C) NetBridge Contributors. Licensed under GPL-3.0-or-later."},
		{"OriginalFilename", "NetBridge.exe"},
		{"ProductName", "NetBridge"},
		{"ProductVersion", displayVer},
	}
	var stringNodes [][]byte
	for _, pair := range kv {
		stringNodes = append(stringNodes, makeVersionNode(pair[0], 1, utf16z(pair[1]), true))
	}
	stringTable := makeVersionNode("040904b0", 1, nil, false, stringNodes...)
	stringFileInfo := makeVersionNode("StringFileInfo", 1, nil, false, stringTable)

	var trans bytes.Buffer
	binary.Write(&trans, binary.LittleEndian, uint16(langENU))
	binary.Write(&trans, binary.LittleEndian, uint16(0x04B0))
	varNode := makeVersionNode("Translation", 0, trans.Bytes(), false)
	varFileInfo := makeVersionNode("VarFileInfo", 1, nil, false, varNode)

	return makeVersionNode("VS_VERSION_INFO", 0, fixed.Bytes(), false, stringFileInfo, varFileInfo)
}

type dirNode struct {
	id       uint32
	children []*dirNode
	data     []byte
	offset   uint32
}

func buildCOFF(items []resItem) ([]byte, error) {
	// Build 3-level resource tree: Type -> ID -> Lang -> Data.
	root := &dirNode{}
	findOrAdd := func(parent *dirNode, id uint32) *dirNode {
		for _, c := range parent.children {
			if c.id == id {
				return c
			}
		}
		n := &dirNode{id: id}
		parent.children = append(parent.children, n)
		return n
	}
	for _, item := range items {
		t := findOrAdd(root, item.resType)
		id := findOrAdd(t, item.resID)
		lang := findOrAdd(id, item.langID)
		lang.data = item.data
	}
	var sortTree func(*dirNode)
	sortTree = func(n *dirNode) {
		sort.Slice(n.children, func(i, j int) bool { return n.children[i].id < n.children[j].id })
		for _, c := range n.children {
			sortTree(c)
		}
	}
	sortTree(root)

	// Layout: directories first, then IMAGE_RESOURCE_DATA_ENTRY entries, then raw data payloads.
	var dirs []*dirNode
	var leaves []*dirNode
	var collect func(*dirNode)
	collect = func(n *dirNode) {
		if len(n.children) > 0 {
			dirs = append(dirs, n)
			for _, c := range n.children {
				collect(c)
			}
		} else {
			leaves = append(leaves, n)
		}
	}
	collect(root)

	var rsrc bytes.Buffer
	// Pass 1: assign offsets.
	cursor := uint32(0)
	for _, d := range dirs {
		d.offset = cursor
		cursor += 16 + uint32(len(d.children))*8
	}
	leafEntryOffsets := make([]uint32, len(leaves))
	for i, leaf := range leaves {
		leaf.offset = cursor
		leafEntryOffsets[i] = cursor
		cursor += 16 // sizeof(IMAGE_RESOURCE_DATA_ENTRY)
	}
	leafDataOffsets := make([]uint32, len(leaves))
	for i, leaf := range leaves {
		if cursor%4 != 0 {
			cursor += 4 - (cursor % 4)
		}
		leafDataOffsets[i] = cursor
		cursor += uint32(len(leaf.data))
	}

	// Pass 2: serialize .rsrc section.
	for _, d := range dirs {
		binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // Characteristics
		binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // TimeDateStamp
		binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MajorVersion
		binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MinorVersion
		binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
		binary.Write(&rsrc, binary.LittleEndian, uint16(len(d.children)))
		for _, c := range d.children {
			binary.Write(&rsrc, binary.LittleEndian, c.id)
			val := c.offset
			if len(c.children) > 0 {
				val |= 0x80000000 // IMAGE_RESOURCE_DATA_IS_DIRECTORY
			}
			binary.Write(&rsrc, binary.LittleEndian, val)
		}
	}
	for i, leaf := range leaves {
		binary.Write(&rsrc, binary.LittleEndian, leafDataOffsets[i])     // OffsetToData (relocated via ADDR32NB)
		binary.Write(&rsrc, binary.LittleEndian, uint32(len(leaf.data))) // Size
		binary.Write(&rsrc, binary.LittleEndian, uint32(0))              // CodePage
		binary.Write(&rsrc, binary.LittleEndian, uint32(0))              // Reserved
	}
	for _, leaf := range leaves {
		pad4(&rsrc)
		rsrc.Write(leaf.data)
	}
	pad4(&rsrc)

	rsrcBytes := rsrc.Bytes()
	const (
		coffHeaderSize = 20
		sectHeaderSize = 40
		rawDataPtr     = coffHeaderSize + sectHeaderSize
	)
	relocPtr := uint32(rawDataPtr + len(rsrcBytes))
	symPtr := relocPtr + uint32(len(leaves)*10)

	var out bytes.Buffer
	// COFF File Header (20 bytes)
	binary.Write(&out, binary.LittleEndian, uint16(0x8664)) // Machine: AMD64
	binary.Write(&out, binary.LittleEndian, uint16(1))      // NumberOfSections
	binary.Write(&out, binary.LittleEndian, uint32(0))      // TimeDateStamp
	binary.Write(&out, binary.LittleEndian, symPtr)         // PointerToSymbolTable
	binary.Write(&out, binary.LittleEndian, uint32(1))      // NumberOfSymbols
	binary.Write(&out, binary.LittleEndian, uint16(0))      // SizeOfOptionalHeader
	binary.Write(&out, binary.LittleEndian, uint16(0x0004)) // Characteristics: IMAGE_FILE_LINE_NUMS_STRIPPED (AMD64)

	// Section Header: .rsrc (40 bytes)
	var sectName [8]byte
	copy(sectName[:], ".rsrc")
	out.Write(sectName[:])
	binary.Write(&out, binary.LittleEndian, uint32(0))              // VirtualSize
	binary.Write(&out, binary.LittleEndian, uint32(0))              // VirtualAddress
	binary.Write(&out, binary.LittleEndian, uint32(len(rsrcBytes))) // SizeOfRawData
	binary.Write(&out, binary.LittleEndian, uint32(rawDataPtr))     // PointerToRawData
	binary.Write(&out, binary.LittleEndian, relocPtr)               // PointerToRelocations
	binary.Write(&out, binary.LittleEndian, uint32(0))              // PointerToLinenumbers
	binary.Write(&out, binary.LittleEndian, uint16(len(leaves)))    // NumberOfRelocations
	binary.Write(&out, binary.LittleEndian, uint16(0))              // NumberOfLinenumbers
	binary.Write(&out, binary.LittleEndian, uint32(0x40000040))     // CNT_INITIALIZED_DATA | MEM_READ

	// Section Raw Data
	out.Write(rsrcBytes)

	// Relocations: IMAGE_REL_AMD64_ADDR32NB (0x0003) for each leaf DataEntry.OffsetToData
	for _, entryOff := range leafEntryOffsets {
		binary.Write(&out, binary.LittleEndian, entryOff)  // VirtualAddress
		binary.Write(&out, binary.LittleEndian, uint32(0)) // SymbolTableIndex (.rsrc)
		binary.Write(&out, binary.LittleEndian, uint16(3)) // Type: IMAGE_REL_AMD64_ADDR32NB
	}

	// Symbol Table: 1 symbol for .rsrc (18 bytes)
	out.Write(sectName[:])
	binary.Write(&out, binary.LittleEndian, uint32(0)) // Value
	binary.Write(&out, binary.LittleEndian, int16(1))  // SectionNumber
	binary.Write(&out, binary.LittleEndian, uint16(0)) // Type
	binary.Write(&out, binary.LittleEndian, uint8(3))  // StorageClass: STATIC
	binary.Write(&out, binary.LittleEndian, uint8(0))  // NumberOfAuxSymbols

	// String Table (4-byte size header = 4)
	binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes(), nil
}
