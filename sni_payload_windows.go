// SPDX-License-Identifier: GPL-3.0-or-later

//go:build netbridge_sni

package main

import _ "embed"

//go:embed dist/.selfhost-sni.gz
var packagedSNI []byte

func init() { embeddedSNI = packagedSNI }
