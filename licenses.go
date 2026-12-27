// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import _ "embed"

// The licenses ask for their text to go with the binary, and a release is a bare
// binary. So it carries them itself, for -licenses to print.
var (
	//go:embed LICENSE
	licenseText string
	//go:embed THIRD-PARTY-NOTICES.md
	thirdPartyNotices string
)
