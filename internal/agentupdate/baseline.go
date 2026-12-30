// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package agentupdate

import (
	"embed"
	"io/fs"
)

// embeddedBaseline carries the release-time agent baseline: a signed manifest
// envelope (baseline/manifest.json) and compressed agent binaries under
// baseline/artifacts/. The checked-in manifest is an unsigned placeholder so
// development builds compile without agent artifacts; release builds replace
// it (and populate artifacts/) before compiling the center.
//
//go:embed baseline
var embeddedBaseline embed.FS

func defaultEmbeddedFS() fs.FS {
	sub, err := fs.Sub(embeddedBaseline, "baseline")
	if err != nil {
		return embeddedBaseline
	}
	return sub
}
