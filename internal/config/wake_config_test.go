// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalizeWakeDefaults(t *testing.T) {
	cfg := Config{}
	normalizeWake(&cfg)
	require.Equal(t, 9, cfg.Wake.DefaultPort)
	require.Equal(t, 3, cfg.Wake.Repeat)
	require.Equal(t, 30, cfg.Wake.CooldownSeconds)
	require.Equal(t, 300, cfg.Wake.VerifyTimeoutSeconds)
	require.Equal(t, 300, cfg.Wake.AgentStaleSeconds)
}

func TestValidateWakeRejectsOutOfRange(t *testing.T) {
	cases := []Config{
		{Wake: WakeConfig{DefaultPort: 70000}},
		{Wake: WakeConfig{Repeat: 11}},
		{Wake: WakeConfig{CooldownSeconds: 3601}},
		{Wake: WakeConfig{VerifyTimeoutSeconds: 5}},
		{Wake: WakeConfig{AgentStaleSeconds: 5}},
	}
	for _, cfg := range cases {
		require.Error(t, validateWake(&cfg))
	}
	require.NoError(t, validateWake(&Config{}))
}
