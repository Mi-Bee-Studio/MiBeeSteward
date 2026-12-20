// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package routes

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/testutil"
)

// TestHealStaleMACIdentity pins the proxy-MAC attrs repair: a row whose
// mac_address differs from scan_attributes.mac is cleared of the stale
// MAC/vendor/OUI identity, a protocol inferred type is promoted, and a brand
// that came from the stale OUI is removed. Matching rows are untouched.
func TestHealStaleMACIdentity(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	stale := seedReconcileDevice(t, db, "192.168.63.41", "dc:85:de:6b:43:24", nullInt(1), "stale-mac")
	_, err = db.Exec(`UPDATE devices SET type='pc', brand='ASUSTek Computer', scan_attributes=? WHERE id=?`,
		`{"mac":"50:46:5d:30:6f:57","vendor":"ASUSTek Computer","oui_prefix":"50465D","oui_vendor":"ASUSTek Computer","inferred_type":"camera","inferred_type_source":"protocol"}`, stale)
	require.NoError(t, err)

	clean := seedReconcileDevice(t, db, "192.168.63.201", "d6:4e:ab:15:d5:8f", nullInt(1), "clean-mac")
	_, err = db.Exec(`UPDATE devices SET scan_attributes=? WHERE id=?`,
		`{"mac":"d6:4e:ab:15:d5:8f","vendor":"FriendlyElec","inferred_type":"embedded","inferred_type_source":"protocol"}`, clean)
	require.NoError(t, err)

	n := HealStaleMACIdentity(context.Background(), db, nil)
	require.Equal(t, 1, n)

	var attrs, devType, brand string
	require.NoError(t, db.QueryRow(`SELECT scan_attributes, type, brand FROM devices WHERE id=?`, stale).
		Scan(&attrs, &devType, &brand))
	require.NotContains(t, attrs, `"mac"`, "stale MAC evidence removed")
	require.NotContains(t, attrs, "ASUSTek", "stale OUI vendor removed")
	require.Equal(t, "camera", devType, "protocol type promoted")
	require.Empty(t, brand, "stale OUI brand cleared")

	var cleanAttrs string
	require.NoError(t, db.QueryRow(`SELECT scan_attributes FROM devices WHERE id=?`, clean).Scan(&cleanAttrs))
	require.Contains(t, cleanAttrs, "d6:4e:ab:15:d5:8f", "matching MAC row untouched")
	require.Contains(t, cleanAttrs, "FriendlyElec")
}
