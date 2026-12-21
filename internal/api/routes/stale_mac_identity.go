// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package routes

import (
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"time"

	"mibee-steward/internal/domain"
	"mibee-steward/internal/service/scannerv2/store"
)

// HealStaleMACIdentity repairs rows whose stored MAC-derived attributes name a
// DIFFERENT NIC than the row's current mac_address. Proxy-ARP contamination
// used to leave a camera row carrying the proxy host's MAC/OUI/vendor (e.g.
// mac_address dc:85… but scan_attributes.mac 50:46…, brand ASUSTek). The
// fill-when-empty identity update can never correct those, so the startup
// hygiene does: the stale MAC/vendor/OUI keys are removed, a protocol-grade
// inferred type is promoted to devices.type, and a brand that came from the
// stale OUI is cleared. Idempotent; rows with a matching MAC are untouched.
func HealStaleMACIdentity(ctx context.Context, dbConn *sql.DB, logger *slog.Logger) int {
	if dbConn == nil {
		return 0
	}
	if logger == nil {
		logger = slog.Default()
	}
	rows, err := dbConn.QueryContext(ctx, `
		SELECT id, mac_address, type, brand, scan_attributes
		FROM devices
		WHERE archived_at IS NULL AND identity_merged_into IS NULL
		  AND mac_address <> '' AND scan_attributes LIKE '%"mac"%'`)
	if err != nil {
		logger.Warn("device hygiene: stale MAC identity select failed", "error", err)
		return 0
	}
	type fix struct {
		id    int64
		attrs string
		typ   string
		brand string
	}
	var fixes []fix
	for rows.Next() {
		var id int64
		var mac, devType, brand, raw string
		if err := rows.Scan(&id, &mac, &devType, &brand, &raw); err != nil {
			continue
		}
		attrs, aerr := domain.UnmarshalScanAttributes(raw)
		if aerr != nil {
			continue
		}
		rowMAC := strings.ToLower(store.NormalizeMAC(mac))
		attrMAC := strings.ToLower(store.NormalizeMAC(attrs.MAC))
		if rowMAC == "" || attrMAC == "" || rowMAC == attrMAC {
			continue
		}
		staleVendor := attrs.OUIVendor
		if staleVendor == "" {
			staleVendor = attrs.Vendor
		}
		attrs.MAC = ""
		attrs.Vendor = ""
		attrs.OUIPrefix = ""
		attrs.OUIVendor = ""
		newType := devType
		if attrs.InferredTypeSource == "protocol" && attrs.InferredType != "" {
			switch devType {
			case "", "unknown", "other", "pc":
				newType = attrs.InferredType
			}
		}
		newBrand := brand
		if staleVendor != "" && strings.EqualFold(brand, staleVendor) {
			newBrand = ""
		}
		marshaled, merr := domain.MarshalScanAttributes(attrs)
		if merr != nil {
			continue
		}
		fixes = append(fixes, fix{id: id, attrs: marshaled, typ: newType, brand: newBrand})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		logger.Warn("device hygiene: stale MAC identity rows failed", "error", err)
		return 0
	}
	now := time.Now().UTC()
	changed := 0
	for _, f := range fixes {
		res, uerr := dbConn.ExecContext(ctx, `
			UPDATE devices SET scan_attributes = ?, type = ?, brand = ?, updated_at = ?
			WHERE id = ?`, f.attrs, f.typ, f.brand, now, f.id)
		if uerr != nil {
			logger.Warn("device hygiene: stale MAC identity update failed", "device_id", f.id, "error", uerr)
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			changed++
		}
	}
	if changed > 0 {
		logger.Info("device hygiene: healed stale MAC-derived identity", "rows", changed)
	}
	return changed
}
