// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package routes

import (
	"context"
	"log/slog"
	"time"

	"mibee-steward/internal/db"
	"mibee-steward/internal/service"
)

// runGatewayProfileReconcile repairs gateway evidence placement for every
// network at startup: the profile must sit on the network's gateway row, not
// on a parked identity placeholder or a secondary router that happened to
// come first. It never creates evidence; it only moves/clears what exists.
func runGatewayProfileReconcile(queries *db.Queries, cmdSvc *service.AgentCommandService, logger *slog.Logger) {
	if queries == nil || cmdSvc == nil {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nets, err := queries.ListNetworks(ctx)
	if err != nil {
		logger.Warn("gateway profile reconcile: network list failed", "error", err)
		return
	}
	for _, n := range nets {
		if err := cmdSvc.ReconcileGatewayProfiles(ctx, n.ID); err != nil {
			logger.Warn("gateway profile reconcile failed", "network", n.Name, "error", err)
		}
	}
}
