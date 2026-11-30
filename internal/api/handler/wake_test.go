// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"mibee-steward/internal/config"
	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
	"mibee-steward/internal/testutil"
	"mibee-steward/internal/wake"
)

type handlerFakeSender struct{}

func (handlerFakeSender) Resolve(net.IP) (wake.LocalTarget, error) {
	return wake.LocalTarget{
		Interface: "eth0",
		SourceIP:  net.ParseIP("192.168.1.10"),
		Broadcast: net.ParseIP("192.168.1.255"),
	}, nil
}

func (handlerFakeSender) Send(context.Context, wake.LocalTarget, net.HardwareAddr, int, int) error {
	return nil
}

func newWakeHandlerFixture(t *testing.T) (*WakeHandler, *sql.DB) {
	t.Helper()
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	cfg := config.WakeConfig{
		Enabled:              true,
		DefaultPort:          9,
		Repeat:               1,
		CooldownSeconds:      30,
		VerifyTimeoutSeconds: 300,
		AgentStaleSeconds:    300,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, err := wake.NewService(context.Background(), conn, cfg, nil, nil, logger)
	require.NoError(t, err)
	svc.SetLocalSender(handlerFakeSender{})
	return NewWakeHandler(svc), conn
}

func seedHandlerDevice(t *testing.T, conn *sql.DB, name, ip, mac string) int64 {
	t.Helper()
	res, err := conn.Exec(`INSERT INTO devices (device_uuid, name, type, status, ip_address, mac_address)
		VALUES (?, ?, 'pc', 'offline', ?, ?)`, "uuid-"+name, name, ip, mac)
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

func withHandlerID(r *http.Request, id string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func TestWakeHandler_StatusWakeConfigAndAttempts(t *testing.T) {
	h, conn := newWakeHandlerFixture(t)
	devID := seedHandlerDevice(t, conn, "desk", "192.168.1.50", "00:11:22:33:44:55")
	id := strconv.FormatInt(devID, 10)

	// Status
	rec := httptest.NewRecorder()
	h.Status(rec, withHandlerID(httptest.NewRequest(http.MethodGet, "/devices/1/wake", nil), id))
	require.Equal(t, http.StatusOK, rec.Code)
	var status domain.WakeStatus
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &status))
	require.True(t, status.Enabled)
	require.True(t, status.Config.Enabled)
	require.True(t, status.Available)

	// Manual wake
	rec = httptest.NewRecorder()
	req := withHandlerID(httptest.NewRequest(http.MethodPost, "/devices/1/wake", strings.NewReader(`{}`)), id)
	h.Wake(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code)
	var attempt domain.WakeAttempt
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &attempt))
	require.Equal(t, domain.WakeAttemptSent, attempt.Status)
	require.Equal(t, domain.WakeSenderCenter, attempt.SenderKind)

	// Attempt history
	rec = httptest.NewRecorder()
	h.Attempts(rec, withHandlerID(httptest.NewRequest(http.MethodGet, "/devices/1/wake/attempts", nil), id))
	require.Equal(t, http.StatusOK, rec.Code)
	var list struct {
		Attempts []domain.WakeAttempt `json:"attempts"`
		Total    int                  `json:"total"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Equal(t, 1, list.Total)
	require.Len(t, list.Attempts, 1)

	// Config update
	rec = httptest.NewRecorder()
	req = withHandlerID(httptest.NewRequest(http.MethodPut, "/devices/1/wake/config",
		strings.NewReader(`{"enabled":true,"mac_override":"00:11:22:33:44:66","port":7}`)), id)
	h.UpdateConfig(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var cfg domain.WakeConfig
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &cfg))
	require.Equal(t, "00:11:22:33:44:66", cfg.MACOverride)
	require.Equal(t, 7, cfg.Port)

	// Unknown device: 404, invalid override: 400.
	rec = httptest.NewRecorder()
	h.Status(rec, withHandlerID(httptest.NewRequest(http.MethodGet, "/devices/999/wake", nil), "999"))
	require.Equal(t, http.StatusNotFound, rec.Code)

	rec = httptest.NewRecorder()
	req = withHandlerID(httptest.NewRequest(http.MethodPut, "/devices/1/wake/config",
		strings.NewReader(`{"mac_override":"not-a-mac"}`)), id)
	h.UpdateConfig(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestAgentCommandHandler_PollWakeLane(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	q := db.New(conn)
	h := NewAgentCommandHandler(q, service.NewAgentCommandService(q, false, false), nil)

	_, err = conn.Exec(`INSERT INTO agent_commands (agent_id, command, payload) VALUES
		('agent-62', 'scan', '{"targets":"192.168.2.0/24"}'),
		('agent-62', 'wake', '{"mac":"00:11:22:33:44:55","ip":"192.168.2.50","port":9}')`)
	require.NoError(t, err)

	poll := func(lane string) []db.AgentCommand {
		req := httptest.NewRequest(http.MethodGet, "/agents/commands", nil)
		if lane != "" {
			req.URL.RawQuery = "lane=" + lane
		}
		req = req.WithContext(context.WithValue(req.Context(), domain.ContextKeyAgentID, "agent-62"))
		rec := httptest.NewRecorder()
		h.Poll(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		var out []db.AgentCommand
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}

	require.Len(t, poll(""), 1)
	require.Equal(t, "scan", poll("")[0].Command)
	wakeCmds := poll("wake")
	require.Len(t, wakeCmds, 1)
	require.Equal(t, "wake", wakeCmds[0].Command)
}

type fakeWakeObserver struct {
	id     int64
	status string
}

func (f *fakeWakeObserver) OnAgentCommandComplete(_ context.Context, id int64, status, _ string) {
	f.id, f.status = id, status
}

func TestAgentCommandHandler_CompleteNotifiesWakeObserver(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	q := db.New(conn)
	h := NewAgentCommandHandler(q, service.NewAgentCommandService(q, false, false), nil)
	obs := &fakeWakeObserver{}
	h.SetWakeObserver(obs)

	res, err := conn.Exec(`INSERT INTO agent_commands (agent_id, command, payload) VALUES
		('agent-62', 'wake', '{"mac":"00:11:22:33:44:55","ip":"192.168.2.50","port":9}')`)
	require.NoError(t, err)
	cmdID, err := res.LastInsertId()
	require.NoError(t, err)

	req := withHandlerID(httptest.NewRequest(http.MethodPost, "/agents/commands/1/complete",
		strings.NewReader(`{"status":"done","result":"{\"sent\":3}"}`)), strconv.FormatInt(cmdID, 10))
	rec := httptest.NewRecorder()
	h.Complete(rec, req)
	require.Equal(t, http.StatusNoContent, rec.Code)
	require.Equal(t, cmdID, obs.id)
	require.Equal(t, "done", obs.status)
}

func TestWakeHandler_ErrorMappingsAndBadInputs(t *testing.T) {
	h, conn := newWakeHandlerFixture(t)
	devID := seedHandlerDevice(t, conn, "errors", "192.168.1.90", "00:11:22:33:46:01")
	id := strconv.FormatInt(devID, 10)

	// Path-id parsing + malformed bodies.
	rec := httptest.NewRecorder()
	h.Status(rec, withHandlerID(httptest.NewRequest(http.MethodGet, "/devices/x/wake", nil), "x"))
	require.Equal(t, http.StatusBadRequest, rec.Code)

	rec = httptest.NewRecorder()
	h.Wake(rec, withHandlerID(httptest.NewRequest(http.MethodPost, "/devices/1/wake",
		strings.NewReader(`{`)), id))
	require.Equal(t, http.StatusBadRequest, rec.Code)

	rec = httptest.NewRecorder()
	h.UpdateConfig(rec, withHandlerID(httptest.NewRequest(http.MethodPut, "/devices/1/wake/config",
		strings.NewReader(`{`)), id))
	require.Equal(t, http.StatusBadRequest, rec.Code)

	rec = httptest.NewRecorder()
	h.Attempts(rec, withHandlerID(httptest.NewRequest(http.MethodGet, "/devices/1/wake/attempts?limit=-1", nil), id))
	require.Equal(t, http.StatusBadRequest, rec.Code)

	rec = httptest.NewRecorder()
	h.CreateSchedule(rec, httptest.NewRequest(http.MethodPost, "/wake-schedules",
		strings.NewReader(`{"cron_expr":"0 8 * * *"}`)))
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// Missing schedule id: 404 through the service.
	for _, call := range []func(http.ResponseWriter, *http.Request){
		h.DeleteSchedule,
		h.TriggerSchedule,
		func(w http.ResponseWriter, r *http.Request) {
			h.UpdateSchedule(w, r)
		},
	} {
		req := withHandlerID(httptest.NewRequest(http.MethodPut, "/wake-schedules/999",
			strings.NewReader(`{"cron_expr":"0 8 * * *"}`)), "999")
		rec = httptest.NewRecorder()
		call(rec, req)
		require.Equal(t, http.StatusNotFound, rec.Code)
	}

	// Direct error-mapping table.
	for _, tc := range []struct {
		err  error
		want int
	}{
		{wake.ErrWakeDisabled, http.StatusForbidden},
		{wake.ErrDeviceWakeOff, http.StatusForbidden},
		{wake.ErrRemoteNotEnabled, http.StatusForbidden},
		{wake.ErrDeviceOutOfScope, http.StatusForbidden},
		{wake.ErrDeviceNotFound, http.StatusNotFound},
		{wake.ErrScheduleNotFound, http.StatusNotFound},
		{wake.ErrScheduleDevice, http.StatusNotFound},
		{wake.ErrDeviceOnline, http.StatusConflict},
		{wake.ErrCooldown, http.StatusTooManyRequests},
		{wake.ErrAgentOffline, http.StatusConflict},
		{wake.ErrAgentUnsupported, http.StatusConflict},
		{wake.ErrNoSender, http.StatusConflict},
		{wake.ErrRemoteNotImplemented, http.StatusNotImplemented},
		{wake.ErrSendFailed, http.StatusBadGateway},
		{wake.ErrNoMAC, http.StatusBadRequest},
		{wake.ErrNoIP, http.StatusBadRequest},
		{wake.ErrInvalidCron, http.StatusBadRequest},
		{wake.ErrInvalidTimezone, http.StatusBadRequest},
		{errors.New("boom"), http.StatusInternalServerError},
	} {
		rec = httptest.NewRecorder()
		writeWakeError(rec, tc.err)
		require.Equal(t, tc.want, rec.Code, "error %v", tc.err)
	}
}

func TestWakeHandler_ServiceErrorResponses(t *testing.T) {
	h, conn := newWakeHandlerFixture(t)
	devID := seedHandlerDevice(t, conn, "svc-errors", "192.168.1.91", "00:11:22:33:46:02")

	for _, tc := range []struct {
		body string
		want int
	}{
		{fmt.Sprintf(`{"device_id":%d,"cron_expr":"bad","timezone":"UTC"}`, devID), http.StatusBadRequest},
		{fmt.Sprintf(`{"device_id":%d,"cron_expr":"0 8 * * *","timezone":"Mars/Base"}`, devID), http.StatusBadRequest},
		{`{"device_id":9999,"cron_expr":"0 8 * * *","timezone":"UTC"}`, http.StatusNotFound},
	} {
		rec := httptest.NewRecorder()
		h.CreateSchedule(rec, httptest.NewRequest(http.MethodPost, "/wake-schedules", strings.NewReader(tc.body)))
		require.Equal(t, tc.want, rec.Code, "body %s", tc.body)
	}

	// Non-numeric schedule ids are rejected before the service call.
	for _, call := range []func(http.ResponseWriter, *http.Request){
		h.DeleteSchedule,
		h.TriggerSchedule,
		h.UpdateSchedule,
	} {
		rec := httptest.NewRecorder()
		call(rec, withHandlerID(httptest.NewRequest(http.MethodPut, "/wake-schedules/x",
			strings.NewReader(`{"cron_expr":"0 8 * * *"}`)), "x"))
		require.Equal(t, http.StatusBadRequest, rec.Code)
	}

	// Valid schedule is created, then an invalid cron update maps to 400.
	body := fmt.Sprintf(`{"device_id":%d,"cron_expr":"0 8 * * *","timezone":"UTC"}`, devID)
	rec := httptest.NewRecorder()
	h.CreateSchedule(rec, httptest.NewRequest(http.MethodPost, "/wake-schedules", strings.NewReader(body)))
	require.Equal(t, http.StatusCreated, rec.Code)
	var sched domain.WakeSchedule
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &sched))

	rec = httptest.NewRecorder()
	h.UpdateSchedule(rec, withHandlerID(httptest.NewRequest(http.MethodPut, "/wake-schedules/1",
		strings.NewReader(`{"cron_expr":"bad","timezone":"UTC"}`)), strconv.FormatInt(sched.ID, 10)))
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// Pagination over the cap is clamped, not rejected.
	rec = httptest.NewRecorder()
	h.Attempts(rec, withHandlerID(httptest.NewRequest(http.MethodGet,
		"/devices/1/wake/attempts?limit=1000", nil), strconv.FormatInt(devID, 10)))
	require.Equal(t, http.StatusOK, rec.Code)

	// Remote sender is reserved: 403 while disabled, 501 once enabled.
	rec = httptest.NewRecorder()
	h.Wake(rec, withHandlerID(httptest.NewRequest(http.MethodPost, "/devices/1/wake",
		strings.NewReader(`{"sender":"remote"}`)), strconv.FormatInt(devID, 10)))
	require.Equal(t, http.StatusForbidden, rec.Code)

	// Online devices require force.
	_, err := conn.Exec(`UPDATE devices SET status='online' WHERE id=?`, devID)
	require.NoError(t, err)
	rec = httptest.NewRecorder()
	h.Wake(rec, withHandlerID(httptest.NewRequest(http.MethodPost, "/devices/1/wake",
		strings.NewReader(`{}`)), strconv.FormatInt(devID, 10)))
	require.Equal(t, http.StatusConflict, rec.Code)
}

func TestWakeHandler_ScheduleCRUDAndTrigger(t *testing.T) {
	h, conn := newWakeHandlerFixture(t)
	devID := seedHandlerDevice(t, conn, "scheduled", "192.168.1.51", "00:11:22:33:44:77")

	rec := httptest.NewRecorder()
	body := fmt.Sprintf(`{"device_id":%d,"name":"morning","cron_expr":"0 8 * * *","timezone":"UTC"}`, devID)
	h.CreateSchedule(rec, httptest.NewRequest(http.MethodPost, "/wake-schedules", strings.NewReader(body)))
	require.Equal(t, http.StatusCreated, rec.Code)
	var schedule domain.WakeSchedule
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &schedule))
	require.Equal(t, devID, schedule.DeviceID)
	require.NotNil(t, schedule.NextRunAt)

	rec = httptest.NewRecorder()
	h.ListSchedules(rec, httptest.NewRequest(http.MethodGet, "/wake-schedules", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var list struct {
		Schedules []domain.WakeSchedule `json:"schedules"`
		Total     int                   `json:"total"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Equal(t, 1, list.Total)

	sid := strconv.FormatInt(schedule.ID, 10)
	rec = httptest.NewRecorder()
	h.UpdateSchedule(rec, withHandlerID(httptest.NewRequest(http.MethodPut, "/wake-schedules/1",
		strings.NewReader(`{"name":"later","cron_expr":"0 9 * * *","timezone":"UTC","enabled":true}`)), sid))
	require.Equal(t, http.StatusOK, rec.Code)
	var updated domain.WakeSchedule
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &updated))
	require.Equal(t, "later", updated.Name)

	rec = httptest.NewRecorder()
	h.TriggerSchedule(rec, withHandlerID(httptest.NewRequest(http.MethodPost, "/wake-schedules/1/trigger",
		strings.NewReader(`{}`)), sid))
	require.Equal(t, http.StatusAccepted, rec.Code)
	var attempt domain.WakeAttempt
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &attempt))
	require.Equal(t, devID, attempt.DeviceID)

	rec = httptest.NewRecorder()
	h.DeleteSchedule(rec, withHandlerID(httptest.NewRequest(http.MethodDelete, "/wake-schedules/1", nil), sid))
	require.Equal(t, http.StatusNoContent, rec.Code)
}
