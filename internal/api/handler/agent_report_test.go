package handler_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	sqldb "mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	scannerv2runner "mibee-steward/internal/service/scannerv2/runner"
	"mibee-steward/internal/service/scannerv2/store"
	"mibee-steward/internal/testutil"
)

// setupAgentIngestServer builds a minimal server with ONLY the /agents/report
// route behind RequireAgentToken, plus a real runner over an in-memory DB. It
// seeds a network and an agent token bound to it, returning the plaintext token
// + the network id so tests can build authenticated requests and assert the
// network the device lands on.
func setupAgentIngestServer(t *testing.T) (srv *httptest.Server, db *sql.DB, token string, networkID int64) {
	t.Helper()
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	queries := sqldb.New(db)
	middleware.SetAgentQueries(queries)
	t.Cleanup(func() { middleware.SetAgentQueries(nil) })

	// Seed a network + an agent token bound to it.
	cidr := "192.168.2.0/24"
	net, err := queries.CreateNetwork(context.Background(), sqldb.CreateNetworkParams{Name: "lan-62", Cidr: &cidr})
	require.NoError(t, err)
	networkID = net.ID

	plaintext, hash := middleware.GenerateAgentToken()
	_, err = queries.CreateAgentToken(context.Background(), sqldb.CreateAgentTokenParams{
		AgentID: "agent-62", TokenHash: hash, NetworkID: &networkID, Name: "62 subnet agent",
	})
	require.NoError(t, err)
	token = plaintext

	// Real runner: device bridge writes devices/heartbeat_configs against db.
	// engine/heartbeat are nil, ApplyReport only needs the device-bridge path,
	// which uses dbConn directly (heartbeat seeding no-ops when heartbeat is nil).
	rn := scannerv2runner.New(nil, queries, db, nil, 0, nil)
	rn.SetRepo(store.NewSQLiteRepository(db, store.Options{}, nil)) // agent reports carry a per-call networkID
	agentReportHandler := handler.NewAgentReportHandler(rn, queries, db, nil)

	r := chi.NewMux()
	r.Use(chimw.RequestID)
	r.Use(chimw.Recoverer)
	r.Route("/api/v1/agents", func(r chi.Router) {
		r.Use(middleware.RequireAgentToken)
		r.Post("/report", agentReportHandler.Report)
	})
	srv = httptest.NewServer(r)
	t.Cleanup(func() { srv.Close() })
	return srv, db, token, networkID
}

func postReport(t *testing.T, srv *httptest.Server, token string, body interface{}) (int, map[string]interface{}) {
	t.Helper()
	return postReportWithHeader(t, srv, token, "", "", body)
}

// postReportWithHeader is postReport with an extra header set (used to send
// X-Network-State-Hash for the anti-entropy hash-skip tests).
func postReportWithHeader(t *testing.T, srv *httptest.Server, token, header, headerVal string, body interface{}) (int, map[string]interface{}) {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/agents/report", bytes.NewReader(b))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if header != "" {
		req.Header.Set(header, headerVal)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var out map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// TestAgentReport_CreatesDeviceOnAgentNetwork verifies the canonical flow: an
// authenticated agent reports a host, and the center creates the devices row
// tagged with the agent's network_id (from its token, NOT the body).
func TestAgentReport_CreatesDeviceOnAgentNetwork(t *testing.T) {
	srv, db, token, networkID := setupAgentIngestServer(t)

	status, out := postReport(t, srv, token, domain.AgentReport{
		AgentID: "agent-62", NetworkName: "lan-62",
		Hosts: []domain.ReportedHost{
			{IP: "192.168.2.41", Alive: true, MAC: "aa:bb:cc:dd:ee:41", InferredType: "camera", InferredBrand: "hikvision"},
		},
	})
	require.Equal(t, http.StatusOK, status, "body=%v", out)
	require.Equal(t, float64(1), out["added"], "one new device should be added")

	// The device row carries the agent's network_id + normalized MAC.
	var devNetworkID *int64
	var mac string
	err := db.QueryRow(`SELECT network_id, mac_address FROM devices WHERE ip_address = ?`, "192.168.2.41").Scan(&devNetworkID, &mac)
	require.NoError(t, err)
	require.NotNil(t, devNetworkID)
	require.Equal(t, networkID, *devNetworkID, "device must be tagged with the agent's network")
	require.Equal(t, "aa:bb:cc:dd:ee:41", mac)
}

// TestAgentReport_MACPrimaryDedupAcrossNetworks confirms the center merges by
// MAC: the SAME MAC reported under two different agent networks resolves to one
// asset row (the first sighting wins). This is the multi-LAN coexistence rule.
//
// NOTE: the MAC must be a STABLE (universal, non-LAA) one, the locally-
// administered bit (0x02) would trigger the randomized-MAC identity downgrade
// (issue #118 Phase 1) and defeat this test's "one MAC = one asset" premise.
// 08:00:27 is VirtualBox's OUI; its first octet's low nibble (8) is LAA-clear.
func TestAgentReport_MACPrimaryDedupAcrossNetworks(t *testing.T) {
	srv, db, token, networkID := setupAgentIngestServer(t)
	mac := "08:00:27:bb:cc:99"

	// First report: host 192.168.2.50 with this MAC on lan-62.
	_, _ = postReport(t, srv, token, domain.AgentReport{
		AgentID: "agent-62",
		Hosts:   []domain.ReportedHost{{IP: "192.168.2.50", Alive: true, MAC: mac, InferredType: "camera"}},
	})

	// Now simulate a SECOND agent network on the SAME DB: mint a token bound to
	// a different network and report the same MAC at a different IP. lan-63 gets
	// its own cidr so the Layer 2 boundary check (issue #19) accepts 192.168.1.x
	// on it, this also verifies the check is per-network, not global.
	queries := sqldb.New(db)
	net2Cidr := "192.168.1.0/24"
	net2, err := queries.CreateNetwork(context.Background(), sqldb.CreateNetworkParams{Name: "lan-63", Cidr: &net2Cidr})
	require.NoError(t, err)
	plaintext2, hash2 := middleware.GenerateAgentToken()
	_, err = queries.CreateAgentToken(context.Background(), sqldb.CreateAgentTokenParams{
		AgentID: "agent-63", TokenHash: hash2, NetworkID: &net2.ID,
	})
	require.NoError(t, err)

	// Same MAC, different IP (roaming / seen on two LANs).
	_, out := postReport(t, srv, plaintext2, domain.AgentReport{
		AgentID: "agent-63",
		Hosts:   []domain.ReportedHost{{IP: "192.168.1.50", Alive: true, MAC: mac, InferredType: "camera"}},
	})
	// The second report UPDATEd the existing MAC-matched row (not added).
	require.Equal(t, float64(1), out["updated"], "same-MAC host should update the existing row, not add")

	// Still exactly one row for that MAC.
	var n int
	err = db.QueryRow(`SELECT COUNT(*) FROM devices WHERE mac_address = ?`, mac).Scan(&n)
	require.NoError(t, err)
	require.Equal(t, 1, n, "roaming MAC must resolve to a single asset")
	// And it stays tagged with the first network (create-wins; IP refreshed).
	var firstNet *int64
	err = db.QueryRow(`SELECT network_id FROM devices WHERE mac_address = ?`, mac).Scan(&firstNet)
	require.NoError(t, err)
	require.Equal(t, networkID, *firstNet)
}

// TestAgentReport_RejectsMissingToken confirms the ingestion route is gated by
// RequireAgentToken, a request with no Authorization header gets 401.
func TestAgentReport_RejectsMissingToken(t *testing.T) {
	srv, _, _, _ := setupAgentIngestServer(t)
	// Post WITHOUT a token (postReport always sets one; do it raw here).
	b, _ := json.Marshal(domain.AgentReport{Hosts: []domain.ReportedHost{{IP: "1.2.3.4", Alive: true}}})
	resp, err := http.Post(srv.URL+"/api/v1/agents/report", "application/json", bytes.NewReader(b))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

// TestAgentReport_SkipsDeadAndEmptyIP confirms dead hosts and missing-IP hosts
// are skipped (counted), not inserted.
func TestAgentReport_SkipsDeadAndEmptyIP(t *testing.T) {
	srv, db, token, _ := setupAgentIngestServer(t)
	_, out := postReport(t, srv, token, domain.AgentReport{
		Hosts: []domain.ReportedHost{
			{IP: "", Alive: true},              // no IP → skip
			{IP: "192.168.2.99", Alive: false}, // dead → skip
		},
	})
	require.Equal(t, float64(2), out["skipped"])
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM devices`).Scan(&n)
	require.Equal(t, 0, n, "no devices should be inserted for skipped hosts")
}

// TestAgentReport_HashSkip_StableNetwork verifies the anti-entropy fast path:
// when the same X-Network-State-Hash arrives twice, the second report skips the
// device bridge entirely (accepted=0, stable=true), only the lease is refreshed.
func TestAgentReport_HashSkip_StableNetwork(t *testing.T) {
	srv, db, token, _ := setupAgentIngestServer(t)
	host := domain.ReportedHost{IP: "192.168.2.41", Alive: true, MAC: "aa:bb:cc:dd:ee:41", InferredType: "camera"}
	hash := "stable-hash-abc"

	// First report with the hash → full processing (device created).
	status, out := postReportWithHeader(t, srv, token, "X-Network-State-Hash", hash, domain.AgentReport{
		AgentID: "agent-62", Hosts: []domain.ReportedHost{host},
	})
	require.Equal(t, http.StatusOK, status, "body=%v", out)
	require.Equal(t, float64(1), out["added"], "first report adds the device")

	// Second report, SAME hash → should skip (stable=true, accepted=0).
	status2, out2 := postReportWithHeader(t, srv, token, "X-Network-State-Hash", hash, domain.AgentReport{
		AgentID: "agent-62", Hosts: []domain.ReportedHost{host},
	})
	require.Equal(t, http.StatusOK, status2, "body=%v", out2)
	require.Equal(t, true, out2["stable"], "second identical-hash report should be marked stable")
	require.Equal(t, float64(0), out2["accepted"], "stable report should skip the device bridge")

	// Still exactly one device (no duplicate created).
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM devices WHERE ip_address='192.168.2.41'`).Scan(&n)
	require.Equal(t, 1, n, "stable report must not create a duplicate device")
}

// TestAgentReport_HashSkip_ChangedNetwork verifies that when the hash CHANGES
// (network state changed), the handler does full processing and caches the new hash.
func TestAgentReport_HashSkip_ChangedNetwork(t *testing.T) {
	srv, db, token, _ := setupAgentIngestServer(t)

	// First report: one host, hash A.
	postReportWithHeader(t, srv, token, "X-Network-State-Hash", "hash-A", domain.AgentReport{
		AgentID: "agent-62",
		Hosts:   []domain.ReportedHost{{IP: "192.168.2.41", Alive: true, MAC: "aa:bb:cc:dd:ee:41", InferredType: "camera"}},
	})

	// Second report: a NEW host appears → hash B (different). Full processing.
	status, out := postReportWithHeader(t, srv, token, "X-Network-State-Hash", "hash-B", domain.AgentReport{
		AgentID: "agent-62",
		Hosts: []domain.ReportedHost{
			{IP: "192.168.2.41", Alive: true, MAC: "aa:bb:cc:dd:ee:41", InferredType: "camera"},
			{IP: "192.168.2.42", Alive: true, MAC: "aa:bb:cc:dd:ee:42", InferredType: "server"},
		},
	})
	require.Equal(t, http.StatusOK, status, "body=%v", out)
	require.Equal(t, float64(1), out["added"], "changed network should process fully (new host 42 added)")
	require.NotEqual(t, true, out["stable"], "changed network should NOT be marked stable")

	// Third report: same hash B → now stable skip.
	_, out3 := postReportWithHeader(t, srv, token, "X-Network-State-Hash", "hash-B", domain.AgentReport{
		AgentID: "agent-62",
		Hosts: []domain.ReportedHost{
			{IP: "192.168.2.41", Alive: true, MAC: "aa:bb:cc:dd:ee:41", InferredType: "camera"},
			{IP: "192.168.2.42", Alive: true, MAC: "aa:bb:cc:dd:ee:42", InferredType: "server"},
		},
	})
	require.Equal(t, true, out3["stable"], "same hash again → stable skip")

	// Two devices total.
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM devices`).Scan(&n)
	require.Equal(t, 2, n, "exactly two devices after changed-network sequence")
}

// TestAgentReport_BackfillNetworkCIDR covers the prerequisite backfill (issue
// #19 前置工作): an agent shipping its configured CIDR fills a missing
// networks.cidr, which then ENABLES the Layer 2 boundary check on the very next
// report. This is how agent networks (created without cidr today) become
// enforceable without a manual admin step.
func TestAgentReport_BackfillNetworkCIDR(t *testing.T) {
	// Fresh server, but re-seed a network WITHOUT cidr (mimicking an agent
	// network created via the admin API before cidr was required).
	dbConn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { dbConn.Close() })
	queries := sqldb.New(dbConn)
	middleware.SetAgentQueries(queries)
	t.Cleanup(func() { middleware.SetAgentQueries(nil) })

	net, err := queries.CreateNetwork(context.Background(), sqldb.CreateNetworkParams{Name: "lan-99"}) // no cidr
	require.NoError(t, err)
	networkID := net.ID
	plaintext, hash := middleware.GenerateAgentToken()
	_, err = queries.CreateAgentToken(context.Background(), sqldb.CreateAgentTokenParams{
		AgentID: "agent-99", TokenHash: hash, NetworkID: &networkID, Name: "99 subnet agent",
	})
	require.NoError(t, err)

	rn := scannerv2runner.New(nil, queries, dbConn, nil, 0, nil)
	rn.SetRepo(store.NewSQLiteRepository(dbConn, store.Options{}, nil))
	h := handler.NewAgentReportHandler(rn, queries, dbConn, nil)
	r := chi.NewMux()
	r.Use(chimw.RequestID)
	r.Use(chimw.Recoverer)
	r.Route("/api/v1/agents", func(r chi.Router) {
		r.Use(middleware.RequireAgentToken)
		r.Post("/report", h.Report)
	})
	srv := httptest.NewServer(r)
	t.Cleanup(func() { srv.Close() })

	// Report 1: ships the cidr + an in-network host. The backfill runs, THEN the
	// boundary check (now armed) accepts the host.
	postReport(t, srv, plaintext, domain.AgentReport{
		AgentID:     "agent-99",
		NetworkCIDR: "192.168.99.0/24",
		Hosts:       []domain.ReportedHost{{IP: "192.168.99.5", Alive: true, MAC: "aa:bb:cc:dd:ee:99"}},
	})

	// networks.cidr is now populated.
	var gotCidr sql.NullString
	err = dbConn.QueryRow(`SELECT cidr FROM networks WHERE id = ?`, networkID).Scan(&gotCidr)
	require.NoError(t, err)
	require.True(t, gotCidr.Valid)
	require.Equal(t, "192.168.99.0/24", gotCidr.String)

	// Report 2: now that cidr is set, an out-of-network host is REJECTED.
	_, out := postReport(t, srv, plaintext, domain.AgentReport{
		AgentID: "agent-99",
		Hosts:   []domain.ReportedHost{{IP: "192.168.100.5", Alive: true, MAC: "aa:bb:cc:dd:ee:aa"}},
	})
	require.Equal(t, float64(1), out["out_of_network"], "after backfill the boundary check is armed")

	// Report 3: a second agent reporting a DIFFERENT cidr for the same network
	// must NOT clobber the now-established value (admin/prior-report wins).
	_, out = postReport(t, srv, plaintext, domain.AgentReport{
		AgentID:     "agent-99",
		NetworkCIDR: "10.0.0.0/8", // disagrees
		Hosts:       []domain.ReportedHost{{IP: "192.168.99.6", Alive: true, MAC: "aa:bb:cc:dd:ee:99b"}},
	})
	// 192.168.99.6 is still accepted under the original cidr.
	require.Equal(t, float64(0), out["out_of_network"])
	err = dbConn.QueryRow(`SELECT cidr FROM networks WHERE id = ?`, networkID).Scan(&gotCidr)
	require.NoError(t, err)
	require.Equal(t, "192.168.99.0/24", gotCidr.String, "disagreeing report must not clobber the established cidr")
}

// TestAgentReport_BackfillNetworkCIDR_FromSelfInterfaces covers the #686
// fallback: an agent shipping NO configured NetworkCIDR but a detected
// meta.self_interfaces list still fills the blank networks.cidr — with the
// PRIMARY interface's subnet, not a secondary one.
func TestAgentReport_BackfillNetworkCIDR_FromSelfInterfaces(t *testing.T) {
	dbConn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { dbConn.Close() })
	queries := sqldb.New(dbConn)
	middleware.SetAgentQueries(queries)
	t.Cleanup(func() { middleware.SetAgentQueries(nil) })

	net, err := queries.CreateNetwork(context.Background(), sqldb.CreateNetworkParams{Name: "lan-77"}) // no cidr
	require.NoError(t, err)
	networkID := net.ID
	plaintext, hash := middleware.GenerateAgentToken()
	_, err = queries.CreateAgentToken(context.Background(), sqldb.CreateAgentTokenParams{
		AgentID: "agent-77", TokenHash: hash, NetworkID: &networkID, Name: "77 subnet agent",
	})
	require.NoError(t, err)

	rn := scannerv2runner.New(nil, queries, dbConn, nil, 0, nil)
	rn.SetRepo(store.NewSQLiteRepository(dbConn, store.Options{}, nil))
	h := handler.NewAgentReportHandler(rn, queries, dbConn, nil)
	r := chi.NewMux()
	r.Use(chimw.RequestID)
	r.Use(chimw.Recoverer)
	r.Route("/api/v1/agents", func(r chi.Router) {
		r.Use(middleware.RequireAgentToken)
		r.Post("/report", h.Report)
	})
	srv := httptest.NewServer(r)
	t.Cleanup(func() { srv.Close() })

	// No NetworkCIDR (unconfigured claim); the detected list has a secondary
	// /28 FIRST-ish ordering quirk by design: primary must win regardless of
	// list position.
	postReport(t, srv, plaintext, domain.AgentReport{
		AgentID: "agent-77",
		Meta: &domain.AgentMeta{
			Version: "mibee-agent-rs/0.2.2-test",
			SelfInterfaces: []domain.AgentSelfInterface{
				{Name: "eth9", CIDR: "10.77.0.16/28"},
				{Name: "eth0", CIDR: "192.168.77.0/24", Primary: true},
			},
		},
		Hosts: []domain.ReportedHost{{IP: "192.168.77.5", Alive: true, MAC: "aa:bb:cc:dd:ee:77"}},
	})

	var gotCidr sql.NullString
	err = dbConn.QueryRow(`SELECT cidr FROM networks WHERE id = ?`, networkID).Scan(&gotCidr)
	require.NoError(t, err)
	require.True(t, gotCidr.Valid, "blank cidr must be filled from the detected primary")
	require.Equal(t, "192.168.77.0/24", gotCidr.String)

	// A later report's DETECTED value must not clobber the established cidr
	// (same non-clobber rule as the configured claim).
	postReport(t, srv, plaintext, domain.AgentReport{
		AgentID: "agent-77",
		Meta: &domain.AgentMeta{SelfInterfaces: []domain.AgentSelfInterface{
			{Name: "eth0", CIDR: "10.99.0.0/24", Primary: true},
		}},
	})
	err = dbConn.QueryRow(`SELECT cidr FROM networks WHERE id = ?`, networkID).Scan(&gotCidr)
	require.NoError(t, err)
	require.Equal(t, "192.168.77.0/24", gotCidr.String, "detected value never overwrites an established cidr")
}

// TestAgentReport_BoundaryCheck_Layer2 covers the center-side per-host CIDR
// gate (issue #19 Layer 2): hosts whose IP falls outside the reporting agent's
// network CIDR are dropped from BOTH the device bridge and the lease refresh;
// the exact defense that would have stopped agent-62 stranding 63.x devices.
func TestAgentReport_BoundaryCheck_Layer2(t *testing.T) {
	srv, db, token, networkID := setupAgentIngestServer(t)
	// networkID is lan-62 with cidr 192.168.2.0/24 (seeded in setup).

	t.Run("out-of-network host dropped, not created", func(t *testing.T) {
		status, out := postReport(t, srv, token, domain.AgentReport{
			AgentID: "agent-62",
			Hosts:   []domain.ReportedHost{{IP: "192.168.1.20", Alive: true, MAC: "aa:bb:cc:dd:ee:20"}},
		})
		require.Equal(t, http.StatusOK, status)
		// out_of_network reports the drop in the ack.
		require.Equal(t, float64(1), out["out_of_network"])
		// No device row created for the foreign IP.
		var n int
		err := db.QueryRow(`SELECT COUNT(*) FROM devices WHERE ip_address = ?`, "192.168.1.20").Scan(&n)
		require.NoError(t, err)
		require.Equal(t, 0, n, "out-of-network host must not create a device")
		// And no lease refreshed for it.
		var ls int
		err = db.QueryRow(`SELECT COUNT(*) FROM scan_snapshots WHERE network_id = ? AND ip = ?`, networkID, "192.168.1.20").Scan(&ls)
		require.NoError(t, err)
		require.Equal(t, 0, ls, "out-of-network host must not refresh a lease")
	})

	t.Run("mixed report: in-network kept, out-of-network dropped", func(t *testing.T) {
		_, out := postReport(t, srv, token, domain.AgentReport{
			AgentID: "agent-62",
			Hosts: []domain.ReportedHost{
				{IP: "192.168.2.41", Alive: true, MAC: "aa:bb:cc:dd:ee:41"},
				{IP: "192.168.1.41", Alive: true, MAC: "aa:bb:cc:dd:ee:63"}, // foreign
				{IP: "10.0.0.5", Alive: true, MAC: "aa:bb:cc:dd:ee:0a"},     // foreign
			},
		})
		require.Equal(t, float64(2), out["out_of_network"])
		require.Equal(t, float64(1), out["added"], "only the in-network host was added")
		// Only the .62.41 row exists.
		var n int
		err := db.QueryRow(`SELECT COUNT(*) FROM devices WHERE ip_address = '192.168.2.41'`).Scan(&n)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		err = db.QueryRow(`SELECT COUNT(*) FROM devices WHERE ip_address IN ('192.168.1.41','10.0.0.5')`).Scan(&n)
		require.NoError(t, err)
		require.Equal(t, 0, n)
	})

	t.Run("boundary check also applies on the stable-hash fast path", func(t *testing.T) {
		// Prime the hash cache with a report, then re-send the SAME hash with a
		// foreign host mixed in. The fast path must still drop the foreign host's
		// lease refresh.
		// First report to establish state + cache a hash.
		hosts := []domain.ReportedHost{{IP: "192.168.2.77", Alive: true, MAC: "aa:bb:cc:dd:ee:77"}}
		_, _ = postReport(t, srv, token, domain.AgentReport{AgentID: "agent-62", Hosts: hosts})
		// Send with a hash; the center caches whatever hash we send (no prior).
		_, _ = postReportWithHeader(t, srv, token, "X-Network-State-Hash", "stable-1",
			domain.AgentReport{AgentID: "agent-62", Hosts: hosts})
		// Now re-send the SAME hash but with a foreign host added. Hash matches
		// → fast path. The foreign host must NOT get a lease.
		hostsMixed := append([]domain.ReportedHost(nil), hosts...)
		hostsMixed = append(hostsMixed, domain.ReportedHost{IP: "192.168.1.77", Alive: true, MAC: "aa:bb:cc:dd:ee:c77"})
		_, out := postReportWithHeader(t, srv, token, "X-Network-State-Hash", "stable-1",
			domain.AgentReport{AgentID: "agent-62", Hosts: hostsMixed})
		require.Equal(t, true, out["stable"], "hash matched → fast path taken")
		require.Equal(t, float64(1), out["out_of_network"], "foreign host dropped even on fast path")
		var ls int
		err := db.QueryRow(`SELECT COUNT(*) FROM scan_snapshots WHERE network_id = ? AND ip = ?`, networkID, "192.168.1.77").Scan(&ls)
		require.NoError(t, err)
		require.Equal(t, 0, ls, "fast path must not refresh a foreign lease")
	})
}

// TestAgentReport_NeighborsPersistDeviceEdges verifies the wire neighbors
// array survives ingest: the handler's apply path records device_neighbors
// rows for the reported device (the same table the local-scan L2 probes and
// the topology view read).
func TestAgentReport_NeighborsPersistDeviceEdges(t *testing.T) {
	srv, db, token, networkID := setupAgentIngestServer(t)

	body := map[string]interface{}{
		"agent_id": "agent-62",
		"hosts": []map[string]interface{}{
			{
				"ip": "192.168.2.10", "alive": true, "mac": "aa:bb:cc:dd:ee:10",
				"neighbors": []map[string]interface{}{
					{
						"neighbor_mac": "AA-BB-CC-DD-EE-41", "protocol": "LLDP",
						"local_port": "ge-0/0/1", "remote_port": "swp1",
						"sys_name": "sw-core", "source": "active:lldp_mib",
					},
					{"neighbor_mac": "aa:bb:cc:dd:ee:42", "protocol": "Bridge-MIB", "local_port": "eth0.1"},
					{"neighbor_mac": "", "protocol": "LLDP"}, // dropped: no MAC
					{"neighbor_mac": "aa:bb:cc:dd:ee:43"},    // dropped: no protocol
				},
			},
		},
	}
	code, out := postReport(t, srv, token, body)
	require.Equal(t, http.StatusOK, code, "%v", out)
	require.Equal(t, float64(1), out["accepted"], "%v", out)

	var rows []struct {
		DeviceID    int64
		NeighborMAC string
		Protocol    string
		LocalPort   sql.NullString
	}
	rs, err := db.Query(`SELECT device_id, neighbor_mac, protocol, local_port FROM device_neighbors ORDER BY neighbor_mac`)
	require.NoError(t, err)
	defer rs.Close()
	for rs.Next() {
		var r struct {
			DeviceID    int64
			NeighborMAC string
			Protocol    string
			LocalPort   sql.NullString
		}
		require.NoError(t, rs.Scan(&r.DeviceID, &r.NeighborMAC, &r.Protocol, &r.LocalPort))
		rows = append(rows, r)
	}
	require.NoError(t, rs.Err())
	require.Len(t, rows, 2)
	require.Equal(t, "aa:bb:cc:dd:ee:41", rows[0].NeighborMAC)
	require.Equal(t, "LLDP", rows[0].Protocol)
	require.True(t, rows[0].LocalPort.Valid)
	require.Equal(t, "ge-0/0/1", rows[0].LocalPort.String)
	require.Equal(t, "aa:bb:cc:dd:ee:42", rows[1].NeighborMAC)
	require.Equal(t, "Bridge-MIB", rows[1].Protocol)

	// The edge must attach to a device on the agent's network.
	var netID sql.NullInt64
	err = db.QueryRow(`SELECT network_id FROM devices WHERE id = ?`, rows[0].DeviceID).Scan(&netID)
	require.NoError(t, err)
	require.True(t, netID.Valid)
	require.Equal(t, networkID, netID.Int64)
}

// TestAgentReport_MultiHomedMACStable covers the dual-live-IP shape field-found
// on the rig 2026-10-06: one MAC holding TWO live ips in the SAME report
// (R4S dual-NIC bonding: .60+.220; rpi dual DHCP lease: .161+.118). MAC-primary
// resolution saw the second ip as a "roam to a free ip" and moved the row every
// report — with map-ordered host application the row ping-ponged at full scan
// cadence (3-4 change_log ip moves/hour/device). The fix: when the report batch
// itself contains the row's current ip for the same MAC, the roam is downgraded
// to an in-place update and the scanned ip is recorded as an alias
// (scan_attributes.extras.ip_aliases).
func TestAgentReport_MultiHomedMACStable(t *testing.T) {
	srv, db, token, _ := setupAgentIngestServer(t)

	const mac = "bc:ad:28:11:22:33" // universal OUI, not locally administered
	hostAt := func(ip string) map[string]interface{} {
		return map[string]interface{}{
			"ip": ip, "alive": true, "mac": mac, "hostname": "dualhome-demo",
		}
	}

	// Batch 1: both live ips in one report, .10 first.
	code, out := postReport(t, srv, token, map[string]interface{}{
		"agent_id": "agent-62", "origin": "scan",
		"hosts": []map[string]interface{}{hostAt("192.168.2.10"), hostAt("192.168.2.20")},
	})
	require.Equal(t, http.StatusOK, code, "%v", out)

	var id1 int64
	var ip1 string
	require.NoError(t, db.QueryRow(`SELECT id, ip_address FROM devices WHERE mac_address = ?`, mac).Scan(&id1, &ip1))
	require.Equal(t, "192.168.2.10", ip1)

	// Batch 2 (identical set, REVERSED order — application order must not
	// decide where the row lives). Without the fix this report ROAMs the row to
	// .20; with it, the row stays and the twin is recorded as an alias.
	code, out = postReport(t, srv, token, map[string]interface{}{
		"agent_id": "agent-62", "origin": "scan",
		"hosts": []map[string]interface{}{hostAt("192.168.2.20"), hostAt("192.168.2.10")},
	})
	require.Equal(t, http.StatusOK, code, "%v", out)

	var id2 int64
	var ip2, attrs2 string
	require.NoError(t, db.QueryRow(`SELECT id, ip_address, scan_attributes FROM devices WHERE mac_address = ?`, mac).Scan(&id2, &ip2, &attrs2))
	require.Equal(t, id1, id2, "one row per MAC")
	require.Equal(t, "192.168.2.10", ip2, "row must not ping-pong between the twin ips")

	// The alias is visible in scan_attributes extras.
	var attrs struct {
		Extras map[string]string `json:"extras"`
	}
	require.NoError(t, json.Unmarshal([]byte(attrs2), &attrs))
	require.Equal(t, "192.168.2.20", attrs.Extras["ip_aliases"], "twin ip recorded as alias: %s", attrs2)

	// Batch 3: the .10 twin goes away — a genuine roam to the surviving ip must
	// still work (multi-home stability must not pin the row to a dead ip).
	code, out = postReport(t, srv, token, map[string]interface{}{
		"agent_id": "agent-62", "origin": "scan",
		"hosts": []map[string]interface{}{hostAt("192.168.2.20")},
	})
	require.Equal(t, http.StatusOK, code, "%v", out)
	var ip3 string
	require.NoError(t, db.QueryRow(`SELECT ip_address FROM devices WHERE mac_address = ?`, mac).Scan(&ip3))
	require.Equal(t, "192.168.2.20", ip3, "genuine roam still works")

	// No ip ping-pong churn in change_log between batch 1 and 2: zero
	// device_changed entries that move ip_address for this device after the
	// initial creation stabilized it.
	var moves int
	require.NoError(t, db.QueryRow(`
		SELECT COUNT(*) FROM change_log
		WHERE entity_type = 'device' AND entity_id = ?
		  AND json_extract(after_data, '$.ip_address') IS NOT NULL
		  AND json_extract(before_data, '$.ip_address') IS NOT NULL
		  AND json_extract(before_data, '$.ip_address') != json_extract(after_data, '$.ip_address')`,
		id1).Scan(&moves))
	require.Zerof(t, moves, "stable twin batch must not relocate the row (churn was the bug)")
}

// TestAgentReport_MaterializesTopologyEdgesAndScanResults covers the agent-side
// halves of the graph/results pipeline that the local Runner finalize used to
// own alone: (a) wire neighbors whose BOTH endpoints are known devices must
// promote into topology_edges (the topology view reads only that table), and
// (b) a scan-origin batch must write per-host scan_results linked to the
// network's pending dispatch-run (the 扫描结果 page browses that table and was
// empty on agent-only centers).
func TestAgentReport_MaterializesTopologyEdgesAndScanResults(t *testing.T) {
	srv, db, token, networkID := setupAgentIngestServer(t)

	// A pending dispatch-run for this network (dispatch creates it "running";
	// the report closes it via backfillAgentRunStats and now also fills
	// scan_results under it). Raw SQL: the sqlc CreateScanTask query predates
	// the network_id column.
	var taskID int64
	require.NoError(t, db.QueryRow(`
		INSERT INTO scan_tasks (name, targets, cron_expr, network_id, enabled)
		VALUES ('lan-62 sweep', '192.168.2.0/24', '', ?, 1) RETURNING id`, networkID).Scan(&taskID))
	started := time.Now().Add(-time.Minute)
	var runID int64
	require.NoError(t, db.QueryRow(`
		INSERT INTO scan_task_runs (task_id, status, started_at, total_hosts, alive_hosts)
		VALUES (?, 'running', ?, 0, 0) RETURNING id`, taskID, started).Scan(&runID))
	_ = runID

	body := map[string]interface{}{
		"agent_id": "agent-62",
		"origin":   "scan",
		"hosts": []map[string]interface{}{
			// Two devices that see each other via LLDP → both endpoints known
			// → a topology_edges row must exist after the report.
			{
				"ip": "192.168.2.10", "alive": true, "mac": "aa:bb:cc:dd:ee:10",
				"neighbors": []map[string]interface{}{
					{"neighbor_mac": "aa:bb:cc:dd:ee:11", "protocol": "LLDP"},
				},
			},
			{
				"ip": "192.168.2.11", "alive": true, "mac": "aa:bb:cc:dd:ee:11",
				"neighbors": []map[string]interface{}{
					{"neighbor_mac": "aa:bb:cc:dd:ee:10", "protocol": "LLDP"},
				},
			},
			// A device whose neighbor is NOT a known device: stays in
			// device_neighbors only, no edge row.
			{
				"ip": "192.168.2.12", "alive": true, "mac": "aa:bb:cc:dd:ee:12",
				"neighbors": []map[string]interface{}{
					{"neighbor_mac": "aa:bb:cc:dd:ee:99", "protocol": "ARP"},
				},
			},
			{"ip": "192.168.2.13", "alive": false, "mac": "aa:bb:cc:dd:ee:13"}, // dead: no scan_results row
		},
	}
	code, out := postReport(t, srv, token, body)
	require.Equal(t, http.StatusOK, code, "%v", out)

	// (a) topology_edges: exactly the resolved LLDP pair (deduped per direction
	// is fine — UNIQUE(from,to,edge_type) keeps one row per directed edge).
	var edgeCount, resolvedPairs int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM topology_edges`).Scan(&edgeCount))
	require.NoError(t, db.QueryRow(`
		SELECT COUNT(*) FROM topology_edges e
		JOIN devices d1 ON d1.id = e.from_device_id
		JOIN devices d2 ON d2.id = e.to_device_id
		WHERE d1.mac_address = 'aa:bb:cc:dd:ee:10' AND d2.mac_address = 'aa:bb:cc:dd:ee:11'
		   OR d1.mac_address = 'aa:bb:cc:dd:ee:11' AND d2.mac_address = 'aa:bb:cc:dd:ee:10'`).Scan(&resolvedPairs))
	require.Positive(t, edgeCount)
	require.Positive(t, resolvedPairs)

	// (b) scan_results: three alive in-network hosts, one dead → 3 rows, all
	// linked to the pending run's task.
	var results, linked int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM scan_results WHERE alive = 1`).Scan(&results))
	require.NoError(t, db.QueryRow(`
		SELECT COUNT(*) FROM scan_results r
		JOIN scan_task_runs run ON run.id = r.run_id
		JOIN scan_tasks tk ON tk.id = r.task_id
		WHERE tk.network_id = ?`, networkID).Scan(&linked))
	require.Equal(t, 3, results)
	require.Equal(t, 3, linked)
}

// TestAgentReport_PassiveReportPreservesServices pins the #612 fix: a passive
// batch re-reports a known host with every probe field empty (the agent
// restart scenario that once cleared a whole network's services) — the bridge
// must keep the scanned-in services while still enriching identity (the
// passive hostname lands). The inverse direction is pinned too: an ACTIVE
// scan batch that observed no services DOES clear stale ones.
func TestAgentReport_PassiveReportPreservesServices(t *testing.T) {
	srv, db, token, _ := setupAgentIngestServer(t)
	mac := "08:00:27:11:22:60"
	ip := "192.168.2.60"

	// 1. Scan-shaped report with a service → the row carries it.
	status, out := postReport(t, srv, token, domain.AgentReport{
		AgentID: "agent-62",
		Hosts: []domain.ReportedHost{{
			IP: ip, Alive: true, MAC: mac,
			Services: []domain.ReportedService{{Service: "http", Port: 80, Protocol: "tcp"}},
		}},
	})
	require.Equal(t, http.StatusOK, status, "body=%v", out)
	var svcs string
	require.NoError(t, db.QueryRow(`SELECT detected_services FROM devices WHERE ip_address = ?`, ip).Scan(&svcs))
	require.Contains(t, svcs, `"http"`, "scan report must land the service")

	// 2. Passive batch: same host, all probe fields empty, only a hostname.
	status2, out2 := postReport(t, srv, token, domain.AgentReport{
		AgentID: "agent-62", Origin: "passive",
		Hosts: []domain.ReportedHost{{IP: ip, Alive: true, MAC: mac, Hostname: "printer-hall"}},
	})
	require.Equal(t, http.StatusOK, status2, "body=%v", out2)
	var svcs2, name string
	require.NoError(t, db.QueryRow(`SELECT detected_services, COALESCE(name,'') FROM devices WHERE ip_address = ?`, ip).Scan(&svcs2, &name))
	require.Contains(t, svcs2, `"http"`, "passive report must NOT clear scanned-in services (#612)")
	require.Equal(t, "printer-hall", name, "passive identity (hostname) still enriches the row")

	// 3. Active scan batch WITHOUT services → stale services cleared (the
	// authoritative-observation direction the CASE-keep must not break).
	status3, out3 := postReport(t, srv, token, domain.AgentReport{
		AgentID: "agent-62",
		Hosts:   []domain.ReportedHost{{IP: ip, Alive: true, MAC: mac}},
	})
	require.Equal(t, http.StatusOK, status3, "body=%v", out3)
	var svcs3 string
	require.NoError(t, db.QueryRow(`SELECT detected_services FROM devices WHERE ip_address = ?`, ip).Scan(&svcs3))
	require.Equal(t, "[]", svcs3, "an active scan that observed no services clears stale ones")
}

// TestAgentReport_PassiveFirstSightingStoresEmptyArray: a host first seen by a
// passive batch gets a canonical '[]' in detected_services (not the empty
// preserve-marker), so the UI's JSON parsers never trip on the sentinel.
func TestAgentReport_PassiveFirstSightingStoresEmptyArray(t *testing.T) {
	srv, db, token, _ := setupAgentIngestServer(t)

	status, out := postReport(t, srv, token, domain.AgentReport{
		AgentID: "agent-62", Origin: "passive",
		Hosts: []domain.ReportedHost{{IP: "192.168.2.61", Alive: true, MAC: "08:00:27:11:22:61"}},
	})
	require.Equal(t, http.StatusOK, status, "body=%v", out)
	require.Equal(t, float64(1), out["added"], "passive first sighting creates the device")

	var svcs, ports string
	require.NoError(t, db.QueryRow(`SELECT detected_services, open_ports FROM devices WHERE ip_address = '192.168.2.61'`).Scan(&svcs, &ports))
	require.Equal(t, "[]", svcs)
	require.Equal(t, "[]", ports)
}

// TestAgentReport_HashSkip_ReconcilesWipedServices pins the #612 fast-path
// heal: a device whose service columns were wiped out-of-band (the historical
// passive-empty overwrite) is restored by the NEXT stable-hash report — the
// state hash says "nothing changed", so the skipped bridge would otherwise
// never re-land them.
func TestAgentReport_HashSkip_ReconcilesWipedServices(t *testing.T) {
	srv, db, token, _ := setupAgentIngestServer(t)
	ip := "192.168.2.62"
	host := domain.ReportedHost{
		IP: ip, Alive: true, MAC: "08:00:27:11:22:62",
		Services: []domain.ReportedService{{Service: "ssh", Port: 22, Protocol: "tcp"}},
	}

	// 1. Scan batch with hash → services land, hash cached.
	status, out := postReportWithHeader(t, srv, token, "X-Network-State-Hash", "hash-X", domain.AgentReport{
		AgentID: "agent-62", Hosts: []domain.ReportedHost{host},
	})
	require.Equal(t, http.StatusOK, status, "body=%v", out)
	var svcs string
	require.NoError(t, db.QueryRow(`SELECT detected_services FROM devices WHERE ip_address = ?`, ip).Scan(&svcs))
	require.Contains(t, svcs, `"ssh"`)

	// 2. Simulate the historical wipe: services cleared center-side, out of
	// band (what a pre-#612 passive empty-field report did).
	_, err := db.Exec(`UPDATE devices SET open_ports = '', detected_services = '' WHERE ip_address = ?`, ip)
	require.NoError(t, err)

	// 3. Same hash again → fast path taken, and the reconcile heals the row.
	status2, out2 := postReportWithHeader(t, srv, token, "X-Network-State-Hash", "hash-X", domain.AgentReport{
		AgentID: "agent-62", Hosts: []domain.ReportedHost{host},
	})
	require.Equal(t, http.StatusOK, status2, "body=%v", out2)
	require.Equal(t, true, out2["stable"], "identical hash must still take the fast path")
	require.Equal(t, float64(1), out2["reconciled"], "the wiped row is healed on the stable path")

	var svcs2 string
	require.NoError(t, db.QueryRow(`SELECT detected_services FROM devices WHERE ip_address = ?`, ip).Scan(&svcs2))
	require.Contains(t, svcs2, `"ssh"`, "services re-landed by the reconcile")

	// 4. Third identical report: steady state — stable, nothing left to heal.
	_, out3 := postReportWithHeader(t, srv, token, "X-Network-State-Hash", "hash-X", domain.AgentReport{
		AgentID: "agent-62", Hosts: []domain.ReportedHost{host},
	})
	require.Equal(t, true, out3["stable"])
	require.Equal(t, float64(0), out3["reconciled"], "healed row no longer matches the reconcile predicate")
}

// TestAgentReport_HashSkip_HealsMissingAndOfflineRows: the anti-entropy hash
// covers only the alive IP set, so a stable report used to leave a parked or
// deleted device row broken forever. The fast path must heal row presence and
// status for the unchanged set, not just refresh leases.
func TestAgentReport_HashSkip_HealsMissingAndOfflineRows(t *testing.T) {
	srv, db, token, _ := setupAgentIngestServer(t)
	body := domain.AgentReport{
		AgentID: "agent-62",
		Hosts: []domain.ReportedHost{
			{IP: "192.168.2.60", Alive: true, MAC: "08:00:27:aa:bb:60", InferredType: "camera"},
			{IP: "192.168.2.61", Alive: true, MAC: "08:00:27:aa:bb:61", InferredType: "camera"},
		},
	}
	const hash = "stable-heal-hash"

	status, out := postReportWithHeader(t, srv, token, "X-Network-State-Hash", hash, body)
	require.Equal(t, http.StatusOK, status, "body=%v", out)
	require.Equal(t, float64(2), out["added"])

	// Break both rows behind the unchanged alive set.
	var id60 int64
	require.NoError(t, db.QueryRow(`SELECT id FROM devices WHERE ip_address='192.168.2.60'`).Scan(&id60))
	_, err := db.Exec(`UPDATE devices SET ip_address = '#park:' || id, status='offline' WHERE id = ?`, id60)
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM devices WHERE ip_address='192.168.2.61'`)
	require.NoError(t, err)

	// Same hash: the fast path runs, and the row-presence heal repairs both.
	status2, out2 := postReportWithHeader(t, srv, token, "X-Network-State-Hash", hash, body)
	require.Equal(t, http.StatusOK, status2, "body=%v", out2)
	require.Equal(t, true, out2["stable"])

	var ip, rowStatus string
	require.NoError(t, db.QueryRow(`SELECT ip_address, status FROM devices WHERE id = ?`, id60).Scan(&ip, &rowStatus))
	require.Equal(t, "192.168.2.60", ip, "parked row must return to its reported address")
	require.Equal(t, "online", rowStatus, "reported-alive row must be online")

	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM devices WHERE ip_address='192.168.2.61'`).Scan(&n))
	require.Equal(t, 1, n, "deleted row must be recreated from the stable report")
}
