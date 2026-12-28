# Web UI Tour

Every management capability of MiBee Steward ships inside its built-in web UI, embedded in the single Go binary, no separate frontend infrastructure required. This page walks through the interface area by area (screenshots show the light theme, captured from a live instance with sanitized demo data).

> The UI supports Chinese / English switching (language selector at the bottom of the sidebar) and light / dark themes. Screenshots below use the light theme.

The sidebar is organized by **places, not features** (#776): five entries — **Overview** (`/dashboard`), **Assets** (`/devices`), **Networks** (`/network-center`), **Observation** (`/probes`), and **Administration** (`/users`, admins only). Capabilities live inside each place as a tab bar — Assets holds devices, identity review, changes, archive, fingerprint coverage, documents and the scan center; Networks holds the Network Center, the segment registry and the collector fleet; Administration holds users, the audit log and the settings centre. Routes and URLs are unchanged, so every bookmark, deep link and API path still resolves.

## Login

The first visit to `http://<host>:8080` redirects to the login page. Sign in with the initial admin account (`admin` + the password from `auth.initial_admin_password`); TOTP two-factor authentication is supported, and user registration is admin-initiated.

![Login page](images/login.webp)

## Dashboard

The dashboard is the landing view: device status distribution, heartbeat success rate, device type distribution, and other widget cards; recent scan activity (alive / new / duration); and the offline devices that need attention. Two ledger-caliber cards join the grid (#669): **lifecycle distribution** (the active fleet by ledger state, archive excluded) and **device count by tag** (per dictionary tag — a device counts once per carried tag, so the sum may exceed the total). Every default chart card (status pie, type pie, location bar, lifecycle bar, tag bar) carries a **2D/3D toggle** (#741) next to the page actions: 3D re-renders it as an isometric pseudo-3D chart — extruded pies and cuboid bars drawn by echarts custom series, no extra dependency — with the preference persisting per browser; the heartbeat gauge has no 3D analog and stays 2D. The widget layout is customizable (add/remove widgets), and a scan can be kicked off from the top-right corner.

![Dashboard](images/dashboard.webp)

## Device Inventory

The device list is the day-to-day workhorse: every registered device across all networks, filterable by status/type/lifecycle, searchable, and sortable. Each row shows IP, MAC, OUI vendor, inferred type and brand, and online status; the identification source (protocol evidence vs hostname heuristic) is distinguished by a badge. Two asset-ledger layers ride on top (#665, #669): dictionary **tag chips** under the name (batch tagging over selected rows, server-side `tag_id` filtering), and the **lifecycle badge** for non-`in_use` states (spare / in repair / lent out / retired in muted state colors — the population norm stays quiet). The ledger itself — lifecycle state, responsible person (owner), and the organization's asset number — is edited in the device form; a physical asset with neither IP nor MAC is a first-class device whose `asset_no` is its identity, and the search box matches owner and asset number too.

![Device list](images/devices.webp)

Click any device for the detail page: base info, scan attributes (SNMP sysName/description, open ports, detected services and versions), TLS certificates, heartbeat history, neighbor relationships, config backup versions, and attached documents, all on one page. The **Network Diagnosis** panel (#761/#767) answers "is this device really changing its IP?" with verdict badges and an evidence panel (address timeline, liveness facts, sibling rows) — pull-based on demand, deliberately **not** an alert.

Possible duplicate rows carry a server-computed **identity review** badge. The device list requests all badges for the current page in one batch; matching still compares against the caller's full authorized inventory, not only the visible page. Click the badge (or open the device's **Identity** tab) to inspect normalized hostname, serial, MAC aliases, leaf TLS fingerprints, multi-homed/stale facts, evidence coverage, and each candidate's supporting and counter-evidence.

The **Identity Review** tab (`/identity`, #781) summarizes the active inventory and lists candidate pairs with confidence, signals, temporal overlap, and expandable evidence. Candidates remain suggestions only: scores never trigger a merge, rename, split, or configuration change. The same page now hosts **Identity v1 governance**: operators/admins can explicitly soft-merge two rows, undo a merge with a reason, approve/revoke MAC aliases, and inspect durable operation history. Every write shows the affected source/target and requires confirmation; viewers are read-only. A merged source stays in the database as history but leaves the active library and archive list, and future scanner observations resolve to the survivor. The device detail **Identity** tab and the review modal also show the center-local DHCP/ARP causal timeline, clearly labelled as observation rather than proof of an ARP reply. IP address, vendor/model, and OUI alone do not create a candidate; archived rows are excluded from active review but remain inspectable by direct device lookup.

![Device detail](images/device-detail.webp)

## Asset Archive & Ledger

Offline devices are archived, not deleted (#663): a scanner-discovered device offline past the threshold (per-device override > global `archive.offline_days`) moves to the **Archive** (档案库) with its full history preserved; coming back online continuously past the restore window auto-returns it; `force_archive` / `force_active` pins override the automation; and the periodic-pattern learner (#664) exempts devices that keep returning on a stable cycle. The Archive page lists the filed devices with their badges and archive times, offers manual restore (force-breaking a pin asks first), and opens each device's **dossier** — a six-source timeline (archive events, change log, config versions, TLS certificates, documents, sightings) of everything the system ever knew about the asset.

**IP is not device identity (#737)**: an archived record's `ip_address` is merely the LAST address the device was recorded at — IPs get reassigned at any time. The identity engine treats archived records as slot-invisible: the (ip, network) slot is unique among LIVE devices only (a partial unique index), so a new occupant of the address starts its own record instead of renaming, taking over, or "reviving" the archive entry; an archived device returns through its own **MAC** (the primary identity) and auto-restores. Records that only ever had an address (no MAC/hostname) render as "Unidentified device · IP-only record" — the same address coming back online files a new record, and this entry stays as history. A manual restore whose recorded address is now held by an active device is rejected (409) until the duplicate is resolved (edit the address, or delete the tombstone). Note: upgrading across schema v10 requires a database rebuild (backup → fresh DB → rescan repopulates; the archive re-accrues as devices cycle offline).

![Archive list](images/archive.webp)

![Archive dossier](images/archive-dossier.webp)

The tag dictionary is managed under Settings → Tags: the four built-ins (internal / external / temporary / pending) are delete-protected, custom tags get a color picker, and the same chips flow into the device list, the device form, and the dashboard's tag-distribution card.

![Tag dictionary settings](images/tags-settings.webp)

## Discovery & Identification

The Discovery page shows the identification funnel: discovery events received → suppressed/deduplicated → known-device skips → identification triggered → liveness confirmed → finally recorded into the inventory. The per-stage counters tell you how healthy your discovery sources are and how well the pipeline converts.

![Discovery funnel](images/discovery.webp)

The Scanner page launches manual scans or manages recurring tasks: enter target CIDRs, SNMP community / v3 credentials, port and timeout parameters, then run a synchronous scan (≤1024 IPs) or create an async task (larger ranges). Results can be added back as devices.

![Scanner](images/scanner.webp)

## Network Topology

For switched networks with LLDP / CDP / Bridge-MIB support, the topology page renders the device relationship graph automatically: core/distribution/access layers in distinct colors, edges carrying local/remote ports, VLAN tags, and STP roles; when a bridge's dot1dStp walk says which switch is the root bridge (#525), the graph roots on that collected fact instead of guessing by ARP in-degree; a device present in several segments (dual-NIC routers, the box bridging two LANs) wears a blue ring and a marker - the cross-segment link points (#556) - and its card lists each presence as segment · CIDR · address with the reporting vantage; the legend doubles as a layer filter, and clicking a node highlights its neighbors with a detail card.

![Network topology](images/topology.webp)

The graph renders through one of two interchangeable canvases chosen in the toolbar: the classic 2D force graph (ECharts) or a 3D scene (three.js; the choice persists in the URL as `&dim=3d`). The 3D view stacks the hierarchy along the vertical axis - gateway on top, then switches/routers, access, endpoints - and supports orbit/zoom, dragging individual nodes into place (positions survive refreshes), hover cards (name · IP · type · status · brand), and the same panels and double-click-to-device navigation as 2D. Node identification is controlled next to it: **color by layer** (the hierarchy) or **color by device type** - six buckets (network gear / cameras / computers & servers / mobile / smart devices & IoT / other), where the gateway and core layers always classify as network gear regardless of the vendor string a scanner reported - and **label density** (auto / all / none) so a large graph can label every point. The type chips double as click-to-filter toggles (they combine with the layer pills; edges drop with their endpoints), unidentified-neighbor edges render as dashed links to a synthetic stub, and edges past their freshness window (10 min generic / 5 min WiFi) fade to dashed on their own.

## Network Center

The read-only **Network Center** (`/network-center`, #771) gives networks a first-class home with four layers. It aggregates data the UI already fetches (`/networks`, `/devices`, `/probe-quality`, `/probe-egress`, `/probe-matrix`, `/agents/status`) — no new API or schema.

- **Overview**: one card per network with its egress IP, NAT type (EIM / EDM), quality score, device count and an interconnect teaser.
- **Network detail**: click a card for the gateway profile (public IP, NAT mapping behavior, local gateway), per-vantage quality, routing/interconnects, and that network's assets.
- **Inter-network topology**: cross-network RTT/loss/jitter links; click a node to switch networks.
- **Cross-network assets**: one asset list spanning all networks.

![Network Center](images/network-center.webp)

## Change Center

The Changes page lays out device additions / attribute changes / losses / config changes on a timeline, the "history axis" of the quasi-realtime network portrait. The SSE-based `/changes/watch` endpoint feeds downstream integrations.

![Change log](images/changes.webp)

## Synthetic Probing

The Probes page manages periodic probing of targets **outside** your network: HTTP(S) availability, TLS certificate chains, TCP ports, ICMP liveness, and DNS resolution (`http` / `tls` / `tcp` / `icmp` / `dns` modules), plus full certificate-chain collection and expiry tracking for HTTPS sites. Each target has its own interval and, per module, an options form: http — method, expected status codes, body keyword (contains / not_contains / regex), ignore-TLS-errors; dns — record type, pinned resolver, expected IPs; tcp — send payload and banner expectation. Options never carry credentials or auth headers (the agent command channel stays secret-free by design).

Every target also declares its **vantage**, where its probes run from (the center itself, every registered agent, or one specific agent). The history dialog shows each vantage's latest result side by side and highlights when tracks disagree on success, the "reachable from A, not from B" view. See [Distributed](distributed.md#vantage-probing-277).

The history dialog's chart tab also has a **per-stage view** (#717): http/tcp/icmp targets get a "Stages" toggle next to "Total" that decomposes each run into stacked DNS resolve / TCP connect / TLS handshake / wait-for-response bars (tcp carries connect only; icmp has no ms stages, but the dashed line on the right axis is the echo reply's remaining TTL — a sudden drop is route-change smoke), with tooltips carrying the resolved IP, TTL, and the run total. Failed runs keep the stages that completed. Agent-vantage http rows carry the DNS stage and resolved IP only (reqwest does not expose sub-request phases); dns/tls targets have no stage data, so the toggle never appears.

Targets carry a **source** badge — manual (yours), auto (generated from a discovered service, parked while that service is absent from scans), or system (the egress-quality matrix, switch managed by Settings → Probes or the `probe.quality` config) — and may be bound to a device. The target list is grouped into three collapsible categories (#613), with the collapse state remembered per browser: **LAN probing** (device-bound targets), **external business probing** (manual, unbound), and **external quality probing** (the system matrix). Section summaries count **enabled** targets only (paused rows are reported separately) — a parked row's stale failure can no longer inflate the headline into a false alarm. Empty sections carry an actionable exit: the LAN section offers a one-click "create probes for discovered services" (one autogen sweep now), the quality section a one-click "enable the egress quality matrix" (admin — writes the settings center, reseeds immediately). The page also hosts the **quality** section, computed per the same categories (#613): LAN/external get simple window-health verdicts (ok / degraded / insufficient), while the quality category keeps the egress verdict chain (ok / degraded / egress down / DNS fault / upstream resolver) and scores over the built-in probe-point matrix, one column per network vantage, so "is this site down, or is MY egress broken" is answered at a glance. Reference targets unreachable from **every** vantage (typically region-side restrictions, e.g. the international group) render as neutral "reference targets unreachable" instead of an error-looking "insufficient data · 0". A small (?) help button next to the heading shows the computation formulas (window, ok-rate, p50, verdict chain; threshold defaults from `probe.quality`, the on/off switch in Settings → Probes) on hover.

**Egress & Paths** (#716/#718/#719): between the quality and certificate panels sits the egress panel. Its collapsed header always shows the current public IP (with AS number and, when more than one IP is observed, an "address pool" hint — ISPs assign the public IP per destination). Expanded, it shows per-vantage egress cards — the distinct public IPs observed by a multi-transport echo-source set, their origin ASN, the observing sources, and the local default-route gateway — and a **path state matrix**: one row per target, one colored chip per vantage (green = reached `reached→reply TTL`, amber = max-TTL, red = error), problem targets floating to the top; clicking a chip opens the hop-by-hop modal and each row keeps an on-demand "Trace now". Silent hops render as "—" in the modal: on many ISP egress paths only the gateway and the destination answer, and the reached/reply TTL carry the signal then. Recording only — egress/route changes never notify on their own. **Quality degradation banner** (#720): when the last 24 hours hold any degradation episode, a banner appears above the panels — red while an attributed (notified) episode is active, yellow for recorded-only ones or when everything has resolved. The banner embeds a **24-hour timeline strip** (one bar per episode; red = notified AND active, amber = the rest; hover shows kind/vantage/span) — "how many" is answered next to "when". A clock-aligned 6-hour axis beneath the strip (midnight ticks carry the date) turns any bar into a wall-clock time at a glance. It opens the 24-hour episode list: each episode shows its kind (egress/network vs destination/path), the affected vantage, per-track before/after metrics (p50, ok-rate), and the attribution lines (same-window egress/path changes, peer-egress hint, dominant failure shape). Recorded-only episodes are the #716 ruling made visible: real impact on screen, no notification without a change to blame. The dashboard's probe-quality card marks actively degrading vantages too.

Every vantage reports its own card and its own path rows: agents (0.2.2+, declaring the `egress`/`trace` capabilities) run the same echo rounds and zero-privilege traces on their side and report home — until an agent upgrades, its card shows "no data yet" while the center's keeps working.

The page opens **health-first and collapsed** (second layout iteration): a summary bar answers "any problems right now" in one glance — the failing-target count (with a per-module breakdown and a one-click *Problems only* filter, above a **health stacked bar** showing the ok/failing/timeout/no-data/paused proportions as one color strip), the worst egress verdict per vantage as chips, and certificate expiry counts. Right below it sit the two drill-down panels as one-line collapsible headers (egress-quality matrices with window chips + the trend, and the certificate expiry timeline), then the target list whose three category sections are also collapsed by default — each header carries its count, a red failing badge when it has problems, and the enabled/ok/failing summary, so nothing is lost by staying folded. **Disabled targets hide by default** (a "Disabled · N" pill or a search brings them back) — dozens of paused rows mixed into the list were pure noise. Search or a filter auto-expands the sections holding matches and folds them back when cleared. Expanding a section shows failing/timeout rows sorted to the top with an error tint, a failing track's error message right in the status cell, and an expandable troubleshoot row (click the target's name: per-vantage latest results, full error text, quick actions). Quality-matrix cells carry **latency heat tinting**: slower vantages shade amber/red relative to the target's best vantage, so a slow leg reads at a glance. The quality panel answers "over time" too: window chips (15m / 1h / 6h / 24h) widen the matrices' lookback, and inside it a collapsible **trend** (fetched lazily on first open) charts each group's per-vantage ok-rate over the last 7 days (hourly buckets) or 30 days (daily buckets) — the same verdict chain replayed per bucket, with a verdict-colored strip under the primary group; raw results are kept 30 days, so the trend starts wherever the data starts.

![Probe targets](images/probes.webp)

On the device detail page, the scan-discovery tab offers **one-click probe creation** per discovered service (pre-filled http/tcp target bound to the device), and a bound-targets panel lists every probe watching that asset; a service no longer present in the latest scan shows a read-only "not in latest scan" badge instead of the create button.

## Distributed Agents

Branch offices or isolated segments run `mibee-agent`, registering with the center via a one-time token. The Agents page shows each agent's online state, bound network, and last report; scan commands flow down the command channel, and agents poll, execute, and report back.

![Agents](images/agents.webp)

The **Networks** place contains three tabs (#776): **Overview** (`/network-center`, the read-only Network Center above), **Segments** (`/networks`) and **Collectors** (`/agents`). The Segments tab is the logical-network registry (multi-LAN / multi-site): CIDR, site identifier, bound agent, and device count for each — the editable CRUD counterpart to the read-only Network Center.

![Networks](images/networks.webp)

## Users & Permissions

Since v0.5.0 the UI uses a **role-capability model**: the `admin` / `operator` / `viewer` roles map to fine-grained capabilities (read devices, trigger scans, write configs, …), plus **object-level network grants**, non-admin users only see the networks they are granted (`closed` mode). The Users page handles account management and grant assignment.

![Users & grants](images/users.webp)

## Notifications & Integrations

The notification settings page manages two things: **channels** (webhook / email) and **rules** (which event, device lost/recovered/added/changed, config changed, goes to which channel, with a per-device cooldown). This is deliberately a thin rule→channel hop, not an alerting engine, alert orchestration stays with the Alertmanager ecosystem.

![Notification rules](images/notifications.webp)

The settings page also covers profile, password change, TOTP two-factor, and theme/language preferences, plus the admin areas: Security (password policy / login lockout / system info) and **Probes** (Settings → Probes: on/off switches for the egress quality matrix and auto-generated probes — settings-center overrides, effective immediately without a restart; the probe-point list and thresholds remain managed by the `probe.quality` / `probe.autogen` config):

![Settings](images/settings.webp)

The settings page's **Metrics Source** section configures a remote Prometheus/VictoriaMetrics (default off): enable it, enter the URL (optional basic/bearer auth), and hit "Test connection" for version + latency. Once connected, the device detail page grows a **Metrics** section — CPU / memory / disk I/O / network I/O charts with 1h/6h/24h/7d range chips, queried read-time from the remote TSDB (nothing stored locally). The same address can also feed Prometheus/vmagent back via `GET /sd?kind=node_exporter` for service discovery (zero relabel rules).

## AI & Privacy

**Settings → AI & Privacy** configures the optional Copilot (#788). It is default-off; no provider client, worker or outbound request exists while disabled. The form is secret-free: cloud API keys are supplied through YAML or `MIBEE_COPILOT_PROVIDER_API_KEY`, never entered into or returned by the browser. Local OpenAI-compatible endpoints may omit a key.

On a device's Network Diagnosis panel, operators/admins can explicitly choose **Explain evidence with AI**. The UI shows disabled/loading/error/retry states, an AI-generated disclaimer, model/provider/time, token usage and truncation. Explanations are plain text and cite the existing deterministic finding/evidence indices; they cannot execute actions or alter the diagnosis. Only typed, pseudonymized facts are sent—never raw identifiers, free-text evidence, credentials, attachments, packets or full device JSON. Prompts/responses/explanations are not persisted by Steward; provider retention is outside its control.

On the **Fingerprint coverage** page, unidentified devices gain an **AI draft** action (#788 second capability). The device's collected probe evidence is projected into a typed allowlist (no IPs, MACs or timestamps), and the model's YAML rule draft is accepted only after three deterministic gates: a schema/grounding check (every `match.value` must appear verbatim in the device's evidence), compilation through the REAL fingerprint-rule loader, and a live match that requires the draft to actually classify the device's evidence. The modal shows the validation result (compiled flag, matched identities, per-rule errors) next to the draft; the draft never auto-applies — it is a community-draft suggestion to review and submit upstream. Same budgets and audit trail as explanations.

On the **Fingerprint coverage** page (Assets → fingerprint coverage), unidentified devices gain an **AI draft** action (#788 second capability). The device's collected probe evidence is projected into a typed allowlist (no IPs, MACs or timestamps), and the model's YAML rule draft is accepted only after three deterministic gates: a schema/grounding check (every `match.value` must appear verbatim in the device's evidence), compilation through the REAL fingerprint-rule loader, and a live match that requires the draft to actually classify the device's evidence. The modal shows the validation result (compiled flag, matched identities, per-rule errors) next to the draft; the draft never auto-applies — it is a community-draft suggestion to review and submit upstream. Same budgets and audit trail as explanations.

## Credential Vault

SNMPv3 (USM authNoPriv / authPriv) and SSH credentials live in the encrypted credential vault: AES-256-GCM at rest, keyed by `security.master_key`; the read API never echoes passphrases back (masked display only), and scans and config backups match credentials per target automatically.

![SNMP credentials](images/snmp-credentials.webp)

## Audit & Documents

The audit log records every sensitive operation (logins, credential changes, scan triggers, user management, …), the "who changed what, when" trail.

![Audit log](images/audit.webp)

The document library attaches manuals, photos, and purchase records to devices (local upload, stored under `data/uploads`), extending the asset registry from "network visibility" into an "ops knowledge base".

![Documents](images/documents.webp)

## Global Search, Collection Pipeline & Fleet Consistency

- **Global search (Ctrl+K / ⌘K)**: the sidebar entry or keyboard shortcut opens a command palette over active devices (name / IP / MAC / hostname / brand / serial), networks (name / CIDR / site) and probe targets, with arrow-key navigation and Enter to open. `GET /api/v1/search` reuses the `device:read` capability and object-level network scope; probe targets are additionally gated on `probe:read`.
- **Collection pipeline (Network Center)**: the overview shows a four-stage declarative chain per network — segment → scan task → vantage → egress/NAT — with direct links on missing stages, answering "why is there no data?" without guesswork.
- **Fleet consistency (Agents)**: admins see the read-only `GET /api/v1/fleet/compatibility` summary — center build, schema version, fingerprint corpus rev, plus per-agent report freshness, clock skew and corpus drift. Advisory only, not an alerting engine.
- **Interaction polish**: device table cells are real Svelte components (no `{@html}` string path or delegated keyboard workaround), secondary columns collapse on narrow screens with an expand toggle, polling is unified into a single-flight visibility-aware `createPolling` helper, and Settings states the effective-source precedence (web overlay > config.yaml > defaults) and hot-effect rule.

## Next Steps

- [Device Discovery & Identification](discovery.md), how probe sources, fingerprint rules, and the identification pipeline work
- [Distributed Deployment](distributed.md), the center + agent architecture in detail
- [Configuration Reference](configuration.md), every configuration key
