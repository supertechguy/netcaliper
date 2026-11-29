# netcaliper — Architecture

> Status: **draft for review** (pre-Phase 0). Living document; update it when a decision changes.
> Limits quoted for Cloudflare were checked against developers.cloudflare.com on 2026-11-22.

netcaliper is an open, DIY handheld network tester (EtherScope nXG + CyberScope class) for a
Raspberry Pi, prototyped on a ClockworkPi uConsole (CM4). It has three deliverables in one monorepo:

| Deliverable | Language | Where it runs |
|---|---|---|
| `device/` — appliance app (backend, UI, drivers, test modules, CLI) | Python ≥ 3.11 | Pi (ARM64), dev laptop (x86) |
| `installer/` — idempotent installer, systemd units, udev, kiosk | bash | Pi OS 64-bit (Trixie, Bookworm); Debian/Ubuntu x86 `--dev` |
| `cloud/` — sync server + dashboard ("Link-Live" replacement) | TypeScript (Hono) | Cloudflare Workers + D1, free tier |

---

## 1. Design principles

1. **Measure, never interfere.** Passive by default; active probing gated by Engagements; attack
   features are out of scope (see §9).
2. **Hardware behind capabilities.** Modules ask for *capabilities* (`wifi.monitor`, `sdr.subghz`),
   never for devices or interface names. Every driver has a mock. The whole app runs on a laptop
   with zero special hardware.
3. **Detect, don't configure.** Radios found via nl80211 capabilities, NICs via driver + USB ID +
   sysfs path, platform via device tree. Interface names are display-only.
4. **Isolation of the test plane.** Test interfaces live in the `ncal-test` network namespace so
   tests can never disturb the management uplink, and hostile networks can't reach the box's services.
5. **Local-first.** SQLite is the source of truth on the device. The cloud is an eventually
   consistent replica of *summaries*. Raw artifacts (pcaps, scan dumps) never leave the device.
6. **Least privilege.** Unprivileged service user + ambient `CAP_NET_RAW`/`CAP_NET_ADMIN`; a tiny
   allowlisted root helper for the few things that really need root.
7. **One schema.** Record types are defined once (Pydantic, device side) and exported as JSON
   Schema → generated TypeScript types for the Worker, checked in CI.

---

## 2. Process model (device)

```
                         root network namespace                    │   netns: ncal-test
                                                                   │
  ┌────────────┐  HTTP/WS  ┌──────────────────────────────┐        │  ┌───────────────────────────┐
  │ cage +     │──────────▶│ netcaliper-core  (user ncal) │ JSON-  │  │ netcaliper-agent (user    │
  │ Chromium   │ :8080     │  FastAPI UI/API, scheduler,  │ RPC on │  │ ncal, NET_RAW+NET_ADMIN)  │
  │ (user      │           │  SQLite+outbox, engagements, │ unix   │  │  runs netns-bound modules:│
  │ ncal-kiosk)│           │  audit, sync client, root-ns │ socket │  │  wired, wifi, discovery,  │
  └────────────┘           │  drivers (BLE, SDR, nRF24,   │◀──────▶│  │  security, perf, capture  │
                           │  probe, PoE, mgmt Wi-Fi)     │        │  │                           │
                           └──────────────┬───────────────┘        │  │  test NICs, test/monitor  │
                                          │ unix socket            │  │  Wi-Fi phys, VLAN subifs  │
                           ┌──────────────▼───────────────┐        │  └───────────────────────────┘
                           │ netcaliper-helper (root)     │  moves phys/links into netns,
                           │  allowlisted actions only    │  nft rule toggles, NM unmanage,
                           └──────────────────────────────┘  regdomain, rfkill
```

**Why a separate agent process?** Entering a netns (`setns`) requires `CAP_SYS_ADMIN`, which we
refuse to give the core. Instead systemd starts `netcaliper-agent` *already inside* the namespace
(`NetworkNamespacePath=/run/netns/ncal-test`) with only the two network caps. Unix sockets live on
the filesystem, so core ↔ agent IPC crosses the netns boundary freely. Modules declare which
executor they need (`executor = "test-ns" | "root"`); the scheduler dispatches accordingly. Same
module interface in both.

| Unit | User | Caps | Purpose |
|---|---|---|---|
| `netcaliper-netns.service` | root (oneshot) | — | create `ncal-test`, load its nftables ruleset, sysctls (no forwarding, `accept_ra` per-iface) |
| `netcaliper-helper.service` | root | — | allowlisted privileged actions over `/run/netcaliper/helper.sock` |
| `netcaliper-agent.service` | `netcaliper` | `NET_RAW NET_ADMIN` (ambient) | test-plane executor inside `ncal-test` |
| `netcaliper-core.service` | `netcaliper` | `NET_RAW NET_ADMIN` (ambient) | web/API, DB, scheduler, root-ns drivers |
| `netcaliper-kiosk.service` | `ncal-kiosk` | none | `cage -- chromium --kiosk http://localhost:8080` on tty1, `Restart=always` |
| (sync) | — | — | outbox flush + config pull run as a task inside core (no separate timer) |

The kiosk runs as its own user with no network capabilities: a browser exploit from a malicious
captive portal page rendered in the UI can't touch raw sockets.

### 2.1 Privileged helper

- Listens on a unix socket, mode 0660 group `netcaliper`; verifies `SO_PEERCRED` uid.
- Each action is a Pydantic model with strict validation (e.g. `MovePhyToNetns(phy: PhyIndex)`,
  `SetNmUnmanaged(mac: MacAddr)`, `OpenReflectorPort(port: int in 5201..5299, ttl_s: ≤3600)`).
- No shell, no arbitrary paths, no generic "run command". Every call is audit-logged.
- AirMapper adds `usb.list` / `usb.import` (`helper/usb.py`): removable USB partitions only (sysfs
  `removable`), mounted `ro,nosuid,nodev,noexec` in the helper's private mount namespace, image/PDF
  names only (depth ≤ 3, no hidden or `..` components), opened with `O_NOFOLLOW`, ≤ 20 MB copied to
  `/run/netcaliper/import/` (0600, owned by the service user), unmounted again every time.
- Target size: a few hundred lines, 100 % test coverage, reviewed separately (see `SECURITY.md`).

### 2.2 Interface roles & assignment

Roles: `test-wired`, `test-wifi`, `monitor`, `mgmt`, `unused`. Assignment is keyed by a **stable
device identity** (`usb:<bus-path>:<vid>:<pid>` + permanent MAC + driver), persisted in config,
never by ifname.

Defaults (overridable in Settings):
- internal `brcmfmac` (CYW43455) → `mgmt` (and BLE via `hci0`)
- first wired NIC that isn't the board's own Ethernet → `test-wired`
- best monitor-capable radio (scored: monitor support, bands, driver reliability table) → `monitor`
- remaining Wi-Fi radios → `test-wifi`

Placement (`core/testplane.py`, implemented in Phase 1): after each detection, core computes a plan
(test roles → into `ncal-test`, anything else found there → back out) and asks the helper to apply it:
first the NetworkManager keyfile (`unmanaged-devices=mac:…`, so NM never races us), then one
`plane.move_in`/`plane.move_out` per device, each audit-logged. Wi-Fi moves per *phy*
(`iw phy <n> set netns name ncal-test`). Once moved, devices are invisible from the root namespace, so
core merges the agent's `snapshot.net` view (systemd ≥ 257 gives a netns-bound service a matching sysfs
mount) and tags each device with `netns`. A default route inside the test netns never makes a device
`mgmt`.

Hotplug: a cheap polling signature (USB device + root-netns netdev listing, every 5 s, then a 2 s
settle) triggers detect → plan → apply. No udev/netlink dependency; same behavior on every distro.

---

## 3. Capability & driver layer (`device/netcaliper/drivers/`)

```python
class Capability(StrEnum):
    WIRED_TEST = "wired.test"; WIRED_CABLE_TEST = "wired.cable_test"; WIRED_MULTIGIG = "wired.multigig"
    WIFI_SCAN = "wifi.scan"; WIFI_MONITOR = "wifi.monitor"; WIFI_CONNECT = "wifi.connect"
    WIFI_5G = "wifi.band.5"; WIFI_6G = "wifi.band.6"; WIFI_AX = "wifi.ax"
    BLE_SCAN = "ble.scan"; SDR_SUBGHZ = "sdr.subghz"; SPECTRUM_2G4 = "spectrum.2g4"
    SPECTRUM_WIDEBAND = "spectrum.wideband"        # future HackRF slot
    HID_RF_DETECT = "hid_rf.detect"                 # nRF24 MouseJack detection
    PROBE_WIREMAP = "probe.wiremap"; PROBE_TONE = "probe.tone"; PROBE_LENGTH = "probe.length"
    POE_MEASURE = "poe.measure"; GPS = "gps"; BATTERY = "platform.battery"
```

- **`HardwareDevice`**: `id` (stable), `kind`, `driver`, `usb_id`, `bus_path`, `ifname|phy|hci|serial`,
  `capabilities: dict[Capability, CapState]` where `CapState ∈ {ok, degraded(reason), absent}`, `role`.
- **Hotplug is normal, not exceptional:** USB hubs drop out (observed on the dev box: the whole hub
  disappeared mid-session). Detection is re-run on udev/netlink events; a module losing its device
  mid-run ends with `error(device_lost)`, never a crash.
- **Detectors** (one per kind) produce `HardwareDevice`s from real system sources:
  nl80211 (`iw` machine-parsed today, behind a source interface so pyroute2 can replace it) for
  radios, rtnetlink + sysfs +
  `ethtool` ioctls for NICs, pyusb for SDR/nRF24/probe/PoE, BlueZ D-Bus for BLE, device-tree for platform.
- **Capability probing is generic:** e.g. cable test = issue the ethtool netlink cable-test request
  and map `EOPNOTSUPP` → `absent("PHY has no cable diagnostics — requires netcaliper probe")`.
- **Driver quirks table** (`drivers/quirks.py`): known-bad combos degrade capabilities instead of
  failing, e.g. `rtl8192cu` monitor → `degraded("in-kernel driver monitor mode unreliable")`.
- **Driver interfaces** (ABCs) per kind: `WiredNic`, `WifiRadio`, `BleAdapter`, `SubGhzSdr`,
  `Nrf24Radio`, `WiremapProbe`, `PoeModule`, `WidebandSdr`, `Gps`, `Platform`.
- **Mocks:** each interface has a mock fed by a YAML *hardware fixture*. `NETCALIPER_HW=mock:<fixture>`
  (default in dev/tests). Detection is a pure function of a `SystemSnapshot` (sysfs + `iw` + `ethtool`
  + platform facts), so `netcaliper doctor --record FILE --anonymize` captures a real machine as a
  fixture. Fixtures shipped: `empty`, `uconsole-cm4-full` (everything in the hardware table),
  `uconsole-cm4-future` (+ MT7921AU, RTL8156B, probe, PoE), `devbox-jer` (recorded on the x86 dev box). Mocks generate plausible, deterministic data
  (seeded) — beacons, DHCP offers, LLDP frames, rtl_433 JSON — so UI and modules are fully exercisable.
- **Mixed mode:** `NETCALIPER_HW=real` with per-kind overrides (`mock_kinds = ["poe", "probe"]`).

### Platform detection
`/proc/device-tree/model` + `compatible` → `rpi-cm4`, `rpi-cm5`, `rpi-4`, `rpi-5`, `x86-generic`, …;
uConsole detected by DSI panel connector/resolution and ClockworkPi overlay/PMIC presence
(AXP228 battery via `/sys/class/power_supply`). Platform drives: USB bandwidth expectations,
battery readout, display rotation, backlight control.

---

## 4. Test modules (`device/netcaliper/modules/`)

```python
class Activity(StrEnum):
    PASSIVE = "passive"            # listening, own-link tests, DHCP/DNS/gateway, ARP on local segment
    ACTIVE = "active"              # nmap beyond host discovery, NSE, SNMP of others, segmentation
    # (there is deliberately no "intrusive" level: we don't build those)

class TestModule(ABC, Generic[C]):
    id: ClassVar[str]                     # "wired.dhcp"
    version: ClassVar[str]
    requires: ClassVar[set[Capability]]   # all required
    optional: ClassVar[set[Capability]]   # enriches result if present
    activity: ClassVar[Activity]
    executor: ClassVar[Literal["test-ns", "root"]]
    Config: ClassVar[type[C]]             # Pydantic model; drives the settings form too

    async def run(self, ctx: RunContext, cfg: C) -> ModuleResult: ...
```

- **`RunContext`**: `progress(pct, msg, data)` → WebSocket stream; `devices` (resolved by capability);
  `guard` (engagement scope check — mandatory call for ACTIVE modules, enforced by the runner which
  refuses to execute ACTIVE modules without a valid engagement covering the targets); `artifacts`
  (local-only file store); `cancel` token; `clock` (wall + monotonic).
- **`ModuleResult`**: `status ∈ {pass, warn, fail, error, skipped}`, `metrics: dict[str, float|str]`,
  `details` (structured, module-specific), `entities` (hosts/BSSIDs/BLE/RF signals found),
  `findings`, `artifacts` (refs only).
- **Thresholds** are declarative in profiles and evaluated by the runner, not the module:
  `{metric: "dhcp.offer_ms", warn: "> 500", fail: "> 2000"}`. Modules just report metrics.
- **AutoTest profile** = ordered list of `{module, config, thresholds, continue_on_fail}` + the
  interface/VLAN/SSID it applies to. Profiles are versioned and syncable from the cloud.
- A module registry discovers modules via entry points so future hardware modules are plug-ins.

**Execution (Phase 2).** Modules talk to the network through a `TestNet` protocol (`net/base.py`):
`RealNet` (our packet code) in the agent, `MockNet` (scenario knobs: rogue DHCP, rogue RA, dead
gateway, …) in mock mode, so the whole AutoTest runs on x86. In real mode the runner in core does the
capability check, thresholds and persistence, and sends `executor = "test-ns"` modules to the agent's
`module.run` RPC with the interface (resolved by **role**, `test-wired`) and the run's `session`
(e.g. the DHCP lease); the agent returns the result plus the updated session, so it stays stateless
between calls. For an ACTIVE test-ns module the runner first lets the module bind its auto targets from
the session (`bind_session`), asks the scope guard to authorize `scope_targets()` (denials are
audited and the step is skipped), and sends an `authorization` `{engagement_id, module, run_id, nets,
expires_at}` with the call. The agent accepts ACTIVE modules only with one that matches the module
and run, expires within the module timeout, and covers every target; the SNMP socket refuses any
destination outside `nets`. No signature is needed: only core can reach the agent socket
(`SO_PEERCRED`). `AutoTest` (`modules/autotest.py`)
runs profiles one at a time; `background` modules (the LLDP/CDP/EDP listener) start when reached
and are collected at the end so their listening window overlaps the rest. Profiles are YAML:
built-in `netcaliper/profiles/`, local overrides in `/etc/netcaliper/profiles/` (same id wins).

**Wi-Fi (Phase 3).** A profile names the role it tests (`interface: test-wired | test-wifi`); the run
also carries `radios` (role → ifname for `test-wifi` and `monitor`, never `mgmt`), which the agent
re-validates (must exist in its namespace and be a wiphy). `RealNet`/`MockNet` also implement
`TestWifi` (`net/wifi_base.py`). After a failed association, link-dependent steps are skipped but scans
and monitor capture still run (`needs_link = False`). Two more agent RPCs: `wifi.sample` (Locate) and
`wifi.end` (leave the network + drop the address at the end of a Wi-Fi run). Built-in `wifi` profile:
scan → channels → connect → DHCP → DNS → gateway → targets → roam → clients.

### Key implementation choices

| Area | Choice | Why |
|---|---|---|
| DHCP | own client (dpkt parse + our builders over `AF_PACKET`) | measure each DORA phase, **collect every OFFER** for a window after the first (rogue detection) — `dhclient` stops at the first. Only the chosen server's ACK/NAK is accepted. Lease applied with `ip addr`/`ip route` in the netns. |
| LLDP/CDP/EDP | **own `AF_PACKET` receiver + own TLV parsers (dpkt for CDP); optional LLDP transmit** | `lldpd` is a long-running daemon that transmits by default, isn't netns/test-session aware, and hides link-up→first-frame timing. We need on-demand capture per test, precise timing, VLAN-subif awareness, and raw TLVs in results. LLDP-MED and EDP parsers are ours; dpkt covers CDP. |
| Link | sysfs (`carrier`, `speed`, `duplex`, `carrier_changes`) + `ethtool --json` (link modes) | advertised vs. partner vs. negotiated (downshift warning), link-up timing when we bring it up, flap counter |
| VLAN | 802.1Q subinterfaces (`<if[:9]>.<vid>`) in the netns, created and removed per test | each VLAN gets its own DHCP run |
| IPv6 | raw ICMPv6 RS (hop limit 255) → every RA collected; DHCPv6 Solicit → Advertise when the RA's M/O flags ask for it | rogue-RA check counts only *default* routers (lifetime > 0): lifetime-0 prefix advertisers (Thread/Matter border routers) are normal — seen on a real LAN |
| 802.1X | `wpa_supplicant -Dwired`, polled via `wpa_cli status` | PEAP/TTLS/MD5/EAP-TLS (client cert from the local cert store, optional CA check); config with credentials in a 0600 file in the agent's PrivateTmp, removed after the attempt; values that could break out of the config are rejected |
| DNS / ping / ARP / TCP / HTTP / FTP | own DNS queries (dpkt) to the **DHCP-learned servers**, raw ICMP + ARP, asyncio streams for TCP/HTTP(S)/FTP | timing breakdown (DNS / connect / TLS / first byte); never the host resolver — in the test netns `/etc/resolv.conf` belongs to the management network |
| Wi-Fi scan | **own nl80211 generic-netlink client** (`net/nl80211.py`: TRIGGER_SCAN + wait for the `scan` multicast, GET_SCAN dump with raw IEs, GET_SURVEY) + own IE decoder (`net/ie.py`) | `iw` prints a lossy human rendering; we need the raw IEs: SSID/hidden, RSN/WPA AKMs + ciphers, PMF, WPS (state, locked, device), country, QBSS load, 802.11k/v/r, HT/VHT/HE/EHT (b/g/a/n/ac/ax/be), streams, channel width + centre incl. 6 GHz HE operation. All radios with a test role scan in parallel and are merged per (BSSID, frequency) — Wi-Fi 7 APs reuse one BSSID across bands. Optional channel list (scan only where needed: roam/connect reuse the channels the SSID was heard on). Mode/channel changes via `iw` |
| Channel analysis | pure function over the merged scan: virtual BSSIDs grouped into radios (same freq, MACs differing in the first octet or last nibble), neighbours below −82 dBm ignored; per BSS: *co-channel* (contends on the primary), *adjacent* (2.4 GHz partial overlap), *overlap* (5/6 GHz secondary-channel overlap) | recommends the quietest of 1/6/11 and the quietest 80 MHz 5 GHz block (DFS flagged); flags 2.4 GHz radios off 1/6/11 |
| Wi-Fi connect / roam | `wpa_supplicant -Dnl80211` per test with an event-attached control socket (own client, `net/wpa.py`) | timings from the events themselves: scan → auth → assoc → EAP → 4-way → connected; reasons (WRONG_KEY, NETWORK_NOT_FOUND, ASSOC/AUTH_REJECT, EAP_FAILURE). PSK, SAE, PSK+SAE, OWE, open, EAP-PEAP/TTLS/TLS. SSID written hex-encoded; other values that could break out of the config are rejected. Roam = `ROAM <bssid>` to every other AP of the SSID (and back) while pinging the gateway every 20 ms: roam time + longest outage + lost probes. The network is left at the end of every Wi-Fi run (`wifi.end`) |
| Monitor / locate | monitor mode on the `monitor` radio, AF_PACKET + own radiotap/802.11 header parser (`net/dot11.py`), channel hopping | client↔AP mapping from data-frame DS bits, probe requests, deauth/disassoc counting (flood finding). **Headers only**: data payloads are never read or kept. Locate samples one transmitter's dBm on one channel (`wifi.sample`, ~10 samples/s) |
| nmap | subprocess `nmap --privileged -oX - -n -T3 --max-rate 300 --max-retries 2 --host-timeout` from a validated config (`net/nmap.py`): presets ping/quick/standard/deep, targets IP/CIDR/a.b.c.d-e only (≤ 1024 addresses), ports validated, NSE only from an explicit allowlist (§8). XML parsed with ElementTree into hosts/ports/CPEs/script facts | no free-form arguments. Raw XML is gzipped into a **local** artifact (`artifacts/<run>/nmap.xml.gz`); results carry parsed metadata only. TLS versions per TLS port come from our own probe (`net/tlsprobe.py`, 4 handshakes), not the intrusive `ssl-enum-ciphers` |
| Vuln lookup | **decoupled**: scan in netns → CPEs → enrichment in core over mgmt (`core/cve.py`): NIST NVD API 2.0 `virtualMatchString` per versioned CPE, SQLite cache 7 days, paced 6.5 s (0.7 s with an API key); CISA KEV catalog daily into `data_dir/kev.json` | NVD unreachable → "not checked", never "no CVEs". `vulners` NSE rejected (needs internet from the *test* network) |
| Policy / rogue / posture | pure evaluation in core (`core/policy.py`, `modules/policy.py`) over the run's session (hosts, services, CVEs, BSSes, SSIDs, segments) | rules are data (fixed operators, no code); format in `docs/POLICIES.md` |
| Segmentation | per source (native lease, VLAN sub-interface + DHCP, or the saved Wi-Fi network): own address + /32 routes to the probe targets only via the source's router (`net/reach.py`); TCP connect / ICMP echo from sockets bound with `SO_BINDTODEVICE` | a TCP RST counts as *not reachable*; one source failing doesn't stop the others |
| SNMP | **own client** (`net/snmp.py`: BER, GET/GETNEXT/GETBULK, v1/v2c, v3 USM with HMAC-MD5/SHA-1/SHA-256 auth and AES-128-CFB privacy via `cryptography`); MIB reads in `net/snmpmib.py` | pysnmp 7 needs Python ≥ 3.11.5 (Bookworm has 3.11.2). Read-only by construction (no SET). Two counter polls `rate_interval_s` apart give utilisation and error/discard rates; per-table row caps; credentials tried in order |
| Host discovery | own ARP sweep (raw socket, duplicate-IP detection), ICMP TTL, mDNS DNS-SD browse, SSDP M-SEARCH + description (≤ 64 KiB, only from the responder's own IP), NetBIOS node status, reverse PTR via the DHCP DNS servers (`net/hostscan.py`) | attached subnet only, capped at /22 and 200 pps; hosts only a router's ARP table knows are listed "via router" and never probed |
| Inventory | pure post-processing (`modules/inventory.py`): OUI vendor (`core/oui.py`, IEEE CSVs → `oui.sqlite`, downloaded by `netcaliper oui update`), classification with a reason, attachment = edge port with fewest learned MACs (never a port facing another switch), topology from LLDP/CDP + SNMP neighbour tables, problems → findings | the Discovery screen renders the topology as server-side SVG; all network-supplied text is escaped |
| BLE | bleak (BlueZ D-Bus) | |
| SDR | `rtl_433 -F json` and `rtl_power` subprocesses, parsed streams | |
| nRF24 | pyusb port of RFStorm/MouseJack tooling (Python 3) | |
| Survey (AirMapper) | agent RPCs `survey.start/sample/end` (`net/survey.py`): passive = scans on every scan radio; active = the test radio stays on the saved network (link: `SIGNAL_POLL` + `STATUS`, 5 gateway pings per sample) while the other radios scan. Walks interpolate positions by timestamp (`core/survey.py`) | not a module run; holds the Wi-Fi radios (AutoTest and Locate wait); released after 10 idle minutes |
| Heatmaps | **own code, no numpy/scipy**: IDW (power 2, 8 m radius, cells with ≥ 0.25 m distance floor) on the grid-aggregated body, twice — `core/heatmap.py` (coverage %, sync) and `web/static/js/heatmap.js` (canvas, device + dashboard). A shared vector (`device/tests/fixtures/heatmap_vector.json`) is checked by pytest and vitest | layers: signal, SNR, AP count, co-channel radios, one AP; active: TX rate, latency, loss, connected AP. Only cells within 5 m of a sample count as surveyed |
| Floor plans | Pillow (MIT-CMU): EXIF transpose, ≤ 40 MP, re-encoded (metadata dropped), ≤ 4096 px locally; PDF page 1 via `pdftoppm` (20 s); cloud copy JPEG ≤ 2048 px / 512 KB | images from uploads, USB sticks and the cloud are all untrusted |
| PDF reports | headless Chromium `--print-to-pdf` (already installed for the kiosk); WeasyPrint fallback in `--dev` | no extra heavy deps |

---

## 5. Device storage (`device/netcaliper/core/db`)

- SQLite (WAL) at `/var/lib/netcaliper/netcaliper.db`, accessed via aiosqlite; numbered SQL migrations.
- Tables mirror the cloud model (§7) plus local-only: `artifacts`, `outbox`, `kv_config_cache`.
- **Outbox pattern:** every syncable record write and its `outbox` row are in one transaction.
  `outbox(record_uuid PK, kind, schema_version, payload JSON, created_at, attempts, next_attempt_at, acked_at)`.
- IDs: UUIDv7 (time-sortable; nice for indexes on both sides).
- Timestamps: UTC wall clock + `clock_synced` flag (Pi has no battery RTC; a run before NTP sync is
  marked so the dashboard doesn't misplace it).
- AirMapper (`0005_surveys.sql`): `floorplans` (image under `data_dir/floorplans/`, scale, origin
  local|cloud), `surveys` (options), `survey_samples` (raw per-sample scans: local only, never synced).
- Artifacts (pcaps, raw nmap XML, rtl_power CSV, heatmap PNGs) on disk under
  `/var/lib/netcaliper/artifacts/<run>/…`, quota-managed; cloud only receives `{name, size, sha256}`.

---

## 6. Web UI (`device/netcaliper/web/`)

- FastAPI + Jinja2 + HTMX + Alpine.js; uPlot, cytoscape.js vendored under `web/static/vendor/`
  with versions + hashes recorded in `VENDORED.md`. No CDNs, no Node on the Pi.
- 1280×720, dark phosphor-green theme shared with netlog/netdash (CSS variables in one file).
- **Keyboard-first:** home tile grid navigable with arrows/Enter; single-key hotkeys per tile
  (`A`utoTest, `W`ired, `F`i (Wi-Fi), `D`iscovery, `S`ecurity, `M`apper, `R`F, `T`ools,
  `L`og/Results, `,` Settings); `Esc` back, `?` help overlay, focus ring always visible. Trackball =
  mouse. Minimum target 48 px, base font ~20 px.
- Live data over WebSockets (`/ws/runs/{id}`, `/ws/stream/{topic}`) rendered by small Alpine components.
- Locate "Geiger counter" tone is generated in-browser (Web Audio), so no audio stack in the backend:
  click rate and pitch rise with signal; meter + peak marker; the page polls `/api/v1/wifi/sample`.
- Icons: 12×12 pixel grids in `web/icons.py`, rendered as inline SVG with the boot-splash scanline
  look (each pixel row 78 % tall) in `currentColor`; the status-bar wordmark uses the splash font.
  No image assets.
- Status bar: battery, mgmt link, sync state (queued count / last sync / backoff), active engagement, clock-sync warning.
- **Access (Phase 4):** two listeners on one app, both *in the root netns* (test interfaces are
  physically unreachable — they're in `ncal-test`): `127.0.0.1:8080` plain HTTP for the kiosk (no
  login), and `0.0.0.0:8443` HTTPS for remote browsers (`web.remote_port`, self-signed P-256 cert made
  by the installer in `/etc/netcaliper/tls/`, fingerprint shown in Settings). Every non-loopback
  request must arrive over TLS with a valid session; the session comes from the local admin password
  (scrypt N=2^15 r=8 p=1 — stdlib, so no argon2 dependency — in the local secret store). The password
  is set/removed only at the device; until one is set, remote access is closed. Sessions: random
  32-byte HttpOnly/Secure/SameSite=Strict cookie, in memory, 12 h. Failed logins: 5 per address and
  20 overall per 5 min. Login and password changes are audit-logged.
- **Settings** screen: cloud enrollment/status/sync-now/unenroll, remote access, profile sources.

---

## 7. Cloud (`cloud/`)

### 7.1 Stack decision: TypeScript + Hono (not Python Workers, yet)
Python Workers went GA in Sept 2026 and can run FastAPI, which is tempting for code sharing.
Still TypeScript for v1 because:
- **Free plan CPU limit is 10 ms per request.** Pyodide's startup and interpretation overhead eats a
  large share of that; a TS Worker spends it on decompressing and inserting. This is the deciding factor.
- Hono + D1 + Workers static assets is the well-trodden path; typed D1 bindings, mature `wrangler` + Vitest pool.
- The "share models" benefit is captured anyway by generating TS types from the device's JSON Schemas.
Revisit if we ever move to Workers Paid.

### 7.2 Free-tier budget (verified 2026-11-22)

| Limit (Workers Free) | Value | Design response |
|---|---|---|
| Worker requests | 100k/day | devices sync in batches on a timer, not per result; dashboard uses few, aggregated calls |
| CPU per request | **10 ms** | small gzip batches (start ≤ 64 KB compressed, tune by measurement); SHA-256 (not argon2) for high-entropy tokens; no server-side rendering of heatmaps/PDFs |
| D1 queries per invocation | 50 | per request ≤ 40 statements; multi-row `INSERT … VALUES (…),(…)` (≤ 100 bound params each) via `db.batch()`; server returns what it acked, device retries the rest |
| D1 rows read | 5M/day | every WHERE/ORDER BY column indexed; pre-aggregated counters; ETag on `/config`; no `COUNT(*)` over big tables in the dashboard |
| D1 rows written | 100k/day — **indexes add written rows**; since 2026-09-01 queries *fail* past the cap until 00:00 UTC | usage meter + device back-off; minimal indexes on write-heavy tables; throttled `last_seen` updates |
| D1 storage | 500 MB/db, 5 GB/account, 10 dbs | retention cron; blobs compressed, stored as `BLOB` (not base64) |
| Row / value size | 2 MB | per-run blob capped at 512 KB compressed; above that the blob is trimmed (entities summarized) and flagged |

### 7.3 Data model (D1)
**Implemented in v1** (`cloud/migrations/0001_init.sql`): `sites`, `devices`, `enroll_codes`,
`device_tokens`, `test_runs`, `test_results`, `findings`, `audit_log`, `profiles`, `usage_meter`,
`settings`; `0002_policies.sql` adds `policies` (Phase 6: rule/baseline documents, pushed via config pull);
`0003_surveys.sql` adds `floorplans` (downscaled JPEG as a BLOB, ≤ 512 KB) and `surveys` (Phase 7: one
row per survey, the grid-aggregated body as JSON — this replaces the planned `survey_points`). Result `body` is stored as JSON text, not a gzip blob: compressing in the Worker would
spend the 10 ms CPU budget, and the retention cron keeps the table small instead. The rest of the
list below arrives with the phases that produce the data.

Planned in full: `sites`, `devices`, `enroll_codes`, `device_tokens`, `engagements`, `profiles`, `policies`,
`authorized_lists` (devices/APs/vendors), `test_runs` (summary + `blob` gzip JSON),
`test_results` (one row per module result: status + key metrics), `hosts`, `wifi_bssids`,
`ble_devices`, `rf_signals` (inventory, upserted per site by natural key), `floorplans`, `surveys`
(grid-aggregated body, not raw samples), `findings`, `audit_log`, `usage_meter`
(one row per UTC day), `share_links`.

- Writes keyed by record UUID: `INSERT … ON CONFLICT(id) DO NOTHING` → replays are free of side effects.
  Runs are the exception (a run is sent again when it finishes): `DO UPDATE … WHERE
  test_runs.device_id = excluded.device_id`, so one device can never overwrite another's run.
  Surveys work the same way (re-sent at most every 10 min while running, and when finished).
  `device_id`/`site_id` always come from the token, never from the payload.
- Inventory upserts: `ON CONFLICT(site_id, mac) DO UPDATE SET last_seen = excluded.last_seen
  WHERE excluded.last_seen > last_seen + 3600` — avoids burning writes on every sighting.
- `usage_meter` is bumped **once per sync request** with that request's computed row count (not per row).

### 7.4 API v1
Host: **`netcaliper.supertechguy.net`** (Worker custom domain; the `supertechguy.net` zone must be on
Cloudflare). The `workers.dev` route is disabled so Access can't be sidestepped.

| Endpoint | Auth | Notes |
|---|---|---|
| `POST /api/v1/enroll` | one-time code (hash stored, 15 min TTL, single use) | returns device token (32 random bytes); server stores SHA-256 only |
| `POST /api/v1/sync` | `Bearer <device token>` | body: gzip JSON `{batch_id, records[{id, kind, v, data}]}` (≤ 1 MiB on the wire, 4 MiB inflated, 512 KiB per record, 200 records) → `{acked[], rejected[{id, reason, retry}], backoff_s?, limits}`. `retry: true` (e.g. a schema version newer than the Worker) keeps the record queued on the device; `false` marks it refused for good (shown in Settings). Records deferred by the budget are neither acked nor rejected |
| `GET /api/v1/config` | `Bearer` | the device's site, profiles, policies and dashboard floor plans (metadata; LIMIT 50); `ETag`/`If-None-Match` → 304 |
| `PUT /api/v1/floorplans/:id?name=&m_per_px=` | `Bearer` | raw `image/jpeg` ≤ 512 KB, ≤ 2048 px (magic bytes + frame header checked; pixels never decoded); a device may only overwrite its own plans; 2 statements |
| `GET /api/v1/floorplans/:id` | `Bearer` | the device's own plans and dashboard plans of its site (or of every site); `ETag` = SHA-256 |
| `/api/v1/admin/*`, dashboard | Cloudflare Access | Worker **also validates the `Cf-Access-Jwt-Assertion` JWT** (cached JWKS) — Access alone can be bypassed if the Worker is reachable on another hostname; `workers_dev = false` and `preview_urls = false` |
| `/share/<token>` | signed, expiring share token | read-only report view; Access bypass policy on this path only |

Back-off: when today's `usage_meter.rows_written` > 70 % of budget the server returns `backoff_s`
and a reduced `limits.max_records`; > 90 % only audit-log and findings records are accepted. Devices
keep queuing locally regardless.

### 7.5 Retention cron
Daily Cron Trigger (03:17 UTC): for runs older than N days (default 90) delete their `test_results`
and flag the run `results_pruned` (run + summary kept); findings older than 365 days; `usage_meter`
older than 90 days; expired enrollment codes. Audit logs are never pruned. Days configurable in the
dashboard (`settings` table). Bounded loops (≤ 8 × 20 runs, 500 findings) keep each invocation far
under the query limit; the WHERE clauses are the resumable cursor. Floor plans and surveys are not
pruned (deleted in the dashboard).

### 7.6 Dashboard
**v1 (Phase 4):** plain HTML + one ES module + CSS in `cloud/public/` (no build, no libraries, strict
CSP with no inline script/style); same phosphor theme, wordmark and pixel icons as the device
(`public/icons.js` generated from `device/netcaliper/web/icons.py`, checked in device CI). Views:
overview (devices, D1 budget meter, 14-day usage, recent runs), runs (keyset-paged), run detail
(findings, results, arrays in details rendered as tables), findings, per-device audit log (chain
linkage check), enrollment codes, sites, profile editor (JSON; credentials refused), retention.
Phase 7: floor plans (upload resized to JPEG in the browser on a canvas, since the Worker can't
resize; per-site or every device) and the survey viewer, which renders with the device's own
`heatmap.js` (copied to `public/` by `scripts/sync-heatmap.mjs`, checked in cloud CI).
Everything from devices is rendered as text, never as HTML. Assets go through the Worker
(`run_worker_first`) so the Access JWT is checked on the dashboard too.

Local development: `npm run dev` runs `src/dev.ts` (via `wrangler.dev.jsonc`, never deployed), which
signs a throwaway Access identity for localhost requests and passes them through the *real* JWT check.

Full plan: static assets served by the Worker; small TS + vendored uPlot/cytoscape (Node *is* fine here —
it builds in GitHub Actions, not on the Pi). Views: sites → devices → runs → results; inventory;
findings with filters; survey heatmap viewer (client-side IDW on canvas); audit log; enrollment &
revocation; editors for engagements/policies/profiles. Reports rendered client-side from the run
blob with print CSS (PDF via browser print).

### 7.7 Device sync client
`core/sync.py`, in core. Core lives in the root namespace and every test interface is in `ncal-test`,
so sync can only leave through the management uplink — no `SO_BINDTODEVICE` needed. ("Sync over a
test port" via the agent is not implemented yet.) Own small HTTPS client (`core/https.py`: system CA
verification, plain HTTP only to loopback for `wrangler dev`, size + time limits) — no new dependency.

- Enroll: Settings → Cloud, server URL + one-time code → token in the local secret store (0600).
  Unenroll forgets it locally (revoke in the dashboard too). Both audit-logged.
- Push: every 30 s (or *Sync now*), up to 5 batches per cycle, outbox order (audit first), gzip JSON.
  Honors `acked` / `rejected` (`retry` → per-record backoff, else marked refused) / `backoff_s` /
  `limits`; 413 halves the batch. Errors → exponential backoff with jitter (30 s … 1 h). 401 → "revoked",
  sync stops until re-enrolled.
- Pull: every 15 min with `If-None-Match`. Profiles are validated (pydantic model + known module ids)
  and written to `data_dir/cloud-profiles/`; precedence builtin < cloud < local `/etc`. Skipped
  profiles and why are shown in Settings. `[sync] enabled = false` in netcaliper.toml turns it all off.
- Floor plans: before each push, calibrated plans used by a survey are uploaded as their ≤ 512 KB
  JPEG copy (again when the image, scale or name changes). Dashboard plans listed in the config are
  downloaded, checked (SHA-256, JPEG, size) and kept as origin=cloud plans; removed ones are deleted
  unless a survey uses them.

---

## 8. Security features (CyberScope parity)

- **Engagements:** `{name, authorized_cidrs[], authorized_ssids[], excluded_cidrs[], authorized_by,
  starts_at, expires_at, allowed_module_ids[]?}`. Created on device or in the dashboard (synced down).
- **Scope guard:** every ACTIVE module calls `ctx.guard.authorize(targets)` — CIDRs, hostnames
  (resolved, every address checked), and nmap target specs are expanded and must be ⊆ authorized − excluded.
  The runner enforces it (module can't skip it). Uncovered network → confirmation screen; the
  decision is audit-logged.
- **Audit log:** append-only, hash-chained (`prev_hash`) for tamper evidence; syncs with priority.
- **Port/service scans (`security.nmap`, ACTIVE, test netns):** presets `ping` (`-sn`), `quick`
  (top 100 TCP), `standard` (top 1000 + `-sV --version-intensity 5` + TLS versions), `deep`
  (+ `-O --osscan-limit` + safe NSE). The Security screen checks the targets against the engagement
  first and offers a pre-filled engagement form when they aren't covered; the runner and the agent
  enforce it regardless.
- **NSE allowlist** (a test checks it against nmap's `script.db`: every script `safe` or `version`, none
  `brute`/`dos`/`exploit`/`intrusive`/`fuzzer`/`malware`/`external`; `auth` only for `ftp-anon`):
  `ssl-cert`, `ssl-heartbleed`, `ssl-poodle`, `ssl-dh-params`, `sslv2`, `ssh2-enum-algos`, `ssh-hostkey`,
  `http-title`, `http-server-header`, `http-security-headers`, `smb-protocols`, `smb2-security-mode`,
  `smb-security-mode`, `smb-vuln-ms17-010`, `rdp-enum-encryption`, `ftp-anon`, `sip-methods`, `upnp-info`.
  `ssl-enum-ciphers` and `sslv2-drown` are excluded (intrusive). `ftp-anon` makes one anonymous login —
  the only login attempt netcaliper ever makes; no credential is ever guessed.
- **Vulnerability assessment (`security.vuln`, PASSIVE, core):** versioned CPEs from `-sV` → NIST NVD
  (only the CPE strings leave the device; on/off and an optional API key in Settings → Security, kept
  in the local secret store) → CVEs with CVSS; CISA KEV marks known-exploited ones (finding `vuln.kev`).
  **Greenbone/OpenVAS on the device: rejected** (gvmd + ospd-openvas + redis + PostgreSQL + multi-GB
  feeds; more RAM than a CM4 has and far too slow to sync and start). Optional later: GVM report import.
- **Policy engine (`security.policy`):** declarative rules (YAML/JSON) over entities `host`, `service`,
  `cve`, `bss`, `ssid`, `segment` → findings `{severity, rule_id, evidence}`. Sources, later wins by
  rule id: built-in `netcaliper/policies/` → cloud (dashboard, `data_dir/cloud-policies`) → device
  (`data_dir/policies`, e.g. the baseline) → `/etc/netcaliper/policies`. Invalid files/rules are
  skipped and listed. Format and examples: `docs/POLICIES.md`.
- **Baseline + rogue detection (`security.rogue`):** a `known:` section (SSIDs → BSSIDs/OUIs + minimum
  security, DHCP servers, IPv6 routers, switches) merged across policy sources. "Trust current" on the
  Security screen writes `data_dir/policies/baseline.yaml` from the latest runs (only the SSIDs the
  user ticks; DHCP = the server that gave our lease; IPv6 = default routers; switches from
  LLDP/CDP/topology). Checks: unknown AP or weaker security on a known SSID (evil twin), unknown DHCP
  server, unknown IPv6 default router, unknown switch. No baseline → skipped, never "all clear".
- **Wireless posture (`security.wifiposture`):** per-SSID grade A–F with reasons (suite, PMF,
  transition mode, WPS, mixed security across APs).
- **Segmentation (`security.segmentation`, ACTIVE):** matrix of sources (native / VLAN / saved Wi-Fi)
  × probes (TCP port or ping) with per-source `allow`/`deny`; edited on the Security screen
  (`data_dir/segmentation.json`) or given in a profile. Expected deny but reachable = `segmentation.leak`
  (high); expected allow but unreachable = `segmentation.blocked` (medium). Only the probe targets need
  to be in the engagement.
- **Inventory export:** `/export/inventory/<run>.csv|json` merges discovery, nmap, CVE counts and
  policy hits per host; CSV cells that would start a formula get a leading apostrophe. The dashboard
  exports any result list as CSV the same way.
- **Self-protection nftables (inside `ncal-test`):** `input` default drop; allow established/related,
  DHCPv4 client (udp 68), DHCPv6 client (udp 546), ICMP/ICMPv6 essentials (ND, RA, echo-reply);
  reflector/iperf ports only while explicitly enabled (helper action with TTL). `forward` drop,
  `ip_forward=0`. No listening sockets in the netns except during reflector mode.

## 9. Out of scope (enforced in review)
Credential brute-forcing, deauth/disassoc, packet injection for attack purposes, keystroke
injection (MouseJack is *detection only*: sniffed payloads are discarded in the driver, only
address/vendor/protocol fingerprints are kept), jamming, anything that disrupts rather than measures.
"Transmit" features we *do* have, all benign: DHCP/DNS/ICMP/TCP/HTTP client traffic, optional LLDP
announce, iperf, ARP sweep, port blink on our own link.

---

## 10. Installer (`installer/`)
`install.sh [--dev] [--no-kiosk] [--start-kiosk] [--vnc|--no-vnc] [--skip-apt] [--branch X]`, idempotent
(every step is check-then-apply). `--dev` = x86/dev host: services, no kiosk, no OS tweaks; the app is
installed (non-editable) from the working tree, and re-running after edits reinstalls only when the
source hash changed.
OS detection: Pi OS Trixie / Bookworm arm64, Debian/Ubuntu x86 (`--dev`).
**Reference uConsole base image: ClockworkPi `uConsole_CM4_v3.1_64bit.img`** (vendor kernel +
overlays for panel, keyboard, AXP228 PMIC). The installer treats it as "fresh Pi OS": it detects the
Debian release from `/etc/os-release` (never assumes), leaves the ClockworkPi kernel/overlays and
their apt repo alone, and refuses on Python < 3.11. Stock Pi OS + ClockworkPi apt packages should
also work but is secondary. Kiosk notes for this image: it ships a desktop + display manager, so
kiosk mode disables the DM (restorable via `uninstall.sh` / `--no-kiosk`); the DSI panel is natively
portrait (720×1280), so rotation is applied in the cage session (`wlr-randr --transform`) based on the
detected DRM connector, not taken from the desktop's config.

**Facts from the real unit (2026-11-22):** Debian 13 Trixie, Python 3.13.5, kernel `6.12.62-v8+`
(ClockworkPi), CM4 4 GB, 238 GB SD, `lightdm` + labwc desktop, ClockworkPi apt repo on its `bookworm`
channel. Installer implications:
- `/usr/sbin` is not on unprivileged users' PATH — code resolves tools via `drivers.snapshot.which()`.
- The image's labwc env sets `WLR_DRM_FORCE_LIBLIFTOFF=1`; carry it into the cage kiosk session.
- `mkinitramfs` fails (`failed to determine device for /`, root is `/dev/root`), which wedges apt
  upgrades. Firmware boots without an initramfs (`root=PARTUUID=…`), so the installer drops in
  `/etc/initramfs-tools/conf.d/root-device-workaround` (`MODULES=most`) and runs `dpkg --configure -a`
  before installing anything.
- Debian's `rtl-sdr` package does **not** blacklist the DVB modules — the installer must.
- NetworkManager DHCPs any USB NIC it sees (AX88179 got the lowest-metric default route, ahead of
  the Wi-Fi mgmt link). The installer writes an NM `unmanaged-devices` drop-in keyed by MAC for every
  test-role interface (regenerated on role change) before moving it into `ncal-test`. Detection
  already prefers built-in interfaces for mgmt and never takes the only wired NIC.
- Kiosk: `cage -s` on tty1 via `PAMName=` (logind session, no seatd). logind only activates a session
  on the foreground VT, so the unit runs `chvt 1` first (needed after stopping lightdm). The DSI panel
  is rotated by `wlr-randr --transform 270` inside the session; Chromium gets a fresh profile per start.
- Power saving: `swayidle` in the session drives `kiosk-display dim|blank|wake` (defaults: dim to
  level 1 at 540 s, backlight off at 600 s; `KIOSK_*` in `/etc/netcaliper/kiosk.env`, optional
  `KIOSK_BLANK_S_BATTERY`). Blanking powers the backlight down (`bl_power=4`) rather than the output:
  cage 0.3 has no wlr-output-power-management, and disabling the output (which does work via
  wlr-randr) would disconnect VNC viewers. The page mirrors the timeout (`data-blank-after`) so the
  waking key/click is swallowed and htmx polling pauses while dark. Test-plane interfaces stay
  administratively down unless a test brings them up; the CPU governor is the image's `ondemand`.
- VNC (opt-in `--vnc`, remembered): `wayvnc` inside the cage session (cage 0.3 offers screencopy +
  virtual keyboard/pointer, so view *and* control work); see SECURITY.md. `/etc/netcaliper` is 0751 so
  the kiosk user can reach `wayvnc/` without being able to list or read the rest.
- Measured on the uConsole (2026-11-23): ~21 s to userspace with kiosk; reinstall ~65 s; an
  immediate re-run changes nothing.
- uConsole has no Ethernet jack; the CM4's `eth0` (bcmgenet) is forced `unused`. The keyboard MCU
  (`1eaf:0024`) identifies the platform. Steps: apt deps (package
names resolved per release, e.g. `chromium` vs `chromium-browser`) → users (`netcaliper`, `ncal-kiosk`)
→ `/opt/netcaliper` venv (system Python) → `/etc/netcaliper`, `/var/lib/netcaliper` → modprobe
blacklist (`dvb_usb_rtl28xxu`, `rtl2832`, `rtl2832_sdr`) → udev rules (RTL-SDR, nRF24 `1915:0102`,
probe/PoE VID:PIDs) → NM unmanaged config → nftables → systemd units → kiosk (tty1, cage, Chromium
flags, crash restart, cursor hiding) → boot splash (Plymouth `script` theme; the wordmark PNG is
rendered by `netcaliper splash` with zlib only; Plymouth applies the panel-orientation property itself,
cage needs `KIOSK_TRANSFORM`; the kiosk unit takes over like a display manager — `Conflicts=
plymouth-quit`, `plymouth quit --retain-splash` then `plymouth --wait` before cage, or cage loses the
DRM-master race; previous theme restored on uninstall) → platform tweaks (uConsole rotation,
backlight, battery) → `netcaliper doctor`. `uninstall.sh` reverses it (keeps data unless `--purge`).

## 11. License
GPL-3.0 for the whole repo — `LICENSE` at root, SPDX headers in source files.
**scapy is not used** (GPL-2.0-only, incompatible with GPL-3.0). Packet parsing uses dpkt (BSD-3);
frame builders and `AF_PACKET`/BPF capture are our own (`netcaliper/net/`). Check every new
dependency's license is GPL-3.0-compatible. Subprocess-invoked tools (nmap, rtl_433,
iperf3, tshark, wpa_supplicant) are separate programs and don't affect our license.

## 12. Repo layout
```
netcaliper/
  device/  pyproject.toml, netcaliper/{core,drivers,modules,web,cli,agent,helper}, tests/
  schemas/ JSON Schemas exported from device models (generated, committed, CI-checked)
  installer/ install.sh, uninstall.sh, lib/, systemd/, udev/, nftables/, kiosk/, branding/
  cloud/   src/ (Hono Worker), migrations/, dashboard/, wrangler.toml, test/
  hardware/ probe + PoE specs (docs only)
  docs/    ARCHITECTURE.md, ROADMAP.md, HARDWARE.md, SECURITY.md
  .github/workflows/ device-ci (x86 + arm64), cloud-ci, cloud-deploy
```

## 13. Testing strategy
- `pytest` + `pytest-asyncio`; default runs entirely on mocks (`NETCALIPER_HW=mock:uconsole-cm4-full`).
- `@pytest.mark.hw` — needs real hardware, auto-skips when the capability isn't detected.
- `@pytest.mark.netns` — needs root; builds throwaway namespaces around a bridge "switch" with
  `dnsmasq` (DHCP/DNS/RA/DHCPv6 + a delayed rogue DHCP server), a tagged VLAN, an HTTP server and an
  LLDP/CDP/EDP emitter built on our own frame builders; `hostapd -Dwired` for 802.1X accept/reject.
  The client side runs the agent's `module.run` inside its netns — the same path as on the device.
  Run in CI (GitHub runners have sudo) and on the uConsole.
  Wi-Fi: `mac80211_hwsim` with 4 simulated radios — two `hostapd` APs (same SSID, channels 1 and 6,
  one bridge + dnsmasq) and a client namespace running the agent handlers: scan, channel analysis,
  wrong key, missing SSID, connect, DHCP, gateway, roam there-and-back, monitor capture. Skips when the
  kernel lacks hwsim. The IE decoder is also pinned against beacons captured on the uConsole
  (anonymised: SSIDs/BSSIDs replaced, vendor IEs, neighbour reports and MLD addresses removed).
- Cloud: Vitest with `@cloudflare/vitest-plugin` (the renamed pool-workers) + local D1, in the Workers
  runtime; Access tested with a key pair made per run (nothing committed); a budget test asserts a max-size
  sync request stays under 50 queries.
- CI: device tests on x86 (Python 3.11 / 3.13 / 3.14) and native arm64 runners (3.11 / 3.13); an
  installer job does a real `--dev` install/re-run/uninstall on a systemd runner.
