# Security

## Rules (non-negotiable)
- **Passive** tests are always allowed: link, LLDP/CDP, DHCP, DNS, gateway, Wi-Fi/BLE/RF scanning,
  ARP discovery on the local segment.
- **Active** tests — nmap beyond host discovery, NSE, vulnerability scans, segmentation probes, SNMP
  queries of other devices — require an **Engagement** (name, authorized CIDRs/SSIDs, exclusions,
  authorizer, start/expiry). The module runner enforces it; modules cannot bypass it. Hostname targets
  are resolved and *every* address must be in scope.
- Every active action (allowed or denied) is written to a **hash-chained audit log** that syncs to the
  cloud with top priority.
- **Out of scope:** credential brute-forcing, deauth/disassociation, attack packet injection,
  keystroke injection (MouseJack is detection only; payloads are discarded in the driver), jamming,
  anything that disrupts rather than measures.

## Threat model (device)
The box is plugged into untrusted networks.
- Test interfaces live in the `ncal-test` netns: the UI/API and management uplink are unreachable from them.
- nftables in `ncal-test`: input default-drop except established/related, DHCP/DHCPv6 client, essential
  ICMP/ICMPv6, replies from UDP 137/161/1900/5353 and mDNS multicast (discovery answers come from
  addresses conntrack never saw); reflector/iperf ports only while explicitly enabled (with TTL). No forwarding.
- Services run as `netcaliper` with only `CAP_NET_RAW`/`CAP_NET_ADMIN`; the kiosk browser runs as a
  separate user with no capabilities.
- Root is confined to `netcaliper-helper`: allowlisted, schema-validated actions, peer-credential
  checked, no shell. Changes to the helper get a dedicated review.
- Web UI/API: loopback (kiosk) without login. Remote browsers: HTTPS-only listener on :8443 in the
  root namespace (so never reachable from a network under test), self-signed cert with its
  fingerprint shown at the device, and a session from the local admin password (scrypt, local secret
  store). No password set = remote access closed; the password can only be set or removed at the
  device. HttpOnly/Secure/SameSite=Strict session cookie, 12 h, memory only; a password change ends
  all sessions; failed logins throttled (5/address, 20 total per 5 min); logins audit-logged. A
  remote user has the same powers as someone at the keyboard (active tests still need an engagement).
- Remote view/control (opt-in, `install.sh --vnc`): `wayvnc` attached to the kiosk's cage session,
  running as `ncal-kiosk` (no capabilities). Listens on :5900 in the **root namespace only**, so it is
  reachable from the management network and never from a network under test. Authentication is
  mandatory, and only encrypted security types are offered: VeNCrypt (TLS, self-signed cert generated
  on the device) and RSA-AES; no "None", no legacy VNC-password type. The password is generated on the
  device (`/etc/netcaliper/wayvnc/config`, `root:ncal-kiosk 0640`) and never leaves it unless you read
  it. A VNC user has exactly the powers of someone at the keyboard: active tests still need an
  engagement + on-screen confirmation, and are audit-logged.
- Test-plane placement: core asks the helper to move test-role links/phys into `ncal-test` by MAC; the
  helper resolves MAC→ifname itself, refuses to move the only default-route interface, and every move
  is written to the hash-chained audit log.
- Test execution: core hands `test-ns` modules to the agent (`module.run`); the agent re-validates the
  module, its config and that the interface exists in its namespace. ACTIVE modules additionally need
  core's per-run authorization (engagement id, module, run id, networks, expiry ≤ module timeout) that
  covers every target; without it they are refused, so the agent can't be used to bypass the
  engagement guard in core. The SNMP transport refuses destinations outside the authorized networks.
- Engagements (Phase 5, minimal): created and ended only through the device UI (kiosk or an
  authenticated remote session) with an explicit "I am authorized to test these networks"
  confirmation; one active at a time, at most 30 days, no network broader than /8 (IPv4) or /32
  (IPv6). Create/end and every ACTIVE start, end and denial go to the hash-chained audit log.
- Discovery: host discovery stays on the directly attached subnet (≤ /22, rate-limited); SSDP
  descriptions are fetched only from the responding host's own address, capped at 64 KiB and parsed
  without an XML parser; hosts learned from a router's ARP table are never probed. SNMP is read-only
  (no SET is implemented).
- Port scans (Phase 6): nmap runs in the agent from a validated config only — no free-form
  arguments; targets are IP/CIDR/`a.b.c.d-e` (≤ 1024 addresses), `-T3 --max-rate 300 --max-retries 2`
  and a host timeout. NSE scripts come from an explicit allowlist checked against nmap's `script.db`
  (no `brute`, `dos`, `exploit`, `intrusive`, `fuzzer`, `malware`, `external`). `ftp-anon` is the one
  script that logs in (anonymous FTP, one attempt); nothing ever guesses credentials. Out-of-scope
  targets are refused by the runner and again by the agent (tested over real sockets).
- Raw nmap XML stays on the device (`artifacts/<run>/nmap.xml.gz`, size-capped, fixed names); results,
  findings and the cloud only see parsed metadata.
- CVE lookup sends **only CPE strings** (vendor:product:version) to NIST NVD over the management
  network — never addresses, names or anything else about the network. It can be switched off in
  Settings → Security; the optional NVD API key is write-only in the UI and lives in `secrets.json`.
  The CISA KEV catalog is a plain download.
- Segmentation probes are ACTIVE (every probe target must be in the engagement). Each source gets
  /32 routes to the probe targets only, and probes are TCP connects or single ICMP echoes from sockets
  bound to the source interface; nothing is sent beyond connect/close.
- The "Trust current" baseline and the segmentation matrix are local files; writing or clearing the
  baseline is audit-logged.
- SNMP credentials (communities, v3 passwords) live in the local `secrets.json` like the 802.1X ones;
  they are never rendered back, logged, synced or stored in results (results record the label of the
  credential that answered). Cloud profiles carrying credential fields are rejected.
- 802.1X credentials are local only: a `0600` file in the data dir (`secrets.json`), deliberately
  outside SQLite so nothing in it can reach the sync outbox. The password is never rendered back,
  logged, or stored in results; wpa_supplicant gets it via a `0600` config in the agent's PrivateTmp
  that is deleted after the attempt, and values that could break out of that config are rejected.
- Wi-Fi: the saved network (passphrase / EAP credentials) lives in the same local `secrets.json`;
  certificates and keys for EAP-TLS (Wi-Fi and wired) in `data_dir/certs/` (0700 dir, 0600 files,
  fixed names, content checked to be PEM/DER) — neither is in SQLite, so neither can reach the sync
  outbox. Credentials are injected into the step config by core only for the saved SSID, travel to
  the agent over the local socket, go into a 0600 wpa_supplicant config in the agent's PrivateTmp,
  and are deleted when the test ends; results never contain them (tested).
- Wi-Fi tests are client-level and passive in the CyberScope sense: scanning, associating with a
  network we were given credentials for, roaming between *its* APs, and listening in monitor mode.
  Nothing transmits deauth/disassoc, injects frames, or guesses credentials. Monitor capture parses
  802.11 headers and the IEs that APs broadcast (plus the SSID in probe requests); data payloads are
  never read or kept. Results include client MAC addresses, AP associations and probed SSIDs (the
  report's purpose: who is on which AP, and locating them); like all results they sync as metadata.
- AirMapper surveys are passive scans (plus, in active mode, the saved network's association and five
  pings to its own gateway per sample) — no engagement needed, nothing else is sent. Raw samples stay
  in the local database; only the grid-aggregated body syncs.
- Floor plans are untrusted input wherever they come from (browser upload, USB stick, dashboard):
  ≤ 20 MB, sniffed by magic bytes (PNG/JPEG/WebP/PDF only), Pillow with a 40 MP pixel limit, EXIF
  orientation applied then all metadata dropped by re-encoding, ≤ 4096 px stored. PDFs: page 1 only,
  `pdftoppm` as a subprocess (argument list, 20 s timeout, fixed DPI). Plans pulled from the cloud
  must match the SHA-256 listed in the config and decode as a JPEG ≤ 2048 px / 512 KB.
- USB import (helper actions `usb.list` / `usb.import`): only partitions of devices sysfs marks
  removable (`sd*` names); vfat/exfat/ext4/ntfs3, mounted `ro,nosuid,nodev,noexec` (+ `noload` for
  ext4) in the helper's private mount namespace and unmounted after every call; relative paths of up
  to 4 components, no hidden/`..`/control characters, image/PDF extensions only; opened with
  `O_NOFOLLOW` under the mount, ≤ 20 MB, copied to `/run/netcaliper/import/` as a random name (0600,
  service user), which core deletes after decoding.
- State-changing UI/API requests carrying a foreign `Origin` are refused (a page the kiosk browser
  was sent to can't drive the device).

## Cloud
- Device tokens: 32 random bytes, stored as SHA-256, revocable from the dashboard (401 stops the
  device until re-enrolled). On the device the token sits in the local secret store, never synced.
- Enrollment codes: 50 random bits (Crockford base32), shown once, stored as SHA-256, 15 min, single
  use (claimed atomically).
- Dashboard/admin behind Cloudflare Access **and** in-Worker JWT validation (RS256 against the team
  JWKS; audience, issuer, expiry checked; fails closed when unconfigured); `workers_dev` and
  `preview_urls` off; the deploy script refuses a config that differs. Device endpoints
  (`/api/v1/enroll|sync|config|health` and `/api/v1/floorplans/*`) are the only Access bypass and
  authenticate by token.
- Admin state changes need `application/json` (or `image/jpeg` for a floor plan upload — also not
  sendable by a cross-site form) and a same-origin `Origin` (CSRF). Strict CSP, no
  inline script; device-supplied text is never inserted as HTML.
- Every record is validated server-side; ids, sizes and statement counts are bounded; the device id
  comes from the token, so a device can't write as another one.
- What syncs: runs, results (incl. client MACs and SSIDs in Wi-Fi details), findings, audit log,
  AirMapper surveys (grid-aggregated: per-cell signal per BSSID, noise, link/ping in active mode) and
  the floor plans they use (downscaled JPEG ≤ 512 KB — **a floor plan leaves the device** when cloud
  sync is on and a survey uses it). Floor plan images are checked by magic bytes and frame header in
  the Worker (never decoded there); a device can only overwrite its own plans and surveys, and reads
  only its own plans and the dashboard plans of its site.
  What never syncs: raw artifacts (pcaps, raw scan output), credentials, certificates, the device token.
  Cloud profiles and cloud policies containing credential-like fields are refused; devices
  re-validate every pulled policy rule and list the ones they skip.

## Reporting
Report vulnerabilities privately via GitHub security advisories on this repository.
