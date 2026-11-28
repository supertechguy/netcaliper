# Policies

`security.policy` evaluates **rules** over what a run found and turns matches into findings.
`security.rogue` compares the run with a **baseline** (`known:`) of the infrastructure you expect.
Both live in policy files. Rules are data, not code: there is a fixed set of operators, and regexes
are capped at 200 characters.

## Where policy files come from

Sources are listed in increasing precedence. A rule with the same `id` in a later source replaces the earlier one.

| Source | Where | Notes |
|---|---|---|
| built-in | `device/netcaliper/policies/default.yaml` | ships with the device |
| cloud | dashboard → Policies, pulled into `data_dir/cloud-policies/<id>.json` | the device re-validates them; bad documents and rules are listed on Security → Policy |
| device | `data_dir/policies/` (e.g. `baseline.yaml` from Security → Rogues → Trust current) | written by the device UI |
| local | `/etc/netcaliper/policies/*.yaml` | your own files; they always win |

`disable: [rule-id, …]` switches rules off from any source. `known:` sections are **merged** across
all sources (union).

Invalid files and rules are skipped, never applied halfway. The reasons are shown on Security → Policy.

## File format

```yaml
rules:
  - id: svc.snmp-exposed            # 2–64 chars: a-z 0-9 . _ -
    title: SNMP reachable           # shown as the finding title (max 120)
    severity: medium                # info | low | medium | high | critical
    entity: service                 # host | service | cve | bss | ssid | segment
    description: optional text
    enabled: true
    when:
      all:                          # every condition must hold …
        - {field: port, op: eq, value: 161}
      any:                          # … and at least one of these (if any are given)
        - {field: proto, op: eq, value: udp}
        - {field: service, op: eq, value: snmp}
disable: [svc.ftp-cleartext]
known:
  ssids:
    CorpNet:
      bssids: ["02:00:00:00:aa:01"]  # exact APs, and/or …
      ouis: ["02:00:00"]             # … AP families by OUI prefix
      min_security: wpa2             # open | wpa2 | wpa3
  dhcp_servers: [192.168.1.1]
  ipv6_routers: [fe80::1]            # link-local address or router MAC
  switches: [idf2-access-sw1]        # LLDP/CDP system name or chassis id
```

Cloud policies use the same structure as JSON, plus `id`, `name` and `description`. Credential-like
keys (`password`, `psk`, `community`, `api_key`, `token`, `secret`, …) are refused.

### Operators

Conditions are at most 12 per `all`/`any`. `field` is a dotted path (up to 4 levels).

| op | true when |
|---|---|
| `eq` / `ne` | the field equals / doesn't equal `value` |
| `in` / `not_in` | the field is / isn't one of the `value` list |
| `contains` / `not_contains` | a list or string field contains / doesn't contain `value` |
| `regex` | a string field matches `value` (case-insensitive, `re.search`) |
| `lt` / `gt` | a numeric field is below / above `value` |
| `exists` / `missing` | the field is present and non-empty / absent or empty |

A field that is absent never matches anything except `missing`.

### Entities and their fields

| entity | from | fields |
|---|---|---|
| `host` | discovery inventory + nmap | `ip mac vendor category name os open_ports services randomized` + host script facts (`smb1`, `smb_signing_required`, `smb_dialects`, `smb_vuln_ms17_010`) |
| `service` | nmap (one per open port) | `ip host port proto service product version tunnel cpe` + facts: `tls_versions`, `sslv2`, `cert_not_after`, `cert_expired`, `cert_self_signed`, `cert_key_bits`, `cert_sig_algo`, `ssl_heartbleed`, `ssl_poodle`, `ssl_dh_params`, `ssh_weak_algos`, `ftp_anonymous`, `rdp_nla`, `http_hsts` |
| `cve` | `security.vuln` | `cve cvss kev cpe where summary` |
| `bss` | `wifi.scan` | `ssid bssid band channel signal_dbm security pairwise pmf` (`required`/`capable`/`no`) `wps …` + `class` (open/wep/wpa/wpa2/wpa3/enterprise…), `authorized` |
| `ssid` | `security.wifiposture` | `ssid grade security bssids pmf reasons authorized` |
| `segment` | `security.segmentation` | `source probe target port expect reachable verdict detail ms` |

The `standard` scan preset gives versions and TLS versions. Most service and host facts need the
`deep` preset, which runs the allowlisted NSE scripts.

## Examples

```yaml
rules:
  # Nothing on the guest VLAN may reach anything (segmentation already flags explicit denies;
  # this flags every reachable cell from "guest", expected or not).
  - id: seg.guest-reaches
    title: Guest network reaches an internal service
    severity: high
    entity: segment
    when: {all: [{field: source, op: eq, value: guest}, {field: reachable, op: eq, value: true}]}

  # Printers must not expose a web UI without TLS.
  - id: svc.printer-http
    title: Printer web UI without TLS
    severity: low
    entity: service
    when:
      all:
        - {field: port, op: in, value: [80, 8080]}
        - {field: product, op: regex, value: "jetdirect|printer|ipp"}

  # Certificates with keys under 2048 bits (overrides the built-in rule of the same id).
  - id: svc.cert-weak-key
    title: TLS certificate key under 2048 bits
    severity: medium
    entity: service
    when: {all: [{field: cert_key_bits, op: lt, value: 2048}]}

  # Our SSIDs must *require* PMF (the built-in bss.no-pmf only flags pmf: "no").
  - id: bss.ours-pmf-optional
    title: Our network only offers management-frame protection
    severity: low
    entity: bss
    when: {all: [{field: authorized, op: eq, value: true}, {field: pmf, op: eq, value: capable}]}
```

## Rogue checks (`security.rogue`)

With a baseline in place, each run reports:

- `rogue.ap`: an unknown BSSID on a known SSID (a possible evil twin);
- `rogue.weak-security`: a known SSID offered with weaker security than `min_security`;
- `rogue.dhcp`: an unknown DHCP server;
- `rogue.ipv6-router`: an unknown IPv6 default router;
- `rogue.switch`: an unknown LLDP/CDP/SNMP switch.

Without a baseline, the module reports *skipped*, never "all clear".
