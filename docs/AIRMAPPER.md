# AirMapper — Wi-Fi site surveys

AirMapper records what the Wi-Fi looks like at each spot of a floor plan and draws it as heatmaps,
on the device and in the cloud dashboard. Press **M** on the home screen.

## 1. Floor plans

*AirMapper → Floor plans*:

- **Upload** a PNG, JPEG, WebP or PDF (first page) of up to 20 MB. Uploading is easiest from a laptop
  browser (Settings → Remote access).
- **USB stick**: *Look on a USB stick* lists image and PDF files up to three folders deep on any
  removable stick. The stick is mounted read-only only while it is being read; pick a file to import.
- **Dashboard**: plans uploaded under *Floor plans* in the cloud dashboard appear on the devices of
  their site at the next config pull (every 15 min, or *Sync now*). They are marked "from the
  dashboard" and come already calibrated.
- **Blank grid**: when there's no drawing, enter width × height in metres.

Every image is re-encoded on the device (orientation applied, metadata dropped, at most 4096 px).

**Calibrate** before surveying. Either click two points whose real distance you know (the ends of a
wall, a doorway) and type the distance, or type the full width of the plan in metres. With the
keyboard, move the cursor with the arrows (Shift = fine) and set points with Enter.

## 2. Surveying

*Surveys → New survey*: name, plan, mode, the networks to judge (SSIDs, comma-separated; empty = all),
the requirement, and the channels to scan.

- **Passive** scans with every test Wi-Fi radio. It needs no engagement and sends nothing beyond
  normal scan requests.
- **Active** keeps the test radio connected to the network saved on the Wi-Fi screen for the whole
  survey. At each sample it records the connected AP, signal, TX rate and 5 pings to the gateway, and
  notes every roam. The other radio, if there is one, scans at the same time.
- **Channels → only where my networks are** scans only the channels where the chosen SSIDs were
  heard in the first scan. That is much faster, so walks get denser.

On the survey screen:

| Key | Action |
|---|---|
| arrows (Shift = fine), trackball/mouse | move the cursor to where you stand |
| Enter | sample here (stop-and-click) |
| W | start a walk at the cursor; W again ends it at the cursor (samples are spread along the line by time — walk at an even pace) |
| U | undo the last point or the whole last walk |
| 1–9 | layer: signal, SNR, APs, co-channel, one AP (`[` `]` to step), and in active mode rate, latency, loss, connected AP |
| B | band filter · + / − zoom · E save PNG · F finish · Esc back |

The screen stays awake while the survey page is open. A survey holds the Wi-Fi radios, so AutoTest
and Locate wait until you leave or finish it. An abandoned survey releases them after 10 minutes.

## 3. Reading the heatmaps

Signal is interpolated between samples (inverse-distance weighting, 8 m radius). Nothing is drawn
more than 5 m from a sample, so unsurveyed rooms stay blank instead of guessed.

| Layer | Meaning |
|---|---|
| signal | strongest AP of the chosen networks/band (dBm) |
| SNR | that signal minus the noise floor the radio reported (−95 dBm at 2.4 GHz, −101 dBm at 5/6 GHz when the driver doesn't report one) |
| APs | how many physical APs reach the requirement's signal level (redundancy, voice, location) |
| co-channel | other radios on the best AP's channel at ≥ −82 dBm |
| one AP | the footprint of a single BSSID |
| rate / latency / loss / connected AP | active mode only |

Requirement presets: **data** −70 dBm, SNR 20, 1 AP · **voice** −67 dBm, SNR 25, 2 APs ·
**location** −75 dBm, 3 APs. The summary shows the % of the surveyed area that meets the requirement.

Exports: PNG of the current view, and a CSV of every sample (one row per BSSID heard).

## 4. Cloud

With cloud sync on, a survey is sent grid-aggregated: the strongest signal per BSSID per 1 m cell,
noise per band, active-mode link and ping, and the coverage summary. It is re-sent at most every
10 minutes while running and once more when finished. Raw samples stay on the device. The plan a
survey uses goes up as a downscaled JPEG (≤ 2048 px, ≤ 512 KB). The dashboard's *Surveys* view draws
the same heatmaps with the same code as the device.

## 5. Tips

- Walk the route once before recording; sample every few metres, and more densely near walls and
  doors.
- Hold the device the way users hold theirs. A body between the antenna and the AP costs several dB.
- Re-survey after moving APs, then compare the PNGs.
