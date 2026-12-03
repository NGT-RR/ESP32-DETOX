# AI-Assisted Wireless Threat Detection Node

**Inference under partial observability for single-radio Wi-Fi intrusion detection**

A four-ESP32 testbed for a Wi-Fi intrusion detection system that reasons about the
channels it isn't currently listening to, instead of only reacting to what it
happens to observe. A single 2.4 GHz radio can only tune to one of 13 channels
at a time — roughly 92% of the band is unobserved at any instant. This project
builds a sensor node that predicts activity on unobserved channels from the
channels it is watching, and treats a large gap between prediction and reality
as an intrusion signal, alongside a conventional rule-based deauth/disassoc
detector.

## Hardware

Four ESP32 DevKit V1 (ESP32-WROOM-32) boards, each running one of the sketches
in this repo:

| Board | File | Role |
|---|---|---|
| **S** — Sensor | `ESP32SNIFFER.ino` | Hops channels 1–13 (250 ms dwell by default), logs per-channel frame statistics, runs the on-device anomaly detector and gap-fill prediction |
| **G** — Ground truth | `ESP32GROUND_TRUTH.ino` | Identical sniffer core to S, but parked on a single fixed channel to provide an independent reference for validating S's hop-based readings |
| **A** — Attacker | `ESP32ATTACKER.ino` | Self-contained traffic generator: beacon flood, probe flood, and deauth, used only against this project's own isolated test setup |
| **H** — Honeypot | `ESP32HONEYPOT.ino` | Open decoy access point with a captive portal; logs any device that associates, since no legitimate device has a reason to join it |

All four boards communicate with a host machine over USB serial at 115200 baud.

## Board S / G — Sniffer and Ground Truth

### What it does

Puts the ESP32's Wi-Fi radio into promiscuous mode and reads the frame control
byte of every 802.11 frame it hears, classifying each into management, data,
or a specific management subtype (beacon, probe request/response, auth,
association request, action, deauth, disassociation). Every `dwell_ms`
(250 ms default), it prints one CSV row summarizing that window and either
hops to the next channel or stays parked, depending on mode.

### Serial output format

```
seq,ms,channel,dwell_ms,total,mgmt,data,beacon,probe_req,probe_resp,auth,assoc_req,action,deauth,disassoc,rssi_avg,rssi_min,rssi_max
```

| Field | Meaning |
|---|---|
| `seq` | Row counter; a reset to 0 indicates the board rebooted |
| `ms` | Milliseconds since boot |
| `channel` | Channel (1–13) this row's window covers |
| `dwell_ms` | Actual time spent on this channel |
| `total` / `mgmt` / `data` | Frame counts by broad category |
| `beacon`, `probe_req`, `probe_resp`, `auth`, `assoc_req`, `action`, `deauth`, `disassoc` | Frame counts by management subtype |
| `rssi_avg`, `rssi_min`, `rssi_max` | Signal strength in dBm over the window |

### Serial commands (newline-terminated)

| Command | Effect |
|---|---|
| `d<ms>` | Set dwell time, e.g. `d100` for 100 ms (range 20–5000) |
| `p<ch>` | Park on a fixed channel, e.g. `p6` |
| `h` | Resume normal 1→13 hopping |

### On-device anomaly detector (Board S only)

S maintains a running exponential-moving-average baseline of
`deauth + disassoc` counts, independently per channel, computed entirely
on-chip. A channel is flagged when its combined count clears both a minimum
floor and a multiple of its own learned baseline:

```
alert = (combined >= MIN_DEAUTH_TO_CONSIDER)
        AND (combined > baseline * ALERT_MULT + ALERT_MARGIN)
```

An alert lights the onboard LED (GPIO 2) and prints an `** ALERT **` line with
the triggering channel, count, and baseline.

### On-device gap-fill prediction (Board S only)

A linear model, trained offline on collected ground-truth data, predicts
channel 6's expected total frame count from the most recent readings on
channels 3, 4, 5, 7, and 9 — channel 6's own data is intentionally excluded
from the input, so the prediction is derived purely from neighboring-channel
activity. Each time the sensor revisits channel 6, it prints both the
prediction and the real observed value:

```
** GAPFILL ch6: predicted=X.X actual=X.X error=X.X **
```

A persistently large error on a channel is the core intrusion signal this
project is built around: the sensor is wrong about that channel more than
its model expects.

## Board A — Attacker

### What it does

A self-contained 802.11 frame generator for testing the detector. Transmits
raw frames via `esp_wifi_80211_tx()`. **Use only against your own isolated
test access point and your own devices** — see Legal & Ethical Scope below.

### Serial commands

| Command | Mode | Effect |
|---|---|---|
| `b` | 1 | Beacon flood — spams fake beacons with randomized source MAC and SSID |
| `r` | 2 | Probe-request flood — spams wildcard probe requests with randomized source MAC |
| `k` | 3 | Deauth — sends deauthentication frames with randomized source MAC and a spoofed, non-existent BSSID |
| `x` | 4 | Combined beacon flood + deauth |
| `y` | 5 | Combined probe flood + deauth |
| `s` | 0 | Stop |
| `c<ch>` | — | Set transmit channel, e.g. `c6` |

Frames are sent continuously while a mode is active, at roughly 1 frame
per 800 µs per attack type.

### Note on raw frame transmission

The ESP32 SDK includes a sanity check that normally blocks transmission of
raw management frames like deauth. This sketch overrides that check
(`ieee80211_raw_frame_sanity_check` is redefined to always pass) so that real
deauth frames can be generated for testing. This override exists purely to
validate the detector against genuine RF conditions in a controlled setting —
**do not use it against any network or device you do not own and control.**

## Board H — Honeypot

### What it does

Hosts an open (no password) decoy Wi-Fi access point and a captive portal.
Any device that joins is, by construction, somewhere it has no legitimate
reason to be — no real network uses this SSID. When a device connects:

- The event is logged over serial: `[JOIN] MAC=<address> millis=<timestamp>`
  (and `[LEAVE]` on disconnect)
- The captive portal redirects all DNS/HTTP requests to a single
  security-awareness page that displays the connecting device's MAC address
  and IP, explaining that this is a demonstration of why joining unknown open
  networks is risky

This design doubles as an automatic labeling mechanism: any MAC address seen
joining the honeypot can be treated as a hostile/untrusted example for
training data, with no manual labeling required.

### Configuration

Edit `AP_SSID` in the sketch to change the decoy network name (default
`Free_WiFi`). The portal is served from `192.168.4.1`.

## Repository structure

```
ESP32SNIFFER.ino        # Board S — hopping sensor, detector, gap-fill model
ESP32GROUND_TRUTH.ino   # Board G — parked reference sensor
ESP32ATTACKER.ino       # Board A — beacon/probe flood + deauth generator
ESP32HONEYPOT.ino       # Board H — decoy AP + captive portal
```

## Getting started

1. Open each `.ino` in Arduino IDE with the `esp32` board package installed
   (Boards Manager → `esp32` by Espressif Systems).
2. Board setting: **ESP32 Dev Module**.
3. Flash each sketch to its own board, one at a time, tracking which COM port
   corresponds to which role.
4. Open Serial Monitor at **115200 baud**, line ending **Newline**.
5. For S + G together: park G on a fixed channel (`p6`) and leave S hopping,
   to begin collecting ground-truth-validated data.
6. For A: set its channel to match the sensor's (`c6`) before testing.
7. For H: connect a device to its SSID to confirm the captive portal and
   serial logging work.

## Legal & ethical scope

Active frame injection (deauth, beacon flood, probe flood) is performed
**only** against this project's own isolated test access point and consenting
test devices, never against a real, production, or third-party network.
Deauthenticating devices on a network you do not control and administer has
resulted in real regulatory action (e.g., the FCC's $600,000 fine against
Marriott in 2014 for Wi-Fi containment via deauth). All testing in this
repository is confined to a bench setup built and controlled by the project
team.

## Known limitations

- 2.4 GHz band only (channels 1–13); no 5/6 GHz coverage.
- A single sensor can only directly observe the channel it is currently
  parked on or passing through; the gap-fill model mitigates this blind spot
  but does not eliminate it.
- Parked/hopping state is held in RAM and is not persisted across a reboot;
  a power interruption returns the board to default hopping mode.
- Classic deauth/disassoc attacks are largely blocked by Protected Management
  Frames (WPA3, and WPA2 with PMF enabled); detection and ejection success
  should be evaluated and reported per security mode rather than assumed
  universal.
- Modern devices randomize their Wi-Fi MAC address during scanning, so a MAC
  address alone is not a reliable long-term device identity.
