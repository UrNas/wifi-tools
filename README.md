# wifi-tools

macOS WiFi monitor mode, passive beacon scanner, and network graph visualizer. Three standalone tools that work together to discover nearby access points and stations by sniffing 802.11 frames, then visualize the results.

## Requirements

- macOS (uses CoreWLAN framework)
- Python 3.12+
- [uv](https://docs.astral.sh/uv/) package manager
- Root privileges (`sudo`)

## Installation

```bash
git clone <repo-url> && cd wifi-tools
uv sync
```

Dependencies (installed automatically):
- `pyobjc-framework-corewlan` — CoreWLAN bindings for monitor mode and channel control
- `scapy` — packet capture and 802.11 frame parsing
- `matplotlib` — plotting and animation
- `networkx` — network graph layout

## Tools

### monitor.py — Monitor Mode Manager

Controls the WiFi interface mode. Must be run before scanning.

```
sudo uv run python monitor.py <command> [options]
```

| Command  | Description                              |
|----------|------------------------------------------|
| `list`   | List all wireless interfaces and status  |
| `start`  | Enable monitor mode                      |
| `stop`   | Disable monitor mode, restore managed    |
| `status` | Show current mode of an interface        |

**Options** (for `start`, `stop`, `status`):

| Flag              | Description                              |
|-------------------|------------------------------------------|
| `-i`, `--interface` | Wireless interface (default: auto-detect) |

#### Examples

```bash
# List available interfaces
sudo uv run python monitor.py list

# Output:
#   Interface    Power    SSID                         Mode
#   ------------------------------------------------------------
#   en0          on       MyNetwork                    managed

# Check interface status
sudo uv run python monitor.py status
sudo uv run python monitor.py status -i en0

# Enable monitor mode (disconnects from WiFi)
sudo uv run python monitor.py start
sudo uv run python monitor.py start -i en0

# Restore managed mode (reconnects to WiFi)
sudo uv run python monitor.py stop
sudo uv run python monitor.py stop -i en0
```

---

### scanner.py — Passive Beacon Scanner

Captures 802.11 beacon frames and displays discovered access points in a live-updating table. Requires monitor mode to be enabled first.

```
sudo uv run python scanner.py [options]
```

| Flag                | Description                                |
|---------------------|--------------------------------------------|
| `-i`, `--interface` | Wireless interface (default: auto-detect)  |
| `-c`, `--channel`   | Lock to a specific channel (default: hop)  |
| `--5ghz`            | Include 5 GHz channels when hopping        |
| `-o`, `--output`    | Save results to CSV files on exit (PREFIX_aps.csv, PREFIX_stations.csv) |

Running with no arguments shows help.

#### Examples

```bash
# Scan 2.4 GHz channels (default)
sudo uv run python scanner.py --5ghz

# Include 5 GHz channels
sudo uv run python scanner.py --5ghz

# Lock to a single channel
sudo uv run python scanner.py -c 6

# Use a specific interface with 5 GHz
sudo uv run python scanner.py -i en0 --5ghz

# Export results to CSV on exit
sudo uv run python scanner.py --5ghz -o scan_results
```

#### Output

The scanner displays a live table sorted by signal strength:

```
  WiFi Scanner | APs found: 12 | Scan time: 01:34
  ------------------------------------------------------------------------------------------
  SSID                             BSSID                CH  Signal Encryption       Last Seen
  ------------------------------------------------------------------------------------------
  HomeNetwork                      AA:BB:CC:DD:EE:FF     6  -45 dBm WPA2/WPA3       14:23:07
  CoffeeShop                       11:22:33:44:55:66    36  -62 dBm WPA2             14:23:05
  <hidden>                         77:88:99:AA:BB:CC     1  -78 dBm WPA2             14:23:03

  Press Ctrl+C to stop scanning.
```

AP fields:
- **SSID** — network name (`<hidden>` for cloaked networks)
- **BSSID** — access point MAC address
- **CH** — channel number
- **Signal** — signal strength in dBm (higher is stronger)
- **Encryption** — Open, WEP, WPA, WPA2, WPA3, or combinations
- **Last Seen** — timestamp of most recent beacon

Station fields:
- **CLIENT MAC** — station MAC address
- **BSSID (AP)** — associated access point, or `(not associated)`
- **Signal** — signal strength in dBm
- **Probed SSIDs** — SSIDs the client has probed for
- **Last Seen** — timestamp of most recent frame

---

### graph.py — Network Graph Visualizer

Reads the CSV files exported by `scanner.py` and produces animated visualizations of the wireless environment. Does not require root or monitor mode.

```
uv run python graph.py <aps_csv> <stations_csv> [options]
```

| Flag                | Description                                |
|---------------------|--------------------------------------------|
| `--view`            | `graph`, `bars`, or `both` (default: both) |
| `--save FILE`       | Save static image instead of displaying (PNG/PDF/SVG) |
| `--no-animate`      | Show static charts without animation       |

#### Views

**Network graph** — APs as squares, stations as circles, connected by edges. Node size and color reflect signal strength (green = strong, yellow = medium, red = weak). APs emit animated pulsing signal rings — stronger signals pulse faster and reach further.

**Signal bars** — Side-by-side horizontal bar charts for APs and stations sorted by signal strength, with a dashed -70 dBm usable threshold line. Bars animate in with an ease-out curve and glow subtly once settled.

#### Examples

```bash
# Interactive with animations (both views)
uv run python graph.py scan_results_aps.csv scan_results_stations.csv

# Only the network graph
uv run python graph.py scan_results_aps.csv scan_results_stations.csv --view graph

# Only the bar chart
uv run python graph.py scan_results_aps.csv scan_results_stations.csv --view bars

# Static (no animation)
uv run python graph.py scan_results_aps.csv scan_results_stations.csv --no-animate

# Save to PNG
uv run python graph.py scan_results_aps.csv scan_results_stations.csv --save output.png
```

## Typical Workflow

```bash
# 1. Check available interfaces
sudo uv run python monitor.py list

# 2. Enable monitor mode (disconnects from WiFi)
sudo uv run python monitor.py start -i en0

# 3. Verify monitor mode is active
sudo uv run python monitor.py status -i en0

# 4. Start scanning (export CSV on exit)
sudo uv run python scanner.py --5ghz -o scan_results

# 5. Press Ctrl+C to stop the scanner

# 6. Restore managed mode (reconnects to WiFi)
sudo uv run python monitor.py stop -i en0

# 7. Visualize the results
uv run python graph.py scan_results_aps.csv scan_results_stations.csv
```

> **Note:** Enabling monitor mode disconnects you from WiFi. Run `monitor.py stop` when done to restore your connection.

## License

MIT
