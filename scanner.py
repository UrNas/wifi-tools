#!/usr/bin/env python3
"""Passive WiFi scanner that sniffs beacon frames, discovers APs and stations.

Assumes the interface is already in monitor mode (use monitor.py start first).
"""

import argparse
import csv
import os
import signal
import sys
import threading
import time
from datetime import datetime

import objc

# Must enable libpcap BEFORE importing scapy sniff — required for monitor mode on macOS
import scapy.config
scapy.config.conf.use_pcap = True
from scapy.all import (
    Dot11,
    Dot11AssoReq,
    Dot11Beacon,
    Dot11Elt,
    Dot11ProbeReq,
    Dot11ReassoReq,
    RadioTap,
    sniff,
)

# Load CoreWLAN framework (needed for channel hopping)
objc.loadBundle(
    "CoreWLAN",
    bundle_path="/System/Library/Frameworks/CoreWLAN.framework",
    module_globals=globals(),
)

# Global state
aps = {}
stations = {}
aps_lock = threading.Lock()
stop_event = threading.Event()
scan_start = None

BROADCAST_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}

CHANNELS_2GHZ = list(range(1, 12))
CHANNELS_5GHZ = [
    36, 40, 44, 48, 52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140,
    149, 153, 157, 161, 165,
]


def detect_interface():
    """Auto-detect the default wireless interface on macOS."""
    import subprocess
    try:
        result = subprocess.run(
            ["networksetup", "-listallhardwareports"],
            capture_output=True, text=True, check=True,
        )
        lines = result.stdout.splitlines()
        for i, line in enumerate(lines):
            if "Wi-Fi" in line or "AirPort" in line:
                for j in range(i + 1, min(i + 4, len(lines))):
                    if lines[j].startswith("Device:"):
                        return lines[j].split(":")[1].strip()
    except Exception:
        pass
    return "en0"


def get_cw_interface(interface_name):
    """Get a CWInterface for channel operations."""
    client = CWWiFiClient.sharedWiFiClient()  # noqa: F821
    if interface_name:
        iface = CWInterface.alloc().initWithInterfaceName_(interface_name)  # noqa: F821
        if iface:
            return iface
    return client.interface()


def set_channel(cw_iface, channel):
    """Set the wireless interface to a specific channel using CoreWLAN."""
    supported = cw_iface.supportedWLANChannels()
    if supported:
        for ch in supported:
            if ch.channelNumber() == channel:
                cw_iface.setWLANChannel_error_(ch, None)
                return


def channel_hopper(cw_iface, channels):
    """Hop through channels in a loop."""
    idx = 0
    while not stop_event.is_set():
        set_channel(cw_iface, channels[idx % len(channels)])
        idx += 1
        stop_event.wait(0.3)


def parse_encryption(packet):
    """Determine encryption type from beacon frame."""
    cap = packet[Dot11Beacon].cap
    privacy = cap.privacy

    if not privacy:
        return "Open"

    # Walk through information elements looking for RSN/WPA
    crypto = set()
    elt = packet[Dot11Elt]
    while elt:
        # RSN (WPA2/WPA3) — IE id 48
        if elt.ID == 48:
            crypto.add("WPA2")
            # Check for WPA3 (SAE) in RSN AKM suites
            try:
                data = bytes(elt.info)
                if len(data) >= 8:
                    # Look for AKM type 8 (SAE) in the raw data
                    if b'\x00\x0f\xac\x08' in data:
                        crypto.add("WPA3")
            except Exception:
                pass
        # Microsoft vendor-specific IE (WPA) — id 221 with OUI 00:50:f2:01
        elif elt.ID == 221:
            try:
                if elt.info.startswith(b'\x00\x50\xf2\x01'):
                    crypto.add("WPA")
            except Exception:
                pass
        elt = elt.payload.getlayer(Dot11Elt)

    if crypto:
        return "/".join(sorted(crypto))
    return "WEP"


def _record_station(client_mac, bssid, signal_strength, probed_ssid=None):
    """Record or update a station entry. Caller must hold aps_lock."""
    client_mac = client_mac.upper()
    if client_mac.lower() in BROADCAST_MACS:
        return

    if bssid:
        bssid = bssid.upper()
        if bssid.lower() in BROADCAST_MACS:
            bssid = None

    if client_mac in stations:
        entry = stations[client_mac]
        if bssid:
            entry["bssid"] = bssid
        if signal_strength:
            entry["signal"] = signal_strength
        entry["last_seen"] = datetime.now()
        if probed_ssid and probed_ssid not in entry["probed_ssids"]:
            entry["probed_ssids"].append(probed_ssid)
    else:
        stations[client_mac] = {
            "mac": client_mac,
            "bssid": bssid,
            "signal": signal_strength,
            "last_seen": datetime.now(),
            "probed_ssids": [probed_ssid] if probed_ssid else [],
        }


def packet_handler(packet):
    """Process sniffed frames for AP and station discovery."""
    if not packet.haslayer(Dot11):
        return

    dot11 = packet[Dot11]

    # Extract signal strength from RadioTap
    signal_strength = 0
    if packet.haslayer(RadioTap):
        try:
            signal_strength = packet[RadioTap].dBm_AntSignal
        except Exception:
            signal_strength = 0

    # --- Beacon frames: AP discovery ---
    if packet.haslayer(Dot11Beacon):
        bssid = dot11.addr3
        if not bssid:
            return

        ssid = ""
        elt = packet[Dot11Elt]
        if elt and elt.ID == 0:
            try:
                ssid = elt.info.decode("utf-8", errors="replace")
            except Exception:
                ssid = ""
        if not ssid:
            ssid = "<hidden>"

        channel = 0
        elt_iter = packet[Dot11Elt]
        while elt_iter:
            if elt_iter.ID == 3:
                try:
                    channel = int.from_bytes(elt_iter.info[:1], "little")
                except Exception:
                    pass
                break
            elt_iter = elt_iter.payload.getlayer(Dot11Elt)

        encryption = parse_encryption(packet)

        ap_info = {
            "ssid": ssid,
            "bssid": bssid.upper(),
            "channel": channel,
            "signal": signal_strength,
            "encryption": encryption,
            "last_seen": datetime.now(),
        }

        with aps_lock:
            aps[bssid.upper()] = ap_info
        return

    # --- Probe requests: client probing for SSIDs ---
    if packet.haslayer(Dot11ProbeReq):
        client_mac = dot11.addr2
        if not client_mac:
            return
        probed_ssid = None
        if packet.haslayer(Dot11Elt):
            elt = packet[Dot11Elt]
            if elt and elt.ID == 0 and elt.info:
                try:
                    probed_ssid = elt.info.decode("utf-8", errors="replace")
                except Exception:
                    pass
        with aps_lock:
            _record_station(client_mac, None, signal_strength, probed_ssid)
        return

    # --- Association / reassociation requests: client associating to AP ---
    if packet.haslayer(Dot11AssoReq) or packet.haslayer(Dot11ReassoReq):
        client_mac = dot11.addr2
        bssid = dot11.addr1
        if client_mac and bssid:
            with aps_lock:
                _record_station(client_mac, bssid, signal_strength)
        return

    # --- Data frames (type 2): detect client from addressing ---
    frame_type = dot11.type
    if frame_type == 2:
        ds_bits = dot11.FCfield & 0x3  # to-DS and from-DS bits
        client_mac = None
        bssid = None

        if ds_bits == 0x1:
            # To-DS: addr1=BSSID, addr2=client
            bssid = dot11.addr1
            client_mac = dot11.addr2
        elif ds_bits == 0x2:
            # From-DS: addr1=client, addr2=BSSID
            client_mac = dot11.addr1
            bssid = dot11.addr2

        if client_mac:
            with aps_lock:
                _record_station(client_mac, bssid, signal_strength)


def display_loop():
    """Refresh the terminal display with AP and station tables."""
    while not stop_event.is_set():
        stop_event.wait(1.5)
        if stop_event.is_set():
            break

        with aps_lock:
            ap_list = sorted(aps.values(), key=lambda a: a["signal"], reverse=True)
            sta_list = sorted(stations.values(), key=lambda s: s["last_seen"], reverse=True)

        elapsed = int(time.time() - scan_start)
        mins, secs = divmod(elapsed, 60)

        # Build output
        lines = []
        lines.append("\033[2J\033[H")  # clear screen + move cursor home
        lines.append(f"  WiFi Scanner | APs: {len(ap_list)} | Stations: {len(sta_list)} | Scan time: {mins:02d}:{secs:02d}")
        lines.append(f"  {'-' * 90}")
        header = f"  {'SSID':<32} {'BSSID':<19} {'CH':>3} {'Signal':>7} {'Encryption':<16} {'Last Seen':<10}"
        lines.append(header)
        lines.append(f"  {'-' * 90}")

        for ap in ap_list:
            ssid_display = ap["ssid"][:30]
            sig = f"{ap['signal']} dBm" if ap["signal"] else "N/A"
            seen = ap["last_seen"].strftime("%H:%M:%S")
            line = f"  {ssid_display:<32} {ap['bssid']:<19} {ap['channel']:>3} {sig:>7} {ap['encryption']:<16} {seen:<10}"
            lines.append(line)

        # Stations table
        lines.append("")
        lines.append(f"  Stations (Clients)")
        lines.append(f"  {'-' * 90}")
        sta_header = f"  {'CLIENT MAC':<20} {'BSSID (AP)':<20} {'Signal':>7}  {'Probed SSIDs':<24} {'Last Seen':<10}"
        lines.append(sta_header)
        lines.append(f"  {'-' * 90}")

        for sta in sta_list:
            bssid_display = sta["bssid"] if sta["bssid"] else "(not associated)"
            sig = f"{sta['signal']} dBm" if sta["signal"] else "N/A"
            probed = ", ".join(sta["probed_ssids"][:3]) if sta["probed_ssids"] else ""
            seen = sta["last_seen"].strftime("%H:%M:%S")
            line = f"  {sta['mac']:<20} {bssid_display:<20} {sig:>7}  {probed:<24} {seen:<10}"
            lines.append(line)

        lines.append(f"\n  Press Ctrl+C to stop scanning.")
        sys.stdout.write("\n".join(lines) + "\n")
        sys.stdout.flush()


def save_csv(prefix):
    """Save APs and stations to CSV files."""
    with aps_lock:
        ap_list = list(aps.values())
        sta_list = list(stations.values())

    aps_file = f"{prefix}_aps.csv"
    with open(aps_file, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["SSID", "BSSID", "Channel", "Signal", "Encryption", "Last Seen"])
        for ap in ap_list:
            writer.writerow([
                ap["ssid"], ap["bssid"], ap["channel"],
                ap["signal"], ap["encryption"],
                ap["last_seen"].strftime("%Y-%m-%d %H:%M:%S"),
            ])
    print(f"[*] Saved {len(ap_list)} APs to {aps_file}")

    sta_file = f"{prefix}_stations.csv"
    with open(sta_file, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Client MAC", "BSSID", "Signal", "Probed SSIDs", "Last Seen"])
        for sta in sta_list:
            writer.writerow([
                sta["mac"], sta["bssid"] or "",
                sta["signal"],
                ", ".join(sta["probed_ssids"]),
                sta["last_seen"].strftime("%Y-%m-%d %H:%M:%S"),
            ])
    print(f"[*] Saved {len(sta_list)} stations to {sta_file}")


def main():
    global scan_start

    parser = argparse.ArgumentParser(
        description="Passive WiFi scanner — discovers access points and client stations.",
        epilog=(
            "prerequisite:\n"
            "  Enable monitor mode first:  sudo uv run python monitor.py start\n"
            "\n"
            "examples:\n"
            "  sudo uv run python scanner.py                  # scan all 2.4GHz channels\n"
            "  sudo uv run python scanner.py --5ghz           # include 5GHz channels\n"
            "  sudo uv run python scanner.py -c 6             # lock to channel 6\n"
            "  sudo uv run python scanner.py -i en1 --5ghz    # use specific interface\n"
            "  sudo uv run python scanner.py -o scan_results  # export to CSV on exit\n"
            "\n"
            "stop:\n"
            "  Press Ctrl+C to stop scanning.\n"
            "  Then restore managed mode:  sudo uv run python monitor.py stop"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--interface", "-i", default=None, help="Wireless interface (default: auto-detect)")
    parser.add_argument("--channel", "-c", type=int, default=None, help="Lock to a specific channel (default: hop)")
    parser.add_argument("--5ghz", dest="include_5ghz", action="store_true", help="Include 5GHz channels when hopping")
    parser.add_argument("--output", "-o", default=None, metavar="PREFIX",
                        help="Save results to CSV files: PREFIX_aps.csv and PREFIX_stations.csv")

    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)

    args = parser.parse_args()

    if os.geteuid() != 0:
        print("Error: This script requires root privileges. Run with sudo.")
        sys.exit(1)

    interface = args.interface or detect_interface()
    print(f"[*] Using interface: {interface}")

    signal.signal(signal.SIGINT, lambda s, f: stop_event.set())
    signal.signal(signal.SIGTERM, lambda s, f: stop_event.set())

    cw_iface = get_cw_interface(interface)
    if not cw_iface:
        print(f"Error: Could not get CWInterface for {interface}")
        sys.exit(1)

    scan_start = time.time()

    # Start channel hopping or lock to channel
    if args.channel:
        set_channel(cw_iface, args.channel)
        print(f"[*] Locked to channel {args.channel}")
    else:
        channels = CHANNELS_2GHZ[:]
        if args.include_5ghz:
            channels.extend(CHANNELS_5GHZ)
        hop_thread = threading.Thread(target=channel_hopper, args=(cw_iface, channels), daemon=True)
        hop_thread.start()
        print(f"[*] Channel hopping across {len(channels)} channels")

    # Start display thread
    display_thread = threading.Thread(target=display_loop, daemon=True)
    display_thread.start()

    print("[*] Scanning for beacon frames... (Ctrl+C to stop)\n")

    # Sniff beacon frames
    try:
        sniff(
            iface=interface,
            prn=packet_handler,
            store=False,
            stop_filter=lambda _: stop_event.is_set(),
            monitor=True,
        )
    except Exception as e:
        if not stop_event.is_set():
            print(f"\nSniffing error: {e}")
    finally:
        stop_event.set()

    # Final summary
    with aps_lock:
        print(f"\n[*] Scan complete. {len(aps)} APs and {len(stations)} stations discovered.")

    if args.output:
        save_csv(args.output)


if __name__ == "__main__":
    main()
