#!/usr/bin/env python3
"""Standalone monitor mode management for macOS WiFi interfaces."""

import argparse
import os
import subprocess
import sys

import objc

# Load CoreWLAN framework
objc.loadBundle(
    "CoreWLAN",
    bundle_path="/System/Library/Frameworks/CoreWLAN.framework",
    module_globals=globals(),
)


def detect_interface():
    """Auto-detect the default wireless interface on macOS."""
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


def get_cw_interface(interface_name=None):
    """Get a CWWiFiClient interface, optionally by name."""
    client = CWWiFiClient.sharedWiFiClient()  # noqa: F821 (loaded dynamically)
    if interface_name:
        iface = CWInterface.alloc().initWithInterfaceName_(interface_name)  # noqa: F821
        if iface:
            return iface
    return client.interface()


def get_interface_info(interface_name):
    """Get SSID and connection status via system_profiler (works under sudo)."""
    try:
        result = subprocess.run(
            ["system_profiler", "SPAirPortDataType"],
            capture_output=True, text=True, check=True,
            timeout=10,
        )
        lines = result.stdout.splitlines()
        # Find the section for our interface (e.g. "en0:")
        in_iface = False
        in_current_network = False
        for line in lines:
            stripped = line.strip()
            # Match interface section like "en0:"
            if stripped == f"{interface_name}:":
                in_iface = True
                continue
            if in_iface:
                # A new top-level interface section ends ours
                if not line.startswith(" ") and stripped.endswith(":") and stripped != f"{interface_name}:":
                    break
                if "Status:" in stripped:
                    if "Connected" in stripped:
                        pass  # keep looking for SSID
                    else:
                        return {"status": "disconnected"}
                if "Current Network Information:" in stripped:
                    in_current_network = True
                    continue
                if in_current_network:
                    # First indented key after "Current Network Information:" is the SSID
                    if stripped.endswith(":") and not stripped.startswith("PHY") and not stripped.startswith("Channel"):
                        ssid = stripped.rstrip(":")
                        return {"SSID": ssid, "status": "connected"}
    except Exception:
        pass

    return {}


def enable_monitor_mode(interface_name):
    """Enable monitor mode on the given interface using CoreWLAN."""
    cw_iface = get_cw_interface(interface_name)
    if not cw_iface:
        raise RuntimeError(f"Could not get CWInterface for {interface_name}")

    # Disassociate from current network
    cw_iface.disassociate()

    # Ensure interface is powered on
    cw_iface.setPower_error_(True, None)

    print(f"[*] Monitor mode enabled on {interface_name}")


def disable_monitor_mode(interface_name):
    """Restore the interface from monitor mode via networksetup power toggle."""
    # Find the network service name for this interface
    service_name = None
    try:
        result = subprocess.run(
            ["networksetup", "-listallhardwareports"],
            capture_output=True, text=True, check=True,
        )
        lines = result.stdout.splitlines()
        for i, line in enumerate(lines):
            if "Wi-Fi" in line or "AirPort" in line:
                # Extract service name from "Hardware Port: Wi-Fi"
                service_name = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass

    if not service_name:
        service_name = "Wi-Fi"

    # Power cycle via networksetup to restore managed mode
    try:
        subprocess.run(
            ["networksetup", "-setairportpower", interface_name, "off"],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["networksetup", "-setairportpower", interface_name, "on"],
            check=True, capture_output=True,
        )
        print(f"[*] Interface {interface_name} restored to managed mode")
    except subprocess.CalledProcessError as e:
        print(f"[!] Error restoring interface: {e}")
        sys.exit(1)


def list_interfaces():
    """List all available wireless interfaces with their status."""
    client = CWWiFiClient.sharedWiFiClient()  # noqa: F821
    names = client.interfaceNames()

    if not names or len(names) == 0:
        print("[!] No wireless interfaces found")
        return

    print(f"  {'Interface':<12} {'Power':<8} {'SSID':<28} {'Mode'}")
    print(f"  {'-' * 60}")

    for name in names:
        cw_iface = CWInterface.alloc().initWithInterfaceName_(name)  # noqa: F821
        if not cw_iface:
            continue

        power = cw_iface.powerOn()
        ssid = cw_iface.ssid() or ""

        # CoreWLAN ssid() returns nil under sudo — fall back to airport/networksetup
        if not ssid and power:
            info = get_interface_info(name)
            ssid = info.get("SSID", "")

        if not power:
            mode = "off"
        elif ssid:
            mode = "managed"
        else:
            mode = "monitor / disconnected"

        print(f"  {name:<12} {'on' if power else 'off':<8} {ssid:<28} {mode}")


def show_status(interface_name):
    """Show the current mode of the interface."""
    cw_iface = get_cw_interface(interface_name)
    if not cw_iface:
        print(f"[!] Could not get interface {interface_name}")
        sys.exit(1)

    power = cw_iface.powerOn()
    ssid = cw_iface.ssid()

    # CoreWLAN ssid() returns nil under sudo — fall back to airport/networksetup
    if not ssid and power:
        info = get_interface_info(interface_name)
        ssid = info.get("SSID", "")

    print(f"  Interface: {interface_name}")
    print(f"  Power:     {'on' if power else 'off'}")

    if ssid:
        print(f"  Mode:      managed (associated to {ssid})")
    elif power:
        print(f"  Mode:      monitor / disconnected")
    else:
        print(f"  Mode:      off")


def main():
    parser = argparse.ArgumentParser(description="macOS WiFi monitor mode manager")
    sub = parser.add_subparsers(dest="command")

    start_p = sub.add_parser("start", help="Enable monitor mode")
    start_p.add_argument("-i", "--interface", default=None, help="Wireless interface (default: auto-detect)")

    stop_p = sub.add_parser("stop", help="Disable monitor mode, restore managed mode")
    stop_p.add_argument("-i", "--interface", default=None, help="Wireless interface (default: auto-detect)")

    status_p = sub.add_parser("status", help="Show current interface mode")
    status_p.add_argument("-i", "--interface", default=None, help="Wireless interface (default: auto-detect)")

    sub.add_parser("list", help="List available wireless interfaces")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    if os.geteuid() != 0:
        print("Error: This script requires root privileges. Run with sudo.")
        sys.exit(1)

    if args.command == "list":
        list_interfaces()
        return

    interface = args.interface or detect_interface()

    if args.command == "start":
        enable_monitor_mode(interface)
    elif args.command == "stop":
        disable_monitor_mode(interface)
    elif args.command == "status":
        show_status(interface)


if __name__ == "__main__":
    main()
