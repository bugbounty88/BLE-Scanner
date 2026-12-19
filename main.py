import argparse
import asyncio
import json
import statistics
import struct
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()

VENDOR_CACHE_FILE = Path("bt_company_ids.json")
SIG_ASSIGNED_NUMBERS_URL = (
    "https://bitbucket.org/bluetooth-SIG/public/raw/main/assigned_numbers/"
    "company_identifiers/company_identifiers.yaml"
)

# Common Bluetooth SIG Company Identifiers
KNOWN_VENDORS: Dict[int, str] = {
    0x0000: "Ericsson Technology Licensing",
    0x0001: "Nokia Mobile Phones",
    0x0002: "Intel Corp.",
    0x0003: "IBM Corp.",
    0x0004: "Toshiba Corp.",
    0x0005: "3Com",
    0x0006: "Microsoft",
    0x0008: "Motorola",
    0x0009: "Infineon Technologies AG",
    0x000A: "Cambridge Silicon Radio (CSR)",
    0x000D: "Texas Instruments Inc.",
    0x000F: "Broadcom Corporation",
    0x001D: "Qualcomm",
    0x0942: "Bluetooth Headset",
    0x0025: "NXP Semiconductors",
    0x0030: "STMicroelectronics",
    0x0036: "Renesas Electronics Corporation",
    0x003A: "Panasonic (Matsushita Electric)",
    0x003C: "BlackBerry Limited",
    0x0043: "Parrot SA",
    0x0046: "MediaTek, Inc.",
    0x0047: "Bluegiga",
    0x0048: "Marvell Technology Group Ltd.",
    0x004B: "Continental Automotive Systems",
    0x004C: "Apple, Inc.",
    0x0055: "Plantronics, Inc. (Poly)",
    0x0056: "Sony Ericsson Mobile Communications",
    0x0057: "Harman International Industries (JBL/AKG/Harman Kardon)",
    0x0058: "Vizio, Inc.",
    0x0059: "Nordic Semiconductor ASA",
    0x005C: "Belkin International, Inc.",
    0x005D: "Realtek Semiconductor Corporation",
    0x0065: "Hewlett-Packard Company (HP)",
    0x0067: "GN Netcom A/S (Jabra)",
    0x0068: "General Motors",
    0x006B: "Polar Electro Oy",
    0x0070: "Monster, LLC",
    0x0075: "Samsung Electronics Co. Ltd.",
    0x0076: "Creative Technology Ltd.",
    0x0078: "Nike, Inc.",
    0x0082: "Sennheiser Communications A/S",
    0x0087: "Garmin International, Inc.",
    0x008A: "Jawbone",
    0x0098: "Denon Marantz (D&M Holdings)",
    0x0099: "Cisco Systems, Inc.",
    0x009A: "Suunto Oy",
    0x009B: "Tile, Inc.",
    0x009C: "Nikon Corporation",
    0x00A4: "Fitbit, Inc.",
    0x00A6: "Airoha Technology Corp.",
    0x00A7: "Sony Corporation",
    0x00D2: "Sonos, Inc.",
    0x00E0: "Google",
    0x012D: "Sony Corporation (Audio/Consumer)",
    0x0157: "Huawei Technologies Co., Ltd.",
    0x027D: "Logitech International S.A.",
    0x02E5: "Wyze Labs Inc.",
    0x038F: "Xiaomi Inc.",
    0x0499: "Razer Inc.",
    0x04E8: "Samsung Electronics Co., Ltd. (Alt)",
    0x05A7: "Bose Corporation",
    0x0784: "Anker Innovations Limited",
    0x0822: "OnePlus Technology Co., Ltd.",
    0x08A9: "Nothing Technology Limited",
    0x093A: "Realme Chongqing Mobile Telecommunications Corp.",
}

ACTIVE_VENDORS: Dict[int, str] = dict(KNOWN_VENDORS)

# Common GATT services and characteristics for readable labels
KNOWN_UUID_NAMES: Dict[str, str] = {
    "00001800": "Generic Access",
    "00001801": "Generic Attribute",
    "0000180a": "Device Information",
    "0000180f": "Battery Service",
    "00001812": "Human Interface Device (HID)",
    "0000fe9f": "Google Fast Pair",
    "0000fd6f": "Exposure Notification",
    "0000feaa": "Eddystone",
    "0000fcd2": "BTHome",
    "00002a00": "Device Name",
    "00002a01": "Appearance",
    "00002a19": "Battery Level (%)",
    "00002a24": "Model Number String",
    "00002a25": "Serial Number String",
    "00002a26": "Firmware Revision String",
    "00002a27": "Hardware Revision String",
    "00002a28": "Software Revision String",
    "00002a29": "Manufacturer Name String",
}


def decode_uuid(uuid_str: str) -> str:
    prefix = uuid_str.lower()[:8]
    if prefix in KNOWN_UUID_NAMES:
        return f"{uuid_str} [{KNOWN_UUID_NAMES[prefix]}]"
    return uuid_str


def bytes_to_ascii(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def load_cached_vendors() -> int:
    if not VENDOR_CACHE_FILE.exists():
        return 0
    try:
        raw = json.loads(VENDOR_CACHE_FILE.read_text(encoding="utf-8"))
        added = 0
        for hex_key, name in raw.items():
            cid = int(hex_key, 16) if isinstance(hex_key, str) else int(hex_key)
            if cid not in ACTIVE_VENDORS:
                ACTIVE_VENDORS[cid] = str(name)
                added += 1
        return added
    except Exception:
        return 0


def sync_vendors_from_sig() -> bool:
    console.print("[bold cyan]Syncing Bluetooth SIG company identifiers...[/bold cyan]")
    try:
        with urllib.request.urlopen(SIG_ASSIGNED_NUMBERS_URL, timeout=15) as resp:
            text = resp.read().decode("utf-8", errors="replace")

        parsed: Dict[str, str] = {}
        current_value: Optional[int] = None
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("- value:"):
                val_str = stripped.split(":", 1)[1].strip()
                current_value = int(val_str, 16) if val_str.lower().startswith("0x") else int(val_str)
            elif stripped.startswith("name:") and current_value is not None:
                name_str = stripped.split(":", 1)[1].strip().strip('"').strip("'")
                parsed[f"0x{current_value:04X}"] = name_str
                current_value = None

        if not parsed:
            return False

        VENDOR_CACHE_FILE.write_text(json.dumps(parsed, indent=2, ensure_ascii=False), encoding="utf-8")
        added = load_cached_vendors()
        console.print(
            f"[bold green]Synced {len(parsed)} company IDs ({added} new added).[/bold green]"
        )
        return True
    except Exception as exc:
        console.print(f"[red]Vendor sync failed: {exc}[/red]")
        return False


def get_vendor_name(company_id: int) -> str:
    return ACTIVE_VENDORS.get(company_id, f"Unknown ID (0x{company_id:04X})")


def parse_ibeacon(payload: bytes) -> Optional[Dict[str, Any]]:
    if len(payload) >= 23 and payload[0] == 0x02 and payload[1] == 0x15:
        beacon_uuid = payload[2:18].hex()
        formatted_uuid = (
            f"{beacon_uuid[0:8]}-{beacon_uuid[8:12]}-{beacon_uuid[12:16]}-"
            f"{beacon_uuid[16:20]}-{beacon_uuid[20:32]}"
        )
        major, minor, tx_power = struct.unpack(">HHb", payload[18:23])
        return {
            "type": "iBeacon",
            "uuid": formatted_uuid,
            "major": major,
            "minor": minor,
            "tx_power": tx_power,
        }
    return None


def estimate_distance_meters(
    rssi: Optional[float],
    tx_power: Optional[int],
    calibrated_1m_rssi: float = -65.0,
    path_loss: float = 2.2,
) -> str:
    if rssi is None or rssi == 0:
        return "N/A"
    reference_rssi = float(tx_power) if tx_power is not None else calibrated_1m_rssi
    distance = 10 ** ((reference_rssi - rssi) / (10 * path_loss))
    return f"~{distance:.1f} m"


@dataclass
class DeviceIntel:
    address: str
    ble_device: Optional[BLEDevice] = None
    names_seen: List[str] = field(default_factory=list)
    first_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    rssi_history: List[int] = field(default_factory=list)
    tx_power: Optional[int] = None
    service_uuids: List[str] = field(default_factory=list)
    service_data_hex: Dict[str, str] = field(default_factory=dict)
    service_data_ascii: Dict[str, str] = field(default_factory=dict)
    manufacturer_data_hex: Dict[int, str] = field(default_factory=dict)
    manufacturer_data_ascii: Dict[int, str] = field(default_factory=dict)
    beacon_info: List[Dict[str, Any]] = field(default_factory=list)
    packets_seen: int = 0
    gatt_dump: Optional[Dict[str, Any]] = None

    @property
    def primary_name(self) -> str:
        return self.names_seen[-1] if self.names_seen else "Unknown"

    @property
    def last_rssi(self) -> Optional[int]:
        return self.rssi_history[-1] if self.rssi_history else None

    @property
    def peak_rssi(self) -> Optional[int]:
        return max(self.rssi_history) if self.rssi_history else None

    @property
    def min_rssi(self) -> Optional[int]:
        return min(self.rssi_history) if self.rssi_history else None

    @property
    def avg_rssi(self) -> Optional[float]:
        return round(statistics.mean(self.rssi_history), 1) if self.rssi_history else None

    @property
    def rssi_jitter(self) -> Optional[float]:
        if len(self.rssi_history) < 2:
            return 0.0 if self.rssi_history else None
        return round(statistics.pstdev(self.rssi_history), 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "primary_name": self.primary_name,
            "names_seen": self.names_seen,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "packets_seen": self.packets_seen,
            "last_rssi": self.last_rssi,
            "peak_rssi": self.peak_rssi,
            "min_rssi": self.min_rssi,
            "avg_rssi": self.avg_rssi,
            "rssi_jitter": self.rssi_jitter,
            "tx_power": self.tx_power,
            "service_uuids": self.service_uuids,
            "service_data": {
                k: {"hex": self.service_data_hex[k], "ascii": self.service_data_ascii.get(k, "")}
                for k in self.service_data_hex
            },
            "manufacturer_data": {
                f"0x{k:04X}": {
                    "vendor": get_vendor_name(k),
                    "hex": v,
                    "ascii": self.manufacturer_data_ascii.get(k, ""),
                }
                for k, v in self.manufacturer_data_hex.items()
            },
            "beacon_info": self.beacon_info,
            "gatt_dump": self.gatt_dump,
        }


devices_db: Dict[str, DeviceIntel] = {}


def on_detection(device: BLEDevice, adv: AdvertisementData) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    entry = devices_db.get(device.address)
    if entry is None:
        entry = DeviceIntel(address=device.address, first_seen=now_iso)
        devices_db[device.address] = entry

    entry.ble_device = device
    entry.last_seen = now_iso
    entry.packets_seen += 1

    for candidate in (adv.local_name, device.name):
        if candidate and candidate != "Unknown" and candidate not in entry.names_seen:
            entry.names_seen.append(candidate)

    if adv.rssi is not None:
        entry.rssi_history.append(adv.rssi)

    if adv.tx_power is not None:
        entry.tx_power = adv.tx_power

    if adv.service_uuids:
        entry.service_uuids = sorted(set(entry.service_uuids + list(adv.service_uuids)))

    if adv.service_data:
        for s_uuid, s_bytes in adv.service_data.items():
            entry.service_data_hex[s_uuid] = s_bytes.hex()
            entry.service_data_ascii[s_uuid] = bytes_to_ascii(s_bytes)

    if adv.manufacturer_data:
        for company_id, payload in adv.manufacturer_data.items():
            entry.manufacturer_data_hex[company_id] = payload.hex()
            entry.manufacturer_data_ascii[company_id] = bytes_to_ascii(payload)
            if company_id == 0x004C:
                beacon = parse_ibeacon(payload)
                if beacon and beacon not in entry.beacon_info:
                    entry.beacon_info.append(beacon)


def print_detailed_dossier(dev: DeviceIntel, cal_1m: float, path_loss: float) -> None:
    """Print a detailed dossier panel for a discovered device."""
    vendors_lines = []
    for cid, hx in dev.manufacturer_data_hex.items():
        asc = dev.manufacturer_data_ascii.get(cid, "")
        vendors_lines.append(f"  • {get_vendor_name(cid)} (0x{cid:04X}): hex={hx} | ascii='{asc}'")

    svc_data_lines = []
    for suuid, hx in dev.service_data_hex.items():
        asc = dev.service_data_ascii.get(suuid, "")
        svc_data_lines.append(f"  • {decode_uuid(suuid)}: hex={hx} | ascii='{asc}'")

    services_lines = [f"  • {decode_uuid(u)}" for u in dev.service_uuids]
    beacon_lines = [f"  • {json.dumps(b, ensure_ascii=False)}" for b in dev.beacon_info]
    names_str = ", ".join(dev.names_seen) if dev.names_seen else "Unknown"

    body = (
        f"[bold]Names Seen:[/bold] {names_str}\n"
        f"[bold]First / Last Seen:[/bold] {dev.first_seen}  -->  {dev.last_seen}\n"
        f"[bold]Packets Seen:[/bold] {dev.packets_seen} | "
        f"[bold]TX Power:[/bold] {dev.tx_power if dev.tx_power is not None else 'N/A'}\n"
        f"[bold]RSSI Stats:[/bold] Last={dev.last_rssi} dBm | Peak={dev.peak_rssi} dBm | "
        f"Min={dev.min_rssi} dBm | Avg={dev.avg_rssi} dBm | Jitter=±{dev.rssi_jitter} dB\n"
        f"[bold]Est. Distance (Avg RSSI):[/bold] "
        f"{estimate_distance_meters(dev.avg_rssi, dev.tx_power, cal_1m, path_loss)}\n"
        f"[bold]Manufacturer Data:[/bold]\n"
        + ("\n".join(vendors_lines) if vendors_lines else "  • None")
        + "\n[bold]Advertised Services (UUIDs):[/bold]\n"
        + ("\n".join(services_lines) if services_lines else "  • None")
        + "\n[bold]Service Data:[/bold]\n"
        + ("\n".join(svc_data_lines) if svc_data_lines else "  • None")
        + ("\n[bold]Beacon Info:[/bold]\n" + "\n".join(beacon_lines) if beacon_lines else "")
    )

    console.print(Panel(body, title=f"[bold cyan]Device: {dev.address}[/bold cyan]", expand=False))


async def inspect_gatt_deep(target_key: str) -> None:
    """Connect to a device and dump GATT services, characteristics, descriptors, and readable values."""
    entry = devices_db.get(target_key)
    target: Any = entry.ble_device if (entry and entry.ble_device) else target_key
    dump: Dict[str, Any] = {"address": target_key, "services": []}

    console.print(f"\n[bold cyan]Connecting to {target_key} for deep GATT inspection...[/bold cyan]")
    try:
        async with BleakClient(target, timeout=15.0) as client:
            if not client.is_connected:
                console.print("[red]Failed to connect to device.[/red]")
                return

            for service in client.services:
                svc_record: Dict[str, Any] = {
                    "uuid": service.uuid,
                    "label": decode_uuid(service.uuid),
                    "characteristics": [],
                }
                console.print(f"\n[bold green]Service:[/bold green] {decode_uuid(service.uuid)}")

                for char in service.characteristics:
                    props = list(char.properties)
                    char_record: Dict[str, Any] = {
                        "uuid": char.uuid,
                        "label": decode_uuid(char.uuid),
                        "handle": f"0x{char.handle:04x}",
                        "properties": props,
                        "value_hex": None,
                        "value_ascii": None,
                        "descriptors": [],
                    }
                    line = f"  ├─ Char: {decode_uuid(char.uuid)} (handle 0x{char.handle:04x}) | Props: {props}"

                    if "read" in props:
                        try:
                            val = await client.read_gatt_char(char)
                            asc = bytes_to_ascii(val)
                            char_record["value_hex"] = val.hex()
                            char_record["value_ascii"] = asc
                            line += f"\n  │    ├─ Read: hex={val.hex()} | ascii='{asc}'"
                            if char.uuid.lower().startswith("00002a19") and len(val) >= 1:
                                line += f" | Battery={val[0]}%"
                        except Exception as exc:
                            char_record["read_error"] = str(exc)
                            line += f"\n  │    ├─ Read error: {exc}"

                    console.print(line)

                    for desc in char.descriptors:
                        d_rec: Dict[str, Any] = {
                            "uuid": desc.uuid,
                            "label": decode_uuid(desc.uuid),
                            "handle": f"0x{desc.handle:04x}",
                            "value_hex": None,
                        }
                        d_line = f"  │    └─ Desc: {decode_uuid(desc.uuid)} (handle 0x{desc.handle:04x})"
                        try:
                            d_val = await client.read_gatt_descriptor(desc.handle)
                            d_rec["value_hex"] = d_val.hex()
                            d_line += f" | Val: {d_val.hex()} ('{bytes_to_ascii(d_val)}')"
                        except Exception:
                            pass
                        console.print(d_line)
                        char_record["descriptors"].append(d_rec)

                    svc_record["characteristics"].append(char_record)
                dump["services"].append(svc_record)

        if entry is not None:
            entry.gatt_dump = dump
    except Exception as exc:
        console.print(f"[red]GATT inspection error: {exc}[/red]")


def save_report(output_path: str = "ble_full_intel.json") -> Path:
    path = Path(output_path)
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_devices": len(devices_db),
        "devices": [d.to_dict() for d in devices_db.values()],
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


async def run_recon(
    duration: float = 15.0,
    output_file: str = "ble_full_intel.json",
    cal_1m: float = -65.0,
    path_loss: float = 2.2,
    show_dossiers: bool = True,
) -> None:
    scanner = BleakScanner(detection_callback=on_detection, scanning_mode="active")
    console.print(
        f"[bold yellow]Scanning Bluetooth LE devices for {duration} seconds...[/bold yellow]"
    )
    await scanner.start()
    await asyncio.sleep(duration)
    await scanner.stop()

    sorted_devices = sorted(
        devices_db.values(),
        key=lambda d: d.avg_rssi if d.avg_rssi is not None else -999,
        reverse=True,
    )

    summary = Table(title="Discovered Devices Summary", show_lines=True)
    summary.add_column("Address / ID", style="cyan", no_wrap=True)
    summary.add_column("Name", style="bold white")
    summary.add_column("Avg / Peak RSSI", justify="right")
    summary.add_column("Est. Dist", justify="right")
    summary.add_column("Vendors")
    summary.add_column("Services", justify="right")
    summary.add_column("Packets", justify="right")

    for dev in sorted_devices:
        vendors = ", ".join(get_vendor_name(c) for c in dev.manufacturer_data_hex) or "-"
        rssi_str = (
            f"{dev.avg_rssi} / {dev.peak_rssi} dBm"
            if dev.avg_rssi is not None and dev.peak_rssi is not None
            else "-"
        )
        summary.add_row(
            dev.address,
            dev.primary_name,
            rssi_str,
            estimate_distance_meters(dev.avg_rssi, dev.tx_power, cal_1m, path_loss),
            vendors,
            str(len(dev.service_uuids)),
            str(dev.packets_seen),
        )

    console.print(summary)

    if show_dossiers and sorted_devices:
        console.print("\n[bold magenta]=== Detailed Device Dossiers ===[/bold magenta]")
        for dev in sorted_devices:
            print_detailed_dossier(dev, cal_1m, path_loss)

    report_path = save_report(output_file)
    console.print(f"\n[bold green]Saved full report to:[/bold green] {report_path.resolve()}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Detailed Bluetooth LE Information Gatherer")
    parser.add_argument("-d", "--duration", type=float, default=15.0, help="Scan duration in seconds")
    parser.add_argument("--sync-vendors", action="store_true", help="Sync Bluetooth SIG company IDs")
    parser.add_argument("--cal-1m", type=float, default=-65.0, help="Calibrated RSSI at 1 meter")
    parser.add_argument("--path-loss", type=float, default=2.2, help="Path-loss exponent")
    parser.add_argument("--no-dossiers", action="store_true", help="Hide per-device detailed panels")
    parser.add_argument("-o", "--output", type=str, default="ble_full_intel.json", help="Output JSON filename")
    return parser.parse_args()


async def main() -> None:
    args = parse_args()
    load_cached_vendors()
    if args.sync_vendors:
        sync_vendors_from_sig()

    await run_recon(
        duration=args.duration,
        output_file=args.output,
        cal_1m=args.cal_1m,
        path_loss=args.path_loss,
        show_dossiers=not args.no_dossiers,
    )

    if not devices_db:
        console.print("[red]No devices discovered.[/red]")
        return

    choice = console.input(
        "\nEnter a device Address/ID for deep GATT inspection & JSON export (or press Enter to exit): "
    ).strip()
    if choice:
        await inspect_gatt_deep(choice)
        save_report(args.output)
        console.print(f"[bold green]Updated report with GATT dump:[/bold green] {Path(args.output).resolve()}")


if __name__ == "__main__":
    asyncio.run(main())