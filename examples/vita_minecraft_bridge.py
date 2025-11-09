#!/usr/bin/env python3
"""Example bridge between a PlayStation Vita and a Minecraft mod.

This script mirrors the behaviour of the native XLHA implementation so that a
Python workflow can be prototyped quickly.  It shows how to:

* Discover Vita ad-hoc networks ("SCE_" prefix) described in
  ``Net_Constants::cVitaSSIDFilterName``.
* Negotiate with XLink Kai using the command strings defined in
  ``XLinkKai_Constants``.
* Forward decoded 802.3 frames (``Net_8023_Constants``) to a cooperating
  Minecraft mod over UDP.

The goal is to connect a Vita that exposes itself as another console to a
Minecraft mod that can interpret the forwarded PSP/Vita packets.

Dependencies (install with ``pip``):
    pywifi~=1.1.12        # Wi-Fi scanning/association
    scapy~=2.5.0          # Frame parsing helper (optional, but recommended)

Run as root/administrator so the script can access Wi-Fi hardware.

The code is organised in the following high-level stages:
1. ``VitaNetworkScanner`` locates and optionally associates with the Vita's
   ad-hoc network.
2. ``XLinkKaiClient`` reproduces the UDP handshake from ``XLinkKaiConnection``
   so that XLink Kai treats this bridge as a legitimate XLHA device.
3. ``MinecraftModLink`` demonstrates how Vita frames can be re-encoded as JSON
   payloads and pushed to a Minecraft-side mod listening on UDP.
4. ``bridge_packets`` illustrates the glue code between an 802.3 capture source
   (pcap, raw socket, etc.), XLink Kai, and the Minecraft mod.

The implementation intentionally focuses on transparency and instrumentation.
For a production setup you would want more robust error handling, reconnection
logic, and cryptography if the mod requires authentication.
"""

from __future__ import annotations

import json
import logging
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Iterable, Optional

try:
    import pywifi  # type: ignore
    from pywifi import const as pywifi_const
except ImportError:  # pragma: no cover - pywifi is optional at runtime
    pywifi = None
    pywifi_const = None

# --- Constants derived from the C++ implementation ---------------------------------

VITA_SSID_PREFIX = "SCE_"  # Net_Constants::cVitaSSIDFilterName【F:Includes/NetworkingHeaders.h†L168-L171】
PSP_ETHERTYPE = 0xC888  # Net_Constants::cPSPEtherType【F:Includes/NetworkingHeaders.h†L158-L166】

# XLinkKai command strings (mirroring XLinkKai_Constants in the C++ code).
XLINK_CONNECT = "connect;XLHA_Device;XLHA;"  # cConnectString【F:Includes/XLinkKaiConnection.h†L27-L63】
XLINK_KEEPALIVE = "keepalive;"  # cKeepAliveString【F:Includes/XLinkKaiConnection.h†L37-L61】
XLINK_DISCONNECT = "disconnect;"  # cDisconnectString【F:Includes/XLinkKaiConnection.h†L42-L62】
XLINK_INFO_TITLE = "info;titleid;"  # cInfoSetTitleIdString prefix【F:Includes/XLinkKaiConnection.h†L52-L60】
XLINK_INFO_ESSID = "info;essid;"  # cInfoSetESSIDString prefix【F:Includes/XLinkKaiConnection.h†L55-L62】
XLINK_META_SET_ESSID = "e;d;setessid;"  # cSetESSIDString prefix【F:Includes/XLinkKaiConnection.h†L57-L63】
XLINK_PORT = 34523  # cPort【F:Includes/XLinkKaiConnection.h†L33-L40】

# Ethernet frame offsets (Net_8023_Constants values).
ETH_DST_OFFSET = 0  # Destination address【F:Includes/NetworkingHeaders.h†L174-L183】
ETH_SRC_OFFSET = 6  # Source address【F:Includes/NetworkingHeaders.h†L174-L183】
ETH_TYPE_OFFSET = 12  # EtherType field【F:Includes/NetworkingHeaders.h†L174-L183】
ETH_HEADER_LEN = 14  # Header length【F:Includes/NetworkingHeaders.h†L174-L183】


@dataclass
class VitaFrame:
    """Simplified representation of a decoded 802.3 frame."""

    src_mac: str
    dst_mac: str
    ethertype: int
    payload: bytes

    def to_json(self) -> str:
        """Serialise the frame in a friendly JSON format for Minecraft mods."""

        return json.dumps(
            {
                "source": self.src_mac,
                "destination": self.dst_mac,
                "ethertype": f"0x{self.ethertype:04x}",
                "payload": self.payload.hex(),
            }
        )


def format_mac(raw: bytes) -> str:
    """Convert a raw 6-byte MAC address into a human-readable form."""

    return ":".join(f"{byte:02x}" for byte in raw)


class VitaPacketParser:
    """Decode 802.3 frames emitted by the Vita Wi-Fi hardware."""

    def __call__(self, frame_bytes: bytes) -> Optional[VitaFrame]:
        if len(frame_bytes) < ETH_HEADER_LEN:
            logging.debug("Skipping runt frame: %s", frame_bytes.hex())
            return None

        dst_raw = frame_bytes[ETH_DST_OFFSET : ETH_DST_OFFSET + 6]
        src_raw = frame_bytes[ETH_SRC_OFFSET : ETH_SRC_OFFSET + 6]
        ethertype = struct.unpack("!H", frame_bytes[ETH_TYPE_OFFSET : ETH_TYPE_OFFSET + 2])[0]
        payload = frame_bytes[ETH_HEADER_LEN:]

        return VitaFrame(format_mac(src_raw), format_mac(dst_raw), ethertype, payload)


class VitaNetworkScanner:
    """Discover and optionally connect to Vita ad-hoc networks."""

    def __init__(self, iface_name: Optional[str] = None) -> None:
        self.iface_name = iface_name
        self.profile = None

        if pywifi is None:
            logging.warning("pywifi not available; skipping automatic Wi-Fi association")
        else:
            wifi = pywifi.PyWiFi()
            if iface_name:
                self.iface = next((i for i in wifi.interfaces() if i.name() == iface_name), None)
            else:
                self.iface = wifi.interfaces()[0]
            if self.iface is None:
                raise RuntimeError("No Wi-Fi interface available for Vita scanning")

    def scan(self) -> Optional[str]:
        """Scan for Vita networks and return the strongest candidate."""

        if pywifi is None:
            logging.info("Returning placeholder SSID because pywifi is not installed")
            return f"{VITA_SSID_PREFIX}PLACEHOLDER"

        logging.info("Scanning for Vita SSIDs starting with %s", VITA_SSID_PREFIX)
        self.iface.scan()
        time.sleep(2)
        results = self.iface.scan_results()
        candidates = [profile for profile in results if profile.ssid.startswith(VITA_SSID_PREFIX)]
        if not candidates:
            logging.warning("No Vita SSIDs discovered")
            return None

        candidates.sort(key=lambda profile: profile.signal, reverse=True)
        best = candidates[0]
        logging.info("Selected SSID %s (signal=%s dBm)", best.ssid, best.signal)

        self.profile = pywifi.Profile()
        self.profile.ssid = best.ssid
        self.profile.auth = pywifi_const.AUTH_ALG_OPEN
        self.profile.akm.append(pywifi_const.AKM_TYPE_NONE)
        self.profile.cipher = pywifi_const.CIPHER_TYPE_NONE
        return best.ssid

    def connect(self, timeout: float = 10.0) -> bool:
        """Associate with the previously selected Vita network."""

        if pywifi is None:
            logging.info("Pretending to connect to Vita network (pywifi missing)")
            return True

        if self.profile is None:
            raise RuntimeError("Call scan() before connect().")

        logging.info("Associating with Vita SSID %s", self.profile.ssid)
        self.iface.remove_all_network_profiles()
        net_profile = self.iface.add_network_profile(self.profile)
        self.iface.connect(net_profile)

        start = time.monotonic()
        while time.monotonic() - start < timeout:
            if self.iface.status() == pywifi_const.IFACE_CONNECTED:
                logging.info("Connected to Vita network")
                return True
            time.sleep(0.5)

        logging.error("Timed out while connecting to Vita network")
        return False


class XLinkKaiClient:
    """Minimal Python port of ``XLinkKaiConnection`` for Vita bridges."""

    def __init__(self, host: str = "127.0.0.1", port: int = XLINK_PORT) -> None:
        self.endpoint = (host, port)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.settimeout(5.0)
        self.keepalive_interval = 30.0
        self.keepalive_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    def open(self) -> None:
        logging.info("Sending XLink Kai connect request to %s:%s", *self.endpoint)
        self.socket.sendto(XLINK_CONNECT.encode(), self.endpoint)

    def send_title_id(self, title_id: str) -> None:
        payload = f"{XLINK_INFO_TITLE}{title_id};".encode()
        logging.debug("Sending title ID payload: %s", payload)
        self.socket.sendto(payload, self.endpoint)

    def send_essid(self, essid: str, hosting: bool = False) -> None:
        info_payload = f"{XLINK_INFO_ESSID}{essid};".encode()
        self.socket.sendto(info_payload, self.endpoint)
        logging.debug("Sent ESSID info string: %s", info_payload)

        if hosting:
            meta_payload = f"{XLINK_META_SET_ESSID}{essid};".encode()
            self.socket.sendto(meta_payload, self.endpoint)
            logging.debug("Sent ESSID meta command: %s", meta_payload)

    def send_frame(self, frame: VitaFrame) -> None:
        """Send the frame to XLink Kai using the ``e;e;`` data command."""

        payload = b"e;e;" + frame.payload
        self.socket.sendto(payload, self.endpoint)
        logging.debug("Forwarded %d byte frame to XLink Kai", len(payload))

    def start_keepalive(self) -> None:
        if self.keepalive_thread and self.keepalive_thread.is_alive():
            return

        def _loop() -> None:
            while not self._stop_event.wait(self.keepalive_interval):
                logging.debug("Sending XLink Kai keepalive")
                self.socket.sendto(XLINK_KEEPALIVE.encode(), self.endpoint)

        self.keepalive_thread = threading.Thread(target=_loop, name="xlink-keepalive", daemon=True)
        self.keepalive_thread.start()

    def close(self) -> None:
        logging.info("Closing XLink Kai session")
        self._stop_event.set()
        if self.keepalive_thread:
            self.keepalive_thread.join(timeout=1.0)
        try:
            self.socket.sendto(XLINK_DISCONNECT.encode(), self.endpoint)
        finally:
            self.socket.close()


class MinecraftModLink:
    """Example UDP bridge to a cooperating Minecraft mod."""

    def __init__(self, host: str = "127.0.0.1", port: int = 19138) -> None:
        self.endpoint = (host, port)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def send_frame(self, frame: VitaFrame) -> None:
        message = frame.to_json().encode()
        self.socket.sendto(message, self.endpoint)
        logging.debug("Pushed Vita frame to Minecraft mod (%d bytes)", len(message))

    def close(self) -> None:
        self.socket.close()


# --- Example bridge logic ----------------------------------------------------------

def bridge_packets(
    packet_source: Iterable[bytes],
    xlink: XLinkKaiClient,
    mod_link: MinecraftModLink,
    packet_parser: Callable[[bytes], Optional[VitaFrame]] = VitaPacketParser(),
) -> None:
    """Forward Vita frames from ``packet_source`` to XLink Kai and the Minecraft mod."""

    for raw_frame in packet_source:
        frame = packet_parser(raw_frame)
        if frame is None:
            continue

        logging.info(
            "Frame %s -> %s ethertype=0x%04x size=%d",
            frame.src_mac,
            frame.dst_mac,
            frame.ethertype,
            len(frame.payload),
        )

        # Only forward Vita/PSP frames by default.
        if frame.ethertype == PSP_ETHERTYPE:
            xlink.send_frame(frame)
            mod_link.send_frame(frame)
        else:
            logging.debug("Ignoring non-PSP frame with EtherType 0x%04x", frame.ethertype)


# --- Demonstration entry point -----------------------------------------------------

def demo_packet_stream() -> Iterable[bytes]:
    """Generate dummy frames so the example can run without hardware."""

    sample_payload = b"minecraft:hello-from-vita"
    dst = bytes.fromhex("ffffffffffff")
    src = bytes.fromhex("001122334455")
    ethertype = PSP_ETHERTYPE.to_bytes(2, "big")
    frame = dst + src + ethertype + sample_payload
    while True:
        yield frame
        time.sleep(1.0)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s: %(message)s")

    scanner = VitaNetworkScanner()
    essid = scanner.scan()
    if essid:
        scanner.connect()

    xlink = XLinkKaiClient()
    mod_link = MinecraftModLink()

    try:
        xlink.open()
        xlink.start_keepalive()
        xlink.send_title_id("PCSA00017")  # Example Minecraft title ID for Vita
        if essid:
            xlink.send_essid(essid, hosting=True)

        logging.info("Starting Vita -> Minecraft bridge")
        packet_stream = demo_packet_stream()
        for _ in range(5):  # Limit the demo run
            bridge_packets([next(packet_stream)], xlink, mod_link)
    finally:
        xlink.close()
        mod_link.close()


if __name__ == "__main__":
    main()
