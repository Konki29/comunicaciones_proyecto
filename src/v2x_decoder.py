from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import asn1tools
from scapy.all import rdpcap

ETHERTYPE_GEONETWORKING = 0x8947
GN_NH_COMMON = 1
GN_NH_SECURED = 2
GN_NH_BTP_A = 1
GN_NH_BTP_B = 2

BTP_PORT_CAM = 2001
BTP_PORT_DENM = 2002
BTP_PORT_MAPEM = 2003
BTP_PORT_SPATEM = 2004

# GeoNetworking extended header sizes (ETSI EN 302 636-4-1, Section 9.7) by HeaderType
GN_EXTENDED_HEADER_SIZES = {
    1: 24,  # Beacon: SO PV (24)
    2: 48,  # GeoUnicast: SN(2) + Res(2) + SO PV(24) + DE PV(20)
    3: 44,  # GeoAnycast: SN(2) + Res(2) + SO PV(24) + GeoArea(16)
    4: 44,  # GeoBroadcast: SN(2) + Res(2) + SO PV(24) + GeoArea(16)
    5: 28,  # TSB: SHB (SO PV 24 + MediaDep 4) / Multi-hop (SN 2 + Res 2 + SO PV 24)
}

ROOT_DIR = Path(__file__).resolve().parent.parent
CDD_ASN = ROOT_DIR / "data/asn1/cdd_ts102894_2/ITS-Container.asn"
CDD_R2_ASN = ROOT_DIR / "data/asn1/cdd_ts102894_2/ETSI-ITS-CDD.asn"
CAM_ASN_FILES = [
    CDD_ASN,
    ROOT_DIR / "data/asn1/cam_en302637_2-master/CAM-PDU-Descriptions.asn",
]
DENM_ASN_FILES = [
    CDD_ASN,
    ROOT_DIR / "data/asn1/denm_en302637_3/DENM-PDU-Descriptions.asn",
]
IS_ASN_FILES = [
    CDD_R2_ASN,
    ROOT_DIR / "data/asn1/is_ts103301/DSRC-region.asn",
    ROOT_DIR / "data/asn1/is_ts103301/DSRC-addgrp-C.asn",
    ROOT_DIR / "data/asn1/is_ts103301/DSRC.asn",
    ROOT_DIR / "data/asn1/is_ts103301/SPATEM-PDU-Descriptions.asn",
    ROOT_DIR / "data/asn1/is_ts103301/MAPEM-PDU-Descriptions.asn",
]

PORT_TO_PDU = {
    BTP_PORT_CAM: "CAM",
    BTP_PORT_DENM: "DENM",
    BTP_PORT_MAPEM: "MAPEM",
    BTP_PORT_SPATEM: "SPATEM",
}


class UnsupportedSecurityError(ValueError):
    """Raised when an IEEE 1609.2 secured envelope uses a layout not supported by the parser."""


class NonItsPduError(ValueError):
    """Raised for valid GeoNetworking control frames or non-ITS EtherTypes without a BTP/ITS payload."""


@dataclass
class DecodedPacket:
    frame_number: int
    timestamp: float
    btp_port: int | None
    msg_type: str | None
    payload_bytes: int
    decoded: dict[str, Any] | None
    error: str | None = None
    status: str = "ok"  # ok | unsupported_security | non_its_pdu | unsupported_port | malformed


def compile_cam_spec(asn_files: list[Path] | None = None):
    files = [str(p) for p in (asn_files or CAM_ASN_FILES)]
    return asn1tools.compile_files(files, "uper")


def compile_denm_spec(asn_files: list[Path] | None = None):
    files = [str(p) for p in (asn_files or DENM_ASN_FILES)]
    return asn1tools.compile_files(files, "uper")


def compile_is_spec(asn_files: list[Path] | None = None):
    files = [str(p) for p in (asn_files or IS_ASN_FILES)]
    return asn1tools.compile_files(files, "uper")


def _extract_1609dot2_unsecured_payload(data: bytes) -> bytes:
    """Extract the inner GeoNetworking payload from an IEEE 1609.2 SignedData/UnsecuredData envelope."""
    if len(data) < 7 or data[0] != 0x03:
        raise UnsupportedSecurityError("Unsupported IEEE 1609.2 version or header")

    if data[1] == 0x81:  # signedData
        # Only the inline tbsData.payload.data.unsecuredData (0x00 0x40 0x03 0x80) layout is parsed
        if data[2:6] != b"\x00\x40\x03\x80":
            raise UnsupportedSecurityError("IEEE 1609.2 SignedData layout not supported (e.g. full certificate)")
        pos = 6
    elif data[1] == 0x80:  # unsecuredData directly
        pos = 2
    else:
        raise UnsupportedSecurityError(f"Unsupported IEEE 1609.2 content type: 0x{data[1]:02x}")

    first = data[pos]
    pos += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        length = int.from_bytes(data[pos : pos + nbytes], "big")
        pos += nbytes

    return data[pos : pos + length]


def extract_its_payload(frame_bytes: bytes) -> tuple[int, bytes]:
    """Extract (btp_destination_port, its_uper_payload) from an Ethernet II ITS-G5 frame."""
    if len(frame_bytes) < 14:
        raise ValueError("Frame too short for Ethernet II header")

    ethertype = int.from_bytes(frame_bytes[12:14], "big")
    if ethertype != ETHERTYPE_GEONETWORKING:
        raise NonItsPduError(f"Non-GeoNetworking EtherType: 0x{ethertype:04x}")

    pos = 14
    if len(frame_bytes) < pos + 4:
        raise ValueError("Frame too short for GeoNetworking Basic Header")

    basic_nh = frame_bytes[pos] & 0x0F
    pos += 4
    if basic_nh == GN_NH_COMMON:
        gn_body = frame_bytes[pos:]
    elif basic_nh == GN_NH_SECURED:
        gn_body = _extract_1609dot2_unsecured_payload(frame_bytes[pos:])
    else:
        raise ValueError(f"Unsupported GeoNetworking Basic NextHeader: {basic_nh}")

    if len(gn_body) < 8:
        raise ValueError("Frame too short for GeoNetworking Common Header")

    common_nh = (gn_body[0] >> 4) & 0x0F
    ht = (gn_body[1] >> 4) & 0x0F
    hst = gn_body[1] & 0x0F
    gn_payload_len = int.from_bytes(gn_body[4:6], "big")
    gpos = 8

    ext_size = GN_EXTENDED_HEADER_SIZES.get(ht)
    if ext_size is None:
        raise ValueError(f"Unsupported GeoNetworking HeaderType: {ht}")
    gpos += ext_size

    if common_nh == 0:
        raise NonItsPduError("GeoNetworking packet without upper-layer BTP/ITS payload (NextHeader=ANY)")
    if common_nh not in (GN_NH_BTP_A, GN_NH_BTP_B):
        raise ValueError(f"Unsupported GeoNetworking Common NextHeader: {common_nh}")
    if len(gn_body) < gpos + 4:
        raise ValueError("Frame too short for BTP header")

    btp_port = int.from_bytes(gn_body[gpos : gpos + 2], "big")
    gpos += 4

    its_len = gn_payload_len - 4
    payload = gn_body[gpos : gpos + its_len] if its_len > 0 else gn_body[gpos:]
    if not payload:
        raise ValueError("Empty ITS payload")
    return btp_port, payload


def decode_pcap(pcap_path: Path | str, specs: dict[str, Any] | None = None) -> list[DecodedPacket]:
    if specs is None:
        is_spec = compile_is_spec()
        specs = {
            "CAM": compile_cam_spec(),
            "DENM": compile_denm_spec(),
            "SPATEM": is_spec,
            "MAPEM": is_spec,
        }

    packets = rdpcap(str(pcap_path))
    results: list[DecodedPacket] = []

    for idx, pkt in enumerate(packets, start=1):
        ts = float(pkt.time)
        try:
            btp_port, payload = extract_its_payload(bytes(pkt))
            pdu_name = PORT_TO_PDU.get(btp_port)
            if pdu_name is None or pdu_name not in specs:
                results.append(
                    DecodedPacket(
                        idx, ts, btp_port, pdu_name, len(payload), None,
                        f"Unsupported BTP port: {btp_port}", status="unsupported_port",
                    )
                )
                continue
            decoded = specs[pdu_name].decode(pdu_name, payload)
            results.append(DecodedPacket(idx, ts, btp_port, pdu_name, len(payload), decoded, status="ok"))
        except UnsupportedSecurityError as exc:
            results.append(DecodedPacket(idx, ts, None, None, 0, None, str(exc), status="unsupported_security"))
        except NonItsPduError as exc:
            results.append(DecodedPacket(idx, ts, None, None, 0, None, str(exc), status="non_its_pdu"))
        except Exception as exc:
            results.append(DecodedPacket(idx, ts, None, None, 0, None, str(exc), status="malformed"))

    return results


def decode_pcap_cam(pcap_path: Path | str, spec=None) -> list[DecodedPacket]:
    specs = {"CAM": spec or compile_cam_spec()}
    return decode_pcap(pcap_path, specs=specs)
