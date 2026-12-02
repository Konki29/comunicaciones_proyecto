from pathlib import Path

from scapy.all import Ether, Raw, wrpcapng

from src.etsi_validator import validate_mapem, validate_spatem
from src.v2x_decoder import (
    BTP_PORT_MAPEM,
    BTP_PORT_SPATEM,
    ETHERTYPE_GEONETWORKING,
    ROOT_DIR,
    compile_is_spec,
    decode_pcap,
)

SAMPLE_IS_PCAP = ROOT_DIR / "data/raw/wireshark_samples/etsi-its-spatem-mapem-sample.pcapng"


def _build_its_g5_frame(btp_port: int, its_payload: bytes) -> bytes:
    """Wrap an ITS UPER payload in Ethernet II + GeoNetworking (SHB) + BTP-B."""
    eth = bytes.fromhex("ffffffffffff080027500f9b") + ETHERTYPE_GEONETWORKING.to_bytes(2, "big")
    gn_basic = bytes([0x11, 0x00, 0x2B, 0x01])
    gn_payload_len = 4 + len(its_payload)
    gn_common = bytes([0x20, 0x50, 0x80, 0x00]) + gn_payload_len.to_bytes(2, "big") + bytes([0x0A, 0x00])
    gn_shb_ext = bytes(28)
    btp_b = btp_port.to_bytes(2, "big") + b"\x00\x00"
    return eth + gn_basic + gn_common + gn_shb_ext + btp_b + its_payload


def ensure_sample_spatem_mapem_pcap(path: Path = SAMPLE_IS_PCAP) -> Path:
    spec = compile_is_spec()
    spatem = {
        "header": {"protocolVersion": 2, "messageId": 4, "stationId": 20001},
        "spat": {
            "timeStamp": 10000,
            "intersections": [
                {
                    "id": {"id": 1001},
                    "revision": 1,
                    "status": (b"\x00\x00", 16),
                    "moy": 10000,
                    "timeStamp": 500,
                    "states": [
                        {
                            "signalGroup": 1,
                            "state-time-speed": [
                                {
                                    "eventState": "permissive-Movement-Allowed",
                                    "timing": {"minEndTime": 120},
                                }
                            ],
                        }
                    ],
                }
            ],
        },
    }
    mapem = {
        "header": {"protocolVersion": 2, "messageId": 5, "stationId": 20001},
        "map": {
            "timeStamp": 10000,
            "msgIssueRevision": 1,
            "intersections": [
                {
                    "id": {"id": 1001},
                    "revision": 1,
                    "refPoint": {"lat": 507718932, "long": 60890076},
                    "laneSet": [
                        {
                            "laneID": 1,
                            "laneAttributes": {
                                "directionalUse": (b"\x80", 2),
                                "sharedWith": (b"\x00\x00", 10),
                                "laneType": ("vehicle", (b"\x00", 8)),
                            },
                            "nodeList": (
                                "nodes",
                                [
                                    {"delta": ("node-XY1", {"x": 100, "y": 200})},
                                    {"delta": ("node-XY1", {"x": 200, "y": 300})},
                                ],
                            ),
                        }
                    ],
                }
            ],
        },
    }

    frames = [
        Ether(_build_its_g5_frame(BTP_PORT_SPATEM, spec.encode("SPATEM", spatem))),
        Ether(_build_its_g5_frame(BTP_PORT_MAPEM, spec.encode("MAPEM", mapem))),
    ]
    wrpcapng(str(path), frames)
    return path


def test_decode_and_validate_spatem_mapem():
    pcap_path = ensure_sample_spatem_mapem_pcap()
    results = decode_pcap(pcap_path)
    assert len(results) == 2
    assert all(r.error is None and r.decoded is not None for r in results)

    spat_pkt, map_pkt = results
    assert spat_pkt.msg_type == "SPATEM"
    assert spat_pkt.btp_port == BTP_PORT_SPATEM
    spat_res = validate_spatem(spat_pkt.decoded)
    assert spat_res.valid is True
    assert spat_res.errors == []

    assert map_pkt.msg_type == "MAPEM"
    assert map_pkt.btp_port == BTP_PORT_MAPEM
    map_res = validate_mapem(map_pkt.decoded)
    assert map_res.valid is True
    assert map_res.errors == []


def test_detects_invalid_spatem_message_id():
    bad_spat = {
        "header": {"protocolVersion": 2, "messageId": 99, "stationId": 20001},
        "spat": {"intersections": []},
    }
    res = validate_spatem(bad_spat)
    assert res.valid is False
    assert any("messageId" in e for e in res.errors)
    assert any("0 intersections" in w for w in res.warnings)
