from src.etsi_validator import to_physical_units, validate_cam, validate_denm
from src.v2x_decoder import ROOT_DIR, decode_pcap

CAM_PCAP = ROOT_DIR / "data/raw/wireshark_samples/etsi-its-cam-unsecured.pcapng"
DENM_PCAP = ROOT_DIR / "data/raw/wireshark_samples/etsi-its-denm-unsecured.pcapng"


def test_real_cam_pcap_passes_etsi_validation():
    packets = decode_pcap(CAM_PCAP)
    for pkt in packets:
        assert pkt.decoded is not None
        res = validate_cam(pkt.decoded)
        assert res.valid is True
        assert res.errors == []
        assert res.optional_fields["lowFrequencyContainer"] is True


def test_real_denm_pcap_passes_etsi_validation():
    packets = decode_pcap(DENM_PCAP)
    for pkt in packets:
        assert pkt.decoded is not None
        res = validate_denm(pkt.decoded)
        assert res.valid is True
        assert res.errors == []
        assert res.optional_fields["alacarte"] is True


def test_detects_out_of_range_and_malformed_cam():
    bad_cam = {
        "header": {"protocolVersion": 2, "messageID": 99, "stationID": 100},
        "cam": {
            "generationDeltaTime": 70000,
            "camParameters": {
                "basicContainer": {
                    "stationType": 5,
                    "referencePosition": {
                        "latitude": 950000000,
                        "longitude": 103041900,
                        "altitude": {"altitudeValue": 0},
                    },
                },
                "highFrequencyContainer": (
                    "basicVehicleContainerHighFrequency",
                    {"speed": {"speedValue": 16383}, "heading": {"headingValue": 3601}},
                ),
            },
        },
    }
    res = validate_cam(bad_cam)
    assert res.valid is False
    assert any("messageID" in e for e in res.errors)
    assert any("generationDeltaTime" in e for e in res.errors)
    assert any("latitude" in e for e in res.errors)
    assert "speedValue" in res.unavailable_fields
    assert "headingValue" in res.unavailable_fields


def test_v2aix_snake_case_cam_validation_and_units():
    v2aix_cam = {
        "header": {"protocol_version": 2, "message_id": 2, "station_id": {"value": 3237733620}},
        "cam": {
            "generation_delta_time": {"value": 63072},
            "cam_parameters": {
                "basic_container": {
                    "station_type": {"value": 5},
                    "reference_position": {
                        "latitude": {"value": 507718932},
                        "longitude": {"value": 60890076},
                        "altitude": {"altitude_value": {"value": 800001}},
                    },
                },
                "high_frequency_container": {
                    "basic_vehicle_container_high_frequency": {
                        "heading": {"heading_value": {"value": 900}, "heading_confidence": {"value": 10}},
                        "speed": {"speed_value": {"value": 1000}, "speed_confidence": {"value": 5}},
                        "vehicle_width": {"value": 62},
                        "acceleration_control_is_present": False,
                    }
                },
                "low_frequency_container_is_present": True,
                "special_vehicle_container_is_present": False,
            },
        },
    }
    res = validate_cam(v2aix_cam)
    assert res.valid is True
    assert "altitudeValue" in res.unavailable_fields
    assert "vehicleWidth" in res.unavailable_fields
    assert res.optional_fields["lowFrequencyContainer"] is True

    phys = to_physical_units(
        {"latitude": 507718932, "longitude": 60890076, "speedValue": 1000, "headingValue": 900, "altitudeValue": 800001}
    )
    assert round(phys["lat_deg"], 6) == 50.771893
    assert phys["speed_ms"] == 10.0
    assert phys["heading_deg"] == 90.0
    assert phys["altitude_m"] is None
