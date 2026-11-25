from pathlib import Path

from src.v2x_decoder import BTP_PORT_CAM, ROOT_DIR, decode_pcap_cam

CAM_SAMPLE_PCAP = ROOT_DIR / "data/raw/wireshark_samples/etsi-its-cam-unsecured.pcapng"


def test_decode_all_cam_frames():
    results = decode_pcap_cam(CAM_SAMPLE_PCAP)
    assert len(results) == 10
    assert all(r.error is None and r.decoded is not None for r in results)
    assert all(r.btp_port == BTP_PORT_CAM for r in results)


def test_frame_10_matches_wireshark():
    results = decode_pcap_cam(CAM_SAMPLE_PCAP)
    frame_10 = results[9].decoded
    assert frame_10 is not None

    header = frame_10["header"]
    assert header["protocolVersion"] == 2
    assert header["messageID"] == 2
    assert header["stationID"] == 10143

    cam = frame_10["cam"]
    assert cam["generationDeltaTime"] == 4216

    basic = cam["camParameters"]["basicContainer"]
    assert basic["stationType"] == 5
    assert basic["referencePosition"]["latitude"] == 435546630
    assert basic["referencePosition"]["longitude"] == 103041900

    hf_type, hf = cam["camParameters"]["highFrequencyContainer"]
    assert hf_type == "basicVehicleContainerHighFrequency"
    assert hf["heading"]["headingValue"] == 0
    assert hf["heading"]["headingConfidence"] == 10
    assert hf["speed"]["speedValue"] == 45
    assert hf["speed"]["speedConfidence"] == 5
    assert hf["driveDirection"] == "forward"
    assert hf["vehicleWidth"] == 21
    assert hf["curvatureCalculationMode"] == "yawRateUsed"

    lf_type, lf = cam["camParameters"]["lowFrequencyContainer"]
    assert lf_type == "basicVehicleContainerLowFrequency"
    assert lf["vehicleRole"] == "default"
    assert lf["exteriorLights"] == (b"\x08", 8)
    assert lf["pathHistory"] == []


def test_frame_4_matches_wireshark():
    results = decode_pcap_cam(CAM_SAMPLE_PCAP)
    frame_4 = results[3].decoded
    assert frame_4 is not None
    assert frame_4["header"]["stationID"] == 10143
    assert frame_4["cam"]["generationDeltaTime"] == 63729
