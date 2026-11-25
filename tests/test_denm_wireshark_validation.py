from src.v2x_decoder import BTP_PORT_DENM, ROOT_DIR, decode_pcap

DENM_SAMPLE_PCAP = ROOT_DIR / "data/raw/wireshark_samples/etsi-its-denm-unsecured.pcapng"


def test_decode_all_denm_frames():
    results = decode_pcap(DENM_SAMPLE_PCAP)
    assert len(results) == 39
    assert all(r.error is None and r.decoded is not None for r in results)
    assert all(r.btp_port == BTP_PORT_DENM and r.msg_type == "DENM" for r in results)


def test_denm_frame_3_matches_wireshark():
    results = decode_pcap(DENM_SAMPLE_PCAP)
    frame_3 = results[2].decoded
    assert frame_3 is not None

    header = frame_3["header"]
    assert header["protocolVersion"] == 2
    assert header["messageID"] == 1
    assert header["stationID"] == 1111101

    mgmt = frame_3["denm"]["management"]
    assert mgmt["actionID"]["originatingStationID"] == 1111101
    assert mgmt["actionID"]["sequenceNumber"] == 3
    assert mgmt["detectionTime"] == 484320103325
    assert mgmt["referenceTime"] == 484320136980
    assert mgmt["eventPosition"]["latitude"] == 435513421
    assert mgmt["eventPosition"]["longitude"] == 102986038
    assert mgmt["eventPosition"]["positionConfidenceEllipse"]["semiMajorConfidence"] == 100
    assert mgmt["eventPosition"]["positionConfidenceEllipse"]["semiMinorConfidence"] == 100
    assert mgmt["eventPosition"]["positionConfidenceEllipse"]["semiMajorOrientation"] == 0
    assert mgmt["eventPosition"]["altitude"]["altitudeValue"] == 0
    assert mgmt["eventPosition"]["altitude"]["altitudeConfidence"] == "alt-000-01"
    assert mgmt["relevanceDistance"] == "lessThan200m"
    assert mgmt["relevanceTrafficDirection"] == "upstreamTraffic"
    assert mgmt["validityDuration"] == 5400
    assert mgmt["transmissionInterval"] == 1000
    assert mgmt["stationType"] == 15

    situation = frame_3["denm"]["situation"]
    assert situation["informationQuality"] == 0
    assert len(situation["eventHistory"]) == 2

    location = frame_3["denm"]["location"]
    assert len(location["traces"]) == 1

    roadworks = frame_3["denm"]["alacarte"]["roadWorks"]
    assert roadworks["closedLanes"]["innerhardShoulderStatus"] == "availableForStopping"
    assert roadworks["closedLanes"]["outerhardShoulderStatus"] == "availableForDriving"
    assert roadworks["closedLanes"]["drivingLaneStatus"] == (b"@", 2)
    assert roadworks["speedLimit"] == 30
    assert roadworks["startingPointSpeedLimit"] == {
        "deltaLatitude": 0,
        "deltaLongitude": 0,
        "deltaAltitude": 0,
    }
    assert roadworks["trafficFlowRule"] == "passToLeft"
    assert roadworks["referenceDenms"] == [
        {"originatingStationID": 1111101, "sequenceNumber": 1},
        {"originatingStationID": 1111101, "sequenceNumber": 2},
    ]
