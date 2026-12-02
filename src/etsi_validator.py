from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# ETSI TS 102 894-2 (CDD) valid ranges and unavailable sentinel values
FIELD_SPECS: dict[str, tuple[int, int, int | None]] = {
    "protocolVersion": (0, 255, None),
    "stationID": (0, 4294967295, None),
    "generationDeltaTime": (0, 65535, None),
    "stationType": (0, 255, 0),
    "latitude": (-900000000, 900000000, 900000001),
    "longitude": (-1800000000, 1800000000, 1800000001),
    "altitudeValue": (-100000, 800000, 800001),
    "headingValue": (0, 3600, 3601),
    "headingConfidence": (1, 126, 127),
    "speedValue": (0, 16382, 16383),
    "speedConfidence": (1, 126, 127),
    "vehicleWidth": (1, 61, 62),
    "vehicleLengthValue": (1, 1022, 1023),
    "longitudinalAccelerationValue": (-160, 160, 161),
    "yawRateValue": (-32766, 32766, 32767),
    "validityDuration": (0, 86400, None),
    "transmissionInterval": (1, 10000, None),
    "detectionTime": (0, 4398046511103, None),
    "referenceTime": (0, 4398046511103, None),
    "minuteOfTheYear": (0, 527040, 527040),
    "dSecond": (0, 65535, 65535),
}

STANDARD_STATION_TYPES = set(range(0, 16)) | {255}


@dataclass
class ValidationResult:
    msg_type: str
    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    unavailable_fields: list[str] = field(default_factory=list)
    optional_fields: dict[str, bool] = field(default_factory=dict)


def _unwrap(val: Any) -> Any:
    if isinstance(val, dict) and "value" in val and len(val) == 1:
        return val["value"]
    return val


def _get(obj: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in obj:
            return _unwrap(obj[key])
    return None


def _check_field(
    name: str,
    value: Any,
    errors: list[str],
    unavailable: list[str],
    required: bool = True,
) -> None:
    if value is None:
        if required:
            errors.append(f"Missing required field: {name}")
        return
    if not isinstance(value, int) or isinstance(value, bool):
        errors.append(f"Invalid type for {name}: {type(value).__name__}")
        return

    lo, hi, unavail = FIELD_SPECS[name]
    if unavail is not None and value == unavail:
        unavailable.append(name)
        return
    if value < lo or value > hi:
        errors.append(f"{name}={value} out of ETSI range [{lo}, {hi}]")


def extract_cam_fields(msg: dict[str, Any]) -> dict[str, Any]:
    """Normalize a CAM from either asn1tools (camelCase) or V2AIX JSON (snake_case)."""
    header = msg.get("header", {})
    cam = msg.get("cam", {})
    params = cam.get("camParameters") or cam.get("cam_parameters") or {}
    basic = params.get("basicContainer") or params.get("basic_container") or {}
    ref_pos = basic.get("referencePosition") or basic.get("reference_position") or {}
    alt = ref_pos.get("altitude") or {}

    hf_raw = params.get("highFrequencyContainer") or params.get("high_frequency_container")
    hf: dict[str, Any] = {}
    if isinstance(hf_raw, tuple) and len(hf_raw) == 2 and isinstance(hf_raw[1], dict):
        hf = hf_raw[1]
    elif isinstance(hf_raw, dict):
        hf = hf_raw.get("basic_vehicle_container_high_frequency") or hf_raw

    heading = hf.get("heading") or {}
    speed = hf.get("speed") or {}
    vlen = hf.get("vehicleLength") or hf.get("vehicle_length") or {}
    lacc = hf.get("longitudinalAcceleration") or hf.get("longitudinal_acceleration") or {}
    yaw = hf.get("yawRate") or hf.get("yaw_rate") or {}

    if "low_frequency_container_is_present" in params:
        optional = {
            "lowFrequencyContainer": bool(params.get("low_frequency_container_is_present")),
            "specialVehicleContainer": bool(params.get("special_vehicle_container_is_present")),
            "accelerationControl": bool(hf.get("acceleration_control_is_present")),
            "lanePosition": bool(hf.get("lane_position_is_present")),
            "steeringWheelAngle": bool(hf.get("steering_wheel_angle_is_present")),
            "lateralAcceleration": bool(hf.get("lateral_acceleration_is_present")),
            "verticalAcceleration": bool(hf.get("vertical_acceleration_is_present")),
            "performanceClass": bool(hf.get("performance_class_is_present")),
            "cenDsrcTollingZone": bool(hf.get("cen_dsrc_tolling_zone_is_present")),
        }
    else:
        optional = {
            "lowFrequencyContainer": "lowFrequencyContainer" in params,
            "specialVehicleContainer": "specialVehicleContainer" in params,
            "accelerationControl": "accelerationControl" in hf,
            "lanePosition": "lanePosition" in hf,
            "steeringWheelAngle": "steeringWheelAngle" in hf,
            "lateralAcceleration": "lateralAcceleration" in hf,
            "verticalAcceleration": "verticalAcceleration" in hf,
            "performanceClass": "performanceClass" in hf,
            "cenDsrcTollingZone": "cenDsrcTollingZone" in hf,
        }

    return {
        "protocolVersion": _get(header, "protocolVersion", "protocol_version"),
        "messageID": _get(header, "messageID", "message_id"),
        "stationID": _get(header, "stationID", "station_id"),
        "generationDeltaTime": _get(cam, "generationDeltaTime", "generation_delta_time"),
        "stationType": _get(basic, "stationType", "station_type"),
        "latitude": _get(ref_pos, "latitude"),
        "longitude": _get(ref_pos, "longitude"),
        "altitudeValue": _get(alt, "altitudeValue", "altitude_value"),
        "headingValue": _get(heading, "headingValue", "heading_value"),
        "headingConfidence": _get(heading, "headingConfidence", "heading_confidence"),
        "speedValue": _get(speed, "speedValue", "speed_value"),
        "speedConfidence": _get(speed, "speedConfidence", "speed_confidence"),
        "vehicleWidth": _get(hf, "vehicleWidth", "vehicle_width"),
        "vehicleLengthValue": _get(vlen, "vehicleLengthValue", "vehicle_length_value"),
        "longitudinalAccelerationValue": _get(
            lacc, "longitudinalAccelerationValue", "longitudinal_acceleration_value"
        ),
        "yawRateValue": _get(yaw, "yawRateValue", "yaw_rate_value"),
        "optional": optional,
    }


def extract_denm_fields(msg: dict[str, Any]) -> dict[str, Any]:
    """Normalize a DENM from either asn1tools (camelCase) or V2AIX JSON (snake_case)."""
    header = msg.get("header", {})
    denm = msg.get("denm", {})
    mgmt = denm.get("management") or {}
    pos = mgmt.get("eventPosition") or mgmt.get("event_position") or {}
    alt = pos.get("altitude") or {}

    if "situation_is_present" in denm:
        optional = {
            "situation": bool(denm.get("situation_is_present")),
            "location": bool(denm.get("location_is_present")),
            "alacarte": bool(denm.get("alacarte_is_present")),
            "termination": bool(mgmt.get("termination_is_present")),
            "transmissionInterval": bool(mgmt.get("transmission_interval_is_present")),
        }
    else:
        optional = {
            "situation": "situation" in denm,
            "location": "location" in denm,
            "alacarte": "alacarte" in denm,
            "termination": "termination" in mgmt,
            "transmissionInterval": "transmissionInterval" in mgmt,
        }

    return {
        "protocolVersion": _get(header, "protocolVersion", "protocol_version"),
        "messageID": _get(header, "messageID", "message_id"),
        "stationID": _get(header, "stationID", "station_id"),
        "detectionTime": _get(mgmt, "detectionTime", "detection_time"),
        "referenceTime": _get(mgmt, "referenceTime", "reference_time"),
        "latitude": _get(pos, "latitude"),
        "longitude": _get(pos, "longitude"),
        "altitudeValue": _get(alt, "altitudeValue", "altitude_value"),
        "validityDuration": _get(mgmt, "validityDuration", "validity_duration"),
        "transmissionInterval": (
            _get(mgmt, "transmissionInterval", "transmission_interval")
            if optional["transmissionInterval"]
            else None
        ),
        "stationType": _get(mgmt, "stationType", "station_type"),
        "optional": optional,
    }


def validate_cam(msg: dict[str, Any]) -> ValidationResult:
    fields = extract_cam_fields(msg)
    errors: list[str] = []
    warnings: list[str] = []
    unavailable: list[str] = []

    _check_field("protocolVersion", fields["protocolVersion"], errors, unavailable)
    if fields["protocolVersion"] not in (1, 2):
        warnings.append(f"Unexpected CAM protocolVersion={fields['protocolVersion']}")
    if fields["messageID"] != 2:
        errors.append(f"Invalid CAM messageID={fields['messageID']} (expected 2)")

    for key in (
        "stationID",
        "generationDeltaTime",
        "stationType",
        "latitude",
        "longitude",
        "altitudeValue",
    ):
        _check_field(key, fields[key], errors, unavailable)

    if isinstance(fields["stationType"], int) and fields["stationType"] not in STANDARD_STATION_TYPES:
        warnings.append(f"Reserved/non-standard stationType={fields['stationType']}")

    for key in (
        "headingValue",
        "headingConfidence",
        "speedValue",
        "speedConfidence",
        "vehicleWidth",
        "vehicleLengthValue",
        "longitudinalAccelerationValue",
        "yawRateValue",
    ):
        _check_field(key, fields[key], errors, unavailable, required=False)

    return ValidationResult(
        msg_type="CAM",
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        unavailable_fields=unavailable,
        optional_fields=fields["optional"],
    )


def validate_denm(msg: dict[str, Any]) -> ValidationResult:
    fields = extract_denm_fields(msg)
    errors: list[str] = []
    warnings: list[str] = []
    unavailable: list[str] = []

    _check_field("protocolVersion", fields["protocolVersion"], errors, unavailable)
    if fields["protocolVersion"] not in (1, 2):
        warnings.append(f"Unexpected DENM protocolVersion={fields['protocolVersion']}")
    if fields["messageID"] != 1:
        errors.append(f"Invalid DENM messageID={fields['messageID']} (expected 1)")

    for key in (
        "stationID",
        "detectionTime",
        "referenceTime",
        "latitude",
        "longitude",
        "altitudeValue",
        "stationType",
    ):
        _check_field(key, fields[key], errors, unavailable)

    _check_field("validityDuration", fields["validityDuration"], errors, unavailable, required=False)
    _check_field("transmissionInterval", fields["transmissionInterval"], errors, unavailable, required=False)

    det, ref = fields["detectionTime"], fields["referenceTime"]
    if isinstance(det, int) and isinstance(ref, int) and ref < det:
        warnings.append(f"referenceTime ({ref}) < detectionTime ({det})")

    return ValidationResult(
        msg_type="DENM",
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        unavailable_fields=unavailable,
        optional_fields=fields["optional"],
    )


def extract_spatem_fields(msg: dict[str, Any]) -> dict[str, Any]:
    header = msg.get("header", {})
    spat = msg.get("spat", {})
    intersections = spat.get("intersections") or []
    first_ix = intersections[0] if intersections else {}

    return {
        "protocolVersion": _get(header, "protocolVersion", "protocol_version"),
        "messageID": _get(header, "messageId", "messageID", "message_id"),
        "stationID": _get(header, "stationId", "stationID", "station_id"),
        "minuteOfTheYear": _get(spat, "timeStamp"),
        "dSecond": _get(first_ix, "timeStamp"),
        "intersectionCount": len(intersections),
        "optional": {
            "timeStamp": "timeStamp" in spat,
            "name": "name" in spat,
            "regional": "regional" in spat,
        },
    }


def extract_mapem_fields(msg: dict[str, Any]) -> dict[str, Any]:
    header = msg.get("header", {})
    map_data = msg.get("map", {})
    intersections = map_data.get("intersections") or []
    first_ix = intersections[0] if intersections else {}
    ref_pt = first_ix.get("refPoint") or {}

    return {
        "protocolVersion": _get(header, "protocolVersion", "protocol_version"),
        "messageID": _get(header, "messageId", "messageID", "message_id"),
        "stationID": _get(header, "stationId", "stationID", "station_id"),
        "minuteOfTheYear": _get(map_data, "timeStamp"),
        "latitude": _get(ref_pt, "lat", "latitude"),
        "longitude": _get(ref_pt, "long", "longitude"),
        "intersectionCount": len(intersections),
        "optional": {
            "timeStamp": "timeStamp" in map_data,
            "layerType": "layerType" in map_data,
            "intersections": "intersections" in map_data,
            "roadSegments": "roadSegments" in map_data,
        },
    }


def validate_spatem(msg: dict[str, Any]) -> ValidationResult:
    fields = extract_spatem_fields(msg)
    errors: list[str] = []
    warnings: list[str] = []
    unavailable: list[str] = []

    _check_field("protocolVersion", fields["protocolVersion"], errors, unavailable)
    if fields["messageID"] != 4:
        errors.append(f"Invalid SPATEM messageId={fields['messageID']} (expected 4)")
    _check_field("stationID", fields["stationID"], errors, unavailable)
    _check_field("minuteOfTheYear", fields["minuteOfTheYear"], errors, unavailable, required=False)
    _check_field("dSecond", fields["dSecond"], errors, unavailable, required=False)

    if fields["intersectionCount"] == 0:
        warnings.append("SPATEM contains 0 intersections")

    return ValidationResult(
        msg_type="SPATEM",
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        unavailable_fields=unavailable,
        optional_fields=fields["optional"],
    )


def validate_mapem(msg: dict[str, Any]) -> ValidationResult:
    fields = extract_mapem_fields(msg)
    errors: list[str] = []
    warnings: list[str] = []
    unavailable: list[str] = []

    _check_field("protocolVersion", fields["protocolVersion"], errors, unavailable)
    if fields["messageID"] != 5:
        errors.append(f"Invalid MAPEM messageId={fields['messageID']} (expected 5)")
    _check_field("stationID", fields["stationID"], errors, unavailable)
    _check_field("minuteOfTheYear", fields["minuteOfTheYear"], errors, unavailable, required=False)
    _check_field("latitude", fields["latitude"], errors, unavailable, required=False)
    _check_field("longitude", fields["longitude"], errors, unavailable, required=False)

    if fields["intersectionCount"] == 0:
        warnings.append("MAPEM contains 0 intersections")

    return ValidationResult(
        msg_type="MAPEM",
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        unavailable_fields=unavailable,
        optional_fields=fields["optional"],
    )


def to_physical_units(fields: dict[str, Any]) -> dict[str, float | None]:
    """Convert raw ETSI integer fields to SI/geographic units (None if unavailable)."""
    lat = fields.get("latitude")
    lon = fields.get("longitude")
    spd = fields.get("speedValue")
    hdg = fields.get("headingValue")
    alt = fields.get("altitudeValue")
    wid = fields.get("vehicleWidth")

    return {
        "lat_deg": lat * 1e-7 if isinstance(lat, int) and lat != 900000001 else None,
        "lon_deg": lon * 1e-7 if isinstance(lon, int) and lon != 1800000001 else None,
        "speed_ms": spd * 0.01 if isinstance(spd, int) and spd != 16383 else None,
        "heading_deg": hdg * 0.1 if isinstance(hdg, int) and hdg != 3601 else None,
        "altitude_m": alt * 0.01 if isinstance(alt, int) and alt != 800001 else None,
        "width_m": wid * 0.1 if isinstance(wid, int) and wid != 62 else None,
    }
