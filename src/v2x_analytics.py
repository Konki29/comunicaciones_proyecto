from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

import folium
import matplotlib
import matplotlib.pyplot as plt
import pandas as pd

from src.etsi_validator import (
    extract_cam_fields,
    extract_denm_fields,
    extract_mapem_fields,
    extract_spatem_fields,
    to_physical_units,
    validate_cam,
    validate_denm,
    validate_mapem,
    validate_spatem,
)
from src.v2x_decoder import ROOT_DIR, decode_pcap

matplotlib.use("Agg")

DEFAULT_OUTPUT_DIR = ROOT_DIR / "data/processed"


def analyze_pcap_files(pcap_paths: list[Path]) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    for path in pcap_paths:
        packets = decode_pcap(path)
        for pkt in packets:
            if pkt.error or pkt.decoded is None:
                is_malformed = pkt.status == "malformed"
                rows.append(
                    {
                        "source": path.name,
                        "msg_type": pkt.msg_type or "UNKNOWN",
                        "timestamp_s": pkt.timestamp,
                        "station_id": None,
                        "size_bytes": pkt.payload_bytes,
                        "status": pkt.status,
                        "valid": False if is_malformed else None,
                        "error_count": 1 if is_malformed else 0,
                        "warning_count": 0,
                        "errors": pkt.error or "Decode error",
                        "unavailable_fields": [],
                        "optional_fields": {},
                        "lat_deg": None,
                        "lon_deg": None,
                        "speed_ms": None,
                        "heading_deg": None,
                    }
                )
                continue

            if pkt.msg_type == "CAM":
                fields = extract_cam_fields(pkt.decoded)
                val = validate_cam(pkt.decoded)
            elif pkt.msg_type == "DENM":
                fields = extract_denm_fields(pkt.decoded)
                val = validate_denm(pkt.decoded)
            elif pkt.msg_type == "SPATEM":
                fields = extract_spatem_fields(pkt.decoded)
                val = validate_spatem(pkt.decoded)
            else:
                fields = extract_mapem_fields(pkt.decoded)
                val = validate_mapem(pkt.decoded)

            phys = to_physical_units(fields)
            rows.append(
                {
                    "source": path.name,
                    "msg_type": pkt.msg_type,
                    "timestamp_s": pkt.timestamp,
                    "station_id": fields["stationID"],
                    "size_bytes": pkt.payload_bytes,
                    "valid": val.valid,
                    "error_count": len(val.errors),
                    "warning_count": len(val.warnings),
                    "errors": "; ".join(val.errors),
                    "unavailable_fields": val.unavailable_fields,
                    "optional_fields": val.optional_fields,
                    "lat_deg": phys["lat_deg"],
                    "lon_deg": phys["lon_deg"],
                    "speed_ms": phys["speed_ms"],
                    "heading_deg": phys["heading_deg"],
                }
            )
    return pd.DataFrame(rows)


def analyze_v2aix_json_files(json_paths: list[Path]) -> pd.DataFrame:
    """Load V2AIX JSON scenarios, validate CAM/DENM against ETSI rules, and match raw sizes."""
    rows: list[dict[str, Any]] = []
    for path in json_paths:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)

        raw_sizes_by_ts: dict[int, int] = {}
        for item in data.get("/v2x/raw", []):
            ts_ns = item.get("recording_timestamp_nsec")
            raw_data = item.get("message", {}).get("data")
            if ts_ns is not None and isinstance(raw_data, list):
                raw_sizes_by_ts[int(ts_ns)] = len(raw_data)

        for topic, msg_type, extractor, validator in (
            ("/v2x/cam", "CAM", extract_cam_fields, validate_cam),
            ("/v2x/denm", "DENM", extract_denm_fields, validate_denm),
        ):
            for item in data.get(topic, []):
                ts_ns = int(item.get("recording_timestamp_nsec", 0))
                msg = item.get("message", {})
                fields = extractor(msg)
                val = validator(msg)
                phys = to_physical_units(fields)
                rows.append(
                    {
                        "source": path.parent.parent.name,
                        "msg_type": msg_type,
                        "timestamp_s": ts_ns * 1e-9,
                        "station_id": fields["stationID"],
                        "size_bytes": raw_sizes_by_ts.get(ts_ns),
                        "valid": val.valid,
                        "error_count": len(val.errors),
                        "warning_count": len(val.warnings),
                        "errors": "; ".join(val.errors),
                        "unavailable_fields": val.unavailable_fields,
                        "optional_fields": val.optional_fields,
                        "lat_deg": phys["lat_deg"],
                        "lon_deg": phys["lon_deg"],
                        "speed_ms": phys["speed_ms"],
                        "heading_deg": phys["heading_deg"],
                    }
                )
    return pd.DataFrame(rows)


def compute_emitter_frequencies(df: pd.DataFrame, msg_type: str = "CAM", max_gap_s: float = 5.0) -> pd.DataFrame:
    """Compute per-emitter message frequency (Hz) from consecutive timestamps within continuous bursts."""
    sub = df[(df["msg_type"] == msg_type) & df["station_id"].notna()].sort_values(
        ["station_id", "timestamp_s"]
    )
    if sub.empty:
        return pd.DataFrame(columns=["station_id", "msg_count", "mean_hz", "median_hz", "mean_dt_s"])

    records = []
    for station_id, grp in sub.groupby("station_id"):
        dts = grp["timestamp_s"].diff().dropna()
        dts = dts[(dts > 0.01) & (dts <= max_gap_s)]
        if dts.empty:
            continue
        hz = 1.0 / dts
        records.append(
            {
                "station_id": int(station_id),
                "msg_count": int(len(grp)),
                "mean_hz": float(hz.mean()),
                "median_hz": float(hz.median()),
                "mean_dt_s": float(dts.mean()),
            }
        )
    return pd.DataFrame(records)


def summarize_dataset(df: pd.DataFrame) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "total_messages": int(len(df)),
        "by_type": df["msg_type"].value_counts().to_dict(),
        "valid_messages": int((df["valid"] == True).sum()),
        "invalid_messages": int((df["valid"] == False).sum()),
        "undecodable_messages": int(df["valid"].isna().sum()),
        "unique_stations": int(df["station_id"].dropna().nunique()),
    }

    size_stats: dict[str, Any] = {}
    for mtype, grp in df.groupby("msg_type"):
        sizes = grp["size_bytes"].dropna()
        if not sizes.empty:
            size_stats[str(mtype)] = {
                "count": int(len(sizes)),
                "min": float(sizes.min()),
                "median": float(sizes.median()),
                "mean": round(float(sizes.mean()), 2),
                "max": float(sizes.max()),
            }
    summary["size_bytes"] = size_stats

    optional_rates: dict[str, dict[str, float]] = {}
    unavail_rates: dict[str, dict[str, float]] = {}
    for mtype, grp in df.groupby("msg_type"):
        opt_counts: Counter[str] = Counter()
        unavail_counts: Counter[str] = Counter()
        n = len(grp)
        for d in grp["optional_fields"]:
            if isinstance(d, dict):
                for k, present in d.items():
                    if present:
                        opt_counts[k] += 1
        for lst in grp["unavailable_fields"]:
            if isinstance(lst, list):
                for k in lst:
                    unavail_counts[k] += 1
        optional_rates[str(mtype)] = {k: round(100.0 * v / n, 2) for k, v in sorted(opt_counts.items())}
        unavail_rates[str(mtype)] = {k: round(100.0 * v / n, 2) for k, v in sorted(unavail_counts.items())}

    summary["optional_presence_pct"] = optional_rates
    summary["unavailable_pct"] = unavail_rates
    return summary


def generate_plots(df: pd.DataFrame, freq_df: pd.DataFrame, output_dir: Path) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    saved: list[Path] = []

    if not freq_df.empty:
        fig, ax = plt.subplots(figsize=(8, 4.5))
        ax.hist(freq_df["median_hz"], bins=20, color="#2563eb", alpha=0.8, edgecolor="white")
        ax.axvline(1.0, color="#dc2626", linestyle="--", label="ETSI min (1 Hz)")
        ax.axvline(10.0, color="#16a34a", linestyle="--", label="ETSI max (10 Hz)")
        ax.set_title("CAM Generation Frequency per Emitter (Median Hz)")
        ax.set_xlabel("Frequency (Hz)")
        ax.set_ylabel("Number of Emitters")
        ax.legend()
        ax.grid(alpha=0.25)
        p = output_dir / "cam_frequency_hist.png"
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        saved.append(p)

    sizes_df = df[df["size_bytes"].notna()]
    if not sizes_df.empty:
        fig, ax = plt.subplots(figsize=(8, 4.5))
        for mtype, grp in sizes_df.groupby("msg_type"):
            ax.hist(grp["size_bytes"], bins=20, alpha=0.7, label=f"{mtype} (n={len(grp)})")
        ax.set_title("V2X Message Size Distribution")
        ax.set_xlabel("Message Size (bytes)")
        ax.set_ylabel("Count")
        ax.legend()
        ax.grid(alpha=0.25)
        p = output_dir / "message_sizes.png"
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        saved.append(p)

    summary = summarize_dataset(df)
    cam_opt = summary["optional_presence_pct"].get("CAM", {})
    cam_unavail = summary["unavailable_pct"].get("CAM", {})
    if cam_opt or cam_unavail:
        fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
        if cam_opt:
            axes[0].barh(list(cam_opt.keys()), list(cam_opt.values()), color="#0ea5e9")
            axes[0].set_xlim(0, 100)
            axes[0].set_xlabel("Presence (%)")
            axes[0].set_title("CAM Optional Fields Presence")
        if cam_unavail:
            axes[1].barh(list(cam_unavail.keys()), list(cam_unavail.values()), color="#f59e0b")
            axes[1].set_xlim(0, 100)
            axes[1].set_xlabel("Unavailable (%)")
            axes[1].set_title("CAM Unavailable Sentinel Values")
        for ax in axes:
            ax.grid(axis="x", alpha=0.25)
        p = output_dir / "optional_and_unavailable_fields.png"
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        saved.append(p)

    return saved


def generate_map(df: pd.DataFrame, output_path: Path, max_cam_points: int = 800) -> Path:
    geo = df[df["lat_deg"].notna() & df["lon_deg"].notna()].copy()
    if geo.empty:
        raise ValueError("No valid geographic coordinates available to build map")

    center = [float(geo["lat_deg"].median()), float(geo["lon_deg"].median())]
    # Esri ArcGIS tiles work from local file:// URLs with no API key and no OSM Referer block
    fmap = folium.Map(location=center, zoom_start=13, tiles=None)
    folium.TileLayer(
        tiles="https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}",
        attr="Esri World Street Map",
        name="Mapa callejero (Esri)",
    ).add_to(fmap)
    folium.TileLayer(
        tiles="https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}",
        attr="Esri World Imagery",
        name="Vista satélite (Esri)",
    ).add_to(fmap)

    cam_layer = folium.FeatureGroup(name="CAM (Posiciones de vehículos)")
    denm_layer = folium.FeatureGroup(name="DENM (Eventos / Peligros)")
    mapem_layer = folium.FeatureGroup(name="MAPEM (Intersecciones)")

    cam_geo = geo[geo["msg_type"] == "CAM"]
    if len(cam_geo) > max_cam_points:
        cam_geo = cam_geo.iloc[:: max(1, len(cam_geo) // max_cam_points)]

    palette = ["#2563eb", "#16a34a", "#9333ea", "#0891b2", "#ea580c", "#db2777"]
    station_colors: dict[Any, str] = {}

    for _, row in cam_geo.iterrows():
        sid = row["station_id"]
        if sid not in station_colors:
            station_colors[sid] = palette[len(station_colors) % len(palette)]
        spd_kmh = f"{row['speed_ms'] * 3.6:.1f} km/h" if pd.notna(row["speed_ms"]) else "N/D"
        popup = (
            f"<b>CAM</b><br>StationID: {sid}<br>Origen: {row['source']}<br>"
            f"Velocidad: {spd_kmh}<br>Válido ETSI: {row['valid']}"
        )
        folium.CircleMarker(
            location=[row["lat_deg"], row["lon_deg"]],
            radius=3.5,
            color=station_colors[sid],
            fill=True,
            fill_opacity=0.75,
            popup=popup,
        ).add_to(cam_layer)

    denm_geo = geo[geo["msg_type"] == "DENM"].drop_duplicates(subset=["station_id", "lat_deg", "lon_deg"])
    for _, row in denm_geo.iterrows():
        popup = (
            f"<b>Evento DENM</b><br>StationID: {row['station_id']}<br>"
            f"Origen: {row['source']}<br>Válido ETSI: {row['valid']}"
        )
        folium.Marker(
            location=[row["lat_deg"], row["lon_deg"]],
            popup=popup,
            icon=folium.Icon(color="red", icon="exclamation-sign"),
        ).add_to(denm_layer)

    mapem_geo = geo[geo["msg_type"] == "MAPEM"].drop_duplicates(subset=["station_id", "lat_deg", "lon_deg"])
    for _, row in mapem_geo.iterrows():
        popup = (
            f"<b>Intersección MAPEM</b><br>StationID: {row['station_id']}<br>"
            f"Origen: {row['source']}<br>Válido ETSI: {row['valid']}"
        )
        folium.Marker(
            location=[row["lat_deg"], row["lon_deg"]],
            popup=popup,
            icon=folium.Icon(color="green", icon="road"),
        ).add_to(mapem_layer)

    cam_layer.add_to(fmap)
    denm_layer.add_to(fmap)
    mapem_layer.add_to(fmap)
    folium.LayerControl(collapsed=False).add_to(fmap)

    legend_html = """
    <div style="position: fixed; bottom: 24px; left: 24px; z-index: 9999;
                background: white; padding: 10px 14px; border: 1px solid #cbd5e1;
                border-radius: 6px; font-size: 12px; box-shadow: 0 2px 6px rgba(0,0,0,0.15);">
      <b>Leyenda V2X</b><br>
      <span style="color:#2563eb;">●</span> CAM (color = StationID)<br>
      <span style="color:#dc2626;">▲</span> Evento DENM<br>
      <span style="color:#16a34a;">▲</span> Intersección MAPEM
    </div>
    """
    fmap.get_root().html.add_child(folium.Element(legend_html))

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fmap.save(str(output_path))
    return output_path


def run_pipeline(max_v2aix_files: int = 30, output_dir: Path = DEFAULT_OUTPUT_DIR) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)

    pcap_paths = [
        ROOT_DIR / "data/raw/wireshark_samples/etsi-its-cam-unsecured.pcapng",
        ROOT_DIR / "data/raw/wireshark_samples/etsi-its-denm-unsecured.pcapng",
        ROOT_DIR / "data/raw/wireshark_samples/etsi-its-spatem-mapem-sample.pcapng",
    ]
    pcap_paths = [p for p in pcap_paths if p.exists()]
    pcap_df = analyze_pcap_files(pcap_paths)

    v2aix_dirs = [
        ROOT_DIR / "data/raw/v2aix/Mobile/V2X-only/Aachen/scenarios",
        ROOT_DIR / "data/raw/v2aix/Mobile/V2X-only/Highway/scenarios",
        ROOT_DIR / "data/raw/v2aix/Stationary/V2X-only/Aachen-Theaterstrasse/scenarios",
    ]
    v2aix_candidates: list[Path] = []
    per_dir = max(1, max_v2aix_files // len(v2aix_dirs))
    for d in v2aix_dirs:
        if d.exists():
            v2aix_candidates.extend(sorted(d.glob("*.json"))[:per_dir])
    # Ensure at least one Theaterstrasse scenario with real V2AIX DENMs is included
    denm_example = ROOT_DIR / "data/raw/v2aix/Stationary/V2X-only/Aachen-Theaterstrasse/scenarios/2024-01-30T16-56-56Z.json"
    if denm_example.exists() and denm_example not in v2aix_candidates:
        v2aix_candidates.append(denm_example)
    v2aix_candidates = v2aix_candidates[:max_v2aix_files]
    v2aix_df = analyze_v2aix_json_files(v2aix_candidates) if v2aix_candidates else pd.DataFrame()

    combined = pd.concat([pcap_df, v2aix_df], ignore_index=True)
    freq_df = compute_emitter_frequencies(combined, msg_type="CAM")

    summary = {
        "pcap": summarize_dataset(pcap_df) if not pcap_df.empty else {},
        "v2aix": summarize_dataset(v2aix_df) if not v2aix_df.empty else {},
        "combined": summarize_dataset(combined) if not combined.empty else {},
        "cam_emitter_frequency_summary": {
            "emitters_with_bursts": int(len(freq_df)),
            "median_hz_overall": round(float(freq_df["median_hz"].median()), 3) if not freq_df.empty else None,
            "mean_hz_overall": round(float(freq_df["mean_hz"].mean()), 3) if not freq_df.empty else None,
        },
    }

    (output_dir / "summary_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    freq_df.to_csv(output_dir / "cam_emitter_frequencies.csv", index=False)
    generate_plots(combined, freq_df, output_dir)

    if not combined.empty:
        generate_map(combined, output_dir / "v2x_map.html")

    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run V2X ETSI validation, statistics, plots, and map pipeline.")
    parser.add_argument("--max-v2aix-files", type=int, default=30, help="Max V2AIX scenario JSON files to process")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()

    result = run_pipeline(max_v2aix_files=args.max_v2aix_files, output_dir=args.output_dir)
    print(json.dumps(result, indent=2))
