from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

import folium
import matplotlib
import matplotlib.pyplot as plt
import numpy as np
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

DENM_CAUSE_NAMES = {
    1: "Tráfico lento / retención",
    2: "Accidente",
    3: "Obras en la vía (roadWorks)",
    6: "Condiciones meteorológicas",
    9: "Peligro de visibilidad",
    10: "Precipitación",
    11: "Adherencia reducida",
    12: "Subida de nivel de agua",
    14: "Fuerte viento",
    91: "Vehículo averiado",
    94: "Vehículo estacionado",
    97: "Colisión / emergencia",
    99: "Vehículo peligroso",
}


def _extract_denm_cause(msg: dict[str, Any]) -> tuple[int | None, str | None]:
    sit = (msg.get("denm") or {}).get("situation") or {}
    ev = sit.get("eventType") or sit.get("event_type") or {}
    cc = ev.get("causeCode") if "causeCode" in ev else ev.get("cause_code")
    if isinstance(cc, dict) and "value" in cc:
        cc = cc["value"]
    if isinstance(cc, int):
        return cc, DENM_CAUSE_NAMES.get(cc, f"Causa ETSI ({cc})")
    return None, None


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
                        "environment": "Muestra pcap",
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
                        "cause_code": None,
                        "cause_label": None,
                    }
                )
                continue

            cause_code, cause_label = None, None
            if pkt.msg_type == "CAM":
                fields = extract_cam_fields(pkt.decoded)
                val = validate_cam(pkt.decoded)
            elif pkt.msg_type == "DENM":
                fields = extract_denm_fields(pkt.decoded)
                val = validate_denm(pkt.decoded)
                cause_code, cause_label = _extract_denm_cause(pkt.decoded)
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
                    "environment": "Muestra pcap",
                    "msg_type": pkt.msg_type,
                    "timestamp_s": pkt.timestamp,
                    "station_id": fields["stationID"],
                    "size_bytes": pkt.payload_bytes,
                    "status": pkt.status,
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
                    "cause_code": cause_code,
                    "cause_label": cause_label,
                }
            )
    return pd.DataFrame(rows)


def _select_v2aix_files(max_v2aix_files: int) -> list[tuple[Path, str]]:
    """Select balanced scenarios across City, Highway, Rural, and Stationary RSUs (with DENMs)."""
    sources = [
        (ROOT_DIR / "data/raw/v2aix/Mobile/V2X-only/Aachen/scenarios", "Urbano (Aachen)"),
        (ROOT_DIR / "data/raw/v2aix/Mobile/V2X-only/Highway/scenarios", "Autopista"),
        (ROOT_DIR / "data/raw/v2aix/Mobile/V2X-only/Rural/scenarios", "Rural"),
        (ROOT_DIR / "data/raw/v2aix/Stationary/V2X-only/Aachen-Theaterstrasse/scenarios", "RSU Fija"),
        (ROOT_DIR / "data/raw/v2aix/Stationary/V2X-only/Aachen-Ponttor/scenarios", "RSU Fija"),
        (ROOT_DIR / "data/raw/v2aix/Stationary/V2X-only/Aachen-Heinrichsallee/scenarios", "RSU Fija"),
        (ROOT_DIR / "data/raw/v2aix/Stationary/V2X-only/Aachen-Monheimsallee/scenarios", "RSU Fija"),
    ]
    per_dir = max(1, max_v2aix_files // len(sources))
    selected: list[tuple[Path, str]] = []
    seen: set[Path] = set()

    for directory, env_label in sources:
        if not directory.exists():
            continue
        files = sorted(directory.glob("*.json"))
        # Sample evenly across the folder instead of only taking the first files
        step = max(1, len(files) // per_dir)
        for p in files[::step][:per_dir]:
            if p not in seen:
                selected.append((p, env_label))
                seen.add(p)

    # Also include stationary files that actually contain /v2x/denm so real DENMs are represented
    for directory, env_label in sources[3:]:
        if not directory.exists():
            continue
        for p in sorted(directory.glob("*.json")):
            if len(selected) >= max_v2aix_files + 15:
                break
            if p in seen:
                continue
            if b'"/v2x/denm"' in p.read_bytes():
                selected.append((p, env_label))
                seen.add(p)
                if len(selected) >= max_v2aix_files + 15:
                    break

    return selected


def analyze_v2aix_json_files(json_entries: list[tuple[Path, str]]) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    for path, env_label in json_entries:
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
                cause_code, cause_label = _extract_denm_cause(msg) if msg_type == "DENM" else (None, None)
                rows.append(
                    {
                        "source": path.parent.parent.name,
                        "environment": env_label,
                        "msg_type": msg_type,
                        "timestamp_s": ts_ns * 1e-9,
                        "station_id": fields["stationID"],
                        "size_bytes": raw_sizes_by_ts.get(ts_ns),
                        "status": "ok",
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
                        "cause_code": cause_code,
                        "cause_label": cause_label,
                    }
                )
    return pd.DataFrame(rows)


def compute_cam_intervals(df: pd.DataFrame, max_gap_s: float = 2.0) -> pd.DataFrame:
    """Compute instantaneous inter-CAM delta_t and frequency (Hz) paired with speed."""
    sub = df[(df["msg_type"] == "CAM") & df["station_id"].notna()].sort_values(
        ["station_id", "timestamp_s"]
    ).copy()
    if sub.empty:
        return pd.DataFrame()

    sub["dt_s"] = sub.groupby("station_id")["timestamp_s"].diff()
    valid_dt = sub[(sub["dt_s"] >= 0.05) & (sub["dt_s"] <= max_gap_s)].copy()
    valid_dt["freq_hz"] = 1.0 / valid_dt["dt_s"]
    valid_dt["speed_kmh"] = valid_dt["speed_ms"] * 3.6
    valid_dt["in_etsi_range"] = (valid_dt["freq_hz"] >= 1.0) & (valid_dt["freq_hz"] <= 10.0)
    return valid_dt


def compute_emitter_frequencies(df: pd.DataFrame, msg_type: str = "CAM", max_gap_s: float = 5.0) -> pd.DataFrame:
    sub = df[(df["msg_type"] == msg_type) & df["station_id"].notna()].sort_values(
        ["station_id", "timestamp_s"]
    )
    if sub.empty:
        return pd.DataFrame(columns=["station_id", "environment", "msg_count", "mean_hz", "median_hz", "mean_dt_s"])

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
                "environment": str(grp["environment"].mode().iloc[0]),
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
        "by_environment": df["environment"].value_counts().to_dict(),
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

    denm_causes = df[(df["msg_type"] == "DENM") & df["cause_label"].notna()]["cause_label"].value_counts().to_dict()
    if denm_causes:
        summary["denm_causes"] = denm_causes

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


def build_environment_table(df: pd.DataFrame, cam_intervals: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for env, grp in df.groupby("environment"):
        cam_grp = grp[grp["msg_type"] == "CAM"]
        spd_kmh = cam_grp["speed_ms"].dropna() * 3.6
        iv_env = cam_intervals[cam_intervals["environment"] == env] if not cam_intervals.empty else pd.DataFrame()
        rows.append(
            {
                "entorno": env,
                "mensajes_totales": int(len(grp)),
                "cam": int((grp["msg_type"] == "CAM").sum()),
                "denm": int((grp["msg_type"] == "DENM").sum()),
                "emisores_unicos": int(grp["station_id"].dropna().nunique()),
                "velocidad_mediana_kmh": round(float(spd_kmh.median()), 1) if not spd_kmh.empty else None,
                "velocidad_max_kmh": round(float(spd_kmh.max()), 1) if not spd_kmh.empty else None,
                "frecuencia_mediana_hz": round(float(iv_env["freq_hz"].median()), 2) if not iv_env.empty else None,
                "cumple_1_10hz_pct": round(100.0 * float(iv_env["in_etsi_range"].mean()), 1) if not iv_env.empty else None,
            }
        )
    return pd.DataFrame(rows)


def generate_plots(df: pd.DataFrame, cam_intervals: pd.DataFrame, output_dir: Path) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    saved: list[Path] = []

    # 1. Frequency vs Speed (proves ETSI EN 302 637-2 dynamic generation rule)
    iv_spd = cam_intervals[cam_intervals["speed_kmh"].notna()].copy()
    if not iv_spd.empty:
        fig, ax = plt.subplots(figsize=(9, 5))
        env_colors = {
            "Urbano (Aachen)": "#2563eb",
            "Autopista": "#dc2626",
            "Rural": "#16a34a",
            "RSU Fija": "#9333ea",
            "Muestra pcap": "#475569",
        }
        for env, grp in iv_spd.groupby("environment"):
            ax.scatter(
                grp["speed_kmh"],
                grp["freq_hz"],
                s=12,
                alpha=0.35,
                color=env_colors.get(env, "#64748b"),
                label=f"{env} (n={len(grp)})",
            )

        # Binned median curve
        bins = np.arange(0, max(130, iv_spd["speed_kmh"].max() + 10), 10)
        iv_spd["spd_bin"] = pd.cut(iv_spd["speed_kmh"], bins=bins, include_lowest=True)
        med = iv_spd.groupby("spd_bin", observed=True)["freq_hz"].median().dropna()
        if not med.empty:
            centers = [interval.mid for interval in med.index]
            ax.plot(centers, med.values, color="#0f172a", linewidth=2.2, marker="o", markersize=4, label="Mediana por tramo de velocidad")

        ax.axhline(1.0, color="#64748b", linestyle="--", linewidth=1.2, label="Límite ETSI mínimo (1 Hz)")
        ax.axhline(10.0, color="#b91c1c", linestyle="--", linewidth=1.2, label="Límite ETSI máximo (10 Hz)")
        ax.set_title("Frecuencia de generación CAM frente a velocidad del vehículo")
        ax.set_xlabel("Velocidad del vehículo (km/h)")
        ax.set_ylabel("Frecuencia instantánea CAM (Hz)")
        ax.set_ylim(0, 11.5)
        ax.legend(loc="upper right", fontsize=8)
        ax.grid(alpha=0.25)
        p = output_dir / "01_frecuencia_vs_velocidad.png"
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        saved.append(p)

    # 2. Environment comparison: Speed & Frequency boxplots
    envs = [e for e in ("Urbano (Aachen)", "Rural", "Autopista", "RSU Fija") if e in df["environment"].values]
    if envs:
        fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.8))
        spd_data = [
            (df[(df["environment"] == e) & (df["msg_type"] == "CAM")]["speed_ms"].dropna() * 3.6).values
            for e in envs
        ]
        axes[0].boxplot([d for d in spd_data if len(d) > 0], tick_labels=[e for e, d in zip(envs, spd_data) if len(d) > 0], showfliers=False)
        axes[0].set_title("Distribución de velocidad por entorno")
        axes[0].set_ylabel("Velocidad (km/h)")
        axes[0].tick_params(axis="x", rotation=15)
        axes[0].grid(axis="y", alpha=0.25)

        freq_data = [
            cam_intervals[cam_intervals["environment"] == e]["freq_hz"].dropna().values
            for e in envs
        ]
        valid_pairs = [(e, d) for e, d in zip(envs, freq_data) if len(d) > 0]
        if valid_pairs:
            axes[1].boxplot([d for _, d in valid_pairs], tick_labels=[e for e, _ in valid_pairs], showfliers=False)
            axes[1].axhline(1.0, color="#64748b", linestyle="--", linewidth=1.0)
            axes[1].axhline(10.0, color="#b91c1c", linestyle="--", linewidth=1.0)
            axes[1].set_title("Frecuencia CAM por entorno")
            axes[1].set_ylabel("Frecuencia (Hz)")
            axes[1].tick_params(axis="x", rotation=15)
            axes[1].grid(axis="y", alpha=0.25)

        p = output_dir / "02_entornos_ciudad_vs_autopista.png"
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        saved.append(p)

    # 3. Message size comparison by type and source
    sizes_df = df[df["size_bytes"].notna()]
    if not sizes_df.empty:
        fig, ax = plt.subplots(figsize=(8.5, 4.5))
        grouped = sizes_df.groupby(["msg_type", "environment"])["size_bytes"].agg(["count", "median", "min", "max"]).reset_index()
        labels = [f"{r['msg_type']}\n({r['environment']}, n={int(r['count'])})" for _, r in grouped.iterrows()]
        bars = ax.bar(labels, grouped["median"], color="#0284c7", alpha=0.85)
        for bar, (_, r) in zip(bars, grouped.iterrows()):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 4,
                f"{r['median']:.0f} B\n[{r['min']:.0f}-{r['max']:.0f}]",
                ha="center",
                va="bottom",
                fontsize=8,
            )
        ax.set_title("Tamaño mediano de mensajes V2X por tipo y origen")
        ax.set_ylabel("Tamaño (bytes)")
        ax.set_ylim(0, max(grouped["max"].max(), 260) * 1.18)
        ax.tick_params(axis="x", rotation=12)
        ax.grid(axis="y", alpha=0.25)
        p = output_dir / "03_tamanos_mensajes_v2x.png"
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        saved.append(p)

    # 4. Optional & unavailable fields in CAM
    summary = summarize_dataset(df)
    cam_opt = summary["optional_presence_pct"].get("CAM", {})
    cam_unavail = summary["unavailable_pct"].get("CAM", {})
    if cam_opt or cam_unavail:
        fig, axes = plt.subplots(1, 2, figsize=(12, 4.6))
        if cam_opt:
            bars = axes[0].barh(list(cam_opt.keys()), list(cam_opt.values()), color="#0ea5e9")
            axes[0].set_xlim(0, 115)
            axes[0].set_xlabel("Presencia (%)")
            axes[0].set_title("Campos opcionales presentes en CAM")
            for b in bars:
                axes[0].text(b.get_width() + 1.5, b.get_y() + b.get_height() / 2, f"{b.get_width():.1f}%", va="center", fontsize=8)
        if cam_unavail:
            bars = axes[1].barh(list(cam_unavail.keys()), list(cam_unavail.values()), color="#f59e0b")
            axes[1].set_xlim(0, 115)
            axes[1].set_xlabel("Marcados como unavailable (%)")
            axes[1].set_title("Campos con valor reservado 'unavailable' en CAM")
            for b in bars:
                axes[1].text(b.get_width() + 1.5, b.get_y() + b.get_height() / 2, f"{b.get_width():.1f}%", va="center", fontsize=8)
        for ax in axes:
            ax.grid(axis="x", alpha=0.25)
        p = output_dir / "04_campos_opcionales_y_unavailable.png"
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        saved.append(p)

    # 5. Visual ETSI standard compliance vs real traffic anomalies
    valid_cnt = int((df["valid"] == True).sum())
    invalid_cnt = int((df["valid"] == False).sum())
    undec_cnt = int(df["valid"].isna().sum())

    field_violations: Counter[str] = Counter()
    for err_str in df[df["valid"] == False]["errors"].dropna():
        for part in str(err_str).split(";"):
            part = part.strip()
            if "=" in part:
                field_violations[part.split("=")[0]] += 1
            elif part:
                field_violations[part[:35]] += 1

    fig, axes = plt.subplots(1, 2, figsize=(12.5, 4.8))
    cats = ["Válido ETSI", "Fuera de perfil / rango", "No decodificable"]
    vals = [valid_cnt, invalid_cnt, undec_cnt]
    colors = ["#16a34a", "#dc2626", "#64748b"]
    bars = axes[0].bar(cats, vals, color=colors, alpha=0.88)
    total_n = max(1, len(df))
    for b in bars:
        h = b.get_height()
        axes[0].text(
            b.get_x() + b.get_width() / 2,
            h + total_n * 0.015,
            f"{int(h)}\n({100.0 * h / total_n:.1f}%)",
            ha="center",
            va="bottom",
            fontsize=8.5,
        )
    axes[0].set_ylim(0, max(vals) * 1.18)
    axes[0].set_title("Contraste global con rangos ETSI")
    axes[0].set_ylabel("Número de mensajes")
    axes[0].grid(axis="y", alpha=0.25)

    if field_violations:
        top_v = field_violations.most_common(6)
        v_names = [k for k, _ in top_v]
        v_counts = [v for _, v in top_v]
        vb = axes[1].barh(v_names, v_counts, color="#ef4444", alpha=0.88)
        axes[1].set_xlim(0, max(v_counts) * 1.2)
        axes[1].set_title("Campos fuera de rango ETSI detectados")
        axes[1].set_xlabel("Mensajes afectados")
        for b in vb:
            axes[1].text(b.get_width() + max(v_counts) * 0.02, b.get_y() + b.get_height() / 2, f"{int(b.get_width())}", va="center", fontsize=8.5)
    else:
        axes[1].text(0.5, 0.5, "Sin violaciones de rango ETSI", ha="center", va="center")
        axes[1].set_title("Campos fuera de rango ETSI detectados")
    axes[1].grid(axis="x", alpha=0.25)

    p = output_dir / "05_contraste_norma_etsi.png"
    fig.tight_layout()
    fig.savefig(p, dpi=150)
    plt.close(fig)
    saved.append(p)

    return saved


def _speed_color(speed_ms: Any) -> str:
    if pd.isna(speed_ms):
        return "#64748b"
    kmh = float(speed_ms) * 3.6
    if kmh < 5.0:
        return "#64748b"  # Parado / muy lento
    if kmh < 50.0:
        return "#2563eb"  # Urbano
    return "#ea580c"      # Rápido / Autopista


def generate_map(df: pd.DataFrame, output_path: Path, max_cam_points: int = 6000) -> Path:
    geo = df[df["lat_deg"].notna() & df["lon_deg"].notna()].copy()
    if geo.empty:
        raise ValueError("No valid geographic coordinates available to build map")

    center = [float(geo["lat_deg"].median()), float(geo["lon_deg"].median())]
    fmap = folium.Map(location=center, zoom_start=12, tiles=None)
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

    cam_city_layer = folium.FeatureGroup(name="CAM Urbano / RSU")
    cam_hw_layer = folium.FeatureGroup(name="CAM Autopista")
    cam_rural_layer = folium.FeatureGroup(name="CAM Rural")
    traj_layer = folium.FeatureGroup(name="Trayectorias por coche (StationID)")
    denm_layer = folium.FeatureGroup(name="DENM (Eventos / Peligros)")
    mapem_layer = folium.FeatureGroup(name="MAPEM (Intersecciones)")

    station_palette = [
        "#2563eb", "#16a34a", "#9333ea", "#0891b2", "#ea580c",
        "#db2777", "#ca8a04", "#0d9488", "#4f46e5", "#be123c",
        "#15803d", "#7c3aed", "#0284c7", "#c2410c", "#a21caf",
    ]
    station_colors: dict[Any, str] = {}
    for sid in geo[geo["msg_type"] == "CAM"]["station_id"].dropna().unique():
        station_colors[sid] = station_palette[len(station_colors) % len(station_palette)]

    # Build continuous trajectory polylines per StationID (split segments if gap > 10s)
    cam_sorted = geo[geo["msg_type"] == "CAM"].sort_values(["station_id", "timestamp_s"])
    for sid, grp in cam_sorted.groupby("station_id"):
        if len(grp) < 2:
            continue
        color = station_colors.get(sid, "#2563eb")
        coords_list: list[list[float]] = []
        prev_ts: float | None = None
        for _, row in grp.iterrows():
            ts = float(row["timestamp_s"])
            if prev_ts is not None and (ts - prev_ts) > 10.0:
                if len(coords_list) >= 2:
                    folium.PolyLine(
                        coords_list,
                        color=color,
                        weight=3,
                        opacity=0.85,
                        tooltip=f"StationID: {sid} ({row['environment']})",
                    ).add_to(traj_layer)
                coords_list = []
            coords_list.append([float(row["lat_deg"]), float(row["lon_deg"])])
            prev_ts = ts
        if len(coords_list) >= 2:
            spd_med = grp["speed_ms"].dropna() * 3.6
            spd_txt = f"{spd_med.median():.1f} km/h" if not spd_med.empty else "N/D"
            folium.PolyLine(
                coords_list,
                color=color,
                weight=3,
                opacity=0.85,
                tooltip=f"StationID: {sid} | {grp['environment'].iloc[0]} | Mediana: {spd_txt} | {len(grp)} msgs",
            ).add_to(traj_layer)

    cam_geo = geo[geo["msg_type"] == "CAM"]
    if len(cam_geo) > max_cam_points:
        cam_geo = cam_geo.iloc[:: max(1, len(cam_geo) // max_cam_points)]

    for _, row in cam_geo.iterrows():
        spd_kmh = f"{row['speed_ms'] * 3.6:.1f} km/h" if pd.notna(row["speed_ms"]) else "N/D"
        sid = row["station_id"]
        popup = (
            f"<b>CAM</b><br>StationID: {sid}<br>Entorno: {row['environment']}<br>"
            f"Origen: {row['source']}<br>Velocidad: {spd_kmh}<br>Válido ETSI: {row['valid']}"
        )
        env = row["environment"]
        target_layer = (
            cam_hw_layer
            if env == "Autopista"
            else cam_rural_layer if env == "Rural" else cam_city_layer
        )
        folium.CircleMarker(
            location=[row["lat_deg"], row["lon_deg"]],
            radius=3.5,
            color=station_colors.get(sid, "#2563eb"),
            fill=True,
            fill_color=_speed_color(row["speed_ms"]),
            fill_opacity=0.8,
            tooltip=f"ID {sid} · {spd_kmh}",
            popup=popup,
        ).add_to(target_layer)

    denm_geo = geo[geo["msg_type"] == "DENM"].drop_duplicates(subset=["station_id", "lat_deg", "lon_deg"])
    for _, row in denm_geo.iterrows():
        cause_txt = row["cause_label"] if pd.notna(row.get("cause_label")) else "Evento DENM"
        popup = (
            f"<b>Evento DENM</b><br>Causa: {cause_txt}<br>StationID: {row['station_id']}<br>"
            f"Entorno: {row['environment']}<br>Origen: {row['source']}<br>Válido ETSI: {row['valid']}"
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

    cam_city_layer.add_to(fmap)
    cam_hw_layer.add_to(fmap)
    cam_rural_layer.add_to(fmap)
    traj_layer.add_to(fmap)
    denm_layer.add_to(fmap)
    mapem_layer.add_to(fmap)
    folium.LayerControl(collapsed=False).add_to(fmap)

    legend_html = """
    <div style="position: fixed; bottom: 24px; left: 24px; z-index: 9999;
                background: white; padding: 10px 14px; border: 1px solid #cbd5e1;
                border-radius: 6px; font-size: 12px; box-shadow: 0 2px 6px rgba(0,0,0,0.15);">
      <b>Leyenda V2X</b><br>
      <span style="color:#64748b;">●</span> CAM parado / N/D (&lt; 5 km/h)<br>
      <span style="color:#2563eb;">●</span> CAM urbano (5–50 km/h)<br>
      <span style="color:#ea580c;">●</span> CAM rápido / autopista (&gt; 50 km/h)<br>
      <span style="color:#dc2626;">▲</span> Evento DENM<br>
      <span style="color:#16a34a;">▲</span> Intersección MAPEM
    </div>
    """
    fmap.get_root().html.add_child(folium.Element(legend_html))

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fmap.save(str(output_path))
    return output_path


def run_pipeline(max_v2aix_files: int = 120, output_dir: Path = DEFAULT_OUTPUT_DIR) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)

    # Remove legacy plot filenames if present
    for old_name in ("cam_frequency_hist.png", "message_sizes.png", "optional_and_unavailable_fields.png"):
        old_file = output_dir / old_name
        if old_file.exists():
            old_file.unlink()

    pcap_paths = [
        ROOT_DIR / "data/raw/wireshark_samples/etsi-its-cam-unsecured.pcapng",
        ROOT_DIR / "data/raw/wireshark_samples/etsi-its-denm-unsecured.pcapng",
        ROOT_DIR / "data/raw/wireshark_samples/etsi-its-spatem-mapem-sample.pcapng",
    ]
    pcap_paths = [p for p in pcap_paths if p.exists()]
    pcap_df = analyze_pcap_files(pcap_paths)

    v2aix_entries = _select_v2aix_files(max_v2aix_files)
    v2aix_df = analyze_v2aix_json_files(v2aix_entries) if v2aix_entries else pd.DataFrame()

    combined = pd.concat([pcap_df, v2aix_df], ignore_index=True)
    cam_intervals = compute_cam_intervals(combined)
    freq_df = compute_emitter_frequencies(combined, msg_type="CAM")
    env_table = build_environment_table(combined, cam_intervals)

    summary = {
        "pcap": summarize_dataset(pcap_df) if not pcap_df.empty else {},
        "v2aix": summarize_dataset(v2aix_df) if not v2aix_df.empty else {},
        "combined": summarize_dataset(combined) if not combined.empty else {},
        "cam_emitter_frequency_summary": {
            "emitters_with_bursts": int(len(freq_df)),
            "median_hz_overall": round(float(freq_df["median_hz"].median()), 3) if not freq_df.empty else None,
            "mean_hz_overall": round(float(freq_df["mean_hz"].mean()), 3) if not freq_df.empty else None,
            "intervals_in_etsi_1_10hz_pct": (
                round(100.0 * float(cam_intervals["in_etsi_range"].mean()), 2) if not cam_intervals.empty else None
            ),
        },
        "environment_comparison": env_table.to_dict(orient="records"),
    }

    (output_dir / "summary_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    freq_df.to_csv(output_dir / "cam_emitter_frequencies.csv", index=False)
    env_table.to_csv(output_dir / "environment_comparison.csv", index=False)
    generate_plots(combined, cam_intervals, output_dir)

    if not combined.empty:
        generate_map(combined, output_dir / "v2x_map.html")

    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run V2X ETSI validation, statistics, plots, and map pipeline.")
    parser.add_argument("--max-v2aix-files", type=int, default=120, help="Max V2AIX scenario JSON files to process")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()

    result = run_pipeline(max_v2aix_files=args.max_v2aix_files, output_dir=args.output_dir)
    print(json.dumps(result, indent=2))
