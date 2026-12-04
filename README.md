# Proyecto G1 — Decodificación y análisis de mensajes V2X reales

Repositorio para el proyecto individual **G1** (Proyectos terrestres) de la asignatura de **Comunicaciones** (MuVA).

## Objetivo

Leer capturas públicas de tráfico V2X, decodificar mensajes ETSI ITS (**CAM**, **DENM**, **SPATEM** y **MAPEM**) en **ASN.1 UPER**, validar los campos frente a **Wireshark** y la especificación ETSI (rangos, unidades y valores `unavailable`), detectar mensajes malformados o fuera de perfil, calcular estadísticas de tráfico y visualizar los resultados en gráficas y un mapa interactivo.

## Estructura del repositorio

```text
comunicaciones_proyecto/
├── data/
│   ├── asn1/                   # Definiciones ASN.1 oficiales ETSI (CAM, DENM, CDD, IS TS 103 301)
│   ├── raw/
│   │   ├── wireshark_samples/  # Capturas .pcapng de referencia (CAM, DENM, SPATEM/MAPEM)
│   │   ├── etsi_testdata/      # Capturas de prueba ETSI ITS (GeoBroadcast, Beacon, 1609.2)
│   │   └── v2aix/              # Dataset V2AIX en JSON (opcional, no versionado en Git por tamaño)
│   └── processed/              # Salidas generadas: gráficas PNG, CSV, JSON y mapa HTML
├── docs/
│   └── bitacora_ia.md          # Registro de uso de IA y verificación
├── memory/
│   ├── documentos/             # Enunciado del proyecto
│   └── g1_memory.tex           # Memoria del proyecto (LaTeX, 4-6 páginas)
├── notebooks/                  # Cuadernos Jupyter
├── src/
│   ├── v2x_decoder.py          # Lector Ethernet/GeoNetworking/IEEE 1609.2/BTP y decodificador UPER
│   ├── etsi_validator.py       # Validador de rangos ETSI, unidades y detección de anomalías
│   └── v2x_analytics.py        # Pipeline de métricas, comparativa por entorno, gráficas y mapa
├── tests/                      # Pruebas unitarias y de validación frente a Wireshark (pytest)
├── requirements.txt            # Dependencias Python
└── README.md
```

## Reproducción desde un clon limpio

1. **Clonar el repositorio y crear el entorno virtual:**

```bash
git clone https://github.com/Konki29/comunicaciones_proyecto.git
cd comunicaciones_proyecto
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

2. **Ejecutar la batería de validación (`pytest`):**

```bash
pytest -v
```

Comprueba la decodificación ASN.1 UPER frente a los valores de referencia de **Wireshark** (CAM y DENM), cabeceras GeoNetworking (ETSI EN 302 636-4-1: TSB y GeoBroadcast), clasificación de tramas IEEE 1609.2/Beacon, validación de **SPATEM/MAPEM** y detección de mensajes fuera de perfil.

3. **Ejecutar el pipeline de análisis, gráficas y mapa:**

```bash
python -m src.v2x_analytics --max-v2aix-files 120
```

* Si `data/raw/v2aix/` está presente, analiza una muestra equilibrada de **Urbano (Aachen)**, **Autopista**, **Rural** y **RSUs fijas** junto con las capturas `.pcapng`.
* Si se ejecuta desde un clon limpio sin V2AIX (21 GB), el pipeline funciona igualmente usando las capturas `.pcapng` incluidas en el repositorio.

4. **Resultados generados en `data/processed/`:**
   * `01_frecuencia_vs_velocidad.png`: frecuencia CAM (Hz) frente a velocidad (km/h) con límites ETSI (1–10 Hz).
   * `02_entornos_ciudad_vs_autopista.png`: comparativa de velocidad y frecuencia por entorno.
   * `03_tamanos_mensajes_v2x.png`: distribución de tamaños en bytes por tipo y origen.
   * `04_campos_opcionales_y_unavailable.png`: presencia de campos opcionales y valores reservados `unavailable`.
   * `05_contraste_norma_etsi.png`: cumplimiento global de rangos ETSI y desglose de violaciones detectadas.
   * `v2x_map.html`: mapa interactivo con capas por entorno, trayectorias por `StationID` y eventos DENM/MAPEM.
   * `summary_report.json`, `environment_comparison.csv` y `cam_emitter_frequencies.csv`.

## Datos externos (V2AIX)

Para reproducir el análisis completo con tráfico real en vía pública, solicitar/descargar el paquete **JSON** del dataset [V2AIX (RWTH Aachen)](https://v2aix.ika.rwth-aachen.de) y descomprimirlo en `data/raw/v2aix/`.
