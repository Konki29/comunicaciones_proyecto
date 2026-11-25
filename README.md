# Proyecto G1 — Decodificación y análisis de mensajes V2X reales

Repositorio para el proyecto tutelado G1.

## Objetivo

Leer capturas públicas de tráfico V2X, decodificar al menos tres tipos de mensajes ETSI ITS validando los campos frente a **Wireshark** y la especificación ETSI, detectar mensajes malformados o fuera de perfil, calcular estadísticas de tráfico y visualizar los resultados en mapas y gráficas.

## Estructura del repositorio

```text
comunicaciones_proyecto/
├── data/
│   ├── asn1/                   # Definiciones ASN.1 oficiales de ETSI (CAM, DENM, CDD, IS)
│   ├── raw/
│   │   ├── wireshark_samples/  # Capturas .pcapng de referencia (CAM, DENM)
│   │   ├── etsi_testdata/      # Datos de prueba ETSI ITS
│   │   └── v2aix/              # Dataset V2AIX en formato JSON (no versionado en Git)
│   └── processed/              # Resultados intermedios y tablas procesadas
├── docs/
│   └── bitacora_ia.md          # Registro de uso de IA y verificación
├── memory/
│   ├── documentos/             # Enunciado y referencias
│   └── g1_memory.tex           # Memoria del proyecto (LaTeX, 4-6 páginas)
├── notebooks/                  # Cuadernos Jupyter de exploración y análisis
├── src/                        # Código fuente Python (decodificador, validador, estadísticas, mapas)
├── tests/                      # Pruebas unitarias y de validación contra Wireshark (pytest)
├── requirements.txt            # Dependencias Python
└── README.md
```

## Configuración del entorno

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Datos

- **Capturas `.pcapng` y datos ETSI:** incluidos en `data/raw/wireshark_samples/` y `data/raw/etsi_testdata/`.
- **Dataset V2AIX (JSON):** descargar el paquete `json.zip` desde [V2AIX](https://v2aix.ika.rwth-aachen.de) y descomprimirlo en `data/raw/v2aix/`.
- **Esquemas ASN.1:** clonados en `data/asn1/` desde `https://forge.etsi.org/rep/ITS/asn1/`.