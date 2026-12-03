# Bitácora de Uso de IA — Proyecto G1 (V2X)

Registro de prompts relevantes, herramientas/modelos utilizados, errores o imprecisiones detectadas en las respuestas de la IA y cómo se verificaron o corrigieron

---

## Plantilla de registro

| Fecha | Fase / Tarea | Prompt / Consulta resumida | Resultado / Código obtenido | Error o limitación detectada | Verificación y corrección aplicada |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-11-11 | Fase 1 (Planificación) | Comprensión de [propuesta_proyectos.pdf](../memory/documentos/propuesta_proyectos.pdf) y creación de To-Do | Plan en 5 fases alineado con la rúbrica | — | Contrastado manualmente con la guía común y la sección G1 del PDF |
| 2026-11-17 | Fase 1 (Datos y ASN.1) | Revisión de descargas y descarga de esquemas ASN.1 | Detección de submódulo `cdd/` vacío en el `.zip` de CAM y clonado recursivo de repositorios ETSI | El `.zip` descargado de GitLab no incluía `ITS-Container.asn` | Clonado con `git clone --recursive` desde `forge.etsi.org/rep/ITS/asn1/` |
| 2026-11-25 | Fase 2 (Decodificador CAM) | Lectura de `.pcapng` y decodificación ASN.1 UPER de CAM | Implementado `src/v2x_decoder.py` y `tests/test_cam_wireshark_validation.py` | Error `TypeError` en Python 3.9 con sintaxis `int \| None` | Añadido `from __future__ import annotations`; validados Frames 4 y 10 frente a Wireshark (`pytest`: 3/3) |
| 2026-11-25 | Fase 2 (Decodificador DENM y 1609.2) | Ampliación a DENM y soporte de envoltorio IEEE 1609.2 | Añadido `DENM-PDU-Descriptions.asn`, soporte 1609.2 y `tests/test_denm_wireshark_validation.py` | Offset erróneo de 4 bytes en TSB multi-hop (`ht=5, hst=1`) leía `0x0201` (513) como puerto BTP | Inspección hexadecimal de Frame 3 y ajuste a 28 bytes; validado Frame 3 frente a Wireshark (`pytest`: 5/5) |
| 2026-12-02 | Fase 3 (Validador ETSI, SPATEM/MAPEM y analítica) | Validación contra norma ETSI, análisis sobre V2AIX y 3.er/4.º tipo de mensaje | Implementados `src/etsi_validator.py`, `src/v2x_analytics.py` y soporte SPATEM/MAPEM (`is_ts103301` + `ETSI-ITS-CDD.asn`) | CDD v2 usa `messageId`/`stationId` en lugar de `messageID`/`stationID`; sin captura `.pcap` abierta de SPATEM/MAPEM | Unificado el extractor para ambos nombres; generada muestra UPER de referencia (`etsi-its-spatem-mapem-sample.pcapng`) y ejecutado pipeline sobre V2AIX + `.pcapng` (`pytest`: 11/11) |
| 2026-12-02 | Fase 4 (Reproducibilidad y revisión GeoNetworking) | Corrección tras revisión del profesor: clon limpio, EN 302 636-4-1 e IEEE 1609.2 | Reemplazados submódulos huérfanos (`160000`) por `.asn` rastreados en Git; corregidas longitudes GeoNetworking y clasificación `unsupported_security` / `non_its_pdu` | `GN_EXTENDED_HEADER_SIZES` tenía longitudes erróneas para `Beacon` (28→24), `GeoUnicast` (36→48) y `GeoBroadcast`/`GeoAnycast` (32→44) que no saltaban porque las muestras previas solo usaban TSB | Verificado con `test_64_denm.pcap` (GeoBroadcast 44B), `test_10_beacon.pcap`, `test_1_cam_sec_with_cert.pcap` (`pytest`: 12/12) y clonado limpio en `/tmp` |
