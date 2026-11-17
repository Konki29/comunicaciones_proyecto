# Bitácora de Uso de IA — Proyecto G1 (V2X)

Registro de prompts relevantes, herramientas/modelos utilizados, errores o imprecisiones detectadas en las respuestas de la IA y cómo se verificaron o corrigieron

---

## Plantilla de registro

| Fecha | Fase / Tarea | Prompt / Consulta resumida | Resultado / Código obtenido | Error o limitación detectada | Verificación y corrección aplicada |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-11-11 | Fase 1 (Planificación) | Comprensión de [propuesta_proyectos.pdf](../memory/documentos/propuesta_proyectos.pdf) y creación de To-Do | Plan en 5 fases alineado con la rúbrica | — | Contrastado manualmente con la guía común y la sección G1 del PDF |
| 2026-11-17 | Fase 1 (Datos y ASN.1) | Revisión de descargas y descarga de esquemas ASN.1 | Detección de submódulo `cdd/` vacío en el `.zip` de CAM y clonado recursivo de repositorios ETSI | El `.zip` descargado de GitLab no incluía `ITS-Container.asn` | Clonado con `git clone --recursive` desde `forge.etsi.org/rep/ITS/asn1/` |
