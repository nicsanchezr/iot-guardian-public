"""
reportes/generador.py - Generación de reportes de seguridad en múltiples formatos

Formatos soportados:
  - PDF:          Reporte visual completo para el operador
  - CycloneDX:    Formato estándar OWASP para VDR (Vulnerability Disclosure Report)
                  Alineado con Cyber Resilience Act (UE, 2027)
  - CSV:          Inventario plano para importar en otras herramientas
"""

import csv
import io
import json
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


# ── CycloneDX JSON ────────────────────────────────────────────────────────

def generar_cyclonedx(escaneo: dict, dispositivos: list[dict],
                       vulnerabilidades_por_ip: dict) -> dict:
    """
    Genera un VDR (Vulnerability Disclosure Report) en formato CycloneDX 1.5.

    La especificación CycloneDX define un schema JSON para describir componentes
    de software/hardware y sus vulnerabilidades asociadas. Es el formato requerido
    por la Cyber Resilience Act (UE) para fabricantes a partir de 2027.

    Referencia: https://cyclonedx.org/specification/overview/
    """
    ahora = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    nombre_red = escaneo.get("nombre") or escaneo.get("rango_cidr", "Red desconocida")

    # ── Componentes (dispositivos descubiertos) ───────────────────────────
    componentes = []
    for d in dispositivos:
        componente = {
            "type":        "device",
            "bom-ref":     f"device-{d['ip'].replace('.', '-')}",
            "name":        d.get("nombre_equipo") or d["ip"],
            "description": f"Dispositivo IoT - Tipo: {d.get('tipo', 'desconocido')}",
            "manufacturer": {
                "name": d.get("fabricante", "Desconocido")
            },
            "properties": [
                {"name": "iot-guardian:ip",        "value": d["ip"]},
                {"name": "iot-guardian:tipo",      "value": d.get("tipo", "")},
                {"name": "iot-guardian:so",        "value": d.get("sistema_operativo", "")},
                {"name": "iot-guardian:puertos",   "value": ", ".join(str(p) for p in (d.get("puertos_abiertos") or []))},
                {"name": "iot-guardian:riesgo",    "value": d.get("nivel_riesgo", "")},
                {"name": "iot-guardian:puntuacion","value": str(d.get("puntuacion_riesgo", ""))},
            ]
        }
        componentes.append(componente)

    # ── Vulnerabilidades ──────────────────────────────────────────────────
    vulns_cdx = []
    for ip, vulns in vulnerabilidades_por_ip.items():
        bom_ref = f"device-{ip.replace('.', '-')}"
        for v in vulns:
            if v.get("tipo") not in ("cve", "configuracion"):
                continue

            es_cve = v.get("tipo") == "cve"
            vid = v.get("id_cve", "")

            vuln_cdx = {
                "bom-ref":     f"vuln-{vid}-{ip.replace('.', '-')}",
                "id":          vid,
                "source": {
                    "name": "NVD" if es_cve else "IoT-Guardian",
                    "url":  f"https://nvd.nist.gov/vuln/detail/{vid}" if es_cve else ""
                },
                "ratings": [{
                    "source": {"name": "CVSS"},
                    "score":  v.get("puntuacion_cvss", 0),
                    "severity": _cvss_a_severidad(v.get("puntuacion_cvss", 0)),
                    "method": f"CVSSv{v.get('version_cvss', '3.1')}",
                    "vector": v.get("vector_cvss", ""),
                }],
                "description": v.get("descripcion", ""),
                "affects": [{
                    "ref": bom_ref,
                    "versions": [{"version": "unknown", "status": "affected"}]
                }],
                "properties": []
            }

            # Añadir EPSS si está disponible
            if v.get("probabilidad_epss"):
                vuln_cdx["properties"].append({
                    "name":  "epss:score",
                    "value": str(round(v["probabilidad_epss"], 4))
                })
            # Añadir indicador KEV
            if v.get("en_catalogo_kev"):
                vuln_cdx["properties"].append({
                    "name":  "cisa:kev",
                    "value": "true"
                })

            vulns_cdx.append(vuln_cdx)

    # ── Documento CycloneDX completo ──────────────────────────────────────
    return {
        "bomFormat":   "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:iot-guardian-{escaneo.get('id', 0)}-{ahora[:10]}",
        "version":     1,
        "metadata": {
            "timestamp": ahora,
            "tools": [{
                "vendor":  "IoT-Guardian",
                "name":    "IoT-Guardian",
                "version": "1.0.0-poc",
                "externalReferences": [{
                    "type": "website",
                    "url":  "https://github.com/nicsanchezr/iot-guardian"
                }]
            }],
            "component": {
                "type":        "device",
                "name":        nombre_red,
                "description": f"Análisis de red IoT - {escaneo.get('rango_cidr', '')}",
            },
            "properties": [
                {"name": "iot-guardian:escaneo-id",    "value": str(escaneo.get("id", ""))},
                {"name": "iot-guardian:rango-cidr",    "value": escaneo.get("rango_cidr", "")},
                {"name": "iot-guardian:total-dispositivos", "value": str(len(dispositivos))},
                {"name": "iot-guardian:total-vulnerabilidades",
                 "value": str(sum(len(v) for v in vulnerabilidades_por_ip.values()))},
            ]
        },
        "components":      componentes,
        "vulnerabilities": vulns_cdx,
    }


def _cvss_a_severidad(score: float) -> str:
    if score >= 9.0: return "critical"
    if score >= 7.0: return "high"
    if score >= 4.0: return "medium"
    if score > 0.0:  return "low"
    return "none"


# ── CSV ───────────────────────────────────────────────────────────────────

def generar_csv_inventario(dispositivos: list[dict],
                            puntuaciones: list[dict]) -> str:
    """
    Genera un CSV con el inventario completo de dispositivos y sus puntuaciones.
    Una fila por dispositivo.
    """
    punt_por_ip = {p["ip_dispositivo"]: p for p in puntuaciones}

    output = io.StringIO()
    writer = csv.writer(output)

    # Cabecera
    writer.writerow([
        "IP", "Nombre", "Fabricante", "Tipo", "Sistema_Operativo",
        "Puertos_Abiertos", "Puntuacion_Riesgo", "Nivel_Riesgo",
        "Num_CVEs_Activos", "En_KEV"
    ])

    for d in dispositivos:
        punt = punt_por_ip.get(d["ip"], {})
        detalle = {}
        try:
            import json as _json
            detalle = _json.loads(punt.get("detalle", "{}") or "{}")
        except Exception:
            pass

        writer.writerow([
            d["ip"],
            d.get("nombre_equipo", ""),
            d.get("fabricante", ""),
            d.get("tipo", ""),
            d.get("sistema_operativo", ""),
            ", ".join(str(p) for p in (d.get("puertos_abiertos") or [])),
            round(punt.get("puntuacion_total", 0), 2),
            punt.get("nivel_riesgo", ""),
            detalle.get("numero_vulnerabilidades", ""),
            detalle.get("numero_en_kev", ""),
        ])

    return output.getvalue()


def generar_csv_vulnerabilidades(vulnerabilidades: list[dict]) -> str:
    """
    Genera un CSV con todas las vulnerabilidades del escaneo.
    Una fila por vulnerabilidad.
    """
    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "IP", "CVE_ID", "Tipo", "CVSS", "EPSS_%", "En_KEV", "Descripcion"
    ])

    for v in vulnerabilidades:
        writer.writerow([
            v.get("ip_dispositivo", ""),
            v.get("id_cve", ""),
            v.get("tipo", ""),
            v.get("puntuacion_cvss", ""),
            round(v.get("probabilidad_epss", 0) * 100, 2),
            "Sí" if v.get("en_catalogo_kev") else "No",
            v.get("descripcion", "")[:300],
        ])

    return output.getvalue()


# ── HTML para PDF ─────────────────────────────────────────────────────────

def generar_html_reporte(escaneo: dict, dispositivos: list[dict],
                          vulnerabilidades_por_ip: dict,
                          puntuaciones: list[dict],
                          idioma: str = "es",
                          offset_tz: int = 0) -> str:
    """
    Genera el HTML del reporte que luego se convierte a PDF con WeasyPrint.
    Diseño limpio y profesional, optimizado para impresión.
    """
    from datetime import timedelta, timezone as tz
    ahora = (datetime.now(tz.utc) + timedelta(hours=offset_tz)).strftime("%d/%m/%Y %H:%M")
    nombre_reporte = escaneo.get("nombre") or escaneo.get("rango_cidr", "")
    punt_por_ip = {p["ip_dispositivo"]: p for p in puntuaciones}

    # Estadísticas globales
    total_vulns = sum(
        len([v for v in vulns if v.get("tipo") == "cve"])
        for vulns in vulnerabilidades_por_ip.values()
    )
    total_configs = sum(
        len([v for v in vulns if v.get("tipo") == "configuracion"])
        for vulns in vulnerabilidades_por_ip.values()
    )
    total_kev = sum(
        len([v for v in vulns if v.get("en_catalogo_kev")])
        for vulns in vulnerabilidades_por_ip.values()
    )
    disp_criticos = len([p for p in puntuaciones if p.get("nivel_riesgo") == "CRÍTICO"])
    disp_altos    = len([p for p in puntuaciones if p.get("nivel_riesgo") == "ALTO"])

    # Textos según idioma
    T = {
        "titulo":        "Security Analysis Report" if idioma == "en" else "Informe de Análisis de Seguridad",
        "generado":      "Generated" if idioma == "en" else "Generado",
        "red":           "Network" if idioma == "en" else "Red analizada",
        "estado":        "Status" if idioma == "en" else "Estado",
        "iniciado":      "Started" if idioma == "en" else "Iniciado",
        "completado":    "Completed" if idioma == "en" else "Completado",
        "dispositivos":  "Devices discovered" if idioma == "en" else "Dispositivos descubiertos",
        "cves":          "Active CVEs" if idioma == "en" else "CVEs activos",
        "configs":       "Config. issues" if idioma == "en" else "Config. inseguras",
        "kev":           "Actively exploited" if idioma == "en" else "Con explotación activa",
        "criticos":      "Critical devices" if idioma == "en" else "Dispositivos críticos",
        "altos":         "High risk devices" if idioma == "en" else "Dispositivos alto riesgo",
        "inventario":    "Device Inventory" if idioma == "en" else "Inventario de dispositivos",
        "col_ip":        "IP",
        "col_tipo":      "Type" if idioma == "en" else "Tipo",
        "col_fab":       "Manufacturer" if idioma == "en" else "Fabricante",
        "col_puertos":   "Ports" if idioma == "en" else "Puertos",
        "col_riesgo":    "Risk" if idioma == "en" else "Riesgo",
        "col_score":     "Score",
        "vuln_titulo":   "Vulnerabilities by Device" if idioma == "en" else "Vulnerabilidades por dispositivo",
        "col_cve":       "CVE / ID",
        "col_cvss":      "CVSS",
        "col_epss":      "EPSS",
        "col_kev":       "KEV",
        "col_desc":      "Description" if idioma == "en" else "Descripción",
        "no_vulns":      "No vulnerabilities detected." if idioma == "en" else "No se detectaron vulnerabilidades.",
        "pie":           "IoT-Guardian PoC · TFE Máster Ciberseguridad · UNIR 2026",
    }

    # ── Recomendaciones ejecutivas ───────────────────────────────────────
    titulo_rec   = "Executive Recommendations" if idioma == "en" else "Recomendaciones ejecutivas"
    col_prioridad = "Priority" if idioma == "en" else "Prioridad"
    col_accion    = "Action" if idioma == "en" else "Acción"
    col_devs      = "Affected devices" if idioma == "en" else "Dispositivos afectados"

    recomendaciones = []

    kev_ips = [ip for ip, vulns in vulnerabilidades_por_ip.items()
               if any(v.get("en_catalogo_kev") for v in vulns)]
    if kev_ips:
        recomendaciones.append(("🔴 Critical" if idioma == "en" else "🔴 Crítica",
            "Patch CVEs with confirmed active exploitation (KEV)" if idioma == "en"
            else "Parchear CVEs con explotación activa confirmada (catálogo KEV)",
            ", ".join(kev_ips)))

    telnet_ips = [d["ip"] for d in dispositivos if 23 in (d.get("puertos_abiertos") or [])]
    if telnet_ips:
        recomendaciones.append(("🔴 Critical" if idioma == "en" else "🔴 Crítica",
            "Disable Telnet (port 23) - transmits credentials in plain text" if idioma == "en"
            else "Deshabilitar Telnet (puerto 23) - transmite credenciales en texto plano",
            ", ".join(telnet_ips)))

    mqtt_ips = [d["ip"] for d in dispositivos if 1883 in (d.get("puertos_abiertos") or [])]
    if mqtt_ips:
        recomendaciones.append(("🟠 High" if idioma == "en" else "🟠 Alta",
            "Encrypt MQTT with TLS/SSL (port 8883), disable port 1883" if idioma == "en"
            else "Cifrar MQTT con TLS/SSL (puerto 8883), deshabilitar puerto 1883",
            ", ".join(mqtt_ips)))

    bacnet_ips = [d["ip"] for d in dispositivos if 47808 in (d.get("puertos_abiertos") or [])]
    if bacnet_ips:
        recomendaciones.append(("🟠 High" if idioma == "en" else "🟠 Alta",
            "Restrict BACnet (port 47808) to authorized systems only" if idioma == "en"
            else "Restringir BACnet (puerto 47808) solo a sistemas autorizados",
            ", ".join(bacnet_ips)))

    http_ips = [d["ip"] for d in dispositivos
                if set(d.get("puertos_abiertos") or []) & {80, 8080}
                and d.get("tipo") not in ("servidor_linux", "servidor_windows", "equipo_usuario")]
    if http_ips:
        recomendaciones.append(("🟡 Medium" if idioma == "en" else "🟡 Media",
            "Enable HTTPS and disable unencrypted HTTP interface" if idioma == "en"
            else "Habilitar HTTPS y deshabilitar la interfaz HTTP sin cifrar",
            ", ".join(http_ips)))

    altos = [p["ip_dispositivo"] for p in puntuaciones if p.get("nivel_riesgo") in ("CRÍTICO", "ALTO")]
    if altos:
        devs_str = ", ".join(altos[:5]) + ("..." if len(altos) > 5 else "")
        recomendaciones.append(("🟡 Medium" if idioma == "en" else "🟡 Media",
            "Apply firmware/software updates for high-risk devices" if idioma == "en"
            else "Aplicar actualizaciones de firmware/software en dispositivos de alto riesgo",
            devs_str))

    if len(dispositivos) > 2:
        todos = "All devices" if idioma == "en" else "Todos los dispositivos"
        recomendaciones.append(("🟡 Medium" if idioma == "en" else "🟡 Media",
            "Segment IoT devices in a dedicated VLAN isolated from corporate network" if idioma == "en"
            else "Segmentar dispositivos IoT en VLAN dedicada aislada de la red corporativa",
            todos))

    filas_rec = ""
    for i, (prio, accion, devs) in enumerate(recomendaciones, 1):
        filas_rec += (f"<tr><td style=\"white-space:nowrap;font-weight:600\">{i}. {prio}</td>"
                      f"<td>{accion}</td>"
                      f"<td style=\"font-size:8.5pt;font-family:monospace\">{devs}</td></tr>")

    # ── HTML del reporte ──────────────────────────────────────────────────
    html = f"""<!DOCTYPE html>
<html lang="{idioma}">
<head>
<meta charset="UTF-8">
<style>
  @page {{ margin: 20mm 18mm; }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Helvetica Neue', Arial, sans-serif; font-size: 10pt; color: #1a202c; line-height: 1.4; }}

  /* Portada */
  .portada {{ text-align: center; padding: 60px 40px; border-bottom: 3px solid #2563eb; margin-bottom: 40px; }}
  .portada .logo {{ font-size: 28pt; font-weight: 800; color: #2563eb; margin-bottom: 8px; }}
  .portada .subtitulo {{ font-size: 14pt; color: #64748b; margin-bottom: 32px; }}
  .portada .nombre {{ font-size: 18pt; font-weight: 700; color: #1e293b; margin-bottom: 8px; }}
  .portada .meta {{ font-size: 10pt; color: #64748b; }}

  /* Resumen ejecutivo */
  .metricas {{ display: flex; gap: 12px; margin-bottom: 24px; flex-wrap: wrap; }}
  .metrica {{ flex: 1; min-width: 100px; background: #f8fafc; border: 1px solid #e2e8f0;
              border-radius: 8px; padding: 12px; text-align: center; border-top: 3px solid #2563eb; }}
  .metrica.critico {{ border-top-color: #dc2626; }}
  .metrica.alto    {{ border-top-color: #f97316; }}
  .metrica.verde   {{ border-top-color: #16a34a; }}
  .metrica .valor  {{ font-size: 22pt; font-weight: 800; color: #1e293b; }}
  .metrica .etiq   {{ font-size: 8pt; color: #64748b; text-transform: uppercase; margin-top: 4px; }}

  /* Secciones */
  h2 {{ font-size: 13pt; font-weight: 700; color: #1e293b; border-bottom: 2px solid #e2e8f0;
        padding-bottom: 6px; margin-bottom: 14px; margin-top: 28px; }}
  h3 {{ font-size: 11pt; font-weight: 700; color: #2563eb; margin: 16px 0 8px 0; }}

  /* Tablas */
  table {{ width: 100%; border-collapse: collapse; font-size: 9pt; margin-bottom: 20px; }}
  th {{ background: #1e293b; color: white; padding: 7px 8px; text-align: left;
        font-size: 8pt; text-transform: uppercase; letter-spacing: 0.05em; }}
  td {{ padding: 6px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}

  /* Badges */
  .nivel {{ display: inline-block; padding: 2px 7px; border-radius: 99px; font-size: 8pt; font-weight: 700; }}
  .CRÍTICO {{ background: #fef2f2; color: #dc2626; }}
  .ALTO    {{ background: #fff7ed; color: #ea580c; }}
  .MEDIO   {{ background: #fefce8; color: #ca8a04; }}
  .BAJO    {{ background: #f0fdf4; color: #16a34a; }}
  .kev-badge {{ background: #fef2f2; color: #dc2626; font-size: 8pt; font-weight: 700;
                padding: 1px 5px; border-radius: 3px; }}

  /* Salto de página */
  .salto {{ page-break-before: always; }}

  .pie-final {{ margin-top: 32px; padding-top: 8px; border-top: 1px solid #e2e8f0; font-size: 8pt; color: #94a3b8; text-align: center; }}
</style>
</head>
<body>

<!-- Portada -->
<div class="portada">
    <div class="logo">🛡 IoT-Guardian</div>
    <div class="subtitulo">{T['titulo']}</div>
    <div class="nombre">{nombre_reporte}</div>
    <div class="meta">
        {T['generado']}: {ahora} &nbsp;·&nbsp;
        {T['red']}: {escaneo.get('rango_cidr', '')} &nbsp;·&nbsp;
        {T['estado']}: {escaneo.get('estado', '')}
    </div>
</div>

<!-- Resumen ejecutivo -->
<div class="metricas">
    <div class="metrica"><div class="valor">{len(dispositivos)}</div><div class="etiq">{T['dispositivos']}</div></div>
    <div class="metrica critico"><div class="valor">{total_kev}</div><div class="etiq">{T['kev']}</div></div>
    <div class="metrica alto"><div class="valor">{total_vulns}</div><div class="etiq">{T['cves']}</div></div>
    <div class="metrica"><div class="valor">{total_configs}</div><div class="etiq">{T['configs']}</div></div>
    <div class="metrica critico"><div class="valor">{disp_criticos}</div><div class="etiq">{T['criticos']}</div></div>
    <div class="metrica alto"><div class="valor">{disp_altos}</div><div class="etiq">{T['altos']}</div></div>
</div>

<!-- Inventario -->
<h2>{titulo_rec}</h2>
<table>
    <thead>
        <tr>
            <th style="width:130px">{col_prioridad}</th>
            <th>{col_accion}</th>
            <th style="width:180px">{col_devs}</th>
        </tr>
    </thead>
    <tbody>{filas_rec}</tbody>
</table>

<h2 class="salto">{T['inventario']}</h2>
<table>
    <thead>
        <tr>
            <th>{T['col_ip']}</th>
            <th>{T['col_tipo']}</th>
            <th>{T['col_fab']}</th>
            <th>{T['col_puertos']}</th>
            <th>{T['col_riesgo']}</th>
            <th>{T['col_score']}</th>
        </tr>
    </thead>
    <tbody>"""

    for d in sorted(dispositivos, key=lambda x: punt_por_ip.get(x["ip"], {}).get("puntuacion_total", 0), reverse=True):
        punt = punt_por_ip.get(d["ip"], {})
        nivel = punt.get("nivel_riesgo", "")
        score = round(punt.get("puntuacion_total", 0), 2)
        puertos = ", ".join(str(p) for p in (d.get("puertos_abiertos") or []))
        html += f"""
        <tr>
            <td style="font-family:monospace">{d['ip']}</td>
            <td>{d.get('tipo', '')}</td>
            <td>{d.get('fabricante', '')}</td>
            <td style="font-family:monospace;font-size:8pt">{puertos}</td>
            <td><span class="nivel {nivel}">{nivel}</span></td>
            <td><strong>{score}</strong> / 10</td>
        </tr>"""

    html += """
    </tbody>
</table>

<!-- Vulnerabilidades por dispositivo -->
<h2 class="salto">{vuln_titulo}</h2>""".format(**T)

    for d in sorted(dispositivos, key=lambda x: punt_por_ip.get(x["ip"], {}).get("puntuacion_total", 0), reverse=True):
        vulns = vulnerabilidades_por_ip.get(d["ip"], [])
        cves = [v for v in vulns if v.get("tipo") == "cve"]
        configs = [v for v in vulns if v.get("tipo") == "configuracion"]

        if not cves and not configs:
            continue

        punt = punt_por_ip.get(d["ip"], {})
        nivel = punt.get("nivel_riesgo", "")
        score = round(punt.get("puntuacion_total", 0), 2)

        html += f"""
<h3>{d['ip']} - {d.get('tipo', '')} &nbsp; <span class="nivel {nivel}">{nivel}</span> &nbsp; {score}/10</h3>
<table>
    <thead>
        <tr>
            <th>{T['col_cve']}</th>
            <th>{T['col_cvss']}</th>
            <th>{T['col_epss']}</th>
            <th>{T['col_kev']}</th>
            <th>{T['col_desc']}</th>
        </tr>
    </thead>
    <tbody>"""

        for v in sorted(cves + configs, key=lambda x: x.get("puntuacion_cvss", 0), reverse=True):
            kev = '<span class="kev-badge">KEV</span>' if v.get("en_catalogo_kev") else ""
            epss = f"{v.get('probabilidad_epss', 0)*100:.1f}%" if v.get("probabilidad_epss") else "-"
            desc = (v.get("descripcion") or "")[:400]
            html += f"""
        <tr>
            <td style="font-family:monospace;white-space:nowrap">{v.get('id_cve', '')}</td>
            <td><strong>{v.get('puntuacion_cvss', '')}</strong></td>
            <td>{epss}</td>
            <td>{kev}</td>
            <td style="font-size:8.5pt">{desc}</td>
        </tr>"""

        html += """
    </tbody>
</table>"""

    html += f"""

<!-- Pie de página -->
<div class="pie">
    <span>{T['pie']}</span>
    <span>{T['generado']}: {ahora}</span>
</div>

</body>
</html>"""

    return html
