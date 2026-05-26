"""
ia/analizador.py - Análisis de vulnerabilidades con LLM via OpenRouter

Genera un análisis contextual en español de las vulnerabilidades detectadas
en un dispositivo, con sugerencias de remediación priorizadas.

El resultado se guarda en caché (SQLite) asociado al escaneo y dispositivo.
Si ya existe un análisis previo para esa combinación, se devuelve sin
llamar a la API.
"""

import logging
import os
from datetime import datetime

import requests

logger = logging.getLogger(__name__)

# ── Constantes ────────────────────────────────────────────────────────────
OPENROUTER_URL  = "https://openrouter.ai/api/v1/chat/completions"
MODELO_DEFECTO  = "openrouter/auto"
TIMEOUT_API     = 60  # segundos

# Prompts del sistema por idioma
def _prompt_sistema(idioma: str = "es") -> str:
    if idioma == "en":
        return """You are a cybersecurity expert specialized in IoT devices.
Your task is to analyze the vulnerabilities detected in a network device and
provide a clear, actionable analysis in English.

Always respond in this exact format:

## Risk Summary
[2-3 sentences explaining the overall risk level and why]

## Detected Vulnerabilities
[Mention ALL CVEs/IDs received with one line of explanation each, ordered by criticality]

## Prioritized Recommendations
[Numbered list of concrete actions to take, from highest to lowest urgency, referencing CVEs by name]

## Additional Context
[1-2 sentences about the device type and its particular exposure]

Important: mention ALL CVEs/IDs by their ID (CVE-XXXX-XXXXX or IOT-CFG-XXX) in the analysis. Be direct, technical but understandable. Do not include introductions or farewells."""
    else:
        return """Eres un experto en ciberseguridad especializado en dispositivos IoT.
Tu tarea es analizar las vulnerabilidades detectadas en un dispositivo de red y
proporcionar un análisis claro y accionable en español.

Responde siempre en este formato exacto:

## Resumen del riesgo
[2-3 oraciones explicando el nivel de riesgo general y por qué]

## Vulnerabilidades detectadas
[Menciona TODOS los CVEs/IDs recibidos con una línea de explicación cada uno, ordenados por criticidad]

## Recomendaciones priorizadas
[Lista numerada de acciones concretas a tomar, de mayor a menor urgencia, referenciando los CVEs por nombre]

## Contexto adicional
[1-2 oraciones sobre el tipo de dispositivo y su exposición particular]

Importante: menciona TODOS los CVEs/IDs por su identificador (CVE-XXXX-XXXXX o IOT-CFG-XXX) en el análisis. Sé directo, técnico pero comprensible. No incluyas introducciones ni despedidas."""


def construir_prompt_usuario(dispositivo: dict, vulnerabilidades: list[dict],
                              puntuacion: dict, idioma: str = 'es', prompt_extra: str = '') -> str:
    """Construye el prompt con los datos reales del dispositivo."""

    # Clasificar vulnerabilidades por tipo
    cves_activos     = [v for v in vulnerabilidades if v.get("tipo") == "cve"]
    configs          = [v for v in vulnerabilidades if v.get("tipo") == "configuracion"]
    en_kev           = [v for v in cves_activos if v.get("en_catalogo_kev")]
    legacy_relevante = [
        v for v in vulnerabilidades
        if v.get("tipo") == "cve_legacy" and v.get("puntuacion_cvss", 0) >= 7.0
    ]

    # Formatear CVEs activos
    vulns_texto = ""
    for v in sorted(cves_activos, key=lambda x: x.get("puntuacion_cvss", 0), reverse=True)[:10]:
        kev_flag = " [EXPLOTACIÓN ACTIVA CONFIRMADA - KEV]" if v.get("en_catalogo_kev") else ""
        epss_pct = f"{v.get('probabilidad_epss', 0)*100:.1f}%"
        vulns_texto += (
            f"- {v['id_cve']}: CVSS {v.get('puntuacion_cvss', 0)}, "
            f"EPSS {epss_pct}{kev_flag}\n"
            f"  {v.get('descripcion', '')[:200]}\n"
        )

    # Formatear configuraciones inseguras
    configs_texto = ""
    for cfg in configs:
        configs_texto += f"- {cfg['id_cve']}: CVSS estimado {cfg.get('puntuacion_cvss', 0)}\n"
        configs_texto += f"  {cfg.get('descripcion', '')[:200]}\n"

    # Formatear referencias históricas relevantes (CVSS >= 7.0)
    legacy_texto = ""
    for v in sorted(legacy_relevante, key=lambda x: x.get("puntuacion_cvss", 0), reverse=True)[:5]:
        legacy_texto += (
            f"- {v['id_cve']}: CVSS {v.get('puntuacion_cvss', 0)} "
            f"(EPSS bajo, baja probabilidad de explotacion activa)\n"
            f"  {v.get('descripcion', '')[:150]}\n"
        )

    # Extraer puertos
    puertos = dispositivo.get("puertos_abiertos", [])
    if isinstance(puertos, str):
        import json
        try:
            puertos = json.loads(puertos)
        except Exception:
            puertos = []

    # Construir sección legacy
    seccion_legacy = ""
    if legacy_texto:
        seccion_legacy = (
            "**Referencias historicas con severidad alta "
            "(CVSS >= 7.0, EPSS bajo - solo contexto):**\n" + legacy_texto
        )

    prompt = f"""Analiza el siguiente dispositivo IoT detectado en una red:

**Dispositivo:**
- IP: {dispositivo.get('ip', 'desconocida')}
- Tipo: {dispositivo.get('tipo', 'desconocido')}
- Fabricante: {dispositivo.get('fabricante', 'Desconocido')}
- Sistema operativo: {dispositivo.get('sistema_operativo', 'desconocido')}
- Puertos abiertos: {', '.join(str(p) for p in puertos) if puertos else 'ninguno detectado'}

**Puntuación de riesgo:** {puntuacion.get('puntuacion_total', 0):.1f}/10 ({puntuacion.get('nivel_riesgo', 'desconocido')})

**CVEs activos detectados ({len(cves_activos)}):**
{vulns_texto if vulns_texto else 'Ninguno'}

**Problemas de configuración ({len(configs)}):**
{configs_texto if configs_texto else 'Ninguno'}

**CVEs con explotación activa confirmada (KEV):** {len(en_kev)}
{seccion_legacy}
"""
    # Añadir pregunta personalizada del analista si existe
    if prompt_extra:
        extra_label = "Analyst's specific question" if idioma == "en" else "Pregunta específica del analista"
        prompt += f"\n\n**{extra_label}:** {prompt_extra}"
    return prompt


def analizar_dispositivo(ip: str, id_escaneo: int, idioma_respuesta: str = 'es', prompt_extra: str = '') -> dict:
    """
    Genera o recupera del caché el análisis IA de un dispositivo.

    Returns:
        dict con:
          - analisis: texto del análisis (str)
          - modelo: modelo usado
          - desde_cache: bool
          - error: mensaje de error si falló (str o None)
    """
    from app.almacenamiento.repositorio import Repositorio
    repo = Repositorio()

    # ── 1. Verificar caché - omitir si hay prompt personalizado ─────────
    cached = None if prompt_extra else repo.obtener_analisis_ia(ip, id_escaneo, idioma_respuesta)
    if cached:
        logger.info(f"Análisis IA servido desde caché para {ip} (escaneo #{id_escaneo}, idioma={idioma_respuesta})")
        return {
            "analisis":     cached["analisis"],
            "modelo":       cached["modelo"],
            "desde_cache":  True,
            "generado_en":  cached["generado_en"],
            "error":        None,
        }

    # ── 2. Verificar configuración ────────────────────────────────────────
    api_key = repo.obtener_config("ia_api_key")
    if not api_key:
        return {
            "analisis":    None,
            "modelo":      None,
            "desde_cache": False,
            "error":       "no_configurada",
        }

    modelo = repo.obtener_config("ia_modelo", MODELO_DEFECTO)

    # ── 3. Obtener datos del dispositivo ──────────────────────────────────
    dispositivos = repo.obtener_dispositivos(id_escaneo)
    dispositivo = next((d for d in dispositivos if d["ip"] == ip), None)
    if not dispositivo:
        return {"analisis": None, "modelo": None,
                "desde_cache": False, "error": "dispositivo_no_encontrado"}

    vulnerabilidades = repo.obtener_vulnerabilidades(id_escaneo, ip=ip)
    puntuaciones = repo.obtener_puntuaciones(id_escaneo)
    puntuacion = next((p for p in puntuaciones if p["ip_dispositivo"] == ip), {})

    # ── 4. Llamar a la API ────────────────────────────────────────────────
    prompt_usuario = construir_prompt_usuario(dispositivo, vulnerabilidades,
                                              puntuacion, idioma_respuesta, prompt_extra)
    try:
        logger.info(f"Generando análisis IA para {ip} con modelo {modelo}")
        respuesta = requests.post(
            OPENROUTER_URL,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://github.com/nicsanchezr/iot-guardian",
                "X-Title": "IoT-Guardian",
            },
            json={
                "model": modelo,
                "messages": [
                    {"role": "system", "content": _prompt_sistema(idioma_respuesta)},
                    {"role": "user",   "content": prompt_usuario},
                ],
                "max_tokens": 1200,
                "temperature": 0.3,
            },
            timeout=TIMEOUT_API,
        )
        respuesta.raise_for_status()
        datos = respuesta.json()

        analisis = datos["choices"][0]["message"]["content"].strip()
        modelo_usado = datos.get("model", modelo)

    except requests.Timeout:
        logger.warning(f"Timeout al llamar a OpenRouter para {ip}")
        return {"analisis": None, "modelo": modelo,
                "desde_cache": False, "error": "timeout"}
    except requests.HTTPError as e:
        status = e.response.status_code if e.response else 0
        logger.warning(f"Error HTTP {status} al llamar a OpenRouter para {ip}")
        if status == 401:
            return {"analisis": None, "modelo": modelo,
                    "desde_cache": False, "error": "clave_invalida"}
        if status == 429:
            return {"analisis": None, "modelo": modelo,
                    "desde_cache": False, "error": "limite_alcanzado"}
        return {"analisis": None, "modelo": modelo,
                "desde_cache": False, "error": f"error_api_{status}"}
    except Exception as e:
        logger.error(f"Error inesperado al analizar {ip}: {e}")
        return {"analisis": None, "modelo": modelo,
                "desde_cache": False, "error": str(e)}

    # ── 5. Guardar en caché ───────────────────────────────────────────────
    repo.guardar_analisis_ia(ip, id_escaneo, modelo_usado, analisis, idioma_respuesta)
    logger.info(f"Análisis IA guardado en caché para {ip} (escaneo #{id_escaneo})")

    return {
        "analisis":     analisis,
        "modelo":       modelo_usado,
        "desde_cache":  False,
        "generado_en":  datetime.utcnow().isoformat(),
        "error":        None,
    }


def consultar_vulnerabilidad_especifica(ip: str, cve_id: str,
                                         descripcion: str,
                                         prompt_extra: str = "",
                                         idioma: str = "es") -> dict:
    ip          = ip or ""
    cve_id      = cve_id or ""
    descripcion = descripcion or ""
    prompt_extra = prompt_extra or ""
    idioma      = idioma or "es"
    # Normalizar parámetros por si llegan None
    ip          = ip or ""
    cve_id      = cve_id or ""
    descripcion = descripcion or ""
    prompt_extra = prompt_extra or ""
    idioma      = idioma or "es"
    """
    Genera un análisis enfocado en una vulnerabilidad específica.
    No usa caché - cada consulta es nueva (permite preguntas personalizadas).
    """
    from app.almacenamiento.repositorio import Repositorio
    repo = Repositorio()

    api_key = repo.obtener_config("ia_api_key")
    if not api_key:
        return {"analisis": None, "error": "no_configurada"}

    modelo = repo.obtener_config("ia_modelo", MODELO_DEFECTO)

    if idioma == "en":
        sys_prompt = """You are a cybersecurity expert. Analyze the specific vulnerability provided and give a concise, actionable response in English. Be direct and technical."""
        pregunta_base = f"""Analyze this specific vulnerability detected on device {ip}:

**ID:** {cve_id}
**Description:** {descripcion}

Provide:
1. What exactly is this vulnerability and how can it be exploited?
2. What is the real impact if exploited on an IoT device?
3. Specific remediation steps (concrete commands or configurations where possible)
4. How to verify it has been fixed?"""
    else:
        sys_prompt = """Eres un experto en ciberseguridad. Analiza la vulnerabilidad específica proporcionada y da una respuesta concisa y accionable en español. Sé directo y técnico."""
        pregunta_base = f"""Analiza esta vulnerabilidad específica detectada en el dispositivo {ip}:

**ID:** {cve_id}
**Descripción:** {descripcion}

Proporciona:
1. ¿Qué es exactamente esta vulnerabilidad y cómo se puede explotar?
2. ¿Cuál es el impacto real si se explota en un dispositivo IoT?
3. Pasos concretos de remediación (comandos o configuraciones específicas donde sea posible)
4. ¿Cómo verificar que ha sido corregida?"""

    # Si hay prompt personalizado, añadirlo
    if prompt_extra.strip():
        pregunta = pregunta_base + f"\n\n**Pregunta adicional del analista:** {prompt_extra.strip()}"
    else:
        pregunta = pregunta_base

    try:
        respuesta = requests.post(
            OPENROUTER_URL,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://github.com/nicsanchezr/iot-guardian",
                "X-Title": "IoT-Guardian",
            },
            json={
                "model": modelo,
                "messages": [
                    {"role": "system", "content": sys_prompt},
                    {"role": "user",   "content": pregunta},
                ],
                "max_tokens": 1500,
                "temperature": 0.3,
            },
            timeout=TIMEOUT_API,
        )
        respuesta.raise_for_status()
        datos = respuesta.json()
        analisis = datos["choices"][0]["message"]["content"].strip()
        return {"analisis": analisis, "modelo": datos.get("model", modelo), "error": None}
    except requests.Timeout:
        return {"analisis": None, "error": "timeout"}
    except requests.HTTPError as e:
        status = e.response.status_code if e.response else 0
        if status == 401: return {"analisis": None, "error": "clave_invalida"}
        if status == 429: return {"analisis": None, "error": "limite_alcanzado"}
        return {"analisis": None, "error": f"error_api_{status}"}
    except Exception as e:
        return {"analisis": None, "error": str(e)}
