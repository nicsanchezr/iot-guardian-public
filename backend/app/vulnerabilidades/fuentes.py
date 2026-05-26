"""
vulnerabilidades/fuentes.py - Clientes para fuentes de inteligencia abiertas

Implementa clientes para:
  - NVD (NIST): base de datos de CVEs con puntuación CVSS
  - EPSS (FIRST): probabilidad de explotación activa
  - KEV (CISA): catálogo de vulnerabilidades con explotación confirmada

Incluye caché en memoria para respetar los límites de peticiones de cada servicio.
"""

import json
import logging
import os
import time
from functools import lru_cache
from pathlib import Path
from typing import Optional

import requests

logger = logging.getLogger(__name__)

# ── Configuración de las fuentes ──────────────────────────────────────────
NVD_BASE_URL   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_BASE_URL  = "https://api.first.org/data/v1/epss"
KEV_URL        = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Pausa entre peticiones a NVD para respetar el límite del servicio
# Sin API key: 6 s (5 peticiones/30 s). Con API key: 0.6 s (50 peticiones/30 s)
_NVD_PAUSA_SIN_KEY = 6.0
_NVD_PAUSA_CON_KEY = 0.6

_kev_cache: Optional[set] = None   # CVEs en KEV cargados en memoria




def _obtener_nvd_api_key() -> str:
    """Lee la API key de NVD: primero de la BD, luego de variable de entorno."""
    try:
        from app.almacenamiento.repositorio import Repositorio
        key_bd = Repositorio().obtener_config("nvd_api_key", "")
        if key_bd:
            return key_bd
    except Exception:
        pass
    return os.getenv("NVD_API_KEY", "")


def _cabeceras_nvd() -> dict:
    cabeceras = {"Accept": "application/json"}
    api_key = _obtener_nvd_api_key()
    if api_key:
        cabeceras["apiKey"] = api_key
    return cabeceras


def _obtener_pausa_nvd() -> float:
    return _NVD_PAUSA_CON_KEY if _obtener_nvd_api_key() else _NVD_PAUSA_SIN_KEY


# ── NVD ───────────────────────────────────────────────────────────────────

def buscar_cves_por_producto(fabricante: str, producto: str,
                              max_resultados: int = 10,
                              anio_minimo: int = 2015) -> list[dict]:
    """
    Busca CVEs en NVD filtrando por fabricante y producto.

    Args:
        fabricante: Nombre del fabricante (e.g. 'hikvision')
        producto: Nombre del producto o tipo genérico (e.g. 'ip_camera')
        max_resultados: Número máximo de CVEs a devolver
        anio_minimo: Año mínimo de publicación (descarta CVEs históricos)

    Returns:
        Lista de dicts con id_cve, puntuacion_cvss, vector, descripcion
    """
    params = {
        "keywordSearch": f"{fabricante} {producto}".strip(),
        "resultsPerPage": max_resultados,
        "noRejected": "",
    }

    for intento in range(3):
        try:
            time.sleep(_obtener_pausa_nvd())
            respuesta = requests.get(
                NVD_BASE_URL,
                params=params,
                headers=_cabeceras_nvd(),
                timeout=60,
            )
            respuesta.raise_for_status()
            datos = respuesta.json()
            break  # Exito, salir del loop
        except requests.Timeout:
            espera = 10 * (intento + 1)
            logger.warning(f"Timeout NVD para {fabricante}/{producto} (intento {intento+1}/3), reintentando en {espera}s...")
            time.sleep(espera)
            if intento == 2:
                logger.warning(f"NVD no respondio tras 3 intentos para {fabricante}/{producto}, omitiendo")
                return []
            continue
        except requests.RequestException as e:
            logger.warning(f"Error consultando NVD para {fabricante}/{producto}: {e}")
            return []
    else:
        return []

    cves = []
    for item in datos.get("vulnerabilities", []):
        cve_data = item.get("cve", {})
        cve_id = cve_data.get("id", "")

        # Extraer puntuación CVSS (preferir v3.1, luego v3.0, luego v2)
        puntuacion, vector, version = _extraer_cvss(cve_data)

        # Extraer descripción en español si existe, sino inglés
        descripcion = _extraer_descripcion(cve_data)

        cves.append({
            "id_cve": cve_id,
            "puntuacion_cvss": puntuacion,
            "version_cvss": version,
            "vector_cvss": vector,
            "descripcion": descripcion,
        })

    return cves


def _extraer_cvss(cve_data: dict) -> tuple[float, str, str]:
    """Extrae la puntuación CVSS de mayor versión disponible."""
    metricas = cve_data.get("metrics", {})

    for version, clave in [("3.1", "cvssMetricV31"),
                             ("3.0", "cvssMetricV30"),
                             ("2.0", "cvssMetricV2")]:
        if clave in metricas and metricas[clave]:
            m = metricas[clave][0]["cvssData"]
            return (
                m.get("baseScore", 0.0),
                m.get("vectorString", ""),
                version,
            )

    return 0.0, "", "desconocida"


def _extraer_descripcion(cve_data: dict) -> str:
    """Extrae la descripción del CVE (preferencia por español, luego inglés)."""
    descripciones = cve_data.get("descriptions", [])
    for d in descripciones:
        if d.get("lang") == "es":
            return d.get("value", "")
    for d in descripciones:
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


# ── EPSS ──────────────────────────────────────────────────────────────────

def obtener_probabilidad_epss(id_cve: str) -> float:
    """
    Consulta la probabilidad de explotación activa de un CVE según EPSS.

    Returns:
        Probabilidad entre 0.0 y 1.0 (0 si no está disponible)
    """
    try:
        time.sleep(0.5)  # Pausa por cortesía al servicio
        respuesta = requests.get(
            EPSS_BASE_URL,
            params={"cve": id_cve},
            timeout=15,
        )
        respuesta.raise_for_status()
        datos = respuesta.json()

        if datos.get("data"):
            return float(datos["data"][0].get("epss", 0.0))

    except (requests.RequestException, ValueError, KeyError) as e:
        logger.debug(f"No se pudo obtener EPSS para {id_cve}: {e}")

    return 0.0


def obtener_probabilidades_epss_lote(ids_cve: list[str]) -> dict[str, float]:
    """
    Consulta EPSS para múltiples CVEs en una sola petición.
    Más eficiente que consultar uno a uno.

    Returns:
        Diccionario {id_cve: probabilidad}
    """
    if not ids_cve:
        return {}

    try:
        respuesta = requests.get(
            EPSS_BASE_URL,
            params={"cve": ",".join(ids_cve)},
            timeout=30,
        )
        respuesta.raise_for_status()
        datos = respuesta.json()

        return {
            item["cve"]: float(item.get("epss", 0.0))
            for item in datos.get("data", [])
        }

    except (requests.RequestException, ValueError) as e:
        logger.warning(f"Error consultando EPSS en lote: {e}")
        return {}


# ── KEV ───────────────────────────────────────────────────────────────────

def cargar_catalogo_kev() -> set[str]:
    """
    Descarga y carga en memoria el catálogo KEV de CISA.
    Usa caché en memoria para evitar descargas repetidas durante la sesión.

    Returns:
        Conjunto de IDs de CVE presentes en el catálogo KEV
    """
    global _kev_cache

    if _kev_cache is not None:
        return _kev_cache

    try:
        logger.info("Descargando catálogo KEV desde CISA...")
        respuesta = requests.get(KEV_URL, timeout=30)
        respuesta.raise_for_status()
        datos = respuesta.json()

        _kev_cache = {
            v["cveID"]
            for v in datos.get("vulnerabilities", [])
        }
        logger.info(f"Catálogo KEV cargado: {len(_kev_cache)} entradas")

    except (requests.RequestException, KeyError) as e:
        logger.warning(f"No se pudo cargar el catálogo KEV: {e}. Se usará conjunto vacío.")
        _kev_cache = set()

    return _kev_cache


def esta_en_kev(id_cve: str) -> bool:
    """Verifica si un CVE está en el catálogo de explotación activa confirmada."""
    return id_cve in cargar_catalogo_kev()
