"""
vulnerabilidades/evaluador.py - Evaluación de vulnerabilidades por dispositivo

Correlaciona cada dispositivo con:
  1. CVEs conocidos (desde NVD, enriquecidos con EPSS y KEV)
  2. Problemas de configuración insegura (base de conocimiento local)
"""

import logging
from typing import Optional

from app.modelos import Dispositivo, Vulnerabilidad
from app.descubrimiento.clasificador import TIPOS
from app.vulnerabilidades.fuentes import (
    buscar_cves_por_producto,
    obtener_probabilidades_epss_lote,
    esta_en_kev,
)
from app.vulnerabilidades.configuraciones import detectar_configuraciones_inseguras

logger = logging.getLogger(__name__)


class EvaluadorVulnerabilidades:
    """
    Evalúa las vulnerabilidades de un dispositivo consultando fuentes
    de inteligencia abiertas y una base de configuraciones inseguras local.
    """

    # Términos de búsqueda genéricos por tipo de dispositivo
    # Se usan cuando no se conoce el fabricante específico
    _TERMINOS_POR_TIPO: dict[str, str] = {
        "camara_ip":          "ip camera surveillance",
        "router_gateway":     "router gateway firmware",
        "impresora":          "network printer",
        "nas":                "network attached storage",
        "dispositivo_medico": "medical iot device",
        "sensor_industrial":  "industrial iot sensor scada",
        "smart_tv":           "smart tv firmware",
        "equipo_red":         "network device embedded",
        "servidor_linux":     "linux server",
        "servidor_windows":   "windows server",
    }

    def evaluar(self, dispositivo: Dispositivo) -> list[Vulnerabilidad]:
        """
        Evalúa las vulnerabilidades de un dispositivo.

        Args:
            dispositivo: Dispositivo a evaluar

        Returns:
            Lista de Vulnerabilidad encontradas (CVEs + configuraciones inseguras)
        """
        logger.info(f"Evaluando vulnerabilidades para {dispositivo.ip} "
                    f"({dispositivo.tipo_dispositivo})")

        vulnerabilidades = []

        # 1. Buscar CVEs por fabricante y tipo de dispositivo
        cves_raw = self._buscar_cves(dispositivo)

        if cves_raw:
            # 2. Enriquecer con EPSS en lote (una sola petición para todos los CVEs)
            ids_cve = [c["id_cve"] for c in cves_raw]
            probabilidades_epss = obtener_probabilidades_epss_lote(ids_cve)

            # 3. Verificar KEV y construir objetos Vulnerabilidad
            catalogo_kev = set()  # Cargado una vez fuera del bucle si hay muchos CVEs
            if ids_cve:
                from app.vulnerabilidades.fuentes import cargar_catalogo_kev
                catalogo_kev = cargar_catalogo_kev()

            for cve in cves_raw:
                epss = probabilidades_epss.get(cve["id_cve"], 0.0)
                en_kev = cve["id_cve"] in catalogo_kev
                cvss  = cve.get("puntuacion_cvss", 0.0)

                # ── Clasificación activo vs. legacy ───────────────────────
                # Un CVE se considera ACTIVO si cumple al menos una de:
                #   - Está en KEV (explotación activa confirmada)
                #   - EPSS ≥ 0.1% (probabilidad real de explotación)
                #   - CVSS ≥ 9.0 y año ≥ 2015 (crítico y relativamente reciente)
                # El resto se marca como LEGACY: aparece en el reporte pero
                # no contribuye a la puntuación de riesgo del dispositivo.
                anio_cve = 0
                try:
                    anio_cve = int(cve["id_cve"].split("-")[1])
                except (IndexError, ValueError):
                    pass

                # Reglas de clasificación activo vs. legacy:
                # - En KEV: siempre activo (explotación confirmada hoy)
                # - Año >= 2010 y EPSS >= 0.1%: activo (relativamente reciente y explotado)
                # - Año >= 2015 y CVSS >= 9.0 y EPSS >= 0.05%: activo (crítico y con algo de probabilidad)
                # - Todo lo demás: legacy (referencia histórica, no afecta puntuación)
                es_activo = (
                    en_kev or
                    (anio_cve >= 2010 and epss >= 0.001) or
                    (anio_cve >= 2015 and cvss >= 9.0 and epss >= 0.0005) or
                    (anio_cve >= 2024 and cvss >= 7.0)
                )

                vuln = Vulnerabilidad(
                    id_cve=cve["id_cve"],
                    ip_dispositivo=dispositivo.ip,
                    puntuacion_cvss=cvss,
                    version_cvss=cve.get("version_cvss", ""),
                    vector_cvss=cve.get("vector_cvss", ""),
                    probabilidad_epss=epss,
                    en_catalogo_kev=en_kev,
                    descripcion=cve.get("descripcion", ""),
                    tipo="cve" if es_activo else "cve_legacy",
                )
                vulnerabilidades.append(vuln)

        # 4. Si no hay fabricante identificado, añadir aviso de resultados genéricos
        #    El aviso no afecta la puntuación - es informativo para el operador
        _fab = dispositivo.fabricante
        _fab_desconocido = not _fab or _fab in ("Desconocido", "")
        if _fab_desconocido and cves_raw:
            aviso = Vulnerabilidad(
                id_cve="IOT-GEN-001",
                ip_dispositivo=dispositivo.ip,
                puntuacion_cvss=0.0,
                descripcion=dispositivo.tipo_dispositivo,  # Se usa como clave de tipo en la plantilla
                tipo="aviso_generico",
            )
            vulnerabilidades.insert(0, aviso)

        # 5. Detectar problemas de configuración insegura (base local)
        problemas_config = detectar_configuraciones_inseguras(
            puertos=dispositivo.puertos_abiertos,
            servicios=dispositivo.servicios,
            tipo_dispositivo=dispositivo.tipo_dispositivo,
        )
        vulnerabilidades.extend(problemas_config.apply(dispositivo.ip))

        logger.info(f"Vulnerabilidades encontradas para {dispositivo.ip}: "
                    f"{len(vulnerabilidades)} "
                    f"({sum(1 for v in vulnerabilidades if v.tipo == 'cve')} CVEs, "
                    f"{sum(1 for v in vulnerabilidades if v.tipo == 'configuracion')} configuración)")

        return vulnerabilidades

    # Normalización de productos detectados por Nmap a términos NVD
    _NORMALIZAR_PRODUCTO = {
        "apache":           "Apache httpd",
        "apache httpd":     "Apache httpd",
        "nginx":            "nginx",
        "openssh":          "OpenSSH",
        "openssl":          "OpenSSL",
        "iis":              "Microsoft IIS",
        "microsoft iis":    "Microsoft IIS",
        "mysql":            "MySQL",
        "mariadb":          "MariaDB",
        "postgresql":       "PostgreSQL",
        "mongodb":          "MongoDB",
        "redis":            "Redis",
        "elasticsearch":    "Elasticsearch",
        "tomcat":           "Apache Tomcat",
        "apache tomcat":    "Apache Tomcat",
        "vsftpd":           "vsftpd",
        "proftpd":          "ProFTPD",
        "samba":            "Samba",
        "docker":           "Docker",
        "python":           "Python",
        "node.js":          "Node.js",
        "ruby":             "Ruby on Rails",
        "php":              "PHP",
    }

    def _normalizar_producto(self, producto: str) -> str:
        """Normaliza el nombre de producto de Nmap para mejorar la búsqueda en NVD."""
        clave = producto.lower().strip()
        for patron, normalizado in self._NORMALIZAR_PRODUCTO.items():
            if patron in clave:
                return normalizado
        # Capitalizar primera letra si no está en el mapa
        return producto.strip().title() if producto.strip() else ""

    def _buscar_cves_por_servicios(self, servicios: list[dict]) -> list[dict]:
        """
        Nivel 1: búsqueda de CVEs usando los banners de servicio detectados por Nmap.
        Para cada servicio con producto+versión detectados, realiza una búsqueda
        específica en NVD más precisa que la búsqueda genérica por tipo de dispositivo.
        """
        resultados_servicios = []
        vistos = set()

        for svc in servicios:
            producto_raw = svc.get("producto", "").strip()
            version_raw  = svc.get("version", "").strip()

            # Solo procesar si Nmap detectó el producto
            if not producto_raw or len(producto_raw) < 3:
                continue

            producto_norm = self._normalizar_producto(producto_raw)
            if not producto_norm:
                continue

            # Evitar búsquedas duplicadas del mismo producto
            clave_busqueda = f"{producto_norm}:{version_raw[:10]}"
            if clave_busqueda in vistos:
                continue
            vistos.add(clave_busqueda)

            logger.debug(f"Buscando CVEs por servicio detectado: {producto_norm} {version_raw}")

            # Búsqueda con producto + versión (más precisa)
            if version_raw:
                r = buscar_cves_por_producto(
                    fabricante=producto_norm,
                    producto=version_raw.split(".")[0] if "." in version_raw else version_raw,
                    max_resultados=8,
                )
                resultados_servicios.extend(r)

            # Búsqueda con solo el producto (más amplia)
            r2 = buscar_cves_por_producto(
                fabricante=producto_norm,
                producto="",
                max_resultados=8,
            )
            resultados_servicios.extend(r2)

        # Deduplicar por CVE ID
        vistos_cve = set()
        deduplicados = []
        for cve in resultados_servicios:
            cve_id = cve.get("id_cve", "")
            if cve_id not in vistos_cve:
                vistos_cve.add(cve_id)
                deduplicados.append(cve)

        return deduplicados

    def _buscar_cves(self, dispositivo: Dispositivo) -> list[dict]:
        """
        Construye los términos de búsqueda y consulta NVD.

        Estrategia en dos niveles:
          Nivel 1 (prioritario): búsqueda por servicios detectados por Nmap
                                 (producto + versión del banner).
          Nivel 2 (fallback):    búsqueda genérica por fabricante + tipo de dispositivo.

        Los resultados de ambos niveles se combinan y deduplicam.
        """
        fabricante = dispositivo.fabricante
        if fabricante in ("Desconocido", "", None):
            fabricante = ""

        termino_tipo = self._TERMINOS_POR_TIPO.get(
            dispositivo.tipo_dispositivo, "iot device"
        )

        resultados = []

        # ── Nivel 1: búsqueda por banners de servicio (Nmap -sV) ──────────
        servicios = dispositivo.servicios or []
        servicios_con_banner = [
            s for s in servicios if s.get("producto", "").strip()
        ]
        if servicios_con_banner:
            logger.info(
                f"Búsqueda por banners de servicio para {dispositivo.ip}: "
                f"{len(servicios_con_banner)} servicios con producto detectado"
            )
            resultados_svc = self._buscar_cves_por_servicios(servicios_con_banner)
            resultados.extend(resultados_svc)
            logger.info(f"  -> {len(resultados_svc)} CVEs encontrados por servicio")

        # ── Nivel 2 (fallback): búsqueda genérica por tipo ───────────────
        # Si el tipo es desconocido y ya hay resultados por banners, omitir el fallback
        # genérico para evitar ruido de CVEs no relacionados con el dispositivo real.
        tipo_conocido = dispositivo.tipo_dispositivo not in ("desconocido", "", None)
        hay_resultados_banner = len(resultados) > 0

        if not (not tipo_conocido and hay_resultados_banner):
            if fabricante:
                r = buscar_cves_por_producto(
                    fabricante=fabricante,
                    producto=termino_tipo,
                    max_resultados=15,
                )
                if not r:
                    r = buscar_cves_por_producto(
                        fabricante=termino_tipo,
                        producto="",
                        max_resultados=10,
                    )
            else:
                # Solo buscar por tipo genérico si el tipo es conocido y específico
                if tipo_conocido:
                    r = buscar_cves_por_producto(
                        fabricante=termino_tipo,
                        producto="",
                        max_resultados=15,
                    )
                else:
                    r = []
            resultados.extend(r)
        else:
            logger.info(
                f"Tipo desconocido con {len(resultados)} CVEs por banner - "
                f"omitiendo búsqueda genérica para evitar ruido"
            )

        # Deduplicar combinación de ambos niveles
        vistos = set()
        deduplicados = []
        for cve in resultados:
            cve_id = cve.get("id_cve", "")
            if cve_id not in vistos:
                vistos.add(cve_id)
                deduplicados.append(cve)

        return deduplicados
