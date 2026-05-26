"""
vulnerabilidades/configuraciones.py - Detector de configuraciones inseguras

Verifica problemas de configuración documentados en la literatura de seguridad IoT
(basado en OWASP IoT Top 10 y guías de buenas prácticas ENISA).
No requiere acceso a fuentes externas - usa una base de conocimiento local.
"""

import logging
from dataclasses import dataclass, field
from typing import Callable

from app.modelos import Vulnerabilidad

logger = logging.getLogger(__name__)


@dataclass
class ResultadoConfiguracion:
    """Resultado de la detección de configuraciones inseguras."""
    problemas: list[dict] = field(default_factory=list)

    def apply(self, ip_dispositivo: str) -> list[Vulnerabilidad]:
        """Convierte los problemas detectados en objetos Vulnerabilidad."""
        return [
            Vulnerabilidad(
                id_cve=p["id"],
                ip_dispositivo=ip_dispositivo,
                puntuacion_cvss=p["cvss_estimado"],
                descripcion=p["descripcion"],
                tipo="configuracion",
            )
            for p in self.problemas
        ]


# ── Base de configuraciones inseguras conocidas ───────────────────────────
# Cada regla tiene: id, descripción, CVSS estimado, función de detección
_REGLAS: list[dict] = [
    {
        "id": "IOT-CFG-001",
        "descripcion": (
            "Servicio Telnet expuesto (puerto 23). Telnet transmite credenciales "
            "y datos en texto plano, sin cifrado. Crítico en dispositivos IoT donde "
            "es frecuente el uso de credenciales por defecto (OWASP IoT I1, I3)."
        ),
        "cvss_estimado": 9.8,
        "detectar": lambda puertos, servicios, tipo: 23 in puertos,
    },
    {
        "id": "IOT-CFG-002",
        "descripcion": (
            "Servicio FTP expuesto sin cifrado (puerto 21). FTP transmite credenciales "
            "en texto plano. En dispositivos IoT suele dar acceso al sistema de archivos "
            "del firmware (OWASP IoT I3)."
        ),
        "cvss_estimado": 7.5,
        "detectar": lambda puertos, servicios, tipo: 21 in puertos,
    },
    {
        "id": "IOT-CFG-003",
        "descripcion": (
            "Interfaz HTTP sin cifrar expuesta en dispositivo IoT (puerto 80 u 8080). "
            "Las credenciales de acceso al panel de administración se transmiten en "
            "texto plano, susceptibles de intercepción (OWASP IoT I3)."
        ),
        "cvss_estimado": 6.5,
        "detectar": lambda puertos, servicios, tipo: (
            bool(set(puertos) & {80, 8080, 8008}) and
            tipo not in ("servidor_linux", "servidor_windows", "equipo_usuario")
        ),
    },
    {
        "id": "IOT-CFG-004",
        "descripcion": (
            "Corredor MQTT sin cifrado expuesto (puerto 1883). El protocolo MQTT sin TLS "
            "permite interceptar mensajes de telemetría y, en algunos casos, inyectar "
            "comandos al dispositivo (OWASP IoT I2, I3)."
        ),
        "cvss_estimado": 8.1,
        "detectar": lambda puertos, servicios, tipo: 1883 in puertos,
    },
    {
        "id": "IOT-CFG-005",
        "descripcion": (
            "Flujo RTSP de cámara accesible sin autenticación aparente (puerto 554). "
            "Los flujos de video sin autenticación pueden ser accedidos por cualquier "
            "equipo en la red (OWASP IoT I1)."
        ),
        "cvss_estimado": 7.5,
        "detectar": lambda puertos, servicios, tipo: (
            554 in puertos and tipo == "camara_ip"
        ),
    },
    {
        "id": "IOT-CFG-006",
        "descripcion": (
            "Puerto de depuración ADB expuesto (puerto 5555). El Android Debug Bridge "
            "en modo red permite acceso completo al sistema sin autenticación en "
            "muchos dispositivos IoT basados en Android (smart TV, cajas multimedia)."
        ),
        "cvss_estimado": 9.8,
        "detectar": lambda puertos, servicios, tipo: 5555 in puertos,
    },
    {
        "id": "IOT-CFG-007",
        "descripcion": (
            "Protocolo BACnet expuesto (puerto 47808). BACnet es un protocolo de "
            "automatización de edificios que raramente implementa autenticación. "
            "Su exposición puede permitir leer o modificar sistemas de climatización, "
            "acceso y seguridad física (OWASP IoT I2)."
        ),
        "cvss_estimado": 8.6,
        "detectar": lambda puertos, servicios, tipo: 47808 in puertos,
    },
]


def detectar_configuraciones_inseguras(
    puertos: list[int],
    servicios: list[dict],
    tipo_dispositivo: str,
) -> ResultadoConfiguracion:
    """
    Aplica todas las reglas de configuración al conjunto de puertos y servicios
    del dispositivo.

    Args:
        puertos: Lista de puertos abiertos detectados
        servicios: Lista de servicios detectados con nombre, producto, versión
        tipo_dispositivo: Tipo clasificado del dispositivo

    Returns:
        ResultadoConfiguracion con la lista de problemas detectados
    """
    resultado = ResultadoConfiguracion()

    for regla in _REGLAS:
        try:
            detectado = regla["detectar"](puertos, servicios, tipo_dispositivo)
            if detectado:
                resultado.problemas.append({
                    "id": regla["id"],
                    "descripcion": regla["descripcion"],
                    "cvss_estimado": regla["cvss_estimado"],
                })
                logger.debug(f"Configuración insegura detectada: {regla['id']}")
        except Exception as e:
            logger.warning(f"Error evaluando regla {regla['id']}: {e}")

    return resultado
