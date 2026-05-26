"""
modelos.py - Estructuras de datos centrales de IoT-Guardian

Define las clases que representan los conceptos principales del sistema:
Dispositivo y Vulnerabilidad. Se usan en todos los módulos.
"""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class Dispositivo:
    """Representa un dispositivo IoT descubierto en la red."""

    # Identificación en la red
    ip: str
    mac: str = ""
    nombre_equipo: str = ""

    # Clasificación
    fabricante: str = ""
    tipo_dispositivo: str = "desconocido"
    sistema_operativo: str = ""

    # Servicios expuestos
    puertos_abiertos: list = field(default_factory=list)
    servicios: list = field(default_factory=list)

    # Metadatos
    primera_vez_visto: Optional[datetime] = None
    ultima_vez_visto: Optional[datetime] = None
    id_escaneo: Optional[int] = None

    # Puntuación de riesgo (calculada por el motor de riesgo)
    puntuacion_riesgo: Optional[float] = None
    nivel_riesgo: Optional[str] = None

    def __post_init__(self):
        if self.primera_vez_visto is None:
            self.primera_vez_visto = datetime.utcnow()
        if self.ultima_vez_visto is None:
            self.ultima_vez_visto = datetime.utcnow()

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "nombre_equipo": self.nombre_equipo,
            "fabricante": self.fabricante,
            "tipo_dispositivo": self.tipo_dispositivo,
            "sistema_operativo": self.sistema_operativo,
            "puertos_abiertos": self.puertos_abiertos,
            "servicios": self.servicios,
            "primera_vez_visto": self.primera_vez_visto.isoformat() if self.primera_vez_visto else None,
            "ultima_vez_visto": self.ultima_vez_visto.isoformat() if self.ultima_vez_visto else None,
            "puntuacion_riesgo": self.puntuacion_riesgo,
            "nivel_riesgo": self.nivel_riesgo,
        }


@dataclass
class Vulnerabilidad:
    """Representa una vulnerabilidad detectada en un dispositivo."""

    # Identificación
    id_cve: str
    ip_dispositivo: str

    # Métricas de severidad técnica
    puntuacion_cvss: float = 0.0
    version_cvss: str = "3.1"
    vector_cvss: str = ""

    # Métricas de explotabilidad
    probabilidad_epss: float = 0.0      # 0.0–1.0
    en_catalogo_kev: bool = False        # Explotación activa confirmada

    # Descripción
    descripcion: str = ""
    referencias: list = field(default_factory=list)

    # Tipo (CVE conocido o problema de configuración local)
    tipo: str = "cve"  # "cve" | "configuracion"

    # Metadatos
    fecha_publicacion: Optional[str] = None
    fecha_deteccion: Optional[datetime] = None

    def __post_init__(self):
        if self.fecha_deteccion is None:
            self.fecha_deteccion = datetime.utcnow()

    def to_dict(self) -> dict:
        return {
            "id_cve": self.id_cve,
            "ip_dispositivo": self.ip_dispositivo,
            "puntuacion_cvss": self.puntuacion_cvss,
            "version_cvss": self.version_cvss,
            "probabilidad_epss": self.probabilidad_epss,
            "en_catalogo_kev": self.en_catalogo_kev,
            "descripcion": self.descripcion,
            "tipo": self.tipo,
            "fecha_deteccion": self.fecha_deteccion.isoformat() if self.fecha_deteccion else None,
        }
