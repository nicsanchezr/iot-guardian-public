"""
riesgo/motor.py - Motor de cálculo de puntuación de riesgo contextual

Modelo de puntuación con cuatro factores ponderados:
  - Factor técnico (40 %):    promedio ponderado de puntuaciones CVSS
  - Factor explotabilidad (20 %): presencia en KEV y probabilidad EPSS
  - Factor contextual (25 %): criticidad del tipo de dispositivo
  - Factor exposición (15 %): nivel de exposición de servicios inseguros

El resultado es una puntuación de 0 a 10 con nivel de riesgo asociado.
"""

import logging
from dataclasses import dataclass

from app.modelos import Dispositivo, Vulnerabilidad

logger = logging.getLogger(__name__)

# ── Niveles de riesgo ─────────────────────────────────────────────────────
NIVELES_RIESGO = [
    (9.0, "CRÍTICO"),
    (7.0, "ALTO"),
    (4.0, "MEDIO"),
    (0.0, "BAJO"),
]

# ── Peso de cada factor ───────────────────────────────────────────────────
PESO_TECNICO        = 0.40
PESO_EXPLOTABILIDAD = 0.20
PESO_CONTEXTUAL     = 0.25
PESO_EXPOSICION     = 0.15

# ── Puntuación de criticidad por tipo de dispositivo ─────────────────────
# Refleja el impacto potencial de un compromiso en la operación o seguridad
_CRITICIDAD_TIPO: dict[str, float] = {
    "dispositivo_medico":  10.0,   # Riesgo para la vida
    "sensor_industrial":    9.0,   # Impacto en infraestructura crítica
    "equipo_acceso":        8.5,   # Control de acceso físico
    "camara_ip":            7.5,   # Privacidad y vigilancia
    "router_gateway":       7.5,   # Punto de entrada a la red
    "nas":                  6.5,   # Almacenamiento de datos
    "servidor_linux":       6.0,
    "servidor_windows":     6.0,
    "equipo_red":           5.5,
    "impresora":            4.5,   # Impacto limitado
    "smart_tv":             4.0,
    "asistente_voz":        4.0,
    "equipo_usuario":       5.0,
    "desconocido":          5.0,   # Penalización por incertidumbre
}

# ── Puertos inseguros que aumentan el factor de exposición ────────────────
_PUERTOS_INSEGUROS = {23, 21, 1883, 47808, 5555}


@dataclass
class ResultadoPuntuacion:
    """Resultado del cálculo de puntuación de riesgo para un dispositivo."""
    puntuacion_total: float
    nivel_riesgo: str
    factor_tecnico: float
    factor_explotabilidad: float
    factor_contextual: float
    factor_exposicion: float
    numero_vulnerabilidades: int
    numero_en_kev: int

    def to_dict(self) -> dict:
        return {
            "puntuacion_total": round(self.puntuacion_total, 2),
            "nivel_riesgo": self.nivel_riesgo,
            "factores": {
                "tecnico": round(self.factor_tecnico, 2),
                "explotabilidad": round(self.factor_explotabilidad, 2),
                "contextual": round(self.factor_contextual, 2),
                "exposicion": round(self.factor_exposicion, 2),
            },
            "numero_vulnerabilidades": self.numero_vulnerabilidades,
            "numero_en_kev": self.numero_en_kev,
        }


class MotorRiesgo:
    """Calcula la puntuación de riesgo contextual de un dispositivo."""

    def calcular(
        self,
        dispositivo: Dispositivo,
        vulnerabilidades: list[Vulnerabilidad],
    ) -> ResultadoPuntuacion:
        """
        Calcula la puntuación de riesgo del dispositivo.

        Args:
            dispositivo: Dispositivo evaluado
            vulnerabilidades: Lista de vulnerabilidades detectadas

        Returns:
            ResultadoPuntuacion con la puntuación total y el desglose por factor
        """
        # ── Factor técnico ────────────────────────────────────────────────
        factor_tecnico = self._calcular_factor_tecnico(vulnerabilidades)

        # ── Factor de explotabilidad ──────────────────────────────────────
        factor_explotabilidad = self._calcular_factor_explotabilidad(vulnerabilidades)

        # ── Factor contextual ─────────────────────────────────────────────
        factor_contextual = self._calcular_factor_contextual(dispositivo)

        # ── Factor de exposición ──────────────────────────────────────────
        factor_exposicion = self._calcular_factor_exposicion(dispositivo)

        # ── Puntuación total ponderada ────────────────────────────────────
        puntuacion_total = (
            factor_tecnico        * PESO_TECNICO +
            factor_explotabilidad * PESO_EXPLOTABILIDAD +
            factor_contextual     * PESO_CONTEXTUAL +
            factor_exposicion     * PESO_EXPOSICION
        )
        puntuacion_total = min(10.0, max(0.0, puntuacion_total))

        nivel = self._determinar_nivel(puntuacion_total)
        numero_en_kev = sum(1 for v in vulnerabilidades if v.en_catalogo_kev)

        logger.debug(
            f"{dispositivo.ip} - Puntuación: {puntuacion_total:.2f} ({nivel}) | "
            f"T:{factor_tecnico:.1f} E:{factor_explotabilidad:.1f} "
            f"C:{factor_contextual:.1f} Ex:{factor_exposicion:.1f}"
        )

        return ResultadoPuntuacion(
            puntuacion_total=puntuacion_total,
            nivel_riesgo=nivel,
            factor_tecnico=factor_tecnico,
            factor_explotabilidad=factor_explotabilidad,
            factor_contextual=factor_contextual,
            factor_exposicion=factor_exposicion,
            numero_vulnerabilidades=len(vulnerabilidades),
            numero_en_kev=numero_en_kev,
        )

    def _calcular_factor_tecnico(self, vulns: list[Vulnerabilidad]) -> float:
        """
        Promedio ponderado de puntuaciones CVSS.
        Solo considera CVEs activos - los legacy no afectan la puntuación.
        """
        if not vulns:
            return 0.0

        # Excluir CVEs legacy del cálculo de riesgo
        vulns_activas = [v for v in vulns if v.tipo not in ("cve_legacy", "aviso_generico")]
        if not vulns_activas:
            return 0.0

        cvss_scores = [v.puntuacion_cvss for v in vulns_activas if v.puntuacion_cvss > 0]
        if not cvss_scores:
            return 0.0

        # Promedio ponderado: dar más peso a las puntuaciones más altas
        cvss_scores.sort(reverse=True)
        pesos = [1 / (i + 1) for i in range(len(cvss_scores))]
        suma_pesos = sum(pesos)
        promedio_ponderado = sum(s * p for s, p in zip(cvss_scores, pesos)) / suma_pesos

        return min(10.0, promedio_ponderado)

    def _calcular_factor_explotabilidad(self, vulns: list[Vulnerabilidad]) -> float:
        """
        Combina presencia en KEV y probabilidad EPSS.
        Solo considera CVEs activos - los legacy no afectan la puntuación.
        """
        vulns_activas = [v for v in vulns if v.tipo not in ("cve_legacy", "aviso_generico")]
        if not vulns_activas:
            return 0.0

        # Bonus por presencia en KEV
        en_kev = [v for v in vulns_activas if v.en_catalogo_kev]
        if en_kev:
            # Explotación activa confirmada: factor elevado
            return min(10.0, 7.0 + len(en_kev) * 1.0)

        # Sin KEV: usar la probabilidad EPSS más alta
        epss_max = max((v.probabilidad_epss for v in vulns_activas), default=0.0)
        return epss_max * 10.0  # Escalar de [0,1] a [0,10]

    def _calcular_factor_contextual(self, dispositivo: Dispositivo) -> float:
        """
        Criticidad del tipo de dispositivo según su función.
        Refleja el impacto potencial de un compromiso.
        """
        return _CRITICIDAD_TIPO.get(
            dispositivo.tipo_dispositivo,
            _CRITICIDAD_TIPO["desconocido"]
        )

    def _calcular_factor_exposicion(self, dispositivo: Dispositivo) -> float:
        """
        Nivel de exposición basado en servicios inseguros activos.
        Combina puertos inseguros conocidos y ausencia de cifrado.
        """
        puertos_s = set(dispositivo.puertos_abiertos)
        puertos_inseguros_activos = puertos_s & _PUERTOS_INSEGUROS

        if not puertos_inseguros_activos and not dispositivo.puertos_abiertos:
            return 0.0

        # Puntuación base: proporción de puertos inseguros sobre total
        if dispositivo.puertos_abiertos:
            ratio = len(puertos_inseguros_activos) / len(dispositivo.puertos_abiertos)
        else:
            ratio = 0.0

        # Penalización adicional por Telnet (23), que es el más crítico
        bonus_telnet = 3.0 if 23 in puertos_inseguros_activos else 0.0

        return min(10.0, ratio * 7.0 + bonus_telnet)

    @staticmethod
    def _determinar_nivel(puntuacion: float) -> str:
        """Determina el nivel de riesgo a partir de la puntuación total."""
        for umbral, nivel in NIVELES_RIESGO:
            if puntuacion >= umbral:
                return nivel
        return "BAJO"
