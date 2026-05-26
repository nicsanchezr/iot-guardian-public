"""
tareas/cola.py - Definición de tareas asíncronas con Celery

Las tareas de larga duración (escaneos de red) se ejecutan en un proceso
separado (trabajador asíncrono) para no bloquear la interfaz web.
"""

import logging
import os
from datetime import datetime

from celery import Celery

from app.descubrimiento import EscanerRed
from app.vulnerabilidades.evaluador import EvaluadorVulnerabilidades
from app.riesgo.motor import MotorRiesgo
from app.almacenamiento.repositorio import Repositorio

logger = logging.getLogger(__name__)

# ── Configuración de Celery ───────────────────────────────────────────────
cola = Celery(
    "iot_guardian",
    broker=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
    backend=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
)

cola.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    # Tiempo máximo de ejecución de un escaneo: 30 minutos
    task_time_limit=1800,
    task_soft_time_limit=1500,
)


@cola.task(bind=True, name="tareas.ejecutar_escaneo")
def ejecutar_escaneo(self, id_escaneo: int, rango_cidr: str) -> dict:
    """
    Tarea principal: ejecuta el ciclo completo de análisis de una red.

    Fases:
      1. Descubrimiento activo de dispositivos
      2. Evaluación de vulnerabilidades por dispositivo
      3. Cálculo de puntuación de riesgo
      4. Persistencia de resultados en almacenamiento a largo plazo

    Args:
        id_escaneo: ID del registro de escaneo en la base de datos
        rango_cidr: Rango de red a escanear (e.g. '192.168.1.0/24')

    Returns:
        Diccionario con el resumen del escaneo
    """
    repo = Repositorio()

    try:
        logger.info(f"[Escaneo #{id_escaneo}] Iniciando en {rango_cidr}")
        repo.actualizar_estado_escaneo(id_escaneo, "en_progreso")

        # ── Fase 1: Descubrimiento activo ─────────────────────────────
        self.update_state(state="PROGRESS",
                          meta={"fase": "descubrimiento", "progreso": 10})

        escaner = EscanerRed()
        dispositivos = escaner.escanear(rango_cidr, id_escaneo)

        logger.info(f"[Escaneo #{id_escaneo}] Descubrimiento: {len(dispositivos)} dispositivos")
        repo.guardar_dispositivos(dispositivos, id_escaneo)

        # ── Fase 2: Evaluación de vulnerabilidades ───────────────────
        evaluador = EvaluadorVulnerabilidades()
        motor_riesgo = MotorRiesgo()
        total = len(dispositivos)

        for i, dispositivo in enumerate(dispositivos, 1):
            progreso = 10 + int((i / total) * 70) if total else 80
            self.update_state(
                state="PROGRESS",
                meta={
                    "fase": "vulnerabilidades",
                    "progreso": progreso,
                    "dispositivo_actual": dispositivo.ip,
                    "procesados": i,
                    "total": total,
                }
            )

            # Evaluar vulnerabilidades
            vulnerabilidades = evaluador.evaluar(dispositivo)
            repo.guardar_vulnerabilidades(vulnerabilidades, id_escaneo)

            # ── Fase 3: Puntuación de riesgo ──────────────────────────
            resultado_riesgo = motor_riesgo.calcular(dispositivo, vulnerabilidades)
            repo.guardar_puntuacion(dispositivo.ip, id_escaneo, resultado_riesgo)

        # ── Fase 4: Finalización ──────────────────────────────────────
        self.update_state(state="PROGRESS",
                          meta={"fase": "finalizando", "progreso": 95})

        resumen = {
            "id_escaneo": id_escaneo,
            "rango_cidr": rango_cidr,
            "total_dispositivos": len(dispositivos),
            "completado_en": datetime.utcnow().isoformat(),
        }

        repo.actualizar_estado_escaneo(id_escaneo, "completado", resumen)
        logger.info(f"[Escaneo #{id_escaneo}] Completado. {len(dispositivos)} dispositivos analizados.")

        return resumen

    except Exception as e:
        logger.error(f"[Escaneo #{id_escaneo}] Error: {e}", exc_info=True)
        repo.actualizar_estado_escaneo(id_escaneo, "error", {"error": str(e)})
        raise
