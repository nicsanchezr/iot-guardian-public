"""
almacenamiento/repositorio.py - Capa de acceso al almacenamiento a largo plazo

Gestiona la persistencia de escaneos, dispositivos, vulnerabilidades y
puntuaciones en la base de datos SQLite.
"""

import json
import logging
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Optional

from app.modelos import Dispositivo, Vulnerabilidad
from app.riesgo.motor import ResultadoPuntuacion

logger = logging.getLogger(__name__)

# Ruta de la base de datos
_DB_PATH = os.getenv("DB_PATH", "/app/datos/iot_guardian.db")


@contextmanager
def _conexion():
    """Gestor de contexto para conexiones a SQLite."""
    Path(_DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")  # Mejor concurrencia de lecturas
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


class Repositorio:
    """Acceso al almacenamiento a largo plazo (SQLite)."""

    def __init__(self):
        self._inicializar_esquema()

    # ── Esquema ───────────────────────────────────────────────────────────

    def _inicializar_esquema(self):
        """Crea las tablas si no existen."""
        with _conexion() as conn:
            # Migraciones para instancias existentes
            try:
                conn.execute("ALTER TABLE analisis_ia ADD COLUMN idioma TEXT DEFAULT 'es'")
            except Exception:
                pass  # Ya existe
            try:
                conn.execute("ALTER TABLE escaneos ADD COLUMN progreso_mensaje TEXT DEFAULT ''")
            except Exception:
                pass
            try:
                conn.execute("ALTER TABLE escaneos ADD COLUMN cancelar_solicitado INTEGER DEFAULT 0")
            except Exception:
                pass
            try:
                conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_ia_idioma ON analisis_ia(ip_dispositivo, id_escaneo, idioma)")
            except Exception:
                pass
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS escaneos (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    nombre          TEXT,
                    rango_cidr      TEXT NOT NULL,
                    estado          TEXT NOT NULL DEFAULT 'pendiente',
                    iniciado_en     TEXT,
                    completado_en   TEXT,
                    resumen         TEXT,
                    id_tarea        TEXT
                );
                -- Migración: añadir columna nombre si no existe (para instancias previas)
                -- SQLite no soporta IF NOT EXISTS en ALTER TABLE, se ignora el error

                CREATE TABLE IF NOT EXISTS dispositivos (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip              TEXT NOT NULL,
                    mac             TEXT,
                    nombre_equipo   TEXT,
                    fabricante      TEXT,
                    tipo            TEXT,
                    sistema_operativo TEXT,
                    puertos_abiertos  TEXT,
                    servicios       TEXT,
                    id_escaneo      INTEGER REFERENCES escaneos(id),
                    primera_vez     TEXT,
                    ultima_vez      TEXT
                );

                CREATE TABLE IF NOT EXISTS vulnerabilidades (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    id_cve          TEXT NOT NULL,
                    ip_dispositivo  TEXT NOT NULL,
                    puntuacion_cvss REAL DEFAULT 0,
                    probabilidad_epss REAL DEFAULT 0,
                    en_catalogo_kev INTEGER DEFAULT 0,
                    descripcion     TEXT,
                    tipo            TEXT DEFAULT 'cve',
                    id_escaneo      INTEGER REFERENCES escaneos(id),
                    detectado_en    TEXT
                );

                CREATE TABLE IF NOT EXISTS puntuaciones (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_dispositivo  TEXT NOT NULL,
                    id_escaneo      INTEGER REFERENCES escaneos(id),
                    puntuacion_total REAL,
                    nivel_riesgo    TEXT,
                    detalle         TEXT,
                    calculado_en    TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_disp_escaneo
                    ON dispositivos(id_escaneo);
                CREATE INDEX IF NOT EXISTS idx_vuln_escaneo
                    ON vulnerabilidades(id_escaneo);
                CREATE INDEX IF NOT EXISTS idx_punt_escaneo
                    ON puntuaciones(id_escaneo);

                CREATE TABLE IF NOT EXISTS configuracion (
                    clave   TEXT PRIMARY KEY,
                    valor   TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS analisis_ia (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_dispositivo  TEXT NOT NULL,
                    id_escaneo      INTEGER NOT NULL,
                    modelo          TEXT,
                    idioma          TEXT DEFAULT 'es',
                    analisis        TEXT NOT NULL,
                    generado_en     TEXT NOT NULL,
                    UNIQUE(ip_dispositivo, id_escaneo, idioma)
                );
                -- Migración: añadir columna idioma si no existe
                -- (instancias existentes)
            """)

    # ── Escaneos ──────────────────────────────────────────────────────────

    def crear_escaneo(self, rango_cidr: str, nombre: str = "",
                       id_tarea: str = "") -> int:
        with _conexion() as conn:
            # Migración segura: añadir columna nombre si no existe
            try:
                conn.execute("ALTER TABLE escaneos ADD COLUMN nombre TEXT")
            except Exception:
                pass  # Ya existe
            cur = conn.execute(
                "INSERT INTO escaneos (nombre, rango_cidr, estado, iniciado_en, id_tarea) "
                "VALUES (?, ?, 'pendiente', ?, ?)",
                (nombre or None, rango_cidr, datetime.utcnow().isoformat(), id_tarea)
            )
            return cur.lastrowid

    def actualizar_progreso(self, id_escaneo: int, mensaje: str):
        """Actualiza el mensaje de progreso del escaneo en curso."""
        with _conexion() as conn:
            conn.execute(
                "UPDATE escaneos SET progreso_mensaje=? WHERE id=?",
                (mensaje, id_escaneo)
            )

    def solicitar_cancelacion(self, id_escaneo: int):
        """Marca el escaneo para cancelación. El worker lo detecta entre dispositivos."""
        with _conexion() as conn:
            conn.execute(
                "UPDATE escaneos SET cancelar_solicitado=1 WHERE id=?",
                (id_escaneo,)
            )

    def cancelacion_solicitada(self, id_escaneo: int) -> bool:
        """Devuelve True si se ha solicitado cancelar este escaneo."""
        with _conexion() as conn:
            fila = conn.execute(
                "SELECT cancelar_solicitado FROM escaneos WHERE id=?",
                (id_escaneo,)
            ).fetchone()
            return bool(fila and fila["cancelar_solicitado"])

    def actualizar_estado_escaneo(self, id_escaneo: int, estado: str,
                                   resumen: Optional[dict] = None):
        with _conexion() as conn:
            if estado in ("completado", "error"):
                conn.execute(
                    "UPDATE escaneos SET estado=?, completado_en=?, resumen=? WHERE id=?",
                    (estado, datetime.utcnow().isoformat(),
                     json.dumps(resumen) if resumen else None, id_escaneo)
                )
            else:
                conn.execute(
                    "UPDATE escaneos SET estado=? WHERE id=?",
                    (estado, id_escaneo)
                )

    def listar_escaneos(self) -> list[dict]:
        with _conexion() as conn:
            filas = conn.execute(
                "SELECT * FROM escaneos ORDER BY id DESC LIMIT 50"
            ).fetchall()
            return [dict(f) for f in filas]

    # ── Dispositivos ──────────────────────────────────────────────────────

    def guardar_dispositivos(self, dispositivos: list[Dispositivo], id_escaneo: int):
        with _conexion() as conn:
            conn.executemany(
                """INSERT INTO dispositivos
                   (ip, mac, nombre_equipo, fabricante, tipo, sistema_operativo,
                    puertos_abiertos, servicios, id_escaneo, primera_vez, ultima_vez)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                [
                    (
                        d.ip, d.mac, d.nombre_equipo, d.fabricante,
                        d.tipo_dispositivo, d.sistema_operativo,
                        json.dumps(d.puertos_abiertos),
                        json.dumps(d.servicios),
                        id_escaneo,
                        d.primera_vez_visto.isoformat() if d.primera_vez_visto else None,
                        d.ultima_vez_visto.isoformat() if d.ultima_vez_visto else None,
                    )
                    for d in dispositivos
                ]
            )

    def obtener_dispositivos(self, id_escaneo: int) -> list[dict]:
        with _conexion() as conn:
            filas = conn.execute(
                "SELECT * FROM dispositivos WHERE id_escaneo=? ORDER BY ip",
                (id_escaneo,)
            ).fetchall()
            resultado = []
            for f in filas:
                d = dict(f)
                d["puertos_abiertos"] = json.loads(d["puertos_abiertos"] or "[]")
                d["servicios"] = json.loads(d["servicios"] or "[]")
                resultado.append(d)
            return resultado

    # ── Vulnerabilidades ──────────────────────────────────────────────────

    def guardar_vulnerabilidades(self, vulns: list[Vulnerabilidad], id_escaneo: int):
        with _conexion() as conn:
            conn.executemany(
                """INSERT INTO vulnerabilidades
                   (id_cve, ip_dispositivo, puntuacion_cvss, probabilidad_epss,
                    en_catalogo_kev, descripcion, tipo, id_escaneo, detectado_en)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                [
                    (
                        v.id_cve, v.ip_dispositivo, v.puntuacion_cvss,
                        v.probabilidad_epss, int(v.en_catalogo_kev),
                        v.descripcion, v.tipo, id_escaneo,
                        v.fecha_deteccion.isoformat() if v.fecha_deteccion else None,
                    )
                    for v in vulns
                ]
            )

    def obtener_vulnerabilidades(self, id_escaneo: int,
                                  ip: Optional[str] = None) -> list[dict]:
        with _conexion() as conn:
            if ip:
                filas = conn.execute(
                    "SELECT * FROM vulnerabilidades WHERE id_escaneo=? AND ip_dispositivo=? "
                    "ORDER BY puntuacion_cvss DESC",
                    (id_escaneo, ip)
                ).fetchall()
            else:
                filas = conn.execute(
                    "SELECT * FROM vulnerabilidades WHERE id_escaneo=? "
                    "ORDER BY puntuacion_cvss DESC",
                    (id_escaneo,)
                ).fetchall()
            return [dict(f) for f in filas]

    # ── Puntuaciones ──────────────────────────────────────────────────────

    def guardar_puntuacion(self, ip: str, id_escaneo: int,
                            resultado: ResultadoPuntuacion):
        with _conexion() as conn:
            conn.execute(
                """INSERT INTO puntuaciones
                   (ip_dispositivo, id_escaneo, puntuacion_total,
                    nivel_riesgo, detalle, calculado_en)
                   VALUES (?,?,?,?,?,?)""",
                (
                    ip, id_escaneo, resultado.puntuacion_total,
                    resultado.nivel_riesgo,
                    json.dumps(resultado.to_dict()),
                    datetime.utcnow().isoformat(),
                )
            )

    # ── Configuración ────────────────────────────────────────────────────

    def guardar_config(self, clave: str, valor: str):
        with _conexion() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO configuracion (clave, valor) VALUES (?, ?)",
                (clave, valor)
            )

    def obtener_config(self, clave: str, defecto: str = "") -> str:
        with _conexion() as conn:
            fila = conn.execute(
                "SELECT valor FROM configuracion WHERE clave = ?", (clave,)
            ).fetchone()
            return fila["valor"] if fila else defecto

    # ── Caché de análisis IA ─────────────────────────────────────────────

    def guardar_analisis_ia(self, ip: str, id_escaneo: int,
                             modelo: str, analisis: str, idioma: str = 'es'):
        with _conexion() as conn:
            # Migración: añadir columna idioma si no existe
            try:
                conn.execute("ALTER TABLE analisis_ia ADD COLUMN idioma TEXT DEFAULT 'es'")
            except Exception:
                pass
            try:
                conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_ia_unico ON analisis_ia(ip_dispositivo, id_escaneo, idioma)")
            except Exception:
                pass
            conn.execute(
                """INSERT OR REPLACE INTO analisis_ia
                   (ip_dispositivo, id_escaneo, modelo, idioma, analisis, generado_en)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (ip, id_escaneo, modelo, idioma, analisis,
                 datetime.utcnow().isoformat())
            )

    def obtener_analisis_ia(self, ip: str,
                             id_escaneo: int,
                             idioma: str = 'es') -> Optional[dict]:
        with _conexion() as conn:
            fila = conn.execute(
                """SELECT * FROM analisis_ia
                   WHERE ip_dispositivo = ? AND id_escaneo = ?
                   AND (idioma = ? OR idioma IS NULL)""",
                (ip, id_escaneo, idioma)
            ).fetchone()
            return dict(fila) if fila else None

    def eliminar_escaneo(self, id_escaneo: int):
        """Elimina un escaneo y todos sus datos asociados."""
        with _conexion() as conn:
            for tabla in ("analisis_ia", "puntuaciones", "vulnerabilidades", "dispositivos", "escaneos"):
                conn.execute(f"DELETE FROM {tabla} WHERE {'id' if tabla == 'escaneos' else 'id_escaneo'} = ?", (id_escaneo,))

    def obtener_puntuaciones(self, id_escaneo: int) -> list[dict]:
        with _conexion() as conn:
            filas = conn.execute(
                "SELECT * FROM puntuaciones WHERE id_escaneo=? "
                "ORDER BY puntuacion_total DESC",
                (id_escaneo,)
            ).fetchall()
            return [dict(f) for f in filas]
