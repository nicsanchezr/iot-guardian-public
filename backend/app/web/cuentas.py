"""
web/cuentas.py - Gestión de cuentas de usuario

Almacena las credenciales del administrador en la misma base de datos SQLite,
con la contraseña hasheada usando bcrypt.

Flujo:
  - Primera vez: no hay cuenta → redirige a /setup
  - Uso normal: login con usuario/contraseña
  - Recuperación: script reset_admin.py por consola
"""

import logging
import sqlite3
from contextlib import contextmanager
from pathlib import Path

import bcrypt

logger = logging.getLogger(__name__)

# Usa la misma base de datos que el repositorio principal
_DB_PATH = "/app/datos/iot_guardian.db"


@contextmanager
def _conexion():
    Path(_DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def inicializar_tabla_usuarios():
    """Crea la tabla de usuarios si no existe. Se llama al arrancar el servidor."""
    with _conexion() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS usuarios (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario     TEXT NOT NULL UNIQUE,
                clave_hash  TEXT NOT NULL,
                rol         TEXT NOT NULL DEFAULT 'lectura',
                creado_en   TEXT DEFAULT (datetime('now'))
            )
        """)
        # Migración: añadir columna rol si no existe
        try:
            conn.execute("ALTER TABLE usuarios ADD COLUMN rol TEXT NOT NULL DEFAULT 'lectura'")
        except Exception:
            pass
        # El primer usuario creado siempre es admin
        try:
            conn.execute(
                "UPDATE usuarios SET rol = 'admin' WHERE id = (SELECT MIN(id) FROM usuarios)"
            )
        except Exception:
            pass


def hay_usuarios() -> bool:
    """Devuelve True si ya existe al menos un usuario configurado."""
    with _conexion() as conn:
        n = conn.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0]
        return n > 0


def crear_usuario(usuario: str, clave: str, rol: str = "lectura") -> bool:
    """
    Crea un nuevo usuario con la contraseña hasheada.

    Args:
        rol: 'admin' o 'lectura'. El primer usuario creado siempre es admin.

    Returns:
        True si se creó correctamente, False si el usuario ya existe.
    """
    clave_hash = bcrypt.hashpw(clave.encode(), bcrypt.gensalt()).decode()
    # Si no hay usuarios aún, el primero es admin
    with _conexion() as conn:
        n = conn.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0]
        if n == 0:
            rol = "admin"
    try:
        with _conexion() as conn:
            conn.execute(
                "INSERT INTO usuarios (usuario, clave_hash, rol) VALUES (?, ?, ?)",
                (usuario.strip(), clave_hash, rol)
            )
        logger.info(f"Usuario '{usuario}' creado correctamente.")
        return True
    except sqlite3.IntegrityError:
        logger.warning(f"El usuario '{usuario}' ya existe.")
        return False


def verificar_credenciales(usuario: str, clave: str) -> bool:
    """
    Verifica usuario y contraseña contra el hash almacenado.

    Returns:
        True si las credenciales son correctas.
    """
    with _conexion() as conn:
        fila = conn.execute(
            "SELECT clave_hash FROM usuarios WHERE usuario = ?",
            (usuario.strip(),)
        ).fetchone()

    if not fila:
        return False

    return bcrypt.checkpw(clave.encode(), fila["clave_hash"].encode())


def resetear_clave(usuario: str, nueva_clave: str) -> bool:
    """
    Actualiza la contraseña de un usuario existente.
    Usado por el script de reset por consola.

    Returns:
        True si el usuario existe y se actualizó correctamente.
    """
    with _conexion() as conn:
        fila = conn.execute(
            "SELECT id FROM usuarios WHERE usuario = ?", (usuario,)
        ).fetchone()

        if not fila:
            return False

        nueva_hash = bcrypt.hashpw(nueva_clave.encode(), bcrypt.gensalt()).decode()
        conn.execute(
            "UPDATE usuarios SET clave_hash = ? WHERE usuario = ?",
            (nueva_hash, usuario)
        )

    logger.info(f"Contraseña actualizada para el usuario '{usuario}'.")
    return True


def listar_usuarios() -> list[str]:
    """Devuelve la lista de nombres de usuario registrados."""
    with _conexion() as conn:
        filas = conn.execute("SELECT usuario FROM usuarios ORDER BY id").fetchall()
        return [f["usuario"] for f in filas]


def obtener_rol(usuario: str) -> str:
    """Devuelve el rol del usuario ('admin' o 'lectura')."""
    with _conexion() as conn:
        fila = conn.execute(
            "SELECT rol FROM usuarios WHERE usuario = ?", (usuario,)
        ).fetchone()
        return fila["rol"] if fila else "lectura"


def actualizar_rol(usuario: str, nuevo_rol: str) -> bool:
    """Actualiza el rol de un usuario. Solo admins pueden hacer esto."""
    if nuevo_rol not in ("admin", "lectura"):
        return False
    with _conexion() as conn:
        fila = conn.execute(
            "SELECT id FROM usuarios WHERE usuario = ?", (usuario,)
        ).fetchone()
        if not fila:
            return False
        conn.execute(
            "UPDATE usuarios SET rol = ? WHERE usuario = ?",
            (nuevo_rol, usuario)
        )
    return True


def eliminar_usuario(usuario: str) -> bool:
    """Elimina un usuario. No se puede eliminar el último admin."""
    with _conexion() as conn:
        # Verificar que no es el último admin
        es_admin = conn.execute(
            "SELECT rol FROM usuarios WHERE usuario = ?", (usuario,)
        ).fetchone()
        if es_admin and es_admin["rol"] == "admin":
            n_admins = conn.execute(
                "SELECT COUNT(*) FROM usuarios WHERE rol = 'admin'"
            ).fetchone()[0]
            if n_admins <= 1:
                return False  # No se puede eliminar el último admin
        conn.execute("DELETE FROM usuarios WHERE usuario = ?", (usuario,))
    return True


def listar_usuarios_con_rol() -> list[dict]:
    """Devuelve lista de usuarios con su rol y fecha de creación."""
    with _conexion() as conn:
        filas = conn.execute(
            "SELECT usuario, rol, creado_en FROM usuarios ORDER BY id"
        ).fetchall()
        return [dict(f) for f in filas]
