"""
web/autenticacion.py - Control de acceso por sesión y rol

Decoradores:
  @requiere_login  - cualquier usuario autenticado
  @requiere_admin  - solo usuarios con rol 'admin'
"""

from functools import wraps
from flask import session, redirect, url_for, request, abort


def esta_autenticado() -> bool:
    return session.get("autenticado") is True


def es_admin() -> bool:
    return session.get("rol") == "admin"


def requiere_login(f):
    """Redirige al login o setup si no hay sesión activa."""
    @wraps(f)
    def decorada(*args, **kwargs):
        from app.web.cuentas import hay_usuarios
        if not hay_usuarios():
            return redirect(url_for("setup"))
        if not esta_autenticado():
            return redirect(url_for("login", siguiente=request.path))
        return f(*args, **kwargs)
    return decorada


def requiere_admin(f):
    """Devuelve 403 si el usuario no tiene rol admin."""
    @wraps(f)
    def decorada(*args, **kwargs):
        from app.web.cuentas import hay_usuarios
        if not hay_usuarios():
            return redirect(url_for("setup"))
        if not esta_autenticado():
            return redirect(url_for("login", siguiente=request.path))
        if not es_admin():
            abort(403)
        return f(*args, **kwargs)
    return decorada
