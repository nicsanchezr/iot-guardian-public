"""
web/servidor.py - Servidor Flask e interfaz web de IoT-Guardian

Expone las rutas HTML para el operador y los puntos de entrada
internos para las operaciones del sistema.
"""

import json
import logging
import os
from datetime import datetime

from flask import Flask, render_template, request, redirect, url_for, jsonify, flash, session

from app.almacenamiento.repositorio import Repositorio
from app.web.autenticacion import esta_autenticado, es_admin, requiere_login, requiere_admin
from app.web.i18n import t, CADENAS
from app.web.cuentas import (
    inicializar_tabla_usuarios, hay_usuarios,
    verificar_credenciales, crear_usuario, obtener_rol,
    listar_usuarios_con_rol, actualizar_rol, eliminar_usuario,
    resetear_clave
)

logger = logging.getLogger(__name__)

# ── Aplicación Flask ──────────────────────────────────────────────────────
app = Flask(
    __name__,
    template_folder="plantillas",
    static_folder="estaticos",
)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-key-cambiar-en-produccion")

@app.template_filter("fecha_legible")
def fecha_legible(valor):
    """Convierte timestamp ISO a formato legible con zona horaria configurada."""
    if not valor:
        return ""
    try:
        from datetime import datetime, timezone, timedelta
        import re
        # Limpiar microsegundos si existen
        valor_limpio = re.sub(r"\.\d+$", "", str(valor))
        dt = datetime.fromisoformat(valor_limpio.replace("Z", "+00:00"))
        # Aplicar offset de zona horaria configurada
        repo_tz = Repositorio()
        offset_horas = int(repo_tz.obtener_config("zona_horaria_offset", "0"))
        dt_local = dt.replace(tzinfo=timezone.utc) + timedelta(hours=offset_horas)
        meses = {1:"ene",2:"feb",3:"mar",4:"abr",5:"may",6:"jun",
                 7:"jul",8:"ago",9:"sep",10:"oct",11:"nov",12:"dic"}
        return f"{dt_local.day:02d} {meses[dt_local.month]} {dt_local.year}, {dt_local.hour:02d}:{dt_local.minute:02d}"
    except Exception:
        return str(valor)[:16].replace("T", " ")

# Inyectar variables de sesión en todas las plantillas
@app.context_processor
def variables_globales():
    idioma = session.get("idioma", "es")
    return {
        "usuario_actual": session.get("usuario", ""),
        "usuario_es_admin": session.get("rol") == "admin",
        "idioma": idioma,
        "t": lambda clave: t(clave, idioma),
    }


# Inicializar tabla de usuarios al arrancar el servidor
with app.app_context():
    try:
        inicializar_tabla_usuarios()
    except Exception as e:
        logger.warning(f"No se pudo inicializar tabla de usuarios: {e}")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


# ── Autenticación ────────────────────────────────────────────────────────────

@app.route("/setup", methods=["GET", "POST"])
def setup():
    """Configuración inicial: crear la primera cuenta de administrador."""
    # Si ya hay usuarios, no permitir acceso al setup
    if hay_usuarios():
        return redirect(url_for("login"))

    error = None
    if request.method == "POST":
        usuario = request.form.get("usuario", "").strip()
        clave   = request.form.get("clave", "")
        confirmacion = request.form.get("confirmacion", "")

        if len(usuario) < 3:
            error = "El nombre de usuario debe tener al menos 3 caracteres."
        elif len(clave) < 8:
            error = "La contraseña debe tener al menos 8 caracteres."
        elif clave != confirmacion:
            error = "Las contraseñas no coinciden."
        else:
            if crear_usuario(usuario, clave):
                flash("Cuenta creada correctamente. Ya puedes iniciar sesión.", "ok")
                return redirect(url_for("login"))
            else:
                error = "Error al crear la cuenta. Inténtalo de nuevo."

    return render_template("setup.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    if esta_autenticado():
        return redirect(url_for("panel_principal"))

    error = None
    if request.method == "POST":
        usuario = request.form.get("usuario", "").strip()
        clave   = request.form.get("clave", "")
        if verificar_credenciales(usuario, clave):
            session["autenticado"] = True
            session["usuario"] = usuario
            session["rol"] = obtener_rol(usuario)
            # Cargar idioma guardado del usuario
            repo_login = Repositorio()
            idioma_guardado = repo_login.obtener_config(f"idioma_{usuario}", "es")
            session["idioma"] = idioma_guardado
            siguiente = request.args.get("siguiente", url_for("panel_principal"))
            return redirect(siguiente)
        error = "Usuario o contraseña incorrectos."

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ── Rutas principales ─────────────────────────────────────────────────────

@app.route("/")
@requiere_login
def panel_principal():
    """Panel de control principal - resumen del último escaneo."""
    repo = Repositorio()
    escaneos = repo.listar_escaneos()
    ultimo = escaneos[0] if escaneos else None

    dispositivos = []
    puntuaciones = []
    if ultimo and ultimo["estado"] == "completado":
        dispositivos = repo.obtener_dispositivos(ultimo["id"])
        puntuaciones = repo.obtener_puntuaciones(ultimo["id"])

    # Enriquecer dispositivos con su puntuación
    puntuacion_por_ip = {p["ip_dispositivo"]: p for p in puntuaciones}
    for d in dispositivos:
        p = puntuacion_por_ip.get(d["ip"])
        d["puntuacion_riesgo"] = round(p["puntuacion_total"], 2) if p else None
        d["nivel_riesgo"]      = p["nivel_riesgo"] if p else ""

    # Top 5 dispositivos de mayor riesgo
    top_riesgo = sorted(
        [d for d in dispositivos if d["puntuacion_riesgo"] is not None],
        key=lambda x: x["puntuacion_riesgo"],
        reverse=True,
    )[:5]

    return render_template(
        "panel.html",
        escaneo=ultimo,
        total_dispositivos=len(dispositivos),
        total_escaneos=len(escaneos),
        top_riesgo=top_riesgo,
        escaneos_recientes=escaneos[:5],
    )


@app.route("/escaneos")
@requiere_login
def listar_escaneos():
    """Lista todos los escaneos realizados."""
    repo = Repositorio()
    escaneos = repo.listar_escaneos()
    return render_template("escaneos.html", escaneos=escaneos)


@app.route("/escaneos/nuevo", methods=["GET", "POST"])
@requiere_admin
def nuevo_escaneo():
    """Formulario para iniciar un nuevo escaneo."""
    if request.method == "POST":
        rango_cidr = request.form.get("rango_cidr", "").strip()
        nombre     = request.form.get("nombre", "").strip()

        if not rango_cidr:
            flash("Debes especificar un rango de red.", "error")
            return render_template("nuevo_escaneo.html")

        # Importación tardía para evitar ciclos de importación
        from app.tareas.cola import ejecutar_escaneo
        repo = Repositorio()

        # Crear registro en la base de datos
        id_escaneo = repo.crear_escaneo(rango_cidr, nombre=nombre)

        # Encolar tarea asíncrona
        tarea = ejecutar_escaneo.delay(id_escaneo, rango_cidr)

        # Guardar ID de la tarea Celery para consultar el progreso
        repo.actualizar_estado_escaneo(id_escaneo, "en_cola")

        flash(f"Escaneo #{id_escaneo} iniciado sobre {rango_cidr}.", "ok")
        return redirect(url_for("detalle_escaneo", id_escaneo=id_escaneo))

    return render_template("nuevo_escaneo.html")


@app.route("/escaneos/<int:id_escaneo>")
@requiere_login
def detalle_escaneo(id_escaneo: int):
    """Vista de detalle de un escaneo con sus dispositivos y puntuaciones."""
    repo = Repositorio()
    escaneos = repo.listar_escaneos()
    escaneo = next((e for e in escaneos if e["id"] == id_escaneo), None)

    if not escaneo:
        flash("Escaneo no encontrado.", "error")
        return redirect(url_for("listar_escaneos"))

    dispositivos = repo.obtener_dispositivos(id_escaneo)
    puntuaciones = repo.obtener_puntuaciones(id_escaneo)

    puntuacion_por_ip = {p["ip_dispositivo"]: p for p in puntuaciones}
    for d in dispositivos:
        p = puntuacion_por_ip.get(d["ip"])
        d["puntuacion_riesgo"] = round(p["puntuacion_total"], 2) if p else None
        d["nivel_riesgo"]      = p["nivel_riesgo"] if p else ""

    return render_template(
        "detalle_escaneo.html",
        escaneo=escaneo,
        dispositivos=sorted(
            dispositivos,
            key=lambda x: x["puntuacion_riesgo"] or 0,
            reverse=True,
        ),
    )


@app.route("/dispositivos/<ip>/vulnerabilidades")
@requiere_login
def vulnerabilidades_dispositivo(ip: str):
    """Detalle de vulnerabilidades de un dispositivo específico."""
    id_escaneo = request.args.get("escaneo", type=int)
    if not id_escaneo:
        return redirect(url_for("listar_escaneos"))

    repo = Repositorio()
    vulns = repo.obtener_vulnerabilidades(id_escaneo, ip=ip)

    # Obtener datos del dispositivo para mostrar en la cabecera
    dispositivos = repo.obtener_dispositivos(id_escaneo)
    dispositivo = next((d for d in dispositivos if d["ip"] == ip), None)

    # Obtener puntuación de riesgo
    puntuaciones = repo.obtener_puntuaciones(id_escaneo)
    puntuacion = next((p for p in puntuaciones if p["ip_dispositivo"] == ip), None)

    return render_template(
        "vulnerabilidades.html",
        ip=ip,
        id_escaneo=id_escaneo,
        vulnerabilidades=vulns,
        dispositivo=dispositivo,
        puntuacion=puntuacion,
    )


# ── Acciones sobre escaneos ──────────────────────────────────────────────────

@app.route("/escaneos/<int:id_escaneo>/repetir", methods=["POST"])
@requiere_admin
def repetir_escaneo(id_escaneo: int):
    repo = Repositorio()
    escaneos = repo.listar_escaneos()
    original = next((e for e in escaneos if e["id"] == id_escaneo), None)
    if not original:
        flash("Escaneo no encontrado.", "error")
        return redirect(url_for("listar_escaneos"))

    from app.tareas.cola import ejecutar_escaneo
    # Usar el nombre del formulario si se proporcionó, si no generar uno automático
    nombre = request.form.get("nombre", "").strip()
    if not nombre:
        nombre = f"{original['nombre']} (repetición)" if original.get("nombre") else ""
    nuevo_id = repo.crear_escaneo(original["rango_cidr"], nombre=nombre)
    ejecutar_escaneo.delay(nuevo_id, original["rango_cidr"])
    flash(f"Escaneo #{nuevo_id} iniciado sobre {original['rango_cidr']}.", "ok")
    return redirect(url_for("detalle_escaneo", id_escaneo=nuevo_id))


@app.route("/escaneos/<int:id_escaneo>/eliminar", methods=["POST"])
@requiere_admin
def eliminar_escaneo_ruta(id_escaneo: int):
    repo = Repositorio()
    repo.eliminar_escaneo(id_escaneo)
    flash(f"Escaneo #{id_escaneo} eliminado.", "ok")
    return redirect(url_for("listar_escaneos"))


# ── Perfil de usuario ────────────────────────────────────────────────────────

@app.route("/idioma/<lang>")
@requiere_login
def cambiar_idioma(lang: str):
    if lang in ("es", "en"):
        session["idioma"] = lang
        # Persistir en base de datos
        repo = Repositorio()
        repo.guardar_config(f"idioma_{session.get('usuario')}", lang)
    return redirect(request.referrer or url_for("panel_principal"))


@app.route("/perfil", methods=["GET", "POST"])
@requiere_login
def perfil():
    error = None
    if request.method == "POST":
        clave_actual  = request.form.get("clave_actual", "")
        clave_nueva   = request.form.get("clave_nueva", "")
        confirmacion  = request.form.get("confirmacion", "")
        usuario_actual = session.get("usuario")

        if not verificar_credenciales(usuario_actual, clave_actual):
            error = "La contraseña actual no es correcta."
        elif len(clave_nueva) < 8:
            error = "La nueva contraseña debe tener al menos 8 caracteres."
        elif clave_nueva != confirmacion:
            error = "Las contraseñas no coinciden."
        else:
            resetear_clave(usuario_actual, clave_nueva)
            flash("Contraseña actualizada correctamente.", "ok")
            return redirect(url_for("perfil"))

    return render_template("perfil.html", error=error)


# ── Gestión de usuarios (solo admin) ─────────────────────────────────────

@app.route("/usuarios")
@requiere_admin
def listar_usuarios():
    usuarios = listar_usuarios_con_rol()
    return render_template("usuarios.html", usuarios=usuarios)


@app.route("/usuarios/nuevo", methods=["GET", "POST"])
@requiere_admin
def nuevo_usuario():
    error = None
    if request.method == "POST":
        usuario = request.form.get("usuario", "").strip()
        clave   = request.form.get("clave", "")
        rol     = request.form.get("rol", "lectura")
        confirmacion = request.form.get("confirmacion", "")

        if len(usuario) < 3:
            error = "El nombre debe tener al menos 3 caracteres."
        elif len(clave) < 8:
            error = "La contraseña debe tener al menos 8 caracteres."
        elif clave != confirmacion:
            error = "Las contraseñas no coinciden."
        elif rol not in ("admin", "lectura"):
            error = "Rol no válido."
        else:
            if crear_usuario(usuario, clave, rol):
                flash(f"Usuario '{usuario}' creado correctamente.", "ok")
                return redirect(url_for("listar_usuarios"))
            else:
                error = f"El usuario '{usuario}' ya existe."

    return render_template("nuevo_usuario.html", error=error)


@app.route("/usuarios/<nombre>/rol", methods=["POST"])
@requiere_admin
def cambiar_rol(nombre: str):
    nuevo_rol = request.form.get("rol")
    if actualizar_rol(nombre, nuevo_rol):
        flash(f"Rol de '{nombre}' actualizado a {nuevo_rol}.", "ok")
    else:
        flash("No se pudo actualizar el rol.", "error")
    return redirect(url_for("listar_usuarios"))


@app.route("/usuarios/<nombre>/eliminar", methods=["POST"])
@requiere_admin
def eliminar_usuario_ruta(nombre: str):
    if nombre == session.get("usuario"):
        flash("No puedes eliminar tu propia cuenta.", "error")
        return redirect(url_for("listar_usuarios"))
    if eliminar_usuario(nombre):
        flash(f"Usuario '{nombre}' eliminado.", "ok")
    else:
        flash("No se puede eliminar el último administrador.", "error")
    return redirect(url_for("listar_usuarios"))


# ── Configuración ────────────────────────────────────────────────────────────

@app.route("/configuracion", methods=["GET", "POST"])
@requiere_admin
def configuracion():
    repo = Repositorio()
    mensaje = None

    if request.method == "POST":
        accion = request.form.get("accion")
        if accion == "guardar_ia":
            api_key = request.form.get("ia_api_key", "").strip()
            modelo  = request.form.get("ia_modelo", "").strip()
            if api_key:
                repo.guardar_config("ia_api_key", api_key)
            if modelo:
                repo.guardar_config("ia_modelo", modelo)
            flash("Configuración de IA guardada.", "ok")
        elif accion == "borrar_ia":
            repo.guardar_config("ia_api_key", "")
            flash("Clave de API eliminada.", "ok")
        elif accion == "guardar_zona":
            offset = request.form.get("zona_horaria_offset", "0")
            repo.guardar_config("zona_horaria_offset", offset)
            flash("Zona horaria actualizada.", "ok")
        elif accion == "guardar_fuentes":
            nvd_key  = request.form.get("nvd_api_key", "").strip()
            epss_url = request.form.get("epss_url", "").strip()
            if nvd_key:
                repo.guardar_config("nvd_api_key", nvd_key)
            if epss_url:
                repo.guardar_config("epss_url", epss_url)
            flash("Claves de fuentes de inteligencia guardadas.", "ok")
        elif accion == "borrar_nvd":
            repo.guardar_config("nvd_api_key", "")
            flash("Clave NVD eliminada.", "ok")
        return redirect(url_for("configuracion"))

    api_key_guardada = repo.obtener_config("ia_api_key")
    modelo_guardado  = repo.obtener_config("ia_modelo", "meta-llama/llama-3.1-8b-instruct:free")

    zona_offset = repo.obtener_config("zona_horaria_offset", "0")
    nvd_key_guardada = repo.obtener_config("nvd_api_key")
    return render_template("configuracion.html",
                           tiene_api_key=bool(api_key_guardada),
                           modelo=modelo_guardado,
                           zona_offset=zona_offset,
                           tiene_nvd_key=bool(nvd_key_guardada))


# ── Análisis IA (JSON) ────────────────────────────────────────────────────────

@app.route("/interno/analisis-ia/<ip>")
@requiere_login
def analisis_ia(ip: str):
    id_escaneo = request.args.get("escaneo", type=int)
    if not id_escaneo:
        return jsonify({"error": "escaneo requerido"}), 400

    from app.ia.analizador import analizar_dispositivo
    idioma_ia    = request.args.get('idioma', session.get('idioma', 'es'))
    prompt_extra = request.args.get('prompt', '').strip()
    resultado = analizar_dispositivo(ip, id_escaneo, idioma_ia, prompt_extra)
    return jsonify(resultado)


# ── Cancelar escaneo ──────────────────────────────────────────────────────────

@app.route("/escaneos/<int:id_escaneo>/cancelar", methods=["POST"])
@requiere_admin
def cancelar_escaneo(id_escaneo: int):
    repo = Repositorio()
    escaneos = repo.listar_escaneos()
    escaneo = next((e for e in escaneos if e["id"] == id_escaneo), None)
    if not escaneo:
        flash("Escaneo no encontrado." if session.get("idioma","es") == "es" else "Scan not found.", "error")
        return redirect(url_for("listar_escaneos"))
    # Marcar cancelación en la BD - el worker lo detecta entre dispositivos
    repo.solicitar_cancelacion(id_escaneo)
    repo.actualizar_progreso(id_escaneo, "Cancelacion solicitada - deteniendo despues del dispositivo actual...")
    # Intentar revocar la tarea Celery también (puede no funcionar si nmap está bloqueando)
    id_tarea = escaneo.get("id_tarea")
    if id_tarea:
        try:
            from app.tareas.cola import cola
            cola.control.revoke(id_tarea, terminate=True, signal="SIGKILL")
        except Exception as ex:
            logger.warning(f"No se pudo revocar tarea {id_tarea}: {ex}")
    msg = "Escaneo cancelado." if session.get("idioma","es") == "es" else "Scan cancelled."
    flash(msg, "ok")
    return redirect(url_for("detalle_escaneo", id_escaneo=id_escaneo))


# ── Exportación de reportes ──────────────────────────────────────────────────

@app.route("/escaneos/<int:id_escaneo>/reporte/pdf")
@requiere_login
def exportar_pdf(id_escaneo: int):
    from app.reportes.generador import generar_html_reporte
    repo = Repositorio()
    escaneos = repo.listar_escaneos()
    escaneo = next((e for e in escaneos if e["id"] == id_escaneo), None)
    if not escaneo:
        return redirect(url_for("listar_escaneos"))
    dispositivos = repo.obtener_dispositivos(id_escaneo)
    puntuaciones = repo.obtener_puntuaciones(id_escaneo)
    punt_por_ip = {p["ip_dispositivo"]: p for p in puntuaciones}
    for d in dispositivos:
        p = punt_por_ip.get(d["ip"])
        d["puntuacion_riesgo"] = round(p["puntuacion_total"], 2) if p else None
        d["nivel_riesgo"] = p["nivel_riesgo"] if p else ""
    vulns_por_ip = {d["ip"]: repo.obtener_vulnerabilidades(id_escaneo, ip=d["ip"]) for d in dispositivos}
    idioma = session.get("idioma", "es")
    offset_tz = int(repo.obtener_config('zona_horaria_offset', '0'))
    html_reporte = generar_html_reporte(escaneo, dispositivos, vulns_por_ip, puntuaciones, idioma, offset_tz)
    # Añadir botón de impresión al HTML para que el usuario imprima a PDF desde el navegador
    etiqueta_imprimir = "Print / Save as PDF" if idioma == "en" else "Imprimir / Guardar PDF"
    etiqueta_volver = "← Back" if idioma == "en" else "← Volver"
    html_con_boton = html_reporte.replace(
        "</body>",
        f'''<div style="position:fixed;top:12px;right:16px;z-index:999;display:flex;gap:8px;">
            <button onclick="window.print()" style="background:#2563eb;color:white;border:none;
                    padding:8px 16px;border-radius:6px;cursor:pointer;font-size:13px;font-weight:600;">
                🖨 {etiqueta_imprimir}
            </button>
            <a href="/escaneos/{id_escaneo}" style="background:#e2e8f0;color:#1e293b;text-decoration:none;
                    padding:8px 16px;border-radius:6px;font-size:13px;display:inline-block;">
                {etiqueta_volver}
            </a>
        </div>
        <style>@media print {{ button, a[href] {{ display: none !important; }} }}</style>
        </body>'''
    )
    from flask import Response
    return Response(html_con_boton, mimetype="text/html")


@app.route("/escaneos/<int:id_escaneo>/reporte/cyclonedx")
@requiere_login
def exportar_cyclonedx(id_escaneo: int):
    from app.reportes.generador import generar_cyclonedx
    repo = Repositorio()
    escaneos = repo.listar_escaneos()
    escaneo = next((e for e in escaneos if e["id"] == id_escaneo), None)
    if not escaneo:
        return redirect(url_for("listar_escaneos"))
    dispositivos = repo.obtener_dispositivos(id_escaneo)
    puntuaciones = repo.obtener_puntuaciones(id_escaneo)
    punt_por_ip = {p["ip_dispositivo"]: p for p in puntuaciones}
    for d in dispositivos:
        p = punt_por_ip.get(d["ip"])
        d["puntuacion_riesgo"] = round(p["puntuacion_total"], 2) if p else None
        d["nivel_riesgo"] = p["nivel_riesgo"] if p else ""
    vulns_por_ip = {d["ip"]: repo.obtener_vulnerabilidades(id_escaneo, ip=d["ip"]) for d in dispositivos}
    bom = generar_cyclonedx(escaneo, dispositivos, vulns_por_ip)
    nombre = f"iot-guardian-vdr-{id_escaneo}.json"
    from flask import Response
    return Response(json.dumps(bom, ensure_ascii=False, indent=2),
                    mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename={nombre}"})


@app.route("/escaneos/<int:id_escaneo>/reporte/csv")
@requiere_login
def exportar_csv(id_escaneo: int):
    from app.reportes.generador import generar_csv_inventario, generar_csv_vulnerabilidades
    repo = Repositorio()
    dispositivos = repo.obtener_dispositivos(id_escaneo)
    puntuaciones = repo.obtener_puntuaciones(id_escaneo)
    tipo = request.args.get("tipo", "inventario")
    if tipo == "vulnerabilidades":
        vulns = repo.obtener_vulnerabilidades(id_escaneo)
        contenido = generar_csv_vulnerabilidades(vulns)
        nombre = f"iot-guardian-vulnerabilidades-{id_escaneo}.csv"
    else:
        contenido = generar_csv_inventario(dispositivos, puntuaciones)
        nombre = f"iot-guardian-inventario-{id_escaneo}.csv"
    from flask import Response
    return Response("﻿" + contenido, mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={nombre}"})


# ── Puntos de entrada internos (JSON) ────────────────────────────────────────

@app.route("/interno/analisis-ia/<ip>/cve", methods=["POST"])
@requiere_login
def analisis_cve(ip: str):
    id_escaneo = request.args.get("escaneo", type=int)
    if not id_escaneo:
        return jsonify({"error": "escaneo requerido"}), 400
    datos = request.get_json(silent=True) or {}
    cve_id      = datos.get("cve_id", "") or ""
    descripcion = datos.get("descripcion", "") or ""
    prompt_extra = datos.get("prompt", "") or ""
    idioma_ia    = datos.get("idioma", "") or session.get("idioma", "es")

    from app.ia.analizador import consultar_vulnerabilidad_especifica
    resultado = consultar_vulnerabilidad_especifica(
        ip, cve_id, descripcion, prompt_extra, idioma_ia
    )
    return jsonify(resultado)


@app.route("/interno/analisis-ia/<ip>/borrar", methods=["POST"])
@requiere_admin
def borrar_analisis_ia(ip: str):
    id_escaneo = request.args.get("escaneo", type=int)
    if not id_escaneo:
        return jsonify({"error": "escaneo requerido"}), 400
    repo = Repositorio()
    from app.almacenamiento.repositorio import _conexion
    with _conexion() as conn:
        conn.execute(
            "DELETE FROM analisis_ia WHERE ip_dispositivo = ? AND id_escaneo = ?",
            (ip, id_escaneo)
        )
    return jsonify({"ok": True})




@app.route("/interno/estado-escaneo/<int:id_escaneo>")
@requiere_login
def estado_escaneo(id_escaneo: int):
    """Devuelve el estado actual de un escaneo en formato JSON."""
    repo = Repositorio()
    escaneos = repo.listar_escaneos()
    escaneo = next((e for e in escaneos if e["id"] == id_escaneo), None)

    if not escaneo:
        return jsonify({"error": "Escaneo no encontrado"}), 404

    return jsonify({
        "id": escaneo["id"],
        "estado": escaneo["estado"],
        "rango_cidr": escaneo["rango_cidr"],
        "iniciado_en": escaneo["iniciado_en"],
        "completado_en": escaneo["completado_en"],
    })


@app.errorhandler(403)
def sin_permiso(e):
    return render_template("403.html"), 403


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
