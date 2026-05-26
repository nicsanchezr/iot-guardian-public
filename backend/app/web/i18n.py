"""
web/i18n.py - Internacionalización básica (Español / English)

Diccionario de cadenas de la interfaz. El contenido de datos (descripciones
de CVE, nombres de dispositivos) no se traduce - ya tiene badge ESP/ENG.
"""

CADENAS = {
    # Navegación
    "nav.panel":       {"es": "Panel",          "en": "Dashboard"},
    "nav.escaneos":    {"es": "Escaneos",        "en": "Scans"},
    "nav.nuevo":       {"es": "+ Nuevo",         "en": "+ New"},
    "nav.config":      {"es": "⚙ Config",        "en": "⚙ Config"},
    "nav.usuarios":    {"es": "👥 Usuarios",      "en": "👥 Users"},
    "nav.salir":       {"es": "Salir",           "en": "Sign out"},

    # Panel principal
    "panel.titulo":              {"es": "Panel de control",              "en": "Dashboard"},
    "panel.nuevo_escaneo":       {"es": "+ Nuevo escaneo",               "en": "+ New scan"},
    "panel.dispositivos":        {"es": "Dispositivos descubiertos",     "en": "Discovered devices"},
    "panel.riesgo_critico":      {"es": "Riesgo CRÍTICO",                "en": "CRITICAL risk"},
    "panel.riesgo_alto":         {"es": "Riesgo ALTO",                   "en": "HIGH risk"},
    "panel.escaneos_realizados": {"es": "Escaneos realizados",           "en": "Scans performed"},
    "panel.sin_escaneos":        {"es": "No hay escaneos realizados todavía.", "en": "No scans performed yet."},
    "panel.primer_escaneo":      {"es": "Realizar primer escaneo",       "en": "Run first scan"},
    "panel.ultimo_escaneo":      {"es": "Último escaneo",                "en": "Latest scan"},
    "panel.top_riesgo":          {"es": "Dispositivos de mayor riesgo",  "en": "Highest risk devices"},
    "panel.escaneos_recientes":  {"es": "Escaneos recientes",            "en": "Recent scans"},
    "panel.ver_detalle":         {"es": "Ver detalle completo",          "en": "View full detail"},

    # Escaneos
    "escaneos.titulo":           {"es": "Historial de escaneos",         "en": "Scan history"},
    "escaneos.sin_datos":        {"es": "No hay escaneos registrados todavía.", "en": "No scans recorded yet."},
    "escaneos.col_nombre":       {"es": "Nombre",                        "en": "Name"},
    "escaneos.col_red":          {"es": "Red analizada",                 "en": "Network scanned"},
    "escaneos.col_estado":       {"es": "Estado",                        "en": "Status"},
    "escaneos.col_iniciado":     {"es": "Iniciado",                      "en": "Started"},
    "escaneos.col_completado":   {"es": "Completado",                    "en": "Completed"},

    # Estados
    "estado.completado":   {"es": "completado",   "en": "completed"},
    "estado.en_progreso":  {"es": "en progreso",  "en": "in progress"},
    "estado.en_cola":      {"es": "en cola",      "en": "queued"},
    "estado.error":        {"es": "error",        "en": "error"},
    "estado.pendiente":    {"es": "pendiente",    "en": "pending"},
    "estado.cancelado":    {"es": "cancelado",    "en": "cancelled"},

    # Detalle escaneo
    "detalle.info":              {"es": "Información del escaneo",       "en": "Scan information"},
    "detalle.nombre":            {"es": "Nombre",                        "en": "Name"},
    "detalle.red":               {"es": "Red / Dispositivo analizado",   "en": "Device / Network scanned"},
    "detalle.estado":            {"es": "Estado",                        "en": "Status"},
    "detalle.iniciado":          {"es": "Iniciado",                      "en": "Started"},
    "detalle.completado":        {"es": "Completado",                    "en": "Completed"},
    "detalle.dispositivos":      {"es": "Dispositivos encontrados",      "en": "Devices found"},
    "detalle.en_curso":          {"es": "⏳ Escaneo en curso",           "en": "⏳ Scan in progress"},
    "detalle.auto_actualiza":    {"es": "Esta página se actualiza automáticamente cada 5 segundos.", "en": "This page updates automatically every 5 seconds."},
    "detalle.inventario":        {"es": "Inventario de dispositivos",    "en": "Device inventory"},
    "detalle.col_ip":            {"es": "IP",                            "en": "IP"},
    "detalle.col_nombre":        {"es": "Nombre",                        "en": "Name"},
    "detalle.col_fabricante":    {"es": "Fabricante",                    "en": "Manufacturer"},
    "detalle.col_tipo":          {"es": "Tipo",                          "en": "Type"},
    "detalle.col_so":            {"es": "SO",                            "en": "OS"},
    "detalle.col_puertos":       {"es": "Puertos",                       "en": "Ports"},
    "detalle.col_riesgo":        {"es": "Riesgo",                        "en": "Risk"},
    "detalle.col_puntuacion":    {"es": "Puntuación",                    "en": "Score"},
    "detalle.sin_dispositivos":  {"es": "No se encontraron dispositivos en el rango especificado.", "en": "No devices found in the specified range."},
    "detalle.repetir":           {"es": "🔁 Repetir escaneo",            "en": "🔁 Repeat scan"},
    "detalle.eliminar":          {"es": "🗑 Eliminar",                   "en": "🗑 Delete"},
    "detalle.volver":            {"es": "← Volver",                     "en": "← Back"},

    # Vulnerabilidades
    "vuln.titulo":               {"es": "Vulnerabilidades",              "en": "Vulnerabilities"},
    "vuln.total":                {"es": "Total de hallazgos",            "en": "Total findings"},
    "vuln.cves":                 {"es": "CVEs conocidos",                "en": "Known CVEs"},
    "vuln.kev":                  {"es": "Con explotación activa (KEV)",  "en": "Actively exploited (KEV)"},
    "vuln.config":               {"es": "Problemas de configuración",    "en": "Configuration issues"},
    "vuln.analisis_ia":          {"es": "Análisis con IA",               "en": "AI Analysis"},
    "vuln.analisis_ia_desc":     {"es": "Análisis contextual y sugerencias de remediación generadas por IA", "en": "Contextual analysis and AI-generated remediation suggestions"},
    "vuln.btn_analizar":         {"es": "✨ Analizar con IA",            "en": "✨ Analyze with AI"},
    "vuln.btn_regenerar":        {"es": "🔄 Regenerar análisis",         "en": "🔄 Regenerate analysis"},
    "vuln.cves_detectados":      {"es": "CVEs detectados",               "en": "Detected CVEs"},
    "vuln.config_detectada":     {"es": "Problemas de configuración detectados", "en": "Detected configuration issues"},
    "vuln.legacy_titulo":        {"es": "Referencias históricas",        "en": "Historical references"},
    "vuln.legacy_desc":          {"es": "Estos CVEs tienen baja probabilidad de explotación activa (EPSS < 0.1%), son anteriores a 2015 y no están en el catálogo KEV. Se incluyen como referencia histórica.", "en": "These CVEs have low active exploitation probability (EPSS < 0.1%), predate 2015, and are not in the KEV catalog. Included as historical reference."},
    "vuln.sin_vulns":            {"es": "No se detectaron vulnerabilidades conocidas para este dispositivo.", "en": "No known vulnerabilities detected for this device."},
    "vuln.volver":               {"es": "← Volver al escaneo",          "en": "← Back to scan"},
    "vuln.ver_vulns":            {"es": "Vulnerabilidades",              "en": "Vulnerabilities"},
    "vuln.col_cve":              {"es": "CVE",                           "en": "CVE"},
    "vuln.col_cvss":             {"es": "CVSS",                          "en": "CVSS"},
    "vuln.col_epss":             {"es": "EPSS",                          "en": "EPSS"},
    "vuln.col_kev":              {"es": "KEV",                           "en": "KEV"},
    "vuln.col_desc":             {"es": "Descripción",                   "en": "Description"},
    "vuln.col_id":               {"es": "ID",                            "en": "ID"},
    "vuln.col_cvss_est":         {"es": "CVSS estimado",                 "en": "Estimated CVSS"},
    "vuln.ver_mas":              {"es": "ver más",                       "en": "show more"},
    "vuln.ver_menos":            {"es": "ver menos",                     "en": "show less"},

    # Nuevo escaneo
    "nuevo.titulo":              {"es": "Nuevo escaneo",                 "en": "New scan"},
    "nuevo.volver":              {"es": "← Volver",                     "en": "← Back"},
    "nuevo.configurar":          {"es": "Configurar escaneo de red / Dispositivo", "en": "Configure network scan / Device"},
    "nuevo.nombre_label":        {"es": "Nombre del escaneo",            "en": "Scan name"},
    "nuevo.nombre_opcional":     {"es": "(opcional)",                    "en": "(optional)"},
    "nuevo.nombre_placeholder":  {"es": "Ej: Red oficina principal, Lab IoT...", "en": "E.g.: Main office network, IoT Lab..."},
    "nuevo.nombre_ayuda":        {"es": "Un nombre descriptivo para identificar este escaneo fácilmente.", "en": "A descriptive name to easily identify this scan."},
    "nuevo.rango_label":         {"es": "Rango de red (notación CIDR) o IP de dispositivo", "en": "Network range (CIDR) or device IP"},
    "nuevo.aviso":               {"es": "El escaneo activo envía paquetes a la red especificada. Asegúrate de tener autorización para escanear ese rango.", "en": "Active scanning sends packets to the specified network. Make sure you are authorized to scan that range."},
    "nuevo.btn_iniciar":         {"es": "🔍 Iniciar escaneo",            "en": "🔍 Start scan"},

    # Perfil
    "perfil.titulo":             {"es": "Mi perfil",                     "en": "My profile"},
    "perfil.info":               {"es": "Información de la cuenta",      "en": "Account information"},
    "perfil.usuario":            {"es": "Usuario",                       "en": "Username"},
    "perfil.rol":                {"es": "Rol",                           "en": "Role"},
    "perfil.cambiar_clave":      {"es": "Cambiar contraseña",            "en": "Change password"},
    "perfil.clave_actual":       {"es": "Contraseña actual",             "en": "Current password"},
    "perfil.clave_nueva":        {"es": "Nueva contraseña",              "en": "New password"},
    "perfil.confirmar":          {"es": "Confirmar nueva contraseña",    "en": "Confirm new password"},
    "perfil.btn_actualizar":     {"es": "Actualizar contraseña",         "en": "Update password"},
    "perfil.gestionar_usuarios": {"es": "Gestionar usuarios",            "en": "Manage users"},
    "perfil.idioma":             {"es": "Idioma de la interfaz",         "en": "Interface language"},
    "perfil.idioma_es":          {"es": "Español",                       "en": "Spanish"},
    "perfil.idioma_en":          {"es": "Inglés",                        "en": "English"},
    "perfil.btn_idioma":         {"es": "Cambiar idioma",                "en": "Change language"},

    # Roles
    "rol.admin":                 {"es": "ADMIN",                         "en": "ADMIN"},
    "rol.lectura":               {"es": "LECTURA",                       "en": "READ ONLY"},

    # Configuración
    "config.titulo":             {"es": "Configuración",                 "en": "Settings"},
    "config.ia_titulo":          {"es": "Análisis con inteligencia artificial", "en": "AI Analysis"},

    # Footer
    "footer.tfe":                {"es": "Trabajo Fin de Estudios - Máster Universitario en Ciberseguridad", "en": "Master's Thesis - Cybersecurity Master's Degree"},
    "footer.fuentes":            {"es": "Fuentes:",                      "en": "Sources:"},

    # Botones comunes
    "btn.volver":                {"es": "← Volver",                     "en": "← Back"},
    "btn.guardar":               {"es": "Guardar",                       "en": "Save"},
    "btn.cancelar":              {"es": "Cancelar",                      "en": "Cancel"},
    "btn.eliminar":              {"es": "Eliminar",                      "en": "Delete"},
    "btn.ver":                   {"es": "Ver →",                        "en": "View →"},
    # Niveles de riesgo
    "nivel.critico":             {"es": "CRÍTICO",     "en": "CRITICAL"},
    "nivel.alto":                {"es": "ALTO",        "en": "HIGH"},
    "nivel.medio":               {"es": "MEDIO",       "en": "MEDIUM"},
    "nivel.bajo":                {"es": "BAJO",        "en": "LOW"},

    # Detalle escaneo - inventario
    "detalle.en_cola":           {"es": "en cola",     "en": "queued"},
    "detalle.sin_puertos":       {"es": "sin puertos", "en": "no ports"},
    "detalle.repetir_titulo":    {"es": "Repetir escaneo",   "en": "Repeat scan"},
    "detalle.repetir_iniciar":   {"es": "🔁 Iniciar",        "en": "🔁 Start"},
    "detalle.eliminar_confirma": {"es": "¿Eliminar este escaneo y todos sus datos?",
                                  "en": "Delete this scan and all its data?"},

    # Nuevo escaneo
    "nuevo.aviso_titulo":        {"es": "⚠️ Aviso importante", "en": "⚠️ Important notice"},

    # Vulnerabilidades - aviso genérico
    "vuln.aviso_parcial_titulo": {"es": "⚠ Resultados con identificación parcial",
                                  "en": "⚠ Partial identification results"},
    "vuln.aviso_parcial_desc":   {"es": "El fabricante de este dispositivo no pudo ser identificado",
                                  "en": "The manufacturer of this device could not be identified"},
    "vuln.aviso_parcial_rec":    {"es": "Se recomienda verificar manualmente los CVEs listados contra la versión de firmware o sistema operativo del dispositivo.",
                                  "en": "It is recommended to manually verify the listed CVEs against the device firmware or operating system version."},
    "vuln.cargando":             {"es": "⏳ Generando análisis...", "en": "⏳ Generating analysis..."},
    "vuln.desde_cache":          {"es": "📦 Servido desde caché", "en": "📦 Served from cache"},
    "vuln.modelo":               {"es": "Modelo:",                "en": "Model:"},
    "vuln.analisis_listo":       {"es": "✅ Análisis listo",      "en": "✅ Analysis ready"},
    "vuln.desde_cache_btn":      {"es": "📦 Desde caché",         "en": "📦 From cache"},
    "vuln.reintentar":           {"es": "✨ Reintentar",          "en": "✨ Retry"},
    "vuln.no_config_ia":         {"es": "No hay clave API configurada.",
                                  "en": "No API key configured."},
    "vuln.clave_invalida":       {"es": "La clave API no es válida.",
                                  "en": "The API key is not valid."},
    "vuln.limite_alcanzado":     {"es": "Límite de peticiones alcanzado. Espera unos minutos.",
                                  "en": "Rate limit reached. Please wait a few minutes."},
    "vuln.timeout":              {"es": "La solicitud tardó demasiado. Inténtalo de nuevo.",
                                  "en": "The request timed out. Please try again."},
    "vuln.config_link":          {"es": "Configuración",          "en": "Settings"},
    "vuln.col_id":               {"es": "ID",                     "en": "ID"},
    "vuln.legacy_no_afecta":     {"es": "No afectan la puntuación de riesgo",
                                  "en": "Do not affect the risk score"},

    # Panel
    "panel.col_ip":              {"es": "IP",           "en": "IP"},
    "panel.col_fabricante":      {"es": "Fabricante",   "en": "Manufacturer"},
    "panel.col_tipo":            {"es": "Tipo",         "en": "Type"},
    "panel.col_nivel":           {"es": "Nivel",        "en": "Level"},
    "panel.col_puntuacion":      {"es": "Puntuación",   "en": "Score"},
    "panel.col_hash":            {"es": "#",            "en": "#"},
    "panel.col_red":             {"es": "Nombre",       "en": "Name"},
    "panel.col_fecha":           {"es": "Fecha",        "en": "Date"},

    # Escaneos
    "escaneos.repetir_titulo":   {"es": "Repetir escaneo",   "en": "Repeat scan"},
    "escaneos.col_red_analizada":{"es": "Red analizada",     "en": "Network scanned"},

    # Config
    "config.zona_titulo":        {"es": "Zona horaria",       "en": "Timezone"},
    "config.zona_desc":          {"es": "Los timestamps se almacenan en UTC. Configura el desfase para mostrarlos en tu zona horaria local.",
                                  "en": "Timestamps are stored in UTC. Configure the offset to display them in your local timezone."},
    "config.zona_label":         {"es": "Desfase UTC (horas)", "en": "UTC offset (hours)"},
    "config.zona_guardar":       {"es": "Guardar zona horaria","en": "Save timezone"},
    "config.privacidad_titulo":  {"es": "Privacidad y datos", "en": "Privacy and data"},
}


def t(clave: str, idioma: str = "es") -> str:
    """Devuelve la cadena traducida para la clave e idioma dados."""
    entrada = CADENAS.get(clave)
    if not entrada:
        return clave  # Fallback: devolver la clave si no existe
    return entrada.get(idioma, entrada.get("es", clave))
