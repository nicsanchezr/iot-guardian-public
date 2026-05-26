"""
descubrimiento/clasificador.py - Clasificación heurística de dispositivos IoT

Determina el tipo de dispositivo a partir de la combinación de puertos abiertos,
servicios detectados, fabricante y sistema operativo.
Las reglas se ordenan de mayor a menor especificidad.
"""

# ── Tipos de dispositivo reconocidos ──────────────────────────────────────
TIPOS = {
    "camara_ip":          "Cámara IP",
    "router_gateway":     "Router / Gateway",
    "impresora":          "Impresora de red",
    "nas":                "Almacenamiento en red (NAS)",
    "dispositivo_medico": "Dispositivo médico conectado",
    "sensor_industrial":  "Sensor / Controlador industrial",
    "smart_tv":           "Smart TV / Multimedia",
    "asistente_voz":      "Asistente de voz",
    "equipo_acceso":      "Control de acceso",
    "equipo_red":         "Equipo de red",
    "servidor_voip":      "Servidor VoIP / PBX",
    "hipervisor":         "Hipervisor / Servidor de virtualizacion",
    "servidor_linux":     "Servidor Linux",
    "servidor_windows":   "Servidor Windows",
    "equipo_usuario":     "Equipo de usuario",
    "desconocido":        "Desconocido",
}

# ── Puertos con fuerte asociación a tipos IoT ─────────────────────────────
_PUERTOS_RTSP   = {554, 8554}          # Streaming de cámaras IP
_PUERTOS_MQTT   = {1883, 8883}         # Protocolo IoT pub/sub
_PUERTOS_TUYA   = {6668, 6669}         # Tuya local API (control local sin nube)
_PUERTOS_BACNET = {47808}              # Automatización de edificios
_PUERTOS_TELNET = {23}                 # Gestión insegura (común en IoT)
_PUERTOS_FTP    = {21}
_PUERTOS_HTTP   = {80, 8080, 8008}
_PUERTOS_CAST   = {8008, 8009, 8443}      # Chromecast / Google Cast
_PUERTOS_HTTPS  = {443, 8443}
_PUERTOS_SMB    = {139, 445}
_PUERTOS_RDP    = {3389}
_PUERTOS_PRINT  = {9100, 515, 631}     # JetDirect, LPD, IPP
_PUERTOS_SIP    = {5060, 5061}         # SIP (VoIP/PBX)
_PUERTOS_IAX2   = {4569}              # IAX2 (Asterisk/FreePBX)
_PUERTOS_BD     = {3306, 5432, 27017, 6379, 9200}  # MySQL, PostgreSQL, MongoDB, Redis, Elasticsearch
_PUERTOS_VMWARE = {902, 903, 5900, 5988, 5989, 8300}  # VMware authd, VMRC, CIM, vSphere

# ── Fabricantes asociados a tipos de dispositivo ──────────────────────────
_FAB_CAMARAS    = {"hikvision", "dahua", "axis", "hanwha", "bosch security",
                   "vivotek", "geovision", "uniview"}
_FAB_ROUTERS    = {"tp-link", "asus", "netgear", "linksys", "mikrotik",
                   "ubiquiti", "cisco", "d-link", "zyxel", "huawei",
                   "asustek", "asus computer"}
_FAB_IMPRESORAS = {"hp", "canon", "epson", "brother", "xerox", "ricoh",
                   "lexmark", "konica minolta"}
_FAB_NAS        = {"synology", "qnap", "buffalo", "western digital", "seagate"}
_FAB_SMART_TV   = {"samsung", "lg electronics", "sony", "philips", "hisense",
                   "tcl", "vizio", "google"}
_FAB_TUYA       = {"espressif", "tuya", "beken", "hangzhou tuya"}
_FAB_CHROMECAST = {"google"}


def clasificar_dispositivo(
    puertos: list[int],
    servicios: list[dict],
    fabricante: str,
    sistema_operativo: str,
    hostname: str = "",
) -> str:
    """
    Clasifica el tipo de dispositivo aplicando reglas heurísticas en orden
    de especificidad. Devuelve el identificador de tipo (clave de TIPOS).
    """
    fab_lower  = fabricante.lower()
    so_lower   = sistema_operativo.lower()
    host_lower = hostname.lower()
    puertos_s  = set(puertos)
    nombres_sv = {s.get("nombre", "").lower() for s in servicios}
    productos  = {s.get("producto", "").lower() for s in servicios}

    # ── Reglas de alta especificidad (puertos muy específicos) ────────────

    # Cámara IP: RTSP o fabricante conocido de cámaras
    if puertos_s & _PUERTOS_RTSP or fab_lower in _FAB_CAMARAS:
        return "camara_ip"

    # Sensor / controlador industrial: BACnet, MQTT o Tuya local
    if puertos_s & (_PUERTOS_BACNET | _PUERTOS_MQTT | _PUERTOS_TUYA):
        return "sensor_industrial"

    # Router por fabricante - ANTES que impresora para evitar falso positivo
    # por puerto 9100 que algunos routers exponen
    if fab_lower in _FAB_ROUTERS:
        return "router_gateway"

    # Impresora: puertos de impresión o fabricante conocido
    if puertos_s & _PUERTOS_PRINT or fab_lower in _FAB_IMPRESORAS:
        return "impresora"

    # NAS: fabricante conocido
    if fab_lower in _FAB_NAS:
        return "nas"

    # Chromecast / Google Cast: puertos 8008/8009 o fabricante Google
    if puertos_s & _PUERTOS_CAST or "google" in fab_lower:
        return "smart_tv"

    # Samsung → smart_tv por fabricante (aunque no tenga puertos detectados)
    if "samsung" in fab_lower:
        return "smart_tv"

    # Smart TV: fabricante conocido con HTTP abierto
    if fab_lower in _FAB_SMART_TV and puertos_s & (_PUERTOS_HTTP | _PUERTOS_HTTPS):
        return "smart_tv"

    # Dispositivo Tuya / Espressif: tipico en IoT de consumo (AC, enchufes, sensores)
    if any(x in fab_lower for x in _FAB_TUYA):
        return "sensor_industrial"

    # ── Reglas de especificidad media (combinación de señales) ────────────

    # Equipo de red genérico: Telnet + HTTP sin otros marcadores fuertes
    if puertos_s & _PUERTOS_TELNET and puertos_s & _PUERTOS_HTTP:
        return "equipo_red"

    # ── VoIP / PBX: SIP, IAX2, o producto Asterisk detectado ────────────
    if puertos_s & (_PUERTOS_SIP | _PUERTOS_IAX2):
        return "servidor_voip"
    if any(x in productos for x in ("asterisk", "freepbx", "freeswitch", "opensips", "kamailio")):
        return "servidor_voip"

    # ── Reglas por sistema operativo ──────────────────────────────────────

    # Amazon Fire TV / Android TV detectado por Nmap
    if any(x in so_lower for x in ("fire tv", "android tv", "roku", "apple tv")):
        return "smart_tv"

    if "windows" in so_lower:
        # "Server" en el SO indica servidor; RDP sin SMB sugiere equipo de usuario
        if "server" in so_lower or puertos_s & _PUERTOS_SMB:
            return "servidor_windows"
        if puertos_s & _PUERTOS_RDP:
            return "equipo_usuario"
        return "servidor_windows"

    # ESXi / hipervisores: por OS (FreeBSD/VMkernel) O por puertos especificos
    # Puertos VMware: 902 (authd), 903 (VMRC), 5988/5989 (CIM), 8300 (vSphere)
    if any(x in so_lower for x in ("esxi", "vmkernel", "freebsd", "xenserver", "proxmox")):
        return "hipervisor"
    if puertos_s & _PUERTOS_VMWARE:
        return "hipervisor"
    # Combinacion: puerto 443 + 902 es muy caracteristica de ESXi
    if 902 in puertos_s and puertos_s & {443, 80}:
        return "hipervisor"

    # lwIP en SO → microcontrolador IoT (ESP32, ESP8266, STM32, etc.)
    # lwIP es el stack TCP/IP embebido estándar en microcontroladores
    if "lwip" in so_lower:
        return "sensor_industrial"

    # Apple iOS / macOS → equipo de usuario (iPhone, iPad, Mac)
    if any(x in so_lower for x in ("ios", "darwin", "iphone", "ipad", "macos", "mac os")):
        return "equipo_usuario"

    # Router por hostname - antes de regla SO Linux para evitar falso servidor_linux
    if any(x in host_lower for x in ("rt-ac", "rt-n", "rt-ax", "asus",
                                      "tplink", "tp-link", "netgear",
                                      "mikrotik", "fritzbox", "fritz")):
        return "router_gateway"

    # Smart TV por hostname - antes de regla SO Linux (Samsung TV detectado como Linux)
    if any(x in host_lower for x in ("samsung", "smarttv", "firetv", "fire-tv",
                                      "appletv", "rokutv", "lgtv", "bravia")):
        return "smart_tv"

    if any(x in so_lower for x in ("linux", "ubuntu", "debian", "centos", "fedora", "rhel")):
        return "servidor_linux"

    # Dispositivo Tuya/ESP por hostname lwip (stack TCP/IP de microcontroladores)
    if "lwip" in host_lower or "esp32" in host_lower or "esp8266" in host_lower:
        return "sensor_industrial"

    # ── Override de fingerprints incorrectos de Nmap ─────────────────────────
    # Nmap puede identificar incorrectamente dispositivos ESP32/IoT con firmas
    # de impresoras HP o equipos de red antiguos por similitud en el stack TCP/IP.
    # El hostname es una señal más fiable que el OS fingerprint en estos casos.

    # ESP32/microcontroladores identificados como impresoras u otros
    if any(x in host_lower for x in ("esp32", "esp8266", "esp-", "lwip", "tasmota",
                                      "shelley", "shelly", "sonoff", "tuya")):
        # Reclasificar como sensor_industrial independiente del OS detectado
        return "sensor_industrial"

    # Instancias cloud con fingerprint incorrecto
    if any(x in host_lower for x in ("ec2.internal", ".compute.", ".cloud", "azure", "gcp",
                                       "digitalocean", "linode", "vultr")):
        return "servidor_linux"

    # ── Reglas por nombre de servicio ────────────────────────────────────

    if "rtsp" in nombres_sv or "rtsp" in productos:
        return "camara_ip"

    if "mqtt" in nombres_sv or "mqtt" in productos:
        return "sensor_industrial"

    return "desconocido"
