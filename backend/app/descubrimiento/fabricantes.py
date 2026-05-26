"""
descubrimiento/fabricantes.py - Resolución de fabricante por OUI de la MAC

Usa un subconjunto de la base de datos pública de la IEEE.
Si la MAC no se encuentra, devuelve "Desconocido".
"""

import logging

logger = logging.getLogger(__name__)

# ── Subconjunto de la base OUI de la IEEE ────────────────────────────────
# Formato: prefijo de 6 dígitos hex en mayúsculas → nombre del fabricante
# Esta tabla se puede ampliar descargando la base completa de la IEEE:
# https://standards-oui.ieee.org/oui/oui.txt
_TABLA_OUI: dict[str, str] = {
    # Cámaras y videovigilancia
    "B4A2EB": "Hikvision",
    "C4F157": "Dahua Technology",
    "ACCC8E": "Dahua Technology",
    "00408C": "Axis Communications",
    "B8A44E": "Hanwha Vision",
    # Routers y equipos de red
    "50C7BF": "TP-Link",
    "B0487A": "TP-Link",
    "28EE52": "ASUS",
    "E8E0B7": "ASUS",
    "A42BB0": "Netgear",
    "208BCA": "Netgear",
    "000C42": "MikroTik",
    "DC9FDB": "Ubiquiti",
    "E09D31": "Ubiquiti",
    "0050C2": "Cisco",
    "000DF3": "Cisco",
    # Almacenamiento
    "001132": "Synology",
    "001FF3": "QNAP Systems",
    # Impresoras
    "3C2AF4": "HP",
    "70B3D5": "Canon",
    "00000C": "Epson",
    "0011BA": "Brother",
    # Smart TV / multimedia
    "D0C2B2": "Samsung Electronics",
    "843DC6": "Samsung Electronics",
    "60F1AA": "LG Electronics",
    "001E75": "Sony",
    # Fabricantes genéricos de IoT
    "ECFABC": "Espressif (ESP32/ESP8266)",
    "B4E62D": "Espressif (ESP32/ESP8266)",
    "A4CF12": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "B827EB": "Raspberry Pi Foundation",
    # Samsung Smart TV y móviles  
    "A0D7F3": "Samsung Electronics",
    "64E7D8": "Samsung Electronics",
    "8C71F8": "Samsung Electronics",
    "F49F54": "Samsung Electronics",
    # Google (Chromecast)
    "14C14E": "Google",
    "F4F5E8": "Google",
    "48D6D5": "Google",
    # ASUS routers
    "14DDA9": "ASUSTek Computer",
    "304590": "ASUSTek Computer",
    # Tuya Smart
    "806474": "Tuya Smart",
    # VMware
    "000C29": "VMware",
    "005056": "VMware",
    # Hewlett Packard
    "10E7C6": "Hewlett Packard",
    # Apple iPhone/iPad
    "A8BB56": "Apple",
    "F0DBF8": "Apple",
    # Amazon FireTV/Echo
    "0C8268": "Amazon Technologies",
    "74C246": "Amazon Technologies",
    # Motorola
    "3003C8": "Motorola",
    # Control de acceso
    "000066": "HID Global",
    "003048": "Suprema",
}


def resolver_fabricante(mac: str) -> str:
    """
    Devuelve el nombre del fabricante a partir de los primeros 6 dígitos
    (OUI) de la dirección MAC.

    Args:
        mac: Dirección MAC en cualquier formato (e.g. 'B4:A2:EB:01:02:03')

    Returns:
        Nombre del fabricante o 'Desconocido' si no se encuentra en la tabla
    """
    if not mac:
        return "Desconocido"

    # Normalizar: quitar separadores y pasar a mayúsculas
    oui = mac.upper().replace(":", "").replace("-", "").replace(".", "")[:6]

    fabricante = _TABLA_OUI.get(oui)
    if fabricante:
        return fabricante

    logger.debug(f"OUI no encontrado en tabla local: {oui} (MAC: {mac})")
    return "Desconocido"
