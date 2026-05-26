"""
descubrimiento/escaner.py - Modulo de descubrimiento activo de dispositivos IoT - Módulo de descubrimiento activo de dispositivos

Responsabilidades:
  1. Barrido de equipos activos en el rango especificado
  2. Escaneo de puertos y detección de servicios por equipo
  3. Clasificación heurística del tipo de dispositivo
  4. Identificación de fabricante mediante OUI de la dirección MAC
"""

import logging
import socket
from datetime import datetime
from typing import Optional

import nmap

from app.modelos import Dispositivo
from app.descubrimiento.clasificador import clasificar_dispositivo
from app.descubrimiento.fabricantes import resolver_fabricante

logger = logging.getLogger(__name__)


class EscanerRed:
    """
    Escáner de red basado en Nmap.
    Ejecuta el descubrimiento en dos fases:
      Fase 1 - barrido rápido para identificar equipos activos.
      Fase 2 - escaneo detallado por equipo (puertos, servicios, SO).
    """

    # Argumentos de Nmap para cada fase
    ARGS_FASE1 = "-sn -T4"                         # Solo ping, sin escaneo de puertos
    # Fase 2: escaneo completo con timeout generoso para dispositivos IoT en WiFi.
    # --host-timeout 90s: hasta 90s por host (ESP32, Tuya y similares pueden ser lentos)
    # --max-retries 2: 2 reintentos para cubrir pérdidas de paquetes en WiFi
    # -T3: más conservador que T4, mejor para redes inalámbricas con latencia variable
    ARGS_FASE2 = "-sV -O -T3 --open --host-timeout 90s --max-retries 2 -p 21,22,23,25,53,80,443,554,902,903,1883,3306,4569,5000,5060,5061,5432,5555,5988,5989,6668,8008,8009,8080,8300,8443,8883,9100,9200,27017,47808"
    # Puertos seleccionados por su relevancia en entornos IoT:
    # 21/22/23 - FTP/SSH/Telnet, 80/443/8080/8443 - HTTP/S,
    # 554 - RTSP (camaras IP), 1883/8883 - MQTT, 47808 - BACnet (IoT industrial)
    # 5060/5061 - SIP (VoIP/PBX), 4569 - IAX2 (Asterisk/FreePBX)
    # 3306/5432/27017 - bases de datos, 9100 - impresora JetDirect

    def __init__(self):
        try:
            self._nm = nmap.PortScanner()
        except nmap.PortScannerError:
            raise RuntimeError(
                "Nmap no está instalado o no es accesible. "
                "Instalar con: sudo apt-get install nmap"
            )

    def escanear(self, rango_cidr: str, id_escaneo: int,
                  repo=None) -> list[Dispositivo]:
        """
        Punto de entrada principal. Ejecuta el escaneo completo del rango.
        Si se pasa repo, actualiza el progreso en la BD durante el escaneo.
        """
        logger.info(f"Iniciando descubrimiento activo en {rango_cidr} (escaneo #{id_escaneo})")

        # Fase 1: identificar equipos activos
        ips_activas = self._fase1_barrido(rango_cidr)
        logger.info(f"Equipos activos encontrados: {len(ips_activas)}")

        if not ips_activas:
            return []

        total = len(ips_activas)
        if repo:
            repo.actualizar_progreso(id_escaneo,
                f"Fase 1/3 completada - {total} hosts activos. Iniciando escaneo detallado...")

        # Fase 2: escaneo detallado por equipo con actualizacion de progreso
        dispositivos = []
        for i, ip in enumerate(ips_activas, 1):
            if repo:
                repo.actualizar_progreso(id_escaneo,
                    f"Fase 2/3 - Escaneando {ip} ({i}/{total})...")
            try:
                dispositivo = self._fase2_escaneo_detallado(ip, id_escaneo)
                if dispositivo:
                    dispositivos.append(dispositivo)
                else:
                    dispositivo_minimo = self._dispositivo_sin_puertos(ip, id_escaneo)
                    if dispositivo_minimo:
                        dispositivos.append(dispositivo_minimo)
            except Exception as e:
                logger.warning(f"Error al escanear {ip}: {e}")
                continue

        logger.info(f"Descubrimiento completado: {len(dispositivos)} dispositivos procesados")
        return dispositivos

    def _dispositivo_sin_puertos(self, ip: str, id_escaneo: int) -> Optional[Dispositivo]:
        """Crea un Dispositivo mínimo para hosts activos sin puertos abiertos."""
        try:
            nombre_equipo = self._resolver_nombre(ip)
            # Intentar obtener MAC del ping sweep previo
            mac = ""
            if ip in self._nm.all_hosts():
                datos = self._nm[ip]
                if "mac" in datos.get("addresses", {}):
                    mac = datos["addresses"]["mac"]

            fabricante = resolver_fabricante(mac) if mac else "Desconocido"
            tipo_dispositivo = clasificar_dispositivo(
                puertos=[], servicios=[],
                fabricante=fabricante,
                sistema_operativo="",
                hostname=nombre_equipo or "",
            )
            logger.info(f"{ip} - host activo sin puertos abiertos detectados")
            return Dispositivo(
                ip=ip, mac=mac,
                nombre_equipo=nombre_equipo,
                fabricante=fabricante,
                tipo_dispositivo=tipo_dispositivo,
                sistema_operativo="",
                puertos_abiertos=[],
                servicios=[],
                primera_vez_visto=datetime.utcnow(),
                ultima_vez_visto=datetime.utcnow(),
                id_escaneo=id_escaneo,
            )
        except Exception as e:
            logger.warning(f"Error creando dispositivo mínimo para {ip}: {e}")
            return None

    def _fase1_barrido(self, rango_cidr: str) -> list[str]:
        """Barrido de equipos activos con ping (ICMP + TCP SYN en puerto 80)."""
        try:
            self._nm.scan(hosts=rango_cidr, arguments=self.ARGS_FASE1)
            return [
                ip for ip in self._nm.all_hosts()
                if self._nm[ip].state() == "up"
            ]
        except Exception as e:
            logger.error(f"Error en barrido de equipos: {e}")
            return []

    def _fase2_escaneo_detallado(self, ip: str, id_escaneo: int) -> Optional[Dispositivo]:
        """Escaneo detallado de un equipo: puertos, servicios, sistema operativo.
        
        Usa -T3 con timeout generoso para cubrir dispositivos IoT en WiFi que pueden
        ser lentos respondiendo (ESP32, Tuya, camaras IP, sensores industriales).
        Si el host no tiene puertos abiertos devuelve None y el caller crea un
        dispositivo minimo con los datos del ping sweep.
        """
        try:
            self._nm.scan(hosts=ip, arguments=self.ARGS_FASE2)
        except Exception as e:
            logger.warning(f"Error en escaneo detallado de {ip}: {e}")
            return None

        if ip not in self._nm.all_hosts():
            return None

        datos = self._nm[ip]

        # Extraer MAC y nombre de equipo
        mac = ""
        if "mac" in datos["addresses"]:
            mac = datos["addresses"]["mac"]
        nombre_equipo = self._resolver_nombre(ip)

        # Extraer puertos y servicios
        puertos_abiertos, servicios = self._extraer_servicios(datos)

        # Detectar sistema operativo
        sistema_operativo = self._detectar_so(datos)

        # Resolver fabricante desde OUI de la MAC
        fabricante = resolver_fabricante(mac) if mac else "Desconocido"

        # Clasificar tipo de dispositivo
        tipo_dispositivo = clasificar_dispositivo(
            puertos=puertos_abiertos,
            servicios=servicios,
            fabricante=fabricante,
            sistema_operativo=sistema_operativo,
            hostname=nombre_equipo or "",
        )

        return Dispositivo(
            ip=ip,
            mac=mac,
            nombre_equipo=nombre_equipo,
            fabricante=fabricante,
            tipo_dispositivo=tipo_dispositivo,
            sistema_operativo=sistema_operativo,
            puertos_abiertos=puertos_abiertos,
            servicios=servicios,
            primera_vez_visto=datetime.utcnow(),
            ultima_vez_visto=datetime.utcnow(),
            id_escaneo=id_escaneo,
        )

    def _extraer_servicios(self, datos_equipo) -> tuple[list[int], list[dict]]:
        """Extrae la lista de puertos abiertos y los servicios detectados."""
        puertos_abiertos = []
        servicios = []

        for protocolo in datos_equipo.all_protocols():
            for puerto in datos_equipo[protocolo].keys():
                info_puerto = datos_equipo[protocolo][puerto]
                if info_puerto["state"] == "open":
                    puertos_abiertos.append(puerto)
                    servicios.append({
                        "puerto": puerto,
                        "protocolo": protocolo,
                        "nombre": info_puerto.get("name", ""),
                        "producto": info_puerto.get("product", ""),
                        "version": info_puerto.get("version", ""),
                    })

        return sorted(puertos_abiertos), servicios

    def _detectar_so(self, datos_equipo) -> str:
        """Extrae el sistema operativo detectado por Nmap, si está disponible."""
        try:
            if datos_equipo["osmatch"]:
                return datos_equipo["osmatch"][0]["name"]
        except (KeyError, IndexError):
            pass
        return ""

    def _resolver_nombre(self, ip: str) -> str:
        """Intenta resolver el nombre de equipo por DNS inverso."""
        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror):
            return ""
