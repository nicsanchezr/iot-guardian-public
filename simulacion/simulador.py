#!/usr/bin/env python3
"""
simulador.py - Simula un dispositivo IoT escuchando en puertos específicos

Cada instancia recibe por variable de entorno la lista de puertos a abrir
y los banners de servicio a responder, de forma que Nmap los detecte
correctamente y el clasificador los tipifique como se espera.

Uso:
    PUERTOS=554,80,443 python3 simulador.py
"""

import os
import socket
import threading
import time
import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger(__name__)

# ── Banners por puerto ────────────────────────────────────────────────────
# Nmap identifica servicios por el banner que responde en los primeros bytes
BANNERS: dict[int, bytes] = {
    # RTSP (cámaras IP) - respuesta mínima válida
    554:   b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: IoT-Sim-Camera/1.0\r\n\r\n",
    8554:  b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: IoT-Sim-Camera/1.0\r\n\r\n",
    # HTTP genérico (panel web del dispositivo)
    80:    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: IoT-Sim/1.0\r\n\r\n<html><body>IoT Device</body></html>",
    8080:  b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: IoT-Sim/1.0\r\n\r\n<html><body>IoT Device</body></html>",
    443:   b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
    # Telnet (administración insegura, común en routers y cámaras antiguas)
    23:    b"\xff\xfb\x01\xff\xfb\x03\xff\xfd\x18\xff\xfd\x1fIoT-Sim login: ",
    # FTP (algunos dispositivos IoT exponen FTP para configuración)
    21:    b"220 IoT-Sim FTP Server ready\r\n",
    # MQTT sin cifrado (sensores industriales, domótica)
    1883:  b"\x20\x02\x00\x00",  # CONNACK de MQTT
    # MQTT con TLS
    8883:  b"\x20\x02\x00\x00",
    # JetDirect (impresoras de red HP y compatibles)
    9100:  b"@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY=\"Ready\"\r\nONLINE=TRUE\r\n",
    # LPD (impresoras)
    515:   b"\x00",
    # IPP (impresoras modernas)
    631:   b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\n\r\n",
    # SMB (NAS, servidores Windows)
    445:   b"\x00\x00\x00\x85\xff\x53\x4d\x42",
    139:   b"\x00\x00\x00\x00",
    # SSH (presente en NAS, servidores Linux, Raspberry Pi)
    22:    b"SSH-2.0-IoT-Sim_1.0\r\n",
    # BACnet (automatización industrial/edificios)
    47808: b"\x81\x0b\x00\x11",
    # ADB (Android IoT, smart TV, cajas multimedia)
    5555:  b"CNXN\x00\x00\x00\x01",
    # Elasticsearch (NAS, servidores)
    9200:  b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":200}",
    # HTTPS
    8443:  b"HTTP/1.1 200 OK\r\n\r\n",
    # Puerto Flask/web app genérica
    5000:  b"HTTP/1.1 200 OK\r\nServer: IoT-Sim\r\n\r\n",
    # RDP (Windows)
    3389:  b"\x03\x00\x00\x0b\x06\xd0\x00\x00\x00\x00\x00",
}

BANNER_DEFECTO = b"IoT-Sim Device\r\n"


def manejar_conexion(conn: socket.socket, puerto: int):
    """Responde con el banner del servicio y cierra la conexión."""
    try:
        banner = BANNERS.get(puerto, BANNER_DEFECTO)
        conn.sendall(banner)
        # Esperar un poco por si el cliente envía datos (e.g. Nmap)
        conn.settimeout(2.0)
        try:
            conn.recv(1024)
        except Exception:
            pass
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def escuchar_puerto(puerto: int, stop_event: threading.Event):
    """Crea un socket servidor en el puerto indicado y acepta conexiones."""
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", puerto))
        srv.listen(5)
        srv.settimeout(1.0)
        logger.info(f"Puerto {puerto} abierto")

        while not stop_event.is_set():
            try:
                conn, addr = srv.accept()
                t = threading.Thread(
                    target=manejar_conexion, args=(conn, puerto), daemon=True
                )
                t.start()
            except socket.timeout:
                continue
            except Exception as e:
                if not stop_event.is_set():
                    logger.warning(f"Error en puerto {puerto}: {e}")
    except Exception as e:
        logger.error(f"No se pudo abrir el puerto {puerto}: {e}")
    finally:
        try:
            srv.close()
        except Exception:
            pass


def main():
    # Leer puertos desde variable de entorno
    puertos_env = os.getenv("PUERTOS", "80")
    nombre = os.getenv("NOMBRE_DISPOSITIVO", "dispositivo-simulado")

    puertos = []
    for p in puertos_env.split(","):
        try:
            puertos.append(int(p.strip()))
        except ValueError:
            pass

    if not puertos:
        logger.error("No se especificaron puertos válidos en PUERTOS=")
        return

    logger.info(f"Iniciando simulación de '{nombre}' en puertos: {puertos}")

    stop_event = threading.Event()
    hilos = []

    for puerto in puertos:
        t = threading.Thread(
            target=escuchar_puerto,
            args=(puerto, stop_event),
            daemon=True,
        )
        t.start()
        hilos.append(t)

    # Mantener vivo hasta señal de parada
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Deteniendo simulación...")
        stop_event.set()
        for t in hilos:
            t.join(timeout=2)


if __name__ == "__main__":
    main()
