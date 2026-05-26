# IoT-Guardian

Prueba de concepto (PoC) de plataforma open source para el descubrimiento, inventario y evaluacion de riesgos de seguridad en dispositivos IoT.

El sistema integra herramientas de descubrimiento activo de red, fuentes de inteligencia de amenazas abiertas (NVD, EPSS, KEV) y un motor de riesgo contextual de cuatro factores, generando reportes en formato visual imprimible, CycloneDX JSON 1.5 (VDR) y CSV.

Desarrollado como Trabajo Fin de Estudios del Master Universitario en Ciberseguridad - UNIR 2026.

---

## Caracteristicas principales

- Descubrimiento activo de dispositivos en redes locales mediante Nmap
- Clasificacion heuristica de 11 tipos de dispositivos IoT (camara IP, sensor industrial, smart TV, hipervisor, servidor VoIP, impresora, NAS, router, equipo de usuario, servidor Linux/Windows)
- Resolucion de fabricante por OUI de direccion MAC
- Evaluacion de vulnerabilidades con NVD API v2, enriquecida con scores EPSS y catalogo KEV de CISA
- Deteccion de configuraciones inseguras especificas para IoT (7 reglas IOT-CFG)
- Motor de riesgo contextual con factores tecnico, explotabilidad, contextual y exposicion
- Analisis asistido por IA (OpenRouter) con soporte bilingue ES/EN
- Reportes en PDF imprimible, CycloneDX JSON 1.5 (VDR) y CSV
- Interfaz web con autenticacion, roles, modo oscuro/claro e internacionalizacion ES/EN
- Despliegue mediante Docker Compose con requisitos minimos de 2 GB RAM

---

## Requisitos

- Docker y Docker Compose
- Linux, macOS o Windows con Docker Desktop
- 2 GB RAM minimo
- Acceso a la red a analizar (para escaneo de red real)

---

## Instalacion

```bash
git clone https://github.com/nicsanchezr/iot-guardian-public.git
cd iot-guardian-public
cp .env.ejemplo .env
docker compose up --build -d
```

La interfaz queda disponible en **http://localhost:5000**. El primer acceso solicita crear el usuario administrador.

---

## Probar con dispositivos simulados

Sin necesidad de una red real, el perfil de simulacion levanta seis contenedores que emulan dispositivos IoT con banners de servicio reales:

```bash
docker compose --profile simulacion up -d
```

Lanzar un escaneo apuntando al rango `172.18.0.0/24` desde la interfaz web. Los dispositivos simulados incluyen camara IP (RTSP), sensor MQTT, router con Telnet, impresora JetDirect, NAS y dispositivo industrial BACnet.

---

## API key de NVD (recomendado)

Sin API key el limite es 5 peticiones cada 30 segundos, lo que hace los escaneos lentos. Con API key gratuita sube a 50 peticiones cada 30 segundos.

Solicitar en: https://nvd.nist.gov/developers/request-an-api-key

Una vez obtenida, configurarla en la interfaz web bajo Configuracion > Fuentes de inteligencia, o en el archivo `.env`:

```
NVD_API_KEY=tu-clave-aqui
```

---

## Estructura del proyecto

```
iot-guardian-public/
├── docker-compose.yml          # Orquestacion de servicios
├── .env.ejemplo                # Variables de entorno de referencia
├── simulacion/                 # Contenedores de dispositivos IoT simulados
└── backend/
    ├── Dockerfile
    ├── requirements.txt
    └── app/
        ├── modelos.py                  # Estructuras de datos del dominio
        ├── descubrimiento/
        │   ├── escaner.py              # Descubrimiento activo (Nmap)
        │   ├── clasificador.py         # Clasificacion heuristica de dispositivos
        │   └── fabricantes.py          # Resolucion de fabricante por OUI
        ├── vulnerabilidades/
        │   ├── fuentes.py              # Clientes NVD, EPSS, KEV
        │   ├── evaluador.py            # Correlacion CVE-dispositivo
        │   └── configuraciones.py      # Reglas IOT-CFG
        ├── riesgo/
        │   └── motor.py                # Motor de puntuacion contextual
        ├── almacenamiento/
        │   └── repositorio.py          # Persistencia SQLite
        ├── tareas/
        │   └── cola.py                 # Cola asincrona Celery
        ├── ia/
        │   └── analizador.py           # Analisis con LLM via OpenRouter
        ├── reportes/
        │   └── generador.py            # PDF, CycloneDX JSON 1.5, CSV
        └── web/
            ├── servidor.py             # Aplicacion Flask
            ├── autenticacion.py        # Autenticacion bcrypt
            ├── i18n.py                 # Internacionalizacion ES/EN
            └── plantillas/             # Templates Jinja2
```

---

## Acceso a red real con resolucion de MACs

Por defecto el trabajador corre en la red Docker interna. Para ver direcciones MAC en redes locales, usar el perfil host-network (requiere Linux):

```bash
docker compose --profile host-network up -d
```

Esto levanta el trabajador con `network_mode: host`, dando acceso directo a la interfaz de red del host y permitiendo capturar respuestas ARP.

---

## Variables de entorno

| Variable | Descripcion | Por defecto |
|----------|-------------|-------------|
| `NVD_API_KEY` | API key de NVD para mayor rate limit | (vacio) |
| `OPENROUTER_API_KEY` | API key de OpenRouter para analisis IA | (vacio, modulo opcional) |
| `SECRET_KEY` | Clave secreta Flask para sesiones | Generada automaticamente |
| `REDIS_URL` | URL de conexion al broker Redis | `redis://redis:6379/0` |

---

## Licencia

MIT License. Ver archivo LICENSE.

---

## Creditos

- [Nmap](https://nmap.org/) - Descubrimiento activo de red
- [NVD / NIST](https://nvd.nist.gov/) - Base de datos de vulnerabilidades
- [EPSS / FIRST](https://www.first.org/epss/) - Scores de explotabilidad
- [KEV / CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) - Catalogo de vulnerabilidades explotadas
- [CycloneDX / OWASP](https://cyclonedx.org/) - Estandar VDR
