#!/bin/bash
# instalar.sh - Prepara Ubuntu 24.04 para ejecutar IoT-Guardian
# Uso: bash instalar.sh

set -e  # Detener si cualquier comando falla

echo "================================================"
echo " IoT-Guardian - Instalacion de dependencias"
echo "================================================"

# 1. Actualizar paquetes del sistema
echo ""
echo "[1/5] Actualizando paquetes del sistema..."
sudo apt-get update -q
sudo apt-get upgrade -y -q

# 2. Instalar dependencias base
echo ""
echo "[2/5] Instalando dependencias base..."
sudo apt-get install -y -q \
    ca-certificates \
    curl \
    gnupg \
    lsb-release \
    git \
    nmap \
    nano

# 3. Instalar Docker desde el repositorio oficial
echo ""
echo "[3/5] Instalando Docker..."

sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
    | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
  https://download.docker.com/linux/ubuntu \
  $(lsb_release -cs) stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt-get update -q
sudo apt-get install -y -q \
    docker-ce \
    docker-ce-cli \
    containerd.io \
    docker-buildx-plugin \
    docker-compose-plugin

# 4. Permitir usar Docker sin sudo
echo ""
echo "[4/5] Configurando permisos de Docker..."
sudo usermod -aG docker "$USER"

# 5. Verificar instalacion
echo ""
echo "[5/5] Verificando instalacion..."
docker --version
docker compose version

echo ""
echo "================================================"
echo " Instalacion completada"
echo ""
echo " IMPORTANTE: cierra esta sesion y vuelve a"
echo " conectarte para que los permisos de Docker"
echo " se apliquen correctamente."
echo ""
echo " Despues ejecuta:"
echo "   cp .env.ejemplo .env"
echo "   docker compose up --build -d"
echo ""
echo " Para probar con dispositivos simulados:"
echo "   docker compose --profile simulacion up -d"
echo " Y escanea el rango 172.18.0.0/24 desde la UI"
echo "================================================"
