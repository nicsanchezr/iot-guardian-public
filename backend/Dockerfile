FROM python:3.11-slim

# Instalar Nmap y dependencias del sistema
RUN apt-get update && apt-get install -y \
    nmap \
    libpango-1.0-0 \
    libpangoft2-1.0-0 \
    libffi-dev \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Instalar dependencias Python
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiar código fuente
COPY . .

# Punto de entrada por defecto: servidor Flask
CMD ["flask", "--app", "app.web.servidor", "run", "--host=0.0.0.0", "--port=5000", "--debug"]
