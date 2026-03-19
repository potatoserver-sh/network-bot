FROM python:3.11-slim

# Install nmap (network scanning) and iputils-ping (ping command)
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY bot.py .

# SQLite database will live in /data (mounted from host)
VOLUME ["/data"]

CMD ["python", "-u", "bot.py"]