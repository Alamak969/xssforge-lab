FROM python:3.12-slim

WORKDIR /srv/lab
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    XSSFORGE_LAB_HOST=0.0.0.0 \
    XSSFORGE_LAB_PORT=8000

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Real PHP sub-lab (optional): mirrors the emulated 'php' category.
RUN apt-get update && apt-get install -y --no-install-recommends php-cli \
    && rm -rf /var/lib/apt/lists/*

COPY . .
RUN chmod +x docker_start.sh start.sh setup.sh

# gunicorn, single worker on purpose: sqlite + single-user lab
EXPOSE 8000 8002
CMD ["./docker_start.sh"]
