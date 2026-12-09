FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt 'gunicorn>=23,<24' \
    && useradd --create-home --uid 10001 vault \
    && mkdir -p /data \
    && chown vault:vault /data
COPY app.py documents.py storage.py views.py run.py wsgi.py schema.sql style.css ./
USER vault
ENV TRUSTVAULT_PRODUCTION=1 TRUSTVAULT_DATA=/data PORT=8000 PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["sh", "-c", "exec gunicorn --workers 1 --threads 4 --timeout 60 --access-logfile - --error-logfile - --bind 0.0.0.0:${PORT:-8000} 'app:create_app()'"]

