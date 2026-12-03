FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    MODELS_DIR=/app/models HF_HOME=/app/models/hf
WORKDIR /app

COPY requirements.txt requirements-e5.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-e5.txt

COPY app ./app

# непривилегированный пользователь; модели эмбеддингов — в томе /app/models
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/models && chown -R appuser:appuser /app/models
USER 10001

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
