FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FASTEMBED_CACHE_PATH=/app/models

ARG PRELOAD_LOCAL_MODEL=false

RUN groupadd -g 10001 appgroup \
    && useradd -u 10001 -g appgroup -m -s /bin/sh appuser \
    && mkdir -p /app/certs /app/models \
    && chown -R appuser:appgroup /app

WORKDIR /app
COPY ingestion/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

RUN if [ "$PRELOAD_LOCAL_MODEL" = "true" ]; then \
        python -c "from fastembed import TextEmbedding; TextEmbedding(model_name='sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2', cache_dir='/app/models')"; \
        chown -R appuser:appgroup /app/models; \
    fi

COPY --chown=appuser:appgroup ingestion/app /app/app
COPY --chown=appuser:appgroup certs/russian_trusted_root_ca.pem /app/certs/russian_trusted_root_ca.pem

USER 10001:10001
EXPOSE 8081
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8081", "--workers", "1"]
