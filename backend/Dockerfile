FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    MODELS_DIR=/app/models HF_HOME=/app/models/hf
WORKDIR /app

COPY requirements.txt requirements-e5.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-e5.txt

# корневой сертификат НУЦ Минцифры — для TLS к GigaChat API; без сети сборка не падает (проверку можно выключить в консоли)
RUN mkdir -p /app/certs && python -c "import urllib.request as u; d=u.urlopen('https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt', timeout=20).read(); assert b'BEGIN CERTIFICATE' in d; open('/app/certs/russian_trusted_root_ca.pem','wb').write(d)" \
    || echo "сертификат Минцифры не скачан: GigaChat заработает с выключенной проверкой TLS"

COPY app ./app
# права из рабочей копии не важны (umask 077 даёт drwx------): API работает не от root и должно читать код
RUN chmod -R a+rX /app/app

# непривилегированный пользователь; модели эмбеддингов — в томе /app/models
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/models && chown -R appuser:appuser /app/models
USER 10001

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
