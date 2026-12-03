#!/usr/bin/env bash
# Скачивает корневой сертификат НУЦ Минцифры (нужен для TLS к API GigaChat) и включает проверку SSL.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p certs
url="https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt"
echo "Скачиваю $url"
curl -fsSL "$url" -o certs/russian_trusted_root_ca.pem
grep -q "BEGIN CERTIFICATE" certs/russian_trusted_root_ca.pem || { echo "Файл не похож на PEM-сертификат"; rm -f certs/russian_trusted_root_ca.pem; exit 1; }
if [[ -f .env ]]; then
  sed -i "s|^GIGACHAT_CA_BUNDLE=.*|GIGACHAT_CA_BUNDLE=/app/certs/russian_trusted_root_ca.pem|; s/^GIGACHAT_VERIFY_SSL=.*/GIGACHAT_VERIFY_SSL=true/" .env
fi
echo "Готово: certs/russian_trusted_root_ca.pem (в .env включена проверка TLS)"
