"""Документы по ссылке и из архива: Яндекс Диск, Google Диск / Документы, файлы GitHub, прямые ссылки, ZIP.

Безопасность:
- скачиваются только http(s)-адреса публичного интернета: адрес каждого перехода (редиректа) проверяется,
  внутренние сети (localhost, 10.x, 192.168.x, метаданные облака 169.254.169.254 …) запрещены — защита от SSRF;
- размер ограничен при скачивании потоком, а не по заголовку;
- ZIP распаковывается в память с лимитами на число файлов и общий объём (защита от «архивных бомб»),
  пути из архива на диск не пишутся.
"""
from __future__ import annotations

import io
import ipaddress
import mimetypes
import re
import socket
import zipfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Callable
from urllib.parse import parse_qs, quote, unquote, urljoin, urlparse

import httpx

from .normalize import SUPPORTED_EXT

MAX_DOWNLOAD = 100 * 1024 * 1024     # одна ссылка (в т.ч. папка Яндекс Диска архивом)
MAX_FILE = 20 * 1024 * 1024          # один документ
MAX_ZIP_FILES = 500
MAX_ZIP_TOTAL = 300 * 1024 * 1024    # распакованный объём архива
TIMEOUT = httpx.Timeout(60.0, connect=15.0)
YANDEX_HOSTS = {"disk.yandex.ru", "disk.yandex.com", "disk.yandex.kz", "disk.yandex.by", "disk.yandex.uz",
                "disk.yandex.com.tr", "yadi.sk", "disk.360.yandex.ru"}
YANDEX_API = "https://cloud-api.yandex.net/v1/disk/public/resources"
MIME_EXT = {"application/pdf": ".pdf", "text/html": ".html", "text/plain": ".txt", "text/markdown": ".md",
            "text/csv": ".csv", "application/zip": ".zip", "application/x-zip-compressed": ".zip",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx"}


class RemoteError(ValueError):
    """Понятная пользователю причина, почему ссылку не удалось загрузить."""


@dataclass
class Item:
    name: str            # имя файла (может содержать папки архива: docs/a.md)
    data: bytes
    mime: str | None
    url: str             # откуда взят (для цитаты и повторной загрузки)
    external_id: str
    meta: dict = field(default_factory=dict)


# ---------------- SSRF ----------------

def check_public_url(url: str) -> None:
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise RemoteError("нужна ссылка http(s)://…")
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == "https" else 80),
                                   proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise RemoteError(f"адрес {u.hostname} не найден (DNS)") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise RemoteError(f"адрес {u.hostname} ведёт во внутреннюю сеть ({ip}) — такие ссылки запрещены")


# в тестах подменяется (локальный transport без DNS)
guard: Callable[[str], None] = check_public_url
transport: httpx.BaseTransport | None = None


def _client() -> httpx.Client:
    return httpx.Client(timeout=TIMEOUT, follow_redirects=False, transport=transport or httpx.HTTPTransport(retries=2),
                        headers={"User-Agent": "RAG-Hub-importer/1.0"})


def _get(c: httpx.Client, url: str, limit: int | None = None) -> tuple[httpx.Response, bytes, str]:
    """GET с ручным следованием редиректам (каждый адрес проверяется) и лимитом размера."""
    limit = limit or MAX_DOWNLOAD
    for _ in range(8):
        guard(url)
        with c.stream("GET", url) as r:
            if r.is_redirect and r.headers.get("location"):
                url = urljoin(url, r.headers["location"])
                continue
            if r.status_code in (401, 403):
                raise RemoteError(f"доступ запрещён (HTTP {r.status_code}) — ссылка не публичная?")
            if r.status_code == 404:
                raise RemoteError("не найдено (HTTP 404) — ссылка удалена или опечатка")
            if r.status_code != 200:
                raise RemoteError(f"сервер ответил HTTP {r.status_code}")
            if int(r.headers.get("content-length") or 0) > limit:
                raise RemoteError(f"файл больше {limit // 1024 // 1024} МБ")
            buf = bytearray()
            for chunk in r.iter_bytes():
                buf += chunk
                if len(buf) > limit:
                    raise RemoteError(f"файл больше {limit // 1024 // 1024} МБ")
            return r, bytes(buf), url
    raise RemoteError("слишком много перенаправлений")


def _filename(r: httpx.Response, fallback: str) -> str:
    cd = r.headers.get("content-disposition", "")
    m = re.search(r"filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)", cd)
    name = unquote(m.group(1)) if m else None
    if not name:
        m = re.search(r'filename\s*=\s*"?([^";]+)"?', cd)
        if m:
            raw = m.group(1)
            try:  # некоторые серверы отдают UTF-8 в latin-1 заголовке
                raw = raw.encode("latin-1").decode("utf-8")
            except (UnicodeEncodeError, UnicodeDecodeError):
                pass
            name = unquote(raw)
    name = (name or unquote(fallback or "") or "document").strip().replace("\\", "/").split("/")[-1] or "document"
    if PurePosixPath(name).suffix.lower() not in SUPPORTED_EXT | {".zip"}:
        mime = (r.headers.get("content-type") or "").split(";")[0].strip().lower()
        ext = MIME_EXT.get(mime) or mimetypes.guess_extension(mime or "") or ""
        if ext:
            name = f"{PurePosixPath(name).stem or 'document'}{ext}"
    return name


# ---------------- распознавание ссылок ----------------

_GDOC = re.compile(r"/(document|spreadsheets|presentation)/d/([\w-]+)")
_GFILE = re.compile(r"/file/d/([\w-]+)")


def plan(url: str) -> tuple[str, str]:
    """(вид ссылки, адрес для скачивания). Для Яндекс Диска адрес получается через публичный API."""
    url = url.strip()
    u = urlparse(url)
    host = (u.hostname or "").lower()
    if u.scheme not in ("http", "https") or not host:
        raise RemoteError("нужна ссылка http(s)://…")
    if host in YANDEX_HOSTS:
        return "yandex", url
    if host == "docs.google.com":
        m = _GDOC.search(u.path)
        if not m:
            raise RemoteError("не похоже на ссылку на Google Документ, Таблицу или Презентацию")
        kind, fid = m.groups()
        export = {"document": "export?format=docx", "spreadsheets": "export?format=csv",
                  "presentation": "export/pdf"}[kind]
        return "google", f"https://docs.google.com/{kind}/d/{fid}/{export}"
    if host == "drive.google.com":
        if "/folders/" in u.path:
            raise RemoteError("папку Google Диска нельзя скачать по ссылке без ключа Google API: "
                              "скачайте её архивом (ZIP) и перетащите в окно загрузки или дайте ссылки на файлы")
        m = _GFILE.search(u.path)
        fid = m.group(1) if m else (parse_qs(u.query).get("id") or [None])[0]
        if not fid:
            raise RemoteError("не удалось найти идентификатор файла в ссылке Google Диска")
        return "google", f"https://drive.usercontent.google.com/download?id={fid}&export=download&confirm=t"
    if host == "github.com":
        parts = [p for p in u.path.split("/") if p]
        if len(parts) >= 5 and parts[2] in ("blob", "raw"):
            return "github", f"https://raw.githubusercontent.com/{parts[0]}/{parts[1]}/{'/'.join(parts[3:])}"
        if len(parts) == 2:
            raise RemoteError("это репозиторий GitHub — подключите его во вкладке «GitHub»: "
                              "тогда будут README, docs, issues и обновление по расписанию")
    return "direct", url


def fetch(url: str) -> list[Item]:
    """Скачивает документ(ы) по ссылке; архивы и папки Яндекс Диска распаковываются."""
    url = url.strip()
    kind, target = plan(url)
    with _client() as c:
        fallback = PurePosixPath(urlparse(target).path).name
        if kind == "yandex":
            guard(YANDEX_API)
            meta = c.get(YANDEX_API, params={"public_key": url, "fields": "name,type"})
            if meta.status_code == 404:
                raise RemoteError("Яндекс Диск: ресурс не найден — ссылка удалена или доступ закрыт")
            if meta.status_code != 200:
                raise RemoteError(f"Яндекс Диск: HTTP {meta.status_code}")
            info = meta.json()
            href = c.get(f"{YANDEX_API}/download", params={"public_key": url})
            if href.status_code != 200 or "href" not in href.json():
                raise RemoteError(f"Яндекс Диск не отдал ссылку на скачивание (HTTP {href.status_code})")
            target = href.json()["href"]
            fallback = info.get("name", "") + (".zip" if info.get("type") == "dir" else "")
        r, data, _final = _get(c, target)
        mime = (r.headers.get("content-type") or "").split(";")[0].strip().lower() or None
        if kind == "google" and mime == "text/html" and b"accounts.google.com" in data[:200_000]:
            raise RemoteError("Google просит войти: откройте доступ «Все, у кого есть ссылка» (просмотр)")
        name = _filename(r, fallback)
    items = expand(name, data, mime, origin=url, kind=kind)
    if not items:
        raise RemoteError(f"«{name}»: нет поддерживаемых документов (PDF, DOCX, MD, TXT, HTML…)")
    return items


def expand(name: str, data: bytes, mime: str | None, origin: str, kind: str = "upload") -> list[Item]:
    """Один файл → [Item]; ZIP → документы из архива (поддерживаемых форматов)."""
    name = _safe_name(name)
    remote = kind != "upload"
    suffix = PurePosixPath(name).suffix.lower()
    is_zip = suffix == ".zip" or (mime in ("application/zip", "application/x-zip-compressed") and suffix != ".docx")
    if not is_zip:
        if suffix not in SUPPORTED_EXT:
            raise RemoteError(f"«{name}»: формат не поддерживается")
        if len(data) > MAX_FILE:
            raise RemoteError(f"«{name}»: файл больше {MAX_FILE // 1024 // 1024} МБ")
        return [Item(name, data, mime, origin, f"url:{origin}" if remote else f"upload:{name}",
                     {"origin": kind, "link": origin} if remote else {"origin": "upload"})]
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise RemoteError(f"«{name}»: повреждённый ZIP") from exc
    items, total = [], 0
    archive = PurePosixPath(name).stem
    for info in zf.infolist():
        member = _zip_name(info)
        base = PurePosixPath(member).name
        if info.is_dir() or member.startswith("__MACOSX/") or base.startswith(".") or base.startswith("~$"):
            continue
        if PurePosixPath(member).suffix.lower() not in SUPPORTED_EXT:
            continue
        if len(items) >= MAX_ZIP_FILES:
            raise RemoteError(f"«{name}»: больше {MAX_ZIP_FILES} документов в архиве")
        if info.file_size > MAX_FILE:
            continue
        with zf.open(info) as fh:
            body = fh.read(MAX_FILE + 1)  # реальный размер, а не заявленный в заголовке архива
        if len(body) > MAX_FILE:
            continue
        total += len(body)
        if total > MAX_ZIP_TOTAL:
            raise RemoteError(f"«{name}»: распакованный архив больше {MAX_ZIP_TOTAL // 1024 // 1024} МБ")
        path = _safe_name(f"{archive}/{member}")
        items.append(Item(path, body, None, f"{origin}#{quote(member)}" if remote else origin,
                          f"url:{origin}#{member}" if remote else f"upload:{path}",
                          {"origin": kind, "archive": name, **({"link": origin} if remote else {})}))
    return items


def _zip_name(info: zipfile.ZipInfo) -> str:
    name = info.filename
    if not info.flag_bits & 0x800:  # без флага UTF-8 имена часто в cp866 (архиватор Windows)
        try:
            name = name.encode("cp437").decode("cp866")
        except (UnicodeEncodeError, UnicodeDecodeError):
            pass
    return name


def _safe_name(name: str) -> str:
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    return "/".join(parts)[-255:] or "document"
