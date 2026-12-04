/** Добавление документов: перетаскиванием (файлы, папки, ZIP), по ссылке (Яндекс Диск, Google Диск, GitHub)
 *  и репозиторием GitHub. Файлы уходят пачками, чтобы большой набор не упирался в лимит запроса. */
import { DragEvent, useMemo, useRef, useState } from "react";
import { call } from "../api";
import { useSettings } from "../App";
import { Icon } from "../icons";
import { Badge, Btn, Card, ErrorBox, FLAG_LABEL, Field, StatusBadge } from "../ui";

const ACCEPT = ".pdf,.docx,.md,.markdown,.txt,.rst,.html,.htm,.csv,.json,.yaml,.yml,.zip";
const EXT = new Set(ACCEPT.split(","));
const MAX_BATCH = 20 * 1024 * 1024; // байт в одном запросе (лимит прокси — 110 МБ, держим запас)
const MAX_FILES = 25;
const MAX_ONE = 100 * 1024 * 1024;

type Queued = { file: File; path: string };
type Result = { file: string; source?: string; status: string; error?: string | null; document_id?: string };

const ext = (name: string) => (name.match(/\.[^./]+$/)?.[0] || "").toLowerCase();
const size = (n: number) => (n > 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(1)} МБ` : `${Math.max(1, Math.round(n / 1024))} КБ`);

/** Файлы и папки из перетаскивания (папки обходятся рекурсивно). */
async function dropped(dt: DataTransfer): Promise<Queued[]> {
  const entries = Array.from(dt.items || [])
    .map((i) => (i.kind === "file" ? (i as any).webkitGetAsEntry?.() : null))
    .filter(Boolean);
  if (!entries.length) return Array.from(dt.files).map((f) => ({ file: f, path: f.name }));
  const out: Queued[] = [];
  const walk = async (entry: any, prefix: string): Promise<void> => {
    if (entry.isFile) {
      const file: File = await new Promise((ok, fail) => entry.file(ok, fail));
      out.push({ file, path: prefix + file.name });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      // readEntries отдаёт содержимое папки частями — читаем, пока не вернёт пусто
      for (;;) {
        const batch: any[] = await new Promise((ok, fail) => reader.readEntries(ok, fail));
        if (!batch.length) break;
        for (const e of batch) await walk(e, `${prefix}${entry.name}/`);
      }
    }
  };
  for (const e of entries) await walk(e, "");
  return out;
}

function batches(q: Queued[]): Queued[][] {
  const out: Queued[][] = [];
  let cur: Queued[] = [];
  let bytes = 0;
  for (const it of q) {
    if (cur.length && (bytes + it.file.size > MAX_BATCH || cur.length >= MAX_FILES)) {
      out.push(cur);
      cur = [];
      bytes = 0;
    }
    cur.push(it);
    bytes += it.file.size;
  }
  if (cur.length) out.push(cur);
  return out;
}

export function FlagPicker({ flags, onChange }: { flags: string[]; onChange: (f: string[]) => void }) {
  return (
    <Field label="Флаги чувствительности" hint="что содержат документы; неразмеченные ПДн и секреты всё равно маскируются, но рождают инцидент ИБ">
      <div className="chips-inline">
        {Object.entries(FLAG_LABEL).map(([k, v]) => (
          <label key={k} className="check small">
            <input type="checkbox" checked={flags.includes(k)} onChange={(e) => onChange(e.target.checked ? [...flags, k] : flags.filter((x) => x !== k))} />
            {v}
          </label>
        ))}
      </div>
    </Field>
  );
}

export function Results({ res }: { res: Result[] }) {
  const count = (s: string) => res.filter((r) => r.status === s).length;
  const errors = res.filter((r) => r.status === "error");
  return (
    <div className="stack gap-s" role="status">
      <div className="row gap-xs wrap">
        {count("created") > 0 && <Badge kind="good">новых: {count("created")}</Badge>}
        {count("updated") > 0 && <Badge kind="info">обновлено: {count("updated")}</Badge>}
        {count("unchanged") > 0 && <Badge>без изменений: {count("unchanged")}</Badge>}
        {errors.length > 0 && <Badge kind="critical">ошибок: {errors.length}</Badge>}
      </div>
      <ul className="result-list small">
        {res.map((r, i) => (
          <li key={`${r.file}-${i}`}>
            <StatusBadge value={r.status === "error" ? "error" : "done"} /> <span className="mono">{r.file}</span>
            {r.status !== "error" && <span className="muted"> · {r.status}</span>}
            {r.error && <div className="text-critical">{r.error}</div>}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Зона перетаскивания: файлы, папки целиком и ZIP-архивы; загрузка пачками с прогрессом. */
export function UploadBox({ sourceId, onDone }: { sourceId: string; onDone?: () => void }) {
  const { key } = useSettings();
  const [queue, setQueue] = useState<Queued[]>([]);
  const [skipped, setSkipped] = useState<string[]>([]);
  const [flags, setFlags] = useState<string[]>([]);
  const [over, setOver] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [res, setRes] = useState<Result[] | null>(null);
  const [error, setError] = useState<any>(null);
  const files = useRef<HTMLInputElement>(null);
  const folder = useRef<HTMLInputElement>(null);

  const add = (items: Queued[]) => {
    const ok: Queued[] = [];
    const bad: string[] = [];
    for (const it of items) {
      const base = it.path.split("/").pop() || "";
      if (base.startsWith(".") || it.path.includes("__MACOSX/")) continue;
      if (!EXT.has(ext(it.path))) bad.push(`${it.path} — формат не поддерживается`);
      else if (it.file.size > MAX_ONE) bad.push(`${it.path} — больше 100 МБ`);
      else ok.push(it);
    }
    setQueue((q) => {
      const seen = new Set(q.map((x) => x.path));
      return [...q, ...ok.filter((x) => !seen.has(x.path))];
    });
    setSkipped((s) => [...s, ...bad]);
    setRes(null);
  };

  const onDrop = async (e: DragEvent) => {
    e.preventDefault();
    setOver(false);
    add(await dropped(e.dataTransfer));
  };

  const upload = async () => {
    const parts = batches(queue);
    setProgress({ done: 0, total: queue.length });
    setError(null);
    const all: Result[] = [];
    try {
      let done = 0;
      for (const part of parts) {
        const form = new FormData();
        part.forEach((x) => form.append("files", x.file, x.path));
        form.append("flags", flags.join(","));
        all.push(...(await call<Result[]>(`/api/v1/admin/sources/${sourceId}/upload`, { key, form })));
        done += part.length;
        setProgress({ done, total: queue.length });
        setRes([...all]);
      }
      setQueue([]);
      setSkipped([]);
      onDone?.();
    } catch (e) {
      setError(e);
    } finally {
      setProgress(null);
    }
  };

  const total = queue.reduce((s, x) => s + x.file.size, 0);
  return (
    <div className="stack gap-s">
      <div
        className={`dropzone ${over ? "is-over" : ""}`}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={onDrop}
      >
        <Icon name="upload" size={26} />
        <b>Перетащите сюда файлы, папки или ZIP-архив</b>
        <span className="muted small">PDF, DOCX, MD, TXT, HTML, CSV · документ до 20 МБ, архив до 100 МБ</span>
        <div className="row gap-xs">
          <Btn small onClick={() => files.current?.click()}>
            Выбрать файлы
          </Btn>
          <Btn small onClick={() => folder.current?.click()}>
            Выбрать папку
          </Btn>
        </div>
        <input
          ref={files}
          type="file"
          multiple
          accept={ACCEPT}
          hidden
          onChange={(e) => {
            add(Array.from(e.target.files || []).map((f) => ({ file: f, path: f.name })));
            e.target.value = "";
          }}
        />
        <input
          ref={folder}
          type="file"
          hidden
          {...({ webkitdirectory: "", directory: "" } as any)}
          onChange={(e) => {
            add(Array.from(e.target.files || []).map((f) => ({ file: f, path: (f as any).webkitRelativePath || f.name })));
            e.target.value = "";
          }}
        />
      </div>

      {queue.length > 0 && (
        <div className="queue">
          <div className="row between small">
            <b>
              К загрузке: {queue.length} · {size(total)}
            </b>
            <button className="link-btn" onClick={() => setQueue([])} disabled={!!progress}>
              очистить
            </button>
          </div>
          <ul className="queue-list">
            {queue.slice(0, 200).map((x) => (
              <li key={x.path}>
                <span className="mono queue-name" title={x.path}>
                  {x.path}
                </span>
                <span className="muted">{size(x.file.size)}</span>
                <button className="link-btn" aria-label={`Убрать ${x.path}`} onClick={() => setQueue((q) => q.filter((y) => y.path !== x.path))} disabled={!!progress}>
                  ×
                </button>
              </li>
            ))}
            {queue.length > 200 && <li className="muted">… и ещё {queue.length - 200}</li>}
          </ul>
        </div>
      )}
      {skipped.length > 0 && (
        <div className="small text-warn">
          Пропущено: {skipped.slice(0, 5).join("; ")}
          {skipped.length > 5 ? ` и ещё ${skipped.length - 5}` : ""}
        </div>
      )}

      <FlagPicker flags={flags} onChange={setFlags} />

      <div className="row gap-s">
        <Btn kind="primary" onClick={upload} disabled={!queue.length || !!progress}>
          {progress ? `Индексирую… ${progress.done} из ${progress.total}` : `Загрузить и проиндексировать${queue.length ? ` (${queue.length})` : ""}`}
        </Btn>
        {progress && (
          <div className="progress grow" aria-label="прогресс загрузки">
            <span className="progress-fill" style={{ width: `${Math.round((progress.done / Math.max(1, progress.total)) * 100)}%` }} />
          </div>
        )}
      </div>
      <ErrorBox error={error} />
      {res && <Results res={res} />}
    </div>
  );
}

function LinkImport({ sourceId, onDone }: { sourceId: string; onDone?: () => void }) {
  const { key } = useSettings();
  const [text, setText] = useState("");
  const [flags, setFlags] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<Result[] | null>(null);
  const [error, setError] = useState<any>(null);
  const urls = useMemo(() => text.split(/\s+/).map((s) => s.trim()).filter((s) => /^https?:\/\//i.test(s)), [text]);

  const run = async () => {
    setBusy(true);
    setError(null);
    setRes(null);
    try {
      const all: Result[] = [];
      for (let i = 0; i < urls.length; i += 20) {
        all.push(...(await call<Result[]>(`/api/v1/admin/sources/${sourceId}/import-url`, { key, body: { urls: urls.slice(i, i + 20), flags } })));
        setRes([...all]);
      }
      onDone?.();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack gap-s">
      <Field label="Ссылки — по одной на строку" hint="доступ по ссылке должен быть открыт на просмотр; документ сохраняет ссылку на оригинал для цитат">
        <textarea
          rows={5}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder={"https://disk.yandex.ru/d/…\nhttps://docs.google.com/document/d/…/edit\nhttps://drive.google.com/file/d/…/view\nhttps://github.com/owner/repo/blob/main/docs/guide.md"}
        />
      </Field>
      <ul className="link-kinds small muted">
        <li>
          <b>Яндекс Диск</b> — публичный файл или папка целиком
        </li>
        <li>
          <b>Google Документы</b> — как DOCX, <b>Таблицы</b> — CSV, <b>Презентации</b> — PDF; <b>Google Диск</b> — файл или ZIP
        </li>
        <li>
          <b>GitHub</b> — отдельный файл; репозиторий целиком — во вкладке «GitHub»
        </li>
        <li>
          <b>Прямая ссылка</b> на PDF, DOCX, MD, TXT, HTML-страницу или ZIP
        </li>
      </ul>
      <FlagPicker flags={flags} onChange={setFlags} />
      <div>
        <Btn kind="primary" onClick={run} disabled={!urls.length || busy}>
          {busy ? "Скачиваю и индексирую…" : `Добавить по ссылке${urls.length ? ` (${urls.length})` : ""}`}
        </Btn>
      </div>
      <ErrorBox error={error} />
      {res && <Results res={res} />}
    </div>
  );
}

function GitHubQuick({ onDone }: { onDone?: () => void }) {
  const { key } = useSettings();
  const [repo, setRepo] = useState("");
  const [branch, setBranch] = useState("");
  const [token, setToken] = useState("");
  const [issues, setIssues] = useState(true);
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<any>(null);
  const [error, setError] = useState<any>(null);
  const slug = repo.trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/, "").replace(/\/+$/, "").split("/").slice(0, 2).join("/");
  const valid = /^[\w.-]+\/[\w.-]+$/.test(slug);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const config = { repo: slug, ...(branch ? { branch } : {}), extensions: [".md", ".markdown", ".txt", ".rst", ".pdf", ".docx", ".html"], include_issues: issues };
      const check = await call("/api/v1/admin/sources/check", { key, body: { type: "github", config, secret: token || null } });
      if (!check.ok) throw new Error(check.detail);
      setCreated(await call("/api/v1/admin/sources", { key, body: { name: `GitHub: ${slug}`, type: "github", config, secret: token || null, schedule: "daily", sync_now: true } }));
      onDone?.();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack gap-s">
      <Field label="Репозиторий" hint="ссылка или owner/name">
        <input value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="https://github.com/fastapi/full-stack-fastapi-template" />
      </Field>
      <div className="grid2">
        <Field label="Ветка" hint="пусто — ветка по умолчанию">
          <input value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="main" />
        </Field>
        <Field label="Токен (для приватного репозитория)" hint="хранится зашифрованным">
          <input type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="github_pat_…" autoComplete="off" />
        </Field>
      </div>
      <label className="check">
        <input type="checkbox" checked={issues} onChange={(e) => setIssues(e.target.checked)} /> Добавить issues и pull requests
      </label>
      <p className="muted small">
        Будут проиндексированы README и документация (MD, TXT, RST, PDF, DOCX, HTML), а также issues и PR; синхронизация — ежедневно. Каталоги, расширения и расписание настраиваются в мастере «Подключить источник».
      </p>
      <div>
        <Btn kind="primary" onClick={run} disabled={!valid || busy}>
          {busy ? "Проверяю и подключаю…" : "Подключить репозиторий"}
        </Btn>
      </div>
      <ErrorBox error={error} />
      {created && (
        <div className="alert alert-ok" role="status">
          <strong>Источник «{created.name}» создан, идёт синхронизация</strong>
          <span>Прогресс — в таблице «Подключённые источники» ниже. Источник пока никому не виден: выдайте ролям доступ на странице «Пользователи и доступ».</span>
        </div>
      )}
    </div>
  );
}

type Tab = "files" | "links" | "github";

export default function AddDocuments({ sources, onDone }: { sources: any[]; onDone: () => void }) {
  const { key, can } = useSettings();
  const admin = can("manage_sources");
  const fileSources = sources.filter((s) => s.type === "files");
  const [tab, setTab] = useState<Tab>("files");
  const [target, setTarget] = useState<string>("");
  const [error, setError] = useState<any>(null);
  const sourceId = target || fileSources.find((s) => !s.config?.path)?.id || fileSources[0]?.id || "";

  const createUploads = async () => {
    setError(null);
    try {
      const s = await call("/api/v1/admin/sources", { key, body: { name: "Загруженные документы", type: "files", config: {}, sync_now: false } });
      setTarget(s.id);
      onDone();
    } catch (e) {
      setError(e);
    }
  };

  const tabs: [Tab, string][] = [["files", "Файлы и папки"], ["links", "По ссылке"], ...(admin ? ([["github", "GitHub"]] as [Tab, string][]) : [])];
  return (
    <Card
      title="Добавить документы"
      actions={
        <div className="segmented" role="tablist" aria-label="Способ добавления">
          {tabs.map(([id, label]) => (
            <button key={id} role="tab" aria-selected={tab === id} className={tab === id ? "on" : ""} onClick={() => setTab(id)}>
              {label}
            </button>
          ))}
        </div>
      }
    >
      {tab !== "github" && (
        <Field label="Куда добавить" hint="права наследуются от источника: кому открыт источник, тому видны и новые документы">
          {fileSources.length ? (
            <select value={sourceId} onChange={(e) => setTarget(e.target.value)}>
              {fileSources.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} · документов {s.documents}
                </option>
              ))}
            </select>
          ) : (
            <div className="row gap-s">
              <span className="muted small">Нет файлового источника.</span>
              {admin && (
                <Btn small onClick={createUploads}>
                  Создать «Загруженные документы»
                </Btn>
              )}
            </div>
          )}
        </Field>
      )}
      <ErrorBox error={error} />
      {tab === "files" && sourceId && <UploadBox key={sourceId} sourceId={sourceId} onDone={onDone} />}
      {tab === "links" && sourceId && <LinkImport key={sourceId} sourceId={sourceId} onDone={onDone} />}
      {tab === "github" && <GitHubQuick onDone={onDone} />}
    </Card>
  );
}
