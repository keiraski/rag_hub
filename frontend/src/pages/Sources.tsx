import { useEffect, useRef, useState } from "react";
import { call, fmtDate, useLoad } from "../api";
import { useSettings } from "../App";
import { Badge, Btn, Card, Empty, ErrorBox, FLAG_LABEL, Field, Loading, Modal, StatusBadge } from "../ui";

const TYPES = [
  { id: "notion", title: "Notion / Wiki", desc: "Страницы, доступные интеграции. Замена Confluence в рамках хакатона.", icon: "📝" },
  { id: "github", title: "GitHub", desc: "README, docs, ADR из репозитория + issues и pull requests.", icon: "🐙" },
  { id: "files", title: "Файлы", desc: "PDF, DOCX, MD, TXT, HTML: загрузка или каталог на сервере.", icon: "📄" },
];
const STEPS = ["Тип", "Авторизация", "Область", "Расписание", "Проверка", "Синхронизация"];

type Form = {
  type: string;
  name: string;
  secret: string;
  repo: string;
  branch: string;
  paths: string;
  extensions: string;
  include_issues: boolean;
  path: string;
  schedule: string;
};

const EMPTY: Form = {
  type: "",
  name: "",
  secret: "",
  repo: "",
  branch: "",
  paths: "",
  extensions: ".md, .txt",
  include_issues: true,
  path: "",
  schedule: "manual",
};

/** Загрузка файлов с флагами чувствительности: владелец размечает данные в момент загрузки. */
export function UploadBox({ sourceId, onDone }: { sourceId: string; onDone?: () => void }) {
  const { key } = useSettings();
  const [files, setFiles] = useState<FileList | null>(null);
  const [flags, setFlags] = useState<string[]>([]);
  const [res, setRes] = useState<any[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<any>(null);
  const upload = async () => {
    if (!files) return;
    const form = new FormData();
    Array.from(files).forEach((x) => form.append("files", x));
    form.append("flags", flags.join(","));
    setBusy(true);
    setError(null);
    try {
      setRes(await call(`/api/v1/admin/sources/${sourceId}/upload`, { key, form }));
      onDone?.();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="upload-box stack gap-s">
      <input type="file" multiple accept=".pdf,.docx,.md,.txt,.html,.htm" onChange={(e) => setFiles(e.target.files)} />
      <Field label="Флаги чувствительности" hint="что содержат файлы; неразмеченные ПДн и секреты всё равно маскируются, но рождают инцидент ИБ">
        <div className="chips-inline">
          {Object.entries(FLAG_LABEL).map(([k, v]) => (
            <label key={k} className="check small">
              <input type="checkbox" checked={flags.includes(k)} onChange={(e) => setFlags(e.target.checked ? [...flags, k] : flags.filter((x) => x !== k))} />
              {v}
            </label>
          ))}
        </div>
      </Field>
      <div>
        <Btn kind="primary" onClick={upload} disabled={!files?.length || busy}>
          {busy ? "Индексирую…" : "Загрузить и проиндексировать"}
        </Btn>
      </div>
      <ErrorBox error={error} />
      {res && (
        <ul className="small">
          {res.map((r) => (
            <li key={r.file}>
              {r.file}: <StatusBadge value={r.status === "error" ? "error" : "done"} /> {r.status} {r.error && <span className="text-critical">{r.error}</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function toConfig(f: Form) {
  if (f.type === "github")
    return {
      repo: f.repo.trim(),
      ...(f.branch ? { branch: f.branch.trim() } : {}),
      ...(f.paths ? { paths: f.paths.split(",").map((s) => s.trim()).filter(Boolean) } : {}),
      extensions: f.extensions.split(",").map((s) => s.trim()).filter(Boolean),
      include_issues: f.include_issues,
    };
  if (f.type === "files") return f.path ? { path: f.path.trim() } : {};
  return {};
}

function Wizard({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { key } = useSettings();
  const [step, setStep] = useState(0);
  const [f, setF] = useState<Form>(EMPTY);
  const [check, setCheck] = useState<any>(null);
  const [checking, setChecking] = useState(false);
  const [created, setCreated] = useState<any>(null);
  const [error, setError] = useState<any>(null);
  const timer = useRef<number>();

  const set = (patch: Partial<Form>) => setF((x) => ({ ...x, ...patch }));
  useEffect(() => () => window.clearInterval(timer.current), []);

  const canNext = [
    !!f.type,
    f.type === "files" || !!f.secret || f.type === "github",
    f.type !== "github" || /^[\w.-]+\/[\w.-]+$/.test(f.repo.replace("https://github.com/", "")),
    !!f.name.trim(),
    !!check?.ok,
    true,
  ][step];

  const runCheck = async () => {
    setChecking(true);
    setError(null);
    try {
      setCheck(await call("/api/v1/admin/sources/check", { key, body: { type: f.type, config: toConfig(f), secret: f.secret || null } }));
    } catch (e) {
      setError(e);
    } finally {
      setChecking(false);
    }
  };

  const create = async () => {
    setError(null);
    try {
      const s = await call("/api/v1/admin/sources", {
        key,
        body: {
          name: f.name.trim(),
          type: f.type,
          config: toConfig(f),
          secret: f.secret || null,
          schedule: f.schedule === "manual" ? null : f.schedule,
          sync_now: true,
        },
      });
      setCreated(s);
      setStep(5);
      timer.current = window.setInterval(async () => {
        const all = await call<any[]>("/api/v1/admin/sources", { key }).catch(() => []);
        const cur = all.find((x) => x.id === s.id);
        if (cur) setCreated(cur);
        if (cur && cur.status !== "syncing" && cur.status !== "new") window.clearInterval(timer.current);
      }, 1200);
    } catch (e) {
      setError(e);
    }
  };

  useEffect(() => {
    if (step === 3 && !f.name) {
      const t = TYPES.find((t) => t.id === f.type)?.title || "";
      set({ name: f.type === "github" && f.repo ? `GitHub: ${f.repo.split("/").pop()}` : t });
    }
    if (step === 4 && !check) runCheck();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step]);

  return (
    <Modal title="Подключение источника" onClose={onClose} wide>
      <ol className="stepper">
        {STEPS.map((s, i) => (
          <li key={s} className={i === step ? "is-current" : i < step ? "is-done" : ""}>
            <span>{i < step ? "✓" : i + 1}</span>
            {s}
          </li>
        ))}
      </ol>

      <div className="wizard-body">
        {step === 0 && (
          <div className="type-grid">
            {TYPES.map((t) => (
              <button key={t.id} className={`type-card ${f.type === t.id ? "is-active" : ""}`} onClick={() => set({ type: t.id })}>
                <span className="type-icon">{t.icon}</span>
                <b>{t.title}</b>
                <span className="muted small">{t.desc}</span>
              </button>
            ))}
          </div>
        )}

        {step === 1 && (
          <div className="stack">
            {f.type === "files" && <p className="muted">Файловому источнику авторизация не нужна: файлы загружаются через консоль или берутся из каталога на сервере.</p>}
            {f.type === "github" && (
              <Field label="Personal Access Token (необязательно для публичных репозиториев)" hint="Права: Contents: read, Issues: read. Токен хранится на сервере и наружу не отдаётся.">
                <input type="password" value={f.secret} onChange={(e) => set({ secret: e.target.value })} placeholder="github_pat_…" autoComplete="off" />
              </Field>
            )}
            {f.type === "notion" && (
              <Field label="Токен внутренней интеграции Notion" hint="Создайте интеграцию на notion.so/my-integrations и поделитесь с ней нужными страницами.">
                <input type="password" value={f.secret} onChange={(e) => set({ secret: e.target.value })} placeholder="ntn_…" autoComplete="off" />
              </Field>
            )}
          </div>
        )}

        {step === 2 && (
          <div className="stack">
            {f.type === "github" && (
              <>
                <Field label="Репозиторий" hint="owner/name">
                  <input value={f.repo} onChange={(e) => set({ repo: e.target.value })} placeholder="keiraski/rag_hub" />
                </Field>
                <div className="grid2">
                  <Field label="Ветка" hint="пусто — ветка по умолчанию">
                    <input value={f.branch} onChange={(e) => set({ branch: e.target.value })} placeholder="main" />
                  </Field>
                  <Field label="Каталоги" hint="через запятую, пусто — весь репозиторий">
                    <input value={f.paths} onChange={(e) => set({ paths: e.target.value })} placeholder="docs/, adr/" />
                  </Field>
                </div>
                <Field label="Расширения файлов">
                  <input value={f.extensions} onChange={(e) => set({ extensions: e.target.value })} />
                </Field>
                <label className="check">
                  <input type="checkbox" checked={f.include_issues} onChange={(e) => set({ include_issues: e.target.checked })} /> Индексировать issues и pull requests
                </label>
              </>
            )}
            {f.type === "notion" && <p className="muted">Будут проиндексированы все страницы, которыми поделились с интеграцией (с вложенными блоками и таблицами).</p>}
            {f.type === "files" && (
              <Field label="Каталог на сервере (необязательно)" hint="относительно DEMO_DATA_DIR, например wiki. Пусто — источник только для загрузки файлов.">
                <input value={f.path} onChange={(e) => set({ path: e.target.value })} placeholder="wiki" />
              </Field>
            )}
          </div>
        )}

        {step === 3 && (
          <div className="stack">
            <Field label="Название источника">
              <input value={f.name} onChange={(e) => set({ name: e.target.value })} />
            </Field>
            <div className="grid2">
              <Field label="Расписание синхронизации">
                <select value={f.schedule} onChange={(e) => set({ schedule: e.target.value })}>
                  <option value="manual">Вручную</option>
                  <option value="hourly">Каждый час</option>
                  <option value="daily">Ежедневно</option>
                  <option value="0 2 * * *">Каждую ночь в 02:00 (cron)</option>
                </select>
              </Field>
              <Field label="Хранение секретов" hint="токен и настройки источника шифруются AES-256-GCM">
                <input disabled value="🔒 зашифровано (MASTER_ENCRYPTION_KEY)" />
              </Field>
            </div>
            <p className="muted small">После подключения источник недоступен никому (deny-by-default): выдайте разрешения ролям на странице «Пользователи и доступ». Новые документы принадлежат вам (владелец).</p>
          </div>
        )}

        {step === 4 && (
          <div className="stack">
            {checking && <Loading />}
            {check && (
              <div className={`alert ${check.ok ? "alert-ok" : "alert-error"}`}>
                <strong>{check.ok ? "Соединение установлено" : "Не удалось подключиться"}</strong>
                <span>{check.detail}</span>
              </div>
            )}
            <div>
              <Btn onClick={runCheck} disabled={checking}>
                Проверить ещё раз
              </Btn>
            </div>
          </div>
        )}

        {step === 5 && created && (
          <div className="stack">
            <div className="row gap-s">
              <b>{created.name}</b> <StatusBadge value={created.status} />
            </div>
            <div className="progress">
              <span className={`progress-fill ${created.status === "syncing" || created.status === "new" ? "is-indeterminate" : ""}`} style={{ width: created.status === "ready" ? "100%" : undefined }} />
            </div>
            {created.last_job?.stats && (
              <div className="row gap-xs wrap">
                {Object.entries(created.last_job.stats).map(([k, v]) => (
                  <Badge key={k}>
                    {k}: {String(v)}
                  </Badge>
                ))}
              </div>
            )}
            {created.last_error && <div className="alert alert-error">{created.last_error}</div>}
            <div className="muted small">
              Документов: {created.documents} · фрагментов: {created.chunks} · ошибок: {created.errors}
            </div>
            {f.type === "files" && <UploadBox sourceId={created.id} />}
          </div>
        )}
        <ErrorBox error={error} />
      </div>

      <footer className="row between">
        <Btn kind="ghost" onClick={() => (step === 0 || step === 5 ? onClose() : setStep(step - 1))}>
          {step === 0 || step === 5 ? "Закрыть" : "Назад"}
        </Btn>
        {step < 4 && (
          <Btn kind="primary" disabled={!canNext} onClick={() => setStep(step + 1)}>
            Далее
          </Btn>
        )}
        {step === 4 && (
          <Btn kind="primary" disabled={!check?.ok} onClick={create}>
            Подключить и синхронизировать
          </Btn>
        )}
        {step === 5 && (
          <Btn
            kind="primary"
            onClick={() => {
              onDone();
              onClose();
            }}
          >
            Готово
          </Btn>
        )}
      </footer>
    </Modal>
  );
}

export default function SourcesPage() {
  const { key, can } = useSettings();
  const admin = can("manage_sources");
  const [wizard, setWizard] = useState(false);
  const [uploadTo, setUploadTo] = useState<any>(null);
  const [msg, setMsg] = useState<any>(null);
  const { data, error, loading, reload } = useLoad<any[]>(() => call("/api/v1/admin/sources", { key }), [key]);

  useEffect(() => {
    if (!data?.some((s) => s.status === "syncing")) return;
    const t = window.setTimeout(reload, 1500);
    return () => window.clearTimeout(t);
  }, [data, reload]);

  const act = async (fn: () => Promise<any>) => {
    setMsg(null);
    try {
      await fn();
      reload();
    } catch (e) {
      setMsg(e);
    }
  };

  return (
    <div className="stack">
      <Card
        title="Подключённые источники"
        actions={
          <>
            <Btn kind="ghost" onClick={reload}>
              Обновить
            </Btn>
            {admin && (
              <Btn kind="primary" onClick={() => setWizard(true)}>
                + Подключить источник
              </Btn>
            )}
          </>
        }
      >
        <ErrorBox error={error || msg} />
        {loading && !data && <Loading />}
        {data && data.length === 0 && <Empty>Источников пока нет — подключите первый.</Empty>}
        {data && data.length > 0 && (
          <table className="table">
            <thead>
              <tr>
                <th>Источник</th>
                <th>Статус</th>
                <th className="num">Документы</th>
                <th className="num">Фрагменты</th>
                <th className="num">Ошибки</th>
                <th>Корзина</th>
                <th>Синхронизация</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.map((s) => (
                <tr key={s.id}>
                  <td>
                    <b>{s.name}</b>
                    <div className="muted small mono">
                      {s.type}
                      {s.config?.repo ? ` · ${s.config.repo}` : s.config?.path ? ` · ${s.config.path}/` : ""}
                      {s.has_secret ? " · 🔑 токен зашифрован" : ""}
                      {s.owner ? ` · владелец ${s.owner}` : ""}
                    </div>
                  </td>
                  <td>
                    <StatusBadge value={s.status} />
                    {s.status === "syncing" && (
                      <div className="score" title="прогресс синхронизации">
                        <span className="score-fill" style={{ width: `${Math.round((s.progress || 0) * 100)}%` }} />
                        <span className="score-num">{Math.round((s.progress || 0) * 100)}%</span>
                      </div>
                    )}
                    {s.last_error && (
                      <div className="small text-critical" title={s.last_error}>
                        {s.last_error.slice(0, 60)}
                      </div>
                    )}
                  </td>
                  <td className="num">{s.documents}</td>
                  <td className="num">{s.chunks}</td>
                  <td className="num">{s.errors || ""}</td>
                  <td className="num">{s.deleted || ""}</td>
                  <td className="small">
                    {fmtDate(s.last_sync_at)}
                    <div className="muted">{s.schedule || "вручную"}</div>
                  </td>
                  <td className="row gap-xs end">
                    {s.type === "files" && (
                      <Btn small onClick={() => setUploadTo(s)}>
                        Загрузить
                      </Btn>
                    )}
                    {admin && (s.type !== "files" || s.config?.path) && (
                      <Btn small onClick={() => act(() => call(`/api/v1/admin/sources/${s.id}/sync`, { key, method: "POST" }))} disabled={s.status === "syncing"}>
                        Синхронизировать
                      </Btn>
                    )}
                    {admin && (
                      <Btn
                        small
                        kind="danger"
                        onClick={() => confirm(`Удалить источник «${s.name}» и его индекс?`) && act(() => call(`/api/v1/admin/sources/${s.id}`, { key, method: "DELETE" }))}
                      >
                        Удалить
                      </Btn>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      {wizard && <Wizard onClose={() => setWizard(false)} onDone={reload} />}
      {uploadTo && (
        <Modal title={`Загрузка в «${uploadTo.name}»`} onClose={() => setUploadTo(null)}>
          <UploadBox sourceId={uploadTo.id} onDone={reload} />
        </Modal>
      )}
    </div>
  );
}
