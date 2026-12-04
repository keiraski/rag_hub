import { ReactNode, useState } from "react";
import { ApiError, CLASS_LABEL } from "./api";
import { Icon, IconName } from "./icons";

export function Card(props: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${props.className || ""}`}>
      {(props.title || props.actions) && (
        <header className="card-head">
          <h3>{props.title}</h3>
          <div className="row gap-s">{props.actions}</div>
        </header>
      )}
      {props.children}
    </section>
  );
}

export function Badge({ kind = "neutral", children, title }: { kind?: string; children: ReactNode; title?: string }) {
  return (
    <span className={`badge badge-${kind}`} title={title}>
      {children}
    </span>
  );
}

const CLASS_KIND: Record<string, string> = {
  public: "good",
  internal: "info",
  confidential: "warning",
  secret: "critical",
};

export function ClassBadge({ value }: { value: string }) {
  return <Badge kind={CLASS_KIND[value] || "neutral"}>{CLASS_LABEL[value] || value}</Badge>;
}

const STATUS: Record<string, [string, string]> = {
  ready: ["good", "готов"],
  done: ["good", "готово"],
  indexed: ["good", "в индексе"],
  syncing: ["info", "синхронизация"],
  running: ["info", "выполняется"],
  queued: ["info", "в очереди"],
  new: ["neutral", "новый"],
  error: ["critical", "ошибка"],
  failed: ["critical", "ошибка"],
  deleted: ["neutral", "удалён"],
  answered: ["good", "ответ с цитатами"],
  answered_without_citations: ["warning", "ответ без цитат"],
  no_answer: ["warning", "не знаю"],
  denied: ["critical", "нет доступа"],
  llm_error: ["critical", "ошибка LLM"],
  allow: ["good", "allow"],
  deny: ["critical", "deny"],
  ok: ["good", "ok"],
};

export function StatusBadge({ value }: { value?: string | null }) {
  if (!value) return null;
  const [kind, label] = STATUS[value] || ["neutral", value];
  return (
    <Badge kind={kind}>
      <span className="dot" />
      {label}
    </Badge>
  );
}

export function Btn(props: {
  children: ReactNode;
  onClick?: () => void;
  kind?: "primary" | "ghost" | "danger" | "default";
  disabled?: boolean;
  type?: "button" | "submit";
  title?: string;
  small?: boolean;
}) {
  return (
    <button
      type={props.type || "button"}
      className={`btn btn-${props.kind || "default"} ${props.small ? "btn-s" : ""}`}
      onClick={props.onClick}
      disabled={props.disabled}
      title={props.title}
    >
      {props.children}
    </button>
  );
}

export function ErrorBox({ error }: { error: any }) {
  if (!error) return null;
  const status = error instanceof ApiError ? error.status : 0;
  const raw = error instanceof ApiError ? (typeof error.detail === "string" ? error.detail : JSON.stringify(error.detail)) : String(error.message || error);
  // сетевой сбой браузера («Failed to fetch» / «NetworkError…») — понятным текстом
  const msg = !status && /fetch|network/i.test(raw) ? "Нет связи с API" : raw;
  if (status === 403 || status === 401)
    return (
      <div className="alert alert-deny" role="alert">
        <strong>
          <Icon name="lock" size={14} /> {status === 401 ? "Сессия не действительна" : "Доступ запрещён политикой"}
        </strong>
        <span>{msg}</span>
        <span className="muted">
          {status === 401
            ? "Войдите снова — кнопка «Выйти» справа вверху."
            : "Нужны права другой роли: войдите другим пользователем или запросите доступ у администратора платформы."}
        </span>
      </div>
    );
  return (
    <div className="alert alert-error" role="alert">
      <strong>
        <Icon name="alert" size={14} /> Ошибка{status ? ` ${status}` : ""}
      </strong>
      <span>{msg}</span>
      {!status && <span className="muted">API недоступен — проверьте, что стенд запущен, и обновите страницу.</span>}
    </div>
  );
}

/** Скелет строк той же высоты, что и данные: страница не прыгает, когда данные приходят. */
export function Loading({ rows = 4 }: { rows?: number }) {
  return (
    <div className="skeleton" role="status" aria-label="Загрузка">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton-row" style={{ width: `${92 - ((i * 17) % 35)}%` }} />
      ))}
    </div>
  );
}

export function Empty({ children, hint, icon = "inbox" }: { children: ReactNode; hint?: ReactNode; icon?: IconName }) {
  return (
    <div className="empty">
      <span className="empty-icon">
        <Icon name={icon} size={26} />
      </span>
      <span>{children}</span>
      {hint && <span className="empty-hint">{hint}</span>}
    </div>
  );
}

export function Modal(props: { title: ReactNode; onClose: () => void; children: ReactNode; wide?: boolean }) {
  return (
    <div className="modal-back" onMouseDown={props.onClose}>
      <div className={`modal ${props.wide ? "modal-wide" : ""}`} onMouseDown={(e) => e.stopPropagation()}>
        <header className="card-head">
          <h3>{props.title}</h3>
          <button className="icon-btn" onClick={props.onClose} aria-label="Закрыть">
            ×
          </button>
        </header>
        {props.children}
      </div>
    </div>
  );
}

export function Field(props: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="field">
      <span className="field-label">{props.label}</span>
      {props.children}
      {props.hint && <span className="field-hint">{props.hint}</span>}
    </label>
  );
}

/** Подсвечивает замаскированные значения ([EMAIL], ***, [ID#ab12]) в тексте. */
const MASK_RE = /(\[[A-Z_]{2,}(?:#[0-9a-f]+)?\]|[*]{2,}[*\-@. ()+0-9]*[0-9*]|\+7 \*\*\* \*\*\*-\*\*-\*\*|\*\*\*@\*\*\*\.\*\*\*)/g;

export function MaskedText({ text }: { text: string }) {
  const parts = text.split(MASK_RE);
  return (
    <>
      {parts.map((p, i) =>
        i % 2 === 1 ? (
          <mark key={i} className="masked" title="значение скрыто правилом маскирования">
            {p}
          </mark>
        ) : (
          <span key={i}>{p}</span>
        ),
      )}
    </>
  );
}

/** Подсветка диапазонов (совпадения тестера regex). */
export function Highlight({ text, ranges }: { text: string; ranges: { start: number; end: number }[] }) {
  const out: ReactNode[] = [];
  let pos = 0;
  [...ranges]
    .sort((a, b) => a.start - b.start)
    .forEach((r, i) => {
      if (r.start > pos) out.push(<span key={`t${i}`}>{text.slice(pos, r.start)}</span>);
      out.push(
        <mark key={`m${i}`} className="hit">
          {text.slice(r.start, r.end)}
        </mark>,
      );
      pos = r.end;
    });
  out.push(<span key="end">{text.slice(pos)}</span>);
  return <>{out}</>;
}

/** Горизонтальные бары одной серии: подпись, значение и подсказка при наведении. */
export function BarList({ items, unit = "", empty = "Нет данных" }: { items: [string, number][]; unit?: string; empty?: string }) {
  const [hover, setHover] = useState<number | null>(null);
  if (!items.length) return <Empty>{empty}</Empty>;
  const max = Math.max(...items.map((x) => x[1]), 1);
  return (
    <div className="barlist" role="table">
      {items.map(([label, value], i) => (
        <div
          className={`barrow ${hover === i ? "is-hover" : ""}`}
          key={label + i}
          role="row"
          onMouseEnter={() => setHover(i)}
          onMouseLeave={() => setHover(null)}
        >
          <span className="barlabel" role="cell" title={label}>
            {label}
          </span>
          <span className="bartrack" role="cell">
            <span className="barfill" style={{ width: `${(value / max) * 100}%` }} />
            {hover === i && (
              <span className="tooltip">
                <b>{label}</b>
                <br />
                {value.toLocaleString("ru-RU")}
                {unit}
              </span>
            )}
          </span>
          <span className="barvalue" role="cell">
            {value.toLocaleString("ru-RU")}
          </span>
        </div>
      ))}
    </div>
  );
}

/** Столбики по дням для одной метрики (small multiple), подсказка при наведении. */
export function DayColumns({ title, data, field }: { title: string; data: any[]; field: string }) {
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(...data.map((d) => d[field] || 0), 1);
  const total = data.reduce((s, d) => s + (d[field] || 0), 0);
  return (
    <div className="daycols">
      <div className="daycols-head">
        <span>{title}</span>
        <b>{total.toLocaleString("ru-RU")}</b>
      </div>
      <div className="daycols-plot">
        {data.length === 0 && <Empty>Нет событий</Empty>}
        {data.map((d, i) => (
          <div
            key={d.day}
            className={`daycol ${hover === i ? "is-hover" : ""}`}
            onMouseEnter={() => setHover(i)}
            onMouseLeave={() => setHover(null)}
          >
            <span className="daycol-bar" style={{ height: `${((d[field] || 0) / max) * 100}%` }} />
            {hover === i && (
              <span className="tooltip tooltip-top">
                <b>{d.day}</b>
                <br />
                {title}: {(d[field] || 0).toLocaleString("ru-RU")}
              </span>
            )}
          </div>
        ))}
      </div>
      <div className="daycols-axis">
        <span>{data[0]?.day?.slice(5) || ""}</span>
        <span>{data[data.length - 1]?.day?.slice(5) || ""}</span>
      </div>
    </div>
  );
}

export function Kpi(props: { label: string; value: ReactNode; sub?: ReactNode; tone?: string }) {
  return (
    <div className={`kpi ${props.tone ? "kpi-" + props.tone : ""}`}>
      <span className="kpi-label">{props.label}</span>
      <span className="kpi-value">{props.value}</span>
      {props.sub && <span className="kpi-sub">{props.sub}</span>}
    </div>
  );
}

export function Json({ value }: { value: any }) {
  return <pre className="json">{JSON.stringify(value, null, 2)}</pre>;
}

// ---------- флаги чувствительности и Светофор угроз ----------

export const FLAG_LABEL: Record<string, string> = {
  PII_EMAIL: "E-mail",
  PII_PHONE: "Телефон",
  PII_SNILS: "СНИЛС",
  PII_INN: "ИНН",
  PII_PASSPORT: "Паспорт",
  FIN_CARD: "Карта",
  SECRETS_JWT: "JWT",
  SECRETS_API_KEY: "API-ключ",
  SECRETS_PRIV_KEY: "Приватный ключ",
  SECRETS_PASSWORD: "Пароль",
  URL_TOKEN: "Токен в URL",
  NET_IP: "IP-адрес",
};

export function FlagList({ flags, empty = "—" }: { flags?: string[]; empty?: string }) {
  if (!flags?.length) return <span className="muted small">{empty}</span>;
  return (
    <span className="row gap-xs wrap">
      {flags.map((f) => (
        <Badge key={f} kind="info" title={f}>
          ⚑ {FLAG_LABEL[f] || f}
        </Badge>
      ))}
    </span>
  );
}

const SEVERITY: Record<string, [string, string]> = {
  green: ["good", "🟢 штатно"],
  orange: ["warning", "🟠 внимание"],
  red: ["critical", "🔴 угроза"],
};

export function SeverityBadge({ value }: { value: string }) {
  const [kind, label] = SEVERITY[value] || ["neutral", value];
  return <Badge kind={kind}>{label}</Badge>;
}

export const CATEGORY_LABEL: Record<string, string> = {
  unflagged_secret: "секрет без флага",
  unflagged_pii: "ПДн без флага",
  access_denied: "отказ в доступе",
  bruteforce_denied: "серия отказов",
  admin_content_probe: "админ запросил содержимое",
  flag_weakened: "ослабление защиты",
  injection_probe: "prompt-injection",
};

/** Задержки по этапам: p50 — заливка, p95 — маркер; одна шкала для всех строк. */
export function StageLatency({ stages }: { stages: { stage: string; p50: number; p95: number; n: number }[] }) {
  const [hover, setHover] = useState<number | null>(null);
  if (!stages.length) return <Empty>Нет запросов за период</Empty>;
  const max = Math.max(...stages.map((s) => s.p95), 1);
  return (
    <div className="barlist">
      {stages.map((s, i) => (
        <div key={s.stage} className={`barrow ${hover === i ? "is-hover" : ""}`} onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}>
          <span className="barlabel mono">{s.stage}</span>
          <span className="bartrack">
            <span className="barfill" style={{ width: `${(s.p50 / max) * 100}%` }} />
            <span className="p95-mark" style={{ left: `calc(${(s.p95 / max) * 100}% - 1px)` }} />
            {hover === i && (
              <span className="tooltip">
                <b>{s.stage}</b>
                <br />
                p50 {s.p50} мс · p95 {s.p95} мс · n={s.n}
              </span>
            )}
          </span>
          <span className="barvalue">
            {s.p50} / {s.p95}
          </span>
        </div>
      ))}
    </div>
  );
}

/** Waterfall одного запроса: этапы последовательно на одной шкале. */
export function Waterfall({ spans }: { spans: Record<string, number> }) {
  const order = ["auth", "rbac", "embed", "bm25", "vector", "graph", "rerank", "shadow", "dlp", "llm"];
  const items = order.filter((k) => typeof spans[k] === "number").map((k) => [k, spans[k]] as [string, number]);
  const total = spans.total || items.reduce((a, [, v]) => a + v, 0) || 1;
  let offset = 0;
  return (
    <div className="waterfall">
      {items.map(([k, v]) => {
        const left = (offset / total) * 100;
        offset += v;
        return (
          <div key={k} className="wf-row">
            <span className="mono small wf-label">{k}</span>
            <span className="wf-track">
              <span className="wf-bar" style={{ left: `${Math.min(left, 99)}%`, width: `${Math.max((v / total) * 100, 0.8)}%` }} />
            </span>
            <span className="small wf-val">{v} мс</span>
          </div>
        );
      })}
      <div className="wf-row">
        <span className="mono small wf-label">total</span>
        <span className="wf-track" />
        <span className="small wf-val">
          <b>{total} мс</b>
        </span>
      </div>
    </div>
  );
}
