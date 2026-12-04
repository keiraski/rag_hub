import { Fragment, useState } from "react";
import { call, fmtDate, useLoad } from "../api";
import { useSettings } from "../App";
import { Badge, Btn, Card, Empty, ErrorBox, Json, Loading, StatusBadge, Waterfall } from "../ui";

const TYPES: Record<string, string> = {
  api_request: "запрос API",
  retrieval: "retrieval",
  policy_decision: "решение политики",
  policy_change: "изменение ACL",
  generation: "генерация",
  feedback: "обратная связь",
  sync: "синхронизация",
  ingest: "индексация",
  auth: "вход в консоль",
  security: "действия ИБ",
  admin: "администрирование",
  retention: "очистка корзины",
};

function summary(e: any): string {
  const d = e.data || {};
  switch (e.event_type) {
    case "api_request":
      return `${e.action} · ${d.query ? `«${d.query}»` : ""}${d.strategy ? ` · ${d.strategy}` : ""}${d.chunks_returned != null ? ` · фрагментов ${d.chunks_returned}` : ""}${d.policy_decision ? ` · ${d.policy_decision}` : ""}`;
    case "retrieval":
      return `«${d.query}» · ${d.strategy} · найдено ${d.results?.length ?? 0} · сущностей-затравок графа ${d.graph_seeds ?? 0}`;
    case "ingest":
      return `${e.action} · фрагментов ${d.chunks} · упоминаний ${d.mentions}${d.pages ? ` · страниц ${d.pages}` : ""} · ${d.embedding_model || "без векторов"}`;
    case "policy_decision":
      return `${e.action || ""} — ${e.reason || ""}`;
    case "masking":
      return `${d.stage === "index" ? "индексация" : "выдача"}${d.place ? ` (${d.place})` : ""}: ${Object.entries(d.counts || {})
        .map(([k, v]) => `${k}×${v}`)
        .join(", ")}`;
    case "generation":
      return `${d.model} · цитат ${d.citations?.length ?? 0} · фрагментов в контексте ${d.context_chunks?.length ?? 0}`;
    case "feedback":
      return `${d.useful ? "👍 полезно" : "👎 не полезно"}${d.comment ? ` · ${d.comment}` : ""}`;
    case "sync":
      return `${e.action} · ${JSON.stringify(d)}`;
    default:
      return "";
  }
}

function EventDetails({ e }: { e: any }) {
  return (
    <>
      <div className="row gap-s wrap small">
        {e.rule && <span className="mono">правило: {e.rule}</span>}
        {e.roles?.length > 0 && <span>роли: {e.roles.join(", ")}</span>}
        {e.tokens && <span>токенов: {e.tokens}</span>}
        {e.client_id && <span className="muted">клиент: {e.client_id}</span>}
      </div>
      {e.data?.spans_ms && (
        <div style={{ maxWidth: 560, margin: "8px 0" }}>
          <div className="muted small">Waterfall этапов запроса</div>
          <Waterfall spans={e.data.spans_ms} />
        </div>
      )}
      <Json value={e.data} />
    </>
  );
}

// строка-запрос: итог + причина отказа политики, если она была
function groupSummary(g: any): string {
  const s = summary(g.main);
  return g.deny_reason && g.main.event_type !== "policy_decision" ? `${s} — ${g.deny_reason}` : s;
}

function GroupRow({ g, open, onToggle, onRequest }: { g: any; open: boolean; onToggle: () => void; onRequest: (id: string) => void }) {
  const [sub, setSub] = useState<number | null>(null);
  const steps = g.events.length;
  const status = g.main.status || g.decision;
  return (
    <Fragment>
      <tr className="clickable" onClick={onToggle}>
        <td className="small nowrap">{fmtDate(g.ts)}</td>
        <td className="nowrap">
          <Badge>{TYPES[g.main.event_type] || g.main.event_type}</Badge>
          {steps > 1 && <span className="muted small"> +{steps - 1}</span>}
        </td>
        <td className="small">{g.agent || (g.main.principal && !g.user ? g.main.principal : "—")}</td>
        <td className="small">{g.user || "—"}</td>
        <td>
          <StatusBadge value={status} />
          {g.decision === "deny" && status !== "deny" && status !== "denied" && <StatusBadge value="deny" />}
        </td>
        <td className="small ellipsis" title={groupSummary(g)}>
          {groupSummary(g)}
        </td>
        <td className="num small">{g.main.latency_ms ?? ""}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={7}>
            {g.request_id && (
              <div className="row gap-s wrap small" style={{ marginBottom: 6 }}>
                <button className="link" onClick={() => onRequest(g.request_id)}>
                  запрос #{g.request_id}
                </button>
                <span className="muted">шагов: {steps}</span>
              </div>
            )}
            <table className="table compact hover">
              <tbody>
                {g.events.map((e: any) => (
                  <Fragment key={e.id}>
                    <tr className="clickable" onClick={() => setSub(sub === e.id ? null : e.id)}>
                      <td className="small nowrap muted">{fmtDate(e.ts)}</td>
                      <td>
                        <Badge>{TYPES[e.event_type] || e.event_type}</Badge>
                      </td>
                      <td>
                        <StatusBadge value={e.decision || e.status} />
                      </td>
                      <td className="small ellipsis" title={summary(e)}>
                        {summary(e)}
                      </td>
                      <td className="num small">{e.latency_ms ?? ""}</td>
                    </tr>
                    {sub === e.id && (
                      <tr>
                        <td colSpan={5}>
                          <EventDetails e={e} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </td>
        </tr>
      )}
    </Fragment>
  );
}

export default function AuditPage() {
  const { key } = useSettings();
  const [f, setF] = useState({ event_type: "", decision: "", agent: "", user: "", request_id: "" });
  const [grouped, setGrouped] = useState(true);
  const [open, setOpen] = useState<string | number | null>(null);
  const [page, setPage] = useState(0);
  const params = new URLSearchParams({ limit: "50", offset: String(page * 50), grouped: String(grouped) });
  Object.entries(f).forEach(([k, v]) => v && params.set(k, v));
  const { data, error, loading, reload } = useLoad<any>(() => call(`/api/v1/admin/audit?${params}`, { key }), [key, params.toString()]);
  const set = (p: any) => {
    setPage(0);
    setF({ ...f, ...p });
  };

  return (
    <Card
      title={`${grouped ? "Запросы" : "События"}${data ? ` · ${data.total}` : ""}`}
      actions={
        <>
          <label className="check small" title="Одна строка на запрос: итог и причина отказа; шаги — по клику">
            <input
              type="checkbox"
              checked={grouped}
              onChange={(e) => {
                setPage(0);
                setOpen(null);
                setGrouped(e.target.checked);
              }}
            />{" "}
            по запросам
          </label>
          <select value={f.event_type} onChange={(e) => set({ event_type: e.target.value })} aria-label="Тип события">
            <option value="">Все типы</option>
            {Object.entries(TYPES).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
          <select value={f.decision} onChange={(e) => set({ decision: e.target.value })} aria-label="Решение">
            <option value="">Любое решение</option>
            <option value="allow">allow</option>
            <option value="deny">deny</option>
          </select>
          <input placeholder="агент" value={f.agent} onChange={(e) => set({ agent: e.target.value })} />
          <input placeholder="пользователь" value={f.user} onChange={(e) => set({ user: e.target.value })} />
          <input placeholder="request_id" value={f.request_id} onChange={(e) => set({ request_id: e.target.value })} />
          <Btn kind="ghost" onClick={reload}>
            Обновить
          </Btn>
        </>
      }
    >
      <p className="muted small">
        Журнал хранит правило, место и действие — без исходных значений чувствительных данных. Тексты запросов записываются после маскирования.
        {grouped && " Одна строка — один запрос: итог (статус) и причина отказа политики; все шаги (решение политики, поиск, генерация) — по клику."}
      </p>
      <ErrorBox error={error} />
      {loading && !data && <Loading />}
      {data && data.items.length === 0 && <Empty icon="log" hint="Сбросьте фильтры или измените период — события пишутся по каждому запросу.">Событий нет</Empty>}
      {data && data.items.length > 0 && (
        <table className="table compact hover">
          <thead>
            <tr>
              <th>Время</th>
              <th>{grouped ? "Запрос" : "Событие"}</th>
              <th>Агент</th>
              <th>Пользователь</th>
              <th>{grouped ? "Итог" : "Решение / статус"}</th>
              <th>Описание</th>
              <th className="num">мс</th>
            </tr>
          </thead>
          <tbody>
            {grouped
              ? data.items.map((g: any) => (
                  <GroupRow
                    key={g.key}
                    g={g}
                    open={open === g.key}
                    onToggle={() => setOpen(open === g.key ? null : g.key)}
                    onRequest={(id) => set({ request_id: id })}
                  />
                ))
              : data.items.map((e: any) => (
                  <Fragment key={e.id}>
                    <tr className="clickable" onClick={() => setOpen(open === e.id ? null : e.id)}>
                      <td className="small nowrap">{fmtDate(e.ts)}</td>
                      <td>
                        <Badge>{TYPES[e.event_type] || e.event_type}</Badge>
                      </td>
                      <td className="small">{e.agent || (e.principal && !e.user ? e.principal : "—")}</td>
                      <td className="small">{e.user || "—"}</td>
                      <td>
                        <StatusBadge value={e.decision || e.status} />
                      </td>
                      <td className="small ellipsis" title={summary(e)}>
                        {summary(e)}
                      </td>
                      <td className="num small">{e.latency_ms ?? ""}</td>
                    </tr>
                    {open === e.id && (
                      <tr>
                        <td colSpan={7}>
                          {e.request_id && (
                            <button className="link small" onClick={() => set({ request_id: e.request_id })}>
                              все события запроса #{e.request_id}
                            </button>
                          )}
                          <EventDetails e={e} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
          </tbody>
        </table>
      )}
      {data && data.total > 50 && (
        <div className="row gap-s end">
          <Btn small disabled={page === 0} onClick={() => setPage(page - 1)}>
            ← Назад
          </Btn>
          <span className="small muted">
            {page * 50 + 1}–{Math.min((page + 1) * 50, data.total)} из {data.total}
          </span>
          <Btn small disabled={(page + 1) * 50 >= data.total} onClick={() => setPage(page + 1)}>
            Вперёд →
          </Btn>
        </div>
      )}
    </Card>
  );
}
