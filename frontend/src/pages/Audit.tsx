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

export default function AuditPage() {
  const { key } = useSettings();
  const [f, setF] = useState({ event_type: "", decision: "", agent: "", user: "", request_id: "" });
  const [open, setOpen] = useState<number | null>(null);
  const [page, setPage] = useState(0);
  const params = new URLSearchParams({ limit: "50", offset: String(page * 50) });
  Object.entries(f).forEach(([k, v]) => v && params.set(k, v));
  const { data, error, loading, reload } = useLoad<any>(() => call(`/api/v1/admin/audit?${params}`, { key }), [key, params.toString()]);
  const set = (p: any) => {
    setPage(0);
    setF({ ...f, ...p });
  };

  return (
    <Card
      title={`События${data ? ` · ${data.total}` : ""}`}
      actions={
        <>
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
      <p className="muted small">Журнал хранит правило, место и действие — без исходных значений чувствительных данных. Тексты запросов записываются после маскирования.</p>
      <ErrorBox error={error} />
      {loading && !data && <Loading />}
      {data && data.items.length === 0 && <Empty>Событий нет</Empty>}
      {data && data.items.length > 0 && (
        <table className="table compact hover">
          <thead>
            <tr>
              <th>Время</th>
              <th>Событие</th>
              <th>Агент</th>
              <th>Пользователь</th>
              <th>Решение / статус</th>
              <th>Описание</th>
              <th className="num">мс</th>
            </tr>
          </thead>
          <tbody>
            {data.items.map((e: any) => (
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
                      <div className="row gap-s wrap small">
                        {e.request_id && (
                          <button className="link" onClick={() => set({ request_id: e.request_id })}>
                            все события запроса #{e.request_id}
                          </button>
                        )}
                        {e.rule && <span className="mono">правило: {e.rule}</span>}
                        {e.roles?.length > 0 && <span>роли: {e.roles.join(", ")}</span>}
                        {e.tokens && <span>токенов: {e.tokens}</span>}
                      </div>
                      {e.data?.spans_ms && (
                        <div style={{ maxWidth: 560, margin: "8px 0" }}>
                          <div className="muted small">Waterfall этапов запроса</div>
                          <Waterfall spans={e.data.spans_ms} />
                        </div>
                      )}
                      <Json value={e.data} />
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
