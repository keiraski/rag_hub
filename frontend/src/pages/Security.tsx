import { useEffect, useState } from "react";
import { call, fmtDate, useLoad } from "../api";
import { useSettings } from "../App";
import { Badge, Btn, CATEGORY_LABEL, Card, Empty, ErrorBox, FLAG_LABEL, Field, FlagList, Loading, Modal, SeverityBadge, StatusBadge } from "../ui";

const PERIODS = [
  { days: 1, label: "Сутки" },
  { days: 7, label: "7 дней" },
  { days: 30, label: "30 дней" },
];

/** Живая лента (SSE через fetch: токен в заголовке, не в URL). */
export function LiveFeed() {
  const { key } = useSettings();
  const [rows, setRows] = useState<any[]>([]);
  const [state, setState] = useState("подключение…");

  useEffect(() => {
    const ctrl = new AbortController();
    (async () => {
      try {
        const r = await fetch("/api/v1/admin/monitoring/stream", { headers: { "X-API-Key": key }, signal: ctrl.signal });
        if (!r.ok || !r.body) {
          setState(`ошибка ${r.status}`);
          return;
        }
        setState("онлайн");
        const reader = r.body.getReader();
        const dec = new TextDecoder();
        let buf = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let i;
          while ((i = buf.indexOf("\n\n")) >= 0) {
            const block = buf.slice(0, i);
            buf = buf.slice(i + 2);
            const ev = /^event: (\w+)/m.exec(block)?.[1];
            const data = /^data: (.*)$/m.exec(block)?.[1];
            if (ev && data) {
              const item = { kind: ev, ...JSON.parse(data) };
              setRows((prev) => [item, ...prev].slice(0, 150));
            }
          }
        }
        setState("отключено");
      } catch (e: any) {
        if (e?.name !== "AbortError") setState("ошибка соединения");
      }
    })();
    return () => ctrl.abort();
  }, [key]);

  return (
    <Card title="Живая лента событий" actions={<Badge kind={state === "онлайн" ? "good" : "neutral"}>● {state}</Badge>}>
      <div className="feed">
        {rows.length === 0 && <Empty>Ожидание событий…</Empty>}
        {rows.map((r, i) =>
          r.kind === "alert" ? (
            <div key={"a" + r.id + i} className="feed-row">
              <span className="muted">{fmtDate(r.created_at)}</span>
              <SeverityBadge value={r.severity} />
              <span>{r.summary}</span>
            </div>
          ) : (
            <div key={"e" + r.id} className="feed-row">
              <span className="muted">{fmtDate(r.ts)}</span>
              <span className="mono">{r.event_type}</span>
              <span>
                {r.action} {r.decision && <StatusBadge value={r.decision} />} {r.user && <span className="muted">· {r.user}</span>}
                {r.agent && <span className="muted"> · {r.agent}</span>} {r.latency_ms != null && <span className="muted">· {r.latency_ms} мс</span>}
                {r.reason && <span className="muted"> — {r.reason}</span>}
              </span>
            </div>
          ),
        )}
      </div>
    </Card>
  );
}

function FlagRequestModal({ alert, onClose, onDone }: { alert: any; onClose: () => void; onDone: () => void }) {
  const { key } = useSettings();
  const [flag, setFlag] = useState<string>(alert.details?.flag_code || "PII_EMAIL");
  const [reason, setReason] = useState(`Инцидент: ${alert.summary}`);
  const [error, setError] = useState<any>(null);
  const send = async () => {
    try {
      await call("/api/v1/admin/security/flag-requests", { key, body: { alert_id: alert.id, flag, reason } });
      onDone();
      onClose();
    } catch (e) {
      setError(e);
    }
  };
  return (
    <Modal title="Запросить флаг у владельца документа" onClose={onClose}>
      <div className="stack">
        <div className="muted small">Документ: {alert.document || alert.document_id}</div>
        <Field label="Флаг чувствительности">
          <select value={flag} onChange={(e) => setFlag(e.target.value)}>
            {Object.entries(FLAG_LABEL).map(([k, v]) => (
              <option key={k} value={k}>
                {v} ({k})
              </option>
            ))}
          </select>
        </Field>
        <Field label="Причина">
          <textarea rows={3} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <ErrorBox error={error} />
        <div className="row end gap-s">
          <Btn kind="ghost" onClick={onClose}>
            Отмена
          </Btn>
          <Btn kind="primary" onClick={send} disabled={!reason.trim()}>
            Отправить владельцу
          </Btn>
        </div>
      </div>
    </Modal>
  );
}

export default function SecurityPage() {
  const { key } = useSettings();
  const [days, setDays] = useState(1);
  const [sev, setSev] = useState<string>("");
  const [onlyOpen, setOnlyOpen] = useState(true);
  const [ask, setAsk] = useState<any>(null);
  const [error, setError] = useState<any>(null);
  const rep = useLoad<any>(() => call(`/api/v1/admin/security/report?days=${days}`, { key }), [key, days]);
  const reqs = useLoad<any[]>(() => call("/api/v1/admin/security/flag-requests", { key }), [key]);
  const dd = useLoad<any>(() => call(`/api/v1/admin/monitoring/denied-demand?days=${Math.max(days, 7)}`, { key }), [key, days]);

  const act = async (fn: () => Promise<any>) => {
    setError(null);
    try {
      await fn();
      rep.reload();
      reqs.reload();
    } catch (e) {
      setError(e);
    }
  };

  if (rep.error) return <ErrorBox error={rep.error} />;
  if (!rep.data) return <Loading />;
  const r = rep.data;
  const list = r.alerts.filter((a: any) => (!sev || a.severity === sev) && (!onlyOpen || ["open", "flag_requested"].includes(a.status)));

  return (
    <div className="stack">
      <div className="row between wrap gap-s">
        <div className="segmented">
          {PERIODS.map((p) => (
            <button key={p.days} className={days === p.days ? "on" : ""} onClick={() => setDays(p.days)}>
              {p.label}
            </button>
          ))}
        </div>
        <span className="muted small">
          открытых инцидентов: <b>{r.open}</b> · заявок владельцам в работе: <b>{r.flag_requests_pending}</b>
        </span>
      </div>

      <div className="traffic">
        <div className="light green">
          <span className="row gap-s"><span className="sig sig-ok" aria-hidden="true" /> Обычные</span>
          <b>{r.counts.green}</b>
          <span className="muted small">
            разрешённых запросов {r.green.allowed_requests} · маскирований по флагам {r.green.flagged_masking} · синков {r.green.syncs}
          </span>
        </div>
        <div className="light orange">
          <span className="row gap-s"><span className="sig sig-warn" aria-hidden="true" /> Требуют внимания</span>
          <b>{r.counts.orange}</b>
          <span className="muted small">отказы, ПДн без флага, попытки админа, ослабление защиты</span>
        </div>
        <div className="light red">
          <span className="row gap-s"><span className="sig sig-bad" aria-hidden="true" /> Угрозы</span>
          <b>{r.counts.red}</b>
          <span className="muted small">секреты без флага, серии отказов, prompt-injection</span>
        </div>
      </div>

      <ErrorBox error={error} />
      <Card
        title="Инциденты"
        actions={
          <>
            <select value={sev} onChange={(e) => setSev(e.target.value)} aria-label="Уровень">
              <option value="">все уровни</option>
              <option value="red">🔴 угрозы</option>
              <option value="orange">🟠 внимание</option>
            </select>
            <label className="check small">
              <input type="checkbox" checked={onlyOpen} onChange={(e) => setOnlyOpen(e.target.checked)} />
              только открытые
            </label>
          </>
        }
      >
        {list.length === 0 ? (
          <Empty icon="shield" hint="Новые отказы, неразмеченные ПДн и попытки инъекций появятся здесь автоматически.">Инцидентов нет</Empty>
        ) : (
          <div className="matrix-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Уровень</th>
                  <th>Событие</th>
                  <th>Документ / кто</th>
                  <th>Когда</th>
                  <th>Статус</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {list.map((a: any) => (
                  <tr key={a.id}>
                    <td>
                      <SeverityBadge value={a.severity} />
                    </td>
                    <td>
                      <b>{CATEGORY_LABEL[a.category] || a.category}</b>
                      <div className="small">{a.summary}</div>
                      {a.details?.matches && <div className="muted small">совпадений: {a.details.matches} (значения не хранятся)</div>}
                    </td>
                    <td className="small">
                      {a.document && <div>{a.document}</div>}
                      <span className="muted">
                        {a.user || "—"}
                        {a.agent && ` · ${a.agent}`}
                      </span>
                    </td>
                    <td className="small nowrap">{fmtDate(a.created_at)}</td>
                    <td>
                      <Badge kind={a.status === "open" ? "warning" : a.status === "resolved" ? "good" : "neutral"}>
                        {{ open: "открыт", resolved: "решён", dismissed: "закрыт" }[a.status as string] || a.status}
                      </Badge>
                    </td>
                    <td className="nowrap">
                      {a.document_id && a.status === "open" && (
                        <Btn small onClick={() => setAsk(a)}>
                          Запросить флаг
                        </Btn>
                      )}{" "}
                      {a.document_id && a.severity === "red" && (
                        <Btn kind="danger" small onClick={() => act(() => call(`/api/v1/admin/security/documents/${a.document_id}/block`, { key, method: "POST" }))}>
                          Блокировать документ
                        </Btn>
                      )}{" "}
                      {a.status !== "dismissed" && a.status !== "resolved" && (
                        <Btn small onClick={() => act(() => call(`/api/v1/admin/security/alerts/${a.id}`, { key, method: "PATCH", body: { status: "dismissed" } }))}>
                          Закрыть
                        </Btn>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <div className="grid2">
        <Card title="Заявки владельцам на флаги">
          {!reqs.data ? (
            <Loading />
          ) : reqs.data.length === 0 ? (
            <Empty>Заявок нет</Empty>
          ) : (
            <table className="table compact">
              <thead>
                <tr>
                  <th>Документ</th>
                  <th>Флаг</th>
                  <th>Владелец</th>
                  <th>Статус</th>
                </tr>
              </thead>
              <tbody>
                {reqs.data.map((q: any) => (
                  <tr key={q.id}>
                    <td className="small">{q.document}</td>
                    <td>
                      <FlagList flags={[q.flag]} />
                    </td>
                    <td className="small">{q.assigned_to || "—"}</td>
                    <td>
                      <Badge kind={q.status === "applied" ? "good" : q.status === "rejected" ? "critical" : "warning"}>{q.status}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card title="Denied Demand" actions={<span className="muted small">закрытые документы, которые чаще всего ищут · только ИБ</span>}>
          {!dd.data ? (
            <Loading />
          ) : dd.data.documents.length === 0 ? (
            <Empty>Попыток нет</Empty>
          ) : (
            <table className="table compact">
              <thead>
                <tr>
                  <th>Документ</th>
                  <th>Источник</th>
                  <th className="num">Попыток</th>
                  <th className="num">Пользователей</th>
                </tr>
              </thead>
              <tbody>
                {dd.data.documents.slice(0, 12).map((d: any) => (
                  <tr key={d.document_id}>
                    <td className="small">{d.title}</td>
                    <td className="small muted">{d.source}</td>
                    <td className="num">{d.attempts}</td>
                    <td className="num">{d.users}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>

      <LiveFeed />
      {ask && <FlagRequestModal alert={ask} onClose={() => setAsk(null)} onDone={() => act(async () => {})} />}
    </div>
  );
}
