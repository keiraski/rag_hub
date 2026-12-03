import { useEffect, useState } from "react";
import { call, useLoad } from "../api";
import { useSettings } from "../App";
import { BarList, Card, DayColumns, Empty, ErrorBox, Kpi, Loading, StageLatency } from "../ui";
import { LiveFeed } from "./Security";

const PERIODS = [
  { d: 1, label: "Сегодня" },
  { d: 7, label: "7 дней" },
  { d: 30, label: "30 дней" },
  { d: 90, label: "90 дней" },
];

export default function DashboardPage() {
  const { key, can } = useSettings();
  const [days, setDays] = useState(7);
  const { data: m, error, reload } = useLoad<any>(() => call(`/api/v1/admin/monitoring/dashboard?days=${days}`, { key }), [key, days]);

  useEffect(() => {
    const t = window.setInterval(reload, 15000);
    return () => window.clearInterval(t);
  }, [reload]);

  if (error) return <ErrorBox error={error} />;
  if (!m) return <Loading />;
  const s = m.security;
  const q = m.quality;
  const masked = s.masking_by_rule.reduce((a: number, [, n]: any) => a + n, 0);
  const fallback = (m.strategies.find(([k]: any) => k === "bm25_graph_fallback") || [null, 0])[1];

  return (
    <div className="stack">
      <div className="row between">
        <div className="segmented">
          {PERIODS.map((p) => (
            <button key={p.d} className={days === p.d ? "on" : ""} onClick={() => setDays(p.d)}>
              {p.label}
            </button>
          ))}
        </div>
        <span className="muted small">обновляется каждые 15 с</span>
      </div>

      <h2 className="section">Объём и производительность</h2>
      <div className="kpis">
        <Kpi label="Запросов к знаниям" value={m.volume.requests.toLocaleString("ru-RU")} sub={`агентов ${m.volume.unique_agents} · пользователей ${m.volume.unique_users}`} />
        <Kpi label="Документов в индексе" value={m.volume.documents} sub={`${m.volume.chunks} фрагментов · в корзине ${m.volume.deleted_documents}`} />
        <Kpi label="Задержка p50 / p95" value={`${Math.round(m.latency.p50_ms)} / ${Math.round(m.latency.p95_ms)} мс`} sub="полный запрос, сервер" />
        <Kpi label="Режим поиска" value={fallback ? `${fallback} в fallback` : "tri_hybrid"} sub={m.strategies.map(([k, n]: any) => `${k}: ${n}`).join(" · ") || "—"} tone={fallback ? "warning" : undefined} />
      </div>

      <div className="grid2">
        <Card title="Задержки по этапам" actions={<span className="muted small">заливка — p50, черта — p95, мс</span>}>
          <StageLatency stages={m.latency.stages} />
        </Card>
        <Card title="Динамика по дням">
          <div className="grid3">
            <DayColumns title="Запросы" data={m.timeline} field="requests" />
            <DayColumns title="Отказы" data={m.timeline} field="denies" />
            <DayColumns title="Маскирования" data={m.timeline} field="masking" />
          </div>
        </Card>
      </div>

      <h2 className="section">Востребованность знаний</h2>
      <div className="grid3">
        <Card title="Топ документов">
          <BarList items={m.popularity.top_documents} />
        </Card>
        <Card title={`Мёртвые знания · ${m.popularity.dead_knowledge_total}`} actions={<span className="muted small">0 обращений за период</span>}>
          {m.popularity.dead_knowledge.length === 0 ? (
            <Empty>Все документы востребованы</Empty>
          ) : (
            <ul className="plain-list small">
              {m.popularity.dead_knowledge.slice(0, 14).map((d: any) => (
                <li key={d.document_id}>
                  {d.title} <span className="muted">· {d.source}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card title="Пробелы знаний" actions={<span className="muted small">0 фрагментов или низкий score</span>}>
          <BarList items={m.popularity.knowledge_gaps} empty="Пробелов не найдено" />
        </Card>
      </div>
      <div className="grid3">
        <Card title="Запросы по агентам">
          <BarList items={m.by_agent} />
        </Card>
        <Card title="Запросы по пользователям">
          <BarList items={m.by_user} />
        </Card>
        <Card title="Выдача по источникам">
          <BarList items={m.by_source} />
        </Card>
      </div>

      <h2 className="section">Безопасность и качество</h2>
      <div className="kpis">
        <Kpi label="Доля отказов политики" value={`${s.deny_rate_pct}%`} sub={`${s.denies} из ${s.decisions} решений`} tone={s.denies ? "warning" : undefined} />
        <Kpi label="Срабатываний DLP" value={masked} sub="на лету при выдаче и при скане индексации" />
        <Kpi label="Инциденты" value={`🟠 ${s.alerts.orange} · 🔴 ${s.alerts.red}`} sub="подробно — Центр ИБ" tone={s.alerts.red ? "critical" : undefined} />
        <Kpi label="Обратная связь" value={`👍 ${q.feedback.useful} · 👎 ${q.feedback.not_useful}`} sub={`ответов ${q.answers}, с цитатами ${q.with_citations_pct}%`} />
      </div>
      <div className="grid2">
        <Card title="DLP по правилам">
          <BarList items={s.masking_by_rule} empty="Срабатываний нет" />
        </Card>
        <Card title="Причины отказов">
          <BarList items={s.deny_reasons} empty="Отказов нет" />
        </Card>
      </div>
      {can("view_audit") && <LiveFeed />}
    </div>
  );
}
