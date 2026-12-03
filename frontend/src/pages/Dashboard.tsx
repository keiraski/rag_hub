import { useEffect, useState } from "react";
import { call, useLoad } from "../api";
import { useSettings } from "../App";
import { BarList, Card, DayColumns, ErrorBox, Kpi, Loading } from "../ui";

const PERIODS = [
  { d: 1, label: "Сегодня" },
  { d: 7, label: "7 дней" },
  { d: 30, label: "30 дней" },
  { d: 90, label: "90 дней" },
];

export default function DashboardPage() {
  const { key } = useSettings();
  const [days, setDays] = useState(7);
  const { data: m, error, reload } = useLoad<any>(() => call(`/api/v1/admin/metrics/summary?days=${days}`, { key }), [key, days]);

  useEffect(() => {
    const t = window.setInterval(reload, 10000);
    return () => window.clearInterval(t);
  }, [reload]);

  if (error) return <ErrorBox error={error} />;
  if (!m) return <Loading />;
  const s = m.security;
  const q = m.quality;
  const masked = s.masking_by_rule.reduce((a: number, [, n]: any) => a + n, 0);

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
        <span className="muted small">обновляется каждые 10 с</span>
      </div>

      <h2 className="section">Объём</h2>
      <div className="kpis">
        <Kpi label="Запросов к знаниям" value={m.volume.requests.toLocaleString("ru-RU")} />
        <Kpi label="Агентов / пользователей" value={`${m.volume.unique_agents} / ${m.volume.unique_users}`} />
        <Kpi label="Документов в индексе" value={m.volume.documents} sub={`${m.volume.chunks} фрагментов · ${m.volume.sources} источн.`} />
        <Kpi label="Средняя задержка" value={`${Math.round(q.avg_latency_ms)} мс`} sub={`${q.tokens.toLocaleString("ru-RU")} токенов LLM`} />
      </div>

      <h2 className="section">Безопасность</h2>
      <div className="kpis">
        <Kpi label="Доля отказов политики" value={`${s.deny_rate_pct}%`} sub={`${s.denies} из ${s.decisions} решений`} tone={s.denies ? "warning" : undefined} />
        <Kpi label="Скрыто политикой" value={s.hidden_by_policy} sub="релевантных фрагментов не показано" />
        <Kpi label="Срабатываний маскирования" value={masked} sub={`индексация ${s.masking_by_stage.index || 0} · выдача ${s.masking_by_stage.output || 0}`} />
      </div>

      <h2 className="section">Качество</h2>
      <div className="kpis">
        <Kpi label="Ответов" value={q.answers} />
        <Kpi label="С цитатами" value={`${q.with_citations_pct}%`} />
        <Kpi label="«Не знаю»" value={`${q.no_answer_pct}%`} />
        <Kpi label="Обратная связь" value={`👍 ${q.feedback.useful} · 👎 ${q.feedback.not_useful}`} />
      </div>

      <Card title="Динамика по дням">
        <div className="grid3">
          <DayColumns title="Запросы" data={m.timeline} field="requests" />
          <DayColumns title="Отказы политики" data={m.timeline} field="denies" />
          <DayColumns title="Срабатывания маскирования" data={m.timeline} field="masking" />
        </div>
      </Card>

      <div className="grid3">
        <Card title="Запросы по агентам">
          <BarList items={m.by_agent} />
        </Card>
        <Card title="Запросы по пользователям">
          <BarList items={m.by_user} />
        </Card>
        <Card title="Найденные фрагменты по источникам">
          <BarList items={m.by_source} />
        </Card>
      </div>
      <div className="grid3">
        <Card title="Маскирование по правилам">
          <BarList items={s.masking_by_rule} empty="Срабатываний нет" />
        </Card>
        <Card title="Причины отказов">
          <BarList items={s.deny_reasons} empty="Отказов нет" />
        </Card>
        <Card title="Топ документов">
          <BarList items={m.popularity.top_documents} />
        </Card>
      </div>
      <Card title="Вопросы без ответа — кандидаты на новые документы">
        <BarList items={m.popularity.unanswered_questions} empty="Все вопросы получили ответ" />
      </Card>
    </div>
  );
}
