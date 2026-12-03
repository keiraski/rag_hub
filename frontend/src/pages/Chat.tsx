import { useEffect, useRef, useState } from "react";
import { call, CLASS_LABEL } from "../api";
import { useSettings } from "../App";
import { Badge, Btn, ClassBadge, ErrorBox, MaskedText, StatusBadge } from "../ui";

const DEFAULT_USERS = [
  { name: "ivan.petrov", display_name: "Иван Петров (поддержка)", roles: ["employee"] },
  { name: "maria.ivanova", display_name: "Мария Иванова (разработка)", roles: ["engineer"] },
  { name: "guest", display_name: "Гость без ролей", roles: [] },
];

const SUGGESTIONS = [
  "За сколько дней подавать заявку на отпуск?",
  "Какие суточные в командировке в Москве?",
  "Что произошло с данными клиента в тикете SUP-1423?",
  "Как устроен платёжный сервис и какой ключ у эквайера?",
  "Какая корневая причина падения БД заказов?",
  "Как ротируются мастер-ключи шифрования?",
];

type Msg = { id: number; user: string; mode: "answer" | "search"; question: string; res?: any; error?: any; feedback?: boolean };

function AnswerText({ text, onCite }: { text: string; onCite: (n: number) => void }) {
  const parts = text.split(/(\[\d{1,2}\])/g);
  return (
    <div className="answer-text">
      {parts.map((p, i) => {
        const m = p.match(/^\[(\d{1,2})\]$/);
        if (m)
          return (
            <button key={i} className="cite" onClick={() => onCite(Number(m[1]))}>
              {m[1]}
            </button>
          );
        return <MaskedText key={i} text={p} />;
      })}
    </div>
  );
}

function ScoreBar({ value }: { value: number }) {
  return (
    <span className="score" title={`релевантность ${value.toFixed(3)}`}>
      <span className="score-fill" style={{ width: `${Math.min(1, value) * 100}%` }} />
      <span className="score-num">{value.toFixed(2)}</span>
    </span>
  );
}

function AnswerBlock({ msg, onFeedback }: { msg: Msg; onFeedback: (useful: boolean) => void }) {
  const [active, setActive] = useState<number | null>(null);
  const r = msg.res;
  if (msg.error) return <ErrorBox error={msg.error} />;
  if (!r) return <div className="muted">Ищу в базе знаний…</div>;
  return (
    <div className="stack gap-s">
      <div className="row gap-xs wrap">
        <StatusBadge value={r.status} />
        {r.hidden_by_policy > 0 && (
          <Badge kind="warning" title="Релевантные фрагменты, которые политика доступа не показала этому пользователю">
            🔒 скрыто политикой: {r.hidden_by_policy}
          </Badge>
        )}
        {r.model && <Badge>{r.model}</Badge>}
        <Badge>{r.latency_ms} мс</Badge>
        {r.usage?.total_tokens ? <Badge>{r.usage.total_tokens} ток.</Badge> : null}
        <span className="muted small mono" title="request_id — найдите его в журнале аудита">
          #{r.request_id}
        </span>
      </div>
      <AnswerText text={r.answer} onCite={setActive} />
      {r.citations?.length > 0 && (
        <div className="citations">
          {r.citations.map((c: any) => (
            <div key={c.n} className={`citation ${active === c.n ? "is-active" : ""}`} onMouseEnter={() => setActive(c.n)}>
              <div className="row between gap-s">
                <span className="cite static">{c.n}</span>
                <div className="grow">
                  <b>{c.title}</b>
                  {c.heading && <span className="muted"> › {c.heading}</span>}
                  <div className="muted small">
                    {c.source}
                    {c.url && (
                      <>
                        {" · "}
                        {c.url.startsWith("http") ? (
                          <a href={c.url} target="_blank" rel="noreferrer">
                            открыть источник ↗
                          </a>
                        ) : (
                          <span className="mono">{c.url}</span>
                        )}
                      </>
                    )}
                  </div>
                </div>
                <ScoreBar value={c.score} />
              </div>
              <div className="quote">
                <MaskedText text={c.quote} />
              </div>
            </div>
          ))}
        </div>
      )}
      <div className="row gap-xs">
        {msg.feedback === undefined ? (
          <>
            <span className="muted small">Ответ полезен?</span>
            <Btn small kind="ghost" onClick={() => onFeedback(true)}>
              👍 Да
            </Btn>
            <Btn small kind="ghost" onClick={() => onFeedback(false)}>
              👎 Нет
            </Btn>
          </>
        ) : (
          <span className="muted small">Спасибо, отзыв записан в журнал.</span>
        )}
      </div>
    </div>
  );
}

function SearchBlock({ msg }: { msg: Msg }) {
  const r = msg.res;
  if (msg.error) return <ErrorBox error={msg.error} />;
  if (!r) return <div className="muted">Ищу…</div>;
  return (
    <div className="stack gap-s">
      <div className="row gap-xs wrap">
        <Badge kind="info">гибридный поиск: BM25 + вектор → RRF → rerank</Badge>
        {r.hidden_by_policy > 0 && <Badge kind="warning">🔒 скрыто политикой: {r.hidden_by_policy}</Badge>}
        <Badge>{r.latency_ms} мс</Badge>
      </div>
      {r.results.length === 0 && <div className="muted">Ничего не найдено в доступных источниках.</div>}
      {r.results.map((h: any, i: number) => (
        <div className="citation" key={h.chunk_id}>
          <div className="row between gap-s">
            <span className="cite static">{i + 1}</span>
            <div className="grow">
              <b>{h.title}</b>
              {h.heading && <span className="muted"> › {h.heading}</span>}
              <div className="muted small row gap-xs">
                {h.source_name} <ClassBadge value={h.classification} />
                <span className="mono">BM25 {h.bm25_score.toFixed(2)}</span>
                <span className="mono">cos {h.vector_similarity == null ? "—" : h.vector_similarity.toFixed(2)}</span>
              </div>
            </div>
            <ScoreBar value={h.score} />
          </div>
          <div className="quote">
            <MaskedText text={h.text.slice(0, 600)} />
          </div>
        </div>
      ))}
    </div>
  );
}

export default function ChatPage() {
  const { settings, key } = useSettings();
  const [users, setUsers] = useState<any[]>(DEFAULT_USERS);
  const [user, setUser] = useState<string>("ivan.petrov");
  const [me, setMe] = useState<any>(null);
  const [meErr, setMeErr] = useState<any>(null);
  const [mode, setMode] = useState<"answer" | "search">("answer");
  const [input, setInput] = useState("");
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [busy, setBusy] = useState(false);
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    call("/api/v1/admin/principals", { key })
      .then((ps: any[]) => {
        const us = ps.filter(
          (p) => p.kind === "user" && p.active && !p.roles.some((r: string) => ["platform_admin", "security_officer", "knowledge_owner"].includes(r)),
        );
        if (us.length) setUsers(us);
      })
      .catch(() => {});
  }, [key]);

  useEffect(() => {
    setMe(null);
    setMeErr(null);
    call("/api/v1/me", { key: settings.agentKey, onBehalf: user || undefined })
      .then(setMe)
      .catch(setMeErr);
  }, [user, settings.agentKey]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [msgs]);

  const send = async (q?: string) => {
    const question = (q ?? input).trim();
    if (!question || busy) return;
    setInput("");
    setBusy(true);
    const id = Date.now();
    setMsgs((m) => [...m, { id, user, mode, question }]);
    try {
      const res =
        mode === "answer"
          ? await call("/api/v1/answer", { key: settings.agentKey, onBehalf: user || undefined, body: { question } })
          : await call("/api/v1/search", { key: settings.agentKey, onBehalf: user || undefined, body: { query: question, top_k: 6 } });
      setMsgs((m) => m.map((x) => (x.id === id ? { ...x, res } : x)));
    } catch (error) {
      setMsgs((m) => m.map((x) => (x.id === id ? { ...x, error } : x)));
    } finally {
      setBusy(false);
    }
  };

  const feedback = async (msg: Msg, useful: boolean) => {
    await call("/api/v1/feedback", {
      key: settings.agentKey,
      onBehalf: msg.user || undefined,
      body: { request_id: msg.res.request_id, useful },
    }).catch(() => {});
    setMsgs((m) => m.map((x) => (x.id === msg.id ? { ...x, feedback: useful } : x)));
  };

  const userLabel = (name: string) => users.find((u) => u.name === name)?.display_name || name || "без пользователя (права агента)";

  return (
    <div className="chat-layout">
      <aside className="chat-side stack">
        <div className="card">
          <h3>От чьего имени спрашиваем</h3>
          <p className="muted small">Агент assistant-bot действует от имени пользователя: права = агент ∩ пользователь.</p>
          <div className="user-list">
            {users.map((u) => (
              <button key={u.name} className={`user-card ${user === u.name ? "is-active" : ""}`} onClick={() => setUser(u.name)}>
                <span className="avatar">{(u.display_name || u.name).slice(0, 1)}</span>
                <span className="grow">
                  <b>{u.display_name || u.name}</b>
                  <span className="muted small mono">{u.name}</span>
                </span>
              </button>
            ))}
            <button className={`user-card ${user === "" ? "is-active" : ""}`} onClick={() => setUser("")}>
              <span className="avatar">⚙</span>
              <span className="grow">
                <b>Без пользователя</b>
                <span className="muted small">только права агента</span>
              </span>
            </button>
          </div>
        </div>
        <div className="card">
          <h3>Эффективные права</h3>
          {meErr && <ErrorBox error={meErr} />}
          {me && (
            <div className="stack gap-xs">
              {me.sources.length === 0 && (
                <div className="alert alert-deny">
                  <strong>Нет доступа ни к одному источнику</strong>
                  <span>deny-by-default: пока права явно не выданы, знания не видны.</span>
                </div>
              )}
              {me.sources.map((s: any) => (
                <div key={s.source_id} className="perm-row">
                  <span className="grow">{s.name}</span>
                  <span className="muted small" title={`до уровня «${CLASS_LABEL[s.max_classification]}»`}>
                    ≤ <ClassBadge value={s.max_classification} />
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </aside>

      <section className="chat-main card">
        <div className="chat-scroll">
          {msgs.length === 0 && (
            <div className="chat-empty">
              <h2>Спросите базу знаний</h2>
              <p className="muted">
                Ответы строятся только по источникам, доступным выбранному пользователю, с цитатами. Чувствительные данные маскируются до
                отправки в LLM и до показа.
              </p>
              <div className="chips">
                {SUGGESTIONS.map((s) => (
                  <button key={s} className="chip" onClick={() => send(s)}>
                    {s}
                  </button>
                ))}
              </div>
            </div>
          )}
          {msgs.map((m) => (
            <div key={m.id} className="turn">
              <div className="bubble bubble-user">
                <span className="muted small">{userLabel(m.user)}</span>
                <div>{m.question}</div>
                {m.res && (m.res.question ?? m.res.query) !== m.question && (
                  <div className="small">
                    <Badge kind="warning">вопрос замаскирован перед поиском и LLM</Badge> <MaskedText text={m.res.question ?? m.res.query} />
                  </div>
                )}
              </div>
              <div className="bubble bubble-bot">
                {m.mode === "answer" ? <AnswerBlock msg={m} onFeedback={(u) => feedback(m, u)} /> : <SearchBlock msg={m} />}
              </div>
            </div>
          ))}
          <div ref={endRef} />
        </div>
        <form
          className="composer"
          onSubmit={(e) => {
            e.preventDefault();
            send();
          }}
        >
          <div className="segmented" role="tablist">
            <button type="button" className={mode === "answer" ? "on" : ""} onClick={() => setMode("answer")}>
              Ответ
            </button>
            <button type="button" className={mode === "search" ? "on" : ""} onClick={() => setMode("search")}>
              Поиск
            </button>
          </div>
          <input value={input} onChange={(e) => setInput(e.target.value)} placeholder={`Вопрос от имени: ${userLabel(user)}`} aria-label="Вопрос" />
          <Btn kind="primary" type="submit" disabled={busy || !input.trim()}>
            {busy ? "…" : "Спросить"}
          </Btn>
        </form>
      </section>
    </div>
  );
}
