import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { PERSONA_ICON, Session, call, loadSession, saveSession } from "./api";
import { Badge, Btn } from "./ui";
import { BrandMark, Icon, IconName } from "./icons";
import LoginPage from "./pages/Login";
import ChatPage from "./pages/Chat";
import SourcesPage from "./pages/Sources";
import CatalogPage from "./pages/Catalog";
import PolicyPage from "./pages/Policy";
import MaskingPage from "./pages/Masking";
import DashboardPage from "./pages/Dashboard";
import AuditPage from "./pages/Audit";
import SecurityPage from "./pages/Security";
import LlmPage from "./pages/Llm";

type Ctx = { session: Session; key: string; logout: () => void; can: (...a: string[]) => boolean };
const SessionCtx = createContext<Ctx>(null as any);
export const useSettings = () => useContext(SessionCtx);

// какие разделы видит персона: по административным правам из сессии (сервер всё равно проверяет каждый запрос)
const GROUPS = ["Знания", "Безопасность", "Наблюдаемость", "Платформа"] as const;
const PAGES: { id: string; label: string; icon: IconName; group: (typeof GROUPS)[number]; el: JSX.Element; need: string[] }[] = [
  { id: "chat", label: "Чат-ассистент", icon: "chat", group: "Знания", el: <ChatPage />, need: [] },
  { id: "sources", label: "Источники", icon: "plug", group: "Знания", el: <SourcesPage />, need: ["manage_sources", "upload_documents"] },
  { id: "catalog", label: "Каталог знаний", icon: "book", group: "Знания", el: <CatalogPage />, need: ["view_catalog", "manage_sources", "view_security"] },
  { id: "policy", label: "Пользователи и доступ", icon: "key", group: "Безопасность", el: <PolicyPage />, need: ["manage_acl", "manage_users", "view_security"] },
  { id: "security", label: "Центр ИБ", icon: "shield", group: "Безопасность", el: <SecurityPage />, need: ["view_security"] },
  { id: "masking", label: "DLP-правила", icon: "redact", group: "Безопасность", el: <MaskingPage />, need: ["manage_masking"] },
  { id: "dashboard", label: "Мониторинг", icon: "chart", group: "Наблюдаемость", el: <DashboardPage />, need: ["view_metrics", "view_audit"] },
  { id: "audit", label: "Журнал аудита", icon: "log", group: "Наблюдаемость", el: <AuditPage />, need: ["view_audit"] },
  { id: "llm", label: "Модель (LLM)", icon: "cpu", group: "Платформа", el: <LlmPage />, need: ["manage_platform"] },
];

/** Состояние компонентов системы для подвала меню: ok — работает, warn — работает с оговоркой, off — выключено. */
function systemStatus(h: any): { label: string; value: string; level: "ok" | "warn" | "off" }[] {
  const emb = String(h.embeddings || "");
  const rr = h.reranker || {};
  return [
    { label: "LLM", value: h.llm === "none" ? "нет — ответ из фрагментов" : h.llm.replace(/^(anthropic|openai|gigachat):/, ""), level: h.llm === "none" ? "warn" : "ok" },
    {
      label: "Эмбеддинги",
      value: emb.replace(/^local:intfloat\//, "").replace(/ \(.*$/, ""),
      level: emb.includes("недоступно") ? "warn" : emb.startsWith("hash") ? "warn" : "ok",
    },
    {
      label: "Реранкер",
      value: rr.active ? "кросс-энкодер" : rr.provider === "local" ? "загружается…" : "выключен",
      level: rr.active ? "ok" : rr.provider === "local" ? "warn" : "off",
    },
    { label: "БД", value: h.db, level: "ok" },
  ];
}

const HOME: Record<string, string> = { admin: "sources", secops: "security", owner: "catalog", user: "chat" };

function useHash() {
  const [hash, setHash] = useState(() => window.location.hash.slice(1));
  useEffect(() => {
    const on = () => setHash(window.location.hash.slice(1));
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return hash;
}

export default function App() {
  const [session, setSession] = useState<Session | null>(loadSession);
  const [health, setHealth] = useState<any>(null);
  const hash = useHash();

  const login = (s: Session) => {
    saveSession(s);
    setSession(s);
    window.location.hash = HOME[s.persona] || "chat";
  };
  const logout = () => {
    saveSession(null);
    setSession(null);
    window.location.hash = "";
  };

  useEffect(() => {
    const load = () => call("/health").then(setHealth).catch(() => setHealth(null));
    load();
    // страница «Модель (LLM)» сообщает о смене провайдера — индикатор в меню обновляется сразу
    window.addEventListener("raghub:health-refresh", load);
    return () => window.removeEventListener("raghub:health-refresh", load);
  }, []);

  useEffect(() => {
    const on = () => logout();
    window.addEventListener("raghub:session-expired", on);
    return () => window.removeEventListener("raghub:session-expired", on);
  }, []);

  const ctx = useMemo(
    () =>
      session && {
        session,
        key: session.token,
        logout,
        can: (...a: string[]) => a.length === 0 || a.some((x) => session.admin_actions.includes(x)),
      },
    [session],
  );

  if (!session || !ctx) return <LoginPage onLogin={login} />;

  const pages = PAGES.filter((p) => ctx.can(...p.need));
  const current = pages.find((p) => p.id === hash) || pages.find((p) => p.id === HOME[session.persona]) || pages[0];

  return (
    <SessionCtx.Provider value={ctx}>
      <div className="layout">
        <aside className="sidebar">
          <div className="brand">
            <BrandMark />
            <div>
              <b>RAG Hub</b>
              <span className="muted small">слой знаний для ИИ-агентов</span>
            </div>
          </div>
          <nav aria-label="Разделы консоли">
            {GROUPS.filter((g) => pages.some((p) => p.group === g)).map((g) => (
              <div key={g} className="nav-group">
                <span className="nav-group-label">{g}</span>
                {pages
                  .filter((p) => p.group === g)
                  .map((p) => (
                    <a key={p.id} href={`#${p.id}`} className={p.id === current.id ? "active" : ""} aria-current={p.id === current.id ? "page" : undefined}>
                      <Icon name={p.icon} />
                      <span>{p.label}</span>
                    </a>
                  ))}
              </div>
            ))}
          </nav>
          <div className="sidebar-foot">
            <span className="nav-group-label">Система</span>
            {health ? (
              <ul className="sys-status">
                {systemStatus(health).map((x) => (
                  <li key={x.label} title={`${x.label}: ${x.value}`}>
                    <span className={`sig sig-${x.level}`} aria-hidden="true" />
                    <span className="muted">{x.label}</span>
                    <span className="sys-value">{x.value}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <div className="sys-status small">
                <span className="sig sig-bad" aria-hidden="true" /> API недоступен
              </div>
            )}
            <a className="small" href="/docs" target="_blank" rel="noreferrer">
              OpenAPI / Swagger <Icon name="external" size={12} />
            </a>
          </div>
        </aside>
        <main className="main">
          <header className="topbar">
            <div className="page-title">
              <span className="page-kicker">{current.group}</span>
              <h1>{current.label}</h1>
            </div>
            <div className="row gap-s">
              <span className="whoami">
                <span className="avatar">
                  <Icon name={PERSONA_ICON[session.persona] || "user"} size={16} />
                </span>
                <span>
                  <b>{session.display_name || session.name}</b>
                  <span className="muted small">
                    {session.persona_label} · <span className="mono">{session.name}</span>
                  </span>
                </span>
              </span>
              {session.roles
                .filter((r) => !["platform_admin", "security_officer", "knowledge_owner", "user"].includes(r))
                .map((r) => (
                  <Badge key={r} title="роль доступа к содержимому">
                    {r}
                  </Badge>
                ))}
              <Btn kind="ghost" small onClick={logout} title="Выйти из консоли">
                <Icon name="logout" size={15} /> Выйти
              </Btn>
            </div>
          </header>
          <div className="content" key={current.id + session.token}>
            {current.el}
          </div>
        </main>
      </div>
    </SessionCtx.Provider>
  );
}
