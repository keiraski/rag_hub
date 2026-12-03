import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { PERSONA_ICON, Session, call, loadSession, saveSession } from "./api";
import { Badge, Btn } from "./ui";
import LoginPage from "./pages/Login";
import ChatPage from "./pages/Chat";
import SourcesPage from "./pages/Sources";
import CatalogPage from "./pages/Catalog";
import PolicyPage from "./pages/Policy";
import MaskingPage from "./pages/Masking";
import DashboardPage from "./pages/Dashboard";
import AuditPage from "./pages/Audit";
import SecurityPage from "./pages/Security";

type Ctx = { session: Session; key: string; logout: () => void; can: (...a: string[]) => boolean };
const SessionCtx = createContext<Ctx>(null as any);
export const useSettings = () => useContext(SessionCtx);

// какие разделы видит персона: по административным правам из сессии (сервер всё равно проверяет каждый запрос)
const PAGES = [
  { id: "chat", label: "Чат-ассистент", icon: "💬", el: <ChatPage />, need: [] as string[] },
  { id: "sources", label: "Источники", icon: "🔌", el: <SourcesPage />, need: ["manage_sources", "upload_documents"] },
  { id: "catalog", label: "Каталог знаний", icon: "📚", el: <CatalogPage />, need: ["view_catalog", "manage_sources", "view_security"] },
  { id: "policy", label: "Пользователи и доступ", icon: "🔐", el: <PolicyPage />, need: ["manage_acl", "manage_users", "view_security"] },
  { id: "security", label: "Центр ИБ", icon: "🚦", el: <SecurityPage />, need: ["view_security"] },
  { id: "masking", label: "DLP-правила", icon: "🕶️", el: <MaskingPage />, need: ["manage_masking"] },
  { id: "dashboard", label: "Мониторинг", icon: "📊", el: <DashboardPage />, need: ["view_metrics", "view_audit"] },
  { id: "audit", label: "Журнал аудита", icon: "🧾", el: <AuditPage />, need: ["view_audit"] },
];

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
    call("/health").then(setHealth).catch(() => setHealth(null));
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
            <span className="logo">◆</span>
            <div>
              <b>RAG Hub</b>
              <span className="muted small">слой знаний для ИИ-агентов</span>
            </div>
          </div>
          <nav>
            {pages.map((p) => (
              <a key={p.id} href={`#${p.id}`} className={p.id === current.id ? "active" : ""}>
                <span className="nav-icon">{p.icon}</span>
                {p.label}
              </a>
            ))}
          </nav>
          <div className="sidebar-foot small muted">
            {health ? (
              <>
                <div>
                  LLM: <b>{health.llm}</b>
                </div>
                <div>
                  Эмбеддинги: <b>{health.embeddings}</b>
                </div>
                <div>
                  БД: <b>{health.db}</b>
                </div>
              </>
            ) : (
              <div>API недоступен</div>
            )}
            <a href="/docs" target="_blank" rel="noreferrer">
              OpenAPI / Swagger ↗
            </a>
          </div>
        </aside>
        <main className="main">
          <header className="topbar">
            <h1>{current.label}</h1>
            <div className="row gap-s">
              <span className="whoami">
                <span className="avatar">{PERSONA_ICON[session.persona]}</span>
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
              <Btn kind="ghost" small onClick={logout}>
                Выйти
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
