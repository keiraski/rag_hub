import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { PROFILES, Settings, call, consoleKey, loadSettings, saveSettings } from "./api";
import { Badge, Field, Modal, Btn } from "./ui";
import ChatPage from "./pages/Chat";
import SourcesPage from "./pages/Sources";
import CatalogPage from "./pages/Catalog";
import PolicyPage from "./pages/Policy";
import MaskingPage from "./pages/Masking";
import DashboardPage from "./pages/Dashboard";
import AuditPage from "./pages/Audit";

type Ctx = { settings: Settings; setSettings: (s: Settings) => void; key: string };
const SettingsCtx = createContext<Ctx>(null as any);
export const useSettings = () => useContext(SettingsCtx);

const PAGES = [
  { id: "chat", label: "Чат-ассистент", icon: "💬", el: <ChatPage /> },
  { id: "sources", label: "Источники", icon: "🔌", el: <SourcesPage /> },
  { id: "catalog", label: "Каталог знаний", icon: "📚", el: <CatalogPage /> },
  { id: "policy", label: "Политика доступа", icon: "🛡️", el: <PolicyPage /> },
  { id: "masking", label: "Маскирование", icon: "🕶️", el: <MaskingPage /> },
  { id: "dashboard", label: "Мониторинг", icon: "📊", el: <DashboardPage /> },
  { id: "audit", label: "Журнал аудита", icon: "🧾", el: <AuditPage /> },
];

function useHash() {
  const [hash, setHash] = useState(() => window.location.hash.slice(1) || "chat");
  useEffect(() => {
    const on = () => setHash(window.location.hash.slice(1) || "chat");
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return hash;
}

export default function App() {
  const [settings, setS] = useState<Settings>(loadSettings);
  const [me, setMe] = useState<any>(null);
  const [meErr, setMeErr] = useState<string | null>(null);
  const [health, setHealth] = useState<any>(null);
  const [showSettings, setShowSettings] = useState(false);
  const page = useHash();
  const key = consoleKey(settings);

  const setSettings = (s: Settings) => {
    setS(s);
    saveSettings(s);
  };

  useEffect(() => {
    call("/health").then(setHealth).catch(() => setHealth(null));
  }, []);

  useEffect(() => {
    setMe(null);
    setMeErr(null);
    if (!key) return;
    call("/api/v1/me", { key })
      .then(setMe)
      .catch((e) => setMeErr(e.status === 401 ? "ключ не принят" : String(e.message)));
  }, [key]);

  const ctx = useMemo(() => ({ settings, setSettings, key }), [settings, key]);
  const current = PAGES.find((p) => p.id === page) || PAGES[0];

  return (
    <SettingsCtx.Provider value={ctx}>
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
            {PAGES.map((p) => (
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
              <span className="muted small">Профиль консоли</span>
              <select
                value={settings.profile}
                onChange={(e) => setSettings({ ...settings, profile: e.target.value })}
                aria-label="Профиль консоли"
              >
                {PROFILES.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.label}
                  </option>
                ))}
              </select>
              {me && (
                <span className="row gap-xs">
                  {me.roles.map((r: string) => (
                    <Badge key={r}>{r}</Badge>
                  ))}
                </span>
              )}
              {meErr && <Badge kind="critical">{meErr}</Badge>}
              <Btn kind="ghost" small onClick={() => setShowSettings(true)}>
                Ключи
              </Btn>
            </div>
          </header>
          <div className="content" key={current.id + key}>
            {current.el}
          </div>
        </main>
      </div>
      {showSettings && (
        <Modal title="Ключи доступа консоли" onClose={() => setShowSettings(false)}>
          <div className="stack">
            <Field label="Ключ администратора платформы" hint="BOOTSTRAP_ADMIN_KEY из .env">
              <input value={settings.adminKey} onChange={(e) => setSettings({ ...settings, adminKey: e.target.value })} />
            </Field>
            <Field label="Свой ключ (профиль «Свой ключ»)">
              <input value={settings.customKey} onChange={(e) => setSettings({ ...settings, customKey: e.target.value })} />
            </Field>
            <Field label="Ключ агента для чата" hint="сервисный принципал assistant-bot (демо: rh_demo_assistant)">
              <input value={settings.agentKey} onChange={(e) => setSettings({ ...settings, agentKey: e.target.value })} />
            </Field>
            <p className="muted small">Ключи хранятся только в localStorage этого браузера.</p>
          </div>
        </Modal>
      )}
    </SettingsCtx.Provider>
  );
}
