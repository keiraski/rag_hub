import { useEffect, useState } from "react";
import { PERSONA_ICON, Session, call } from "../api";
import { BrandMark, Icon } from "../icons";
import { Btn, ErrorBox } from "../ui";

const PERSONA_TEXT: Record<string, string> = {
  admin: "Источники, пользователи, агенты и ключи, ACL и флаги, KPI. Содержимое знаний — только через отдельную роль чтения.",
  secops: "DLP-правила, Светофор угроз, заявки на флаги, блокировка, Denied Demand и аудит. Не читает знания.",
  owner: "Загрузка файлов, права, флаги и локальные regex своих документов, заявки ИБ.",
  user: "Задаёт вопросы через агента — ответы только из документов, разрешённых ACL.",
};

export default function LoginPage({ onLogin }: { onLogin: (s: Session) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [demo, setDemo] = useState<any>(null);

  useEffect(() => {
    call("/api/v1/auth/accounts").then(setDemo).catch(() => setDemo(null));
  }, []);

  const submit = async (u = username, p = password) => {
    setBusy(true);
    setError(null);
    try {
      onLogin(await call<Session>("/api/v1/auth/login", { body: { username: u.trim(), password: p } }));
    } catch (e: any) {
      setError(e.status === 401 ? new Error("Неверный логин или пароль") : e);
    } finally {
      setBusy(false);
    }
  };

  const pick = (a: any) => {
    setUsername(a.name);
    if (a.name !== "admin") {
      setPassword(a.password_hint);
      submit(a.name, a.password_hint);
    } else {
      setPassword("");
      document.getElementById("login-password")?.focus();
    }
  };

  return (
    <div className="login-page">
      <div className="login-box">
        <div className="brand login-brand">
          <BrandMark size={30} />
          <div>
            <b>RAG Hub</b>
            <span className="muted small">слой знаний для ИИ-агентов</span>
          </div>
        </div>
        <form
          className="card stack"
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <h2>Вход в консоль</h2>
          <label className="field">
            <span className="field-label">Логин</span>
            <input autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} />
          </label>
          <label className="field">
            <span className="field-label">Пароль</span>
            <input
              id="login-password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
          {error && <ErrorBox error={error} />}
          <Btn kind="primary" type="submit" disabled={busy || !username || !password}>
            {busy ? "Вход…" : "Войти"}
          </Btn>
          <p className="muted small">Сессия действует 12 часов. Все входы и отказы пишутся в журнал аудита.</p>
        </form>

        {demo?.demo && demo.accounts.length > 0 && (
          <div className="card stack gap-s">
            <div className="row between">
              <h3>Демо-учётные записи</h3>
              <span className="muted small">клик — вход; пароль: {demo.accounts.find((a: any) => a.name !== "admin")?.password_hint}</span>
            </div>
            <div className="persona-list">
              {demo.accounts.map((a: any) => (
                <button key={a.name} className="persona-card" onClick={() => pick(a)} disabled={busy}>
                  <span className="avatar">
                    <Icon name={PERSONA_ICON[a.persona] || "user"} size={16} />
                  </span>
                  <span className="grow">
                    <b>{a.display_name || a.name}</b>
                    <span className="muted small">
                      {a.persona_label}
                      {a.access_roles.length > 0 && <> · доступ: {a.access_roles.join(", ")}</>}
                      {a.persona === "user" && a.access_roles.length === 0 && <> · без ролей доступа</>}
                    </span>
                    <span className="muted small">{PERSONA_TEXT[a.persona]}</span>
                  </span>
                  <span className="mono small muted">{a.name}</span>
                </button>
              ))}
            </div>
            <p className="muted small">
              Администратор: логин <span className="mono">admin</span>, пароль — <span className="mono">BOOTSTRAP_ADMIN_PASSWORD</span> из .env
              (по умолчанию <span className="mono">admin123</span>).
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
