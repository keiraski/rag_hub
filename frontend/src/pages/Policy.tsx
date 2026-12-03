import { useState } from "react";
import { PERSONA_ICON, call, CLASSIFICATIONS, CLASS_LABEL, fmtDate, useLoad } from "../api";
import { useSettings } from "../App";
import { Badge, Btn, Card, ClassBadge, ErrorBox, Field, Loading, Modal } from "../ui";

// Персона = системная роль (что человек делает в консоли). Доступ к содержимому — только через роли доступа.
const PERSONAS = [
  { id: "user", role: "user", label: "Пользователь", hint: "работает через агента в рамках своих прав" },
  { id: "secops", role: "security_officer", label: "ИБ-специалист", hint: "маскирование, политики, аудит" },
  { id: "admin", role: "platform_admin", label: "Администратор платформы", hint: "источники, агенты, пользователи, роли" },
  { id: "owner", role: "knowledge_owner", label: "Владелец знаний", hint: "источники и каталог" },
];
const SYSTEM_ROLES = PERSONAS.map((p) => p.role);

const ACTION_LABEL: Record<string, string> = {
  manage_sources: "источники",
  manage_users: "пользователи и агенты",
  manage_policies: "политики доступа",
  manage_masking: "маскирование",
  view_catalog: "каталог",
  view_audit: "аудит и мониторинг",
};

function useApi() {
  const { key } = useSettings();
  return (path: string, opts: any = {}) => call(path, { key, ...opts });
}

// ---------------- Доступ к знаниям ----------------

function AccessMatrix() {
  const { key, can } = useSettings();
  const api = useApi();
  const m = useLoad<any>(() => api("/api/v1/admin/policy/access"), [key]);
  const [error, setError] = useState<any>(null);
  const [saving, setSaving] = useState<string | null>(null);
  const [role, setRole] = useState({ name: "", description: "" });
  const editable = can("manage_policies");

  if (m.error) return <ErrorBox error={m.error} />;
  if (!m.data) return <Loading />;
  const d = m.data;

  const setLevel = async (roleId: string, sourceId: string, level: string) => {
    setSaving(roleId + sourceId);
    setError(null);
    try {
      const r = await api("/api/v1/admin/policy/access", { method: "PUT", body: { role_id: roleId, source_id: sourceId, level: level || null } });
      m.setData({ ...d, roles: d.roles.map((x: any) => (x.id === roleId ? { ...x, levels: r.levels } : x)) });
    } catch (e) {
      setError(e);
    } finally {
      setSaving(null);
    }
  };
  const addRole = async () => {
    try {
      await api("/api/v1/admin/roles", { body: { name: role.name.trim(), description: role.description || null } });
      setRole({ name: "", description: "" });
      m.reload();
    } catch (e) {
      setError(e);
    }
  };
  const delRole = async (r: any) => {
    if (!confirm(`Удалить роль доступа «${r.name}»? Её участники потеряют этот доступ.`)) return;
    try {
      await api(`/api/v1/admin/roles/${r.id}`, { method: "DELETE" });
      m.reload();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <div className="stack">
      <Card
        title="Кто какие знания видит"
        actions={<span className="muted small">строка — роль доступа, столбец — источник; по умолчанию доступа нет</span>}
      >
        <p className="muted small">
          Уровень в ячейке — потолок классификации: участники роли ищут, читают и получают ответы по документам источника <b>до этого уровня
          включительно</b>. Агент своих прав не имеет — он берёт права пользователя, от имени которого действует.
        </p>
        <ErrorBox error={error} />
        <div className="matrix-wrap">
          <table className="table access">
            <thead>
              <tr>
                <th>Роль доступа</th>
                {d.sources.map((s: any) => (
                  <th key={s.id}>
                    {s.name}
                    <div className="muted small">{s.type}</div>
                  </th>
                ))}
                <th>Участники</th>
                {editable && <th />}
              </tr>
            </thead>
            <tbody>
              {d.roles.length === 0 && (
                <tr>
                  <td colSpan={d.sources.length + 3} className="muted">
                    Ролей доступа нет — содержимое не видит никто.
                  </td>
                </tr>
              )}
              {d.roles.map((r: any) => (
                <tr key={r.id}>
                  <th title={r.description || undefined}>
                    {r.name}
                    {r.description && <div className="muted small role-desc">{r.description}</div>}
                  </th>
                  {d.sources.map((s: any) => {
                    const lvl = r.levels[s.id] || "";
                    return (
                      <td key={s.id}>
                        {editable ? (
                          <select
                            className={`level-select ${lvl ? "" : "lvl-none"}`}
                            value={lvl}
                            disabled={saving === r.id + s.id}
                            onChange={(e) => setLevel(r.id, s.id, e.target.value)}
                            aria-label={`${r.name} × ${s.name}`}
                          >
                            <option value="">— нет доступа</option>
                            {CLASSIFICATIONS.map((c) => (
                              <option key={c} value={c}>
                                ≤ {CLASS_LABEL[c]}
                              </option>
                            ))}
                          </select>
                        ) : lvl ? (
                          <ClassBadge value={lvl} />
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                    );
                  })}
                  <td className="small">{r.members.length ? r.members.join(", ") : <span className="muted">никого</span>}</td>
                  {editable && (
                    <td>
                      <Btn kind="ghost" small onClick={() => delRole(r)}>
                        Удалить
                      </Btn>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {editable && (
          <div className="row gap-s wrap add-row">
            <input placeholder="новая роль доступа, напр. finance" value={role.name} onChange={(e) => setRole({ ...role, name: e.target.value })} />
            <input placeholder="описание" value={role.description} onChange={(e) => setRole({ ...role, description: e.target.value })} />
            <Btn onClick={addRole} disabled={!role.name.trim()}>
              Добавить роль
            </Btn>
          </div>
        )}
      </Card>

      <Card title="Роли консоли (системные)" actions={<span className="muted small">не дают доступа к содержимому</span>}>
        <table className="table compact">
          <thead>
            <tr>
              <th>Роль</th>
              <th>Что может</th>
              <th>Участники</th>
            </tr>
          </thead>
          <tbody>
            {d.system_roles.map((r: any) => (
              <tr key={r.id}>
                <td>
                  <b>{PERSONAS.find((p) => p.role === r.name)?.label || r.name}</b>
                  <div className="muted small mono">{r.name}</div>
                </td>
                <td className="small">
                  {r.admin_actions.length ? r.admin_actions.map((a: string) => <Badge key={a}>{ACTION_LABEL[a] || a}</Badge>) : "вопросы через агента"}
                </td>
                <td className="small">{r.members.join(", ") || <span className="muted">—</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

// ---------------- Пользователи ----------------

function UserEditor({ user, accessRoles, onClose, onSaved }: any) {
  const api = useApi();
  const isNew = !user.id;
  const [form, setForm] = useState({
    name: user.name || "",
    display_name: user.display_name || "",
    persona: user.persona || "user",
    access: (user.access_roles || []) as string[],
    password: "",
    active: user.active ?? true,
  });
  const [error, setError] = useState<any>(null);
  const personaRole = PERSONAS.find((p) => p.id === form.persona)!.role;

  const save = async () => {
    const roles = [personaRole, ...form.access];
    try {
      if (isNew)
        await api("/api/v1/admin/principals", {
          body: { name: form.name.trim(), kind: "user", display_name: form.display_name || null, roles, password: form.password },
        });
      else
        await api(`/api/v1/admin/principals/${user.id}`, {
          method: "PATCH",
          body: { display_name: form.display_name, roles, active: form.active, ...(form.password ? { password: form.password } : {}) },
        });
      onSaved();
      onClose();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <Modal title={isNew ? "Новый пользователь" : `Пользователь ${user.name}`} onClose={onClose}>
      <div className="stack">
        {isNew && (
          <Field label="Логин">
            <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="ivan.ivanov" autoFocus />
          </Field>
        )}
        <Field label="Имя">
          <input value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} />
        </Field>
        <Field label="Роль в консоли">
          <div className="persona-pick">
            {PERSONAS.map((p) => (
              <label key={p.id} className={form.persona === p.id ? "on" : ""}>
                <input type="radio" name="persona" checked={form.persona === p.id} onChange={() => setForm({ ...form, persona: p.id })} />
                <span>
                  <b>
                    {PERSONA_ICON[p.id]} {p.label}
                  </b>
                  <span className="muted small">{p.hint}</span>
                </span>
              </label>
            ))}
          </div>
        </Field>
        <Field
          label="Роли доступа к знаниям"
          hint={form.persona === "admin" ? "администратор видит содержимое только через отдельную роль доступа" : "без ролей доступа знания не видны"}
        >
          <div className="row gap-s wrap">
            {accessRoles.map((r: any) => (
              <label key={r.name} className="check">
                <input
                  type="checkbox"
                  checked={form.access.includes(r.name)}
                  onChange={(e) =>
                    setForm({ ...form, access: e.target.checked ? [...form.access, r.name] : form.access.filter((x) => x !== r.name) })
                  }
                />
                {r.name}
              </label>
            ))}
          </div>
        </Field>
        <Field label={isNew ? "Пароль" : "Новый пароль"} hint={isNew ? "не короче 6 символов" : "оставьте пустым, чтобы не менять; смена завершает сессии пользователя"}>
          <input type="password" autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
        </Field>
        {!isNew && (
          <label className="check">
            <input type="checkbox" checked={form.active} onChange={(e) => setForm({ ...form, active: e.target.checked })} />
            Активен (снимите, чтобы заблокировать вход)
          </label>
        )}
        <ErrorBox error={error} />
        <div className="row end gap-s">
          <Btn kind="ghost" onClick={onClose}>
            Отмена
          </Btn>
          <Btn kind="primary" onClick={save} disabled={isNew && (!form.name.trim() || form.password.length < 6)}>
            Сохранить
          </Btn>
        </div>
      </div>
    </Modal>
  );
}

function Users() {
  const { key, can, session } = useSettings();
  const api = useApi();
  const ps = useLoad<any[]>(() => api("/api/v1/admin/principals"), [key]);
  const access = useLoad<any>(() => api("/api/v1/admin/policy/access"), [key]);
  const [edit, setEdit] = useState<any>(null);
  const [error, setError] = useState<any>(null);
  const editable = can("manage_users");

  if (ps.error) return <ErrorBox error={ps.error} />;
  if (!ps.data || !access.data) return <Loading />;
  const users = ps.data.filter((p) => p.kind === "user");

  const remove = async (u: any) => {
    if (!confirm(`Удалить пользователя ${u.name}? Его ключи будут удалены, сессии завершатся.`)) return;
    try {
      await api(`/api/v1/admin/principals/${u.id}`, { method: "DELETE" });
      ps.reload();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <Card
      title="Пользователи"
      actions={
        editable ? (
          <Btn kind="primary" small onClick={() => setEdit({})}>
            + Добавить пользователя
          </Btn>
        ) : (
          <span className="muted small">только просмотр — пользователями управляет администратор платформы</span>
        )
      }
    >
      <ErrorBox error={error} />
      <div className="matrix-wrap">
        <table className="table">
          <thead>
            <tr>
              <th>Пользователь</th>
              <th>Роль в консоли</th>
              <th>Доступ к знаниям</th>
              <th>Статус</th>
              {editable && <th />}
            </tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td>
                  <b>{u.display_name || u.name}</b>
                  <div className="muted small mono">{u.name}</div>
                </td>
                <td>
                  {PERSONA_ICON[u.persona]} {u.persona_label}
                </td>
                <td>{u.access_roles.length ? u.access_roles.map((r: string) => <Badge key={r}>{r}</Badge>) : <span className="muted small">нет — deny-by-default</span>}</td>
                <td>
                  {u.active ? <Badge kind="good">активен</Badge> : <Badge kind="critical">заблокирован</Badge>}
                  {!u.has_password && <Badge kind="warning">нет пароля</Badge>}
                </td>
                {editable && (
                  <td className="nowrap">
                    <Btn small onClick={() => setEdit(u)}>
                      Изменить
                    </Btn>{" "}
                    {u.name !== session.name && (
                      <Btn kind="ghost" small onClick={() => remove(u)}>
                        Удалить
                      </Btn>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {edit && <UserEditor user={edit} accessRoles={access.data.roles} onClose={() => setEdit(null)} onSaved={ps.reload} />}
    </Card>
  );
}

// ---------------- Агенты ----------------

function Agents() {
  const { key, can } = useSettings();
  const api = useApi();
  const ps = useLoad<any[]>(() => api("/api/v1/admin/principals"), [key]);
  const [error, setError] = useState<any>(null);
  const [newKey, setNewKey] = useState<string | null>(null);
  const [form, setForm] = useState({ name: "", display_name: "" });
  const editable = can("manage_users");

  if (ps.error) return <ErrorBox error={ps.error} />;
  if (!ps.data) return <Loading />;
  const agents = ps.data.filter((p) => p.kind === "agent");

  const run = async (fn: () => Promise<any>) => {
    setError(null);
    try {
      await fn();
      ps.reload();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <Card title="Агенты" actions={<span className="muted small">агент — не роль: права к знаниям он берёт у пользователя</span>}>
      <p className="muted small">
        Агент подключается по API-ключу (REST или MCP) и передаёт пользователя в заголовке <span className="mono">X-On-Behalf-Of</span>. Права
        ответа = права этого пользователя; без пользователя агент не видит ничего.
      </p>
      <ErrorBox error={error} />
      {newKey && (
        <div className="alert alert-ok">
          <strong>Новый API-ключ (показывается один раз)</strong>
          <code className="mono">{newKey}</code>
          <Btn small onClick={() => setNewKey(null)}>
            Скрыть
          </Btn>
        </div>
      )}
      <div className="matrix-wrap">
        <table className="table">
          <thead>
            <tr>
              <th>Агент</th>
              <th>Ключи</th>
              <th>Статус</th>
              {editable && <th />}
            </tr>
          </thead>
          <tbody>
            {agents.map((a) => (
              <tr key={a.id}>
                <td>
                  <b>{a.display_name || a.name}</b>
                  <div className="muted small mono">{a.name}</div>
                </td>
                <td className="small">
                  {a.keys.length === 0 && <span className="muted">нет</span>}
                  {a.keys.map((k: any) => (
                    <div key={k.id} className="row gap-xs">
                      <span className="mono">{k.prefix}…</span>
                      {k.revoked ? <Badge kind="critical">отозван</Badge> : <span className="muted">исп. {fmtDate(k.last_used_at)}</span>}
                      {editable && !k.revoked && (
                        <Btn kind="ghost" small onClick={() => run(() => api(`/api/v1/admin/keys/${k.id}`, { method: "DELETE" }))}>
                          отозвать
                        </Btn>
                      )}
                    </div>
                  ))}
                </td>
                <td>{a.active ? <Badge kind="good">активен</Badge> : <Badge kind="critical">отключён</Badge>}</td>
                {editable && (
                  <td className="nowrap">
                    <Btn small onClick={() => run(async () => setNewKey((await api(`/api/v1/admin/principals/${a.id}/keys`, { method: "POST" })).api_key))}>
                      Выпустить ключ
                    </Btn>{" "}
                    <Btn kind="ghost" small onClick={() => run(() => api(`/api/v1/admin/principals/${a.id}`, { method: "PATCH", body: { active: !a.active } }))}>
                      {a.active ? "Отключить" : "Включить"}
                    </Btn>{" "}
                    <Btn
                      kind="ghost"
                      small
                      onClick={() => confirm(`Удалить агента ${a.name}?`) && run(() => api(`/api/v1/admin/principals/${a.id}`, { method: "DELETE" }))}
                    >
                      Удалить
                    </Btn>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {editable && (
        <div className="row gap-s wrap add-row">
          <input placeholder="имя агента, напр. support-bot" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          <input placeholder="описание" value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} />
          <Btn
            disabled={!form.name.trim()}
            onClick={() =>
              run(async () => {
                const r = await api("/api/v1/admin/principals", {
                  body: { name: form.name.trim(), kind: "agent", display_name: form.display_name || null, issue_key: true },
                });
                setNewKey(r.api_key);
                setForm({ name: "", display_name: "" });
              })
            }
          >
            Добавить агента и выпустить ключ
          </Btn>
        </div>
      )}
    </Card>
  );
}

// ---------------- Проверка доступа ----------------

function AccessCheck() {
  const { key } = useSettings();
  const api = useApi();
  const ps = useLoad<any[]>(() => api("/api/v1/admin/principals"), [key]);
  const [user, setUser] = useState("");
  const [res, setRes] = useState<any>(null);
  const [error, setError] = useState<any>(null);

  const check = async (name: string) => {
    setUser(name);
    setRes(null);
    setError(null);
    if (!name) return;
    try {
      setRes(await api("/api/v1/admin/policy/check", { body: { principal: name, action: "read" } }));
    } catch (e) {
      setError(e);
    }
  };

  const bySource: Record<string, { source: string; level: string; actions: string[] }> = {};
  for (const e of res?.effective || []) {
    const s = (bySource[e.source_id] ||= { source: e.source, level: e.max_classification, actions: [] });
    s.actions.push(e.action);
  }

  return (
    <Card title="Что увидит пользователь через агента">
      <div className="row gap-s">
        <select value={user} onChange={(e) => check(e.target.value)} aria-label="Пользователь">
          <option value="">— выберите пользователя —</option>
          {(ps.data || [])
            .filter((p) => p.kind === "user")
            .map((p) => (
              <option key={p.name} value={p.name}>
                {p.display_name || p.name} ({p.name})
              </option>
            ))}
        </select>
      </div>
      <ErrorBox error={error || ps.error} />
      {res && (
        <div className="stack gap-s" style={{ marginTop: 12 }}>
          {Object.keys(bySource).length === 0 ? (
            <div className="alert alert-deny">
              <strong>Нет доступа ни к одному источнику</strong>
              <span>Любой агент от имени этого пользователя получит отказ (deny-by-default).</span>
            </div>
          ) : (
            <table className="table compact">
              <thead>
                <tr>
                  <th>Источник</th>
                  <th>Документы до уровня</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(bySource).map(([sid, s]) => (
                  <tr key={sid}>
                    <td>{s.source}</td>
                    <td>
                      <ClassBadge value={s.level} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <div className="muted small">
            Роли: {res.roles.join(", ") || "—"}. Права консоли: {res.admin_actions.map((a: string) => ACTION_LABEL[a] || a).join(", ") || "нет"}.
          </div>
        </div>
      )}
    </Card>
  );
}

// ---------------- Страница ----------------

export default function PolicyPage() {
  const { can } = useSettings();
  const tabs = [
    { id: "access", label: "Доступ к знаниям", el: <AccessMatrix /> },
    { id: "users", label: "Пользователи", el: <Users /> },
    { id: "agents", label: "Агенты", el: <Agents /> },
    { id: "check", label: "Проверка доступа", el: <AccessCheck /> },
  ];
  const [tab, setTab] = useState(can("manage_users") ? "users" : "access");
  const current = tabs.find((t) => t.id === tab)!;
  return (
    <div className="stack">
      <div className="tabs" role="tablist">
        {tabs.map((t) => (
          <button key={t.id} role="tab" className={t.id === tab ? "on" : ""} onClick={() => setTab(t.id)}>
            {t.label}
          </button>
        ))}
      </div>
      {current.el}
    </div>
  );
}
