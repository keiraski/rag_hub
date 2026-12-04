import { useState } from "react";
import { PERSONA_ICON, call, fmtDate, useLoad } from "../api";
import { Icon } from "../icons";
import { useSettings } from "../App";
import { Badge, Btn, Card, Empty, ErrorBox, Field, Loading, Modal } from "../ui";

// Роль в консоли = системная роль (что человек делает). Содержимое знаний — только через правила ACL.
const PERSONAS = [
  { id: "user", role: "user", label: "Пользователь", hint: "работает через агента в рамках своих прав" },
  { id: "secops", role: "security_officer", label: "ИБ-специалист", hint: "DLP, аудит, Светофор, заявки на флаги" },
  { id: "admin", role: "platform_admin", label: "Администратор платформы", hint: "источники, пользователи, агенты, ACL" },
  { id: "owner", role: "knowledge_owner", label: "Владелец знаний", hint: "свои документы: права, флаги, regex" },
];

const ACTION_LABEL: Record<string, string> = {
  manage_sources: "источники",
  manage_users: "пользователи и агенты",
  manage_acl: "ACL",
  manage_flags: "флаги",
  manage_masking: "DLP-правила",
  manage_platform: "модель (LLM)",
  upload_documents: "загрузка файлов",
  view_catalog: "каталог",
  view_metrics: "KPI",
  view_audit: "аудит",
  view_security: "Светофор ИБ",
  view_denied_demand: "Denied Demand",
};

function useApi() {
  const { key } = useSettings();
  return (path: string, opts: any = {}) => call(path, { key, ...opts });
}

// ---------------- Доступ к знаниям: матрица allow/deny ----------------

function AccessMatrix() {
  const { key, can } = useSettings();
  const api = useApi();
  const m = useLoad<any>(() => api("/api/v1/admin/acl/matrix"), [key]);
  const [error, setError] = useState<any>(null);
  const [saving, setSaving] = useState<string | null>(null);
  const [role, setRole] = useState({ name: "", description: "" });
  const editable = can("manage_acl");

  if (m.error) return <ErrorBox error={m.error} />;
  if (!m.data) return <Loading />;
  const d = m.data;

  const setCell = async (sub: any, sourceId: string, effect: string) => {
    setSaving(sub.id + sourceId);
    setError(null);
    try {
      await api("/api/v1/admin/acl/cell", { method: "PUT", body: { subject_type: sub.type, subject: sub.name, source_id: sourceId, effect: effect || null } });
      await m.reload();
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
    if (!confirm(`Удалить роль «${r.name}»? Её правила ACL будут удалены.`)) return;
    try {
      await api(`/api/v1/admin/roles/${r.id}`, { method: "DELETE" });
      m.reload();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <div className="stack">
      <Card title="Кто какие знания видит" actions={<span className="muted small">deny-by-default · явный запрет сильнее разрешения</span>}>
        <p className="muted small">
          Ячейка — правило на источник для поиска и чтения: разрешить, запретить или ничего (нет доступа). Запреты на отдельные документы
          задаются в карточке документа (владелец или администратор). Владелец документа видит свои документы. Агент своих прав не имеет —
          действует с правами пользователя. Роли <span className="mono">platform_admin</span> и <span className="mono">security_officer</span>{" "}
          изолированы от содержимого и в матрице не участвуют.
        </p>
        <ErrorBox error={error} />
        <div className="matrix-wrap">
          <table className="table access">
            <thead>
              <tr>
                <th>Роль / пользователь</th>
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
              {d.subjects.map((sub: any) => (
                <tr key={sub.type + sub.id}>
                  <th title={sub.description || undefined}>
                    {sub.type === "user" ? "👤 " : ""}
                    {sub.name} {sub.is_system && <Badge>системная</Badge>}
                    {sub.description && <div className="muted small role-desc">{sub.description}</div>}
                    {sub.document_rules > 0 && <div className="muted small">+ правил на документы: {sub.document_rules}</div>}
                  </th>
                  {d.sources.map((s: any) => {
                    const eff = sub.cells[s.id]?.effect || "";
                    return (
                      <td key={s.id}>
                        {editable ? (
                          <select
                            className={`cell-select ${eff}`}
                            value={eff}
                            disabled={saving === sub.id + s.id}
                            onChange={(e) => setCell(sub, s.id, e.target.value)}
                            aria-label={`${sub.name} × ${s.name}`}
                          >
                            <option value="">— нет правила</option>
                            <option value="allow">✓ разрешить</option>
                            <option value="deny">⛔ запретить</option>
                          </select>
                        ) : eff ? (
                          <Badge kind={eff === "allow" ? "good" : "critical"}>{eff === "allow" ? "✓ разрешено" : "⛔ запрещено"}</Badge>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                    );
                  })}
                  <td className="small">
                    {sub.type === "role" ? sub.members.join(", ") || <span className="muted">никого</span> : <span className="muted">личное правило</span>}
                  </td>
                  {editable && (
                    <td>
                      {sub.type === "role" && !sub.is_system && (
                        <Btn kind="ghost" small onClick={() => delRole(sub)}>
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
      <SystemRoles />
    </div>
  );
}

function SystemRoles() {
  const { key } = useSettings();
  const api = useApi();
  const roles = useLoad<any[]>(() => api("/api/v1/admin/roles"), [key]);
  if (!roles.data) return null;
  return (
    <Card title="Роли консоли (системные)" actions={<span className="muted small">разделение обязанностей по спецификации</span>}>
      <table className="table compact">
        <thead>
          <tr>
            <th>Роль</th>
            <th>Что может</th>
            <th>Содержимое знаний</th>
            <th className="num">Участников</th>
          </tr>
        </thead>
        <tbody>
          {roles.data
            .filter((r) => r.is_system)
            .map((r) => (
              <tr key={r.id}>
                <td>
                  <b>{PERSONAS.find((p) => p.role === r.name)?.label || r.name}</b>
                  <div className="muted small mono">{r.name}</div>
                </td>
                <td className="small">
                  <span className="chips-inline">
                    {r.admin_actions.length ? r.admin_actions.map((a: string) => <Badge key={a}>{ACTION_LABEL[a] || a}</Badge>) : "вопросы через агента"}
                  </span>
                </td>
                <td className="small">{r.content_isolated ? <Badge kind="critical">изолирована</Badge> : "по ACL"}</td>
                <td className="num">{r.members}</td>
              </tr>
            ))}
        </tbody>
      </table>
    </Card>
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
                    <Icon name={PERSONA_ICON[p.id] || "user"} size={14} /> {p.label}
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
  const roles = useLoad<any[]>(() => api("/api/v1/admin/roles"), [key]);
  const [edit, setEdit] = useState<any>(null);
  const [error, setError] = useState<any>(null);
  const editable = can("manage_users");

  if (ps.error) return <ErrorBox error={ps.error} />;
  if (!ps.data || !roles.data) return <Loading />;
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
                  <Icon name={PERSONA_ICON[u.persona] || "user"} size={14} /> {u.persona_label}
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
      {edit && <UserEditor user={edit} accessRoles={roles.data.filter((r) => !r.is_system)} onClose={() => setEdit(null)} onSaved={ps.reload} />}
    </Card>
  );
}

// ---------------- Агенты ----------------

const mcpUrl = () => `${window.location.origin}/mcp`;

function McpHint({ apiKey }: { apiKey: string }) {
  const cmd = `claude mcp add --transport http rag-hub ${mcpUrl()} --header "X-API-Key: ${apiKey}"`;
  const json = JSON.stringify({ mcpServers: { "rag-hub": { type: "http", url: mcpUrl(), headers: { "X-API-Key": apiKey } } } }, null, 2);
  return (
    <div className="stack gap-xs small">
      <span className="muted">Подключение агента по MCP (Claude Code):</span>
      <code className="mono" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{cmd}</code>
      <span className="muted">или конфиг MCP-клиента (.mcp.json):</span>
      <pre className="mono" style={{ margin: 0 }}>{json}</pre>
      <span className="muted">
        Права агента = роли токена. Если клиент передаёт <span className="mono">X-User-ID</span>, доступ = права пользователя ∩ роли токена.
      </span>
    </div>
  );
}

function KeyRoles({ k, roles, editable, onSave }: { k: any; roles: any[]; editable: boolean; onSave: (r: string[]) => void }) {
  const [edit, setEdit] = useState(false);
  const [sel, setSel] = useState<string[]>(k.roles);
  if (!edit)
    return (
      <span className="row gap-xs wrap">
        {k.roles.length ? k.roles.map((r: string) => <Badge key={r} kind="info">{r}</Badge>) : <span className="muted">без ролей (только от имени пользователя)</span>}
        {editable && !k.revoked && (
          <Btn kind="ghost" small onClick={() => (setSel(k.roles), setEdit(true))}>
            роли
          </Btn>
        )}
      </span>
    );
  return (
    <span className="row gap-xs wrap">
      {roles.map((r) => (
        <label key={r.name} className="check small" title={r.description || ""}>
          <input type="checkbox" checked={sel.includes(r.name)} onChange={(e) => setSel(e.target.checked ? [...sel, r.name] : sel.filter((x) => x !== r.name))} /> {r.name}
        </label>
      ))}
      <Btn small onClick={() => (onSave(sel), setEdit(false))}>
        Сохранить
      </Btn>
      <Btn kind="ghost" small onClick={() => setEdit(false)}>
        Отмена
      </Btn>
    </span>
  );
}

function Agents() {
  const { key, can } = useSettings();
  const api = useApi();
  const ps = useLoad<any[]>(() => api("/api/v1/admin/principals"), [key]);
  const rolesQ = useLoad<any[]>(() => api("/api/v1/admin/roles"), [key]);
  const [error, setError] = useState<any>(null);
  const [newKey, setNewKey] = useState<{ key: string; agent: string; roles: string[] } | null>(null);
  const [form, setForm] = useState({ name: "", display_name: "", roles: [] as string[] });
  const editable = can("manage_users");

  if (ps.error) return <ErrorBox error={ps.error} />;
  if (!ps.data) return <Loading />;
  const agents = ps.data.filter((p) => p.kind === "agent");
  const accessRoles = (rolesQ.data || []).filter((r) => !r.is_system);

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
    <Card title="Агенты" actions={<span className="muted small">права агента задаются ролями на его токене</span>}>
      <p className="muted small">
        Агент подключается по REST или MCP (<span className="mono">{mcpUrl()}</span>) со своим токеном в <span className="mono">X-API-Key</span>. Администратор
        назначает токену роли доступа (например, <span className="mono">employee</span>) — агент видит только источники этих ролей; административных
        операций у агента нет. Если агент передаёт пользователя (<span className="mono">X-User-ID</span>), доступ — пересечение прав пользователя и ролей
        токена. Токен без ролей работает только от имени пользователя.
      </p>
      <ErrorBox error={error || rolesQ.error} />
      {newKey && (
        <div className="alert alert-ok stack gap-s">
          <strong>
            Новый токен агента {newKey.agent} (показывается один раз) · роли: {newKey.roles.join(", ") || "—"}
          </strong>
          <code className="mono">{newKey.key}</code>
          <McpHint apiKey={newKey.key} />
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
              <th>Токены и их роли</th>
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
                    <div key={k.id} className="stack gap-xs" style={{ marginBottom: 6 }}>
                      <div className="row gap-xs wrap">
                        <span className="mono">{k.prefix}…</span>
                        {k.label && <span>{k.label}</span>}
                        {k.revoked ? <Badge kind="critical">отозван</Badge> : <span className="muted">исп. {fmtDate(k.last_used_at)}</span>}
                        {editable && !k.revoked && (
                          <Btn kind="ghost" small onClick={() => run(() => api(`/api/v1/admin/keys/${k.id}`, { method: "DELETE" }))}>
                            отозвать
                          </Btn>
                        )}
                      </div>
                      <KeyRoles
                        k={k}
                        roles={accessRoles}
                        editable={editable}
                        onSave={(roles) => run(() => api(`/api/v1/admin/keys/${k.id}`, { method: "PATCH", body: { roles } }))}
                      />
                    </div>
                  ))}
                </td>
                <td>{a.active ? <Badge kind="good">активен</Badge> : <Badge kind="critical">отключён</Badge>}</td>
                {editable && (
                  <td className="nowrap">
                    <Btn
                      small
                      onClick={() =>
                        run(async () => {
                          const r = await api(`/api/v1/admin/principals/${a.id}/keys`, { body: { roles: [] } });
                          setNewKey({ key: r.api_key, agent: a.name, roles: [] });
                        })
                      }
                    >
                      Выпустить токен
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
        <div className="stack gap-s add-row">
          <div className="row gap-s wrap">
            <input placeholder="имя агента, напр. support-bot" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            <input placeholder="описание" value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} />
          </div>
          <div className="row gap-s wrap small">
            <span className="muted">роли токена:</span>
            {accessRoles.map((r) => (
              <label key={r.name} className="check small" title={r.description || ""}>
                <input
                  type="checkbox"
                  checked={form.roles.includes(r.name)}
                  onChange={(e) => setForm({ ...form, roles: e.target.checked ? [...form.roles, r.name] : form.roles.filter((x) => x !== r.name) })}
                />{" "}
                {r.name}
              </label>
            ))}
            {accessRoles.length === 0 && <span className="muted">ролей доступа нет — создайте во вкладке «Доступ к знаниям»</span>}
          </div>
          <div>
            <Btn
              disabled={!form.name.trim()}
              onClick={() =>
                run(async () => {
                  const r = await api("/api/v1/admin/principals", {
                    body: { name: form.name.trim(), kind: "agent", display_name: form.display_name || null, issue_key: true, key_roles: form.roles },
                  });
                  setNewKey({ key: r.api_key, agent: r.name, roles: form.roles });
                  setForm({ name: "", display_name: "", roles: [] });
                })
              }
            >
              Добавить агента и выпустить токен
            </Btn>
          </div>
        </div>
      )}
    </Card>
  );
}

// ---------------- Симулятор доступа ----------------

function AccessCheck() {
  const { key } = useSettings();
  const api = useApi();
  const ps = useLoad<any[]>(() => api("/api/v1/admin/principals"), [key]);
  const [q, setQ] = useState({ user: "", key_id: "", action: "read" });
  const [res, setRes] = useState<any>(null);
  const [error, setError] = useState<any>(null);

  const check = async (next: typeof q) => {
    setQ(next);
    setRes(null);
    setError(null);
    if (!next.user && !next.key_id) return;
    try {
      setRes(await api("/api/v1/admin/acl/check", { body: { user: next.user || null, key_id: next.key_id || null, action: next.action } }));
    } catch (e) {
      setError(e);
    }
  };
  const tokens = (ps.data || [])
    .filter((p) => p.kind === "agent")
    .flatMap((p) => p.keys.filter((k: any) => !k.revoked).map((k: any) => ({ ...k, agent: p.name })));

  return (
    <Card title="Симулятор: что увидит пользователь, токен агента или агент от имени пользователя">
      <div className="row gap-s wrap">
        <select value={q.user} onChange={(e) => check({ ...q, user: e.target.value })} aria-label="Пользователь">
          <option value="">— без пользователя —</option>
          {(ps.data || [])
            .filter((p) => p.kind === "user")
            .map((p) => (
              <option key={p.name} value={p.name}>
                {p.display_name || p.name} ({p.name})
              </option>
            ))}
        </select>
        <select value={q.key_id} onChange={(e) => check({ ...q, key_id: e.target.value })} aria-label="Токен агента">
          <option value="">— без токена агента —</option>
          {tokens.map((k: any) => (
            <option key={k.id} value={k.id}>
              {k.agent} · {k.prefix}… · {k.roles.join(", ") || "без ролей"}
            </option>
          ))}
        </select>
        <select value={q.action} onChange={(e) => check({ ...q, action: e.target.value })} aria-label="Действие">
          <option value="read">чтение</option>
          <option value="search">поиск</option>
        </select>
      </div>
      <ErrorBox error={error || ps.error} />
      {res && (
        <div className="stack gap-s" style={{ marginTop: 12 }}>
          <div className="row gap-s wrap">
            <Badge kind="good">разрешено: {res.allowed}</Badge>
            <Badge kind="critical">запрещено: {res.denied}</Badge>
            {res.admin_isolated && <Badge kind="warning">admin_content_isolation</Badge>}
            <span className="muted small">роли: {res.roles.join(", ") || "—"}</span>
          </div>
          {res.documents.length === 0 ? (
            <Empty>Документов нет</Empty>
          ) : (
            <div className="matrix-wrap">
              <table className="table compact">
                <thead>
                  <tr>
                    <th>Документ</th>
                    <th>Источник</th>
                    <th>Решение</th>
                    <th>Причина / правило</th>
                  </tr>
                </thead>
                <tbody>
                  {res.documents.map((d: any) => (
                    <tr key={d.document_id}>
                      <td className="small">{d.title}</td>
                      <td className="small muted">{d.source}</td>
                      <td>{d.allowed ? <Badge kind="good">allow</Badge> : <Badge kind="critical">deny</Badge>}</td>
                      <td className="small">
                        {d.reason} <span className="muted mono">{d.rule}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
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
