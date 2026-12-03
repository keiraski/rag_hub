import { useState } from "react";
import { call, CLASSIFICATIONS, CLASS_LABEL, useLoad } from "../api";
import { useSettings } from "../App";
import { Badge, Btn, Card, ClassBadge, ErrorBox, Field, Loading, Modal } from "../ui";

const ACTION_LABEL: Record<string, string> = { search: "поиск", read: "чтение", answer: "ответ" };
const ADMIN_ACTIONS = ["manage_sources", "manage_policies", "manage_masking", "view_audit", "view_catalog"];

function CellEditor({ role, source, roles, onClose, onSaved }: any) {
  const { key } = useSettings();
  const r = roles.find((x: any) => x.id === role.role_id);
  const specific = r.grants.filter((g: any) => g.source_id === source.id);
  const wildcard = r.grants.filter((g: any) => g.source_id === null);
  const [actions, setActions] = useState<string[]>(specific.flatMap((g: any) => g.actions));
  const [cls, setCls] = useState<string>(specific[0]?.max_classification || "internal");
  const [error, setError] = useState<any>(null);

  const save = async () => {
    try {
      for (const g of specific) await call(`/api/v1/admin/grants/${g.id}`, { key, method: "DELETE" });
      if (actions.length)
        await call(`/api/v1/admin/roles/${r.id}/grants`, { key, body: { source_id: source.id, actions, max_classification: cls } });
      onSaved();
      onClose();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <Modal title={`${role.role} × ${source.name}`} onClose={onClose}>
      <div className="stack">
        {wildcard.length > 0 && (
          <div className="alert alert-info">
            Роль уже имеет грант на <b>все источники</b>: {wildcard.map((g: any) => `${g.actions.join(", ")} ≤ ${CLASS_LABEL[g.max_classification]}`).join("; ")}.
            Права складываются: выдаётся максимум.
          </div>
        )}
        <Field label="Действия над содержимым">
          <div className="row gap-s">
            {["search", "read", "answer"].map((a) => (
              <label key={a} className="check">
                <input
                  type="checkbox"
                  checked={actions.includes(a)}
                  onChange={(e) => setActions(e.target.checked ? [...actions, a] : actions.filter((x) => x !== a))}
                />
                {ACTION_LABEL[a]}
              </label>
            ))}
          </div>
        </Field>
        <Field label="Максимальная классификация документов">
          <select value={cls} onChange={(e) => setCls(e.target.value)}>
            {CLASSIFICATIONS.map((c) => (
              <option key={c} value={c}>
                {CLASS_LABEL[c]}
              </option>
            ))}
          </select>
        </Field>
        <p className="muted small">Снимите все галочки, чтобы отозвать грант (deny-by-default).</p>
        <ErrorBox error={error} />
        <div className="row end gap-s">
          <Btn kind="ghost" onClick={onClose}>
            Отмена
          </Btn>
          <Btn kind="primary" onClick={save}>
            Сохранить
          </Btn>
        </div>
      </div>
    </Modal>
  );
}

function AccessCheck({ principals, sources }: { principals: any[]; sources: any[] }) {
  const { key } = useSettings();
  const [form, setForm] = useState({ principal: "assistant-bot", on_behalf_of: "ivan.petrov", source_id: "", action: "read", classification: "confidential" });
  const [res, setRes] = useState<any>(null);
  const [error, setError] = useState<any>(null);
  const run = async () => {
    setError(null);
    try {
      setRes(
        await call("/api/v1/admin/policy/check", {
          key,
          body: { ...form, on_behalf_of: form.on_behalf_of || null, source_id: form.source_id || null, classification: form.classification || null },
        }),
      );
    } catch (e) {
      setError(e);
    }
  };
  const set = (p: any) => setForm({ ...form, ...p });
  return (
    <Card title="Проверка доступа">
      <div className="grid-check">
        <Field label="Принципал">
          <select value={form.principal} onChange={(e) => set({ principal: e.target.value })}>
            {principals.map((p) => (
              <option key={p.id} value={p.name}>
                {p.name} ({p.kind === "agent" ? "агент" : "пользователь"})
              </option>
            ))}
          </select>
        </Field>
        <Field label="От имени пользователя">
          <select value={form.on_behalf_of} onChange={(e) => set({ on_behalf_of: e.target.value })}>
            <option value="">—</option>
            {principals
              .filter((p) => p.kind === "user")
              .map((p) => (
                <option key={p.id} value={p.name}>
                  {p.name}
                </option>
              ))}
          </select>
        </Field>
        <Field label="Источник">
          <select value={form.source_id} onChange={(e) => set({ source_id: e.target.value })}>
            <option value="">— только эффективные права —</option>
            {sources.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Действие">
          <select value={form.action} onChange={(e) => set({ action: e.target.value })}>
            {["search", "read", "answer", ...ADMIN_ACTIONS].map((a) => (
              <option key={a} value={a}>
                {ACTION_LABEL[a] || a}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Классификация документа">
          <select value={form.classification} onChange={(e) => set({ classification: e.target.value })}>
            {CLASSIFICATIONS.map((c) => (
              <option key={c} value={c}>
                {CLASS_LABEL[c]}
              </option>
            ))}
          </select>
        </Field>
        <div className="field">
          <span className="field-label">&nbsp;</span>
          <Btn kind="primary" onClick={run}>
            Проверить
          </Btn>
        </div>
      </div>
      <ErrorBox error={error} />
      {res && (
        <div className="stack gap-s">
          {res.decision && (
            <div className={`alert ${res.decision.allowed ? "alert-ok" : "alert-deny"}`}>
              <strong>{res.decision.allowed ? "✓ Разрешено" : "✕ Запрещено"}</strong>
              <span>{res.decision.reason}</span>
              <span className="mono small">правило: {res.decision.rule}</span>
            </div>
          )}
          <div className="row gap-xs wrap">
            <span className="muted small">Роли:</span>
            {res.roles.map((r: string) => (
              <Badge key={r}>{r}</Badge>
            ))}
            {res.admin_actions.length > 0 && <span className="muted small">админ-права: {res.admin_actions.join(", ")}</span>}
          </div>
          <table className="table compact">
            <thead>
              <tr>
                <th>Источник</th>
                <th>Действие</th>
                <th>Не выше</th>
              </tr>
            </thead>
            <tbody>
              {res.effective.length === 0 && (
                <tr>
                  <td colSpan={3} className="muted">
                    Нет прав на содержимое (deny-by-default)
                  </td>
                </tr>
              )}
              {res.effective.map((e: any, i: number) => (
                <tr key={i}>
                  <td>{e.source}</td>
                  <td>{ACTION_LABEL[e.action]}</td>
                  <td>
                    <ClassBadge value={e.max_classification} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function Principals({ principals, roles, reload }: { principals: any[]; roles: any[]; reload: () => void }) {
  const { key } = useSettings();
  const [edit, setEdit] = useState<any>(null);
  const [newKey, setNewKey] = useState<string | null>(null);
  const [error, setError] = useState<any>(null);
  const [create, setCreate] = useState({ name: "", kind: "user", roles: [] as string[] });

  const saveRoles = async () => {
    try {
      await call(`/api/v1/admin/principals/${edit.id}`, { key, method: "PATCH", body: { roles: edit.roles } });
      setEdit(null);
      reload();
    } catch (e) {
      setError(e);
    }
  };
  const issue = async (id: string) => {
    try {
      setNewKey((await call(`/api/v1/admin/principals/${id}/keys`, { key, method: "POST" })).api_key);
      reload();
    } catch (e) {
      setError(e);
    }
  };
  const add = async () => {
    try {
      const r = await call("/api/v1/admin/principals", { key, body: { ...create, issue_key: create.kind === "agent" } });
      if (r.api_key) setNewKey(r.api_key);
      setCreate({ name: "", kind: "user", roles: [] });
      reload();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <Card title="Агенты и пользователи">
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
      <table className="table compact">
        <thead>
          <tr>
            <th>Имя</th>
            <th>Тип</th>
            <th>Роли</th>
            <th>Ключи</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {principals.map((p) => (
            <tr key={p.id}>
              <td>
                <b>{p.name}</b>
                <div className="muted small">{p.display_name}</div>
              </td>
              <td>{p.kind === "agent" ? <Badge kind="info">агент</Badge> : <Badge>пользователь</Badge>}</td>
              <td>
                <div className="row gap-xs wrap">
                  {p.roles.length === 0 && <span className="muted small">нет ролей</span>}
                  {p.roles.map((r: string) => (
                    <Badge key={r}>{r}</Badge>
                  ))}
                </div>
              </td>
              <td className="small mono">
                {p.keys.filter((k: any) => !k.revoked).map((k: any) => k.prefix + "…").join(", ") || "—"}
              </td>
              <td className="row gap-xs end">
                <Btn small onClick={() => setEdit({ ...p })}>
                  Роли
                </Btn>
                <Btn small kind="ghost" onClick={() => issue(p.id)}>
                  + ключ
                </Btn>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
      <div className="row gap-s wrap add-row">
        <input placeholder="имя (например, support-bot)" value={create.name} onChange={(e) => setCreate({ ...create, name: e.target.value })} />
        <select value={create.kind} onChange={(e) => setCreate({ ...create, kind: e.target.value })}>
          <option value="user">пользователь</option>
          <option value="agent">агент</option>
        </select>
        <select multiple value={create.roles} onChange={(e) => setCreate({ ...create, roles: Array.from(e.target.selectedOptions).map((o) => o.value) })} className="multi">
          {roles.map((r) => (
            <option key={r.id} value={r.name}>
              {r.name}
            </option>
          ))}
        </select>
        <Btn onClick={add} disabled={!create.name}>
          Добавить
        </Btn>
      </div>
      {edit && (
        <Modal title={`Роли: ${edit.name}`} onClose={() => setEdit(null)}>
          <div className="stack">
            {roles.map((r) => (
              <label key={r.id} className="check">
                <input
                  type="checkbox"
                  checked={edit.roles.includes(r.name)}
                  onChange={(e) => setEdit({ ...edit, roles: e.target.checked ? [...edit.roles, r.name] : edit.roles.filter((x: string) => x !== r.name) })}
                />
                <b>{r.name}</b> <span className="muted small">{r.description}</span>
              </label>
            ))}
            <div className="row end">
              <Btn kind="primary" onClick={saveRoles}>
                Сохранить
              </Btn>
            </div>
          </div>
        </Modal>
      )}
    </Card>
  );
}

export default function PolicyPage() {
  const { key } = useSettings();
  const matrix = useLoad<any>(() => call("/api/v1/admin/policy/matrix", { key }), [key]);
  const roles = useLoad<any[]>(() => call("/api/v1/admin/roles", { key }), [key]);
  const principals = useLoad<any[]>(() => call("/api/v1/admin/principals", { key }), [key]);
  const [cell, setCell] = useState<any>(null);
  const [newRole, setNewRole] = useState({ name: "", description: "", admin_actions: [] as string[] });
  const [error, setError] = useState<any>(null);

  const reload = () => {
    matrix.reload();
    roles.reload();
    principals.reload();
  };
  const addRole = async () => {
    try {
      await call("/api/v1/admin/roles", { key, body: newRole });
      setNewRole({ name: "", description: "", admin_actions: [] });
      reload();
    } catch (e) {
      setError(e);
    }
  };

  if (matrix.error) return <ErrorBox error={matrix.error} />;
  if (!matrix.data) return <Loading />;
  const m = matrix.data;

  return (
    <div className="stack">
      <Card title="Матрица «роль × источник × действие»" actions={<span className="muted small">по умолчанию — запрет; клик по ячейке меняет грант</span>}>
        <div className="matrix-wrap">
          <table className="matrix">
            <thead>
              <tr>
                <th>Роль</th>
                {m.sources.map((s: any) => (
                  <th key={s.id}>
                    {s.name}
                    <div className="muted small">{s.type}</div>
                  </th>
                ))}
                <th>Админ-права</th>
              </tr>
            </thead>
            <tbody>
              {m.roles.map((r: any) => (
                <tr key={r.role}>
                  <th>{r.role}</th>
                  {m.sources.map((s: any) => {
                    const c = r.cells[s.id] || {};
                    const acts = Object.keys(c);
                    return (
                      <td key={s.id} className={`mcell ${acts.length ? "is-on" : ""}`} onClick={() => setCell({ role: r, source: s })} title="Изменить грант">
                        {acts.length === 0 ? (
                          <span className="deny">—</span>
                        ) : (
                          <>
                            <div className="acts">
                              {["search", "read", "answer"].map((a) => (
                                <span key={a} className={`act ${c[a] ? "on" : ""}`} title={ACTION_LABEL[a]}>
                                  {ACTION_LABEL[a][0].toUpperCase()}
                                </span>
                              ))}
                            </div>
                            <ClassBadge value={Object.values(c).sort((a: any, b: any) => CLASSIFICATIONS.indexOf(b) - CLASSIFICATIONS.indexOf(a))[0] as string} />
                          </>
                        )}
                      </td>
                    );
                  })}
                  <td className="small">{r.admin_actions.join(", ") || <span className="muted">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="legend small muted">
          <span className="act on">П</span> поиск <span className="act on">Ч</span> чтение <span className="act on">О</span> ответ · бейдж — максимальная
          классификация документов
        </div>
        <div className="row gap-s wrap add-row">
          <input placeholder="новая роль" value={newRole.name} onChange={(e) => setNewRole({ ...newRole, name: e.target.value })} />
          <input placeholder="описание" value={newRole.description} onChange={(e) => setNewRole({ ...newRole, description: e.target.value })} />
          <select
            multiple
            className="multi"
            value={newRole.admin_actions}
            onChange={(e) => setNewRole({ ...newRole, admin_actions: Array.from(e.target.selectedOptions).map((o) => o.value) })}
          >
            {ADMIN_ACTIONS.map((a) => (
              <option key={a}>{a}</option>
            ))}
          </select>
          <Btn onClick={addRole} disabled={!newRole.name}>
            Создать роль
          </Btn>
        </div>
        <ErrorBox error={error} />
      </Card>
      <div className="grid2">
        {principals.data && <AccessCheck principals={principals.data} sources={m.sources} />}
        {principals.data && roles.data && <Principals principals={principals.data} roles={roles.data} reload={reload} />}
      </div>
      {cell && roles.data && <CellEditor role={cell.role} source={cell.source} roles={roles.data} onClose={() => setCell(null)} onSaved={reload} />}
    </div>
  );
}
