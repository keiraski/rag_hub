import { useMemo, useState } from "react";
import { call, fmtDate, useLoad } from "../api";
import { useSettings } from "../App";
import { Badge, Btn, Card, Empty, ErrorBox, FLAG_LABEL, FlagList, Loading, MaskedText, Modal, SeverityBadge, StatusBadge } from "../ui";

const ETYPE: Record<string, string> = {
  issue: "задача",
  document_ref: "ссылка на документ",
  abbreviation: "аббревиатура",
  term: "термин",
  component: "компонент",
  repo: "репозиторий",
  tag: "метка",
};

/** Подграф вокруг сущности (только в пределах прав пользователя): радиальная раскладка по шагам. */
export function GraphView({ entity }: { entity: string }) {
  const { key } = useSettings();
  const g = useLoad<any>(() => call("/api/v1/graph/explore", { key, body: { entity, hops: 2 } }), [key, entity]);
  const layout = useMemo(() => {
    if (!g.data?.nodes?.length) return null;
    const W = 640, H = 340, cx = W / 2, cy = H / 2;
    const rings: Record<number, any[]> = {};
    g.data.nodes.slice(0, 40).forEach((n: any) => (rings[n.depth] ||= []).push(n));
    const pos: Record<string, [number, number]> = {};
    Object.entries(rings).forEach(([d, ns]) => {
      const r = Number(d) === 0 ? (ns.length > 1 ? 30 : 0) : Number(d) * 120;
      ns.forEach((n, i) => {
        const a = (2 * Math.PI * i) / ns.length - Math.PI / 2;
        pos[n.id] = [cx + r * Math.cos(a) * 1.6, cy + r * Math.sin(a) * 0.95];
      });
    });
    return { W, H, pos };
  }, [g.data]);
  if (g.error) return <ErrorBox error={g.error} />;
  if (!g.data) return <Loading />;
  if (!layout) return <Empty>В доступных вам документах связей нет</Empty>;
  const { W, H, pos } = layout;
  return (
    <div className="stack gap-xs">
      <svg className="graph-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Граф вокруг ${entity}`}>
        {g.data.edges.filter((e: any) => pos[e.from] && pos[e.to]).map((e: any, i: number) => (
          <line key={i} x1={pos[e.from][0]} y1={pos[e.from][1]} x2={pos[e.to][0]} y2={pos[e.to][1]} strokeWidth={Math.min(1 + e.weight / 2, 4)}>
            <title>{`${e.relation} · документов: ${e.documents.length}`}</title>
          </line>
        ))}
        {g.data.nodes.filter((n: any) => pos[n.id]).map((n: any) => (
          <g key={n.id}>
            <circle cx={pos[n.id][0]} cy={pos[n.id][1]} r={n.depth === 0 ? 9 : 6} fill={n.depth === 0 ? "var(--series)" : n.depth === 1 ? "var(--accent)" : "var(--line-strong)"}>
              <title>{`${n.name} — ${ETYPE[n.type] || n.type}, шаг ${n.depth}${n.description ? ": " + n.description : ""}`}</title>
            </circle>
            <text x={pos[n.id][0] + 10} y={pos[n.id][1] + 4}>
              {n.name.length > 22 ? n.name.slice(0, 21) + "…" : n.name}
            </text>
          </g>
        ))}
      </svg>
      <div className="muted small">
        Узлов {g.data.nodes.length}, связей {g.data.edges.length}. Переходы — только по рёбрам из разрешённых вам документов (provenance ACL).
      </div>
    </div>
  );
}

function FlagsEditor({ doc, onSaved }: { doc: any; onSaved: () => void }) {
  const { key } = useSettings();
  const [flags, setFlags] = useState<string[]>(doc.flags || []);
  const [error, setError] = useState<any>(null);
  const save = async () => {
    try {
      await call(`/api/v1/admin/documents/${doc.id}/flags`, { key, method: "PATCH", body: { flags } });
      onSaved();
    } catch (e) {
      setError(e);
    }
  };
  return (
    <div className="stack gap-xs">
      <div className="chips-inline">
        {Object.entries(FLAG_LABEL).map(([k, v]) => (
          <label key={k} className="check small">
            <input type="checkbox" checked={flags.includes(k)} onChange={(e) => setFlags(e.target.checked ? [...flags, k] : flags.filter((x) => x !== k))} />
            {v}
          </label>
        ))}
      </div>
      <div className="row gap-s">
        <Btn small kind="primary" onClick={save}>
          Сохранить флаги
        </Btn>
        <span className="muted small">без переиндексации; снятие флага — 🟠 событие для ИБ</span>
      </div>
      <ErrorBox error={error} />
    </div>
  );
}

function AclEditor({ doc, onSaved }: { doc: any; onSaved: () => void }) {
  const { key } = useSettings();
  const [f, setF] = useState({ subject_type: "role", subject: "", effect: "deny" });
  const [error, setError] = useState<any>(null);
  const add = async () => {
    try {
      await call("/api/v1/admin/acl/rules", {
        key,
        body: { ...f, resource_type: "document", resource_id: doc.id, actions: ["search", "read"] },
      });
      setF({ ...f, subject: "" });
      onSaved();
    } catch (e) {
      setError(e);
    }
  };
  const del = async (id: string) => {
    try {
      await call(`/api/v1/admin/acl/rules/${id}`, { key, method: "DELETE" });
      onSaved();
    } catch (e) {
      setError(e);
    }
  };
  return (
    <div className="stack gap-xs">
      {doc.acl.length === 0 && <span className="muted small">Правил на документ нет — действуют правила источника.</span>}
      {doc.acl.map((r: any) => (
        <div key={r.id} className="row gap-s">
          <Badge kind={r.effect === "allow" ? "good" : "critical"}>{r.effect}</Badge>
          <span className="small">
            {r.subject_type === "role" ? "роль" : "пользователь"} <b>{r.subject}</b> · {r.actions.join(", ")}
          </span>
          <span className="muted small">{r.granted_by}</span>
          {doc.can_manage_acl && (
            <Btn kind="ghost" small onClick={() => del(r.id)}>
              снять
            </Btn>
          )}
        </div>
      ))}
      {doc.can_manage_acl && (
        <div className="row gap-xs wrap">
          <select value={f.effect} onChange={(e) => setF({ ...f, effect: e.target.value })} aria-label="Эффект">
            <option value="deny">⛔ запретить</option>
            <option value="allow">✓ разрешить</option>
          </select>
          <select value={f.subject_type} onChange={(e) => setF({ ...f, subject_type: e.target.value })} aria-label="Тип субъекта">
            <option value="role">роли</option>
            <option value="user">пользователю</option>
          </select>
          <input placeholder={f.subject_type === "role" ? "engineer" : "ivan.petrov"} value={f.subject} onChange={(e) => setF({ ...f, subject: e.target.value })} />
          <Btn small onClick={add} disabled={!f.subject.trim()}>
            Добавить правило
          </Btn>
        </div>
      )}
      <ErrorBox error={error} />
    </div>
  );
}

function OwnerRules({ doc, onSaved }: { doc: any; onSaved: () => void }) {
  const { key } = useSettings();
  const [f, setF] = useState({ name: "", pattern: "", action: "label", action_param: "[СКРЫТО]" });
  const [error, setError] = useState<any>(null);
  const add = async () => {
    try {
      await call(`/api/v1/admin/documents/${doc.id}/rules`, { key, body: f });
      setF({ ...f, name: "", pattern: "" });
      onSaved();
    } catch (e) {
      setError(e);
    }
  };
  return (
    <div className="stack gap-xs">
      {doc.owner_rules.length === 0 && <span className="muted small">Локальных правил нет.</span>}
      {doc.owner_rules.map((r: any) => (
        <div key={r.id} className="row gap-s">
          <b className="small">{r.name}</b>
          <code className="mono small">{r.pattern}</code>
          <span className="muted small">→ {r.action_param || r.action}</span>
          {doc.can_manage_flags && (
            <Btn kind="ghost" small onClick={() => call(`/api/v1/admin/documents/${doc.id}/rules/${r.id}`, { key, method: "DELETE" }).then(onSaved, setError)}>
              удалить
            </Btn>
          )}
        </div>
      ))}
      {doc.can_manage_flags && (
        <div className="row gap-xs wrap">
          <input placeholder="название" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />
          <input placeholder="regex, напр. \bPRJ-\d+\b" value={f.pattern} onChange={(e) => setF({ ...f, pattern: e.target.value })} className="mono" />
          <input placeholder="метка" value={f.action_param} onChange={(e) => setF({ ...f, action_param: e.target.value })} />
          <Btn small onClick={add} disabled={!f.name.trim() || !f.pattern.trim()}>
            Добавить
          </Btn>
        </div>
      )}
      <ErrorBox error={error} />
    </div>
  );
}

function DocCard({ id, onClose, onChanged }: { id: string; onClose: () => void; onChanged: () => void }) {
  const { key, can } = useSettings();
  const { data: d, error, reload } = useLoad<any>(() => call(`/api/v1/admin/documents/${id}`, { key }), [id, key]);
  const [graphOf, setGraphOf] = useState<string | null>(null);
  const [actErr, setActErr] = useState<any>(null);
  const refresh = () => {
    reload();
    onChanged();
  };
  const act = (fn: () => Promise<any>) => fn().then(refresh, setActErr);
  return (
    <Modal title={d?.title || "Документ"} onClose={onClose} wide>
      <ErrorBox error={error || actErr} />
      {!d && !error && <Loading />}
      {d && (
        <div className="stack">
          <div className="row gap-xs wrap">
            <StatusBadge value={d.status} />
            {d.deleted_at && <Badge kind="warning">в корзине до {fmtDate(d.purge_after)}</Badge>}
            {d.blocked && <Badge kind="critical">заблокирован ИБ</Badge>}
            <Badge>версия {d.versions.length}</Badge>
            <span className="muted small">владелец: {d.owner || "—"}</span>
            {d.duplicate_of && <Badge kind="warning">дубликат</Badge>}
            {d.url && (d.url.startsWith("http") ? <a href={d.url} target="_blank" rel="noreferrer">источник ↗</a> : <span className="mono small">{d.url}</span>)}
            <span className="grow" />
            {d.can_delete && !d.deleted_at && (
              <Btn small kind="ghost" onClick={() => confirm("Переместить документ в корзину? Он сразу исчезнет из поиска; физическое удаление — через 30 дней.") && act(() => call(`/api/v1/admin/documents/${d.id}`, { key, method: "DELETE" }))}>
                🗑 В корзину
              </Btn>
            )}
            {d.can_delete && d.deleted_at && (
              <Btn small onClick={() => act(() => call(`/api/v1/admin/documents/${d.id}/restore`, { key, method: "POST" }))}>
                ↩ Восстановить
              </Btn>
            )}
            {can("view_security") && (
              <Btn small kind="ghost" onClick={() => act(() => call(`/api/v1/admin/security/documents/${d.id}/block?blocked=${!d.blocked}`, { key, method: "POST" }))}>
                {d.blocked ? "Разблокировать" : "⛔ Заблокировать"}
              </Btn>
            )}
          </div>
          {d.error && <div className="alert alert-error">{d.error}</div>}

          <div className="grid2">
            <div className="stack gap-xs">
              <h4>Флаги чувствительности</h4>
              {d.can_manage_flags ? <FlagsEditor doc={d} onSaved={refresh} /> : <FlagList flags={d.flags} empty="флагов нет" />}
              <h4>Права на документ (ACL)</h4>
              <AclEditor doc={d} onSaved={refresh} />
              <h4>Локальные regex владельца</h4>
              <OwnerRules doc={d} onSaved={refresh} />
            </div>
            <div className="stack gap-xs">
              <h4>Версии</h4>
              <table className="table compact">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>SHA-256</th>
                    <th className="num">Символов</th>
                    <th className="num">Стр.</th>
                    <th>Дата</th>
                  </tr>
                </thead>
                <tbody>
                  {[...d.versions].reverse().map((v: any) => (
                    <tr key={v.version}>
                      <td>{v.version}</td>
                      <td className="mono">{v.content_hash}</td>
                      <td className="num">{v.chars}</td>
                      <td className="num">{v.pages || "—"}</td>
                      <td className="small">{fmtDate(v.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <h4>Инциденты ИБ и заявки</h4>
              {d.alerts.length === 0 && d.flag_requests.length === 0 && <span className="muted small">нет</span>}
              {d.alerts.slice(0, 6).map((a: any) => (
                <div key={a.id} className="row gap-xs small">
                  <SeverityBadge value={a.severity} /> {a.summary} <span className="muted">· {a.status}</span>
                </div>
              ))}
              {d.flag_requests.map((r: any) => (
                <div key={r.id} className="row gap-xs small">
                  <Badge kind={r.status === "pending" ? "warning" : "good"}>заявка ИБ: {FLAG_LABEL[r.flag] || r.flag}</Badge>
                  <span className="muted">{r.status}</span>
                  {r.status === "pending" && d.can_manage_flags && (
                    <Btn small onClick={() => act(() => call(`/api/v1/admin/security/flag-requests/${r.id}`, { key, method: "PATCH", body: { status: "applied" } }))}>
                      Применить флаг
                    </Btn>
                  )}
                </div>
              ))}
              <h4>Сущности графа</h4>
              <div className="chips-inline">
                {d.entities.length === 0 && <span className="muted">—</span>}
                {d.entities.map((e: any) => (
                  <button key={e.type + e.name} className="badge badge-neutral clickable" title={`${ETYPE[e.type] || e.type} · упоминаний ${e.mentions}`} onClick={() => setGraphOf(e.name)}>
                    ◇ {e.name}
                  </button>
                ))}
              </div>
            </div>
          </div>
          {graphOf && (
            <Card title={`Граф вокруг «${graphOf}»`} actions={<Btn small kind="ghost" onClick={() => setGraphOf(null)}>скрыть</Btn>}>
              <GraphView entity={graphOf} />
            </Card>
          )}

          <h4>Фрагменты текущей версии</h4>
          {d.chunks === null ? (
            <div className="alert alert-deny">
              <strong>Содержимое скрыто</strong>
              <span>Администрирование ≠ чтение знаний: {d.content_hidden_reason}. Метаданные, версии и права доступны, текст — только по ACL.</span>
            </div>
          ) : (
            <div className="stack gap-xs">
              {d.chunks.map((c: any) => (
                <div key={c.position} className="chunk">
                  <div className="muted small">
                    #{c.position} {c.section_path && `› ${c.section_path}`} {c.page_number && `· стр. ${c.page_number}`} ·{" "}
                    <span className="mono">{c.embedding_model || "без вектора"}</span>
                  </div>
                  <div className="pre">
                    <MaskedText text={c.text} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

function Inbox() {
  const { key, session } = useSettings();
  const reqs = useLoad<any[]>(() => call("/api/v1/admin/security/flag-requests?status=pending", { key }), [key]);
  const [err, setErr] = useState<any>(null);
  const list = (reqs.data || []).filter((r) => r.assigned_to === session.name);
  if (!list.length) return null;
  const resolve = (id: string, status: string) =>
    call(`/api/v1/admin/security/flag-requests/${id}`, { key, method: "PATCH", body: { status } }).then(() => reqs.reload(), setErr);
  return (
    <Card title={`Заявки ИБ на флаги · ${list.length}`} actions={<span className="muted small">применение в 1 клик закрывает инцидент</span>}>
      <ErrorBox error={err} />
      <table className="table compact">
        <tbody>
          {list.map((r) => (
            <tr key={r.id}>
              <td className="small">
                <b>{r.document}</b>
                <div className="muted">{r.reason}</div>
              </td>
              <td>
                <FlagList flags={[r.flag]} />
              </td>
              <td className="nowrap">
                <Btn small kind="primary" onClick={() => resolve(r.id, "applied")}>
                  Добавить флаг
                </Btn>{" "}
                <Btn small kind="ghost" onClick={() => resolve(r.id, "rejected")}>
                  Отклонить
                </Btn>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}

/** Название документа: для путей (GitHub и т. п.) — имя файла крупно, папка мелким моноширинным шрифтом. */
function DocTitle({ title }: { title: string }) {
  const cut = title.lastIndexOf("/");
  if (cut <= 0 || title.includes(" ")) {
    return (
      <span className="cell-title clamp2" title={title}>
        {title}
      </span>
    );
  }
  return (
    <span className="cell-title" title={title}>
      {title.slice(cut + 1)}
      <span className="doc-path mono">{title.slice(0, cut + 1)}</span>
    </span>
  );
}

export default function CatalogPage() {
  const { key, session } = useSettings();
  const [sourceId, setSourceId] = useState("");
  const [q, setQ] = useState("");
  const [view, setView] = useState<"active" | "mine" | "trash">(session.persona === "owner" ? "mine" : "active");
  const [open, setOpen] = useState<string | null>(null);
  const sources = useLoad<any[]>(() => call("/api/v1/admin/sources", { key }), [key]);
  const params = new URLSearchParams({
    limit: "500",
    ...(sourceId && { source_id: sourceId }),
    ...(q && { q }),
    ...(view === "trash" && { deleted: "true" }),
    ...(view === "mine" && { mine: "true" }),
  });
  const { data, error, loading, reload } = useLoad<any>(() => call(`/api/v1/admin/documents?${params}`, { key }), [key, sourceId, q, view]);

  return (
    <div className="stack">
      <Inbox />
      <div className="catalog">
        <Card title="Дерево источников" className="catalog-tree">
          <ErrorBox error={sources.error} />
          <button className={`tree-item ${sourceId === "" ? "is-active" : ""}`} onClick={() => setSourceId("")}>
            Все источники
          </button>
          {sources.data?.map((s) => (
            <button key={s.id} className={`tree-item ${sourceId === s.id ? "is-active" : ""}`} onClick={() => setSourceId(s.id)}>
              <span className="grow cell-clip" title={s.name} style={{ maxWidth: "none" }}>
                {s.name}
              </span>
              <span className="muted small">{s.documents}</span>
            </button>
          ))}
        </Card>
        <Card
          title={`Документы${data ? ` · ${data.total}` : ""}`}
          actions={
            <>
              <div className="segmented">
                <button className={view === "active" ? "on" : ""} onClick={() => setView("active")}>
                  Все
                </button>
                <button className={view === "mine" ? "on" : ""} onClick={() => setView("mine")}>
                  Мои
                </button>
                <button className={view === "trash" ? "on" : ""} onClick={() => setView("trash")}>
                  Корзина
                </button>
              </div>
              <input placeholder="Поиск по названию" value={q} onChange={(e) => setQ(e.target.value)} />
            </>
          }
        >
          <ErrorBox error={error} />
          {loading && !data && <Loading />}
          {data && data.items.length === 0 && <Empty
              icon="book"
              hint={view === "trash" ? "Удалённые документы хранятся здесь 30 дней." : q ? "Ничего не нашлось по названию — измените запрос." : "Подключите источник или загрузите файлы в разделе «Источники»."}
            >
              {view === "trash" ? "Корзина пуста" : "Документов нет"}
            </Empty>}
          {data && data.items.length > 0 && (
            <div className="matrix-wrap">
              <table className="table hover">
                <thead>
                  <tr>
                    <th className="col-doc">Документ</th>
                    <th>Источник · владелец</th>
                    <th>Флаги</th>
                    <th>Статус</th>
                    <th className="num" title="Обращений за 30 дней">30 дн.</th>
                    <th>{view === "trash" ? "Удалится" : "Индексация"}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((d: any) => (
                    <tr key={d.id} onClick={() => setOpen(d.id)} className="clickable">
                      <td>
                        <DocTitle title={d.title} />
                        <div className="row gap-xs wrap">
                          {d.tags.map((l: string) => (
                            <span key={l} className="muted small">
                              #{l}
                            </span>
                          ))}
                          {d.open_alerts > 0 && <Badge kind="warning">⚠ инцидентов {d.open_alerts}</Badge>}
                          {d.blocked && <Badge kind="critical">заблокирован</Badge>}
                        </div>
                      </td>
                      <td className="small">
                        <div className="cell-clip" title={d.source}>
                          {d.source}
                        </div>
                        <div className="muted mono">{d.owner || "—"}</div>
                      </td>
                      <td>
                        <FlagList flags={d.flags} />
                      </td>
                      <td className="nowrap">
                        <StatusBadge value={d.status} /> <span className="muted small">v{d.version}</span>
                      </td>
                      <td className="num">{d.usage_30d}</td>
                      <td className="small">{view === "trash" ? fmtDate(d.purge_after) : fmtDate(d.indexed_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
      {open && <DocCard id={open} onClose={() => setOpen(null)} onChanged={reload} />}
    </div>
  );
}
