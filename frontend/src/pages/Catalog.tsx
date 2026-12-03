import { useState } from "react";
import { call, fmtDate, useLoad } from "../api";
import { useSettings } from "../App";
import { Badge, Card, ClassBadge, Empty, ErrorBox, Loading, MaskedText, Modal, StatusBadge } from "../ui";

function DocCard({ id, onClose }: { id: string; onClose: () => void }) {
  const { key } = useSettings();
  const { data: d, error } = useLoad(() => call(`/api/v1/admin/documents/${id}`, { key }), [id, key]);
  return (
    <Modal title={d?.title || "Документ"} onClose={onClose} wide>
      <ErrorBox error={error} />
      {!d && !error && <Loading />}
      {d && (
        <div className="stack">
          <div className="row gap-xs wrap">
            <StatusBadge value={d.status} />
            <ClassBadge value={d.classification} />
            <Badge>версия {d.versions.length}</Badge>
            {d.duplicate_of && <Badge kind="warning">дубликат</Badge>}
            {d.url && (d.url.startsWith("http") ? <a href={d.url} target="_blank" rel="noreferrer">источник ↗</a> : <span className="mono small">{d.url}</span>)}
          </div>
          {d.error && <div className="alert alert-error">{d.error}</div>}
          <div className="grid2">
            <div>
              <h4>Версии</h4>
              <table className="table compact">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Хеш</th>
                    <th className="num">Символов</th>
                    <th>Маскирование</th>
                    <th>Дата</th>
                  </tr>
                </thead>
                <tbody>
                  {[...d.versions].reverse().map((v: any) => (
                    <tr key={v.version}>
                      <td>{v.version}</td>
                      <td className="mono">{v.content_hash}</td>
                      <td className="num">{v.chars}</td>
                      <td className="small">
                        {Object.entries(v.masking_hits || {})
                          .map(([k, n]) => `${k}×${n}`)
                          .join(", ") || "—"}
                      </td>
                      <td className="small">{fmtDate(v.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div>
              <h4>Сущности</h4>
              <div className="row gap-xs wrap">
                {d.entities.length === 0 && <span className="muted">—</span>}
                {d.entities.map((e: any, i: number) => (
                  <Badge key={i} kind={e.type.startsWith("MASKED") ? "warning" : "neutral"} title={e.type}>
                    {e.type.startsWith("MASKED") ? `🕶 ${e.type.slice(7)} ×${e.count}` : `${e.type === "LABEL" ? "#" : ""}${e.value}`}
                  </Badge>
                ))}
              </div>
            </div>
          </div>
          <h4>Фрагменты текущей версии</h4>
          {d.chunks === null ? (
            <div className="alert alert-deny">
              <strong>Содержимое скрыто</strong>
              <span>
                Администрирование ≠ чтение знаний: {d.content_hidden_reason}. Метаданные и версии доступны, текст — только ролям с правом read.
              </span>
            </div>
          ) : (
            <div className="stack gap-xs">
              {d.chunks.map((c: any) => (
                <div key={c.position} className="chunk">
                  <div className="muted small">
                    #{c.position} {c.heading && `› ${c.heading}`} · <span className="mono">{c.embedding_model}</span>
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

export default function CatalogPage() {
  const { key } = useSettings();
  const [sourceId, setSourceId] = useState("");
  const [status, setStatus] = useState("");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const sources = useLoad<any[]>(() => call("/api/v1/admin/sources", { key }), [key]);
  const params = new URLSearchParams({ limit: "300", ...(sourceId && { source_id: sourceId }), ...(status && { status }), ...(q && { q }) });
  const { data, error, loading } = useLoad<any>(() => call(`/api/v1/admin/documents?${params}`, { key }), [key, sourceId, status, q]);

  return (
    <div className="catalog">
      <Card title="Дерево источников" className="catalog-tree">
        <ErrorBox error={sources.error} />
        <button className={`tree-item ${sourceId === "" ? "is-active" : ""}`} onClick={() => setSourceId("")}>
          Все источники
        </button>
        {sources.data?.map((s) => (
          <button key={s.id} className={`tree-item ${sourceId === s.id ? "is-active" : ""}`} onClick={() => setSourceId(s.id)}>
            <span className="grow">{s.name}</span>
            <span className="muted small">{s.documents}</span>
          </button>
        ))}
      </Card>
      <Card
        title={`Документы${data ? ` · ${data.total}` : ""}`}
        actions={
          <>
            <input placeholder="Поиск по названию" value={q} onChange={(e) => setQ(e.target.value)} />
            <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Статус">
              <option value="">Любой статус</option>
              <option value="indexed">Проиндексирован</option>
              <option value="error">Ошибка</option>
              <option value="deleted">Удалён</option>
            </select>
          </>
        }
      >
        <ErrorBox error={error} />
        {loading && !data && <Loading />}
        {data && data.items.length === 0 && <Empty>Документов нет</Empty>}
        {data && data.items.length > 0 && (
          <table className="table hover">
            <thead>
              <tr>
                <th>Документ</th>
                <th>Источник</th>
                <th>Классификация</th>
                <th>Статус</th>
                <th className="num">Версия</th>
                <th className="num">Фрагменты</th>
                <th>Индексация</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((d: any) => (
                <tr key={d.id} onClick={() => setOpen(d.id)} className="clickable">
                  <td>
                    <b>{d.title}</b>
                    <div className="row gap-xs">
                      {d.labels.map((l: string) => (
                        <span key={l} className="muted small">
                          #{l}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="small">{d.source}</td>
                  <td>
                    <ClassBadge value={d.classification} />
                  </td>
                  <td>
                    <StatusBadge value={d.status} />
                  </td>
                  <td className="num">{d.version}</td>
                  <td className="num">{d.chunks}</td>
                  <td className="small">{fmtDate(d.indexed_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      {open && <DocCard id={open} onClose={() => setOpen(null)} />}
    </div>
  );
}
