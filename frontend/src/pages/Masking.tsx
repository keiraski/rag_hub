import { useEffect, useMemo, useState } from "react";
import { call, useLoad } from "../api";
import { useSettings } from "../App";
import { Badge, Btn, Card, ErrorBox, Field, Highlight, Loading, MaskedText } from "../ui";

const SAMPLE = `Клиент Петров А. В., паспорт 45 01 123456, СНИЛС 112-233-445 95, ИНН 771234567890.
Карта 4111 1111 1111 1111, заказ 1234 5678 9012 3456, телефон +7 (916) 555-12-34, e-mail a.petrov@mail.example.
Выгрузка: https://export.example.ru/report?id=77&token=a1b2c3d4 ; пароль: Qwerty123!
Ключ sk-live-4f9a8b7c6d5e4f3a2b1c0d9e8f7a, сервер 10.20.30.40, тикет SUP-1423.`;

const ACTIONS: Record<string, { label: string; param?: string; hint?: string }> = {
  mask_tail: { label: "Маска с сохранением хвоста", param: "Сколько последних символов оставить", hint: "4" },
  label: { label: "Замена меткой", param: "Метка", hint: "[CARD_NUMBER]" },
  template: { label: "Шаблон маски", param: "Шаблон", hint: "***-***-*** **" },
  hash: { label: "Хеширование (HMAC)", hint: "[ТИП#a1b2c3d4e5]" },
  remove: { label: "Полное удаление" },
};
const SCOPES: Record<string, string> = { both: "выдача + очистка индекса", output: "только выдача (на лету)", index: "только очистка индекса" };

type Rule = {
  id?: string;
  name: string;
  description?: string | null;
  entity_type: string;
  pattern: string;
  flags: string;
  action: string;
  action_param: string | null;
  scope: string;
  priority: number;
  exceptions: string[];
  validator: string | null;
  enabled: boolean;
  is_preset?: boolean;
  flag_code: string;
  is_global_safety_net: boolean;
  severity_if_unflagged: string;
};

const NEW_RULE: Rule = {
  name: "",
  entity_type: "TICKET",
  pattern: "\\bSUP-\\d+\\b",
  flags: "",
  action: "label",
  action_param: "[TICKET]",
  scope: "output",
  priority: 30,
  exceptions: [],
  validator: null,
  enabled: true,
  flag_code: "TICKET_ID",
  is_global_safety_net: false,
  severity_if_unflagged: "orange",
};

function useDebounced<T>(value: T, ms = 300) {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return v;
}

export default function MaskingPage() {
  const { key } = useSettings();
  const rules = useLoad<Rule[]>(() => call("/api/v1/admin/masking/rules", { key }), [key]);
  const stats = useLoad<any>(() => call("/api/v1/admin/masking/stats", { key }), [key]);
  const [rule, setRule] = useState<Rule>(NEW_RULE);
  const [sample, setSample] = useState(SAMPLE);
  const [test, setTest] = useState<any>(null);
  const [preview, setPreview] = useState<any>(null);
  const [stage, setStage] = useState("output");
  const [error, setError] = useState<any>(null);
  const [saved, setSaved] = useState<string | null>(null);

  const testInput = useDebounced(
    useMemo(
      () => ({
        pattern: rule.pattern,
        flags: rule.flags,
        action: rule.action,
        action_param: rule.action_param || null,
        entity_type: rule.entity_type || "SENSITIVE",
        exceptions: rule.exceptions.filter(Boolean),
        validator: rule.validator || null,
        sample,
      }),
      [rule, sample],
    ),
  );

  useEffect(() => {
    if (!testInput.pattern) {
      setTest(null);
      return;
    }
    call("/api/v1/admin/masking/test", { key, body: testInput })
      .then(setTest)
      .catch((e) => setTest({ ok: false, error: e.message, matches: [], before: sample, after: sample, warnings: [], forbidden: e.status === 403 }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [testInput, key]);

  const runPreview = async () => {
    try {
      setPreview(await call("/api/v1/admin/masking/preview", { key, body: { sample, stage } }));
    } catch (e) {
      setError(e);
    }
  };

  const save = async () => {
    setError(null);
    setSaved(null);
    const body = { ...rule, action_param: rule.action_param || null, validator: rule.validator || null, exceptions: rule.exceptions.filter(Boolean) };
    delete (body as any).id;
    delete (body as any).is_preset;
    delete (body as any).updated_at;
    try {
      const r = rule.id
        ? await call(`/api/v1/admin/masking/rules/${rule.id}`, { key, method: "PATCH", body: { ...body, name: undefined } })
        : await call("/api/v1/admin/masking/rules", { key, body });
      setRule(r);
      setSaved("Правило сохранено и действует сразу: маскирование выполняется на лету при выдаче, переиндексация не нужна.");
      rules.reload();
    } catch (e) {
      setError(e);
    }
  };

  const toggle = async (r: Rule) => {
    await call(`/api/v1/admin/masking/rules/${r.id}`, { key, method: "PATCH", body: { enabled: !r.enabled } }).catch(setError);
    rules.reload();
  };

  const remove = async () => {
    if (!rule.id || !confirm(`Удалить правило «${rule.name}»?`)) return;
    await call(`/api/v1/admin/masking/rules/${rule.id}`, { key, method: "DELETE" }).catch(setError);
    setRule(NEW_RULE);
    rules.reload();
  };

  const set = (p: Partial<Rule>) => {
    setSaved(null);
    setRule({ ...rule, ...p });
  };
  const hits = (name: string) => stats.data?.[name]?.total || 0;
  const unflagged = (name: string) => stats.data?.[name]?.unflagged || 0;

  return (
    <div className="masking">
      <Card title="Правила" actions={<Btn small kind="primary" onClick={() => setRule(NEW_RULE)}>+ Новое</Btn>} className="rules-list">
        <ErrorBox error={rules.error} />
        {!rules.data && !rules.error && <Loading />}
        {rules.data?.map((r) => (
          <div key={r.id} className={`rule-item ${rule.id === r.id ? "is-active" : ""} ${r.enabled ? "" : "is-off"}`} onClick={() => setRule(r)}>
            <label className="switch" onClick={(e) => e.stopPropagation()} title={r.enabled ? "Выключить" : "Включить"}>
              <input type="checkbox" checked={r.enabled} onChange={() => toggle(r)} />
              <span />
            </label>
            <div className="grow">
              <b>{r.name}</b> {r.is_preset && <span className="muted small">пресет</span>}
              <div className="muted small">
                <span className="mono">{r.flag_code}</span> · {ACTIONS[r.action]?.label} · приоритет {r.priority}
              </div>
              <div className="muted small">
                {r.is_global_safety_net ? `страховка: без флага → ${r.severity_if_unflagged === "red" ? "🔴" : "🟠"}` : "только по флагу документа"}
              </div>
            </div>
            {hits(r.name) > 0 && (
              <Badge kind={unflagged(r.name) ? "warning" : "good"} title={`за 7 дней: всего ${hits(r.name)}, без флага ${unflagged(r.name)}`}>
                {hits(r.name)}
              </Badge>
            )}
          </div>
        ))}
      </Card>

      <div className="stack">
        <Card
          title={rule.id ? `Редактор: ${rule.name}` : "Новое правило"}
          actions={
            <>
              {rule.id && (
                <Btn kind="danger" small onClick={remove}>
                  Удалить
                </Btn>
              )}
              <Btn kind="primary" onClick={save} disabled={!rule.name || !test || (test.error && !test.forbidden)}>
                Сохранить
              </Btn>
            </>
          }
        >
          <div className="grid3">
            <Field label="Имя">
              <input value={rule.name} disabled={!!rule.id} onChange={(e) => set({ name: e.target.value })} placeholder="ticket_id" />
            </Field>
            <Field label="Флаг чувствительности" hint="flag_code: PII_*, FIN_*, SECRETS_*">
              <input className="mono" value={rule.flag_code} onChange={(e) => set({ flag_code: e.target.value.toUpperCase(), entity_type: e.target.value.toUpperCase() })} />
            </Field>
            <Field label="Приоритет" hint="больше — применяется раньше">
              <input type="number" value={rule.priority} onChange={(e) => set({ priority: Number(e.target.value) })} />
            </Field>
          </div>
          <Field label="Регулярное выражение" hint={test?.error ? <span className="text-critical">{test.error}</span> : "синтаксис Python regex; группа (?P<value>…) — маскировать только её"}>
            <div className={`regex-input ${test?.error ? "is-error" : ""}`}>
              <span className="muted mono">/</span>
              <input className="mono" value={rule.pattern} onChange={(e) => set({ pattern: e.target.value })} spellCheck={false} />
              <span className="muted mono">/</span>
              <input className="mono flags" value={rule.flags} onChange={(e) => set({ flags: e.target.value.replace(/[^imsx]/g, "") })} placeholder="флаги" title="i m s x" />
            </div>
            {test?.error_pos != null && (
              <div className="mono small caret">
                {rule.pattern}
                <br />
                {" ".repeat(test.error_pos)}^
              </div>
            )}
          </Field>
          <div className="grid3">
            <Field label="Действие">
              <select value={rule.action} onChange={(e) => set({ action: e.target.value, action_param: ACTIONS[e.target.value].param ? ACTIONS[e.target.value].hint || "" : null })}>
                {Object.entries(ACTIONS).map(([k, v]) => (
                  <option key={k} value={k}>
                    {v.label}
                  </option>
                ))}
              </select>
            </Field>
            {ACTIONS[rule.action]?.param ? (
              <Field label={ACTIONS[rule.action].param!}>
                <input value={rule.action_param || ""} onChange={(e) => set({ action_param: e.target.value })} placeholder={ACTIONS[rule.action].hint} />
              </Field>
            ) : (
              <Field label="Результат">
                <input disabled value={ACTIONS[rule.action]?.hint || "(пусто)"} />
              </Field>
            )}
            <Field label="Область применения">
              <select value={rule.scope} onChange={(e) => set({ scope: e.target.value })}>
                {Object.entries(SCOPES).map(([k, v]) => (
                  <option key={k} value={k}>
                    {v}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <div className="grid2">
            <Field label="Исключения" hint="regex по одному на строку; совпадения, подходящие под исключение, не маскируются">
              <textarea rows={2} className="mono" value={rule.exceptions.join("\n")} onChange={(e) => set({ exceptions: e.target.value.split("\n") })} />
            </Field>
            <div className="stack gap-xs">
              <Field label="Валидатор">
                <select value={rule.validator || ""} onChange={(e) => set({ validator: e.target.value || null })}>
                  <option value="">нет</option>
                  <option value="luhn">Алгоритм Луна (номера карт)</option>
                </select>
              </Field>
              <label className="check">
                <input type="checkbox" checked={rule.is_global_safety_net} onChange={(e) => set({ is_global_safety_net: e.target.checked })} />
                Глобальная страховка: маскировать даже без флага на документе
              </label>
              <Field label="Уровень угрозы, если флага нет">
                <select value={rule.severity_if_unflagged} onChange={(e) => set({ severity_if_unflagged: e.target.value })} disabled={!rule.is_global_safety_net}>
                  <option value="orange">🟠 требует внимания (ПДн)</option>
                  <option value="red">🔴 угроза (секреты, карты, токены)</option>
                </select>
              </Field>
            </div>
          </div>
          <ErrorBox error={error} />
          {saved && <div className="alert alert-ok">{saved}</div>}
        </Card>

        <Card title="Тестер «до → после»" actions={<span className="muted small">образец не сохраняется и не попадает в журнал</span>}>
          <Field label="Образец текста (синтетические данные)">
            <textarea rows={5} value={sample} onChange={(e) => setSample(e.target.value)} />
          </Field>
          {test?.forbidden && <ErrorBox error={{ status: 403, message: "нужно право manage_masking" }} />}
          {test && !test.forbidden && (
            <div className="stack gap-s">
              <div className="row gap-xs wrap">
                <Badge kind={test.matches.length ? "info" : "neutral"}>совпадений: {test.matches.length}</Badge>
                {test.warnings.map((w: string) => (
                  <Badge key={w} kind="warning">
                    ⚠ {w}
                  </Badge>
                ))}
              </div>
              <div className="grid2">
                <div>
                  <h4>До (совпадения подсвечены)</h4>
                  <div className="pre box">
                    <Highlight text={test.before} ranges={test.matches} />
                  </div>
                </div>
                <div>
                  <h4>После</h4>
                  <div className="pre box">{test.after}</div>
                </div>
              </div>
            </div>
          )}
        </Card>

        <Card
          title="Все активные правила на образце"
          actions={
            <>
              <select value={stage} onChange={(e) => setStage(e.target.value)} aria-label="Рубеж">
                <option value="output">рубеж «выдача»</option>
                <option value="index">рубеж «индексация»</option>
              </select>
              <Btn onClick={runPreview}>Применить</Btn>
            </>
          }
        >
          {preview ? (
            <div className="stack gap-s">
              <div className="pre box">
                <MaskedText text={preview.after} />
              </div>
              <div className="row gap-xs wrap">
                {Object.entries(
                  preview.hits.reduce((acc: any, h: any) => ({ ...acc, [h.rule]: (acc[h.rule] || 0) + 1 }), {}),
                ).map(([r, n]) => (
                  <Badge key={r}>
                    {r} ×{String(n)}
                  </Badge>
                ))}
              </div>
            </div>
          ) : (
            <p className="muted small">Покажет итог с учётом приоритетов и пересечений всех правил.</p>
          )}
        </Card>
      </div>
    </div>
  );
}
