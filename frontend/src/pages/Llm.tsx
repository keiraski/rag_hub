/** Модель (LLM): администратор выбирает, кто генерирует ответы — Claude, GigaChat, любой OpenAI-совместимый API
 *  или никто (ответ из найденных фрагментов). Ключи не возвращаются в браузер: видно только «задан, …1234». */
import { useEffect, useState } from "react";
import { call, fmtDate, useLoad } from "../api";
import { useSettings } from "../App";
import { Btn, Card, ErrorBox, Field, Loading } from "../ui";

type Provider = "anthropic" | "gigachat" | "openai" | "none";
type Secret = { set: boolean; hint: string };

const PROVIDERS: { id: Provider; title: string; desc: string }[] = [
  { id: "anthropic", title: "Claude (Anthropic)", desc: "Claude API: ключ из console.anthropic.com" },
  { id: "gigachat", title: "GigaChat (Сбер)", desc: "ключ авторизации из личного кабинета GigaChat API" },
  { id: "openai", title: "OpenAI-совместимый API", desc: "OpenAI, DeepSeek, YandexGPT, OpenRouter, vLLM, корпоративный шлюз" },
  { id: "none", title: "Без LLM", desc: "ответ собирается из найденных фрагментов, данные никуда не уходят" },
];

function SecretInput({ value, onChange, saved, placeholder }: { value: string; onChange: (v: string) => void; saved?: Secret; placeholder: string }) {
  return (
    <input
      type="password"
      autoComplete="off"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={saved?.set ? `сохранён ${saved.hint} — оставьте пустым, чтобы не менять` : placeholder}
    />
  );
}

export default function LlmPage() {
  const { key } = useSettings();
  const { data, error, loading, setData } = useLoad<any>(() => call("/api/v1/admin/llm", { key }), [key]);
  const [provider, setProvider] = useState<Provider>("none");
  const [form, setForm] = useState<any>({ anthropic: {}, gigachat: {}, openai: {} });
  const [secrets, setSecrets] = useState({ anthropic: "", gigachat: "", openai: "" });
  const [test, setTest] = useState<any>(null);
  const [busy, setBusy] = useState<"" | "test" | "save">("");
  const [saved, setSaved] = useState(false);
  const [err, setErr] = useState<any>(null);

  useEffect(() => {
    if (!data) return;
    setProvider(data.provider);
    setForm({ anthropic: { model: data.anthropic.model }, gigachat: { scope: data.gigachat.scope, model: data.gigachat.model, verify_ssl: data.gigachat.verify_ssl }, openai: { base_url: data.openai.base_url, model: data.openai.model, label: data.openai.label } });
  }, [data]);

  const set = (p: string, patch: any) => {
    setForm((f: any) => ({ ...f, [p]: { ...f[p], ...patch } }));
    setTest(null);
    setSaved(false);
  };
  const body = () => ({
    provider,
    anthropic: { ...form.anthropic, api_key: secrets.anthropic },
    gigachat: { ...form.gigachat, auth_key: secrets.gigachat },
    openai: { ...form.openai, api_key: secrets.openai },
  });

  const run = async (what: "test" | "save") => {
    setBusy(what);
    setErr(null);
    try {
      if (what === "test") setTest(await call("/api/v1/admin/llm/test", { key, body: body() }));
      else {
        setData(await call("/api/v1/admin/llm", { key, method: "PUT", body: body() }));
        setSecrets({ anthropic: "", gigachat: "", openai: "" });
        setSaved(true);
        window.dispatchEvent(new Event("raghub:health-refresh"));
      }
    } catch (e) {
      setErr(e);
    } finally {
      setBusy("");
    }
  };

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!data) return null;
  const cur = (p: Provider) => data[p] || {};

  return (
    <div className="stack">
      <Card title="Какая модель отвечает пользователям">
        <div className="row gap-s wrap small">
          <span className={`sig ${data.active === "none" ? "sig-warn" : "sig-ok"}`} aria-hidden="true" />
          <span>
            Сейчас: <b className="mono">{data.active === "none" ? "без LLM — ответ из фрагментов" : data.active}</b>
          </span>
          <span className="muted">
            {data.origin === "env" ? "· из файла .env (в консоли ещё не настраивали)" : `· настроено в консоли: ${data.updated_by || "—"}, ${fmtDate(data.updated_at)}`}
          </span>
        </div>
        <p className="muted small">
          В модель уходит только то, что уже прошло DLP: замаскированный вопрос и замаскированные фрагменты документов, к которым у пользователя есть доступ. Если модель недоступна, пользователь получит ответ из найденных фрагментов, а не ошибку.
        </p>

        <div className="type-grid llm-grid" role="radiogroup" aria-label="Провайдер">
          {PROVIDERS.map((p) => (
            <button
              key={p.id}
              role="radio"
              aria-checked={provider === p.id}
              className={`type-card ${provider === p.id ? "is-active" : ""}`}
              onClick={() => {
                setProvider(p.id);
                setTest(null);
                setSaved(false);
              }}
            >
              <b>{p.title}</b>
              <span className="muted small">{p.desc}</span>
            </button>
          ))}
        </div>

        {provider === "anthropic" && (
          <div className="grid2">
            <Field label="API-ключ" hint="sk-ant-api03-…; хранится зашифрованным">
              <SecretInput value={secrets.anthropic} onChange={(v) => setSecrets((s) => ({ ...s, anthropic: v }))} saved={cur("anthropic").api_key} placeholder="sk-ant-api03-…" />
            </Field>
            <Field label="Модель">
              <input value={form.anthropic.model || ""} onChange={(e) => set("anthropic", { model: e.target.value })} placeholder="claude-opus-5-5" />
            </Field>
          </div>
        )}

        {provider === "gigachat" && (
          <div className="stack gap-s">
            <Field label="Ключ авторизации (Authorization key)" hint="developers.sber.ru → GigaChat API → «Получить ключ»; хранится зашифрованным">
              <SecretInput value={secrets.gigachat} onChange={(v) => setSecrets((s) => ({ ...s, gigachat: v }))} saved={cur("gigachat").auth_key} placeholder="MDE5…==" />
            </Field>
            <div className="grid2">
              <Field label="Тип доступа (scope)" hint="PERS — физлица, B2B / CORP — организации">
                <select value={form.gigachat.scope || "GIGACHAT_API_PERS"} onChange={(e) => set("gigachat", { scope: e.target.value })}>
                  {data.gigachat_scopes.map((s: string) => (
                    <option key={s}>{s}</option>
                  ))}
                </select>
              </Field>
              <Field label="Модель">
                <select value={form.gigachat.model || "GigaChat"} onChange={(e) => set("gigachat", { model: e.target.value })}>
                  {["GigaChat", "GigaChat-Pro", "GigaChat-Max", "GigaChat-2", "GigaChat-2-Pro", "GigaChat-2-Max"].map((m) => (
                    <option key={m}>{m}</option>
                  ))}
                </select>
              </Field>
            </div>
            <label className="check">
              <input type="checkbox" checked={form.gigachat.verify_ssl !== false} onChange={(e) => set("gigachat", { verify_ssl: e.target.checked })} />
              Проверять TLS-сертификат (корневой сертификат Минцифры встроен в образ)
            </label>
          </div>
        )}

        {provider === "openai" && (
          <div className="stack gap-s">
            <Field label="Готовые адреса" hint="заполняет адрес и модель — их можно поправить">
              <select
                value=""
                onChange={(e) => {
                  const p = data.presets.find((x: any) => x.id === e.target.value);
                  if (p) set("openai", { base_url: p.base_url, model: p.model, label: p.id === "custom" ? "" : p.label });
                }}
              >
                <option value="">выбрать…</option>
                {data.presets.map((p: any) => (
                  <option key={p.id} value={p.id}>
                    {p.label}
                  </option>
                ))}
              </select>
            </Field>
            <div className="grid2">
              <Field label="Адрес API (base URL)" hint="до /chat/completions, например https://api.openai.com/v1">
                <input value={form.openai.base_url || ""} onChange={(e) => set("openai", { base_url: e.target.value })} placeholder="https://…/v1" />
              </Field>
              <Field label="Модель">
                <input value={form.openai.model || ""} onChange={(e) => set("openai", { model: e.target.value })} placeholder="gpt-4o-mini" />
              </Field>
              <Field label="API-ключ" hint="передаётся как Authorization: Bearer; хранится зашифрованным">
                <SecretInput value={secrets.openai} onChange={(v) => setSecrets((s) => ({ ...s, openai: v }))} saved={cur("openai").api_key} placeholder="sk-…" />
              </Field>
              <Field label="Подпись" hint="как назвать провайдера в сообщениях об ошибках">
                <input value={form.openai.label || ""} onChange={(e) => set("openai", { label: e.target.value })} placeholder="DeepSeek" />
              </Field>
            </div>
          </div>
        )}

        <div className="row gap-s wrap llm-actions">
          <Btn onClick={() => run("test")} disabled={!!busy}>
            {busy === "test" ? "Проверяю…" : "Проверить соединение"}
          </Btn>
          <Btn kind="primary" onClick={() => run("save")} disabled={!!busy}>
            {busy === "save" ? "Сохраняю…" : "Сохранить и включить"}
          </Btn>
        </div>
        {test && (
          <div className={`alert ${test.ok ? "alert-ok" : "alert-error"}`} role="status">
            <strong>{test.ok ? "Модель отвечает" : "Не удалось получить ответ"}</strong>
            <span>
              {test.detail}
              {test.latency_ms ? ` · ${test.latency_ms} мс` : ""}
              {test.model ? ` · модель ${test.model}` : ""}
            </span>
          </div>
        )}
        {saved && (
          <div className="alert alert-ok" role="status">
            <strong>Сохранено</strong>
            <span>Следующие ответы чата и агентов (REST и MCP) генерирует {data.active === "none" ? "никто — ответ из фрагментов" : data.active}. Изменение записано в журнал аудита.</span>
          </div>
        )}
        <ErrorBox error={err} />
      </Card>
    </div>
  );
}
