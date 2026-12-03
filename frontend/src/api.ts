import { useCallback, useEffect, useState } from "react";

export class ApiError extends Error {
  status: number;
  detail: any;
  constructor(status: number, detail: any) {
    super(typeof detail === "string" ? detail : JSON.stringify(detail));
    this.status = status;
    this.detail = detail;
  }
}

export type CallOpts = {
  method?: string;
  body?: any;
  key?: string;
  onBehalf?: string;
  form?: FormData;
};

export async function call<T = any>(path: string, opts: CallOpts = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (opts.key) headers["X-API-Key"] = opts.key;
  if (opts.onBehalf) headers["X-On-Behalf-Of"] = opts.onBehalf;
  headers["X-Client-Id"] = "rag-hub-web";
  let body: BodyInit | undefined;
  if (opts.form) body = opts.form;
  else if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  const r = await fetch(path, { method: opts.method || (body ? "POST" : "GET"), headers, body });
  const text = await r.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!r.ok) throw new ApiError(r.status, data?.detail ?? data ?? r.statusText);
  return data as T;
}

/** Загрузка данных с перезапросом; reload() — повторить. */
export function useLoad<T = any>(fn: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | Error | null>(null);
  const [loading, setLoading] = useState(true);
  const load = useCallback(() => {
    setLoading(true);
    return fn()
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e) => setError(e))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => {
    load();
  }, [load]);
  return { data, error, loading, reload: load, setData };
}

// ---------- Профили консоли ----------

export type Profile = { id: string; label: string; hint: string };

export const PROFILES: Profile[] = [
  { id: "admin", label: "Администратор платформы", hint: "источники, роли, правила — без доступа к содержимому" },
  { id: "secops", label: "ИБ-специалист", hint: "маскирование, политики, аудит" },
  { id: "owner", label: "Владелец знаний", hint: "источники, каталог, качество индексации" },
  { id: "custom", label: "Свой ключ", hint: "любой выданный API-ключ" },
];

export type Settings = {
  profile: string;
  adminKey: string;
  customKey: string;
  agentKey: string;
};

const LS = "raghub.settings.v1";
export const DEFAULT_SETTINGS: Settings = {
  profile: "admin",
  adminKey: "rh_admin_change_me",
  customKey: "",
  agentKey: "rh_demo_assistant",
};

export function loadSettings(): Settings {
  try {
    return { ...DEFAULT_SETTINGS, ...JSON.parse(localStorage.getItem(LS) || "{}") };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function saveSettings(s: Settings) {
  localStorage.setItem(LS, JSON.stringify(s));
}

export function consoleKey(s: Settings): string {
  switch (s.profile) {
    case "secops":
      return "rh_demo_secops";
    case "owner":
      return "rh_demo_owner";
    case "custom":
      return s.customKey;
    default:
      return s.adminKey;
  }
}

export const CLASSIFICATIONS = ["public", "internal", "confidential", "secret"];
export const CLASS_LABEL: Record<string, string> = {
  public: "публичный",
  internal: "внутренний",
  confidential: "конфиденциальный",
  secret: "секретный",
};

export function fmtDate(v?: string | null) {
  if (!v) return "—";
  const d = new Date(v.endsWith("Z") || v.includes("+") ? v : v + "Z");
  return d.toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}
