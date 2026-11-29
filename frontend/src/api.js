import { useCallback, useEffect, useState } from "react";

const KEY = "lognexus_session";
export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/+$/, "");

/** Logged-in session ({token, username, role}), kept in this browser only. */
export const session = {
  get() { try { return JSON.parse(localStorage.getItem(KEY)); } catch { return null; } },
  set(s) { try { localStorage.setItem(KEY, JSON.stringify(s)); } catch { /* storage blocked */ } },
  clear() { try { localStorage.removeItem(KEY); } catch { /* storage blocked */ } },
};

async function request(path, options = {}) {
  const s = session.get();
  const headers = { ...(options.headers || {}), ...(s ? { Authorization: `Bearer ${s.token}` } : {}) };
  const res = await fetch(`${API_BASE_URL}${path}`, { ...options, headers });
  const body = await res.json().catch(() => ({}));
  if (res.status === 401 && !path.includes("/auth/login")) {
    session.clear();
    window.dispatchEvent(new Event("lognexus-logout"));
  }
  if (!res.ok) throw new Error(body.detail || `Request failed (${res.status})`);
  return body;
}

const json = (method, data) => ({
  method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(data),
});

export const api = {
  login: (username, password) => request("/api/auth/login", json("POST", { username, password })),
  register: (username, password) => request("/api/auth/register", json("POST", { username, password })),
  devices: () => request("/api/devices"),
  createDevice: (name) => request("/api/devices", json("POST", { name })),
  revokeDevice: (id) => request(`/api/devices/${encodeURIComponent(id)}`, { method: "DELETE" }),
  alerts: (status = "") => request(`/api/alerts${status ? `?status=${status}` : ""}`),
  ackAlert: (id) => request(`/api/alerts/${id}/ack`, { method: "POST" }),
  rules: () => request("/api/rules"),
  createRule: (rule) => request("/api/rules", json("POST", rule)),
  setRuleEnabled: (id, enabled) => request(`/api/rules/${id}/enabled`, json("POST", { enabled })),
  deleteRule: (id) => request(`/api/rules/${id}`, { method: "DELETE" }),
  stats: () => request("/api/stats"),
  sources: () => request("/api/sources"),
  filters: () => request("/api/filters"),
  logs: (params) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (Array.isArray(v)) v.forEach((x) => qs.append(k, x));
      else if (v !== "" && v != null) qs.set(k, v);
    });
    return request(`/api/logs?${qs}`);
  },
  log: (id) => request(`/api/logs/${encodeURIComponent(id)}`),
  query: (sql) =>
    request("/api/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sql }),
    }),
};

/** Fetch on mount (and every `refreshMs`), exposing {data, error, loading, reload}. */
export function useFetch(fn, deps = [], refreshMs = 0) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const load = useCallback(() => {
    fn()
      .then((data) => setState({ data, error: null, loading: false }))
      .catch((error) => setState((s) => ({ ...s, error, loading: false })));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => {
    load();
    if (!refreshMs) return;
    const t = setInterval(load, refreshMs);
    return () => clearInterval(t);
  }, [load, refreshMs]);
  return { ...state, reload: load };
}

export const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString() : "—");
export const fmtNum = (n) => (n ?? 0).toLocaleString();
