import React, { useState } from "react";
import { api, useFetch, fmtTime } from "../api.js";
import { AlertBadge, Card, Empty, ErrorNote } from "../ui.jsx";

const blank = { name: "", patterns: "", min_severity: "", threshold: 5, window_seconds: 60, alert_severity: "medium" };

function RuleForm({ onCreated }) {
  const [f, setF] = useState(blank);
  const [err, setErr] = useState("");
  const set = (k) => (e) => setF((x) => ({ ...x, [k]: e.target.value }));
  const input = "mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1.5 text-sm";
  const submit = async (e) => {
    e.preventDefault(); setErr("");
    try {
      await api.createRule({
        ...f, threshold: Number(f.threshold), window_seconds: Number(f.window_seconds),
        patterns: f.patterns.split(",").map((p) => p.trim()).filter(Boolean),
        min_severity: f.min_severity || null,
      });
      setF(blank); onCreated();
    } catch (x) { setErr(x.message); }
  };
  return (
    <form onSubmit={submit} className="mt-3 grid gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3 sm:grid-cols-2 lg:grid-cols-3">
      <label className="text-xs text-slate-400 sm:col-span-2 lg:col-span-3">Rule name
        <input className={input} value={f.name} onChange={set("name")} placeholder="e.g. Disk almost full" /></label>
      <label className="text-xs text-slate-400 sm:col-span-2">Message contains (comma separated, any one matches)
        <input className={input} value={f.patterns} onChange={set("patterns")} placeholder="low disk, no space left" /></label>
      <label className="text-xs text-slate-400">Minimum severity (optional)
        <select className={input} value={f.min_severity} onChange={set("min_severity")}>
          <option value="">Any</option>{["INFO", "WARNING", "ERROR", "CRITICAL"].map((s) => <option key={s}>{s}</option>)}</select></label>
      <label className="text-xs text-slate-400">Number of events
        <input type="number" min="1" className={input} value={f.threshold} onChange={set("threshold")} /></label>
      <label className="text-xs text-slate-400">Within (seconds)
        <input type="number" min="1" className={input} value={f.window_seconds} onChange={set("window_seconds")} /></label>
      <label className="text-xs text-slate-400">Alert level
        <select className={input} value={f.alert_severity} onChange={set("alert_severity")}>
          {["low", "medium", "high", "critical"].map((s) => <option key={s}>{s}</option>)}</select></label>
      {err && <div className="text-sm text-red-300 sm:col-span-2 lg:col-span-3">{err}</div>}
      <div className="sm:col-span-2 lg:col-span-3">
        <button className="rounded-md bg-nexus-600 px-4 py-2 text-sm font-semibold text-white hover:bg-nexus-500">Add rule</button></div>
    </form>
  );
}

export default function Alerts({ isAdmin, openEvent }) {
  const [status, setStatus] = useState("open");
  const [showForm, setShowForm] = useState(false);
  const { data, error, reload } = useFetch(() => api.alerts(status), [status], 5000);
  const rules = useFetch(api.rules, []);
  const act = (fn) => async () => { try { await fn(); } catch { /* shown on next refresh */ } reload(); rules.reload(); };

  return (
    <div className="space-y-4">
      <ErrorNote error={error} />
      <Card title="Alerts"
            right={<div className="flex gap-1">
              {["open", ""].map((s) => (
                <button key={s || "all"} onClick={() => setStatus(s)}
                        className={`rounded-full px-3 py-1 text-xs ring-1 ring-inset ${status === s ? "bg-nexus-600 text-white ring-nexus-500" : "text-slate-400 ring-slate-700"}`}>
                  {s ? "Open" : "All"}</button>))}
            </div>}>
        {!data ? <Empty>Loading…</Empty> : data.items.length === 0 ? (
          <Empty>{status ? "No open alerts. All clear ✅" : "No alerts yet."}</Empty>
        ) : (
          <ul className="divide-y divide-slate-800">
            {data.items.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-3 py-3 text-sm">
                <AlertBadge severity={a.severity} />
                <div className="min-w-0 flex-1">
                  <div className="font-medium">{a.rule_name} <span className="text-slate-500">· {a.hostname}</span></div>
                  <div className="text-slate-400">{a.message}</div>
                  <div className="text-xs text-slate-500">
                    {fmtTime(a.first_event_ts)} → {fmtTime(a.last_event_ts)}
                    {a.status === "acknowledged" && ` · acknowledged by ${a.acknowledged_by}`}
                  </div>
                </div>
                {a.sample_event_id && (
                  <button onClick={() => openEvent(a.sample_event_id)}
                          className="rounded border border-slate-700 px-2 py-1 text-xs hover:bg-slate-800">View first event</button>)}
                {a.status === "open" && isAdmin && (
                  <button onClick={act(() => api.ackAlert(a.id))}
                          className="rounded bg-emerald-600 px-3 py-1 text-xs font-semibold text-white hover:bg-emerald-500">Acknowledge</button>)}
                {a.status === "open" && !isAdmin && <span className="text-xs text-amber-300">open</span>}
              </li>
            ))}
          </ul>
        )}
      </Card>

      <Card title="Alert rules"
            right={isAdmin && <button onClick={() => setShowForm((v) => !v)}
                                      className="rounded-md border border-slate-700 px-3 py-1 text-xs hover:bg-slate-800">{showForm ? "Close" : "+ New rule"}</button>}>
        {showForm && <RuleForm onCreated={() => { setShowForm(false); rules.reload(); reload(); }} />}
        <ul className="mt-3 divide-y divide-slate-800">
          {(rules.data || []).map((r) => (
            <li key={r.id} className="flex flex-wrap items-center gap-3 py-3 text-sm">
              <AlertBadge severity={r.alert_severity} />
              <div className="min-w-0 flex-1">
                <div className={`font-medium ${r.enabled ? "" : "text-slate-500 line-through"}`}>{r.name}</div>
                <div className="text-xs text-slate-400">
                  {r.threshold} event(s) within {r.window_seconds}s per host
                  {r.patterns.length > 0 && <> · contains: {r.patterns.join(" / ")}</>}
                  {r.min_severity && <> · severity ≥ {r.min_severity}</>}
                </div>
              </div>
              {isAdmin ? (
                <div className="flex gap-2">
                  <button onClick={act(() => api.setRuleEnabled(r.id, !r.enabled))}
                          className="rounded border border-slate-700 px-2 py-1 text-xs hover:bg-slate-800">{r.enabled ? "Disable" : "Enable"}</button>
                  <button onClick={() => window.confirm(`Delete rule "${r.name}"?`) && act(() => api.deleteRule(r.id))()}
                          className="rounded border border-red-500/40 px-2 py-1 text-xs text-red-300 hover:bg-red-500/10">Delete</button>
                </div>
              ) : <span className="text-xs text-slate-500">{r.enabled ? "enabled" : "disabled"}</span>}
            </li>
          ))}
        </ul>
        {!isAdmin && <p className="mt-3 text-xs text-slate-500">Viewer accounts can see alerts and rules but cannot change them.</p>}
      </Card>
    </div>
  );
}
