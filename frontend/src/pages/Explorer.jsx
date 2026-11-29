import React, { useEffect, useState } from "react";
import { api, useFetch, fmtNum, fmtTime } from "../api.js";
import { Card, Empty, ErrorNote, SeverityBadge } from "../ui.jsx";

const PAGE = 50;
const initial = { q: "", severity: [], hostname: "", operating_system: "", source_type: "", start: "", end: "" };

function Select({ label, value, onChange, options }) {
  return (
    <label className="text-xs text-slate-400">
      {label}
      <select value={value} onChange={(e) => onChange(e.target.value)}
              className="mt-1 block w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1.5 text-sm text-slate-200">
        <option value="">All</option>
        {options.map((o) => <option key={o}>{o}</option>)}
      </select>
    </label>
  );
}

const toIso = (local) => (local ? new Date(local).toISOString() : "");

export default function Explorer({ openEvent, preset = {} }) {
  const [f, setF] = useState({ ...initial, ...preset });
  const [draftQ, setDraftQ] = useState("");
  const [sort, setSort] = useState({ col: "timestamp", order: "desc" });
  const [offset, setOffset] = useState(0);
  const { data: opts } = useFetch(api.filters, []);
  const { data, error, loading } = useFetch(
    () => api.logs({ ...f, start: toIso(f.start), end: toIso(f.end), sort: sort.col, order: sort.order, limit: PAGE, offset }),
    [JSON.stringify(f), sort.col, sort.order, offset], 10000);

  useEffect(() => setOffset(0), [JSON.stringify(f), sort.col, sort.order]);
  const set = (k) => (v) => setF((x) => ({ ...x, [k]: v }));
  const toggleSev = (s) => setF((x) => ({
    ...x, severity: x.severity.includes(s) ? x.severity.filter((y) => y !== s) : [...x.severity, s] }));
  const sortBy = (col) => setSort((s) => ({ col, order: s.col === col && s.order === "desc" ? "asc" : "desc" }));
  const arrow = (col) => (sort.col === col ? (sort.order === "desc" ? " ▼" : " ▲") : "");

  const total = data?.total ?? 0;
  return (
    <div className="space-y-4">
      <Card>
        <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); set("q")(draftQ); }}>
          <input value={draftQ} onChange={(e) => setDraftQ(e.target.value)}
                 placeholder="Search message, application, host, metadata…"
                 className="flex-1 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm outline-none focus:border-nexus-500" />
          <button className="rounded-md bg-nexus-600 px-4 py-2 text-sm font-semibold text-white hover:bg-nexus-500">Search</button>
          <button type="button" onClick={() => { setF(initial); setDraftQ(""); }}
                  className="rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800">Reset</button>
        </form>
        <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <Select label="Host" value={f.hostname} onChange={set("hostname")} options={opts?.hostnames || []} />
          <Select label="Operating system" value={f.operating_system} onChange={set("operating_system")} options={opts?.operating_systems || []} />
          <Select label="Source type" value={f.source_type} onChange={set("source_type")} options={opts?.source_types || []} />
          <label className="text-xs text-slate-400">From
            <input type="datetime-local" value={f.start} onChange={(e) => set("start")(e.target.value)}
                   className="mt-1 block w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1.5 text-sm text-slate-200" /></label>
          <label className="text-xs text-slate-400">To
            <input type="datetime-local" value={f.end} onChange={(e) => set("end")(e.target.value)}
                   className="mt-1 block w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1.5 text-sm text-slate-200" /></label>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-xs text-slate-400">Severity:</span>
          {(opts?.severities || []).map((s) => (
            <button key={s} onClick={() => toggleSev(s)}
                    className={`rounded-full px-3 py-1 text-xs ring-1 ring-inset ${f.severity.includes(s)
                      ? "bg-nexus-600 text-white ring-nexus-500" : "text-slate-400 ring-slate-700 hover:bg-slate-800"}`}>{s}</button>
          ))}
        </div>
      </Card>

      <ErrorNote error={error} />
      <Card title="Log events" right={<span className="text-sm text-slate-400">{loading ? "…" : `${fmtNum(total)} matches`}</span>}>
        {data && data.items.length === 0 ? <Empty>No events match these filters.</Empty> : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase text-slate-500">
                <tr>
                  {[["timestamp", "Time"], ["severity", "Severity"], ["hostname", "Host"], ["application", "Application"]].map(([c, l]) => (
                    <th key={c} onClick={() => sortBy(c)} className="cursor-pointer select-none px-3 py-2 font-medium hover:text-slate-300">{l}{arrow(c)}</th>))}
                  <th className="px-3 py-2 font-medium">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {(data?.items || []).map((e) => (
                  <tr key={e.event_id} onClick={() => openEvent(e.event_id)} className="cursor-pointer hover:bg-slate-800/50">
                    <td className="whitespace-nowrap px-3 py-2 text-xs text-slate-400">{fmtTime(e.timestamp)}</td>
                    <td className="px-3 py-2"><SeverityBadge severity={e.severity} /></td>
                    <td className="px-3 py-2">{e.hostname}</td>
                    <td className="px-3 py-2 text-slate-400">{e.application}</td>
                    <td className="max-w-xl truncate px-3 py-2 font-mono text-xs">{e.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="mt-3 flex items-center justify-between text-sm text-slate-400">
          <span>{total ? `${offset + 1}–${Math.min(offset + PAGE, total)} of ${fmtNum(total)}` : ""}</span>
          <div className="flex gap-2">
            <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}
                    className="rounded border border-slate-700 px-3 py-1 disabled:opacity-30">Prev</button>
            <button disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}
                    className="rounded border border-slate-700 px-3 py-1 disabled:opacity-30">Next</button>
          </div>
        </div>
      </Card>
    </div>
  );
}
