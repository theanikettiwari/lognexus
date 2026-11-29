import React from "react";
import { api, useFetch, fmtNum, fmtTime } from "../api.js";
import { BarList, Card, Empty, ErrorNote, SeverityBadge, SEVERITY_BAR, Stat } from "../ui.jsx";

function Timeline({ data }) {
  if (!data.length) return <Empty>No events in the last 24 hours</Empty>;
  const max = Math.max(1, ...data.map((d) => d.total));
  return (
    <div>
      <div className="flex h-40 items-end gap-1">
        {data.map((d) => {
          const errs = d.errors || 0;
          return (
            <div key={d.bucket} className="group relative flex h-full flex-1 flex-col justify-end"
                 title={`${new Date(d.bucket).toLocaleString()}\n${d.total} events, ${errs} errors`}>
              <div className="w-full rounded-t bg-red-500" style={{ height: `${(errs / max) * 100}%` }} />
              <div className="w-full bg-nexus-500/70" style={{ height: `${((d.total - errs) / max) * 100}%` }} />
            </div>
          );
        })}
      </div>
      <div className="mt-2 flex justify-between text-xs text-slate-500">
        <span>{new Date(data[0].bucket).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>
        <span className="flex gap-3">
          <span><i className="mr-1 inline-block h-2 w-2 rounded-sm bg-nexus-500/70" />events</span>
          <span><i className="mr-1 inline-block h-2 w-2 rounded-sm bg-red-500" />errors</span>
        </span>
        <span>{new Date(data[data.length - 1].bucket).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>
      </div>
    </div>
  );
}

export default function Dashboard({ openEvent, goAlerts }) {
  const { data: s, error } = useFetch(api.stats, [], 10000);
  if (error && !s) return <ErrorNote error={error} />;
  if (!s) return <Empty>Loading…</Empty>;
  const sevTotal = Object.values(s.by_severity).reduce((a, b) => a + b, 0) || 1;

  return (
    <div className="space-y-4">
      <ErrorNote error={error} />
      {s.open_alerts > 0 && (
        <button onClick={goAlerts}
                className="flex w-full items-center justify-between rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-left text-red-300 hover:bg-red-500/20">
          <span className="font-semibold">⚠ {s.open_alerts} open alert{s.open_alerts > 1 ? "s" : ""} need attention</span>
          <span className="text-sm underline">View alerts →</span>
        </button>
      )}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Total events" value={fmtNum(s.total_events)} />
        <Stat label="Last 24 hours" value={fmtNum(s.events_24h)} tone="text-nexus-400" />
        <Stat label="Errors (24h)" value={fmtNum(s.errors_24h)} tone={s.errors_24h ? "text-red-400" : "text-emerald-400"} />
        <Stat label="Connected agents" value={fmtNum(s.agents)} />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Activity — last 24 hours" className="lg:col-span-2"><Timeline data={s.timeline} /></Card>
        <Card title="Severity mix">
          <div className="mb-3 flex h-3 overflow-hidden rounded">
            {Object.entries(s.by_severity).map(([k, v]) => (
              <div key={k} className={SEVERITY_BAR[k]} style={{ width: `${(v / sevTotal) * 100}%` }} title={`${k}: ${v}`} />
            ))}
          </div>
          <ul className="space-y-1.5 text-sm">
            {Object.entries(s.by_severity).map(([k, v]) => (
              <li key={k} className="flex items-center justify-between">
                <SeverityBadge severity={k} /><span className="tabular-nums text-slate-400">{fmtNum(v)}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <Card title="By operating system"><BarList items={s.by_os} /></Card>
        <Card title="Top hosts"><BarList items={s.top_hosts} color="bg-emerald-500" /></Card>
        <Card title="Top applications"><BarList items={s.top_applications} color="bg-violet-500" /></Card>
      </div>

      <Card title="Latest stored logs">
        {s.recent_events.length === 0 ? <Empty>No events stored yet. Run the agent or send demo events.</Empty> : (
          <ul className="divide-y divide-slate-800">
            {s.recent_events.map((e) => (
              <li key={e.event_id}>
                <button onClick={() => openEvent(e.event_id)}
                        className="flex w-full items-center gap-3 py-2 text-left text-sm hover:bg-slate-800/50">
                  <SeverityBadge severity={e.severity} />
                  <span className="w-40 shrink-0 text-xs text-slate-500">{fmtTime(e.timestamp)}</span>
                  <span className="w-28 shrink-0 truncate text-slate-400">{e.hostname}</span>
                  <span className="w-28 shrink-0 truncate text-slate-400">{e.application || e.source_type}</span>
                  <span className="truncate">{e.message}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
