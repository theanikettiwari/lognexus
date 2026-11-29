import React, { useState } from "react";
import { api } from "../api.js";
import { Card, Empty, ErrorNote } from "../ui.jsx";

const EXAMPLES = [
  ["Errors per host", "SELECT hostname, COUNT(*) AS errors\nFROM events\nWHERE severity IN ('ERROR','CRITICAL')\nGROUP BY hostname\nORDER BY errors DESC;"],
  ["Latest 20 events", "SELECT timestamp, hostname, severity, application, message\nFROM events\nORDER BY timestamp DESC\nLIMIT 20;"],
  ["Failed logins", "SELECT timestamp, hostname, message\nFROM events\nWHERE message LIKE '%failed%' OR message LIKE '%Failed%'\nORDER BY timestamp DESC\nLIMIT 50;"],
  ["Events per hour", "SELECT substr(timestamp,1,13) AS hour, COUNT(*) AS events\nFROM events\nGROUP BY hour\nORDER BY hour DESC\nLIMIT 24;"],
];

export default function QueryPage() {
  const [sql, setSql] = useState(EXAMPLES[0][1]);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [running, setRunning] = useState(false);

  const run = async () => {
    setRunning(true); setError(null);
    try { setResult(await api.query(sql)); } catch (e) { setError(e); setResult(null); }
    setRunning(false);
  };

  return (
    <div className="space-y-4">
      <Card title="SQLite query"
            right={<span className="text-xs text-slate-500">Read-only · table <code>events</code> · max 500 rows</span>}>
        <div className="mb-2 flex flex-wrap gap-2">
          {EXAMPLES.map(([name, q]) => (
            <button key={name} onClick={() => setSql(q)}
                    className="rounded-full px-3 py-1 text-xs text-slate-400 ring-1 ring-inset ring-slate-700 hover:bg-slate-800">{name}</button>))}
        </div>
        <textarea value={sql} onChange={(e) => setSql(e.target.value)} rows={7} spellCheck={false}
                  onKeyDown={(e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") run(); }}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 p-3 font-mono text-sm outline-none focus:border-nexus-500" />
        <div className="mt-2 flex items-center gap-3">
          <button onClick={run} disabled={running}
                  className="rounded-md bg-nexus-600 px-4 py-2 text-sm font-semibold text-white hover:bg-nexus-500 disabled:opacity-50">
            {running ? "Running…" : "Run query"}</button>
          <span className="text-xs text-slate-500">Ctrl/⌘ + Enter</span>
        </div>
      </Card>

      {error && <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 font-mono text-sm text-red-300">{error.message}</div>}
      {result && (
        <Card title="Results" right={<span className="text-sm text-slate-400">{result.row_count} rows{result.truncated ? " (truncated)" : ""}</span>}>
          {result.rows.length === 0 ? <Empty>Query returned no rows.</Empty> : (
            <div className="max-h-[28rem] overflow-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="sticky top-0 bg-slate-900 text-slate-400">
                  <tr>{result.columns.map((c) => <th key={c} className="px-3 py-2">{c}</th>)}</tr></thead>
                <tbody className="divide-y divide-slate-800">
                  {result.rows.map((r, i) => (
                    <tr key={i}>{r.map((v, j) => <td key={j} className="max-w-md truncate px-3 py-1.5">{v === null ? <i className="text-slate-600">NULL</i> : String(v)}</td>)}</tr>))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}
