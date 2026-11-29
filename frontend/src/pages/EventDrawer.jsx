import React, { useEffect } from "react";
import { api, useFetch, fmtTime } from "../api.js";
import { ErrorNote, SeverityBadge } from "../ui.jsx";

const FIELDS = ["event_id", "timestamp", "hostname", "operating_system", "source_type", "severity",
  "application", "received_at"];

export default function EventDrawer({ eventId, onClose, onFindNearby }) {
  const { data: e, error } = useFetch(() => api.log(eventId), [eventId]);
  useEffect(() => {
    const h = (ev) => ev.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose]);

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/60" onClick={onClose}>
      <aside className="h-full w-full max-w-xl overflow-y-auto border-l border-slate-700 bg-slate-950 p-5"
             onClick={(ev) => ev.stopPropagation()}>
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-lg font-semibold">Event details</h2>
          <button onClick={onClose} className="rounded px-2 py-1 text-slate-400 hover:bg-slate-800">✕</button>
        </div>
        <ErrorNote error={error} />
        {e && (
          <div className="space-y-4">
            <div className="flex items-center gap-3"><SeverityBadge severity={e.severity} />
              <span className="text-sm text-slate-400">{fmtTime(e.timestamp)}</span></div>
            <pre className="whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-900 p-3 font-mono text-sm">{e.message}</pre>
            <dl className="grid grid-cols-3 gap-y-2 text-sm">
              {FIELDS.map((k) => (
                <React.Fragment key={k}>
                  <dt className="text-slate-500">{k}</dt>
                  <dd className="col-span-2 break-all">{String(e[k] ?? "—")}</dd>
                </React.Fragment>
              ))}
            </dl>
            <div>
              <h3 className="mb-1 text-xs uppercase text-slate-500">metadata</h3>
              <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900 p-3 font-mono text-xs">{JSON.stringify(e.metadata, null, 2)}</pre>
            </div>
            <button onClick={() => onFindNearby(e)}
                    className="w-full rounded-md bg-nexus-600 py-2 text-sm font-semibold text-white hover:bg-nexus-500">
              Show other events on {e.hostname} around this time (±5 min)
            </button>
          </div>
        )}
      </aside>
    </div>
  );
}
