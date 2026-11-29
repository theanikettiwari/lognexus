import React, { useEffect, useState } from "react";
import { api, session, useFetch } from "./api.js";
import Dashboard from "./pages/Dashboard.jsx";
import Sources from "./pages/Sources.jsx";
import Explorer from "./pages/Explorer.jsx";
import QueryPage from "./pages/QueryPage.jsx";
import Alerts from "./pages/Alerts.jsx";
import Login from "./pages/Login.jsx";
import EventDrawer from "./pages/EventDrawer.jsx";

function localInput(d) {
  const p = new Date(d.getTime() - d.getTimezoneOffset() * 60000);
  return p.toISOString().slice(0, 16);
}

function Main({ user, onLogout }) {
  const isAdmin = user.role === "admin";
  const [tab, setTab] = useState("dashboard");
  const [eventId, setEventId] = useState(null);
  const [explorerKey, setExplorerKey] = useState(0);
  const [explorerPreset, setExplorerPreset] = useState({});
  const { data: openAlerts } = useFetch(() => api.alerts("open"), [], 5000);
  const openCount = openAlerts?.open_count || 0;

  // "Events around this time": jump to Explorer filtered on the host and a ±5 minute window
  const findNearby = (e) => {
    const t = new Date(e.timestamp).getTime();
    setExplorerPreset({
      hostname: e.hostname,
      start: localInput(new Date(t - 5 * 60000)),
      end: localInput(new Date(t + 5 * 60000)),
    });
    setExplorerKey((k) => k + 1);
    setEventId(null);
    setTab("explorer");
  };

  const tabs = [
    ["dashboard", "Dashboard"], ["sources", "Integrated Sources"], ["explorer", "Log Explorer"],
    ["alerts", "Alerts"], ...(isAdmin ? [["query", "Query"]] : []),
  ];

  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-800 bg-slate-950/80 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-8 gap-y-2 px-4 py-3">
          <div className="text-xl font-extrabold tracking-wider">LOG <span className="text-nexus-400">NEXUS</span></div>
          <nav className="flex flex-wrap gap-1">
            {tabs.map(([id, label]) => (
              <button key={id} onClick={() => setTab(id)}
                      className={`flex items-center gap-2 rounded-md px-3 py-1.5 text-sm ${tab === id
                        ? "bg-nexus-600 text-white" : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"}`}>
                {label}
                {id === "alerts" && openCount > 0 && (
                  <span className="rounded-full bg-red-500 px-1.5 text-xs font-bold text-white">{openCount}</span>)}
              </button>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-3 text-sm">
            <span className="text-slate-400">{user.username} <span className="rounded bg-slate-800 px-1.5 py-0.5 text-xs">{user.role}</span></span>
            <button onClick={onLogout} className="rounded-md border border-slate-700 px-3 py-1 hover:bg-slate-800">Logout</button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-4 py-6">
        {tab === "dashboard" && <Dashboard openEvent={setEventId} goAlerts={() => setTab("alerts")} />}
        {tab === "sources" && <Sources isAdmin={isAdmin} />}
        {tab === "explorer" && <Explorer key={explorerKey} openEvent={setEventId} preset={explorerPreset} />}
        {tab === "alerts" && <Alerts isAdmin={isAdmin} openEvent={setEventId} />}
        {tab === "query" && isAdmin && <QueryPage />}
      </main>
      {eventId && <EventDrawer eventId={eventId} onClose={() => setEventId(null)} onFindNearby={findNearby} />}
    </div>
  );
}

export default function App() {
  const [user, setUser] = useState(() => session.get());
  useEffect(() => {
    const out = () => setUser(null);   // fired by api.js when the server says 401
    window.addEventListener("lognexus-logout", out);
    return () => window.removeEventListener("lognexus-logout", out);
  }, []);
  if (!user) return <Login onLogin={setUser} />;
  return <Main user={user} onLogout={() => { session.clear(); setUser(null); }} />;
}
