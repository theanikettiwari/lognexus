import React, { useState } from "react";
import { API_BASE_URL, api, useFetch, fmtNum, fmtTime } from "../api.js";
import { Card, Empty, ErrorNote } from "../ui.jsx";

function ago(seconds) {
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

export default function Sources({ isAdmin }) {
  const { data: sources, error: sourcesError } = useFetch(api.sources, [], 5000);
  const { data: devices, error: devicesError, reload: reloadDevices } = useFetch(api.devices, [], 5000);
  const [deviceName, setDeviceName] = useState("");
  const [serverUrl, setServerUrl] = useState(() =>
    import.meta.env.VITE_AGENT_SERVER_URL || API_BASE_URL || window.location.origin);
  const [createdDevice, setCreatedDevice] = useState(null);
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);
  const online = (sources || []).filter((s) => s.status === "online").length;
  const configText = createdDevice ? JSON.stringify({
    server_url: serverUrl.replace(/\/+$/, ""),
    agent_id: createdDevice.agent_id,
    api_key: createdDevice.api_key,
    interval_seconds: 10,
    batch_size: 200,
    state_file: `agent_state_${createdDevice.agent_id.slice(0, 8)}.json`,
  }, null, 2) : "";

  const addDevice = async (e) => {
    e.preventDefault();
    setBusy(true);
    setActionError("");
    try {
      const device = await api.createDevice(deviceName);
      setCreatedDevice(device);
      setDeviceName("");
      reloadDevices();
    } catch (error) {
      setActionError(error.message);
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (device) => {
    if (!window.confirm(`Revoke ingestion access for "${device.name}"? Existing logs will be kept.`)) return;
    setActionError("");
    try {
      await api.revokeDevice(device.agent_id);
      reloadDevices();
    } catch (error) {
      setActionError(error.message);
    }
  };

  const copyConfig = async () => {
    try {
      await navigator.clipboard.writeText(configText);
      setActionError("");
    } catch (error) {
      setActionError(`Could not copy the config: ${error.message}`);
    }
  };

  return (
    <div className="space-y-4">
      <Card title="Register a device">
        <p className="text-sm text-slate-400">
          Create one device entry per computer. Its key is shown once; keep its config private.
          For another computer, use the server's reachable LAN address, not localhost.
        </p>
        <form onSubmit={addDevice} className="mt-3 grid gap-3 sm:grid-cols-2">
          <label className="text-xs text-slate-400">Device name
            <input value={deviceName} onChange={(e) => setDeviceName(e.target.value)}
                 maxLength={100} required placeholder="Device name, e.g. Work laptop"
                 className="mt-1 block w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm" />
          </label>
          <label className="text-xs text-slate-400">Server address reachable from the device
            <input type="url" value={serverUrl} onChange={(e) => setServerUrl(e.target.value)}
                   required placeholder="http://192.168.1.20:8001"
                   className="mt-1 block w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm" />
          </label>
          <button disabled={busy} className="justify-self-start rounded-md bg-nexus-600 px-4 py-2 text-sm font-semibold text-white hover:bg-nexus-500 disabled:opacity-50">
            {busy ? "Creating…" : "Create device key"}
          </button>
        </form>
        {actionError && <p className="mt-3 text-sm text-red-300">{actionError}</p>}
        {createdDevice && (
          <div className="mt-4 rounded-lg border border-amber-500/30 bg-amber-500/5 p-3">
            <p className="text-sm font-semibold text-amber-200">
              Copy this config now. The key is only shown once.
            </p>
            <pre className="mt-2 overflow-x-auto rounded bg-slate-950 p-3 text-xs">{configText}</pre>
            <button type="button" onClick={copyConfig}
                    className="mt-2 rounded border border-slate-700 px-3 py-1.5 text-xs hover:bg-slate-800">
              Copy agent config
            </button>
            <p className="mt-2 text-xs text-slate-400">
              Save it as a separate JSON file under <code>agent</code>, then run:
              {" "}<code>python agent.py --config your-device-config.json</code>
            </p>
          </div>
        )}
      </Card>

      <Card title="Registered devices">
        <ErrorNote error={devicesError} />
        {!devices ? <Empty>Loading devices…</Empty> : devices.length === 0 ? (
          <Empty>No devices registered yet. Create one above to connect an agent.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase text-slate-500">
                <tr>{[...(isAdmin ? ["Owner"] : []), "Device", "Host", "Status", "Last seen", "Events", ""].map((h) => (
                  <th key={h} className="px-3 py-2 font-medium">{h}</th>))}</tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {devices.map((d) => (
                  <tr key={d.agent_id} className="hover:bg-slate-800/40">
                    {isAdmin && <td className="px-3 py-2 text-slate-400">{d.owner_username}</td>}
                    <td className="px-3 py-2 font-medium">{d.name}</td>
                    <td className="px-3 py-2">{d.hostname || "Not connected yet"}</td>
                    <td className="px-3 py-2 capitalize">{d.status}</td>
                    <td className="px-3 py-2 text-slate-400">
                      {d.seconds_since_seen == null ? "—" : ago(d.seconds_since_seen)}
                    </td>
                    <td className="px-3 py-2 tabular-nums">{fmtNum(d.events_received)}</td>
                    <td className="px-3 py-2">
                      {!d.revoked_at && (
                        <button onClick={() => revoke(d)}
                                className="rounded border border-red-500/40 px-2 py-1 text-xs text-red-300 hover:bg-red-500/10">
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title="Connected sources"
            right={<span className="text-sm text-slate-400">{online} of {(sources || []).length} online</span>}>
        <ErrorNote error={sourcesError} />
        {!sources ? <Empty>Loading sources…</Empty> : sources.length === 0 ? (
          <Empty>No connected agents yet. Start an agent using a registered device config.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase text-slate-500">
                <tr>{[...(isAdmin ? ["Owner"] : []), "Status", "Host", "OS", "Collection", "Last seen", "Events", "Agent"].map((h) => (
                  <th key={h} className="px-3 py-2 font-medium">{h}</th>))}</tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {sources.map((s) => (
                  <tr key={s.agent_id} className="hover:bg-slate-800/40">
                    {isAdmin && <td className="px-3 py-2 text-slate-400">{s.owner_username}</td>}
                    <td className="px-3 py-2">
                      <span className="inline-flex items-center gap-2">
                        <i className={`h-2.5 w-2.5 rounded-full ${s.status === "online" ? "bg-emerald-400" : "bg-slate-600"}`} />
                        {s.status}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-medium">{s.hostname}</td>
                    <td className="px-3 py-2">{s.operating_system}</td>
                    <td className="px-3 py-2 capitalize">{s.collection_state}</td>
                    <td className="px-3 py-2" title={fmtTime(s.last_seen)}>{ago(s.seconds_since_seen)}</td>
                    <td className="px-3 py-2 tabular-nums">{fmtNum(s.last_event_count)}</td>
                    <td className="px-3 py-2 text-slate-500">v{s.agent_version || "?"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
