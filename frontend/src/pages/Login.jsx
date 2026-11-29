import React, { useState } from "react";
import { api, session } from "../api.js";

export default function Login({ onLogin }) {
  const [registering, setRegistering] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true); setError("");
    try {
      if (registering && password !== confirmPassword) {
        throw new Error("Passwords do not match.");
      }
      const s = registering
        ? await api.register(username, password)
        : await api.login(username, password);
      session.set(s);
      onLogin(s);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const field = "mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm outline-none focus:border-nexus-500";
  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <form onSubmit={submit} className="w-full max-w-sm rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="mb-1 text-center text-3xl font-extrabold tracking-wider">LOG <span className="text-nexus-400">NEXUS</span></div>
        <p className="mb-6 text-center text-sm text-slate-400">
          {registering ? "Create a viewer account to access logs and alerts" : "Sign in to view logs and alerts"}
        </p>
        <label className="block text-sm text-slate-300">Username
          <input className={field} value={username} onChange={(e) => setUsername(e.target.value)}
                 autoFocus autoComplete="username" minLength={registering ? 3 : undefined}
                 maxLength={registering ? 32 : 64} required /></label>
        <label className="mt-4 block text-sm text-slate-300">
          Password{registering && <span className="text-slate-500"> (at least 12 characters)</span>}
          <input className={field} type="password" value={password} onChange={(e) => setPassword(e.target.value)}
                 autoComplete={registering ? "new-password" : "current-password"}
                 minLength={registering ? 12 : undefined} maxLength={200} required /></label>
        {registering && (
          <label className="mt-4 block text-sm text-slate-300">Confirm password
            <input className={field} type="password" value={confirmPassword}
                   onChange={(e) => setConfirmPassword(e.target.value)}
                   autoComplete="new-password" minLength={12} maxLength={200} required /></label>
        )}
        {error && <div className="mt-4 rounded-md border border-red-500/40 bg-red-500/10 p-2 text-sm text-red-300">{error}</div>}
        <button disabled={busy || !username || !password || (registering && !confirmPassword)}
                className="mt-6 w-full rounded-md bg-nexus-600 py-2 font-semibold text-white hover:bg-nexus-500 disabled:opacity-50">
          {busy ? "Please wait…" : registering ? "Create viewer account" : "Sign in"}</button>
        <p className="mt-4 text-center text-sm text-slate-400">
          {registering ? "Already have an account?" : "Need an account?"}{" "}
          <button type="button" onClick={() => {
            setRegistering((value) => !value);
            setError("");
            setPassword("");
            setConfirmPassword("");
          }} className="font-medium text-nexus-400 hover:text-nexus-300">
            {registering ? "Sign in" : "Create one"}
          </button>
        </p>
      </form>
    </div>
  );
}
