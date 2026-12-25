"use client";

import { useEffect, useState } from "react";
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, LineChart, Line } from "recharts";

const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

type Stat = {
  total_sessions: number;
  total_login_attempts: number;
  total_commands: number;
  top_countries: Array<{ country: string; count: number }>;
  recent_sessions: Array<{
    session_id: string;
    src_ip: string;
    country: string | null;
    start_time: string | null;
  }>;
};

export default function Dashboard() {
  const [stat, setStat] = useState<Stat | null>(null);
  const [loading, setLoading] = useState(true);
  const [selSession, setSelSession] = useState<string | null>(null);
  const [commands, setCommands] = useState<Array<{ command: string; timestamp: string | null }>>([]);

  useEffect(() => {
    fetch(`${API}/api/stats`)
      .then((r) => r.json())
      .then(setStat)
      .finally(() => setLoading(false));
  }, []);

  const top5 = stat?.top_countries?.slice(0, 5) ?? [];

  return (
    <div className="mx-auto w-full max-w-7xl px-4 py-8">
      <div className="mb-6 flex items-center justify-between">
        <h1 className="text-2xl font-bold tracking-tight">🛡️ Honeypot Dashboard</h1>
        <p className="text-zinc-400 text-sm">Real attacker telemetry from Cowrie SSH honeypot</p>
      </div>

      {loading ? (
        <p className="text-zinc-400">Loading attack data…</p>
      ) : (
        <div className="grid gap-4 md:grid-cols-3">
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
            <p className="text-xs text-zinc-500 uppercase tracking-wider font-semibold">Total Sessions</p>
            <p className="text-3xl font-bold">{stat?.total_sessions ?? 0}</p>
          </div>
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
            <p className="text-xs text-zinc-500 uppercase tracking-wider font-semibold">Login Attempts</p>
            <p className="text-3xl font-bold">{stat?.total_login_attempts ?? 0}</p>
          </div>
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
            <p className="text-xs text-zinc-500 uppercase tracking-wider font-semibold">Commands Captured</p>
            <p className="text-3xl font-bold">{stat?.total_commands ?? 0}</p>
          </div>
        </div>

        <div className="mt-8 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          <div className="col-span-2 md:col-span-1 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
            <h2 className="text-sm font-semibold mb-3">Top Attacker Countries</h2>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={top5}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="country" />
                  <YAxis />
                  <Tooltip />
                  <Bar dataKey="count" fill="#10b981" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
            <h2 className="text-sm font-semibold mb-3">Sessions Over Time</h2>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={stat?.recent_sessions?.reverse() ?? []}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="start_time" />
                  <YAxis />
                  <Tooltip />
                  <Line type="monotone" dataKey="src_ip" stroke="#ef4444" dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="col-span-2 md:col-span-1 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
            <h2 className="text-sm font-semibold mb-3">Recent Sessions</h2>
            <div className="space-y-2 max-h-64 overflow-y-auto">
              {stat?.recent_sessions?.slice(0, 10).map((s) => (
                <div
                  key={s.session_id}
                  className="cursor-pointer rounded-lg border border-zinc-800 bg-zinc-900 p-3 hover:border-emerald-500/50"
                  onClick={() => {
                    setSelSession(s.session_id);
                    fetch(`${API}/api/sessions/${s.session_id}/commands`)
                      .then((r) => r.json())
                      .then(setCommands);
                  }}
                >
                  <div className="flex justify-between text-xs">
                    <span className="font-mono text-zinc-300">{s.src_ip}</span>
                    <span className={s.country ? "text-emerald-400" : "text-zinc-500"}>
                      {s.country ?? "UNKNOWN"}
                    </span>
                  </div>
                  <div className="text-[10px] text-zinc-500 mt-0.5">
                    {s.session_id.slice(0, 12)}…
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {selSession && (
          <div className="mt-8 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
            <h2 className="text-sm font-semibold mb-3">
              Commands — {selSession.slice(0, 12)}…
              <button
                onClick={() => setSelSession(null)}
                className="ml-2 text-xs text-zinc-500 hover:text-white"
              >
                Close
              </button>
            </h2>
            <div className="max-h-64 overflow-y-auto font-mono text-xs text-zinc-300 space-y-1">
              {commands.length === 0 ? (
                <p className="text-zinc-500">No commands captured.</p>
              ) : (
                commands.map((c, i) => (
                  <div key={i} className="border-b border-zinc-800 pb-1">
                    {c.timestamp?.slice(11, 19)}&nbsp;{c.command}
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
