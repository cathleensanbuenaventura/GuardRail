import { useEffect, useState } from "react";
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell,
} from "recharts";
import { ScanSearch, FileWarning, Files, ShieldAlert } from "lucide-react";
import StatsCard from "../components/StatsCard";
import { api } from "../api";

const PIE_COLORS = {
  clean: "#6b7280",
  low: "#3b82f6",
  medium: "#eab308",
  high: "#f97316",
  critical: "#ef4444",
};

export default function Dashboard() {
  const [stats, setStats] = useState(null);

  useEffect(() => {
    api.getStats().then(setStats).catch(console.error);
  }, []);

  if (!stats) return <p className="text-gray-500">Loading...</p>;

  const sevData = Object.entries(stats.severity_breakdown).map(([name, value]) => ({
    name,
    value,
  }));

  return (
    <div className="space-y-6 max-w-6xl">
      <h1 className="text-xl font-bold">Dashboard</h1>

      {/* Stat cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatsCard icon={ScanSearch} label="Total Scans" value={stats.total_scans} />
        <StatsCard
          icon={FileWarning}
          label="Total Findings"
          value={stats.total_findings}
          color="text-red-400"
        />
        <StatsCard icon={Files} label="Files Scanned" value={stats.total_files_scanned} />
        <StatsCard
          icon={ShieldAlert}
          label="Top Risk"
          value={stats.top_rules[0]?.name ?? "None"}
          color="text-yellow-400"
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Severity pie chart */}
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-gray-400 mb-4">
            Severity Breakdown
          </h2>
          {sevData.length === 0 ? (
            <p className="text-gray-600 text-sm">No scans yet</p>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <PieChart>
                <Pie
                  data={sevData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={50}
                  outerRadius={80}
                  paddingAngle={3}
                  label={({ name, value }) => `${name}: ${value}`}
                >
                  {sevData.map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={PIE_COLORS[entry.name] || "#6b7280"}
                    />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>

        {/* Top rules bar chart */}
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-gray-400 mb-4">
            Top Triggered Rules
          </h2>
          {stats.top_rules.length === 0 ? (
            <p className="text-gray-600 text-sm">No findings yet</p>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={stats.top_rules} layout="vertical">
                <XAxis type="number" stroke="#4b5563" />
                <YAxis
                  dataKey="name"
                  type="category"
                  width={140}
                  tick={{ fill: "#9ca3af", fontSize: 12 }}
                />
                <Tooltip />
                <Bar dataKey="count" fill="#10b981" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Trend line */}
      {stats.trend.length > 0 && (
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-gray-400 mb-4">
            Recent Scan Findings
          </h2>
          <ResponsiveContainer width="100%" height={180}>
            <BarChart data={stats.trend}>
              <XAxis dataKey="date" hide />
              <YAxis stroke="#4b5563" />
              <Tooltip
                labelFormatter={(v) => new Date(v).toLocaleString()}
                contentStyle={{ background: "#111827", border: "1px solid #374151" }}
              />
              <Bar dataKey="findings" fill="#10b981" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}
