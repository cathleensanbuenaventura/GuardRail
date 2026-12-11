import { useEffect, useState } from "react";
import { Plus, Trash2, Save } from "lucide-react";
import SeverityBadge from "../components/SeverityBadge";
import { api } from "../api";

// `regex` is the field the scanner reads, so it is what the form sends.
const EMPTY_PATTERN = {
  id: "",
  name: "",
  regex: "",
  base_score: 50,
  severity: "medium",
  description: "",
};

export default function Rules() {
  const [rules, setRules] = useState(null);
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState({ ...EMPTY_PATTERN });
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api.getRules().then(setRules).catch((err) => setError(err.message));
  }, []);

  async function handleDelete(patternId) {
    setMessage("");
    setError("");
    try {
      await api.deletePattern(patternId);
    } catch (err) {
      setError(`Could not delete ${patternId}: ${err.message}`);
      return;
    }
    setRules((prev) => ({
      ...prev,
      patterns: prev.patterns.filter((p) => p.id !== patternId),
    }));
    setMessage(`Deleted ${patternId}`);
  }

  async function handleAdd() {
    if (!draft.id || !draft.name || !draft.regex) {
      setError("id, name and regex are required.");
      return;
    }
    setMessage("");
    setError("");
    try {
      await api.addPattern(draft);
    } catch (err) {
      setError(`Could not add ${draft.id}: ${err.message}`);
      return;
    }
    setRules((prev) => ({ ...prev, patterns: [...prev.patterns, draft] }));
    setDraft({ ...EMPTY_PATTERN });
    setAdding(false);
    setMessage(`Added ${draft.id}`);
  }

  if (!rules) return <p className="text-gray-500">Loading...</p>;

  return (
    <div className="space-y-6 max-w-5xl">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold">Detection Rules</h1>
        <button
          onClick={() => setAdding(!adding)}
          className="flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 text-sm font-medium px-3 py-1.5 rounded-lg transition-colors"
        >
          <Plus className="w-4 h-4" /> Add Rule
        </button>
      </div>

      {message && (
        <div className="bg-emerald-900/30 border border-emerald-800 text-emerald-300 text-sm rounded-lg p-3">
          {message}
        </div>
      )}

      {error && (
        <div className="bg-red-900/30 border border-red-800 text-red-300 text-sm rounded-lg p-3">
          {error}
        </div>
      )}

      {/* Add form */}
      {adding && (
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-gray-400">New Pattern</h2>
          <div className="grid grid-cols-2 gap-3">
            {["id", "name", "regex", "description"].map((field) => (
              <input
                key={field}
                placeholder={field}
                value={draft[field]}
                onChange={(e) => setDraft({ ...draft, [field]: e.target.value })}
                className="bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-emerald-500"
              />
            ))}
            <input
              type="number"
              placeholder="base_score"
              value={draft.base_score}
              onChange={(e) =>
                setDraft({ ...draft, base_score: Number(e.target.value) })
              }
              className="bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-emerald-500"
            />
            <select
              value={draft.severity}
              onChange={(e) => setDraft({ ...draft, severity: e.target.value })}
              className="bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-emerald-500"
            >
              {["low", "medium", "high", "critical"].map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </div>
          <button
            onClick={handleAdd}
            className="flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 text-sm font-medium px-3 py-1.5 rounded-lg transition-colors"
          >
            <Save className="w-4 h-4" /> Save
          </button>
        </div>
      )}

      {/* Existing patterns */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-gray-500 text-left border-b border-gray-800">
              <th className="px-4 py-3">ID</th>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Score</th>
              <th className="px-4 py-3">Pattern</th>
              <th className="px-4 py-3"></th>
            </tr>
          </thead>
          <tbody>
            {rules.patterns.map((p) => (
              <tr key={p.id} className="border-b border-gray-800/50">
                <td className="px-4 py-3 font-mono text-xs text-gray-400">{p.id}</td>
                <td className="px-4 py-3">{p.name}</td>
                <td className="px-4 py-3">
                  <SeverityBadge severity={p.severity} />
                </td>
                <td className="px-4 py-3 text-gray-400">{p.base_score}</td>
                <td className="px-4 py-3 font-mono text-xs text-gray-500 max-w-[250px] truncate">
                  {p.regex ?? p.pattern}
                </td>
                <td className="px-4 py-3">
                  <button
                    onClick={() => handleDelete(p.id)}
                    className="text-gray-600 hover:text-red-400 transition-colors"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Config summary */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl p-5 space-y-2">
        <h2 className="text-sm font-semibold text-gray-400">Entropy Settings</h2>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-sm">
          <div>
            <span className="text-gray-500">Enabled:</span>{" "}
            {rules.entropy?.enabled ? "Yes" : "No"}
          </div>
          <div>
            <span className="text-gray-500">Threshold:</span>{" "}
            {rules.entropy?.threshold}
          </div>
          <div>
            <span className="text-gray-500">Min Length:</span>{" "}
            {rules.entropy?.min_length}
          </div>
          <div>
            <span className="text-gray-500">Max Length:</span>{" "}
            {rules.entropy?.max_length}
          </div>
        </div>
      </div>
    </div>
  );
}
