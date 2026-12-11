import { useState } from "react";
import { Upload, FolderSearch, Loader2 } from "lucide-react";
import { useNavigate } from "react-router-dom";
import SeverityBadge from "../components/SeverityBadge";
import { api } from "../api";

export default function Scanner() {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [localPath, setLocalPath] = useState("");

  async function handleUpload(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    setLoading(true);
    setError("");
    setResult(null);
    try {
      const data = await api.uploadFile(file);
      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleScanPath() {
    if (!localPath.trim()) return;
    setLoading(true);
    setError("");
    setResult(null);
    try {
      const data = await api.scanPath(localPath.trim());
      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <h1 className="text-xl font-bold">Scan</h1>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Upload card */}
        <label className="bg-gray-900 border border-dashed border-gray-700 rounded-xl p-8 flex flex-col items-center gap-3 cursor-pointer hover:border-emerald-500 transition-colors">
          <Upload className="w-8 h-8 text-gray-500" />
          <span className="text-sm text-gray-400">
            Click to upload a file
          </span>
          <input type="file" className="hidden" onChange={handleUpload} />
        </label>

        {/* Scan path card */}
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 flex flex-col gap-3">
          <div className="flex items-center gap-2 text-gray-400 text-sm">
            <FolderSearch className="w-4 h-4" />
            Scan a server path
          </div>
          <input
            type="text"
            placeholder="/path/to/repo"
            value={localPath}
            onChange={(e) => setLocalPath(e.target.value)}
            className="bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-emerald-500"
          />
          <button
            onClick={handleScanPath}
            disabled={loading}
            className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-sm font-medium px-4 py-2 rounded-lg transition-colors"
          >
            Scan
          </button>
        </div>
      </div>

      {loading && (
        <div className="flex items-center gap-2 text-gray-400">
          <Loader2 className="w-4 h-4 animate-spin" /> Scanning...
        </div>
      )}

      {error && (
        <div className="bg-red-900/30 border border-red-800 text-red-300 text-sm rounded-lg p-4">
          {error}
        </div>
      )}

      {result && (
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="font-semibold">{result.filename}</h2>
              <p className="text-sm text-gray-500">
                {result.files_scanned} file(s) &middot; {result.finding_count} finding(s)
              </p>
            </div>
            <SeverityBadge severity={result.severity} />
          </div>

          {result.findings.length > 0 && (
            <table className="w-full text-sm">
              <thead>
                <tr className="text-gray-500 text-left border-b border-gray-800">
                  <th className="pb-2">Line</th>
                  <th className="pb-2">Rule</th>
                  <th className="pb-2">Match</th>
                  <th className="pb-2">Severity</th>
                  <th className="pb-2">Source</th>
                </tr>
              </thead>
              <tbody>
                {result.findings.map((f) => (
                  <tr key={f.id} className="border-b border-gray-800/50">
                    <td className="py-2 text-gray-400">{f.line_number}</td>
                    <td className="py-2">{f.rule_name}</td>
                    <td className="py-2 font-mono text-xs text-gray-400 max-w-[200px] truncate">
                      {f.matched_value}
                    </td>
                    <td className="py-2">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="py-2 text-gray-500">{f.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          <button
            onClick={() => navigate(`/history/${result.id}`)}
            className="text-emerald-400 text-sm hover:underline"
          >
            View full report &rarr;
          </button>
        </div>
      )}
    </div>
  );
}
