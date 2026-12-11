import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Trash2 } from "lucide-react";
import SeverityBadge from "../components/SeverityBadge";
import { api } from "../api";

export default function HistoryPage() {
  const [scans, setScans] = useState([]);

  useEffect(() => {
    api.listScans().then(setScans).catch(console.error);
  }, []);

  async function handleDelete(id) {
    await api.deleteScan(id);
    setScans((prev) => prev.filter((s) => s.id !== id));
  }

  return (
    <div className="space-y-4 max-w-5xl">
      <h1 className="text-xl font-bold">Scan History</h1>

      {scans.length === 0 ? (
        <p className="text-gray-500 text-sm">No scans yet. Upload a file to get started.</p>
      ) : (
        <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-gray-500 text-left border-b border-gray-800">
                <th className="px-4 py-3">ID</th>
                <th className="px-4 py-3">File / Directory</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Files</th>
                <th className="px-4 py-3">Findings</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Date</th>
                <th className="px-4 py-3"></th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.id} className="border-b border-gray-800/50 hover:bg-gray-800/30">
                  <td className="px-4 py-3 text-gray-400">#{s.id}</td>
                  <td className="px-4 py-3">
                    <Link
                      to={`/history/${s.id}`}
                      className="text-emerald-400 hover:underline"
                    >
                      {s.filename}
                    </Link>
                  </td>
                  <td className="px-4 py-3 text-gray-500">{s.scan_type}</td>
                  <td className="px-4 py-3 text-gray-400">{s.files_scanned}</td>
                  <td className="px-4 py-3 text-gray-400">{s.finding_count}</td>
                  <td className="px-4 py-3">
                    <SeverityBadge severity={s.severity} />
                  </td>
                  <td className="px-4 py-3 text-gray-500">
                    {new Date(s.created_at).toLocaleDateString()}
                  </td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => handleDelete(s.id)}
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
      )}
    </div>
  );
}
