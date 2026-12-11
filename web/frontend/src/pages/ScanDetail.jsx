import { useEffect, useState } from "react";
import { useParams, Link } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import SeverityBadge from "../components/SeverityBadge";
import { api } from "../api";

export default function ScanDetail() {
  const { id } = useParams();
  const [scan, setScan] = useState(null);

  useEffect(() => {
    api.getScan(id).then(setScan).catch(console.error);
  }, [id]);

  if (!scan) return <p className="text-gray-500">Loading...</p>;

  return (
    <div className="space-y-6 max-w-5xl">
      <Link
        to="/history"
        className="inline-flex items-center gap-1 text-sm text-gray-400 hover:text-gray-200"
      >
        <ArrowLeft className="w-4 h-4" /> Back to history
      </Link>

      {/* Header */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl p-5">
        <div className="flex items-center justify-between mb-2">
          <h1 className="text-lg font-bold">{scan.filename}</h1>
          <SeverityBadge severity={scan.severity} />
        </div>
        <div className="flex gap-6 text-sm text-gray-500">
          <span>Scan #{scan.id}</span>
          <span>{scan.files_scanned} file(s)</span>
          <span>{scan.finding_count} finding(s)</span>
          <span>Score: {scan.total_score.toFixed(1)}</span>
          <span>{new Date(scan.created_at).toLocaleString()}</span>
        </div>
      </div>

      {/* Findings */}
      {scan.findings.length === 0 ? (
        <p className="text-gray-500 text-sm">No findings — file is clean.</p>
      ) : (
        <div className="space-y-3">
          {scan.findings.map((f) => (
            <div
              key={f.id}
              className="bg-gray-900 border border-gray-800 rounded-lg p-4 space-y-2"
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <SeverityBadge severity={f.severity} />
                  <span className="font-medium text-sm">{f.rule_name}</span>
                  <span className="text-xs text-gray-600">({f.rule_id})</span>
                </div>
                <span className="text-xs text-gray-500">
                  {f.source} &middot; score {f.base_score}
                </span>
              </div>
              <div className="text-xs text-gray-500">
                {f.file_path}:{f.line_number}
              </div>
              <pre className="bg-gray-950 border border-gray-800 rounded p-3 text-xs overflow-x-auto text-gray-300">
                {f.line_content}
              </pre>
              <div className="text-xs font-mono text-red-400">
                Matched: {f.matched_value}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
