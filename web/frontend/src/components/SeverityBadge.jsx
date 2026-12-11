const COLORS = {
  clean: "bg-gray-700 text-gray-300",
  low: "bg-blue-900/60 text-blue-300",
  medium: "bg-yellow-900/60 text-yellow-300",
  high: "bg-orange-900/60 text-orange-300",
  critical: "bg-red-900/60 text-red-300",
};

export default function SeverityBadge({ severity }) {
  return (
    <span
      className={`inline-block px-2 py-0.5 rounded text-xs font-semibold uppercase tracking-wide ${
        COLORS[severity] || COLORS.clean
      }`}
    >
      {severity}
    </span>
  );
}
