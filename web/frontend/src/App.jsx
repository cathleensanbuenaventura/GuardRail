import { Routes, Route, NavLink } from "react-router-dom";
import { Shield, BarChart3, Upload, History, Settings } from "lucide-react";
import Dashboard from "./pages/Dashboard";
import Scanner from "./pages/Scanner";
import HistoryPage from "./pages/History";
import ScanDetail from "./pages/ScanDetail";
import Rules from "./pages/Rules";

const NAV = [
  { to: "/", icon: BarChart3, label: "Dashboard" },
  { to: "/scan", icon: Upload, label: "Scan" },
  { to: "/history", icon: History, label: "History" },
  { to: "/rules", icon: Settings, label: "Rules" },
];

export default function App() {
  return (
    <div className="flex h-screen">
      {/* Sidebar */}
      <aside className="w-56 bg-gray-900 border-r border-gray-800 flex flex-col">
        <div className="flex items-center gap-2 px-5 py-4 border-b border-gray-800">
          <Shield className="w-6 h-6 text-emerald-400" />
          <span className="text-lg font-bold tracking-tight">GuardRail</span>
        </div>
        <nav className="flex-1 py-3 space-y-0.5 px-2">
          {NAV.map(({ to, icon: Icon, label }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
                  isActive
                    ? "bg-emerald-500/10 text-emerald-400"
                    : "text-gray-400 hover:text-gray-200 hover:bg-gray-800"
                }`
              }
            >
              <Icon className="w-4 h-4" />
              {label}
            </NavLink>
          ))}
        </nav>
        <div className="px-5 py-3 border-t border-gray-800 text-xs text-gray-600">
          v1.0.0
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 overflow-y-auto p-6">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/scan" element={<Scanner />} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="/history/:id" element={<ScanDetail />} />
          <Route path="/rules" element={<Rules />} />
        </Routes>
      </main>
    </div>
  );
}
