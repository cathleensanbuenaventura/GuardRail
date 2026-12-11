const BASE = "/api";

async function request(path, opts = {}) {
  const res = await fetch(`${BASE}${path}`, opts);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || res.statusText);
  }
  return res.json();
}

export const api = {
  // Dashboard
  getStats: () => request("/dashboard/stats"),

  // Scans
  listScans: (limit = 50) => request(`/scans/?limit=${limit}`),
  getScan: (id) => request(`/scans/${id}`),
  deleteScan: (id) => request(`/scans/${id}`, { method: "DELETE" }),
  uploadFile: (file) => {
    const fd = new FormData();
    fd.append("file", file);
    return request("/scans/upload", { method: "POST", body: fd });
  },
  scanPath: (path) =>
    request("/scans/scan-path", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path }),
    }),

  // Rules
  getRules: () => request("/rules/"),
  updateRules: (rules) =>
    request("/rules/", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(rules),
    }),
  addPattern: (pattern) =>
    request("/rules/patterns", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(pattern),
    }),
  deletePattern: (id) =>
    request(`/rules/patterns/${id}`, { method: "DELETE" }),
};
