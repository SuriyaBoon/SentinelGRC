/* Safe UI shell. Production deployment must inject authenticated API access through the host application. */
(() => {
  const metrics = document.querySelectorAll("[data-metric]");
  if (!metrics.length) return;
  const apiBase = window.SENTINEL_API_BASE || "";
  if (!apiBase) return;
  const extraHeaders = window.SENTINEL_AUTH_HEADERS || {};
  fetch(apiBase + "/v1/governance/report", {headers: {...extraHeaders, "Accept": "application/json"}})
    .then(response => response.ok
      ? response.json()
      : Promise.reject(new Error(`Governance report request failed with status ${response.status}`)))
    .then(report => metrics.forEach(node => {
      const value = report.kpi?.[node.dataset.metric] ?? report.kri?.[node.dataset.metric] ?? report[node.dataset.metric];
      node.textContent = value === undefined ? "—" : String(value);
    }))
    .catch(error => {
      console.warn(error instanceof Error ? error.message : "Governance report request failed");
      metrics.forEach(node => { node.textContent = "—"; });
    });
})();
