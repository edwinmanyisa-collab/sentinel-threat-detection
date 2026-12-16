import { useEffect, useMemo, useState } from "react";
import "./styles.css";
import "./dark-theme.css";

const initialIncidents = [
  { id: "INC-1048", title: "Credential harvesting URL", source: "URL scanner", severity: "critical", status: "open", time: "2 min ago", target: "login-secure-account.example" },
  { id: "INC-1047", title: "Port scan detected", source: "Network IDS", severity: "high", status: "investigating", time: "12 min ago", target: "10.24.8.14" },
  { id: "INC-1046", title: "Repeated failed authentication", source: "Identity monitor", severity: "medium", status: "contained", time: "27 min ago", target: "admin-gateway" },
  { id: "INC-1045", title: "Suspicious outbound DNS", source: "DNS sensor", severity: "high", status: "open", time: "41 min ago", target: "edge-node-03" },
];

function formatTime(value) {
  if (!value) return "Just now";
  const elapsedMinutes = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 60_000));
  if (elapsedMinutes < 1) return "Just now";
  if (elapsedMinutes < 60) return `${elapsedMinutes} min ago`;
  const elapsedHours = Math.floor(elapsedMinutes / 60);
  if (elapsedHours < 24) return `${elapsedHours} hr ago`;
  return `${Math.floor(elapsedHours / 24)} days ago`;
}

function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const unitIndex = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** unitIndex).toFixed(unitIndex ? 1 : 0)} ${units[unitIndex]}`;
}

const navItems = [["Overview", "grid"], ["Threats", "shield"], ["Incidents", "alert"], ["Network", "network"], ["Reports", "report"]];

function Icon({ name }) {
  const paths = {
    grid: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z",
    shield: "M12 2l8 3v6c0 5-3.4 9-8 11-4.6-2-8-6-8-11V5l8-3z",
    alert: "M12 3L2 21h20L12 3zm0 6v5m0 3h.01",
    network: "M5 12a7 7 0 0114 0M8 12a4 4 0 018 0M12 12v8m-4 0h8",
    report: "M5 3h10l4 4v14H5zM14 3v5h5M8 12h8M8 16h6",
    search: "M21 21l-4.3-4.3M19 11a8 8 0 11-16 0 8 8 0 0116 0z",
    bell: "M18 8a6 6 0 00-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4",
  };
  return <svg viewBox="0 0 24 24" aria-hidden="true"><path d={paths[name]} /></svg>;
}

function Severity({ level }) {
  return <span className={`severity severity-${level}`}><i />{level}</span>;
}

export default function App() {
  const [activeNav, setActiveNav] = useState("Overview");
  const [incidents, setIncidents] = useState(initialIncidents);
  const [filter, setFilter] = useState("All");
  const [input, setInput] = useState("");
  const [analyzing, setAnalyzing] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [apiStatus, setApiStatus] = useState("checking");
  const [databaseStatus, setDatabaseStatus] = useState("checking");
  const [theme, setTheme] = useState(() => globalThis.localStorage?.getItem("sentinel-theme") || "dark");
  const [networkSummary, setNetworkSummary] = useState({
    eventsAnalyzed: 0,
    suspiciousEvents: 0,
    criticalEvents: 0,
    totalBytes: 0,
    topSources: [],
    recentEvents: [],
  });

  useEffect(() => {
    Promise.all([
      fetch("/api/health").then((response) => response.json()),
      fetch("/api/incidents").then((response) => response.json()),
      fetch("/api/network/summary").then((response) => response.json()),
    ])
      .then(([health, incidentData, networkData]) => {
        setApiStatus(health.status === "ok" ? "online" : "offline");
        setDatabaseStatus(health.database || "not-configured");
        setNetworkSummary(networkData);
        if (incidentData.incidents?.length) {
          setIncidents(
            incidentData.incidents.map((incident) => ({
              ...incident,
              source: incident.source || "URL scanner",
              time: formatTime(incident.createdAt),
            })),
          );
        }
      })
      .catch(() => setApiStatus("offline"));
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    globalThis.localStorage?.setItem("sentinel-theme", theme);
  }, [theme]);

  const filteredIncidents = useMemo(
    () => filter === "All" ? incidents : incidents.filter((incident) => incident.severity === filter.toLowerCase()),
    [filter, incidents],
  );

  async function analyze(event) {
    event.preventDefault();
    if (!input.trim()) return;
    setAnalyzing(true);
    setError("");
    setResult(null);
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: input.trim(), type: "url" }),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || "Analysis failed.");
      setResult(payload);
      setIncidents((current) => [{
        id: payload.id,
        title: payload.title,
        source: payload.source || "URL scanner",
        severity: payload.severity,
        status: "open",
        time: formatTime(payload.createdAt),
        target: payload.target,
      }, ...current]);
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setAnalyzing(false);
    }
  }

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon"><Icon name="shield" /></div>
          <div><strong>Sentinel</strong><span>Threat Intelligence</span></div>
        </div>
        <nav>
          <span className="nav-label">Workspace</span>
          {navItems.map(([label, icon]) => (
            <button key={label} className={activeNav === label ? "active" : ""} onClick={() => setActiveNav(label)}>
              <Icon name={icon} /><span>{label}</span>{label === "Incidents" && <b>4</b>}
            </button>
          ))}
        </nav>
        <div className="system-card">
          <div><i className={apiStatus} /><span>System status</span></div>
          <strong>
            {apiStatus === "online"
              ? databaseStatus === "connected"
                ? "All systems operational"
                : "Analysis service operational"
              : "Checking services..."}
          </strong>
          <small>MongoDB: {databaseStatus}</small>
        </div>
        <div className="profile">
          <div className="avatar">AC</div>
          <div><strong>Alex Chen</strong><span>Security Analyst</span></div>
          <button aria-label="Open profile menu">•••</button>
        </div>
      </aside>

      <main>
        <header className="topbar">
          <div><span className="eyebrow">Security operations center</span><h1>{activeNav}</h1></div>
          <div className="top-actions">
            <button
              className="icon-button theme-toggle"
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              onClick={() => setTheme((current) => current === "dark" ? "light" : "dark")}
            >
              {theme === "dark" ? "☀" : "☾"}
            </button>
            <button className="icon-button" aria-label="Search"><Icon name="search" /></button>
            <button className="icon-button notification" aria-label="Notifications"><Icon name="bell" /><i /></button>
            <button className="primary-button" onClick={() => document.getElementById("scanner")?.focus()}>New scan</button>
          </div>
        </header>

        <section className="content">
          <div className="hero">
            <div><span className="live-badge"><i /> Live monitoring</span><h2>Threat overview</h2><p>Monitor suspicious activity, analyze indicators, and prioritize response.</p></div>
            <div className="hero-score"><div className="score-ring"><span>82</span><small>Risk score</small></div><div><strong>Elevated</strong><span>+12% from yesterday</span></div></div>
          </div>

          <div className="metrics">
            <article><div className="metric-icon red"><Icon name="alert" /></div><div><span>Critical network threats</span><strong>{networkSummary.criticalEvents}</strong><small>Last 24 hours</small></div></article>
            <article><div className="metric-icon amber"><Icon name="shield" /></div><div><span>Suspicious events</span><strong>{networkSummary.suspiciousEvents}</strong><small>Requires review</small></div></article>
            <article><div className="metric-icon blue"><Icon name="network" /></div><div><span>Events analyzed</span><strong>{networkSummary.eventsAnalyzed.toLocaleString()}</strong><small>Last 24 hours</small></div></article>
            <article><div className="metric-icon green"><Icon name="report" /></div><div><span>Network volume</span><strong>{formatBytes(networkSummary.totalBytes)}</strong><small>Last 24 hours</small></div></article>
          </div>

          <div className="dashboard-grid">
            <section className="panel scanner-panel">
              <div className="panel-heading"><div><span className="eyebrow">AI-assisted analysis</span><h3>Analyze an indicator</h3></div><span className="model-tag">ML + heuristic</span></div>
              <form onSubmit={analyze}>
                <label htmlFor="scanner">URL or domain</label>
                <div className="scan-control">
                  <input id="scanner" value={input} onChange={(event) => setInput(event.target.value)} placeholder="https://suspicious-domain.example" maxLength={500} />
                  <button disabled={analyzing || !input.trim()}>{analyzing ? "Analyzing..." : "Analyze"}</button>
                </div>
              </form>
              {error && <div className="error">{error}</div>}
              {result && (
                <div className="analysis-result">
                  <div><span>Assessment</span><strong>{result.label}</strong></div>
                  <div className="confidence"><span>Confidence</span><strong>{result.confidence}%</strong></div>
                  <Severity level={result.severity} />
                  <p>{result.explanation}</p>
                  <div className="indicators">{result.indicators.map((indicator) => <span key={indicator}>{indicator}</span>)}</div>
                </div>
              )}
            </section>

            <section className="panel activity-panel">
              <div className="panel-heading"><div><span className="eyebrow">Last 24 hours</span><h3>Top network sources</h3></div><button className="text-button">View report</button></div>
              <div className="source-list">
                {networkSummary.topSources.length ? networkSummary.topSources.map((source) => (
                  <div key={source.sourceIp}><span>{source.sourceIp}</span><strong>{source.events} events</strong></div>
                )) : <p>No network events have been ingested yet.</p>}
              </div>
            </section>
          </div>

          <section className="panel incidents-panel">
            <div className="panel-heading">
              <div><span className="eyebrow">Response queue</span><h3>Recent incidents</h3></div>
              <div className="filters">{["All", "Critical", "High", "Medium"].map((option) => <button key={option} className={filter === option ? "active" : ""} onClick={() => setFilter(option)}>{option}</button>)}</div>
            </div>
            <div className="table">
              <div className="table-row table-head"><span>Incident</span><span>Source</span><span>Severity</span><span>Status</span><span>Detected</span></div>
              {filteredIncidents.map((incident) => (
                <div className="table-row" key={incident.id}>
                  <div><strong>{incident.title}</strong><small>{incident.id} · {incident.target}</small></div>
                  <span>{incident.source}</span><Severity level={incident.severity} /><span className={`status status-${incident.status}`}>{incident.status}</span><span>{incident.time}</span>
                </div>
              ))}
            </div>
          </section>
        </section>
      </main>
    </div>
  );
}
