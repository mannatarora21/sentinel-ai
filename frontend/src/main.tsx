import { Dial, level } from "./Dial";
import { IntelFeed } from "./IntelFeed";
import { Locations } from "./Locations";
import { AccountHelp, Desk } from "./Desk";
import { Shield, Gauge } from "lucide-react";
import { lazy, Suspense, useEffect, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { HashRouter, NavLink, useLocation } from "react-router-dom";
import axios from "axios";
import { rollups } from "d3";
import {
  Activity,
  Inbox,
  ShieldCheck,
  GitBranch,
  BookOpen,
  SlidersHorizontal,
  BrainCircuit,
  ScanLine,
  LogOut,
  Plus,
  Search,
  Menu,
  Radio,
  Download,
  Check,
  X,
  History,
  ChevronRight,
} from "lucide-react";
import "@fontsource-variable/red-hat-display";
import "@fontsource-variable/red-hat-text";
import "@fontsource-variable/red-hat-mono";
import "./style.css";
const Graph = lazy(() => import("./Topology"));
const pages = [
  "Overview",
  "Signals",
  "Review",
  "Incidents",
  "Topology",
  "Intelligence",
  "Controls",
  "Model lab",
  "Inspection",
  "Audit",
  "Responses",
  "Observability",
];
// What each page is called on screen, and the groups in the menu.
const names: Record<string, string> = {
  Signals: "Alerts",
  Review: "To review",
  Topology: "Map",
  Intelligence: "Watchlist",
  Controls: "Rules",
  "Model lab": "Model",
  Inspection: "File check",
  Audit: "History",
  Responses: "Blocks",
  Observability: "Health",
};
const named = (p: string) => names[p] ?? p;
const about: Record<string, string> = {
  Signals: "Everything that came in, newest first.",
  Review: "Confirm the real threats. Dismiss the false alarms.",
  Incidents: "Confirmed threats that still need fixing.",
  Topology: "Which addresses touched which machines.",
  Intelligence: "Addresses and known weaknesses to keep an eye on.",
  Controls: "Phrases that always send an alert to a person.",
  "Model lab": "How the risk score is made, and what it learned from you.",
  Inspection: "Look inside a file without opening it.",
  Audit: "Who did what, and when.",
  Responses: "Addresses waiting to be blocked, or already blocked.",
  Observability: "Is the system running well?",
};
const groups: [string, string[]][] = [
  ["Watch", ["Overview", "Review", "Signals", "Incidents", "Topology"]],
  ["Act", ["Responses", "Intelligence", "Inspection"]],
  ["Set up", ["Controls", "Model lab"]],
  ["Records", ["Audit", "Observability"]],
];
const icons = [
  Activity,
  Radio,
  Inbox,
  ShieldCheck,
  GitBranch,
  BookOpen,
  SlidersHorizontal,
  BrainCircuit,
  ScanLine,
  History,
  Shield,
  Gauge,
];
type Signal = {
  id: number;
  asset: string;
  origin: string;
  title: string;
  risk: number;
  state: string;
  reason: string;
  created: number;
  attempts: number;
  priority: number;
  new_device: number;
  outbound_kb: number;
  unusual: number;
};
type User = { name: string; role: string };
export type Workspace = {
  signals: Signal[];
  user: User;
  trained: number;
  automatic: boolean;
  sites: { origin: string; latitude: number; longitude: number }[];
  values: { band: number; value: number; observations: number }[];
  operators: User[];
  audit: { actor: string; action: string; created: number }[];
  rules: { pattern: string; enabled: number }[];
  findings: {
    id: number;
    kind: string;
    reference: string;
    asset: string;
    state: string;
  }[];
};
const api = axios.create({ baseURL: "/api" });
// "npm run build:demo" makes the online demo, which has no server.
const demo = import.meta.env.MODE === "demo";
if (demo)
  api.defaults.adapter = async (config) =>
    (await import("./demo/server.js")).default(config);
const date = (n: number) =>
  new Date(n * 1000).toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
const risk = (n: number) => <b className={"risk " + level(n)}>{n}</b>;
function brand() {
  return (
    <div className="brand">
      <img
        width="30"
        height="30"
        src={import.meta.env.BASE_URL + "mark.svg"}
        alt=""
      />
      Sentinel AI
    </div>
  );
}
function App() {
  const page =
    decodeURIComponent(useLocation().pathname.slice(1)) || "Overview";
  const [data, set] = useState<Workspace>(),
    [token, auth] = useState(demo ? "demo" : sessionStorage.sentinel || ""),
    [live, online] = useState(false);
  const [band, setBand] = useState("All"),
    [since, setSince] = useState(""),
    [topic, setTopic] = useState("");
  const [error, fail] = useState(""),
    [filter, find] = useState(""),
    [modal, show] = useState<number | null>(null),
    [reply, answer] = useState(""),
    [busy, wait] = useState(false),
    [menu, openMenu] = useState(false);
  const logout = () => {
    sessionStorage.removeItem("sentinel");
    auth("");
    set(undefined);
    show(null);
    answer("");
    setBand("All");
    setSince("");
    setTopic("");
    find("");
  };
  const report = (e: unknown) => {
    if (axios.isAxiosError(e)) {
      if (e.response?.status === 401) logout();
      const d = e.response?.data?.detail;
      fail(typeof d === "string" ? d : "Check the connection and form values.");
    } else fail(String(e));
  };
  api.defaults.headers.common.Authorization = token ? "Bearer " + token : "";
  const reload = async () => {
    const r = await api.get("/workspace");
    if (demo || sessionStorage.sentinel === token) set(r.data);
  };
  useEffect(() => {
    if (!token) return;
    void reload().catch(report);
    if (demo) return;
    const socket = new WebSocket(
      (location.protocol === "https:" ? "wss://" : "ws://") +
        location.host +
        "/updates",
    );
    socket.onopen = () => {
      socket.send(token);
      online(true);
    };
    socket.onmessage = () => void reload().catch(report);
    socket.onclose = () => online(false);
    const timer = setInterval(() => {
      if (socket.readyState === 1) socket.send("ping");
      void reload().catch(report);
    }, 30000);
    return () => {
      clearInterval(timer);
      socket.close();
    };
  }, [token]);
  useEffect(() => {
    const close = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        show(null);
        openMenu(false);
      }
    };
    addEventListener("keydown", close);
    return () => removeEventListener("keydown", close);
  }, []);
  useEffect(() => {
    openMenu(false);
    window.scrollTo(0, 0);
    setBand("All");
    setSince("");
    setTopic("");
    find("");
    show(null);
    answer("");
    fail("");
  }, [page]);
  async function mutate(path: string, body: unknown) {
    fail("");
    wait(true);
    try {
      const r = await api.post(path, body);
      if (path === "/session") {
        sessionStorage.sentinel = r.data.token;
        auth(r.data.token);
      } else if (path === "/ask" || path === "/inspect")
        answer(r.data.answer || JSON.stringify(r.data, null, 2));
      else {
        await reload();
        show(null);
      }
      return true;
    } catch (e) {
      report(e);
      return false;
    } finally {
      wait(false);
    }
  }
  function submit(path: string) {
    return (e: FormEvent<HTMLFormElement>) => {
      e.preventDefault();
      const f = e.currentTarget;
      const fields = Object.fromEntries(new FormData(f));
      void mutate(path, path === "/inspect" ? fields.file : fields).then(
        (saved) => saved && path !== "/session" && f.reset(),
      );
    };
  }
  const warning = error && (
    <button className="error" onClick={() => fail("")}>
      {error} <X size={16} />
    </button>
  );
  if (demo && !data) return <main className="login">{brand()}</main>;
  if (!token || !data)
    return (
      <main className="login">
        <div className="art">
          {brand()}
          <p>
            Someone is always trying the door. See who, and decide what to do.
          </p>
          <svg viewBox="0 0 340 340" aria-hidden="true">
            {[150, 118, 86, 54].map((r) => (
              <circle key={r} cx="170" cy="170" r={r} />
            ))}
            <path d="M170 170V20" />
          </svg>
          <small>By Mannat Arora</small>
        </div>
        <div className="credentials">
          <form onSubmit={submit("/session")}>
            <h1>Sign in</h1>
            <label>
              Username
              <input required name="name" autoComplete="username" />
            </label>
            <label>
              Password
              <input
                required
                name="password"
                type="password"
                autoComplete="current-password"
              />
            </label>
            <button className="primary" disabled={busy}>
              Sign in
            </button>
            {warning}
            {token && (
              <button type="button" onClick={logout}>
                Clear session
              </button>
            )}
          </form>
          <AccountHelp api={api} />
        </div>
      </main>
    );
  const { signals, user, rules, findings, audit, trained } = data;
  const write = user.role !== "viewer",
    admin = user.role === "admin";
  const list = (s: string) => signals.filter((i) => i.state === s);
  const selected = signals.find((s) => s.id === modal);
  const visible = signals.filter(
    (s) =>
      (page !== "Signals" ||
        ((!since || s.created * 1000 >= new Date(since).getTime()) &&
          (band === "All" ||
            (band === "Outliers"
              ? s.unusual
              : band === "High risk"
                ? s.risk >= 65
                : s.state === band)))) &&
      (page !== "Review" || s.state === "Review") &&
      (page !== "Incidents" || s.state === "Incident") &&
      [s.origin, s.title, s.asset, s.state]
        .join(" ")
        .toLowerCase()
        .includes(filter.toLowerCase()),
  );
  const assets = rollups(
    signals,
    (x) => x.length,
    (s) => s.asset,
  ).sort((a, b) => b[1] - a[1]);
  const waiting = list("Review").sort((a, b) => b.risk - a.risk);
  async function download(s: Signal, format = "json") {
    try {
      const r = await api.get("/evidence/" + s.id + "?format=" + format, {
        responseType: "blob",
      });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(r.data);
      a.download = "evidence-" + s.id + "." + format;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    } catch (e) {
      report(e);
    }
  }
  return (
    <div className="shell">
      <aside className={menu ? "open" : ""}>
        {brand()}
        <button
          className="menu"
          aria-expanded={menu}
          onClick={() => openMenu(!menu)}
        >
          {menu ? <X size={18} /> : <Menu size={18} />}
          Menu
        </button>
        <nav aria-label="Pages">
          {groups.map(([title, items]) => (
            <div key={title}>
              <small>{title}</small>
              {items.map((p) => {
                const Icon = icons[pages.indexOf(p)];
                return (
                  <NavLink
                    className={page === p ? "here" : ""}
                    key={p}
                    to={"/" + p}
                    onClick={() => openMenu(false)}
                  >
                    <Icon size={18} />
                    {named(p)}
                    {p === "Review" && waiting.length > 0 && (
                      <em>{waiting.length}</em>
                    )}
                  </NavLink>
                );
              })}
            </div>
          ))}
          <div className="who">
            <span>
              {user.name}
              <small>{user.role}</small>
            </span>
            {!demo && (
              <button onClick={logout}>
                <LogOut size={16} />
                Sign out
              </button>
            )}
          </div>
        </nav>
      </aside>
      <main>
        <div className="body">
          <div className="row">
            <div>
              <h1>
                {page !== "Overview"
                  ? named(page)
                  : waiting.length
                    ? `${waiting.length} ${waiting.length === 1 ? "alert needs" : "alerts need"} a person`
                    : "All quiet"}
              </h1>
              <p>
                {page === "Overview" ? (
                  <span className={live ? "status" : "status off"}>
                    {demo
                      ? "Online demo with made-up alerts"
                      : live
                        ? "Watching live"
                        : "Checking every 30 seconds"}
                  </span>
                ) : (
                  about[page]
                )}
              </p>
            </div>
            {write && (
              <button className="primary" onClick={() => show(0)}>
                <Plus size={16} />
                Add alert
              </button>
            )}
          </div>
          {modal === null && warning}
          {page === "Overview" && (
            <>
              <div className="watch">
                <div className="queue">
                  {waiting.slice(0, 4).map((s) => (
                    <button key={s.id} onClick={() => show(s.id)}>
                      {risk(s.risk)}
                      <span>
                        <strong>{s.title}</strong>
                        <small>
                          {s.origin} to {s.asset}, {date(s.created)}
                        </small>
                      </span>
                      <ChevronRight size={18} />
                    </button>
                  ))}
                  {!waiting.length && (
                    <p>
                      Nothing is waiting. New risky alerts will show up here.
                    </p>
                  )}
                  {waiting.length > 4 && (
                    <NavLink to="/Review">See all {waiting.length}</NavLink>
                  )}
                </div>
                <div className="clock">
                  <Dial alerts={signals} open={show} />
                  <p className="key">
                    <span className="low">Low</span>
                    <span className="mid">Medium</span>
                    <span className="high">High risk</span>
                  </p>
                </div>
              </div>
              <section>
                <h2>Machines with the most alerts</h2>
                <div className="assets">
                  {assets.slice(0, 6).map(([a, n]) => (
                    <div className="asset" key={a}>
                      <span>{a}</span>
                      <div>
                        <i style={{ width: (100 * n) / assets[0][1] + "%" }} />
                      </div>
                      {n}
                    </div>
                  ))}
                </div>
                {!assets.length && <p>No alerts yet.</p>}
              </section>
            </>
          )}
          {["Overview", "Signals", "Review", "Incidents"].includes(page) && (
            <section>
              <div className="row">
                <h2>
                  {page === "Overview"
                    ? "Latest alerts"
                    : visible.length +
                      (visible.length === 1 ? " alert" : " alerts")}
                </h2>
                <label className="search">
                  <Search size={16} />
                  <input
                    value={filter}
                    onChange={(e) => find(e.target.value)}
                    aria-label="Find an alert"
                    placeholder="Find an alert"
                  />
                </label>
              </div>
              {page === "Signals" && (
                <div className="line">
                  <select
                    aria-label="Show"
                    value={band}
                    onChange={(e) => setBand(e.target.value)}
                  >
                    {[
                      "All",
                      "High risk",
                      "Outliers",
                      "Open",
                      "Review",
                      "Incident",
                      "Dismissed",
                      "Resolved",
                    ].map((v) => (
                      <option key={v}>{v}</option>
                    ))}
                  </select>
                  <label>
                    Since{" "}
                    <input
                      type="datetime-local"
                      value={since}
                      onChange={(e) => setSince(e.target.value)}
                    />
                  </label>
                </div>
              )}
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      {[
                        "Risk",
                        "What happened",
                        "From",
                        "Machine",
                        "When",
                        "Status",
                        "",
                      ].map((x) => (
                        <th key={x}>{x}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {visible
                      .slice(0, page === "Overview" ? 7 : 1000)
                      .map((s) => (
                        <tr
                          key={s.id}
                          className="alert"
                          onClick={() => show(s.id)}
                        >
                          <td>{risk(s.risk)}</td>
                          <td>
                            <button className="link">{s.title}</button>
                          </td>
                          <td className="from">
                            <code>{s.origin}</code>
                          </td>
                          <td className="machine">{s.asset}</td>
                          <td className="when">{date(s.created)}</td>
                          <td>
                            <span className={"pill " + s.state}>{s.state}</span>
                          </td>
                          <td>
                            <ChevronRight size={15} />
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
              {!visible.length && <p>No alert matches this.</p>}
            </section>
          )}
          {page === "Topology" && (
            <section>
              <p className="key">
                <span className="mid">Address it came from</span>
                <span className="low">Machine it reached</span>
              </p>
              <Suspense fallback="Loading graph">
                <Graph
                  pairs={Array.from(
                    new Set(
                      signals.map((s) => JSON.stringify([s.origin, s.asset])),
                    ),
                    (x) => JSON.parse(x),
                  )}
                />
              </Suspense>
            </section>
          )}
          {page === "Intelligence" && (
            <section>
              <h2>Being watched</h2>
              <p>
                An alert from a watched address always goes to review. CVE
                entries track a known weakness until it is fixed.
              </p>
              {write && (
                <form className="line" onSubmit={submit("/findings")}>
                  <select name="kind">
                    <option value="Indicator">Address</option>
                    <option>CVE</option>
                  </select>
                  <input
                    name="reference"
                    required
                    placeholder="IP address or CVE number"
                  />
                  <input name="asset" required placeholder="Which machine?" />
                  <button>Track</button>
                </form>
              )}
              {findings.map((f) => (
                <div className="line" key={f.id}>
                  <strong>{f.reference}</strong> {f.asset}
                  <span className="pill">{f.state}</span>
                  {admin && f.state === "Active" && f.kind === "CVE" && (
                    <button onClick={() => mutate("/patch/" + f.id, {})}>
                      Request patch
                    </button>
                  )}
                  {write && f.state !== "Closed" && (
                    <button
                      onClick={() => mutate("/findings/" + f.id + "/close", {})}
                    >
                      Close
                    </button>
                  )}
                </div>
              ))}
            </section>
          )}
          {page === "Controls" && (
            <section>
              <h2>Phrases to catch</h2>
              <p>
                If an alert title contains one of these, a person must check it.
              </p>
              {admin && (
                <form className="line" onSubmit={submit("/policies")}>
                  <input
                    required
                    minLength={2}
                    name="pattern"
                    placeholder="For example: unusual transfer"
                  />
                  <button>Add phrase</button>
                </form>
              )}
              {rules.map((r) => (
                <div key={r.pattern} className="line">
                  {r.pattern}
                  <button
                    disabled={!admin}
                    onClick={() =>
                      mutate("/policies", {
                        pattern: r.pattern,
                        enabled: !r.enabled,
                      })
                    }
                  >
                    {r.enabled ? "Turn off" : "Turn on"}
                  </button>
                </div>
              ))}
              {admin && (
                <>
                  <h2>People</h2>
                  {data.operators.map((u) => (
                    <div className="line" key={u.name}>
                      <strong>{u.name}</strong> {u.role}
                    </div>
                  ))}
                </>
              )}
            </section>
          )}
          {page === "Model lab" && (
            <>
              <section>
                <h2>How the score is made</h2>
                <p>
                  Two models look at each alert. XGBoost estimates how much it
                  looks like a threat, up to 85 points. Isolation Forest adds 15
                  points if the alert is unlike the others.
                </p>
                <p>
                  Both started from 900 made-up examples. They have also learned
                  from <strong>{trained}</strong> of your reviews. The score
                  helps you sort alerts. It does not prove an attack.
                </p>
                {admin && !demo && (
                  <button disabled={busy} onClick={() => mutate("/train", {})}>
                    Learn from my reviews
                  </button>
                )}
              </section>
              {!demo && (
                <section>
                  <h2>Ask about the alerts</h2>
                  <p>
                    Needs Ollama running on this computer. It only gets your
                    question and the number of alerts.
                  </p>
                  <form className="line" onSubmit={submit("/ask")}>
                    <input
                      name="prompt"
                      required
                      placeholder="What should I look at first?"
                      onChange={(e) => setTopic(e.target.value)}
                    />
                    <label>
                      <input type="checkbox" name="search" /> Also search
                      DuckDuckGo
                    </label>
                    <button disabled={busy}>Ask</button>
                  </form>
                  <pre>{reply}</pre>
                  {topic && (
                    <a
                      target="_blank"
                      rel="noreferrer"
                      href={
                        "https://www.youtube.com/results?search_query=" +
                        encodeURIComponent(topic)
                      }
                    >
                      Find related videos on YouTube ↗
                    </a>
                  )}
                </section>
              )}
            </>
          )}
          {page === "Inspection" && (
            <section>
              <h2>Check a file</h2>
              <p>
                You get its SHA-256 fingerprint and its real type. The file is
                never run or kept. This cannot tell you if a file is safe.
              </p>
              {write ? (
                <form className="line" onSubmit={submit("/inspect")}>
                  <input name="file" type="file" required />
                  <button>Check file</button>
                </form>
              ) : (
                <p>Analyst access required.</p>
              )}
              <pre>{reply}</pre>
            </section>
          )}
          {page === "Audit" && (
            <section>
              {audit.map((a, i) => (
                <div key={i} className="line">
                  <small>{date(a.created)}</small>
                  <strong>{a.actor}</strong>
                  {a.action}
                </div>
              ))}
            </section>
          )}
          {["Controls", "Responses", "Observability", "Inspection"].includes(
            page,
          ) && (
            <Desk
              api={api}
              data={data}
              page={page}
              mutate={mutate}
              report={report}
            />
          )}
          {page === "Intelligence" && (
            <Locations data={data} mutate={mutate} report={report} api={api} />
          )}
          {page === "Model lab" && (
            <section>
              <h2>What your reviews say</h2>
              <p>
                Confirming moves a score range up and dismissing moves it down.
                This is only a guide. It never blocks anything.
              </p>
              {admin && !demo && (
                <button
                  onClick={() =>
                    mutate("/learning", { active: !data.automatic })
                  }
                >
                  {data.automatic
                    ? "Stop learning after each review"
                    : "Learn after each review"}
                </button>
              )}
              {data.values.map((x) => (
                <p key={x.band}>
                  Scores {x.band * 10} to {x.band === 9 ? 100 : x.band * 10 + 9}
                  : {x.observations}{" "}
                  {x.observations === 1 ? "review" : "reviews"}, leaning{" "}
                  {x.value > 0
                    ? "threat"
                    : x.value < 0
                      ? "false alarm"
                      : "neither way"}
                </p>
              ))}
            </section>
          )}
          {page === "Intelligence" && write && (
            <IntelFeed api={api} report={report} />
          )}
          <footer>
            {demo
              ? "Everything here is made up and stays in this browser tab. Learning from reviews, PDF export and accounts need the full app. "
              : "Example data is made up. "}
            By Mannat Arora
          </footer>
        </div>
      </main>
      {modal !== null && (
        <div className="overlay" onClick={() => show(null)}>
          <section
            className="drawer"
            role="dialog"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="row">
              <small>{selected ? "Alert " + selected.id : ""}</small>
              <button aria-label="Close" onClick={() => show(null)}>
                <X size={18} />
              </button>
            </div>
            {warning}
            {modal === 0 ? (
              <form onSubmit={submit("/signals")}>
                <h1>Add an alert</h1>
                {[
                  "Title",
                  "Origin",
                  "Asset",
                  "Priority",
                  "Attempts",
                  "Outbound_kb",
                ].map((field, i) => (
                  <label key={field}>
                    {
                      [
                        "What happened?",
                        "IP address it came from",
                        "Machine",
                        "Priority (1–5)",
                        "Attempts",
                        "Data sent out (KB)",
                      ][i]
                    }
                    <input
                      name={field.toLowerCase()}
                      required
                      type={i < 3 ? "text" : "number"}
                      min={i === 3 ? 1 : 0}
                      max={i === 3 ? 5 : undefined}
                      defaultValue={i === 3 ? 3 : i > 3 ? 0 : ""}
                    />
                  </label>
                ))}
                <label>
                  <input type="checkbox" name="new_device" /> New device
                </label>
                <button className="primary" disabled={busy}>
                  Save alert
                </button>
              </form>
            ) : (
              selected && (
                <>
                  <div className="score">
                    {risk(selected.risk)}
                    <span>
                      <span className={"pill " + selected.state}>
                        {selected.state}
                      </span>
                      {date(selected.created)}
                    </span>
                  </div>
                  <h1>{selected.title}</h1>
                  <p>
                    <code>{selected.origin}</code> reached{" "}
                    <strong>{selected.asset}</strong>
                  </p>
                  <h2>What was seen</h2>
                  <dl>
                    <dt>Priority</dt>
                    <dd>{selected.priority} of 5</dd>
                    <dt>Attempts</dt>
                    <dd>{selected.attempts}</dd>
                    <dt>Data sent out</dt>
                    <dd>{selected.outbound_kb.toLocaleString("en-IN")} KB</dd>
                    <dt>Device</dt>
                    <dd>{selected.new_device ? "New" : "Seen before"}</dd>
                    <dt>Unlike the others</dt>
                    <dd>{selected.unusual ? "Yes" : "No"}</dd>
                    <dt>Flagged by</dt>
                    <dd>{selected.reason}</dd>
                  </dl>
                  {write && (
                    <>
                      {["Review", "Open", "Incident"].includes(
                        selected.state,
                      ) && (
                        <form
                          onSubmit={(e) => {
                            e.preventDefault();
                            const button = (e.nativeEvent as SubmitEvent)
                              .submitter as HTMLButtonElement;
                            void mutate("/review/" + selected.id, {
                              note: new FormData(e.currentTarget).get("note"),
                              decision: button.value,
                            });
                          }}
                        >
                          <h2>Your decision</h2>
                          <label>
                            Why?
                            <input name="note" required minLength={2} />
                          </label>
                          <div className="line">
                            {(selected.state === "Review"
                              ? ["Confirm", "Dismiss"]
                              : [
                                  selected.state === "Open"
                                    ? "Escalate"
                                    : "Resolve",
                                ]
                            ).map((x) => (
                              <button
                                key={x}
                                disabled={busy}
                                value={x}
                                className={x === "Dismiss" ? "" : "primary"}
                              >
                                {x !== "Dismiss" && <Check size={16} />}
                                {x === "Confirm"
                                  ? "It is a threat"
                                  : x === "Dismiss"
                                    ? "False alarm"
                                    : x === "Resolve"
                                      ? "Fixed"
                                      : "Send to review"}
                              </button>
                            ))}
                          </div>
                        </form>
                      )}
                      <h2>Save the evidence</h2>
                      <div className="line">
                        {(demo ? ["json"] : ["json", "pdf", "pcap"]).map(
                          (f) => (
                            <button
                              key={f}
                              onClick={() => download(selected, f)}
                            >
                              <Download size={16} />
                              {f.toUpperCase()}
                            </button>
                          ),
                        )}
                      </div>
                    </>
                  )}
                  <h2>Also on {selected.asset}</h2>
                  {signals
                    .filter(
                      (i) => i.asset === selected.asset && i.id !== selected.id,
                    )
                    .slice(0, 8)
                    .map((i) => (
                      <button
                        className="also"
                        key={i.id}
                        onClick={() => show(i.id)}
                      >
                        {risk(i.risk)}
                        <span>
                          {i.title}
                          <small>
                            {date(i.created)}, {i.state}
                          </small>
                        </span>
                      </button>
                    ))}
                </>
              )
            )}
          </section>
        </div>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(
  <HashRouter>
    <App />
  </HashRouter>,
);
