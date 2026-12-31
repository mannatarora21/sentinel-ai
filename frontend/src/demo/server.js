// Stands in for the Python server in the online demo.
// Nothing leaves this browser tab, and nothing is ever blocked.
import { AxiosError } from "axios";
import examples from "./examples.json";
import { score } from "./score";

const KEY = "sentinel-demo";
const now = () => Math.floor(Date.now() / 1000);
const clean = (s) => String(s ?? "").trim();
const isAddress = (s) =>
  /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(s) ||
  (s.includes(":") && /^[0-9a-f:]{2,39}$/i.test(s));
const opened = now();
let db;

function fail(status, detail) {
  throw Object.assign(new Error(detail), { status });
}

function fresh() {
  const signals = examples.map(({ ago, ...e }, i) => {
    const { risk, unusual } = score(e);
    return {
      ...e,
      id: i + 1,
      created: now() - ago,
      risk,
      unusual: Number(unusual),
      state: risk >= 65 ? "Review" : "Open",
      reason: "Made-up example",
      label: null,
    };
  });
  return {
    signals: signals.reverse(),
    rules: [],
    modes: [],
    suggestions: [],
    findings: [],
    responses: [],
    reports: [],
    sites: [],
    values: [],
    audit: [
      { actor: "demo", action: "Loaded 48 made-up alerts", created: now() },
    ],
  };
}

function open() {
  if (db) return;
  try {
    db = JSON.parse(sessionStorage.getItem(KEY));
  } catch {
    db = null;
  }
  db ??= fresh();
}

function save() {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(db));
  } catch {
    // Private windows can refuse storage. Changes then last until a refresh.
  }
}

const next = (list) => Math.max(0, ...list.map((x) => x.id)) + 1;
const log = (action, actor = "guest") =>
  db.audit.unshift({ actor, action, created: now() });

function decide(row, choice, note, actor) {
  const allowed = choice === "Release" ? ["Lab only"] : ["Pending", "Failed"];
  if (!allowed.includes(row.status)) fail(409, "Response already processed");
  row.status = { Approve: "Lab only", Deny: "Denied", Release: "Removed" }[
    choice
  ];
  row.detail = note;
  log(`#${row.signal} ${choice} ${row.ip} · ${row.status} · ${note}`, actor);
}

function addAlert(b) {
  const origin = clean(b.origin);
  const title = clean(b.title);
  if (!isAddress(origin)) fail(422, "Use an IPv4 or IPv6 source");
  const event = {
    priority: Number(b.priority),
    attempts: Number(b.attempts),
    outbound_kb: Number(b.outbound_kb),
    new_device: Number(Boolean(b.new_device)),
  };
  const { risk, unusual } = score(event);
  const lower = title.toLowerCase();
  const hit = db.rules.find(
    (r) => r.enabled && lower.includes(r.pattern),
  )?.pattern;
  const watched = db.findings.some(
    (f) =>
      f.kind === "Indicator" && f.state === "Active" && f.reference === origin,
  );
  const state = watched || hit || risk >= 65 ? "Review" : "Open";
  const id = next(db.signals);
  db.signals.unshift({
    ...event,
    id,
    origin,
    title,
    asset: clean(b.asset),
    created: now(),
    risk,
    unusual: Number(unusual),
    state,
    reason: watched ? "Watchlist" : hit ? "Signature · " + hit : "Model",
    label: null,
  });
  log(`Ingested #${id} · ${clean(b.asset)}`);
  if (state !== "Review") return;
  const mode = db.modes.find((m) => m.pattern === hit)?.mode;
  if (!hit && !db.suggestions.some((s) => s.pattern === lower))
    db.suggestions.push({ pattern: lower, status: "Pending" });
  if (mode === "Notify")
    return log(`#${id} notification for ${clean(b.asset)}`, "policy");
  const row = {
    id: next(db.responses),
    signal: id,
    ip: origin,
    kind: mode || "Review block",
    status: "Pending",
    detail: "",
  };
  db.responses.unshift(row);
  if (mode === "Automatic block")
    decide(row, "Approve", "Matched explicit automatic policy", "automation");
}

function review(id, { decision, note }) {
  const [before, after, label] = {
    Escalate: ["Open", "Review", null],
    Confirm: ["Review", "Incident", 1],
    Dismiss: ["Review", "Dismissed", 0],
    Resolve: ["Incident", "Resolved", 1],
  }[decision];
  const s = db.signals.find((x) => x.id === id);
  if (s?.state !== before) fail(409, "Record changed or unavailable");
  s.state = after;
  s.label = label;
  log(`#${id} ${after} · ${note}`);
  if (before !== "Review") return;
  const reward = label ? 1 : -1;
  const band = Math.min(9, Math.floor(s.risk / 10));
  const old = db.values.find((v) => v.band === band);
  if (old) {
    old.value += 0.2 * (reward - old.value);
    old.observations++;
  } else {
    db.values.push({ band, value: reward, observations: 1 });
    db.values.sort((a, b) => a.band - b.band);
  }
  if (!label)
    for (const r of db.responses)
      if (r.signal === id && r.status === "Pending")
        Object.assign(r, { status: "Denied", detail: "Dismissed at triage" });
}

function setMode({ pattern, mode }) {
  if (mode === "Approve" || mode === "Reject") {
    const s = db.suggestions.find(
      (x) => x.pattern === pattern && x.status === "Pending",
    );
    if (!s) fail(409, "Already decided");
    s.status = mode;
    if (mode === "Approve") setRule(pattern, true);
  } else {
    db.modes = db.modes
      .filter((m) => m.pattern !== pattern)
      .concat({ pattern, mode });
  }
  log(`${mode} · ${pattern}`);
}

function setRule(pattern, enabled) {
  db.rules = db.rules
    .filter((r) => r.pattern !== pattern)
    .concat({ pattern, enabled: Number(enabled) })
    .sort((a, b) => a.pattern.localeCompare(b.pattern));
}

async function inspect(file) {
  if (file.size > 5000000) fail(413, "Limit is 5 MB");
  const bytes = new Uint8Array(await file.arrayBuffer());
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  const starts = (...b) => b.every((x, i) => bytes[i] === x);
  return {
    bytes: bytes.length,
    sha256: [...hash].map((b) => b.toString(16).padStart(2, "0")).join(""),
    zip_container: starts(0x50, 0x4b, 3, 4),
    windows_executable_header: starts(0x4d, 0x5a),
    elf_header: starts(0x7f, 0x45, 0x4c, 0x46),
  };
}

function evidence(id) {
  const asset = db.signals.find((s) => s.id === id)?.asset;
  const record = {
    selected: id,
    asset_history: db.signals.filter((s) => s.asset === asset).reverse(),
    decisions: db.audit.filter((a) => a.action.startsWith(`#${id} `)).reverse(),
    exported_by: "guest (online demo, made-up data)",
  };
  log(`Exported evidence for #${id}`);
  return new Blob([JSON.stringify(record, null, 2)], {
    type: "application/json",
  });
}

function outcomes() {
  const by = new Map();
  for (const s of db.signals)
    if (s.label !== null) {
      const o = by.get(s.title) ?? {
        title: s.title,
        reviewed: 0,
        confirmed: 0,
      };
      o.reviewed++;
      o.confirmed += s.label;
      by.set(s.title, o);
    }
  return [...by.values()];
}

async function answer(path, body, params) {
  const [, name, id, more] = path.split("/");
  const n = Number(id);
  switch (name) {
    case "workspace":
      return {
        ...db,
        user: { name: "guest", role: "admin" },
        operators: [{ name: "guest", role: "admin" }],
        trained: 0,
        automatic: false,
      };
    case "operations":
      return {
        responses: db.responses,
        suggestions: db.suggestions.filter((s) => s.status === "Pending"),
        modes: db.modes,
        reports: db.reports,
        outcomes: outcomes(),
        uptime: now() - opened,
        live_firewall: false,
      };
    case "feed":
      return [...new Set(db.signals.map((s) => s.origin))].map((origin) => {
        const mine = db.signals.filter((s) => s.origin === origin);
        return {
          provider: "Local",
          indicator: origin,
          detail: "Peak risk " + Math.max(...mine.map((s) => s.risk)),
          hits: mine.length,
        };
      });
    case "reputation":
      if (!isAddress(clean(params.origin))) fail(422, "Invalid IP");
      return {
        address: clean(params.origin),
        observations: db.signals
          .filter((s) => s.origin === clean(params.origin))
          .map(({ id, title, risk, state, asset }) => ({
            id,
            title,
            risk,
            state,
            asset,
          })),
        external: "Off in the online demo",
      };
    case "evidence":
      return evidence(parseInt(id));
    case "inspect":
      return inspect(body);
    case "signals":
      return addAlert(body);
    case "review":
      return review(n, body);
    case "policies": {
      const pattern = clean(body.pattern).toLowerCase();
      if (pattern.length < 2) fail(422, "Enter a longer phrase");
      setRule(pattern, body.enabled ?? true);
      return log(`Signature ${pattern} enabled=${body.enabled ?? true}`);
    }
    case "mode":
      return setMode(body);
    case "findings":
      if (more === "close") {
        db.findings.find((f) => f.id === n).state = "Closed";
        return log(`Closed tracking record ${n}`);
      }
      if (body.kind === "Indicator" && !isAddress(clean(body.reference)))
        fail(422, "Enter an IP address");
      db.findings.unshift({
        id: next(db.findings),
        kind: body.kind,
        reference: clean(body.reference),
        asset: clean(body.asset),
        state: "Active",
      });
      return log(`Tracking ${clean(body.reference)} · ${clean(body.asset)}`);
    case "patch":
      db.findings.find((f) => f.id === n).state = "Patch requested";
      return log(`Patch requested for finding ${n}`);
    case "response":
      return decide(
        db.responses.find((r) => r.id === n),
        body.choice,
        body.note,
      );
    case "report":
      db.reports.unshift({
        ...body,
        id: next(db.reports),
        score: Number(body.score),
      });
      return log("Imported sandbox summary " + body.name);
    case "site":
      db.sites = db.sites
        .filter((s) => s.origin !== body.origin)
        .concat({
          origin: body.origin,
          latitude: Number(body.latitude),
          longitude: Number(body.longitude),
        });
      return log("Updated source coordinates for " + body.origin);
    default:
      return fail(501, "This part needs the full app on your computer.");
  }
}

export default async function server(config) {
  open();
  const respond = (status, data) => ({
    status,
    data,
    statusText: "",
    headers: {},
    config,
  });
  try {
    const path = config.url.split("?")[0];
    const body =
      typeof config.data === "string" ? JSON.parse(config.data) : config.data;
    const data = await answer(path, body, config.params ?? {});
    save();
    if (data instanceof Blob) return respond(200, data);
    return respond(
      200,
      structuredClone(typeof data === "object" ? data : { saved: true }),
    );
  } catch (e) {
    const response = respond(e.status ?? 500, {
      detail: e.status ? e.message : "Something went wrong",
    });
    throw new AxiosError(e.message, "ERR_BAD_REQUEST", config, null, response);
  }
}
