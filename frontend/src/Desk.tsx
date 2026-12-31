import { useState, useEffect, type FormEvent } from "react";
import type { AxiosInstance } from "axios";
import type { Workspace } from "./main";
type Operations = {
  responses: {
    id: number;
    signal: number;
    ip: string;
    status: string;
    detail: string;
    kind: string;
  }[];
  suggestions: { pattern: string }[];
  modes: { pattern: string; mode: string }[];
  outcomes: { title: string; confirmed: number; reviewed: number }[];
  reports: { id: number; name: string; score: number; behaviour: string }[];
  live_firewall: boolean;
  uptime: number;
};
export function AccountHelp({ api }: { api: AxiosInstance }) {
  const [mode, set] = useState(""),
    [message, say] = useState("");
  async function send(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    try {
      const r = await api.post(
        "/" + mode,
        Object.fromEntries(new FormData(e.currentTarget)),
      );
      say(r.data.message || "Viewer account created. Sign in above.");
    } catch (e) {
      say(
        "Unable to complete request. Check details or contact the local administrator.",
      );
    }
  }
  return (
    <div className="help">
      <div className="line">
        {["register", "forgot", "reset"].map((x, i) => (
          <button
            key={x}
            onClick={() => {
              set(x === mode ? "" : x);
              say("");
            }}
          >
            {["Create account", "Forgot password", "I have a code"][i]}
          </button>
        ))}
      </div>
      {mode && (
        <form key={mode} onSubmit={send}>
          {mode === "register" && (
            <input name="name" placeholder="Username" required />
          )}
          {mode === "reset" ? (
            <input name="code" placeholder="One-time code" required />
          ) : (
            <input type="email" name="email" required placeholder="Email" />
          )}
          {mode !== "forgot" && (
            <input
              type="password"
              name="password"
              required
              minLength={12}
              placeholder="New password · 12+ characters"
            />
          )}
          <button>
            {mode === "register"
              ? "Create account"
              : mode === "forgot"
                ? "Request code"
                : "Apply reset"}
          </button>
          <p>{message}</p>
        </form>
      )}
    </div>
  );
}
export function Desk({
  api,
  data,
  page,
  mutate,
  report,
}: {
  api: AxiosInstance;
  data: Workspace;
  page: string;
  mutate: (path: string, body: unknown) => Promise<boolean>;
  report: (e: unknown) => void;
}) {
  const [ops, put] = useState<Operations>();
  const admin = data.user.role === "admin",
    write = data.user.role !== "viewer";
  useEffect(() => {
    let active = true;
    api
      .get("/operations")
      .then((r) => {
        if (active) put(r.data);
      })
      .catch(report);
    return () => {
      active = false;
    };
  }, [data, page]);
  if (!ops) return <p>Loading</p>;
  function submit(path: string) {
    return (e: FormEvent<HTMLFormElement>) => {
      e.preventDefault();
      const f = e.currentTarget;
      const payload = Object.fromEntries(new FormData(f));
      void mutate(path, payload);
      f.reset();
    };
  }
  if (page === "Responses")
    return (
      <section>
        <h2>Addresses to block</h2>
        <p>
          {ops.live_firewall
            ? "Firewall is connected. Approving will block the address."
            : "Practice mode. Decisions are saved, but nothing is really blocked."}
        </p>
        {ops.responses.length === 0 && (
          <p>Nothing to block. A new high risk alert will add one.</p>
        )}
        {ops.responses.map((r) => (
          <div key={r.id} className="line">
            <strong>
              #{r.signal} · {r.ip}
            </strong>
            {r.kind} · {r.status} {r.detail}
            {write &&
              ["Failed", "Pending", "Lab only", "Enforced"].includes(
                r.status,
              ) && (
                <form className="line" onSubmit={submit("/response/" + r.id)}>
                  <select name="choice">
                    {(["Lab only", "Enforced"].includes(r.status)
                      ? ["Release"]
                      : ["Deny", "Approve"]
                    ).map((x) => (
                      <option key={x}>{x}</option>
                    ))}
                  </select>
                  <input
                    name="note"
                    placeholder="Rationale"
                    minLength={2}
                    required
                  />
                  <button>Apply</button>
                </form>
              )}
          </div>
        ))}
      </section>
    );
  if (page === "Controls" && admin)
    return (
      <>
        <section>
          <h2>What happens on a match</h2>
          <p>
            Isolation and rate limit both use an address block. Automatic block
            acts without asking, so choose it with care.
          </p>
          {data.rules.map((r) => (
            <form className="line" key={r.pattern} onSubmit={submit("/mode")}>
              <input name="pattern" readOnly value={r.pattern} />
              <select
                name="mode"
                key={ops.modes.find((x) => x.pattern === r.pattern)?.mode}
                defaultValue={
                  ops.modes.find((x) => x.pattern === r.pattern)?.mode ||
                  "Review block"
                }
              >
                {[
                  "Review block",
                  "Review isolation",
                  "Review rate limit",
                  "Notify",
                  "Automatic block",
                ].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
              <button>Save</button>
            </form>
          ))}
          <h2>Suggested phrases</h2>
          {ops.suggestions.length === 0 && <p>No suggestions right now.</p>}
          {ops.suggestions.map((s) => (
            <div className="line" key={s.pattern}>
              {s.pattern}
              {["Approve", "Reject"].map((mode) => (
                <button
                  key={mode}
                  onClick={() => mutate("/mode", { pattern: s.pattern, mode })}
                >
                  {mode}
                </button>
              ))}
            </div>
          ))}
        </section>
        {import.meta.env.MODE !== "demo" && (
          <section>
            <h2>Manage people</h2>
            <p>You need the master password for any change here.</p>
            <form className="line" onSubmit={submit("/accounts")}>
              <select name="target">
                {data.operators.map((u) => (
                  <option key={u.name}>{u.name}</option>
                ))}
              </select>
              <select name="action">
                {[
                  "verify",
                  "viewer",
                  "analyst",
                  "admin",
                  "remove",
                  "rotate",
                ].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
              <input
                required
                name="master"
                placeholder="Master password"
                type="password"
              />
              <input
                name="replacement"
                type="password"
                placeholder="Replacement for rotation"
              />
              <button>Apply</button>
            </form>
          </section>
        )}
      </>
    );
  if (page === "Observability")
    return (
      <>
        <section>
          <h2>Service</h2>
          <dl>
            <dt>Running for</dt>
            <dd>{Math.floor(ops.uptime / 60)} minutes</dd>
            <dt>Alerts loaded</dt>
            <dd>{data.signals.length}</dd>
            <dt>Reviews learned from</dt>
            <dd>{data.trained}</dd>
          </dl>
          <h2>How reviews ended</h2>
          {!ops.outcomes.length && <p>No reviews yet.</p>}
          {ops.outcomes.map((x) => (
            <p key={x.title}>
              <strong>{x.title}</strong>: {x.confirmed} of {x.reviewed} were
              real
            </p>
          ))}
        </section>
        <section>
          <h2>Unlike the others</h2>
          {data.signals
            .filter((s) => s.unusual)
            .map((s) => (
              <p key={s.id}>
                <strong>{s.title}</strong> on {s.asset}, risk {s.risk}
              </p>
            ))}
        </section>
      </>
    );
  if (page === "Inspection")
    return (
      <section>
        <h2>Sandbox results</h2>
        <p>Tested a file somewhere else? Keep the result here.</p>
        {write && (
          <form className="line" onSubmit={submit("/report")}>
            <input name="name" required placeholder="Sample name" />
            <input
              type="number"
              min={0}
              max={10}
              step="any"
              name="score"
              placeholder="Score / 10"
              required
            />
            <input name="behaviour" required placeholder="Observed behaviour" />
            <button>Save report</button>
          </form>
        )}
        {ops.reports.map((r) => (
          <p key={r.id}>
            {r.name} · {r.score}/10 · {r.behaviour}
          </p>
        ))}
      </section>
    );
  return null;
}
