import { useState } from "react";
import type { AxiosInstance } from "axios";
type Indicator = {
  provider: string;
  indicator: string;
  hits: number;
  detail: string;
};
export function IntelFeed({
  api,
  report,
}: {
  api: AxiosInstance;
  report: (e: unknown) => void;
}) {
  const [feed, set] = useState<Indicator[]>([]),
    [filter, find] = useState(""),
    [busy, wait] = useState(false);
  return (
    <section>
      <h2>Outside warnings</h2>
      <p>
        Loads your own alerts, plus AbuseIPDB and Shodan if you added their
        keys.
      </p>
      <div className="line">
        <input
          placeholder="Find a source or address"
          onChange={(e) => find(e.target.value)}
        />
        <button
          disabled={busy}
          onClick={async () => {
            wait(true);
            try {
              set((await api.get("/feed")).data);
            } catch (e) {
              report(e);
            } finally {
              wait(false);
            }
          }}
        >
          Load
        </button>
      </div>
      {feed
        .filter((r) =>
          (r.provider + " " + r.indicator)
            .toLowerCase()
            .includes(filter.toLowerCase()),
        )
        .map((r, i) => (
          <div key={i} className="line">
            <code>{r.indicator}</code> · {r.provider} · {r.detail} · {r.hits}{" "}
            local events
          </div>
        ))}
    </section>
  );
}
