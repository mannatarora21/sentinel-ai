import { geoGraticule10, geoNaturalEarth1, geoPath } from "d3";
import { useState } from "react";
import type { Workspace } from "./main";
import type { AxiosInstance } from "axios";

export function Locations({
  data,
  mutate,
  api,
  report,
}: {
  data: Workspace;
  mutate: (path: string, body: unknown) => Promise<boolean>;
  api: AxiosInstance;
  report: (e: unknown) => void;
}) {
  const [lookup, set] = useState("");
  const sphere = { type: "Sphere" as const };
  const map = geoNaturalEarth1().fitExtent(
    [
      [20, 20],
      [940, 460],
    ],
    sphere,
  );
  const path = geoPath(map);
  const active = data.sites.filter((site) =>
    data.signals.some((x) => x.origin === site.origin),
  );
  const sources = Array.from(new Set(data.signals.map((s) => s.origin)));
  return (
    <section>
      <h2>Where they came from</h2>
      <p>
        You add the position of each address. {active.length} of{" "}
        {sources.length} are on the grid.
      </p>
      <svg
        viewBox="0 0 960 480"
        role="img"
        aria-label="World grid with saved addresses"
      >
        <path d={path(sphere)!} fill="#1b2047" stroke="#3a4282" />
        <path d={path(geoGraticule10())!} fill="none" stroke="#3a4282" />
        {active.map((site) => {
          const [x, y] = map([site.longitude, site.latitude])!;
          return (
            <g key={site.origin}>
              <circle cx={x} cy={y} r={6} fill="#ffc24b" />
              <text x={x} y={y - 10} textAnchor="middle" fill="white">
                {site.origin}
              </text>
            </g>
          );
        })}
      </svg>
      {data.user.role !== "viewer" && (
        <>
          <form
            className="line"
            onSubmit={(e) => {
              e.preventDefault();
              void mutate(
                "/site",
                Object.fromEntries(new FormData(e.currentTarget)),
              );
            }}
          >
            <select name="origin" required>
              {sources.map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
            <input
              name="latitude"
              placeholder="Latitude"
              type="number"
              min="-90"
              max="90"
              step="any"
              required
            />
            <input
              name="longitude"
              placeholder="Longitude"
              type="number"
              min="-180"
              max="180"
              step="any"
              required
            />
            <button>Save position</button>
          </form>
          <h2>Look up an address</h2>
          <p>
            Shows its past alerts here. Also asks AbuseIPDB and VirusTotal if
            you added their keys.
          </p>
          <form
            className="line"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                const r = await api.get("/reputation", {
                  params: Object.fromEntries(new FormData(e.currentTarget)),
                });
                set(JSON.stringify(r.data, null, 2));
              } catch (err) {
                report(err);
              }
            }}
          >
            <input required name="origin" placeholder="IP address" />
            <button>Look up</button>
          </form>
          <pre>{lookup}</pre>
        </>
      )}
    </section>
  );
}
