type Dot = {
  id: number;
  title: string;
  asset: string;
  risk: number;
  created: number;
};
export const level = (n: number) =>
  n >= 65 ? "high" : n >= 35 ? "mid" : "low";

/** The last 24 hours as a clock. One dot is one alert. */
export function Dial({
  alerts,
  open,
}: {
  alerts: Dot[];
  open: (id: number) => void;
}) {
  const now = Date.now() / 1000;
  const recent = alerts.filter((a) => a.created > now - 86400);
  const hours = new Map<number, Dot[]>();
  for (const a of recent) {
    const h = new Date(a.created * 1000).getHours();
    hours.set(h, [...(hours.get(h) ?? []), a]);
  }
  const at = (hour: number, r: number) => {
    const t = ((hour - 6) / 24) * 2 * Math.PI;
    return [170 + r * Math.cos(t), 170 + r * Math.sin(t)];
  };
  const d = new Date();
  const hand = at(d.getHours() + d.getMinutes() / 60, 142);
  const base = at(d.getHours() + d.getMinutes() / 60, 58);
  return (
    <svg
      className="dial"
      viewBox="0 0 340 340"
      role="group"
      aria-label={recent.length + " alerts in the last 24 hours"}
    >
      <circle cx="170" cy="170" r="146" className="ring" />
      <circle cx="170" cy="170" r="56" className="hub" />
      {Array.from({ length: 24 }, (_, h) => {
        const [x, y] = at(h, h % 6 ? 151 : 149);
        const [a, b] = at(h, 146);
        return h % 6 ? (
          <line key={h} x1={a} y1={b} x2={x} y2={y} className="tick" />
        ) : (
          <text
            key={h}
            x={at(h, 158)[0]}
            y={at(h, 158)[1] + 4}
            textAnchor="middle"
          >
            {["12am", "6am", "12pm", "6pm"][h / 6]}
          </text>
        );
      })}
      <line
        x1={base[0]}
        y1={base[1]}
        x2={hand[0]}
        y2={hand[1]}
        className="hand"
      />
      {[...hours].flatMap(([h, list]) =>
        list
          .sort((a, b) => b.risk - a.risk)
          .slice(0, 5)
          .map((a, i) => {
            const [x, y] = at(h + 0.5, 72 + i * 16);
            return (
              <circle
                key={a.id}
                cx={x}
                cy={y}
                r={a.risk >= 65 ? 7 : 5}
                className={"dot " + level(a.risk)}
                onClick={() => open(a.id)}
              >
                <title>{`${a.title}, ${a.asset}, risk ${a.risk}`}</title>
              </circle>
            );
          }),
      )}
      <text x="170" y="174" textAnchor="middle" className="count">
        {recent.length}
      </text>
      <text x="170" y="194" textAnchor="middle">
        in 24 hours
      </text>
    </svg>
  );
}
