import { Network } from "vis-network/standalone";
import { useEffect, useRef } from "react";
export default function Topology({ pairs }: { pairs: [string, string][] }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const nodes = new Map<
      string,
      { id: string; label: string; color: string }
    >();
    const edges = pairs.map(([source, target]) => {
      nodes.set("s" + source, {
        id: "s" + source,
        label: source,
        color: "#ffc24b",
      });
      nodes.set("t" + target, {
        id: "t" + target,
        label: target,
        color: "#9aa8ff",
      });
      return { from: "s" + source, to: "t" + target };
    });
    const view = new Network(
      ref.current!,
      { nodes: Array.from(nodes.values()), edges },
      {
        layout: { randomSeed: 12 },
        nodes: {
          shape: "box",
          margin: { top: 12, bottom: 12, left: 12, right: 12 },
          font: { color: "#12152f" },
        },
        edges: { arrows: "to", color: "#59629f" },
      },
    );
    return () => view.destroy();
  }, [pairs]);
  return <div ref={ref} style={{ height: 420 }} />;
}
