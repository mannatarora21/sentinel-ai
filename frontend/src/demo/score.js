// The same scoring as backend/scoring.py, for the online demo.
import model from "./model.json" with { type: "json" };

export function score(event) {
  const x = model.columns.map((c) => Math.fround(Number(event[c])));
  let paths = 0;
  for (const tree of model.forest.trees) {
    let node = tree[0];
    while (Array.isArray(node))
      node = tree[x[node[0]] <= node[1] ? node[2] : node[3]];
    paths += node;
  }
  const unusual =
    -(2 ** (-paths / model.forest.scale)) - model.forest.offset < 0;
  let sum = model.boost.start;
  for (const tree of model.boost.trees) {
    let node = tree[0];
    while (Array.isArray(node))
      node = tree[x[node[0]] < Math.fround(node[1]) ? node[2] : node[3]];
    sum += node;
  }
  const threat = 1 / (1 + Math.exp(-sum));
  return { risk: Math.round(85 * threat + (unusual ? 15 : 0)), unusual };
}
