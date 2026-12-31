// npm run check:demo - the browser must give the same scores as Python.
import checks from "./checks.json" with { type: "json" };
import { score } from "./score.js";

const wrong = checks.filter(({ event, risk, unusual }) => {
  const mine = score(event);
  return mine.risk !== risk || mine.unusual !== unusual;
});
console.log(`${checks.length - wrong.length} of ${checks.length} scores match`);
if (wrong.length) throw new Error("The browser and Python disagree");
