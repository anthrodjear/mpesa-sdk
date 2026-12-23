import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// Mark dist/cjs as CommonJS so Node's require() treats the dual-build
// output correctly even though the package root is "type": "module".
const root = dirname(fileURLToPath(import.meta.url));
const target = join(root, "..", "dist", "cjs");
mkdirSync(target, { recursive: true });
writeFileSync(
  join(target, "package.json"),
  `${JSON.stringify({ type: "commonjs" }, null, 2)}\n`,
  "utf8",
);
