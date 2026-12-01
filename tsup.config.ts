import { defineConfig } from "tsup";

export default defineConfig([
  {
    entry: ["src/index.ts"],
    format: ["cjs", "esm"],
    dts: true,
    clean: true,
    sourcemap: false,
    target: "node20",
  },
  {
    entry: ["src/cli.ts"],
    format: ["cjs"],
    dts: false,
    clean: false,
    sourcemap: false,
    target: "node20",
    banner: {
      js: "#!/usr/bin/env node",
    },
  },
]);
