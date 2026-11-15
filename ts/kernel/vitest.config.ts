import { defineConfig } from "vitest/config";

// The loader napi-rs generates (`native/index.cjs`) would load a WebAssembly build instead of the
// native addon if `NAPI_RS_FORCE_WASI` were set. Clear it so a value in the caller's shell cannot
// leak in. (The WebAssembly build is blocked on biscuit-auth; see docs/kernel.md.)
export default defineConfig({
  test: {
    env: { NAPI_RS_FORCE_WASI: "" },
  },
});
