/**
 * The Sanitaire provenance kernel for Node.js.
 *
 * {@link Kernel} wraps the napi-rs binding of the Rust kernel (`crates/node`) in the wire types
 * generated from the same schema (`@sanitaire/schema`). Requests and responses cross the boundary
 * as JSON, exactly as in the Rust and Python APIs, so every binding answers the conformance
 * vectors identically.
 *
 * The binding is the native addon for this platform (`pnpm run build`). napi-rs can also build the
 * same crate for WebAssembly; that build is blocked on a dependency (see docs/kernel.md).
 */
import { createRequire } from "node:module";

import type { ApiRequest, ApiResponse, KernelConfig } from "@sanitaire/schema";

export type { ApiRequest, ApiResponse, KernelConfig } from "@sanitaire/schema";

/** Which artifact the binding loader loaded: the native addon, or a WebAssembly (WASI) build. */
export type BindingTarget = "native" | "wasm32-wasi" | "wasm32-wasip1";

/** The class the binding exports (`crates/node/src/lib.rs`). */
interface NativeKernel {
  handle(request: string): string;
}

/** What the loader napi-rs generates next to the binary (`native/index.cjs`) exports. */
interface Binding {
  readonly Kernel: new (config: string) => NativeKernel;
  readonly __napiBindingTarget: BindingTarget;
}

function loadBinding(): Binding {
  const require = createRequire(import.meta.url);
  let loader: string;
  try {
    loader = require.resolve("../native/index.cjs");
  } catch (cause) {
    throw new Error(
      "the @sanitaire/kernel binding is not built; run `pnpm --filter @sanitaire/kernel run build`",
      { cause },
    );
  }
  return require(loader) as Binding;
}

const binding = loadBinding();

/** Which artifact this process loaded the kernel from. */
export const bindingTarget: BindingTarget = binding.__napiBindingTarget;

/**
 * A provenance kernel: the contact graph, labels, gate, evidence log and provenance tokens of one
 * kernel instance. Construct it from a {@link KernelConfig}, then send it {@link ApiRequest}s.
 */
export class Kernel {
  readonly #native: NativeKernel;

  /**
   * Builds a kernel from its configuration.
   *
   * @throws {Error} If the configuration is invalid, e.g. an empty identity, a malformed key
   *   seed, or extra policies that do not validate.
   */
  constructor(config: KernelConfig) {
    this.#native = new binding.Kernel(JSON.stringify(config));
  }

  /**
   * Handles a request. Never throws for a bad request: failures come back as an `error`
   * response, and leave the kernel's state unchanged.
   */
  handle(request: ApiRequest): ApiResponse {
    return JSON.parse(this.handleJson(JSON.stringify(request))) as ApiResponse;
  }

  /**
   * Handles a JSON `ApiRequest` and returns a JSON `ApiResponse`: the binding's whole surface,
   * for callers that already hold JSON. Malformed JSON comes back as an `invalid_request` error.
   */
  handleJson(request: string): string {
    return this.#native.handle(request);
  }
}
