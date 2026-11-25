import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import type { ApiRequest, ApiResponse, KernelConfig, Label } from "@sanitaire/schema";
import { Ajv2020 } from "ajv/dist/2020.js";
import { describe, expect, it } from "vitest";

import { bindingTarget, Kernel } from "../src/index.js";

/** A conformance vector (`crates/kernel/src/conformance.rs`) with every expectation filled in. */
interface Vector {
  name: string;
  description: string;
  config: KernelConfig;
  steps: { request: ApiRequest; expect: ApiResponse }[];
}

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const schema = JSON.parse(readFileSync(join(root, "schemas", "sanitaire.schema.json"), "utf8"));
const vectorDir = join(root, "conformance", "vectors");
const vectors = readdirSync(vectorDir)
  .filter((name) => name.endsWith(".json"))
  .sort()
  .map((name) => JSON.parse(readFileSync(join(vectorDir, name), "utf8")) as Vector);

const ajv = new Ajv2020({ strict: true, allErrors: true, allowUnionTypes: true });
// schemars annotates integers with Rust widths; accept them as integer formats, unsigned ones
// non-negative.
for (const format of ["uint8", "uint16", "uint32", "uint64", "uint"]) {
  ajv.addFormat(format, { type: "number", validate: (n: number) => Number.isInteger(n) && n >= 0 });
}
for (const format of ["int8", "int16", "int32", "int64", "int"]) {
  ajv.addFormat(format, { type: "number", validate: (n: number) => Number.isInteger(n) });
}
ajv.addSchema(schema, "sanitaire");
const validateResponse = ajv.getSchema("sanitaire#/$defs/ApiResponse");

/** Asserts that `response` is a valid `ApiResponse` under the JSON Schema. */
function expectSchemaValid(response: unknown): void {
  expect(validateResponse).toBeDefined();
  const valid = validateResponse?.(response);
  expect(validateResponse?.errors ?? []).toEqual([]);
  expect(valid).toBe(true);
}

/** Asserts that `response` is valid and of the `result` kind, and narrows it to that kind. */
function expectResult<R extends ApiResponse["result"]>(
  response: ApiResponse,
  result: R,
): Extract<ApiResponse, { result: R }> {
  expectSchemaValid(response);
  expect(response.result, JSON.stringify(response)).toBe(result);
  return response as Extract<ApiResponse, { result: R }>;
}

/** What `new Kernel(config)` throws, or `undefined` if it does not. */
function constructionError(config: KernelConfig): unknown {
  try {
    new Kernel(config);
  } catch (error) {
    return error;
  }
  return undefined;
}

/** A configuration with fresh random keys and the system clock, as an application would use. */
const config: KernelConfig = { kernel: "spiffe://example.org/sanitaire/kernel", episode: "node" };

// Only the native addon is built today (see docs/kernel.md for the WebAssembly status).
const expectedTarget = "native";

describe(`the kernel binding (${bindingTarget})`, () => {
  it(`loads the ${expectedTarget} build`, () => {
    expect(bindingTarget).toBe(expectedTarget);
  });

  it("finds the conformance vectors", () => {
    expect(vectors.length).toBeGreaterThanOrEqual(4);
  });

  it.each(vectors)("reproduces the $name vector exactly", (vector) => {
    const kernel = new Kernel(vector.config);
    vector.steps.forEach((step, index) => {
      const response = kernel.handle(step.request);
      expect(response, `step ${index} (${step.request.op})`).toStrictEqual(step.expect);
      expectSchemaValid(response);
    });
  });

  it("mints a provenance token that verifies back to the same label", () => {
    const kernel = new Kernel(config);
    const subject = "spiffe://example.org/agent/summarizer";
    expectResult(kernel.handle({ op: "register_node", node: subject, kind: "agent" }), "events");
    const label: Label = {
      integrity: "untrusted",
      confidentiality: "internal",
      origins: ["feed://github.com/example/cli/issues/4417", "repo://github.com/example/cli"],
      endorsements: [
        {
          id: "e1",
          sink: "tool://npm/publish",
          validator: "semver",
          fields: ["version"],
          expires: { wall_ms: 4102444800000, logical: 0, node: config.kernel },
        },
      ],
    };

    const { token } = expectResult(kernel.handle({ op: "mint_token", subject, label }), "token");
    const { facts } = expectResult(kernel.handle({ op: "verify_token", token }), "token_facts");
    expect(facts.subject).toBe(subject);
    expect(facts.label).toStrictEqual(label);
    expect(facts.revocation_ids).toHaveLength(1);
    const { info } = expectResult(kernel.handle({ op: "info" }), "info");
    expect(facts.issuer).toBe(info.token_key);
  });

  it.each(["{ not json", '{"op":"teleport"}', '{"op":"register_node"}', "[]", ""])(
    "answers the malformed request %j with an invalid_request error",
    (request) => {
      const kernel = new Kernel(config);
      const response = JSON.parse(kernel.handleJson(request)) as ApiResponse;
      expect(expectResult(response, "error").code).toBe("invalid_request");
    },
  );

  it.each<[string, KernelConfig, RegExp]>([
    ["an empty identity", { kernel: "", episode: "node" }, /kernel and episode must not be empty/],
    ["a malformed key seed", { ...config, key_seed: "not hex" }, /key_seed must be 32 bytes of hex/],
    ["extra policies that do not parse", { ...config, policies: "permit (" }, /^policy error/],
    // Untyped JavaScript callers can pass anything; the kernel's JSON parser is the last word.
    ["a missing field", { episode: "node" } as unknown as KernelConfig, /missing field `kernel`/],
  ])("throws on a configuration with %s", (_, invalid, message) => {
    const error = constructionError(invalid);
    expect(error).toBeInstanceOf(Error);
    expect(error).toMatchObject({ code: "InvalidArg", message: expect.stringMatching(message) });
  });
});
