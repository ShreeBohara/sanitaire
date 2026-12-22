import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { Ajv2020 } from "ajv/dist/2020.js";
import { describe, expect, it } from "vitest";

import type { Event, EventBody } from "../src/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const schema = JSON.parse(readFileSync(join(root, "schemas", "sanitaire.schema.json"), "utf8"));
const fixtureDir = join(root, "fixtures");
const fixtures = readdirSync(fixtureDir).filter((name) => name.endsWith(".json")).sort();

const definitions: Record<string, string> = {
  event: "Event",
  log_entry: "LogEntry",
  checkpoint: "Checkpoint",
  receipt: "Receipt",
  kernel_config: "KernelConfig",
  api_request: "ApiRequest",
  api_response: "ApiResponse",
};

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

const load = (name: string): unknown => JSON.parse(readFileSync(join(fixtureDir, name), "utf8"));

const definitionFor = (name: string): string => {
  const definition = definitions[name.split(".")[0] ?? ""];
  if (!definition) throw new Error(`no definition for fixture ${name}`);
  return definition;
};

/** Compile-time check: the generated EventBody union narrows exhaustively on `type`. */
function describeBody(body: EventBody): string {
  switch (body.type) {
    case "node_registered":
      return `registered ${body.node} (${body.kind})`;
    case "edge_recorded":
      return `${body.from} -${body.kind}-> ${body.to}`;
    case "state_changed":
      return `${body.node}: ${body.from} -> ${body.to}`;
    case "decision":
      return `${body.verdict} ${body.action} for ${body.subject}`;
    case "endorsement_granted":
      return `endorsed ${body.value} for ${body.endorsement.sink}`;
    case "containment_action":
      return `${body.rung} on ${body.target}: ${body.outcome}`;
    case "revocation_requested":
      return `revoke ${body.credential}`;
    case "revocation_probed":
      return `probe ${body.credential}: ${body.verified ? "verified" : body.live ? "still live" : "unclear"}`;
    case "revocation_closed":
      return `closed ${body.credential} without proof: ${body.outcome}`;
    case "released":
      return `released ${body.node}`;
    case "delegated":
      return `${body.delegator} delegated to ${body.actor}`;
    case "delegation_revoked":
      return `revoked delegation block ${body.revocation_id}`;
    default: {
      const unreachable: never = body;
      return unreachable;
    }
  }
}

describe("fixtures", () => {
  it("cover every event variant", () => {
    const variants = schema.$defs.EventBody.oneOf.length;
    expect(fixtures.filter((name) => name.startsWith("event."))).toHaveLength(variants);
  });

  it.each(fixtures)("%s validates against the JSON Schema", (name) => {
    const validate = ajv.getSchema(`sanitaire#/$defs/${definitionFor(name)}`);
    expect(validate).toBeDefined();
    const valid = validate?.(load(name));
    expect(validate?.errors ?? []).toEqual([]);
    expect(valid).toBe(true);
  });

  it.each(fixtures.filter((name) => name.startsWith("event.")))(
    "%s narrows through the generated EventBody union",
    (name) => {
      const event = load(name) as Event;
      expect(describeBody(event.body)).not.toHaveLength(0);
    },
  );

  it("rejects unknown fields", () => {
    const validate = ajv.getSchema("sanitaire#/$defs/Checkpoint");
    const checkpoint = { ...(load("checkpoint.json") as object), surprise: 1 };
    expect(validate?.(checkpoint)).toBe(false);
  });
});
