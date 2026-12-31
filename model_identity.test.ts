import { describe, expect, test } from "bun:test";

import Domain from "./models/Domain";
import { buildCachedState } from "./server";

// The dashboard writes access_control through Mongoose. If the schema does not
// declare `identity`, Mongoose silently strips it and the edge never learns the
// scope, so this asserts the field survives a save and reaches the projection.
describe("access control identity scope", () => {
  test("persists through the real Domain schema", () => {
    const doc = new Domain({ domain: "alice.example.com" });
    doc.access_control = {
      mode: "allowlist",
      cidrs: ["10.0.0.0/8"],
      identity: "authenticated",
    };
    doc.markModified("access_control");

    const stored = JSON.parse(JSON.stringify(doc.toObject()));
    expect(stored.access_control.identity).toBe("authenticated");
  });

  test("rejects an unknown identity scope at the schema boundary", () => {
    const doc = new Domain({ domain: "alice.example.com" });
    doc.access_control = { mode: "off", cidrs: [], identity: "root" };
    const error = doc.validateSync();
    expect(error?.errors?.["access_control.identity"]).toBeDefined();
  });

  test("carries the scope into the agent snapshot", () => {
    const doc = new Domain({ domain: "alice.example.com" });
    doc.access_control = {
      mode: "allowlist",
      cidrs: ["10.0.0.0/8"],
      identity: "owner",
    };
    const stored = JSON.parse(JSON.stringify(doc.toObject()));

    const state = buildCachedState({
      domainDocs: [stored],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [],
      settingsDoc: {},
    });

    expect(state.domains[0]?.policy?.access).toEqual({
      mode: "allowlist",
      cidrs: ["10.0.0.0/8"],
      identity: "owner",
    });
  });
});
