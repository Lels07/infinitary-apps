import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, test } from "vitest";
import { McpBearerStore } from "./bearerStore";

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

test("SCR-18: Bearer connections retain only a reference and its intended origin", () => {
  const root = mkdtempSync(join(tmpdir(), "mcp-bearer-"));
  roots.push(root);
  const store = new McpBearerStore(root);
  expect(store.read()).toEqual([]);
  store.write([{ id: "mcp-notes", origin: "https://notes.example.test", key: "s-notes-key" }]);
  expect(new McpBearerStore(root).read()).toEqual([
    { id: "mcp-notes", origin: "https://notes.example.test", key: "s-notes-key" },
  ]);
  expect(statSync(join(root, "mcp-bearer.json")).mode & 0o777).toBe(0o600);
  expect(JSON.parse(readFileSync(join(root, "mcp-bearer.json"), "utf8"))).toEqual({
    servers: [{ id: "mcp-notes", origin: "https://notes.example.test", key: "s-notes-key" }],
  });
  store.write([{ id: "mcp-notes", origin: "https://notes.example.test" }]);
  expect(store.read()).toEqual([{ id: "mcp-notes", origin: "https://notes.example.test" }]);
  writeFileSync(join(root, "mcp-bearer.json"), "{broken");
  expect(store.read()).toBeUndefined();
});

test("SCR-18: a damaged Bearer record cannot authorize an insecure or ambiguous destination", () => {
  const root = mkdtempSync(join(tmpdir(), "mcp-bearer-"));
  roots.push(root);
  const store = new McpBearerStore(root);
  const entry = { id: "mcp-notes", origin: "https://notes.example.test", key: "s-notes-key" };
  for (const servers of [
    [{ ...entry, origin: "http://notes.example.test" }],
    [{ ...entry, origin: "https://notes.example.test/mcp" }],
    [entry, entry],
  ]) {
    writeFileSync(join(root, "mcp-bearer.json"), JSON.stringify({ servers }));
    expect(store.read()).toBeUndefined();
    expect(() => store.write(servers)).toThrow();
  }
});
