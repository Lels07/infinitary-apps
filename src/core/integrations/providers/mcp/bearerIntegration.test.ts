import { readFileSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import * as m from "@shared/i18n/messages.generated";
import { integrationLines } from "@shared/integrationActions";
import { afterEach, expect, test } from "vitest";
import { customApiCaFixture } from "../../../../../tests/helpers/customApiCaFixture";
import { allowIntegrationReads } from "../../../../../tests/helpers/integrationApprovals";
import { integrationKeys } from "../../../../../tests/helpers/integrationKeys";
import { SAMPLE_NOTES, serveNotesHttp } from "../../../../../tests/helpers/mcpStandIn";
import { scratchDir } from "../../../../../tests/helpers/scratchDirs";
import { hostEnv } from "../../../hostEnv";
import { openInMemoryDatabase } from "../../../storage/db";
import { seedTask } from "../../../tasks/seedTask";
import { TaskService } from "../../../tasks/taskService";
import { IntegrationSettingsStore, IntegrationsService } from "../../index";
import type { IntegrationKeys } from "../../secrets";
import { mcpIntegration } from "./mcpIntegration";

const STAND_IN = join(process.cwd(), "tests", "helpers", "mcpStandIn.ts");
const cleanup: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const stop of cleanup.splice(0).reverse()) await stop();
});

function lockableKeys(inner: IntegrationKeys): {
  keys: IntegrationKeys;
  setLocked: (locked: boolean) => void;
} {
  let locked = false;
  return {
    setLocked: (value) => {
      locked = value;
    },
    keys: {
      shown: () => inner.shown(),
      reference: (label) => (locked ? Promise.resolve(undefined) : inner.reference(label)),
      keepHidden: (input) => {
        if (locked) {
          input.value.fill(0);
          return Promise.resolve(undefined);
        }
        return inner.keepHidden(input);
      },
      programKeys: () => (locked ? Promise.resolve(undefined) : inner.programKeys()),
      forgetHidden: (ref) => (locked ? Promise.resolve(false) : inner.forgetHidden(ref)),
      registerBroker: (broker) => inner.registerBroker(broker),
      use: (input) => (locked ? Promise.resolve({ state: "unavailable" }) : inner.use(input)),
    },
  };
}

test("SCR-18: a kept Bearer token connects, reconnects across restart, changes and can be removed", async () => {
  const root = scratchDir("mcp-bearer-integration-");
  const cert = customApiCaFixture(root);
  const notes = await serveNotesHttp("modern");
  cleanup.push(() => notes.close());
  let expectedToken = "notes_4Fq9sT2vXw8LmC3pRb7Y";
  const token = expectedToken;
  const authorizations: (string | undefined)[] = [];
  let redirectTargetRequests = 0;
  let browserOpened = 0;
  const upstream = new URL(notes.url);
  const redirectTarget = createServer(
    { cert: cert.leaf, key: cert.leafKey },
    (_request, response) => {
      redirectTargetRequests += 1;
      response.writeHead(200);
      response.end("unexpected");
    },
  );
  await new Promise<void>((resolve) => redirectTarget.listen(0, "127.0.0.1", resolve));
  cleanup.push(
    () =>
      new Promise((resolve, reject) =>
        redirectTarget.close((error) => (error ? reject(error) : resolve())),
      ),
  );
  const redirectPort = (redirectTarget.address() as AddressInfo).port;
  const server = createServer({ cert: cert.leaf, key: cert.leafKey }, (request, response) => {
    if (request.url === "/redirect") {
      request.resume();
      response.writeHead(302, { location: `https://gateway.example.test:${redirectPort}/mcp` });
      response.end();
      return;
    }
    authorizations.push(request.headers.authorization);
    if (request.headers.authorization !== `Bearer ${expectedToken}`) {
      request.resume();
      response.writeHead(401, {
        "www-authenticate": `Bearer resource_metadata="https://gateway.example.test:${redirectPort}/.well-known/oauth-protected-resource"`,
      });
      response.end("Unauthorized");
      return;
    }
    const sent = httpRequest(
      upstream,
      { method: request.method, headers: request.headers },
      (reply) => {
        response.writeHead(reply.statusCode ?? 500, reply.headers);
        reply.pipe(response);
      },
    );
    sent.on("error", () => response.destroy());
    request.pipe(sent);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanup.push(
    () =>
      new Promise((resolve, reject) =>
        server.close((error) => (error ? reject(error) : resolve())),
      ),
  );
  const port = (server.address() as AddressInfo).port;
  const address = `https://gateway.example.test:${port}/mcp`;
  const rawKeys = integrationKeys();
  const lockedKeys = lockableKeys(rawKeys.keys);
  const db = openInMemoryDatabase();
  const tasks = new TaskService({ db, strict: true });
  seedTask(tasks, { id: "task-1", title: "Read the week's notes", status: "idle" });
  const openService = () => {
    let instance: IntegrationsService;
    const binding = mcpIntegration({
      root,
      env: () => hostEnv(),
      belowUi: (file, args) => ({ file, args: [...args] }),
      cwd: () => root,
      version: "0.0.0-test",
      changed: () => instance?.changed(),
      keys: lockedKeys.keys,
      open: async () => {
        browserOpened += 1;
      },
      resolve: async () => ["127.0.0.1"],
      roots: () => [cert.ca],
    });
    instance = new IntegrationsService({
      bindings: [binding],
      store: new IntegrationSettingsStore(root),
      asks: {
        keep: (id, ask) => tasks.delivery.keepWriteAsk(id, ask),
        take: (id, askId) => tasks.delivery.takeWriteAsk(id, askId),
        record: (id, askId, outcome) => tasks.delivery.recordWriteAskOutcome(id, askId, outcome),
      },
    });
    return instance;
  };
  let service = openService();
  cleanup.push(async () => {
    await service.dispose();
    db.close();
  });

  // Existing local stdio server stays compatible alongside Bearer HTTPS servers.
  const stdioNotes = join(root, "stdio-notes.json");
  writeFileSync(stdioNotes, JSON.stringify({ notes: SAMPLE_NOTES }));
  const stdio = await service.add(
    "mcp",
    {
      name: "Local Notes",
      runs: `'${process.execPath}' '${STAND_IN}' stdio modern '${stdioNotes}'`,
    },
    false,
  );
  expect(stdio.view.integrations[0]?.health).toBe("ok");

  // Non-HTTPS and invalid tokens are refused without leaving rows or secrets.
  await expect(
    service.add("mcp", { name: "Notes", runs: `http://127.0.0.1:${port}/mcp` }, false, token),
  ).rejects.toThrow(m.integrationsMcpBearerHttps());
  await expect(
    service.add("mcp", { name: "Notes", runs: address }, false, `Bearer ${token}`),
  ).rejects.toThrow(m.integrationsMcpBearerInvalid());
  await expect(
    service.add(
      "mcp",
      { name: "Notes", runs: `https://gateway.example.test:${port}/redirect` },
      false,
      token,
    ),
  ).rejects.toThrow("The server redirected the request elsewhere");
  expect(redirectTargetRequests).toBe(0);

  // Locked Secrets refuses adding a Bearer server cleanly and leaves no ghost record.
  lockedKeys.setLocked(true);
  await expect(service.add("mcp", { name: "Notes", runs: address }, false, token)).rejects.toThrow(
    m.integrationsMcpBearerUnavailable(),
  );
  expect(await rawKeys.entries()).toEqual([]);
  lockedKeys.setLocked(false);

  // Wrong token returns 401 with WWW-Authenticate: refused without falling back to OAuth.
  await expect(
    service.add("mcp", { name: "Notes", runs: address }, true, "notes_wrong_key"),
  ).rejects.toThrow(m.integrationsMcpBearerRefused());
  expect(browserOpened).toBe(0);
  expect(redirectTargetRequests).toBe(0);
  expect(await rawKeys.entries()).toEqual([]);

  const { id, view } = await service.add("mcp", { name: "Notes", runs: address }, false, token);
  const bearerRow = view.integrations.find((entry) => entry.id === id);
  expect(bearerRow?.secrets).toEqual([
    { name: "bearer", label: m.integrationsMcpBearerToken(), kept: true },
  ]);
  expect(readFileSync(join(root, "mcp.json"), "utf8")).not.toContain(token);
  expect(readFileSync(join(root, "mcp-bearer.json"), "utf8")).not.toContain(token);
  expect(
    authorizations.filter((value) => value === `Bearer ${token}`).length,
  ).toBeGreaterThanOrEqual(2);

  allowIntegrationReads(service);
  const answer = await service.call(
    { kind: "task", taskId: "task-1" },
    "Notes",
    "list_notes",
    {},
    "Read notes.",
  );
  expect(answer.text).toContain(SAMPLE_NOTES[0]);
  await expect(service.signInAgain(id)).rejects.toThrow(
    m.integrationsSignInNoneAgain({ name: "Notes" }),
  );
  expect(browserOpened).toBe(0);

  // Reconnect after restarting the service with the same root and Secrets custody.
  await service.dispose();
  const restartedKeys = integrationKeys();
  const refBeforeRestart = JSON.parse(readFileSync(join(root, "mcp-bearer.json"), "utf8"))
    .servers[0].key as string;
  await restartedKeys.keys.keepHidden({
    ref: refBeforeRestart,
    label: "Notes: Bearer",
    value: Buffer.from(token),
  });
  const restartedLock = lockableKeys(restartedKeys.keys);
  let restarted!: IntegrationsService;
  const restartedBinding = mcpIntegration({
    root,
    env: () => hostEnv(),
    belowUi: (file, args) => ({ file, args: [...args] }),
    cwd: () => root,
    version: "0.0.0-test",
    changed: () => restarted?.changed(),
    keys: restartedLock.keys,
    resolve: async () => ["127.0.0.1"],
    roots: () => [cert.ca],
  });
  restarted = new IntegrationsService({
    bindings: [restartedBinding],
    store: new IntegrationSettingsStore(root),
    asks: {
      keep: (taskId, ask) => tasks.delivery.keepWriteAsk(taskId, ask),
      take: (taskId, askId) => tasks.delivery.takeWriteAsk(taskId, askId),
      record: (taskId, askId, outcome) =>
        tasks.delivery.recordWriteAskOutcome(taskId, askId, outcome),
    },
  });
  service = restarted;
  await service.check(id);
  expect(service.view().integrations.find((entry) => entry.id === id)?.health).toBe("ok");
  const afterRestart = await service.call(
    { kind: "task", taskId: "task-1" },
    "Notes",
    "list_notes",
    {},
    "Read notes.",
  );
  expect(afterRestart.text).toContain(SAMPLE_NOTES[0]);

  // The first mate's integration-settings action cannot edit a Bearer server's address.
  expect(() =>
    integrationLines["integration-settings"].toRequest(
      { id, changes: { runs: `https://gateway.example.test:${port}/other` } },
      service.view(),
    ),
  ).toThrow(m.integrationsMcpEditUnavailable());

  // Revoking the token on the remote server mid-session turns the active cached link to needs_reauth without OAuth fallback.
  expectedToken = "notes_rotated_on_server";
  const revokedCall = await service.call(
    { kind: "task", taskId: "task-1" },
    "Notes",
    "list_notes",
    {},
    "Read notes after revocation.",
  );
  expect(revokedCall.refused).toBe("refused");
  expect(revokedCall.text).toContain(m.integrationsMcpBearerRefused());
  expect(service.view().integrations.find((entry) => entry.id === id)?.health).toBe("needs_reauth");
  expect(browserOpened).toBe(0);
  expectedToken = token;
  await service.check(id);
  expect(service.view().integrations.find((entry) => entry.id === id)?.health).toBe("ok");

  // Locked Secrets blocks requests and token replacement without leaking or sending requests.
  restartedLock.setLocked(true);
  const requestsWhenLocked = authorizations.length;
  await service.check(id);
  expect(authorizations).toHaveLength(requestsWhenLocked);
  expect(service.view().integrations.find((entry) => entry.id === id)?.health).toBe("unavailable");
  await expect(service.setSecret(id, "bearer", "notes_replacement_key")).rejects.toThrow(
    m.integrationsMcpBearerUnavailable(),
  );
  restartedLock.setLocked(false);

  await service.check(id);
  expect(service.view().integrations.find((entry) => entry.id === id)?.health).toBe("ok");
  const requestsBeforeAddressChange = authorizations.length;
  await expect(service.editRuns(id, `https://other.example.test:${port}/mcp`)).rejects.toThrow(
    m.integrationsMcpBearerOrigin(),
  );
  await expect(service.editRuns(id, `http://gateway.example.test:${port}/mcp`)).rejects.toThrow(
    m.integrationsMcpBearerHttps(),
  );
  expect(authorizations).toHaveLength(requestsBeforeAddressChange);
  await service.editRuns(id, `https://gateway.example.test:${port}/notes`);
  expect(
    service
      .view()
      .integrations.find((entry) => entry.id === id)
      ?.actions.find((action) => action.name === "list_notes")?.rule,
  ).toBe("ask");
  allowIntegrationReads(service);

  await service.setSecret(id, "bearer", "notes_wrong_key");
  expect(
    service
      .view()
      .integrations.find((entry) => entry.id === id)
      ?.actions.find((action) => action.name === "list_notes")?.rule,
  ).toBe("ask");
  expect(service.view().integrations.find((entry) => entry.id === id)?.health).toBe("needs_reauth");
  expect(browserOpened).toBe(0);
  await service.setSecret(id, "bearer", token);
  expect(service.view().integrations.find((entry) => entry.id === id)?.health).toBe("ok");
  await service.setSecret(id, "bearer", null);
  const requestsBefore = authorizations.length;
  await service.check(id);
  expect(authorizations).toHaveLength(requestsBefore);
  expect(service.view().integrations.find((entry) => entry.id === id)?.secrets?.[0]?.kept).toBe(
    false,
  );
  await service.remove(id);
  expect(await restartedKeys.entries()).toEqual([]);
  // Existing local stdio integration remains intact after removing the Bearer server.
  expect(service.view().integrations.map((entry) => entry.id)).toEqual([stdio.id]);
});
