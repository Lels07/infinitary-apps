import { readFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";
import * as m from "../../src/shared/i18n/messages.generated";
import {
  INTEGRATION_APPROVAL_WORDS,
  INTEGRATION_RULE_WORDS,
  INTEGRATION_SECRET_WORDS,
  INTEGRATIONS_MCP_WORDS,
  integrationApprovalTitle,
} from "../../src/shared/integrations";
import { customApiCaFixture } from "../helpers/customApiCaFixture";
import { NOTES_LIST_TITLE, SAMPLE_NOTES, serveNotesHttp } from "../helpers/mcpStandIn";
import { scratchDir } from "../helpers/scratchDirs";
import { cardBody } from "./frames";
import type { LaunchedApp } from "./launch";
import { SPAWN_PROMPT_MARKER } from "./mockProvider";
import { heroShot, regionShot } from "./pictures";
import { promptInput } from "./prompt";
import {
  MCP_NOTES_ACTION,
  MCP_NOTES_NAME,
  MCP_NOTES_PROMPT_MARKER,
  MCP_NOTES_REASON,
  MCP_NOTES_REPORT_PREFIX,
  mcpNotes,
} from "./scenarios/mcpNotes";
import { launchSecrets, type SecretsJourneyGlobal } from "./secretsHarness";
import { settingsSection } from "./settings";
import { showCard, shownCard } from "./stack";
import { pressKey, runFromSearch, typeInto, untilFocused } from "./windowKeys";

/**
 * Native HTTPS Bearer token authentication for remote MCP servers (SCR-18).
 *
 * - Promised result: an HTTPS MCP address offers Automatic (default) and
 *   Bearer token with a masked input; non-HTTPS addresses, redirects and 401s
 *   (even with WWW-Authenticate) are refused without falling back to OAuth;
 *   a valid Bearer token connects, discovers tools, lets a crewmate read
 *   fictitious notes through the guarded HTTPS transport, keeps the token in
 *   Secrets alone, allows same-origin Edit address and token replacement or
 *   removal while clearing prior approvals, and deletes the secret on removal.
 * - Data: the stand-in notes MCP server over Streamable HTTP behind a
 *   disposable local HTTPS proxy with a disposable CA and fictitious tokens.
 * - Completion signal: crewmate report contains SAMPLE_NOTES, every MCP
 *   request carried the expected Bearer header, zero requests hit the other
 *   origin, zero browser sign-ins opened, and removal clears Secrets.
 * - Platform prerequisites: isolated Electron launcher and local HTTPS; nothing
 *   leaves this computer and no real credentials or SNCF endpoints are used.
 * - Shared resources: none; app data, disposable Secrets, CA and servers are
 *   this test's own.
 */

async function approval(page: Page, title: string) {
  await expect
    .poll(
      () =>
        page.evaluate(
          async (wanted) =>
            (await window.infinitary.cards.list()).some((card) => card.title === wanted),
          title,
        ),
      { timeout: 60_000 },
    )
    .toBe(true);
  await showCard(page, title);
  return shownCard(page, title);
}

let launched: LaunchedApp | undefined;

test.afterEach(async () => {
  await launched?.close();
  launched = undefined;
});

test("SCR-18: an HTTPS MCP server uses a Secrets-backed Bearer token from Settings without OAuth fallback", async () => {
  const userDataDir = scratchDir("infinitary-mcp-bearer-e2e-");
  const cert = customApiCaFixture(scratchDir("infinitary-mcp-bearer-ca-"));
  const notes = await serveNotesHttp("modern");
  const token = "notes_4Fq9sT2vXw8LmC3pRb7Y";
  const authorizations: { path: string; authorization: string | undefined }[] = [];
  let otherRequests = 0;

  const other = createServer({ cert: cert.leaf, key: cert.leafKey }, (_request, response) => {
    otherRequests += 1;
    response.writeHead(200);
    response.end("unexpected");
  });
  await new Promise<void>((resolve) => other.listen(0, "127.0.0.1", resolve));
  const otherPort = (other.address() as AddressInfo).port;

  const upstream = new URL(notes.url);
  const server = createServer({ cert: cert.leaf, key: cert.leafKey }, (request, response) => {
    const path = request.url ?? "/";
    if (path === "/redirect") {
      request.resume();
      response.writeHead(302, { location: `https://other.example.test:${otherPort}/mcp` });
      response.end();
      return;
    }
    authorizations.push({ path, authorization: request.headers.authorization });
    if (request.headers.authorization !== `Bearer ${token}`) {
      request.resume();
      response.writeHead(401, {
        "www-authenticate": `Bearer resource_metadata="https://other.example.test:${otherPort}/.well-known/oauth-protected-resource"`,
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
  const port = (server.address() as AddressInfo).port;
  const address = `https://gateway.example.test:${port}/mcp`;

  try {
    launched = await launchSecrets({ userDataDir, scenarios: [mcpNotes] });
    const { app, page } = launched;

    // Resolve the synthetic gateway hostname to loopback and trust only the disposable CA
    // on top of the guarded transport's real TLS/DNS options, asserting every safety flag.
    await app.evaluate(
      async ({ app: electronApp, shell }, { caPem }) => {
        const opened: string[] = [];
        (globalThis as { __fmOpened?: string[] }).__fmOpened = opened;
        shell.openExternal = async (url: string) => {
          opened.push(url);
        };
        const { createRequire, syncBuiltinESMExports } = process.getBuiltinModule("node:module");
        const require = createRequire(`${electronApp.getAppPath()}/package.json`);
        const dns = require("node:dns/promises") as typeof import("node:dns/promises");
        const https = require("node:https") as typeof import("node:https");
        const nativeLookup = dns.lookup;
        const nativeRequest = https.request;
        dns.lookup = ((hostname: string, options: import("node:dns").LookupAllOptions) =>
          hostname === "gateway.example.test" || hostname === "other.example.test"
            ? Promise.resolve([{ address: "127.0.0.1", family: 4 }])
            : nativeLookup(hostname, options)) as unknown as typeof dns.lookup;
        https.request = ((
          url: URL,
          options: import("node:https").RequestOptions,
          callback: (res: import("node:http").IncomingMessage) => void,
        ) => {
          if (url.hostname !== "gateway.example.test" && url.hostname !== "other.example.test")
            return nativeRequest(url, options, callback);
          if (
            !options.lookup ||
            options.rejectUnauthorized !== true ||
            options.agent !== false ||
            !Array.isArray(options.ca)
          ) {
            throw new Error("Unsafe HTTPS options on MCP Bearer request");
          }
          return nativeRequest(url, { ...options, ca: [...options.ca, caPem] }, callback);
        }) as typeof https.request;
        syncBuiltinESMExports();
      },
      { caPem: cert.ca },
    );
    const opened = () =>
      app.evaluate(() => (globalThis as { __fmOpened?: string[] }).__fmOpened ?? []);
    const secretCount = () =>
      app.evaluate(async () => {
        const journey = (globalThis as unknown as SecretsJourneyGlobal).secretsJourney;
        return (await journey.core.dispatch("inf:secrets:view", [])).entries.length;
      });
    const evidenceDir = process.env.INFINITARY_TASK_EVIDENCE_DIR;

    await test.step("the MCP form offers Bearer mode for HTTPS and refuses HTTP, redirects and 401 without OAuth", async () => {
      await runFromSearch(app, page, "settings.integrations");
      const tab = settingsSection(page, "integrations");
      await pressKey(tab.locator('[data-integration-add="mcp"] button'), "Enter");
      const form = tab.locator("[data-integration-mcp-form]");
      const name = form.getByLabel(INTEGRATIONS_MCP_WORDS.name);
      await untilFocused(name);
      await typeInto(name, MCP_NOTES_NAME);
      await pressKey(name, "Tab");
      const runsField = form.getByLabel(INTEGRATIONS_MCP_WORDS.runs);
      await untilFocused(runsField);
      await expect(form.locator("[data-integration-mcp-authentication]")).toHaveCount(0);

      await typeInto(runsField, address, { insert: true });
      const auth = form.locator("[data-integration-mcp-authentication]");
      await expect(auth).toBeVisible();
      const automatic = auth.getByRole("radio", { name: m.integrationsMcpAutomatic() });
      const bearer = auth.getByRole("radio", { name: m.integrationsMcpBearerToken() });
      await expect(automatic).toBeChecked();
      await expect(bearer).not.toBeChecked();

      await pressKey(bearer, " ");
      await expect(bearer).toBeChecked();
      const tokenField = auth.getByRole("textbox", {
        name: m.integrationsMcpBearerToken(),
        exact: true,
      });
      await expect(tokenField).toHaveAttribute("type", "password");
      if (evidenceDir) {
        await tokenField.fill("notes_masked_preview_token");
        await regionShot(form, join(evidenceDir, "mcp-add-after.png"));
        await heroShot(app, page, { region: form, name: "mcp-bearer-auth" });
        await tokenField.fill("");
      }

      const connect = form.getByRole("button", { name: INTEGRATIONS_MCP_WORDS.connect });
      // Non-HTTPS disables Connect and explains the HTTPS requirement.
      await runsField.fill(`http://gateway.example.test:${port}/mcp`);
      await tokenField.fill(token);
      await expect(auth).toContainText(m.integrationsMcpBearerHttps());
      await expect(connect).toBeDisabled();

      // Redirect is refused without reaching the second origin.
      await runsField.fill(`https://gateway.example.test:${port}/redirect`);
      await expect(connect).toBeEnabled();
      await connect.click();
      await expect(form.locator("[data-integration-mcp-problem]")).toContainText("redirected", {
        timeout: 30_000,
      });
      expect(otherRequests).toBe(0);

      // Wrong token returns 401 with WWW-Authenticate: refused without opening browser OAuth.
      await runsField.fill(address);
      await tokenField.fill("notes_wrong_key");
      await connect.click();
      await expect(form.locator("[data-integration-mcp-problem]")).toHaveText(
        m.integrationsMcpBearerRefused(),
        { timeout: 30_000 },
      );
      expect(await opened()).toEqual([]);
      expect(otherRequests).toBe(0);

      // Valid token connects, discovers tools and reveals the Keys slot.
      await tokenField.fill(token);
      await pressKey(tokenField, "Enter");
      const row = tab.locator('[data-integration-row="mcp-notes"]');
      await expect(row).toContainText(INTEGRATIONS_MCP_WORDS.connected, { timeout: 30_000 });
      await expect(form).toHaveCount(0);
      const actions = tab.locator('[data-integration-actions="mcp-notes"]');
      await expect(
        actions.locator(`[data-integration-action="${MCP_NOTES_ACTION}"] [data-integration-rule]`),
      ).toHaveText(INTEGRATION_RULE_WORDS.ask);
      const keysBox = tab.locator('[data-integration-keys="mcp-notes"]');
      await expect(keysBox).toContainText(m.integrationsMcpBearerToken());
      await expect(keysBox).toContainText(INTEGRATION_SECRET_WORDS.kept);
      if (evidenceDir) {
        await regionShot(keysBox, join(evidenceDir, "mcp-bearer-keys-after.png"));
      }

      // Token never appears in saved config files or the integrations view.
      const files = ["mcp.json", "mcp-bearer.json"]
        .map((file) => readFileSync(join(userDataDir, "integrations", file), "utf8"))
        .join("\n");
      expect(files).not.toContain(token);
      const view = await page.evaluate(() => window.infinitary.integrations.list());
      expect(JSON.stringify(view)).not.toContain(token);
      expect(
        authorizations.filter((entry) => entry.authorization === `Bearer ${token}`).length,
      ).toBeGreaterThanOrEqual(2);
    });

    await test.step("a crewmate reads fictitious notes through the Bearer MCP server", async () => {
      await page.keyboard.press("Escape");
      const title = `${MCP_NOTES_PROMPT_MARKER} over Bearer`;
      const input = promptInput(page);
      await input.click();
      await input.fill(`${SPAWN_PROMPT_MARKER} ${title}`);
      await input.press("Enter");
      const approvalTitle = integrationApprovalTitle(NOTES_LIST_TITLE, MCP_NOTES_NAME);
      const card = await approval(page, approvalTitle);
      await expect(cardBody(page, approvalTitle).locator("body")).toContainText(MCP_NOTES_REASON);
      await pressKey(
        card.getByRole("button", { name: INTEGRATION_APPROVAL_WORDS.always, exact: true }),
        "Enter",
      );
      const outcome = async (): Promise<string> =>
        page.evaluate(async (wanted) => {
          const row = (await window.infinitary.tasks.board()).tasks.find(
            (task) => task.title === wanted,
          );
          return row ? ((await window.infinitary.tasks.detail(row.id))?.outcome ?? "") : "";
        }, title);
      await expect.poll(outcome, { timeout: 60_000 }).toContain(MCP_NOTES_REPORT_PREFIX);
      const report = await outcome();
      for (const [index, note] of SAMPLE_NOTES.entries())
        expect(report).toContain(`${index + 1}. ${note}`);
      expect(report).not.toContain(token);
    });

    await test.step("Edit address stays on the same origin, token replacement and removal clear approvals and Secrets", async () => {
      await runFromSearch(app, page, "settings.integrations");
      const tab = settingsSection(page, "integrations");
      const row = tab.locator('[data-integration-row="mcp-notes"]');
      const menuLabel = m.settingsIntegrationsActionsLabel({ name: MCP_NOTES_NAME });
      const trigger = row.getByRole("button", { name: menuLabel });
      await pressKey(trigger, "Enter");
      const menu = page.getByRole("menu", { name: menuLabel });
      await expect(
        menu.getByRole("menuitem", { name: m.settingsIntegrationsSignInAgain() }),
      ).toHaveCount(0);
      const editItem = menu.getByRole("menuitem", { name: m.integrationsMcpEditAddress() });
      await expect(editItem).toBeVisible();
      await editItem.click();

      const editor = tab.getByRole("form", { name: m.integrationsMcpEditAddress() });
      const field = editor.getByLabel(INTEGRATIONS_MCP_WORDS.runs);
      await expect(field).toBeFocused();
      await expect(menu).toHaveCount(0);
      if (evidenceDir) await regionShot(editor, join(evidenceDir, "mcp-edit-after.png"));

      // Different origin is rejected without sending any request there.
      await field.fill(`https://other.example.test:${otherPort}/mcp`);
      await editor.getByRole("button", { name: m.integrationsMcpEditSave() }).click();
      await expect(editor).toContainText(m.integrationsMcpBearerOrigin());
      expect(otherRequests).toBe(0);

      // Same-origin path update succeeds and resets Always allow back to Asks you.
      await field.fill(`https://gateway.example.test:${port}/notes`);
      await editor.getByRole("button", { name: m.integrationsMcpEditSave() }).click();
      await expect(editor).toHaveCount(0);
      const listRule = tab.locator(
        `[data-integration-actions="mcp-notes"] [data-integration-action="${MCP_NOTES_ACTION}"] [data-integration-rule]`,
      );
      await expect(listRule).toHaveText(INTEGRATION_RULE_WORDS.ask);

      // Replace with wrong token -> 401 Bearer refused, no OAuth Sign in again button.
      const keysBox = tab.locator('[data-integration-keys="mcp-notes"]');
      const keyInput = keysBox.getByLabel(m.integrationsMcpBearerToken());
      await keyInput.fill("notes_wrong_key");
      await keysBox.getByRole("button", { name: INTEGRATION_SECRET_WORDS.replace }).click();
      await expect(row).toContainText(m.integrationsMcpBearerRefused(), { timeout: 30_000 });
      await expect(
        row.getByRole("button", { name: m.settingsIntegrationsSignInAgain() }),
      ).toHaveCount(0);
      expect(await opened()).toEqual([]);

      // Replace with valid token -> returns to connected.
      await keyInput.fill(token);
      await keysBox.getByRole("button", { name: INTEGRATION_SECRET_WORDS.replace }).click();
      await expect(row).toContainText(INTEGRATIONS_MCP_WORDS.connected, { timeout: 30_000 });

      // Remove token -> shows Not entered, sends zero requests on Check now.
      await keysBox.getByRole("button", { name: INTEGRATION_SECRET_WORDS.remove }).click();
      await expect(keysBox).toContainText(INTEGRATION_SECRET_WORDS.missing, { timeout: 30_000 });
      await expect(row).toContainText(INTEGRATION_SECRET_WORDS.missing);
      const countBeforeCheck = authorizations.length;
      await page.evaluate(() => window.infinitary.integrations.check("mcp-notes"));
      expect(authorizations).toHaveLength(countBeforeCheck);

      // Remove server -> deletes row and forgets any secret entry.
      await pressKey(trigger, "Enter");
      await page
        .getByRole("menu", { name: menuLabel })
        .getByRole("menuitem", { name: INTEGRATIONS_MCP_WORDS.remove })
        .click();
      await expect(tab.locator('[data-integration-row="mcp-notes"]')).toHaveCount(0);
      expect(await secretCount()).toBe(0);
      expect(
        JSON.parse(readFileSync(join(userDataDir, "integrations", "mcp-bearer.json"), "utf8")),
      ).toEqual({
        servers: [],
      });
    });
  } finally {
    await launched?.close();
    launched = undefined;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await new Promise<void>((resolve) => other.close(() => resolve()));
    await notes.close();
  }
});
