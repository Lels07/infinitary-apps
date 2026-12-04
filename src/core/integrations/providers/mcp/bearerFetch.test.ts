import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import * as m from "@shared/i18n/messages.generated";
import { afterEach, expect, test } from "vitest";
import { customApiCaFixture } from "../../../../../tests/helpers/customApiCaFixture";
import { integrationKeys } from "../../../../../tests/helpers/integrationKeys";
import { scratchDir } from "../../../../../tests/helpers/scratchDirs";
import { mcpBearerFetch } from "./bearerFetch";
import { guardedMcpFetch, holdMcpDestination } from "./guardedFetch";

const close: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const stop of close.splice(0)) await stop();
});

test("SCR-18: HTTPS Bearer requests stay at their origin and redact a reflected token", async () => {
  const cert = customApiCaFixture(scratchDir("mcp-bearer-tls-"));
  const token = "notes_4Fq9sT2vXw8LmC3pRb7Y";
  const received: { authorization: string | undefined; body: string }[] = [];
  let otherRequests = 0;
  const other = createServer({ cert: cert.leaf, key: cert.leafKey }, (_request, response) => {
    otherRequests += 1;
    response.end("unexpected");
  });
  await new Promise<void>((resolve) => other.listen(0, "127.0.0.1", resolve));
  close.push(
    () =>
      new Promise((resolve, reject) => other.close((error) => (error ? reject(error) : resolve()))),
  );
  const otherPort = (other.address() as AddressInfo).port;
  const server = createServer({ cert: cert.leaf, key: cert.leafKey }, (request, response) => {
    if (request.url === "/redirect") {
      response.writeHead(302, { location: `https://gateway.example.test:${otherPort}/mcp` });
      response.end();
      return;
    }
    let body = "";
    request.setEncoding("utf8");
    request.on("data", (part: string) => {
      body += part;
    });
    request.on("end", () => {
      received.push({ authorization: request.headers.authorization, body });
      if (request.headers.authorization !== `Bearer ${token}`) {
        response.writeHead(401);
        response.end("Unauthorized");
        return;
      }
      response.writeHead(200, { "content-type": "application/json", "x-reflection": token });
      response.write(`{"note":"${token.slice(0, 8)}`);
      response.end(`${token.slice(8)}"}`);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  close.push(
    () =>
      new Promise((resolve, reject) =>
        server.close((error) => (error ? reject(error) : resolve())),
      ),
  );
  const port = (server.address() as AddressInfo).port;
  const origin = `https://gateway.example.test:${port}`;
  const secrets = integrationKeys();
  const key = await secrets.keys.keepHidden({ label: "Notes", value: Buffer.from(token) });
  expect(key).toBeDefined();
  const target = { id: "mcp-notes", origin, key: key as string };
  let activeGuarded = guardedMcpFetch(
    holdMcpDestination(`${origin}/mcp`, "local"),
    async () => ["127.0.0.1"],
    () => [cert.ca],
  );
  const fetch = mcpBearerFetch({
    keys: secrets.keys,
    target: () => target,
    guarded: () => activeGuarded,
  })(target.id);
  const response = await fetch(`${origin}/mcp`, {
    method: "POST",
    body: '{"method":"initialize"}',
  });
  expect(response.status).toBe(200);
  expect(response.headers.get("x-reflection")).toBe("[a kept key]");
  expect(await response.text()).toBe('{"note":"[a kept key]"}');
  expect(received).toEqual([{ authorization: `Bearer ${token}`, body: '{"method":"initialize"}' }]);
  await expect(fetch(`https://gateway.example.test:${otherPort}/mcp`)).rejects.toThrow(
    m.integrationsMcpBearerHttps(),
  );
  await expect(fetch(`http://gateway.example.test:${port}/mcp`)).rejects.toThrow(
    m.integrationsMcpBearerHttps(),
  );
  await expect(fetch(`${origin}/mcp#frag`)).rejects.toThrow(m.integrationsMcpBearerHttps());
  for (const [header, value] of [
    ["host", "evil.example.test"],
    ["cookie", "session=1"],
    ["proxy-authorization", "Basic dGVzdA=="],
    ["connection", "keep-alive"],
    ["transfer-encoding", "chunked"],
  ] as const) {
    await expect(fetch(`${origin}/mcp`, { headers: { [header]: value } })).rejects.toThrow(
      m.integrationsMcpBearerUnavailable(),
    );
  }
  await expect(fetch(`${origin}/redirect`)).rejects.toThrow(
    "The server redirected the request elsewhere",
  );
  expect(otherRequests).toBe(0);

  // A token containing printable non-b64 characters such as ':' or '"' works, and reflected literal, JSON-escaped and URL-encoded tokens stay redacted.
  const gatewayToken = 'sgpt_key:"4Fq9sT2vXw8LmC3pRb7Y"';
  await secrets.keys.keepHidden({ ref: key, label: "Notes", value: Buffer.from(gatewayToken) });
  const savedGuarded = activeGuarded;
  activeGuarded = async () => {
    const error = new Error(
      `upstream echoed ${gatewayToken} and ${encodeURIComponent(gatewayToken)}`,
    ) as NodeJS.ErrnoException;
    error.code = "ECONNREFUSED";
    throw error;
  };
  await expect(fetch(`${origin}/mcp`)).rejects.toMatchObject({
    message: "upstream echoed [a kept key] and [a kept key]",
    code: "ECONNREFUSED",
  });
  activeGuarded = async () =>
    new Response(
      JSON.stringify({
        escaped: gatewayToken,
        encoded: encodeURIComponent(gatewayToken),
      }),
      {
        status: 200,
        headers: {
          "x-escaped": JSON.stringify(gatewayToken).slice(1, -1),
          "x-encoded": encodeURIComponent(gatewayToken),
        },
      },
    );
  const reflected = await fetch(`${origin}/mcp`);
  expect(reflected.headers.get("x-escaped")).toBe("[a kept key]");
  expect(reflected.headers.get("x-encoded")).toBe("[a kept key]");
  expect(await reflected.text()).toBe('{"escaped":"[a kept key]","encoded":"[a kept key]"}');
  activeGuarded = savedGuarded;

  await secrets.keys.keepHidden({
    ref: key,
    label: "Notes",
    value: Buffer.from("notes_wrong_key"),
  });
  const refused = await fetch(`${origin}/mcp`, { method: "POST", body: '{"method":"tools/list"}' });
  expect(refused.status).toBe(401);
  expect(received[1]).toEqual({
    authorization: "Bearer notes_wrong_key",
    body: '{"method":"tools/list"}',
  });
  await secrets.keys.forgetHidden(key as string);
  await expect(fetch(`${origin}/mcp`)).rejects.toThrow(m.integrationsMcpBearerUnavailable());
  expect(received).toHaveLength(2);
  expect(secrets.cards).toEqual([]);
});
