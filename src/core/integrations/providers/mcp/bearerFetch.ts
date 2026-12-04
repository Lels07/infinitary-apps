import { randomUUID } from "node:crypto";
import * as m from "@shared/i18n/messages.generated";
import { isValidMcpBearerToken } from "@shared/integrations";
import type { BrokerInput } from "../../../secrets/brokers";
import { canonical, sha256 } from "../../../secrets/custody";
import { type IntegrationKeys, REDACTED } from "../../secrets";
import { McpAddressError, type McpFetch } from "./guardedFetch";

export type McpBearerTarget = {
  id: string;
  origin: string;
  key: string;
};

type Pending = {
  target: McpBearerTarget;
  url: string;
  method: string;
  headers: [string, string][];
  body?: string;
  signal?: AbortSignal;
};

type BearerBrokerResult =
  | { ok: true; response: Response }
  | { ok: false; kind: "address" | "error"; message: string; code?: string };

const BROKER = "mcp-bearer";

const FORBIDDEN_HEADERS = new Set([
  "authorization",
  "host",
  "cookie",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "content-length",
  "te",
  "trailer",
  "upgrade",
  "expect",
]);

function hasForbiddenHeader(headers: Headers): boolean {
  for (const name of headers.keys()) {
    const lower = name.toLowerCase();
    if (FORBIDDEN_HEADERS.has(lower) || lower.startsWith("proxy-")) return true;
  }
  return false;
}

function redactionForms(token: string): string[] {
  const forms = new Set<string>([token]);
  const jsonEscaped = JSON.stringify(token).slice(1, -1);
  if (jsonEscaped) forms.add(jsonEscaped);
  const urlEncoded = encodeURIComponent(token);
  if (urlEncoded) forms.add(urlEncoded);
  return [...forms].sort((a, b) => b.length - a.length);
}

function redactText(text: string, forms: readonly string[]): string {
  let out = text;
  for (const form of forms) out = out.split(form).join(REDACTED);
  return out;
}

export function mcpBearerFetch(options: {
  keys: IntegrationKeys;
  target(id: string): McpBearerTarget | undefined;
  guarded(id: string): McpFetch | undefined;
}): (id: string) => McpFetch {
  const pending = new Map<string, Pending>();
  let registered = false;
  const current = (target: McpBearerTarget) => {
    const found = options.target(target.id);
    return found?.id === target.id && found.origin === target.origin && found.key === target.key;
  };
  const ensureRegistered = () => {
    if (registered) return;
    registered = true;
    options.keys.registerBroker({
      id: BROKER,
      signIn: true,
      async prepare(input: BrokerInput) {
        if (typeof input !== "string") return undefined;
        const request = pending.get(input);
        if (!request || !current(request.target)) return undefined;
        const guarded = options.guarded(request.target.id);
        if (!guarded) return undefined;
        const { target, url, method, headers, body, signal } = request;
        const facts = {
          broker: BROKER,
          label: m.integrationsMcpBearerToken(),
          destination: target.origin,
          operation: m.integrationsMcpAuthentication(),
          inputDigest: sha256(canonical({ url, method, headers, body: body ?? null })),
          read: false,
          result: m.integrationsMcpAuthentication(),
          secrets: { bearer: target.key },
        };
        return {
          facts,
          async run(values: Readonly<Record<string, Buffer>>): Promise<BearerBrokerResult> {
            if (!current(target))
              return { ok: false, kind: "error", message: m.integrationsMcpEditChanged() };
            const token = values.bearer?.toString("utf8");
            if (!token || !isValidMcpBearerToken(token))
              return { ok: false, kind: "error", message: m.integrationsMcpBearerUnavailable() };
            const sent = new Headers(headers);
            if (hasForbiddenHeader(sent))
              return { ok: false, kind: "error", message: m.integrationsMcpBearerUnavailable() };
            const forms = redactionForms(token);
            // i18n-exempt: the HTTP authorization scheme's own name
            sent.set("authorization", `Bearer ${token}`);
            sent.set("accept-encoding", "identity");
            let response: Response;
            try {
              response = await guarded(url, {
                method,
                headers: sent,
                ...(body === undefined ? {} : { body }),
                ...(signal ? { signal } : {}),
                redirect: "error",
                credentials: "omit",
              });
            } catch (error) {
              const raw = error instanceof Error ? error.message : String(error);
              const code = (error as NodeJS.ErrnoException | undefined)?.code;
              return {
                ok: false,
                kind: error instanceof McpAddressError ? "address" : "error",
                message: redactText(raw, forms),
                ...(typeof code === "string" ? { code } : {}),
              };
            }
            const encoding = response.headers.get("content-encoding");
            if (response.redirected || (encoding && encoding.toLowerCase() !== "identity")) {
              void response.body?.cancel().catch(() => undefined);
              return { ok: false, kind: "address", message: m.integrationsMcpBearerUnreadable() };
            }
            return { ok: true, response: redactResponse(response, forms) };
          },
        };
      },
    });
  };

  return (id) =>
    async (input, init = {}) => {
      const target = options.target(id);
      if (!target || !current(target)) throw new Error(m.integrationsMcpBearerUnavailable());
      const url = new URL(typeof input === "string" ? input : input.href);
      if (
        url.protocol !== "https:" ||
        url.origin !== target.origin ||
        url.username ||
        url.password ||
        url.hash
      )
        throw new McpAddressError(m.integrationsMcpBearerHttps());
      const headers = new Headers(init.headers);
      if (hasForbiddenHeader(headers)) throw new Error(m.integrationsMcpBearerUnavailable());
      if (init.body != null && typeof init.body !== "string")
        throw new Error(m.integrationsMcpBearerUnavailable());
      ensureRegistered();
      const requestId = randomUUID();
      pending.set(requestId, {
        target: { ...target },
        url: url.href,
        method: init.method ?? "GET",
        headers: [...headers.entries()],
        ...(typeof init.body === "string" ? { body: init.body } : {}),
        ...(init.signal ? { signal: init.signal } : {}),
      });
      try {
        const used = await options.keys.use({
          id: randomUUID(),
          reason: m.integrationsMcpBearerHint(),
          broker: BROKER,
          input: requestId,
        });
        if (used.state !== "completed" || !isBearerResult(used.result))
          throw new Error(m.integrationsMcpBearerUnavailable());
        if (!used.result.ok) {
          if (used.result.kind === "address") throw new McpAddressError(used.result.message);
          const error = new Error(used.result.message) as NodeJS.ErrnoException;
          if (used.result.code) error.code = used.result.code;
          throw error;
        }
        return used.result.response;
      } finally {
        pending.delete(requestId);
      }
    };
}

function isBearerResult(value: unknown): value is BearerBrokerResult {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<BearerBrokerResult>;
  if (candidate.ok === true) return candidate.response instanceof Response;
  if (candidate.ok === false)
    return (
      (candidate.kind === "address" || candidate.kind === "error") &&
      typeof candidate.message === "string" &&
      (candidate.code === undefined || typeof candidate.code === "string")
    );
  return false;
}

function redactResponse(response: Response, forms: readonly string[]): Response {
  const headers = new Headers();
  for (const [name, value] of response.headers) {
    if (name !== "content-length") headers.append(name, redactText(value, forms));
  }
  if (!response.body) return new Response(null, { status: response.status, headers });
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let held = "";
  const flush = (final: boolean) => {
    let output = "";
    while (true) {
      let bestIndex = -1;
      let bestLength = 0;
      for (const form of forms) {
        const match = held.indexOf(form);
        if (
          match !== -1 &&
          (bestIndex === -1 ||
            match < bestIndex ||
            (match === bestIndex && form.length > bestLength))
        ) {
          bestIndex = match;
          bestLength = form.length;
        }
      }
      if (bestIndex === -1) break;
      output += `${held.slice(0, bestIndex)}${REDACTED}`;
      held = held.slice(bestIndex + bestLength);
    }
    let keep = 0;
    if (!final) {
      for (const form of forms) {
        for (let size = Math.min(held.length, form.length - 1); size > keep; size -= 1) {
          if (held.endsWith(form.slice(0, size))) {
            keep = size;
            break;
          }
        }
      }
    }
    output += held.slice(0, held.length - keep);
    held = held.slice(held.length - keep);
    return output;
  };
  const body = response.body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        held += decoder.decode(chunk, { stream: true });
        const output = flush(false);
        if (output) controller.enqueue(encoder.encode(output));
      },
      flush(controller) {
        held += decoder.decode();
        const output = flush(true);
        if (output) controller.enqueue(encoder.encode(output));
      },
    }),
  );
  return new Response(body, { status: response.status, headers });
}
