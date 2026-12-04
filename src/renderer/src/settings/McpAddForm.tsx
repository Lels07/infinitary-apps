import { formatNumber } from "@shared/i18n/format";
import * as m from "@shared/i18n/messages.generated";
import {
  INTEGRATION_NAME_MAX,
  INTEGRATION_SECRET_WORDS,
  INTEGRATIONS_MCP_WORDS,
  type IntegrationMcpAdd,
  isValidMcpBearerToken,
  MCP_RUNS_MAX,
} from "@shared/integrations";
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from "react";
import { Button, Input } from "../design";
import { useHereAs } from "../devices/useFirstMatePlace";

const TOO_LONG_STYLE = { fontSize: "var(--text-sm)", color: "var(--danger)" } as const;

/**
 * The form that adds an MCP server: its name, what it runs, and for an HTTPS
 * address the choice between Automatic and Bearer token authentication.
 */
export function McpAddForm({
  preset,
  waiting,
  onSigningIn,
  onAdded,
  onCancel,
}: {
  /** The server it opens with, and whether it connects at once (a pick). */
  preset: { server: IntegrationMcpAdd; go: boolean } | null;
  /** The sign-in its connect waits on, which takes the place of Connect and Cancel. */
  waiting: ReactNode;
  /** Its connect may wait for the browser's sign-in, from start to answer. */
  onSigningIn: (waiting: boolean) => void;
  onAdded: (id: string) => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState(preset?.server.name ?? "");
  const [runs, setRuns] = useState(preset?.server.runs ?? "");
  const [authentication, setAuthentication] = useState<"automatic" | "bearer">("automatic");
  const [bearerToken, setBearerToken] = useState("");
  const [connecting, setConnecting] = useState(false);
  const [problem, setProblem] = useState("");
  const ids = useId();
  const here = useHereAs();
  // The core's own limits, said under their field before Connect can send.
  const nameTooLong = name.trim().length > INTEGRATION_NAME_MAX;
  const runsTooLong = runs.trim().length > MCP_RUNS_MAX;
  let https = false;
  try {
    https = new URL(runs.trim()).protocol === "https:";
  } catch {
    https = false;
  }
  const bearerValid = isValidMcpBearerToken(bearerToken);
  const ready =
    name.trim() !== "" &&
    runs.trim() !== "" &&
    !nameTooLong &&
    !runsTooLong &&
    (authentication !== "bearer" || (https && bearerValid));
  const connect = async () => {
    if (!ready || connecting) return;
    const signingIn = authentication !== "bearer";
    setConnecting(true);
    setProblem("");
    if (signingIn) onSigningIn(true);
    try {
      const { id } = await window.infinitary.integrations.addMcp(
        { name, runs },
        { signIn: true, ...(signingIn ? {} : { bearerToken }) },
      );
      setBearerToken("");
      onAdded(id);
    } catch (caught) {
      setProblem(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (signingIn) onSigningIn(false);
      setConnecting(false);
    }
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void connect();
  };
  // A pick connects as it opens; the form stays, saying why if it cannot.
  const picked = useRef(preset?.go === true);
  useEffect(() => {
    if (!picked.current) return;
    picked.current = false;
    void connect();
  });
  return (
    <form
      className="fm-connect-aside fm-forges-aside"
      data-integration-mcp-form=""
      aria-label={INTEGRATIONS_MCP_WORDS.title}
      onSubmit={submit}
    >
      <div className="fm-forges-field">
        <label htmlFor={`${ids}-name`}>{INTEGRATIONS_MCP_WORDS.name}</label>
        <Input
          id={`${ids}-name`}
          value={name}
          placeholder={INTEGRATIONS_MCP_WORDS.namePlaceholder}
          autoComplete="off"
          autoFocus={!preset?.go}
          aria-invalid={nameTooLong || undefined}
          aria-describedby={nameTooLong ? `${ids}-name-long` : undefined}
          onChange={(event) => setName(event.target.value)}
        />
        {nameTooLong && (
          <span id={`${ids}-name-long`} data-integration-mcp-too-long="name" style={TOO_LONG_STYLE}>
            {m.integrationsMcpNameTooLong({ max: formatNumber(INTEGRATION_NAME_MAX) })}
          </span>
        )}
      </div>
      <div className="fm-forges-field">
        <label htmlFor={`${ids}-runs`}>{INTEGRATIONS_MCP_WORDS.runs}</label>
        <Input
          mono
          id={`${ids}-runs`}
          value={runs}
          placeholder={INTEGRATIONS_MCP_WORDS.runsPlaceholder}
          autoComplete="off"
          spellCheck={false}
          aria-invalid={runsTooLong || undefined}
          aria-describedby={runsTooLong ? `${ids}-runs-long ${ids}-hint` : `${ids}-hint`}
          onChange={(event) => setRuns(event.target.value)}
        />
        {runsTooLong && (
          <span id={`${ids}-runs-long`} data-integration-mcp-too-long="runs" style={TOO_LONG_STYLE}>
            {m.integrationsMcpRunsTooLong({ max: formatNumber(MCP_RUNS_MAX) })}
          </span>
        )}
      </div>
      <div id={`${ids}-hint`} style={{ fontSize: "var(--text-sm)", color: "var(--fg-3)" }}>
        {here(INTEGRATIONS_MCP_WORDS.runsHint)}
      </div>
      {(https || authentication === "bearer") && (
        <fieldset className="fm-forges-field fm-mcp-auth" data-integration-mcp-authentication="">
          <legend>{m.integrationsMcpAuthentication()}</legend>
          <label>
            <input
              type="radio"
              name={`${ids}-authentication`}
              value="automatic"
              checked={authentication === "automatic"}
              onChange={() => {
                setAuthentication("automatic");
                setBearerToken("");
              }}
            />
            {m.integrationsMcpAutomatic()}
          </label>
          <label>
            <input
              type="radio"
              name={`${ids}-authentication`}
              value="bearer"
              checked={authentication === "bearer"}
              onChange={() => setAuthentication("bearer")}
            />
            {m.integrationsMcpBearerToken()}
          </label>
          {authentication === "bearer" && (
            <div className="fm-forges-field">
              <label htmlFor={`${ids}-bearer`}>{m.integrationsMcpBearerToken()}</label>
              <Input
                id={`${ids}-bearer`}
                type="password"
                mono
                autoComplete="off"
                placeholder={INTEGRATION_SECRET_WORDS.placeholder}
                value={bearerToken}
                onChange={(event) => setBearerToken(event.target.value)}
                aria-invalid={(bearerToken !== "" && !bearerValid) || undefined}
                aria-describedby={`${ids}-bearer-hint`}
              />
              <span id={`${ids}-bearer-hint`}>
                {!https
                  ? m.integrationsMcpBearerHttps()
                  : bearerToken !== "" && !bearerValid
                    ? m.integrationsMcpBearerInvalid()
                    : m.integrationsMcpBearerHint()}
              </span>
            </div>
          )}
        </fieldset>
      )}
      <span
        role="status"
        aria-live="polite"
        aria-atomic="true"
        data-integration-mcp-problem=""
        style={{ display: "block", fontSize: "var(--text-sm)", color: "var(--danger)" }}
      >
        {problem}
      </span>
      {waiting || (
        <div className="fm-forges-aside-actions">
          <Button
            type="submit"
            variant="primary"
            size="sm"
            pending={connecting}
            pendingLabel={INTEGRATIONS_MCP_WORDS.connecting}
            disabled={!ready}
          >
            {INTEGRATIONS_MCP_WORDS.connect}
          </Button>
          <Button variant="ghost" size="sm" disabled={connecting} onClick={onCancel}>
            {INTEGRATIONS_MCP_WORDS.cancel}
          </Button>
        </div>
      )}
    </form>
  );
}
