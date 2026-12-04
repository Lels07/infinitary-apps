import { formatNumber } from "@shared/i18n/format";
import * as m from "@shared/i18n/messages.generated";
import { INTEGRATIONS_MCP_WORDS, MCP_RUNS_MAX } from "@shared/integrations";
import { type FormEvent, useId, useRef, useState } from "react";
import { Button, Input } from "../design";

export function McpCommandEditor({
  runs,
  revision,
  address = false,
  onSave,
  onClose,
}: {
  runs: string;
  revision: string;
  address?: boolean;
  onSave: (runs: string, expected: string) => Promise<void>;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState(runs);
  const [saving, setSaving] = useState(false);
  const [problem, setProblem] = useState("");
  const [opening] = useState(() => ({ revision, runs }));
  const form = useRef<HTMLFormElement>(null);
  const id = useId();
  const candidate = draft.trim();
  const tooLong = candidate.length > MCP_RUNS_MAX;
  const ready = candidate !== "" && candidate !== opening.runs && !tooLong;
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!ready || saving) return;
    setSaving(true);
    setProblem("");
    try {
      await onSave(draft, opening.revision);
      if (form.current) onClose();
    } catch (caught) {
      setProblem(caught instanceof Error ? caught.message : String(caught));
    } finally {
      setSaving(false);
    }
  };
  return (
    <div className="fm-integrations-command">
      <form
        ref={form}
        aria-label={address ? m.integrationsMcpEditAddress() : m.integrationsMcpEditCommand()}
        onSubmit={submit}
        onKeyDown={(event) => {
          if (event.key === "Escape" && !saving) {
            event.stopPropagation();
            onClose();
          }
        }}
      >
        <div className="fm-forges-field">
          <label htmlFor={id}>{INTEGRATIONS_MCP_WORDS.runs}</label>
          <Input
            id={id}
            mono
            autoFocus
            autoComplete="off"
            spellCheck={false}
            value={draft}
            readOnly={saving}
            aria-invalid={tooLong || undefined}
            aria-describedby={`${id}-hint ${id}-status`}
            onChange={(event) => {
              setDraft(event.target.value);
              setProblem("");
            }}
          />
        </div>
        <p id={`${id}-hint`}>
          {address ? m.integrationsMcpEditAddressHint() : m.integrationsMcpEditHint()}
        </p>
        <p id={`${id}-status`} role="status">
          {tooLong ? m.integrationsMcpRunsTooLong({ max: formatNumber(MCP_RUNS_MAX) }) : problem}
        </p>
        <div className="fm-forges-aside-actions">
          <Button
            type="submit"
            variant="primary"
            size="sm"
            pending={saving}
            pendingLabel={INTEGRATIONS_MCP_WORDS.connecting}
            disabled={!ready}
          >
            {m.integrationsMcpEditSave()}
          </Button>
          <Button variant="ghost" size="sm" disabled={saving} onClick={onClose}>
            {INTEGRATIONS_MCP_WORDS.cancel}
          </Button>
        </div>
      </form>
    </div>
  );
}
