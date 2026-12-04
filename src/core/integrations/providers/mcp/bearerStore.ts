import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { secretRefSchema } from "@shared/secrets";
import { z } from "zod";

const FILE = "mcp-bearer.json";
const entrySchema = z
  .object({
    id: z.string().min(1).max(48),
    origin: z
      .string()
      .url()
      .max(2048)
      .refine((value) => {
        const url = new URL(value);
        return url.protocol === "https:" && url.origin === value;
      }),
    key: secretRefSchema.optional(),
    prepared: secretRefSchema.optional(),
    retired: z.array(secretRefSchema).optional(),
  })
  .strict();
const fileSchema = z
  .object({ servers: z.array(entrySchema) })
  .strict()
  .refine(({ servers }) => new Set(servers.map(({ id }) => id)).size === servers.length)
  .refine(({ servers }) => {
    const refs = servers.flatMap(({ key, prepared, retired }) => [
      ...(key ? [key] : []),
      ...(prepared ? [prepared] : []),
      ...(retired ?? []),
    ]);
    return new Set(refs).size === refs.length;
  });
export type McpBearerEntry = z.infer<typeof entrySchema>;

export class McpBearerStore {
  constructor(readonly root: string) {}

  read(): McpBearerEntry[] | undefined {
    let raw: string;
    try {
      raw = readFileSync(join(this.root, FILE), "utf8");
    } catch (error) {
      return (error as NodeJS.ErrnoException).code === "ENOENT" ? [] : undefined;
    }
    try {
      return fileSchema.parse(JSON.parse(raw)).servers;
    } catch {
      return undefined;
    }
  }

  write(servers: readonly McpBearerEntry[]): void {
    mkdirSync(this.root, { recursive: true, mode: 0o700 });
    const file = join(this.root, FILE);
    const temp = `${file}.${process.pid}.tmp`;
    const checked = fileSchema.parse({ servers });
    writeFileSync(temp, `${JSON.stringify(checked)}\n`, { mode: 0o600 });
    renameSync(temp, file);
  }
}
