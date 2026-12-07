import { existsSync, mkdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { discover, ext, read, tablesWithoutRls, type TableWithoutRls } from "../scanners/vibe.js";

/**
 * `argus-codescan fix rls`: write the migration that turns Row Level Security on.
 *
 * Same logic as argus-scan (packages/python/src/argus/remediation/supabase_rls.py); both are
 * tested against packages/python/tests/fixtures/rls_fix_samples.json.
 *
 * - every public table without RLS gets `enable row level security`;
 * - a table with an owner column (a uuid that references auth.users, or a uuid named user_id /
 *   owner_id / created_by / author_id) also gets owner-only policies;
 * - a table without one, or one that already has policies, only gets RLS turned on, with the
 *   choices listed as comments.
 * Nothing is written unless asked (--write), and an existing file is never overwritten.
 */
export const OWNER_NAMES = ["user_id", "owner_id", "created_by", "author_id"] as const;
const AUTH_USERS = /\breferences\s+auth\s*\.\s*users\b/i;
const TABLE_FK =
  /^\s*(?:constraint\s+\S+\s+)?foreign\s+key\s*\(\s*"?(\w+)"?\s*\)\s*references\s+auth\s*\.\s*users\b/i;
const TABLE_LEVEL = /^\s*(?:constraint|primary\s+key|unique|check|foreign\s+key|exclude)\b/i;
const COLUMN = /^\s*"?(\w+)"?\s+(\w+)/i;

export interface RlsPlan {
  table: string;
  file: string;
  line: number;
  owner: string | null;
  hasPolicies: boolean;
  /** user_id etc. that isn't a uuid (Clerk, Auth0 ids). */
  textOwner: string | null;
}

/** The column list of the CREATE TABLE at `start`: the text inside its outer parentheses. */
function body(text: string, start: number): string {
  const openAt = text.indexOf("(", start);
  if (openAt < 0) return "";
  let depth = 0;
  let quote = "";
  for (let i = openAt; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = "";
      continue;
    }
    if (ch === "'" || ch === '"') quote = ch;
    else if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) return text.slice(openAt + 1, i);
    }
  }
  return "";
}

function splitTopLevel(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = "";
  for (const ch of text.replace(/--[^\n]*/g, "")) {
    if (ch === "(") depth++;
    else if (ch === ")") depth--;
    if (ch === "," && depth === 0) {
      parts.push(current);
      current = "";
    } else current += ch;
  }
  parts.push(current);
  return parts.map((p) => p.trim()).filter(Boolean);
}

function columns(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const part of splitTopLevel(text)) {
    if (TABLE_LEVEL.test(part)) continue;
    const m = COLUMN.exec(part);
    if (m) out.set(m[1].toLowerCase(), m[2].toLowerCase());
  }
  return out;
}

export function textOwnerColumn(text: string): string | null {
  const cols = columns(text);
  return OWNER_NAMES.find((n) => cols.has(n) && cols.get(n) !== "uuid") ?? null;
}

/** The column that says which signed-in user owns a row, or null. */
export function ownerColumn(text: string): string | null {
  const cols = new Map<string, string>();
  for (const part of splitTopLevel(text)) {
    const fk = TABLE_FK.exec(part);
    if (fk) return fk[1].toLowerCase();
    if (TABLE_LEVEL.test(part)) continue;
    const m = COLUMN.exec(part);
    if (!m) continue;
    const name = m[1].toLowerCase();
    if (AUTH_USERS.test(part)) return name;
    cols.set(name, m[2].toLowerCase());
  }
  // By name only when it is a uuid: auth.uid() is a uuid, and a text user_id usually holds
  // another provider's id (Clerk, Auth0), where these policies would lock everyone out.
  return OWNER_NAMES.find((n) => cols.get(n) === "uuid") ?? null;
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function planOne(t: TableWithoutRls, allSql: string): RlsPlan {
  const b = body(read(t.path), t.offset);
  const owner = ownerColumn(b);
  const policy = new RegExp(
    `\\bcreate\\s+policy\\b[^;]*?\\bon\\s+(?:"?public"?\\s*\\.\\s*)?"?${escapeRe(t.table)}"?(?![\\w$])`,
    "i",
  );
  return {
    table: t.table,
    file: t.file,
    line: t.line,
    owner,
    hasPolicies: policy.test(allSql),
    textOwner: owner ? null : textOwnerColumn(b),
  };
}

export function plan(target: string): RlsPlan[] {
  const project = discover(target);
  const missing = tablesWithoutRls(project);
  const allSql = project.files.filter((f) => ext(f) === ".sql").map(read).join("\n");
  return missing.map((t) => planOne(t, allSql));
}

export function migrationSql(plans: RlsPlan[]): string {
  const out = [
    "-- Turn on Row Level Security for public tables that don't have it.",
    "-- Written by Argus (fix rls). Read it before you apply it: owner policies assume the",
    "-- column named below holds the id of the signed-in Supabase user (auth.uid()).",
    "",
  ];
  for (const p of plans) {
    const t = `public.${p.table}`;
    out.push(`-- ${t} (created in ${p.file}:${p.line})`, `alter table ${t} enable row level security;`);
    if (p.hasPolicies) {
      out.push("-- It already has policies in your migrations; they apply once RLS is on.", "");
      continue;
    }
    if (p.owner) {
      const who = `(select auth.uid()) = ${p.owner}`;
      out.push(
        `create policy "${p.table}: owners can read" on ${t}`,
        `  for select to authenticated using (${who});`,
        `create policy "${p.table}: owners can insert" on ${t}`,
        `  for insert to authenticated with check (${who});`,
        `create policy "${p.table}: owners can update" on ${t}`,
        `  for update to authenticated using (${who}) with check (${who});`,
        `create policy "${p.table}: owners can delete" on ${t}`,
        `  for delete to authenticated using (${who});`,
        "",
      );
      continue;
    }
    if (p.textOwner) {
      const c = p.textOwner;
      out.push(
        `-- ${c} isn't a uuid, so it probably holds another sign-in provider's id (Clerk,`,
        "-- Auth0) and auth.uid() won't match it. No policy is added: until you add one, only",
        "-- the service role (your server) can read or write this table. If your provider's",
        "-- user id is in the JWT's sub claim, this keeps rows private to their owner:",
        `-- create policy "${p.table}: owners only" on ${t} for all to authenticated`,
        `--   using ((select auth.jwt() ->> 'sub') = ${c}) with check ((select auth.jwt() ->> 'sub') = ${c});`,
        "",
      );
      continue;
    }
    out.push(
      "-- No owner column found, so no policy is added: until you add one, only the service",
      "-- role (your server) can read or write this table. Pick what fits:",
      `-- create policy "${p.table}: anyone can read" on ${t} for select to anon, authenticated using (true);`,
      `-- create policy "${p.table}: signed-in users can read" on ${t} for select to authenticated using (true);`,
      "",
    );
  }
  return `${out.join("\n").trimEnd()}\n`;
}

/** supabase/migrations/<timestamp>_argus_enable_rls.sql, when the project has a supabase/ folder. */
export function migrationPath(root: string, now = new Date()): string | null {
  let base = root;
  try {
    if (!statSync(root).isDirectory()) base = dirname(root);
  } catch {
    return null;
  }
  const supabase = join(base, "supabase");
  if (!existsSync(supabase) || !statSync(supabase).isDirectory()) return null;
  const stamp = now.toISOString().replace(/[-:T]/g, "").slice(0, 14);
  return join(supabase, "migrations", `${stamp}_argus_enable_rls.sql`);
}

function usage(): void {
  console.log(`Usage: npx argus-codescan fix rls [path] [--write] [--output FILE]

Supabase: write a migration that turns Row Level Security on for every public table without
it, with owner-only policies where a table has an owner column. Prints it unless --write.

  --write          Save it as supabase/migrations/<timestamp>_argus_enable_rls.sql
  --output FILE    Save it to FILE instead`);
}

export function runFixCli(args: string[]): number {
  const help = args.includes("--help") || args.includes("-h");
  if (args[0] !== "rls" || help) {
    usage();
    return help || args.length === 0 ? 0 : 2;
  }
  let target = ".";
  let write = false;
  let output: string | undefined;
  const rest = args.slice(1);
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "--write") write = true;
    else if ((a === "--output" || a === "-o") && rest[i + 1]) output = rest[++i];
    else if (!a.startsWith("-")) target = a;
  }
  if (!existsSync(target)) {
    console.error(`Not found: ${target}`);
    return 2;
  }
  const plans = plan(target);
  if (!plans.length) {
    console.error("Every public Supabase table already has Row Level Security. Nothing to fix.");
    return 0;
  }
  const sql = migrationSql(plans);
  const owners = plans.filter((p) => p.owner && !p.hasPolicies).length;
  console.error(`${plans.length} table(s) without Row Level Security; owner-only policies for ${owners}.`);

  let dest = output ?? null;
  if (write && !dest) {
    dest = migrationPath(target);
    if (!dest) {
      console.error(
        "No supabase/ folder here, so there's no migrations folder to write to. Use --output FILE, or run it from your project root.",
      );
      return 2;
    }
  }
  if (!dest) {
    process.stdout.write(sql);
    const hint = migrationPath(target);
    const where = hint ? ` (${dirname(hint)}/…)` : "";
    console.error(
      `Preview only. Add --write to save it as a new migration${where}, review it, then apply it with \`supabase db push\`.`,
    );
    return 0;
  }
  if (existsSync(dest)) {
    console.error(`${dest} already exists; not overwriting it.`);
    return 2;
  }
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, sql, "utf8");
  console.error(`Wrote ${dest}. Review it, then apply it with \`supabase db push\`.`);
  return 0;
}
