/**
 * Shell-argument helpers: the single owner of the `Arg` contract (text is
 * unquoted, `dynamic` marks unresolvable expansions, `quoted` marks a
 * wholly-quoted word), Arg construction, and a compact getopt-like parser.
 */
import type { CallExpr, Word, WordPart } from "sh-syntax";

export interface Arg {
  /** Unquoted textual value when static; reconstructed source for dynamic parts. */
  text: string;
  /** True when the argument contains a shell expansion we cannot resolve statically. */
  dynamic: boolean;
  /** True when the whole argument is quoted (so tilde is not expanded). */
  quoted?: boolean;
}

export interface OptionSpec {
  /** Short option characters that consume a value (rest of cluster or next arg). */
  shortValue?: string;
  /** Long option names (without `--`) that consume a value. */
  longValue?: readonly string[];
  /** Long option names that accept an attached `=value` but never consume the next arg. */
  longOptional?: readonly string[];
  /** Single-dash long option names (e.g. `find -name`) that consume the next arg. */
  singleDashValue?: readonly string[];
  /** Single-dash option names whose remaining args are data, not options (e.g. `find -exec`). */
  restArgsAfter?: readonly string[];
  /** Stop parsing options at the first operand (POSIX style). */
  stopAtOperand?: boolean;
}

export interface ParsedArgs {
  /** Short option characters seen as flags (e.g. "r", "R", "f"). */
  shortFlags: Set<string>;
  /** Long option names seen as flags without a value (e.g. "recursive"). */
  longFlags: Set<string>;
  /** Values keyed by short character or long name (e.g. "e", "regexp"). */
  values: Map<string, Arg[]>;
  /** Positional operands in order. */
  operands: Arg[];
}

export function parseArgs(args: readonly Arg[], spec: OptionSpec = {}): ParsedArgs {
  const shortValue = new Set(spec.shortValue ? Array.from(spec.shortValue) : []);
  const longValue = new Set(spec.longValue ?? []);
  const longOptional = new Set(spec.longOptional ?? []);
  const singleDashValue = new Set(spec.singleDashValue ?? []);
  const restArgsAfter = new Set(spec.restArgsAfter ?? []);
  const shortFlags = new Set<string>();
  const longFlags = new Set<string>();
  const values = new Map<string, Arg[]>();
  const operands: Arg[] = [];

  const record = (key: string, value: Arg) => {
    const list = values.get(key);
    if (list) list.push(value);
    else values.set(key, [value]);
  };
  const emptyArg: Arg = { text: "", dynamic: false };


  let separated = false;
  let stopped = false;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    const text = arg.text;
    if (separated || stopped) {
      operands.push(arg);
      continue;
    }
    if (text === "--") {
      separated = true;
      continue;
    }
    if (text === "-" || !text.startsWith("-")) {
      operands.push(arg);
      if (spec.stopAtOperand) stopped = true;
      continue;
    }
    if (restArgsAfter.has(text)) {
      // Everything after this option is data, never an option.
      separated = true;
      continue;
    }
    if (singleDashValue.has(text)) {
      const next = args[++index];
      record(text, next ?? emptyArg);
      continue;
    }
    if (text.startsWith("--")) {
      const equalAt = text.indexOf("=");
      const name = equalAt < 0 ? text.slice(2) : text.slice(2, equalAt);
      const attached = equalAt < 0 ? undefined : text.slice(equalAt + 1);
      if (longValue.has(name)) {
        if (attached !== undefined) {
          record(name, { text: attached, dynamic: arg.dynamic, quoted: arg.quoted });
        } else {
          const next = args[++index];
          record(name, next ?? emptyArg);
        }
        continue;
      }
      if (longOptional.has(name)) {
        record(name, { text: attached ?? "", dynamic: arg.dynamic, quoted: arg.quoted });
        continue;
      }
      // A plain flag carries no value; `--name=value` for an unknown option is ignored.
      if (equalAt < 0) longFlags.add(name);
      continue;
    }
    const cluster = text.slice(1);
    for (let offset = 0; offset < cluster.length; offset++) {
      const ch = cluster[offset];
      if (shortValue.has(ch)) {
        const attached = cluster.slice(offset + 1);
        if (attached) {
          record(ch, { text: attached, dynamic: arg.dynamic, quoted: arg.quoted });
        } else {
          const next = args[++index];
          record(ch, next ?? emptyArg);
        }
        break;
      }
      shortFlags.add(ch);
    }
  }
  return { shortFlags, longFlags, values, operands };
}

export function wordToArg(word: Word, source: string): Arg {
  let text = "";
  let dynamic = false;
  const quoted = word.parts.length > 0 && word.parts.every((p) => p.type === "SglQuoted" || p.type === "DblQuoted");
  const add = (part: WordPart): void => {
    switch (part.type) {
      case "Lit":
        text += part.value;
        return;
      case "SglQuoted":
        text += part.value;
        return;
      case "DblQuoted": {
        const before = text.length;
        for (const nested of part.parts) add(nested);
        if (part.right?.recovered && text.length > before && text.endsWith('"')) {
          text = text.slice(0, -1);
        }
        return;
      }
      case "ParamExp":
        text += source.slice(part.start, part.end);
        dynamic = true;
        return;
      case "CmdSubst":
      case "ProcSubst":
      case "ArithmExp":
      case "ExtGlob":
      case "BraceExp":
        text += source.slice(part.start, part.end);
        dynamic = true;
        return;
    }
  };
  for (const part of word.parts) add(part);
  return { text, dynamic, quoted };
}

export function extractCallArgs(call: CallExpr, source: string): Arg[] {
  return call.args.map((word) => wordToArg(word, source));
}

/** Lowercased basename of the command word, without a Windows `.exe` suffix. */
export function commandName(args: Arg[]): string {
  const raw = args[0]?.text ?? "";
  const base = raw.split(/[\\/]/).pop() ?? raw;
  return base.toLowerCase().replace(/\.exe$/, "");
}

export function optionValues(parsed: ParsedArgs, ...keys: string[]): Arg[] {
  const result: Arg[] = [];
  for (const key of keys) {
    const list = parsed.values.get(key);
    if (list) result.push(...list);
  }
  return result;
}

/** Basic shell word splitting used only as a malformed-syntax fallback. */
export function fallbackTokens(input: string): Arg[] {
  const tokens: Arg[] = [];
  let current = "";
  let dynamic = false;
  let quoted = false;
  let inSingle = false;
  let inDouble = false;
  let started = false;
  const flush = () => {
    if (!started) return;
    tokens.push({ text: current, dynamic, quoted: quoted && !dynamic });
    current = "";
    dynamic = false;
    quoted = false;
    started = false;
  };
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inSingle) {
      if (ch === "'") inSingle = false;
      else current += ch;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
      else if (ch === "\\" && i + 1 < input.length) current += input[++i];
      else {
        if (ch === "$" || ch === "`") dynamic = true;
        current += ch;
      }
      continue;
    }
    if (ch === " ") {
      flush();
      continue;
    }
    if (ch === "'") {
      started = true;
      quoted = true;
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      started = true;
      quoted = true;
      inDouble = true;
      continue;
    }
    if (ch === "\\" && i + 1 < input.length) {
      started = true;
      current += input[++i];
      continue;
    }
    if (ch === "$" || ch === "`") {
      started = true;
      dynamic = true;
    }
    started = true;
    current += ch;
  }
  flush();
  return tokens;
}
