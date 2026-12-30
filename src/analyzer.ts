/**
 * Deterministic gate for obviously dumb bash commands: broad recursive scans
 * of whole filesystems, drive roots, home directories, or UNC shares.
 *
 * This gate is deliberately narrow. Normal developer commands (git, npm,
 * sleep, log inspection, interactive tools invoked through an editor wrapper,
 * loops with breaks, etc.) are left alone.
 */
import {
  LangVariant,
  parse,
  type CallExpr,
  type Command,
  type File,
  type Stmt,
  type Word,
  type WordPart,
} from "sh-syntax";
import { fallbackTokens, parseArgs, type Arg, type OptionSpec } from "./args.ts";
import { evaluateBroadScan } from "./commands.ts";
import {
  createPathContext,
  resolveDirectory,
  withCwd,
  withUnknownCwd,
  type PathContext,
} from "./paths.ts";
import { cleanStage, splitPipelines } from "./split.ts";

export interface AnalyzeOptions {
  cwd?: string;
  env?: Record<string, string | undefined>;
  platform?: NodeJS.Platform;
}

export async function analyzeBashCommand(
  input: string,
  options: AnalyzeOptions = {},
): Promise<string | undefined> {
  if (!input.trim()) return undefined;
  let ctx = createPathContext(
    options.cwd ?? process.cwd(),
    options.env ?? process.env,
    options.platform ?? process.platform,
  );

  // Parse the whole command first so compound constructs (if/while/for/case,
  // blocks, subshells, pipelines) are evaluated with real AST semantics.
  const whole = await tryParseStage(input);
  if (whole) {
    return evalStmts(whole.file.stmts, whole.source, ctx).reason;
  }

  // Malformed input: split into stages and try each one independently.
  for (const pipeline of splitPipelines(input)) {
    for (const stage of pipeline.stages) {
      const outcome = await analyzeStage(stage, ctx);
      if (outcome.reason) return outcome.reason;
      // Pipeline stages run in subshells: their cd does not change the outer cwd.
      if (pipeline.stages.length === 1) ctx = outcome.ctx;
    }
  }
  return undefined;
}

async function analyzeStage(stage: string, ctx: PathContext): Promise<EvalResult> {
  const parsed = await tryParseStage(stage);
  if (parsed) return evalStmts(parsed.file.stmts, parsed.source, ctx);

  const cleaned = cleanStage(stage);
  if (cleaned && cleaned !== stage) {
    const cleanedParsed = await tryParseStage(cleaned);
    if (cleanedParsed) return evalStmts(cleanedParsed.file.stmts, cleanedParsed.source, ctx);
  }

  // Malformed syntax fallback: only clear textual forms are blocked.
  const tokens = fallbackTokens(cleaned || stage);
  let index = 0;
  while (index < tokens.length && tokens[index].text === "!") index++;
  if (index >= tokens.length) return { ctx };
  const unwrapped = unwrapWrappers(tokens.slice(index), ctx);
  const reason = evaluateUnwrapped(unwrapped.args, unwrapped.ctx, 0);
  if (reason) return { reason, ctx };
  return cwdEffectFromArgs(unwrapped.args, unwrapped.ctx, ctx);
}

async function tryParseStage(text: string): Promise<{ file: File; source: string } | undefined> {
  try {
    return { file: await parse(text, { variant: LangVariant.LangBash, recoverErrors: 0 }), source: text };
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------
// AST evaluation with cwd threading
// ---------------------------------------------------------------------------

interface EvalResult {
  reason?: string;
  ctx: PathContext;
}

function evalStmts(stmts: Stmt[] | null | undefined, source: string, ctx: PathContext): EvalResult {
  let current = ctx;
  for (const stmt of stmts ?? []) {
    if (!stmt) continue;
    const result = evalCommand(stmt.cmd, source, current);
    if (result.reason) return result;
    // Background jobs run in a subshell: their cd does not leak.
    if (!stmt.background) current = result.ctx;
  }
  return { ctx: current };
}

function evalCommand(cmd: Command | null | undefined, source: string, ctx: PathContext): EvalResult {
  if (!cmd) return { ctx };
  switch (cmd.type) {
    case "CallExpr": {
      const words: (Word | null | undefined)[] = [...cmd.args];
      for (const assign of cmd.assigns) if (assign.value) words.push(assign.value);
      return evalCall(extractCallArgs(cmd, source), words, source, ctx);
    }
    case "BinaryCmd": {
      const isPipe = source[cmd.opPos.offset] === "|" && source[cmd.opPos.offset + 1] !== "|";
      if (isPipe) {
        // Pipeline elements run in subshells: evaluate both, discard cwd changes.
        const left = evalCommandOrStmt(cmd.x, source, ctx);
        if (left.reason) return left;
        const right = evalCommandOrStmt(cmd.y, source, ctx);
        if (right.reason) return right;
        return { ctx };
      }
      const left = evalCommandOrStmt(cmd.x, source, ctx);
      if (left.reason) return left;
      return evalCommandOrStmt(cmd.y, source, left.ctx);
    }
    case "Subshell": {
      // A subshell's cd does not leak back to the outer shell.
      const inner = evalStmts(cmd.stmts, source, ctx);
      return { reason: inner.reason, ctx };
    }
    case "Block":
      return evalStmts(cmd.stmts, source, ctx);
    case "IfClause": {
      const cond = evalStmts(cmd.cond, source, ctx);
      if (cond.reason) return cond;
      const then = evalStmts(cmd.then, source, cond.ctx);
      if (then.reason) return then;
      return cmd.else ? evalCommand(cmd.else, source, then.ctx) : then;
    }
    case "WhileClause": {
      const cond = evalStmts(cmd.cond, source, ctx);
      if (cond.reason) return cond;
      return evalStmts(cmd.do, source, cond.ctx);
    }
    case "ForClause": {
      if (cmd.loop && "items" in cmd.loop) {
        for (const item of cmd.loop.items) {
          const nested = evalWord(item, source, ctx);
          if (nested.reason) return { reason: nested.reason, ctx };
        }
      }
      return evalStmts(cmd.do, source, ctx);
    }
    case "RepeatClause": {
      if (cmd.count) {
        const nested = evalWord(cmd.count, source, ctx);
        if (nested.reason) return { reason: nested.reason, ctx };
      }
      return evalStmts(cmd.do, source, ctx);
    }
    case "TryClause": {
      if (cmd.try) {
        const t = evalStmts(cmd.try.stmts, source, ctx);
        if (t.reason) return t;
      }
      if (cmd.always) return evalStmts(cmd.always.stmts, source, ctx);
      return { ctx };
    }
    case "CaseClause": {
      if (cmd.word) {
        const nested = evalWord(cmd.word, source, ctx);
        if (nested.reason) return { reason: nested.reason, ctx };
      }
      let current = ctx;
      for (const item of cmd.items) {
        for (const pattern of item.patterns) {
          const nested = evalWord(pattern, source, current);
          if (nested.reason) return { reason: nested.reason, ctx: current };
        }
        const body = evalStmts(item.stmts, source, current);
        if (body.reason) return body;
        current = body.ctx;
      }
      return { ctx: current };
    }
    case "TimeClause": {
      // sh-syntax parses the `time` keyword as a clause; re-attach it as a wrapper
      // so `time` options followed by a real command are unwrapped correctly.
      if (cmd.stmt?.cmd?.type === "CallExpr") {
        const call = cmd.stmt.cmd;
        const words: (Word | null | undefined)[] = [...call.args];
        for (const assign of call.assigns) if (assign.value) words.push(assign.value);
        return evalCall(
          [{ text: "time", dynamic: false }, ...extractCallArgs(call, source)],
          words,
          source,
          ctx,
        );
      }
      return evalCommandOrStmt(cmd.stmt, source, ctx);
    }
    case "CoprocClause": {
      // Coproc runs in a subshell: catch blocks inside, discard cwd changes.
      const inner = evalCommandOrStmt(cmd.stmt, source, ctx);
      return { reason: inner.reason, ctx };
    }
    case "FuncDecl":
    case "TestDecl":
      // Function bodies are deferred; README lists shell functions as a bypass.
      return { ctx };
    default:
      return { ctx };
  }
}

function evalCommandOrStmt(stmt: Stmt | null | undefined, source: string, ctx: PathContext): EvalResult {
  if (!stmt) return { ctx };
  return evalCommand(stmt.cmd, source, ctx);
}

/** Evaluate a call's word substitutions, unwrap wrappers, check, and apply cwd effect. */
function evalCall(
  args: Arg[],
  words: (Word | null | undefined)[],
  source: string,
  ctx: PathContext,
): EvalResult {
  for (const word of words) {
    if (!word) continue;
    const result = evalWord(word, source, ctx);
    if (result.reason) return { reason: result.reason, ctx };
  }
  const unwrapped = unwrapWrappers(args, ctx);
  const reason = evaluateUnwrapped(unwrapped.args, unwrapped.ctx, 0);
  if (reason) return { reason, ctx };
  return cwdEffectFromArgs(unwrapped.args, unwrapped.ctx, ctx);
}

function evalWord(word: Word, source: string, ctx: PathContext): EvalResult {
  for (const part of word.parts) {
    const result = evalWordPart(part, source, ctx);
    if (result.reason) return result;
  }
  return { ctx };
}

function evalWordPart(part: WordPart, source: string, ctx: PathContext): EvalResult {
  if (part.type === "CmdSubst" || part.type === "ProcSubst") {
    // Subshell: changes do not leak, but blocked commands inside are caught.
    const inner = evalStmts(part.stmts, source, ctx);
    return { reason: inner.reason, ctx };
  }
  if (part.type === "DblQuoted") {
    for (const nested of part.parts) {
      const result = evalWordPart(nested, source, ctx);
      if (result.reason) return result;
    }
  } else if (part.type === "ParamExp") {
    if (part.exp?.word) return evalWord(part.exp.word, source, ctx);
  } else if (part.type === "BraceExp") {
    for (const elem of part.elems) {
      const result = evalWord(elem, source, ctx);
      if (result.reason) return result;
    }
  }
  return { ctx };
}

// ---------------------------------------------------------------------------
// AST argument extraction
// ---------------------------------------------------------------------------

function wordToArg(word: Word, source: string): Arg {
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
      case "DblQuoted":
        for (const nested of part.parts) add(nested);
        return;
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

function extractCallArgs(call: CallExpr, source: string): Arg[] {
  return call.args.map((word) => wordToArg(word, source));
}

// ---------------------------------------------------------------------------
// Command dispatch
// ---------------------------------------------------------------------------

function commandName(args: Arg[]): string {
  const raw = args[0]?.text ?? "";
  const base = raw.split(/[\\/]/).pop() ?? raw;
  return base.toLowerCase().replace(/\.exe$/, "");
}

interface WrapperDef {
  spec: OptionSpec;
  /** Short/long option names whose value is a directory to chdir into. */
  chdirValues?: readonly string[];
}

const WRAPPERS: Record<string, WrapperDef> = {
  sudo: {
    spec: {
      shortValue: "ugpCDhUrT",
      longValue: ["user", "group", "prompt", "chdir", "close-from", "host", "other-user", "role", "type"],
      stopAtOperand: true,
    },
    chdirValues: ["D", "chdir"],
  },
  env: {
    spec: {
      shortValue: "uCS",
      longValue: ["unset", "chdir", "split-string"],
      stopAtOperand: true,
    },
    chdirValues: ["C", "chdir"],
  },
  nice: { spec: { shortValue: "n", longValue: ["adjustment"], stopAtOperand: true } },
  time: { spec: { shortValue: "fo", longValue: ["format", "output"], stopAtOperand: true } },
  exec: { spec: { shortValue: "a", stopAtOperand: true } },
  command: { spec: { stopAtOperand: true } },
  nohup: { spec: { stopAtOperand: true } },
  builtin: { spec: { stopAtOperand: true } },
};

/** Strip wrapper prefixes (`sudo`, `env`, `time`, ...), including their chdir options. */
function unwrapWrappers(input: Arg[], startCtx: PathContext): { args: Arg[]; ctx: PathContext } {
  let args = input;
  let ctx = startCtx;
  for (let depth = 0; depth < 4; depth++) {
    const name = commandName(args);
    const wrapper = WRAPPERS[name];
    if (!wrapper) break;
    const parsed = parseArgs(args.slice(1), wrapper.spec);
    if (name === "command" && (parsed.shortFlags.has("v") || parsed.shortFlags.has("V"))) break;
    if (wrapper.chdirValues) {
      for (const key of wrapper.chdirValues) {
        const values = parsed.values.get(key);
        const last = values?.[values.length - 1];
        if (!last) continue;
        const dir = resolveDirectory(last, ctx);
        ctx = dir === undefined ? withUnknownCwd(ctx) : withCwd(ctx, dir);
      }
    }
    let cleaned = parsed.operands;
    while (cleaned.length > 0 && /^[A-Za-z_][A-Za-z0-9_]*=/.test(cleaned[0].text)) {
      cleaned = cleaned.slice(1);
    }
    if (cleaned.length === 0) break;
    if (cleaned.length === args.length && cleaned.every((item, i) => item === args[i])) break;
    args = cleaned;
  }
  return { args, ctx };
}

function skipLeadingFlags(args: Arg[]): Arg[] {
  let index = 1;
  while (index < args.length) {
    const text = args[index].text;
    if (text === "--") {
      index++;
      break;
    }
    if (!text.startsWith("-") || text === "-") break;
    index++;
  }
  return args.slice(index);
}

function evaluateCall(rawArgs: Arg[], ctx: PathContext, depth: number): string | undefined {
  const unwrapped = unwrapWrappers(rawArgs, ctx);
  return evaluateUnwrapped(unwrapped.args, unwrapped.ctx, depth);
}

function evaluateUnwrapped(args: Arg[], ctx: PathContext, depth: number): string | undefined {
  if (args.length === 0) return undefined;
  const name = commandName(args);

  if (name === "npx" && depth < 2) {
    const index = npxCommandIndex(args);
    if (index < args.length) return evaluateCall(args.slice(index), ctx, depth + 1);
    return undefined;
  }

  return evaluateBroadScan(name, args, ctx);
}

function npxCommandIndex(args: Arg[]): number {
  let index = 1;
  while (index < args.length) {
    const text = args[index].text;
    if (text === "--") return index + 1;
    if (text === "-p" || text === "--package") {
      index += 2;
      continue;
    }
    if (text.startsWith("-")) {
      index++;
      continue;
    }
    return index;
  }
  return index;
}

// ---------------------------------------------------------------------------
// cwd tracking for cd / pushd / popd
// ---------------------------------------------------------------------------

function cwdEffectFromArgs(args: Arg[], baseCtx: PathContext, ctx: PathContext): EvalResult {
  if (args.length === 0) return { ctx };
  const name = commandName(args);
  if (name !== "cd" && name !== "pushd" && name !== "popd") return { ctx };
  if (name === "popd") return { ctx: withUnknownCwd(ctx) };

  const rest = skipLeadingFlags(args);
  const target = rest.length > 0 ? rest[0] : undefined;
  if (!target) {
    // `cd` goes home; `pushd` with no argument swaps an untracked stack.
    if (name === "pushd") return { ctx: withUnknownCwd(ctx) };
    const home = resolveDirectory(baseCtx.home, baseCtx);
    return { ctx: home === undefined ? withUnknownCwd(ctx) : withCwd(ctx, home) };
  }
  if (target.dynamic || target.text === "-") return { ctx: withUnknownCwd(ctx) };
  const resolved = resolveDirectory(target, baseCtx);
  return { ctx: resolved === undefined ? withUnknownCwd(ctx) : withCwd(ctx, resolved) };
}
