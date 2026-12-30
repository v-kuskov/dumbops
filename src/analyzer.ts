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
  type Command,
  type File,
  type Stmt,
  type Word,
  type WordPart,
} from "sh-syntax";
import { commandName, extractCallArgs, fallbackTokens, type Arg } from "./args.ts";
import { evaluateBroadScan, unwrapWrappers } from "./commands.ts";
import {
  createPathContext,
  resolveDirectory,
  withCwd,
  withUnknownCwd,
  type PathContext,
} from "./paths.ts";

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

  // Parse the whole command once so compound constructs (if/while/for/case,
  // blocks, subshells, pipelines) are evaluated with real AST semantics.
  const whole = await tryParseCommand(input);
  if (whole) {
    return evalStmts(whole.file.stmts, whole.source, ctx).reason;
  }

  // Unparseable input: one textual pass, split on shell separators so every
  // segment is still checked. Grouping punctuation is dropped.
  const tokens = fallbackTokens(input).filter(
    (token) => token.text !== ")" && token.text !== "(" && token.text !== "}" && token.text !== "{",
  );
  for (const segment of splitSegments(tokens)) {
    let index = 0;
    while (index < segment.length && segment[index].text === "!") index++;
    if (index >= segment.length) continue;
    const unwrapped = unwrapWrappers(segment.slice(index), ctx);
    const reason = evaluateUnwrapped(unwrapped.args, unwrapped.ctx);
    if (reason) return reason;
    ctx = cwdEffectFromArgs(unwrapped.args, unwrapped.ctx, ctx).ctx;
  }
  return undefined;
}

function splitSegments(tokens: Arg[]): Arg[][] {
  const segments: Arg[][] = [];
  let current: Arg[] = [];
  const push = () => {
    if (current.length > 0) segments.push(current);
    current = [];
  };
  for (const token of tokens) {
    const pieces = token.text.split(/&&|\|\||;;|[;&|]/);
    if (pieces.length === 1) {
      current.push(token);
      continue;
    }
    for (let i = 0; i < pieces.length; i++) {
      if (pieces[i]) current.push({ ...token, text: pieces[i] });
      if (i < pieces.length - 1) push();
    }
  }
  push();
  return segments;
}

async function tryParseCommand(text: string): Promise<{ file: File; source: string } | undefined> {
  try {
    return {
      file: await parse(text, { variant: LangVariant.LangBash, recoverErrors: 50 }),
      source: text,
    };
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

/** Run in a subshell scope: blocks inside still count, cwd changes are discarded. */
function inSubshell(outer: PathContext, run: () => EvalResult): EvalResult {
  const inner = run();
  return { reason: inner.reason, ctx: outer };
}

function evalStmts(stmts: Stmt[] | null | undefined, source: string, ctx: PathContext): EvalResult {
  let current = ctx;
  for (const stmt of stmts ?? []) {
    if (!stmt) continue;
    // Background jobs run in a subshell: their cd does not leak.
    const result = stmt.background
      ? inSubshell(current, () => evalCommand(stmt.cmd, source, current))
      : evalCommand(stmt.cmd, source, current);
    if (result.reason) return result;
    current = result.ctx;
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
        return inSubshell(ctx, () => {
          const left = evalCommandOrStmt(cmd.x, source, ctx);
          if (left.reason) return left;
          return evalCommandOrStmt(cmd.y, source, ctx);
        });
      }
      const left = evalCommandOrStmt(cmd.x, source, ctx);
      if (left.reason) return left;
      return evalCommandOrStmt(cmd.y, source, left.ctx);
    }
    case "Subshell": {
      // A subshell's cd does not leak back to the outer shell.
      return inSubshell(ctx, () => evalStmts(cmd.stmts, source, ctx));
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
          if (nested.reason) return nested;
        }
      }
      return evalStmts(cmd.do, source, ctx);
    }
    case "RepeatClause": {
      if (cmd.count) {
        const nested = evalWord(cmd.count, source, ctx);
        if (nested.reason) return nested;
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
        if (nested.reason) return nested;
      }
      let current = ctx;
      for (const item of cmd.items) {
        for (const pattern of item.patterns) {
          const nested = evalWord(pattern, source, current);
          if (nested.reason) return nested;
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
      return inSubshell(ctx, () => evalCommandOrStmt(cmd.stmt, source, ctx));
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
    if (result.reason) return result;
  }
  const unwrapped = unwrapWrappers(args, ctx);
  const reason = evaluateUnwrapped(unwrapped.args, unwrapped.ctx);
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
    return inSubshell(ctx, () => evalStmts(part.stmts, source, ctx));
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
// Command dispatch
// ---------------------------------------------------------------------------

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

function evaluateUnwrapped(args: Arg[], ctx: PathContext): string | undefined {
  if (args.length === 0) return undefined;
  return evaluateBroadScan(commandName(args), args, ctx);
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
