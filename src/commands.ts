/**
 * Broad-scan detection for shell commands: option specs, per-command checks,
 * Windows cmd/PowerShell wrappers, and help/version query detection.
 */
import { optionValues, parseArgs, type Arg, type OptionSpec, type ParsedArgs } from "./args.ts";
import { isBroadTarget, type PathContext } from "./paths.ts";

export const PREFIX = "dumbops blocked: ";

const GREP_SPEC: OptionSpec = {
  shortValue: "efmABCDd",
  longValue: [
    "regexp", "file", "max-count", "after-context", "before-context", "context",
    "binary-files", "devices", "directories", "include", "exclude", "exclude-dir",
    "label",
  ],
  longOptional: ["color", "colour"],
};

const RG_SPEC: OptionSpec = {
  shortValue: "eEgmtTjrdABCfM",
  longValue: [
    "regexp", "file", "glob", "iglob", "type", "type-not", "type-add", "max-count",
    "max-depth", "after-context", "before-context", "context", "max-columns",
    "threads", "replace", "search-path", "base-directory", "ignore-file", "sort",
    "sortr", "color", "colors", "engine", "pre", "pre-glob", "hostname-bin",
    "path-separator", "max-filesize", "encoding", "context-separator",
    "field-match-separator", "field-context-separator",
  ],
};

const FD_SPEC: OptionSpec = {
  shortValue: "dEtSeScjxoX",
  longValue: [
    "max-depth", "min-depth", "exact-depth", "exclude", "type", "extension", "size",
    "changed-within", "changed-newer-than", "newer", "changed-after", "changed-before",
    "change-older-than", "older", "format", "color", "threads", "max-results",
    "ignore-file", "base-directory", "search-path", "path-separator", "owner",
    "ignore-contain", "exec", "exec-batch", "batch-size",
  ],
};

const DU_SPEC: OptionSpec = {
  shortValue: "dBtX",
  longValue: ["max-depth", "block-size", "threshold", "exclude", "exclude-from", "files0-from", "time-style"],
};

const TREE_SPEC: OptionSpec = {
  shortValue: "LPIo",
  longValue: ["filelimit", "charset", "sort", "timefmt", "fromfile", "fromtabfile", "path"],
};

const LS_SPEC: OptionSpec = {
  shortValue: "wTI",
  longValue: [
    "width", "tabsize", "ignore", "hide", "format", "sort", "time", "time-style",
    "block-size", "color", "quoting-style", "indicator-style",
  ],
};

const AG_SPEC: OptionSpec = {
  shortValue: "ABCGgm",
  longValue: [
    "ignore", "ignore-dir", "depth", "file-search-regex", "path-to-ignore", "pager",
    "workers", "color", "color-match", "color-path", "max-count", "after", "before", "context",
  ],
};

const ACK_SPEC: OptionSpec = {
  shortValue: "mABCx",
  longValue: [
    "type", "type-add", "type-set", "ignore-dir", "ignore-file", "match", "max-count",
    "after-context", "before-context", "context", "output", "color", "color-match",
    "pager", "sort-files",
  ],
};

const SIFT_SPEC: OptionSpec = {
  shortValue: "ABCmM",
  longValue: [
    "ignore-dir", "ignore-file", "type", "max-count", "after-context", "before-context",
    "context", "color", "target", "ext", "zip",
  ],
};

const TAR_SPEC: OptionSpec = {
  shortValue: "fCTXbIKN",
  longValue: [
    "file", "directory", "files-from", "exclude-from", "exclude", "use-compress-program",
    "starting-file", "newer", "after-date", "owner", "group", "mode", "mtime",
    "transform", "xform", "format", "label", "to-command", "warning",
    "checkpoint-action", "backup", "suffix", "strip-components", "volno-file",
    "index-file", "info-script", "new-volume-script", "rmt-command",
  ],
};

const COPY_SPEC: OptionSpec = { shortValue: "tS", longValue: ["target-directory", "suffix", "backup"] };

const RSYNC_SPEC: OptionSpec = {
  shortValue: "efBTM",
  longValue: [
    "exclude", "include", "filter", "files-from", "rsh", "rsync-path", "timeout",
    "contimeout", "bwlimit", "compare-dest", "copy-dest", "link-dest", "chmod", "chown",
    "usermap", "groupmap", "log-file", "partial-dir", "temp-dir", "password-file",
    "port", "out-format", "backup-dir", "max-size", "min-size", "partial", "info",
    "debug", "block-size", "protocol", "iconv", "checksum-choice", "compress-choice",
  ],
};

const CHMOD_SPEC: OptionSpec = { longValue: ["reference", "from"] };

const FIND_SPEC: OptionSpec = {
  singleDashValue: [
    "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex",
    "-type", "-xtype", "-newer", "-anewer", "-cnewer", "-mtime", "-atime", "-ctime",
    "-mmin", "-amin", "-cmin", "-size", "-user", "-group", "-perm", "-maxdepth", "-mindepth",
    "-printf", "-fprintf", "-fprint", "-fprint0", "-fls", "-regextype", "-lname", "-ilname",
    "-samefile", "-inum", "-links", "-uid", "-gid", "-used", "-context",
  ],
  restArgsAfter: ["-exec", "-execdir", "-ok", "-okdir"],
};

interface CommandDef {
  spec: OptionSpec;
  /** Short option characters that mean "help" or "version" for this command. */
  shortHelp?: string;
  /** Rewrite argv before option parsing (e.g. bundled tar flags). */
  normalize?: (args: Arg[]) => Arg[];
  check: (name: string, args: Arg[], ctx: PathContext, parsed: ParsedArgs) => string | undefined;
}

function parsedRecursive(parsed: ParsedArgs, shorts: string, longs: readonly string[]): boolean {
  for (const ch of shorts) if (parsed.shortFlags.has(ch)) return true;
  for (const name of longs) if (parsed.longFlags.has(name)) return true;
  return false;
}

function patternGiven(parsed: ParsedArgs): boolean {
  return (
    parsed.values.has("e") ||
    parsed.values.has("f") ||
    parsed.values.has("regexp") ||
    parsed.values.has("file")
  );
}

function grepCheck(name: string, _args: Arg[], ctx: PathContext, parsed: ParsedArgs): string | undefined {
  const recursive =
    parsedRecursive(parsed, "rR", ["recursive", "dereference-recursive"]) ||
    optionValues(parsed, "d", "directories").some((v) => v.text === "recurse");
  if (!recursive) return undefined;
  const paths = patternGiven(parsed) ? parsed.operands : parsed.operands.slice(1);
  return checkScanTargets(paths, true, `${name} -r`, ctx);
}

function ugrepCheck(_name: string, _args: Arg[], ctx: PathContext, parsed: ParsedArgs): string | undefined {
  // ugrep recurses by default.
  const paths = patternGiven(parsed) ? parsed.operands : parsed.operands.slice(1);
  return checkScanTargets(paths, true, "ugrep", ctx);
}

function agFamilyCheck(name: string, _args: Arg[], ctx: PathContext, parsed: ParsedArgs): string | undefined {
  // First operand is the pattern; remaining operands are paths (default: cwd).
  return checkScanTargets(parsed.operands.slice(1), true, name, ctx);
}

function findCheck(_name: string, args: Arg[], ctx: PathContext): string | undefined {
  let index = 1;
  while (index < args.length) {
    const text = args[index].text;
    if (/^-[HLP]+$/.test(text) || /^-O[0-9]?$/.test(text)) {
      index++;
      continue;
    }
    if (text === "-D") {
      index += 2;
      continue;
    }
    break;
  }
  const paths: Arg[] = [];
  while (index < args.length) {
    const text = args[index].text;
    if (text.startsWith("-") || text === "!" || text === "(" || text === ")") break;
    paths.push(args[index]);
    index++;
  }
  return checkScanTargets(paths, true, "find", ctx);
}

function fdCheck(_name: string, _args: Arg[], ctx: PathContext, parsed: ParsedArgs): string | undefined {
  const paths = parsed.operands.slice(1);
  const extra = optionValues(parsed, "search-path", "base-directory");
  const all = [...paths, ...extra];
  return checkScanTargets(all, all.length === 0, "fd", ctx);
}

function lsCheck(_name: string, _args: Arg[], ctx: PathContext, parsed: ParsedArgs): string | undefined {
  if (!parsedRecursive(parsed, "R", ["recursive"])) return undefined;
  return checkScanTargets(parsed.operands, true, "ls -R", ctx);
}

function copyCheck(name: string, _args: Arg[], ctx: PathContext, parsed: ParsedArgs): string | undefined {
  if (!parsedRecursive(parsed, "rRa", ["recursive", "archive"])) return undefined;
  const hasTargetDir = parsed.values.has("t") || parsed.values.has("target-directory");
  const sources = hasTargetDir || parsed.operands.length <= 1
    ? parsed.operands
    : parsed.operands.slice(0, -1);
  return checkScanTargets(sources, false, `${name} -r`, ctx);
}

function rsyncCheck(_name: string, _args: Arg[], ctx: PathContext, parsed: ParsedArgs): string | undefined {
  if (!parsedRecursive(parsed, "ra", ["recursive", "archive"])) return undefined;
  const sources = parsed.operands.length <= 1 ? parsed.operands : parsed.operands.slice(0, -1);
  return checkScanTargets(sources, false, "rsync -a", ctx);
}

function chmodCheck(name: string, _args: Arg[], ctx: PathContext, parsed: ParsedArgs): string | undefined {
  if (!parsedRecursive(parsed, "R", ["recursive"])) return undefined;
  const paths = parsed.values.has("reference") ? parsed.operands : parsed.operands.slice(1);
  return checkScanTargets(paths, false, `${name} -R`, ctx);
}

const COMMANDS: Record<string, CommandDef> = {
  updatedb: {
    spec: {},
    check: () =>
      PREFIX +
      "`updatedb` rebuilds the system-wide locate database and can take minutes. Scope the task to the repository instead.",
  },
  grep: { spec: GREP_SPEC, shortHelp: "V", check: grepCheck },
  egrep: { spec: GREP_SPEC, shortHelp: "V", check: grepCheck },
  fgrep: { spec: GREP_SPEC, shortHelp: "V", check: grepCheck },
  ugrep: { spec: GREP_SPEC, shortHelp: "V", check: ugrepCheck },
  rg: {
    spec: RG_SPEC,
    shortHelp: "Vh",
    check: (_name, _args, ctx, parsed) => {
      const filesOnly = parsed.longFlags.has("files");
      const paths = patternGiven(parsed) || filesOnly ? parsed.operands : parsed.operands.slice(1);
      const extra = optionValues(parsed, "search-path", "base-directory");
      return checkScanTargets([...paths, ...extra], true, "rg", ctx);
    },
  },
  find: { spec: FIND_SPEC, check: findCheck },
  fd: { spec: FD_SPEC, shortHelp: "Vh", check: fdCheck },
  du: {
    spec: DU_SPEC,
    shortHelp: "V",
    check: (_name, _args, ctx, parsed) => checkScanTargets(parsed.operands, true, "du", ctx),
  },
  tree: {
    spec: TREE_SPEC,
    shortHelp: "V",
    check: (_name, _args, ctx, parsed) => checkScanTargets(parsed.operands, true, "tree", ctx),
  },
  ls: { spec: LS_SPEC, check: lsCheck },
  ag: { spec: AG_SPEC, shortHelp: "V", check: agFamilyCheck },
  pt: { spec: AG_SPEC, shortHelp: "V", check: agFamilyCheck },
  ack: { spec: ACK_SPEC, check: agFamilyCheck },
  sift: { spec: SIFT_SPEC, check: agFamilyCheck },
  tar: {
    spec: TAR_SPEC,
    normalize: normalizeTarArgs,
    check: (_name, _args, ctx, parsed) => {
      if (!parsedRecursive(parsed, "c", ["create"])) return undefined;
      const dirs = optionValues(parsed, "C", "directory");
      return checkScanTargets([...parsed.operands, ...dirs], false, "tar archive", ctx);
    },
  },
  cp: { spec: COPY_SPEC, check: copyCheck },
  mv: { spec: COPY_SPEC, check: copyCheck },
  rsync: { spec: RSYNC_SPEC, shortHelp: "V", check: rsyncCheck },
  chmod: { spec: CHMOD_SPEC, check: chmodCheck },
  chown: { spec: CHMOD_SPEC, check: chmodCheck },
  chgrp: { spec: CHMOD_SPEC, check: chmodCheck },
  cmd: { spec: {}, check: (_name, args, ctx) => evaluateWindowsCmd(args, ctx) },
  powershell: { spec: {}, check: (_name, args, ctx) => evaluatePowerShell(args, ctx) },
  pwsh: { spec: {}, check: (_name, args, ctx) => evaluatePowerShell(args, ctx) },
};

/**
 * True only when --help/--version/-V appears as an actual option flag, not as
 * an operand or the value of another option (e.g. `grep -r -e --help /`).
 */
function isHelpQuery(parsed: ParsedArgs, def: CommandDef): boolean {
  if (parsed.longFlags.has("help") || parsed.longFlags.has("version")) return true;
  if (def.shortHelp) {
    for (const ch of def.shortHelp) {
      if (parsed.shortFlags.has(ch)) return true;
    }
  }
  return false;
}

export function evaluateBroadScan(name: string, args: Arg[], ctx: PathContext): string | undefined {
  const def = COMMANDS[name];
  if (!def) return undefined;
  const normalized = def.normalize ? def.normalize(args) : args;
  const parsed = parseArgs(normalized.slice(1), def.spec);
  if (isHelpQuery(parsed, def)) return undefined;
  return def.check(name, normalized, ctx, parsed);
}

function evaluateWindowsCmd(args: Arg[], ctx: PathContext): string | undefined {
  const tokens = tokenizeJoined(args.slice(1));
  const lower = tokens.map((t) => t.toLowerCase());
  const dirIndex = lower.indexOf("dir");
  if (dirIndex < 0) return undefined;
  if (!lower.includes("/s")) return undefined;
  const target = extractWindowsTarget(tokens, lower, dirIndex, new Set(), isCmdSwitch);
  return checkWindowsTarget("cmd dir /s", target, ctx);
}

function evaluatePowerShell(args: Arg[], ctx: PathContext): string | undefined {
  const tokens = tokenizeJoined(args.slice(1));
  const lower = tokens.map((t) => t.toLowerCase());
  const commandIndex = lower.findIndex((t) => t === "get-childitem" || t === "gci");
  if (commandIndex < 0) return undefined;
  if (!lower.includes("-recurse")) return undefined;
  const target = extractWindowsTarget(
    tokens,
    lower,
    commandIndex,
    new Set(["-path", "-literalpath"]),
    (token) => token.length > 1 && token.startsWith("-"),
  );
  return checkWindowsTarget("PowerShell Get-ChildItem -Recurse", target, ctx);
}

/** A bare `/` is a drive root path, not a cmd switch. */
function isCmdSwitch(token: string): boolean {
  return token.length > 1 && (token.startsWith("/") || token.startsWith("-"));
}

/** Find the first path operand after a command token, skipping switches and option values. */
function extractWindowsTarget(
  tokens: string[],
  lower: string[],
  commandIndex: number,
  valueOptions: Set<string>,
  isSwitch: (token: string) => boolean,
): string | undefined {
  for (let i = commandIndex + 1; i < tokens.length; i++) {
    const token = lower[i];
    if (valueOptions.has(token)) {
      if (i + 1 < tokens.length) return tokens[i + 1];
      continue;
    }
    if (isSwitch(tokens[i])) continue;
    return tokens[i];
  }
  return undefined;
}

function checkWindowsTarget(label: string, target: string | undefined, ctx: PathContext): string | undefined {
  if (target) {
    return isBroadTarget(target, ctx) ? broadScanReason(label, `"${target}"`) : undefined;
  }
  return checkScanTargets([], true, label, ctx);
}

function tokenizeJoined(args: Arg[]): string[] {
  return args
    .map((a) => a.text)
    .join(" ")
    .split(/\s+/)
    .map((token) => token.replace(/^['"]|['"]$/g, ""))
    .filter(Boolean);
}

function normalizeTarArgs(args: Arg[]): Arg[] {
  if (args.length > 1) {
    const first = args[1];
    if (first.text && !first.text.startsWith("-") && /^[A-Za-z]+$/.test(first.text)) {
      return [args[0], { text: `-${first.text}`, dynamic: first.dynamic }, ...args.slice(2)];
    }
  }
  return args;
}

function checkScanTargets(
  targets: Arg[],
  defaultToCwd: boolean,
  label: string,
  ctx: PathContext,
): string | undefined {
  const list = targets.length > 0 ? targets : defaultToCwd ? [{ text: ".", dynamic: false }] : [];
  for (const target of list) {
    if (isBroadTarget(target, ctx)) {
      const shown = target.text === "." ? "the current directory" : `"${target.text}"`;
      return broadScanReason(label, shown);
    }
  }
  return undefined;
}

function broadScanReason(label: string, target: string): string {
  return (
    PREFIX +
    `\`${label}\` would recurse over ${target}, which is a filesystem root, drive root, home directory, home parent, UNC share, or virtual filesystem. ` +
    "Narrow the path to the project or a subdirectory (e.g. `.` or `src/`)."
  );
}
