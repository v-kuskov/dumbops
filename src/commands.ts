/**
 * Broad-scan detection for shell commands: option specs, declarative scan
 * records, Windows cmd/PowerShell wrappers, wrapper unwrapping, and
 * help/version query detection.
 */
import {
  commandName,
  optionValues,
  parseArgs,
  type Arg,
  type OptionSpec,
  type ParsedArgs,
} from "./args.ts";
import {
  isBroadTarget,
  resolveDirectory,
  withCwd,
  withUnknownCwd,
  type PathContext,
} from "./paths.ts";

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

interface ScanRecordBase {
  spec: OptionSpec;
  /** Short option characters that mean "help" or "version" for this command. */
  shortHelp?: string;
  /** Rewrite argv before option parsing (e.g. bundled tar flags). */
  normalize?: (args: Arg[]) => Arg[];
}

/** A record that runs the shared scan pipeline. */
interface PipelineScan extends ScanRecordBase {
  /** Label used in the block reason. */
  label: (name: string) => string;
  /** Absent = always recursive. */
  recursive?: (parsed: ParsedArgs) => boolean;
  /** Scan targets (operands / option values). */
  targets: (args: Arg[], parsed: ParsedArgs) => Arg[];
  /** Check cwd when no target is given. Default true; set false for copy/archive-like commands. */
  defaultToCwd?: boolean;
}

/** Escape hatch: adapters that do not fit the scan pipeline (updatedb, cmd, powershell/pwsh). */
interface CustomScan extends ScanRecordBase {
  custom: (args: Arg[], ctx: PathContext) => string | undefined;
}

type ScanRecord = PipelineScan | CustomScan;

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

const grepScan: PipelineScan = {
  spec: GREP_SPEC,
  shortHelp: "V",
  label: (name) => `${name} -r`,
  recursive: (parsed) =>
    parsedRecursive(parsed, "rR", ["recursive", "dereference-recursive"]) ||
    optionValues(parsed, "d", "directories").some((v) => v.text === "recurse"),
  targets: (_args, parsed) => (patternGiven(parsed) ? parsed.operands : parsed.operands.slice(1)),
};

const ugrepScan: PipelineScan = {
  // ugrep recurses by default.
  spec: GREP_SPEC,
  shortHelp: "V",
  label: () => "ugrep",
  targets: (_args, parsed) => (patternGiven(parsed) ? parsed.operands : parsed.operands.slice(1)),
};

/** First operand is the pattern; remaining operands are paths (default: cwd). */
function searchFamilyScan(name: string, spec: OptionSpec, shortHelp?: string): PipelineScan {
  return {
    spec,
    shortHelp,
    label: () => name,
    targets: (_args, parsed) => parsed.operands.slice(1),
  };
}

const rgScan: PipelineScan = {
  spec: RG_SPEC,
  shortHelp: "Vh",
  label: () => "rg",
  targets: (_args, parsed) => {
    const filesOnly = parsed.longFlags.has("files");
    const paths = patternGiven(parsed) || filesOnly ? parsed.operands : parsed.operands.slice(1);
    return [...paths, ...optionValues(parsed, "search-path", "base-directory")];
  },
};

/** Extract `find` path operands from raw args, skipping `-H/-L/-P`, `-O`, and `-D`. */
function findTargets(args: Arg[]): Arg[] {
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
  return paths;
}

const findScan: PipelineScan = {
  spec: FIND_SPEC,
  label: () => "find",
  targets: (args) => findTargets(args),
};

const fdScan: PipelineScan = {
  spec: FD_SPEC,
  shortHelp: "Vh",
  label: () => "fd",
  targets: (_args, parsed) => [
    ...parsed.operands.slice(1),
    ...optionValues(parsed, "search-path", "base-directory"),
  ],
};

function operandsScan(spec: OptionSpec, label: string, shortHelp?: string): PipelineScan {
  return {
    spec,
    shortHelp,
    label: () => label,
    targets: (_args, parsed) => parsed.operands,
  };
}

const lsScan: PipelineScan = {
  spec: LS_SPEC,
  label: () => "ls -R",
  recursive: (parsed) => parsedRecursive(parsed, "R", ["recursive"]),
  targets: (_args, parsed) => parsed.operands,
};

function copyScan(name: string): PipelineScan {
  return {
    spec: COPY_SPEC,
    label: () => `${name} -r`,
    recursive: (parsed) => parsedRecursive(parsed, "rRa", ["recursive", "archive"]),
    targets: (_args, parsed) => {
      const hasTargetDir = parsed.values.has("t") || parsed.values.has("target-directory");
      return hasTargetDir || parsed.operands.length <= 1 ? parsed.operands : parsed.operands.slice(0, -1);
    },
    defaultToCwd: false,
  };
}

const rsyncScan: PipelineScan = {
  spec: RSYNC_SPEC,
  shortHelp: "V",
  label: () => "rsync -a",
  recursive: (parsed) => parsedRecursive(parsed, "ra", ["recursive", "archive"]),
  targets: (_args, parsed) => (parsed.operands.length <= 1 ? parsed.operands : parsed.operands.slice(0, -1)),
  defaultToCwd: false,
};

function permissionScan(name: string): PipelineScan {
  return {
    spec: CHMOD_SPEC,
    label: () => `${name} -R`,
    recursive: (parsed) => parsedRecursive(parsed, "R", ["recursive"]),
    targets: (_args, parsed) => (parsed.values.has("reference") ? parsed.operands : parsed.operands.slice(1)),
    defaultToCwd: false,
  };
}

const tarScan: PipelineScan = {
  spec: TAR_SPEC,
  normalize: normalizeTarArgs,
  label: () => "tar archive",
  recursive: (parsed) => parsedRecursive(parsed, "c", ["create"]),
  targets: (_args, parsed) => [...parsed.operands, ...optionValues(parsed, "C", "directory")],
  defaultToCwd: false,
};

const UPDATEDB_REASON =
  PREFIX +
  "`updatedb` rebuilds the system-wide locate database and can take minutes. Scope the task to the repository instead.";

const COMMANDS: Record<string, ScanRecord> = {
  updatedb: { spec: {}, custom: () => UPDATEDB_REASON },
  grep: grepScan,
  egrep: grepScan,
  fgrep: grepScan,
  ugrep: ugrepScan,
  rg: rgScan,
  find: findScan,
  fd: fdScan,
  du: operandsScan(DU_SPEC, "du", "V"),
  tree: operandsScan(TREE_SPEC, "tree", "V"),
  ls: lsScan,
  ag: searchFamilyScan("ag", AG_SPEC, "V"),
  pt: searchFamilyScan("pt", AG_SPEC, "V"),
  ack: searchFamilyScan("ack", ACK_SPEC),
  sift: searchFamilyScan("sift", SIFT_SPEC),
  tar: tarScan,
  cp: copyScan("cp"),
  mv: copyScan("mv"),
  rsync: rsyncScan,
  chmod: permissionScan("chmod"),
  chown: permissionScan("chown"),
  chgrp: permissionScan("chgrp"),
  cmd: { spec: {}, custom: (args, ctx) => evaluateWindowsCmd(args, ctx) },
  powershell: { spec: {}, custom: (args, ctx) => evaluatePowerShell(args, ctx) },
  pwsh: { spec: {}, custom: (args, ctx) => evaluatePowerShell(args, ctx) },
};

/**
 * True only when --help/--version/-V appears as an actual option flag, not as
 * an operand or the value of another option (e.g. `grep -r -e --help /`).
 */
function isHelpQuery(parsed: ParsedArgs, record: ScanRecordBase): boolean {
  if (parsed.longFlags.has("help") || parsed.longFlags.has("version")) return true;
  if (record.shortHelp) {
    for (const ch of record.shortHelp) {
      if (parsed.shortFlags.has(ch)) return true;
    }
  }
  return false;
}

export function evaluateBroadScan(name: string, args: Arg[], ctx: PathContext): string | undefined {
  const record = COMMANDS[name];
  if (!record) return undefined;
  const normalized = record.normalize ? record.normalize(args) : args;
  const parsed = parseArgs(normalized.slice(1), record.spec);
  if (isHelpQuery(parsed, record)) return undefined;
  if ("custom" in record) return record.custom(normalized, ctx);
  if (record.recursive && !record.recursive(parsed)) return undefined;
  return checkScanTargets(
    record.targets(normalized, parsed),
    record.defaultToCwd !== false,
    record.label(name),
    ctx,
  );
}

// ---------------------------------------------------------------------------
// Windows cmd / PowerShell wrappers
// ---------------------------------------------------------------------------

const CMD_COMMAND_SWITCHES = new Set(["/c", "//c", "/k", "//k"]);
const POWERSHELL_COMMAND_SWITCHES = new Set(["-command", "-c"]);

function evaluateWindowsCmd(args: Arg[], ctx: PathContext): string | undefined {
  const tokens = expandInlineScript(shellArgs(args), CMD_COMMAND_SWITCHES);
  const lower = tokens.map((t) => t.text.toLowerCase());
  const dirIndex = lower.indexOf("dir");
  if (dirIndex < 0) return undefined;
  if (!hasUnquoted(tokens, "/s")) return undefined;
  const target = extractWindowsTarget(tokens, lower, dirIndex, new Set(), isCmdSwitch);
  return checkWindowsTarget("cmd dir /s", target, ctx);
}

function evaluatePowerShell(args: Arg[], ctx: PathContext): string | undefined {
  const tokens = expandInlineScript(shellArgs(args), POWERSHELL_COMMAND_SWITCHES);
  const lower = tokens.map((t) => t.text.toLowerCase());
  const commandIndex = lower.findIndex((t) => t === "get-childitem" || t === "gci");
  if (commandIndex < 0) return undefined;
  if (!hasUnquoted(tokens, "-recurse")) return undefined;
  const target = extractWindowsTarget(
    tokens,
    lower,
    commandIndex,
    new Set(["-path", "-literalpath"]),
    (arg) => !arg.quoted && arg.text.length > 1 && arg.text.startsWith("-"),
  );
  return checkWindowsTarget("PowerShell Get-ChildItem -Recurse", target, ctx);
}

/** Expand an inline cmd/PowerShell script argument into its own tokens. */
function expandInlineScript(tokens: Arg[], switches: Set<string>): Arg[] {
  const expanded: Arg[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    expanded.push(token);
    if (!token.quoted && switches.has(token.text.toLowerCase()) && i + 1 < tokens.length) {
      expanded.push(...splitInlineScript(tokens[++i].text));
    }
  }
  return expanded;
}

/**
 * Split a cmd/PowerShell script string into words. Unlike bash, backslash is a
 * path separator here, not an escape; `"` and `'` group words.
 */
function splitInlineScript(text: string): Arg[] {
  const tokens: Arg[] = [];
  let current = "";
  let quoted = false;
  let started = false;
  let inQuote: string | null = null;
  const flush = () => {
    if (started) tokens.push({ text: current, dynamic: false, quoted });
    current = "";
    quoted = false;
    started = false;
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuote) {
      if (ch === "\\" && text[i + 1] === inQuote) {
        // The closing quote arrived bash-escaped (\").
        inQuote = null;
        i++;
        continue;
      }
      if (ch === inQuote) inQuote = null;
      else current += ch;
      continue;
    }
    if (ch === "\\" && (text[i + 1] === '"' || text[i + 1] === "'")) {
      // A bash-escaped quote (\") inside an inline script is a literal quote.
      inQuote = text[++i];
      quoted = true;
      started = true;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch;
      quoted = true;
      started = true;
      continue;
    }
    if (/\s/.test(ch)) {
      flush();
      continue;
    }
    started = true;
    current += ch;
  }
  flush();
  return tokens;
}

/**
 * Arguments as cmd/PowerShell see them: bash removes its own quoting before the
 * process starts, so shell-level words reach cmd/PowerShell unquoted.
 */
function shellArgs(args: Arg[]): Arg[] {
  return args.slice(1).map((arg) => (arg.quoted ? { ...arg, quoted: false } : arg));
}

/** True only when an unquoted token matches (in-script quoted options are data). */
function hasUnquoted(tokens: Arg[], value: string): boolean {
  return tokens.some((token) => !token.quoted && token.text.toLowerCase() === value);
}

/** A bare `/` is a drive root path, not a cmd switch. Quoted tokens are never switches. */
function isCmdSwitch(arg: Arg): boolean {
  if (arg.quoted) return false;
  const text = arg.text;
  if (text.length <= 1 || !(text.startsWith("/") || text.startsWith("-"))) return false;
  // A token with another separator is a path (`/c/Users`), not a switch.
  return !text.slice(1).includes("/") && !text.slice(1).includes("\\");
}

/** Find the first path operand after a command token, skipping switches and option values. */
function extractWindowsTarget(
  tokens: Arg[],
  lower: string[],
  commandIndex: number,
  valueOptions: Set<string>,
  isSwitch: (token: Arg) => boolean,
): Arg | undefined {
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

function checkWindowsTarget(label: string, target: Arg | undefined, ctx: PathContext): string | undefined {
  if (target) {
    return isBroadTarget(target, ctx) ? broadScanReason(label, `"${target.text}"`) : undefined;
  }
  return checkScanTargets([], true, label, ctx);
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

// ---------------------------------------------------------------------------
// Wrapper prefixes (`sudo`, `env`, `npx`, ...)
// ---------------------------------------------------------------------------

export interface WrapperDef {
  spec: OptionSpec;
  /** Short/long option names whose value is a directory to chdir into. */
  chdirValues?: readonly string[];
  /** Selects the inner command args; return undefined to stop unwrapping. */
  inner?: (parsed: ParsedArgs, defaultOperands: Arg[]) => Arg[] | undefined;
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
  command: {
    spec: { stopAtOperand: true },
    // `command -v`/`command -V` queries the command, it does not run it.
    inner: (parsed, defaultOperands) =>
      parsed.shortFlags.has("v") || parsed.shortFlags.has("V") ? undefined : defaultOperands,
  },
  nohup: { spec: { stopAtOperand: true } },
  builtin: { spec: { stopAtOperand: true } },
  npx: {
    spec: {
      shortValue: "pc",
      longValue: [
        "package", "call", "shell", "cache", "userconfig", "registry",
        "prefix", "workspace", "node-options",
      ],
      stopAtOperand: true,
    },
  },
};

/** Strip wrapper prefixes (`sudo`, `env`, `npx`, ...), including their chdir options. */
export function unwrapWrappers(input: Arg[], startCtx: PathContext): { args: Arg[]; ctx: PathContext } {
  let args = input;
  let ctx = startCtx;
  for (let depth = 0; depth < 4; depth++) {
    const name = commandName(args);
    const wrapper = WRAPPERS[name];
    if (!wrapper) break;
    const parsed = parseArgs(args.slice(1), wrapper.spec);
    if (wrapper.chdirValues) {
      for (const key of wrapper.chdirValues) {
        const values = parsed.values.get(key);
        const last = values?.[values.length - 1];
        if (!last) continue;
        const dir = resolveDirectory(last, ctx);
        ctx = dir === undefined ? withUnknownCwd(ctx) : withCwd(ctx, dir);
      }
    }
    let defaultOperands = parsed.operands;
    while (defaultOperands.length > 0 && /^[A-Za-z_][A-Za-z0-9_]*=/.test(defaultOperands[0].text)) {
      defaultOperands = defaultOperands.slice(1);
    }
    const cleaned = wrapper.inner ? wrapper.inner(parsed, defaultOperands) : defaultOperands;
    if (!cleaned || cleaned.length === 0) break;
    if (cleaned.length === args.length && cleaned.every((item, i) => item === args[i])) break;
    args = cleaned;
  }
  return { args, ctx };
}
