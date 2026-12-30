/**
 * Split a bash command line into pipelines of simple command stages,
 * respecting quotes, escapes, comments, and redirection `&` forms.
 */

export interface Pipeline {
  stages: string[];
}

export function splitPipelines(input: string): Pipeline[] {
  const pipelines: Pipeline[] = [];
  let stages: string[] = [];
  let buffer = "";

  const flushStage = () => {
    const stage = buffer.trim();
    if (stage) stages.push(stage);
    buffer = "";
  };
  const flushPipeline = () => {
    flushStage();
    if (stages.length > 0) pipelines.push({ stages });
    stages = [];
  };

  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;
  let substDepth = 0;
  let groupDepth = 0;
  let atWordStart = true;
  let i = 0;
  while (i < input.length) {
    const ch = input[i];

    if (inSingle) {
      buffer += ch;
      if (ch === "'") inSingle = false;
      i++;
      continue;
    }
    if (inDouble) {
      if (ch === "\\" && i + 1 < input.length) {
        buffer += ch + input[i + 1];
        i += 2;
        continue;
      }
      if (ch === "$" && input[i + 1] === "(") {
        substDepth++;
        buffer += "$(";
        i += 2;
        continue;
      }
      if (ch === ")" && substDepth > 0) substDepth--;
      buffer += ch;
      if (ch === '"') inDouble = false;
      i++;
      continue;
    }
    if (inBacktick) {
      buffer += ch;
      if (ch === "`") inBacktick = false;
      i++;
      continue;
    }

    if (ch === "\\" && i + 1 < input.length) {
      if (input[i + 1] === "\n") {
        // Line continuation.
        i += 2;
        continue;
      }
      buffer += ch + input[i + 1];
      atWordStart = false;
      i += 2;
      continue;
    }
    if (ch === "`") {
      inBacktick = true;
      buffer += ch;
      atWordStart = false;
      i++;
      continue;
    }
    if (ch === "$" && input[i + 1] === "(") {
      // Keep command substitutions in one stage so they can be AST-walked.
      substDepth++;
      buffer += "$(";
      atWordStart = false;
      i += 2;
      continue;
    }
    if (ch === "(" && substDepth > 0) {
      substDepth++;
      buffer += ch;
      i++;
      continue;
    }
    if (ch === ")" && substDepth > 0) {
      substDepth--;
      buffer += ch;
      i++;
      continue;
    }
    if (ch === "(" && substDepth === 0) {
      // Subshell grouping stays in one stage so its cwd change is discarded.
      groupDepth++;
      buffer += ch;
      i++;
      continue;
    }
    if (ch === ")" && substDepth === 0 && groupDepth > 0) {
      groupDepth--;
      buffer += ch;
      i++;
      continue;
    }
    if (groupDepth > 0 && (ch === "&" || ch === "|" || ch === ";" || ch === "\n" || ch === "\r")) {
      buffer += ch;
      i++;
      continue;
    }
    if (ch === "'" && substDepth === 0) {
      inSingle = true;
      buffer += ch;
      atWordStart = false;
      i++;
      continue;
    }
    if (ch === '"' && substDepth === 0) {
      inDouble = true;
      buffer += ch;
      atWordStart = false;
      i++;
      continue;
    }
    if (substDepth > 0) {
      buffer += ch;
      atWordStart = false;
      i++;
      continue;
    }
    if (ch === "#" && atWordStart) {
      // Comment until newline; leave the newline to terminate the pipeline.
      while (i < input.length && input[i] !== "\n") i++;
      continue;
    }
    if (ch === "&") {
      const previous = buffer.slice(-1);
      const next = input[i + 1];
      if (previous === ">" || previous === "<" || next === ">") {
        buffer += ch;
        atWordStart = false;
        i++;
        continue;
      }
      if (next === "&") {
        flushPipeline();
        i += 2;
        atWordStart = true;
        continue;
      }
      flushPipeline();
      i++;
      atWordStart = true;
      continue;
    }
    if (ch === "|") {
      const next = input[i + 1];
      if (next === "|") {
        flushPipeline();
        i += 2;
        atWordStart = true;
        continue;
      }
      if (next === "&") {
        flushStage();
        i += 2;
        atWordStart = true;
        continue;
      }
      flushStage();
      i++;
      atWordStart = true;
      continue;
    }
    if (ch === ";") {
      // Handle ;; ;& ;;& case terminators as one pipeline break.
      i++;
      while (i < input.length && (input[i] === ";" || input[i] === "&")) i++;
      flushPipeline();
      atWordStart = true;
      continue;
    }
    if (ch === "\n" || ch === "\r") {
      flushPipeline();
      i++;
      atWordStart = true;
      continue;
    }
    if (ch === " " || ch === "\t") {
      buffer += ch;
      atWordStart = true;
      i++;
      continue;
    }
    buffer += ch;
    atWordStart = false;
    i++;
  }
  flushPipeline();
  return pipelines;
}

/** Strip shell grouping punctuation left over after splitting compound commands. */
export function cleanStage(stage: string): string {
  let text = stage.trim();
  let changed = true;
  while (changed) {
    changed = false;
    if (text.startsWith("{ ") || text === "{") {
      text = text.slice(1).trim();
      changed = true;
    } else if (text.startsWith("(")) {
      text = text.slice(1).trim();
      changed = true;
    } else if (text === "}" || text === ")") {
      return "";
    } else if (text.endsWith("}")) {
      text = text.slice(0, -1).trim();
      changed = true;
    } else if (text.endsWith(")")) {
      text = text.slice(0, -1).trim();
      changed = true;
    }
  }
  return text;
}
