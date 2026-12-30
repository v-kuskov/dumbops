import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { analyzeBashCommand } from "./src/analyzer.ts";

interface ToolCallEvent {
  toolCallId?: string;
  toolName: string;
  input?: Record<string, unknown>;
}

interface ToolCallCtx {
  cwd?: string;
  workingDirectory?: string;
  sessionManager?: { getCwd(): string };
}

interface Api {
  on(
    name: "tool_call",
    handler: (
      event: ToolCallEvent,
      ctx: ToolCallCtx,
    ) => Promise<{ block: true; reason: string } | undefined> | { block: true; reason: string } | undefined,
  ): void;
}

export default function dumbopsExtension(pi: ExtensionAPI): void {
  const api = pi as unknown as Api;

  api.on("tool_call", async (event, ctx) => {
    if (event.toolName !== "bash") return undefined;
    const command = event.input?.command;
    if (typeof command !== "string" || !command.trim()) return undefined;
    const cwd = ctx.cwd ?? ctx.workingDirectory ?? ctx.sessionManager?.getCwd() ?? process.cwd();
    const reason = await analyzeBashCommand(command, { cwd });
    if (reason) return { block: true, reason };
    return undefined;
  });
}
