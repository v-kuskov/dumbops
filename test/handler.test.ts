import test from "node:test";
import assert from "node:assert/strict";
import dumbopsExtension from "../index.ts";

type Handler = (event: unknown, ctx: unknown) => Promise<unknown>;

function makeApi() {
  const handlers = new Map<string, Handler>();
  return {
    handlers,
    on(name: string, handler: Handler) {
      handlers.set(name, handler);
    },
    registerCommand() {},
  };
}

function setup() {
  const api = makeApi();
  dumbopsExtension(api as never);
  return api;
}

const bash = (command: string) => ({ toolName: "bash", input: { command } });

test("handler blocks dumb bash commands and passes safe ones through", async () => {
  const api = setup();
  const h = api.handlers.get("tool_call");
  assert.ok(h, "tool_call handler registered");
  const ctx = { cwd: "/home/u/proj" };

  const scan = await h!(bash("grep -r foo /"), ctx);
  assert.equal((scan as { block?: boolean })?.block, true);
  assert.match((scan as { reason: string }).reason, /^dumbops blocked:/);

  assert.equal(await h!(bash("ls -la"), ctx), undefined);
  assert.equal(await h!(bash("grep -r needle src/"), ctx), undefined);
  assert.equal(await h!(bash("git log"), ctx), undefined);
  assert.equal(await h!(bash(""), ctx), undefined);
  assert.equal(await h!(bash("   "), ctx), undefined);
});

test("handler ignores non-bash tools", async () => {
  const api = setup();
  const h = api.handlers.get("tool_call")!;
  assert.equal(await h({ toolName: "read", input: { path: "/etc/hosts" } }, { cwd: "/home/u/proj" }), undefined);
  assert.equal(await h({ toolName: "write", input: { path: "x", content: "grep -r foo /" } }, {}), undefined);
  assert.equal(await h({ toolName: "edit", input: {} }, {}), undefined);
});

test("handler resolves cwd from cwd, workingDirectory, sessionManager, then process.cwd", async () => {
  const api = setup();
  const h = api.handlers.get("tool_call")!;

  const byCwd = await h(bash("grep -r foo ."), { cwd: "/" });
  assert.equal((byCwd as { block?: boolean })?.block, true);

  const byWorkingDir = await h(bash("grep -r foo ."), { workingDirectory: "/" });
  assert.equal((byWorkingDir as { block?: boolean })?.block, true);

  const bySession = await h(bash("find"), { sessionManager: { getCwd: () => "/" } });
  assert.equal((bySession as { block?: boolean })?.block, true);

  const fallback = await h(bash("sleep 5"), {});
  assert.equal(fallback, undefined);

  // process.cwd() is a normal project directory, so default-target scans pass.
  const fallbackScan = await h(bash("grep -r foo ."), {});
  assert.equal(fallbackScan, undefined);
});

test("handler reason names the problem and a safer alternative", async () => {
  const api = setup();
  const h = api.handlers.get("tool_call")!;
  const result = (await h(bash("find / -name x"), { cwd: "/home/u/proj" })) as { block: true; reason: string };
  assert.equal(result.block, true);
  assert.match(result.reason, /filesystem root|Narrow the path/);
  assert.match(result.reason, /`\.` or `src\/`/);

  const safe = await h(bash("git log | head -20"), { cwd: "/home/u/proj" });
  assert.equal(safe, undefined);
});
