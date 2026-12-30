import test from "node:test";
import assert from "node:assert/strict";
import { analyzeBashCommand, type AnalyzeOptions } from "../src/analyzer.ts";

const linux: AnalyzeOptions = {
  cwd: "/home/u/proj",
  platform: "linux",
  env: { HOME: "/home/u" },
};

const win: AnalyzeOptions = {
  cwd: "D:/Code/pi-tools",
  platform: "win32",
  env: { HOME: "C:/Users/nene", USERPROFILE: "C:\\Users\\nene" },
};

async function blocked(command: string, options: AnalyzeOptions = linux): Promise<void> {
  const reason = await analyzeBashCommand(command, options);
  assert.ok(reason, `expected block for: ${command}`);
  assert.match(reason, /^dumbops blocked:/, command);
  assert.ok(reason.length > 40, `reason should be informative for: ${command}`);
}

async function allowed(command: string, options: AnalyzeOptions = linux): Promise<void> {
  const reason = await analyzeBashCommand(command, options);
  assert.equal(reason, undefined, `expected allow for: ${command} (got: ${reason})`);
}

test("blocks recursive scans of broad unix targets", async () => {
  const cases = [
    "grep -r foo /",
    "grep -R foo /home",
    "grep --recursive foo ~",
    "grep -r --dereference-recursive foo /",
    "egrep -r foo $HOME",
    "fgrep -r foo ${HOME}",
    "grep -r foo /home/u",
    "grep -r foo \"$HOME\"",
    "grep -r -e foo /",
    "grep -r -d recurse foo /home",
    "grep -r foo /proc",
    "grep -r foo /sys",
    "grep -r foo /*",
    "grep -r foo /mnt/c",
    "grep -r foo //server/share",
    "grep -r foo ../..",
    "rg foo /",
    "rg --files /",
    "rg -e foo /home",
    "rg foo ~",
    "rg --search-path / needle",
    "find / -name '*.ts'",
    "find ~ -type f",
    "find /home -name x",
    "find .. -type f",
    "fd needle /",
    "fd needle ~",
    "fd --search-path / needle",
    "fd --base-directory / needle",
    "du -sh /",
    "du -sh ~",
    "tree /",
    "ls -R /",
    "ls -laR ~",
    "ag foo /",
    "ack foo /",
    "sift foo /",
    "ugrep foo /",
    "pt foo /",
    "updatedb",
    "tar -cf out.tar /",
    "tar czf out.tar /home",
    "tar --create --file out.tar ~",
    "cp -r / dest",
    "cp -a ~/ dest",
    "mv -R /home dest",
    "rsync -a / dest",
    "rsync -r /home dest",
    "chmod -R 755 /",
    "chown -R user:group /home",
    "chgrp --recursive staff ~",
  ];
  for (const command of cases) await blocked(command);
});

test("blocks recursive scans of broad windows targets", async () => {
  const cases = [
    "grep -r foo C:\\",
    "grep -r foo C:/",
    "grep -r foo C:",
    "grep -r foo C:/Users/nene",
    "grep -r foo C:/Users/NENE",
    "grep -r foo C:\\Users\\nene",
    "grep -r foo C:/Users",
    "grep -r foo D:\\",
    "grep -r foo %USERPROFILE%",
    "grep -r foo /c",
    "grep -r foo /c/Users",
    "grep -r foo /mnt/c",
    "find C:",
    "rg foo //server/share",
    "cmd //c dir /s C:\\",
    "cmd //c dir /s \"/c/Users\"",
    "cmd //c dir \"/s\" C:/",
    "powershell Get-ChildItem \"-Recurse\" C:/Users",
    "powershell -Command \"Get-ChildItem -Recurse -Path \\\"C:/Users\\\"\"",
    "powershell -Command \"Get-ChildItem -Recurse -Path \\\"/proc\\\"\"",
    "cmd //c dir /s \"C:\\\"",
    "cd C:\\ && find .",
    "powershell -Command \"Get-ChildItem C:\\ -Recurse\"",
    "pwsh Get-ChildItem -Recurse C:\\Users",
  ];
  for (const command of cases) await blocked(command, win);
});

test("blocks broad scans when cwd itself is broad", async () => {
  await blocked("find", { cwd: "/", platform: "linux", env: { HOME: "/root" } });
  await blocked("rg needle", { cwd: "/", platform: "linux", env: { HOME: "/root" } });
  await blocked("ls -R", { cwd: "/home/u", platform: "linux", env: { HOME: "/home/u" } });
  await blocked("grep -r foo", { cwd: "/home/u", platform: "linux", env: { HOME: "/home/u" } });
});

test("allows scoped and non-recursive scans", async () => {
  const cases = [
    "grep needle file.txt",
    "grep foo file",
    "grep -r needle src/",
    "grep -r needle",
    "rg needle src",
    "rg --files src",
    "rg needle",
    "find . -name '*.ts'",
    "find src -type f",
    "fd needle src",
    "fd needle",
    "du -sh node_modules",
    "tree src",
    "ls -la",
    "ls /",
    "ls -R src",
    "cat /etc/hosts",
    "cat README.md",
    "grep -r needle /tmp/project/src",
    "grep -r needle /home/u/proj/src",
    "grep -r needle \"$DIR/src\"",
    "grep -r needle /c",
    "tar -cf out.tar src",
    "tar -xf archive.tar",
    "cp -r src dest",
    "cp src dest",
    "mv -R src dest",
    "rsync -a src/ dest/",
    "chmod -R 755 ./build",
    "chmod 755 /",
    "chmod /",
    "cmd dir C:\\",
    "echo hi",
  ];
  for (const command of cases) await allowed(command);
});

test("allows ordinary outside paths and parent directories, not just cwd", async () => {
  await allowed("grep -r foo D:/Code", win);
  await allowed("grep -r foo ..", win);
  await allowed("grep -r foo D:/Code/other", win);
  await allowed("grep -r foo D:/Code/pi-tools/src", win);
  await allowed("grep -r foo C:/Temp/scratch", win);
  await allowed("find /tmp -name '*.log'", linux);
  await allowed("cmd dir /s C:\\Temp\\scratch", win);
  await allowed("cmd //c dir /s \"C:\\Program Files\"", win);
  await allowed("powershell -Command \"Get-ChildItem -Recurse -Path \\\"C:/Program Files\\\"\"", win);
  await allowed("cmd //c dir C:/Temp \"/s\"", win);
  await allowed("powershell -Command \"Get-ChildItem C:/Temp '-Recurse'\"", win);
  await allowed("powershell -Command \"Get-ChildItem ./src -Recurse\"", win);
});

test("allows --help and --version queries even in a broad cwd", async () => {
  const home: AnalyzeOptions = { cwd: "/home/u", platform: "linux", env: { HOME: "/home/u" } };
  await allowed("find --version", home);
  await allowed("grep -r --help", home);
  await allowed("rg --version", home);
  await allowed("ls -R --version", home);
});

test("any segment of a compound command triggers a block", async () => {
  const cases = [
    "echo hi && grep -r foo /",
    "ls; grep -r foo /",
    "cat README.md | head -5; find / -name x",
    "echo a || rg foo /",
    "echo x & grep -r foo /",
    "echo hi\ngrep -r foo /",
    "echo $(grep -r foo /)",
    "(grep -r foo /)",
    "{ grep -r foo /; }",
  ];
  for (const command of cases) await blocked(command);
  await allowed("echo hi && ls -la");
  await allowed("cat README.md | head -20");
  await allowed("echo \"grep -r foo /\"");
  await allowed("echo 'a; grep -r foo /'");
  await allowed("echo hi # grep -r foo /");
});

test("legitimate commands are not blocked", async () => {
  const cases = [
    "git log",
    "git log --oneline",
    "git log --graph --all",
    "git log -p",
    "git -C repo log",
    "git commit",
    "git commit -a",
    "git commit -m \"msg\"",
    "git rebase -i main",
    "git add -p",
    "git add file.txt",
    "sleep 300",
    "sleep 5",
    "while true; do echo hi; break; done",
    "while true; do echo hi; done",
    "for i in 1 2 3; do echo $i; done",
    "tail -f log.txt",
    "watch ls",
    "vim file",
    "less README.md",
    "man ls",
    "npm start",
    "npm run dev",
    "npm test",
    "npm run build",
    "npm install",
    "npx tsc --noEmit",
    "tsc --watch",
    "jest --watch",
    "next dev",
    "vite",
    "python -m http.server 8000",
    "ping google.com",
    "ping -c 4 google.com",
    "yes",
    "cat /dev/zero",
    "head -c 100 /dev/zero",
    "dd if=/dev/zero of=out.img",
    "dd if=/dev/zero of=out.img count=1 bs=1M",
    "openssl speed",
    "curl http://example.com",
    "grep -r needle src/",
    "find . -name \"*.ts\"",
    "du -sh node_modules",
    "ls -la",
  ];
  for (const command of cases) await allowed(command);
});

test("malformed syntax falls back to clear textual matches only", async () => {
  await blocked("grep -r foo / \"unterminated");
  await allowed("echo \"unterminated");
  await blocked("echo hi && grep -r foo / )");
  await blocked("cd /&&grep -r foo . )");
  await blocked("{ grep -r foo / ; } )");
  await blocked("ls -R )", { cwd: "/", platform: "linux", env: { HOME: "/root" } });
});

test("tracks cd/pushd targets across stages", async () => {
  await blocked("cd / && find . -name x");
  await blocked("cd /; grep -r foo .");
  await blocked("cd ~ && rg needle");
  await blocked("cd /home && ls -R");
  await blocked("pushd / && du -sh .");
  await blocked("cd .. && grep -r foo .", { cwd: "/home/u", platform: "linux", env: { HOME: "/home/u" } });
  await allowed("cd src && grep -r foo .");
  await allowed("cd src; find . -name '*.ts'");
  await allowed("cd ~/proj && rg needle");
  await allowed("cd /tmp && find . -name x");
  // Unknown cwd after a dynamic cd must not cause a false block.
  await allowed("cd \"$DIR\" && find . -name x");
  await allowed("cd - && find .");
  await allowed("popd && find .");
});

test("help/version exemption only applies to real flags", async () => {
  await blocked("grep -r -e --help /");
  await blocked("find / -name -V");
  await blocked("grep -r --regexp=--version foo /");
  await allowed("find --help");
  await allowed("grep -r --help");
  await allowed("ls -R --version");
  await allowed("grep -rV");
});

test("covers additional broad-scan forms", async () => {
  await blocked("tar -C / -cf out.tar .");
  await blocked("tar --directory=/home -cf out.tar .");
  await blocked("cp -r /");
  await blocked("rsync -a /");
  await blocked("cmd dir /s /", win);
  await allowed("tar -C src -cf out.tar .");
  await allowed("cmd dir /s C:\\Temp\\scratch", win);
});

test("search tools treat the first operand as the pattern when checking default cwd", async () => {
  const root: AnalyzeOptions = { cwd: "/", platform: "linux", env: { HOME: "/root" } };
  await blocked("ag foo", root);
  await blocked("ack foo", root);
  await blocked("sift foo", root);
  await blocked("pt foo", root);
  await blocked("ugrep foo", root);
  await allowed("ag foo src", root);
  await allowed("ugrep foo src", root);
  await allowed("ack foo src/", root);
});

test("cd tracking works inside command substitutions", async () => {
  await blocked("echo $(cd / && find .)");
  await blocked('echo "$(cd / && find .)"');
  await blocked("echo $(cd /; grep -r foo .)");
  await blocked("echo $(grep -r foo /)");
  await allowed("echo '$(cd / && find .)'");
});

test("wrapper prefixes with values and chdir options are handled", async () => {
  await blocked("time find /");
  await blocked("time -f %e find /");
  await blocked("env -C / grep -r foo .");
  await blocked("sudo -D / find .");
  await allowed("find / --help");
  await allowed("find / --version");
  await blocked("grep --version=1 -r foo /");
  await allowed("time -p find . -name x");
  await allowed("env -C src grep -r foo .");
  await blocked("npx -p pkg grep -r foo /");
  await allowed("npx tsc --noEmit");
});

test("help/version values for find are not treated as help queries", async () => {
  await blocked("find / -name --help");
  await blocked("find / -name --version");
  await blocked("find / -exec echo --help \\;");
  await allowed("find / --help");
  await allowed("find / --version");
});

test("subshell and pipeline cwd changes do not leak", async () => {
  await allowed("(cd /; echo hi); find .");
  await allowed("cd / | find .");
  await blocked("(cd / && find .)");
  await blocked("cd / && find .");
  await allowed("find .");
});

test("globs directly under home are broad", async () => {
  await blocked("find ~/*");
  await blocked("find $HOME/*");
  await blocked("find /home/u/*");
  await blocked("cd ~ && find *");
  await allowed("find /home/u/proj/*");
  await allowed("find *");
});

test("compound constructs at top level are evaluated", async () => {
  await blocked("if true; then find / -name x; fi");
  await blocked("if true; then grep -r foo /; fi");
  await blocked("while true; do grep -r foo /; done");
  await blocked("for i in 1 2; do grep -r foo /; done");
  await blocked("case x in x) find / -name y;; esac");
  await blocked("if true\nthen find / -name x\nfi");
  await blocked("(if true; then find / -name x; fi)");
  await allowed("if true; then find . -name x; fi");
  await blocked("find -O3 / -name x");
  await blocked("find -D tree / -name x");
  await blocked("time cd / && find .");
  await allowed("time cd src && find .");
  await allowed("cd / & find .");
});

test("cwd tracking respects shell semantics for ||, case, functions, coproc", async () => {
  await blocked("cd / || true; find .");
  await blocked("case x in x) cd /;; esac; find .");
  await allowed("f() { cd /; }; find .");
  await allowed("f() { find /; }; true");
  await allowed("coproc cd /; find .");
});

test("quoted home-like targets are literal, not broad", async () => {
  await blocked("grep -r foo ~");
  await allowed('grep -r foo "~"');
  await allowed("grep -r foo '$HOME'");
  await blocked('grep -r foo "$HOME"');
  await allowed("grep -r foo \\$HOME");
  await allowed("tree -V /");
  await allowed("ag -V foo /");
});

test("Windows cwd with backslashes resolves relative targets correctly", async () => {
  const opts = { cwd: "D:\\Code\\pi-tools\\supervisor", platform: "win32" as const, env: win.env };
  await allowed("find .. -name AGENTS.md -o -name CLAUDE.md", opts);
  await allowed("grep -r foo ..", opts);
  const homeCwd = { cwd: "C:\\Users\\nene", platform: "win32" as const, env: win.env };
  await blocked("find .. -name x", homeCwd);
});
