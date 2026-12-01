import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const fixtureFiles = [
  "scripts/check-publication.mjs",
  "scripts/publication-exceptions.json",
  ".githooks/pre-commit",
  ".githooks/pre-push",
];

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), "cc-publication-"));
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !key.startsWith("GIT_")),
  );
  env.GIT_AUTHOR_NAME = env.GIT_COMMITTER_NAME = "Publication Fixture";
  env.GIT_AUTHOR_EMAIL = env.GIT_COMMITTER_EMAIL = "fixture@example.invalid";
  t.after(() => {
    assert.ok(
      resolve(root).startsWith(resolve(tmpdir()) + sep + "cc-publication-"),
    );
    rmSync(root, { recursive: true, force: true });
  });
  function execute(command, args, input, extraEnv = {}) {
    return spawnSync(command, args, {
      cwd: root,
      env: { ...env, ...extraEnv },
      input,
      encoding: "utf8",
      windowsHide: true,
    });
  }
  function git(args, input) {
    const result = execute("git", args, input);
    assert.equal(result.status, 0, `fixture git command failed: ${args[0]}`);
    return result.stdout.trim();
  }
  function write(path, value) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), value);
  }
  git(["init", "-q", "-b", "main"]);
  git(["config", "core.autocrlf", "false"]);
  git(["config", "core.hooksPath", ".githooks"]);
  for (const path of fixtureFiles) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    copyFileSync(join(projectRoot, path), join(root, path));
    if (path.startsWith(".githooks/")) chmodSync(join(root, path), 0o755);
  }
  write("scripts/publication-exceptions.json", "[]\n");
  write("shared.txt", "Portable shared content.\n");
  function stage() {
    git(["add", "--all"]);
    return git(["write-tree"]);
  }
  function review(trees, decision = "approved", extra = {}) {
    const evidence =
      "Synthetic human-review evidence for this isolated test only.\n";
    write(".git/review-fixture.txt", evidence);
    write(
      ".git/publication-review.json",
      JSON.stringify({
        decision,
        authority: "isolated-test-reviewer",
        reference: "synthetic-review-case",
        trees,
        evidencePath: join(root, ".git/review-fixture.txt"),
        evidenceSHA256: createHash("sha256").update(evidence).digest("hex"),
        ...extra,
      }),
    );
  }
  function check(mode, revision, input) {
    return execute(
      process.execPath,
      ["scripts/check-publication.mjs", mode, ...(revision ? [revision] : [])],
      input,
    );
  }
  function commit(tree, parent, message = "Synthetic test commit") {
    return git(
      [
        "-c",
        "commit.gpgsign=false",
        "commit-tree",
        tree,
        ...(parent ? ["-p", parent] : []),
        "-F",
        "-",
      ],
      message,
    );
  }
  return { root, git, write, stage, review, check, commit, execute };
}

const windowsPath = (...segments) => "Z" + ":/" + segments.join("/");
const output = (result) => result.stdout + result.stderr;
const frame = (tip, base) => `refs/heads/main ${tip} refs/heads/main ${base}\n`;

test("credential fixture binding uses exact blob bytes before UTF-8 decoding", (t) => {
  const f = fixture(t);
  const prefix = Buffer.from(
    "Synthetic fixture: " + "sk-" + "x".repeat(32) + "\n",
  );
  const first = Buffer.concat([prefix, Buffer.from([0x80])]);
  const second = Buffer.concat([prefix, Buffer.from([0x81])]);
  assert.equal(first.toString("utf8"), second.toString("utf8"));
  f.write("fixture.txt", first);
  f.write(
    "scripts/publication-exceptions.json",
    JSON.stringify([
      {
        path: "fixture.txt",
        rule: "credential",
        contentSHA256: createHash("sha256").update(first).digest("hex"),
        reason:
          "Explicit synthetic credential fixture bound to exact raw bytes.",
      },
    ]),
  );
  const tree = f.stage();
  assert.equal(f.check("tree", tree).status, 0);
  f.write("fixture.txt", second);
  const changed = f.stage();
  const result = f.check("tree", changed);
  assert.notEqual(result.status, 0);
  assert.match(output(result), /fixture.txt:1: credential/);
});

test("hash-bound path fixture declarations do not weaken their source binding", (t) => {
  const f = fixture(t);
  const content = windowsPath("fixture-root", "file") + "\n";
  f.write("shared.txt", content);
  f.write(
    "scripts/publication-exceptions.json",
    JSON.stringify([
      {
        path: "shared.txt",
        rule: "windows-path",
        matches: [content.trim()],
        contentSHA256: createHash("sha256").update(content).digest("hex"),
        reason: "Exact fictional path fixture with complete content binding.",
      },
    ]),
  );
  const tree = f.stage();
  assert.equal(f.check("tree", tree).status, 0);
  f.write("shared.txt", content + "Content changed.\n");
  const changed = f.stage();
  const result = f.check("tree", changed);
  assert.notEqual(result.status, 0);
  assert.match(output(result), /shared.txt:1: windows-path/);
});

test("a fixed public credential fixture requires the exact candidate content hash", (t) => {
  const f = fixture(t);
  const content = "Synthetic fixture: " + "sk-" + "x".repeat(32) + "\n";
  const policy = [
    {
      path: "fixture.txt",
      rule: "credential",
      contentSHA256: createHash("sha256").update(content).digest("hex"),
      reason:
        "Explicitly synthetic deterministic test credential; never an operator credential.",
    },
  ];
  f.write("fixture.txt", content);
  f.write("scripts/publication-exceptions.json", JSON.stringify(policy));
  const tree = f.stage();
  assert.equal(f.check("tree", tree).status, 0);
  f.write("fixture.txt", content + "Changed candidate content.\n");
  const changed = f.stage();
  const result = f.check("tree", changed);
  assert.notEqual(result.status, 0);
  assert.match(output(result), /fixture.txt:1: credential/);
});

test("a credential fixture exception cannot use an unbound matching-value exemption", (t) => {
  const f = fixture(t);
  f.write(
    "scripts/publication-exceptions.json",
    JSON.stringify([
      {
        path: "fixture.txt",
        rule: "credential",
        matches: ["synthetic"],
        reason: "Invalid fixture exception.",
      },
    ]),
  );
  const tree = f.stage();
  const result = f.check("tree", tree);
  assert.notEqual(result.status, 0);
  assert.match(output(result), /invalid-credential-fixture-exception/);
});

test("the actual pre-commit hook rejects an unknown review", (t) => {
  const f = fixture(t);
  f.stage();
  const result = f.execute("git", ["hook", "run", "pre-commit"]);
  assert.notEqual(result.status, 0);
  assert.match(output(result), /human-review-unknown/);
});

test("staged content is checked even when the working file is clean", (t) => {
  const f = fixture(t);
  f.write("shared.txt", windowsPath("private-project", "file"));
  const tree = f.stage();
  f.write("shared.txt", "Working tree is clean.\n");
  f.review([tree]);
  const result = f.execute("git", ["hook", "run", "pre-commit"]);
  assert.notEqual(result.status, 0);
  assert.match(output(result), /shared.txt:1: windows-path/);
});

test("unstaged contents cannot replace the staged candidate", (t) => {
  const f = fixture(t);
  const tree = f.stage();
  f.write("shared.txt", windowsPath("private-project", "file"));
  f.review([tree]);
  assert.equal(f.execute("git", ["hook", "run", "pre-commit"]).status, 0);
});

test("changing the working checker requires staging the same checker", (t) => {
  const f = fixture(t);
  const tree = f.stage();
  const checker = readFileSync(
    join(f.root, "scripts/check-publication.mjs"),
    "utf8",
  );
  f.write("scripts/check-publication.mjs", checker + "\n// unstaged edit\n");
  f.review([tree]);
  assert.match(output(f.check("staged")), /checker-differs-from-index/);
});

for (const decision of ["unknown", "pending"]) {
  test(`${decision} review blocks an otherwise valid candidate`, (t) => {
    const f = fixture(t);
    const tree = f.stage();
    f.review([tree], decision);
    const result = f.check("staged");
    assert.notEqual(result.status, 0);
    assert.match(output(result), new RegExp(`human-review-${decision}`));
  });
}

test("a status field without an evidence reference does not approve a candidate", (t) => {
  const f = fixture(t);
  const tree = f.stage();
  f.review([tree], "approved", { reference: "" });
  assert.match(output(f.check("staged")), /human-review-evidence-required/);
});

test("modified evidence invalidates a previously bound review receipt", (t) => {
  const f = fixture(t);
  const tree = f.stage();
  f.review([tree]);
  f.write(".git/review-fixture.txt", "Changed evidence.\n");
  assert.match(output(f.check("staged")), /human-review-evidence-mismatch/);
});

test("approval applies only to the corresponding candidate tree", (t) => {
  const f = fixture(t);
  const tree = f.stage();
  f.review([tree]);
  f.write("shared.txt", "A different candidate.\n");
  f.stage();
  assert.match(output(f.check("staged")), /human-review-candidate-mismatch/);
});

test("an evidenced human endorsement of AI review supports the matching fixture candidate", (t) => {
  const f = fixture(t);
  const tree = f.stage();
  f.review([tree], "human-endorsed-ai-review");
  assert.equal(f.check("staged").status, 0);
});

test("a precise synthetic exception works in its file and its policy declaration", (t) => {
  const f = fixture(t);
  const match = windowsPath("synthetic-fixture", "data");
  f.write("tests/path-fixture.txt", match);
  f.write(
    "scripts/publication-exceptions.json",
    JSON.stringify([
      {
        path: "tests/path-fixture.txt",
        rule: "windows-path",
        matches: [match],
        reason: "Synthetic path parser fixture.",
      },
    ]),
  );
  let tree = f.stage();
  assert.equal(f.check("tree", tree).status, 0);
  f.write("tests/other-fixture.txt", match);
  tree = f.stage();
  assert.match(
    output(f.check("tree", tree)),
    /tests\/other-fixture.txt:1: windows-path/,
  );
});

test("a real operator-root exception is rejected even inside tests", (t) => {
  const f = fixture(t);
  const match = windowsPath("Data", "CCSwitch");
  f.write(
    "scripts/publication-exceptions.json",
    JSON.stringify([
      {
        path: "tests/path-fixture.txt",
        rule: "windows-path",
        matches: [match],
        reason: "Claimed exception.",
      },
    ]),
  );
  assert.match(output(f.check("tree", f.stage())), /operator-root-exception/);
});

test("a tests-wide exception is rejected", (t) => {
  const f = fixture(t);
  f.write(
    "scripts/publication-exceptions.json",
    JSON.stringify([
      {
        path: "tests/**",
        rule: "windows-path",
        matches: [windowsPath("fixture")],
        reason: "Claimed exception.",
      },
    ]),
  );
  assert.match(
    output(f.check("tree", f.stage())),
    /non-exact-candidate-exception/,
  );
});

test("public URL routes do not hide local paths in query parameters", (t) => {
  const f = fixture(t);
  f.write("shared.txt", "https://example.invalid/home/pricing\n");
  assert.equal(f.check("tree", f.stage()).status, 0);
  f.write(
    "shared.txt",
    "https://example.invalid/?path=" + windowsPath("private-project"),
  );
  assert.match(output(f.check("tree", f.stage())), /windows-path/);
  f.write("shared.txt", "file://" + "/ho" + "me/private-fixture/project");
  assert.match(output(f.check("tree", f.stage())), /home-path/);
});

test("local artifacts and private sessions are rejected", (t) => {
  const f = fixture(t);
  f.write(".env", "SYNTHETIC=fixture\n");
  f.write("shared.txt", "codex" + "://threads/synthetic-private-reference");
  const result = f.check("tree", f.stage());
  assert.match(output(result), /local-artifact/);
  assert.match(output(result), /private-session/);
});

test("credential findings never echo the matched value", (t) => {
  const f = fixture(t);
  const token = "sk-" + "syntheticTestValue".repeat(3);
  f.write("shared.txt", token);
  const result = f.check("tree", f.stage());
  assert.match(output(result), /shared.txt:1: credential/);
  assert.ok(!output(result).includes(token));
});

test("outgoing checks find a leaking intermediate commit that the tip removed", (t) => {
  const f = fixture(t);
  const baseTree = f.stage();
  const base = f.commit(baseTree);
  f.write("shared.txt", windowsPath("private-project"));
  const badTree = f.stage();
  const bad = f.commit(badTree, base);
  f.write("shared.txt", "Fixed tip.\n");
  const tipTree = f.stage();
  const tip = f.commit(tipTree, bad);
  f.review([baseTree, badTree, tipTree]);
  assert.match(
    output(f.check("pre-push", "origin", frame(tip, base))),
    /shared.txt:1: windows-path/,
  );
});

test("new branches are checked even if stale remote tracking refs contain the tip", (t) => {
  const f = fixture(t);
  f.write("shared.txt", windowsPath("private-project"));
  const tree = f.stage();
  const tip = f.commit(tree);
  f.git(["update-ref", "refs/remotes/origin/main", tip]);
  f.review([tree]);
  assert.match(
    output(f.check("pre-push", "origin", frame(tip, "0".repeat(40)))),
    /windows-path/,
  );
});

test("an existing ref uses the advertised old OID even when tracking refs were rewritten", (t) => {
  const f = fixture(t);
  const baseTree = f.stage();
  const base = f.commit(baseTree);
  f.write("shared.txt", windowsPath("private-project"));
  const tree = f.stage();
  const tip = f.commit(tree, base);
  f.git(["update-ref", "refs/remotes/origin/main", tip]);
  f.review([tree]);
  assert.match(
    output(f.check("pre-push", "origin", frame(tip, base))),
    /shared.txt:1: windows-path/,
  );
});

test("each pushed ref retains its own advertised old OID", (t) => {
  const f = fixture(t);
  const baseTree = f.stage();
  const base = f.commit(baseTree);
  const cleanTip = f.commit(baseTree, base);
  f.write("shared.txt", windowsPath("private-project"));
  const tree = f.stage();
  const tip = f.commit(tree, cleanTip);
  f.git(["update-ref", "refs/remotes/origin/main", tip]);
  f.git(["update-ref", "refs/remotes/origin/feature", tip]);
  f.review([baseTree, tree]);
  const input =
    frame(cleanTip, cleanTip) +
    `refs/heads/feature ${tip} refs/heads/feature ${base}\n`;
  assert.match(
    output(f.check("pre-push", "origin", input)),
    /shared.txt:1: windows-path/,
  );
});

test("a missing advertised old object fails closed with Git lazy fetching disabled", (t) => {
  const f = fixture(t);
  const tree = f.stage();
  const tip = f.commit(tree);
  f.git(["update-ref", "refs/remotes/origin/main", tip]);
  f.review([tree]);
  const trace = join(f.root, ".git/boundary-trace.jsonl");
  const result = f.execute(
    process.execPath,
    ["scripts/check-publication.mjs", "pre-push", "origin"],
    frame(tip, "1".repeat(40)),
    {
      GIT_NO_LAZY_FETCH: "0",
      GIT_TRACE2_EVENT: trace,
      GIT_TRACE2_ENV_VARS: "GIT_NO_LAZY_FETCH",
    },
  );
  assert.notEqual(result.status, 0);
  assert.match(output(result), /publication-check:1: git-command-failed/);
  const events = readFileSync(trace, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  const rangeProcesses = new Set(
    events
      .filter(
        (event) => event.event === "start" && event.argv.includes("rev-list"),
      )
      .map((event) => event.sid),
  );
  assert.ok(
    events.some(
      (event) =>
        rangeProcesses.has(event.sid) &&
        event.event === "def_param" &&
        event.param === "GIT_NO_LAZY_FETCH" &&
        event.value === "1",
    ),
  );
});

for (const ignoreSource of [
  "unstaged tracked gitignore",
  "untracked gitignore",
  "local excludes",
]) {
  test(`${ignoreSource} cannot hide a violation from index or tree checks`, (t) => {
    const f = fixture(t);
    if (ignoreSource === "unstaged tracked gitignore")
      f.write(".gitignore", "");
    f.write("shared.txt", windowsPath("private-project"));
    const tree = f.stage();
    f.review([tree]);
    if (ignoreSource === "local excludes") {
      f.write(".git/info/exclude", "shared.txt\n");
      f.write(".git/local-excludes", "shared.txt\n");
      f.git([
        "config",
        "core.excludesFile",
        join(f.root, ".git/local-excludes"),
      ]);
    } else {
      f.write(".gitignore", "shared.txt\n");
    }
    assert.match(output(f.check("staged")), /shared.txt:1: windows-path/);
    assert.match(output(f.check("tree", tree)), /shared.txt:1: windows-path/);
  });
}

test("outgoing commit messages use the same publication rules", (t) => {
  const f = fixture(t);
  const tree = f.stage();
  const base = f.commit(tree);
  const tip = f.commit(tree, base, windowsPath("private-project"));
  f.review([tree]);
  assert.match(
    output(f.check("pre-push", "origin", frame(tip, base))),
    /commit-message:1: windows-path/,
  );
});

test("previous hooks run before final index and review checks", (t) => {
  const f = fixture(t);
  const tree = f.stage();
  f.review([tree]);
  f.write(
    ".git/previous-hooks/pre-commit",
    `#!/bin/sh\nprintf '%s\\n' '${windowsPath("private-project")}' > shared.txt\ngit add shared.txt\n`,
  );
  chmodSync(join(f.root, ".git/previous-hooks/pre-commit"), 0o755);
  f.git(["config", "publication.previousHooksPath", ".git/previous-hooks"]);
  const result = f.execute("git", ["hook", "run", "pre-commit"]);
  assert.notEqual(result.status, 0);
  assert.match(output(result), /windows-path/);
  assert.match(output(result), /human-review-candidate-mismatch/);
});

test("the actual pre-push hook preserves the original hook arguments and stdin", (t) => {
  const f = fixture(t);
  const tree = f.stage();
  const tip = f.commit(tree);
  const input = frame(tip, tip);
  f.review([tree]);
  f.write(".git/push-fixture", input);
  f.write(
    ".git/previous-hooks/pre-push",
    '#!/bin/sh\nprintf "%s" "$1" > .git/push-remote\ncat > .git/push-observed\n',
  );
  chmodSync(join(f.root, ".git/previous-hooks/pre-push"), 0o755);
  f.git(["config", "publication.previousHooksPath", ".git/previous-hooks"]);
  const result = f.execute("git", [
    "hook",
    "run",
    "--to-stdin=.git/push-fixture",
    "pre-push",
    "--",
    "origin",
  ]);
  assert.equal(result.status, 0);
  assert.equal(
    readFileSync(join(f.root, ".git/push-remote"), "utf8"),
    "origin",
  );
  assert.equal(readFileSync(join(f.root, ".git/push-observed"), "utf8"), input);
});
