#!/usr/bin/env node
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const policyPath = "scripts/publication-exceptions.json";
const checkerPath = "scripts/check-publication.mjs";
const findings = [];
const blobCache = new Map();
const scannedBlobs = new Set();
const reported = new Set();
let checkedBlobs = 0;

function report(path, line, rule) {
  const key = `${path}:${line}:${rule}`;
  if (reported.has(key)) return;
  reported.add(key);
  findings.push({ path, line, rule });
}

function git(args, input) {
  const result = spawnSync("git", args, {
    input,
    env: { ...process.env, GIT_NO_LAZY_FETCH: "1" },
    maxBuffer: 128 * 1024 * 1024,
    windowsHide: true,
  });
  if (result.error || result.status !== 0)
    throw new Error("git-command-failed");
  return result.stdout;
}

function textGit(args) {
  return git(args).toString("utf8").trim();
}

function entriesFor(revision) {
  const staged = revision === ":";
  const args = staged
    ? ["ls-files", "--stage", "-z"]
    : ["ls-tree", "-rz", "--full-tree", revision];
  const entries = [];
  for (const record of git(args).toString("utf8").split("\0").filter(Boolean)) {
    const separator = record.indexOf("\t");
    const metadata = record.slice(0, separator);
    const path = record.slice(separator + 1);
    const [mode, kind, oid] = metadata.split(" ");
    if (staged && oid !== "0") {
      report(path, 1, "unmerged-index");
      continue;
    }
    if (mode === "160000") continue;
    entries.push({ path, oid: staged ? kind : oid });
  }
  return entries;
}

function readBlobs(entries) {
  const missing = [...new Set(entries.map(({ oid }) => oid))].filter(
    (oid) => !blobCache.has(oid),
  );
  if (missing.length === 0) return;
  const output = git(["cat-file", "--batch"], `${missing.join("\n")}\n`);
  let offset = 0;
  for (const expected of missing) {
    const end = output.indexOf(10, offset);
    const [oid, type, size] = output
      .subarray(offset, end)
      .toString("ascii")
      .split(" ");
    if (oid !== expected || type !== "blob" || !/^\d+$/.test(size))
      throw new Error("invalid-git-blob");
    offset = end + 1;
    blobCache.set(oid, output.subarray(offset, offset + Number(size)));
    offset += Number(size) + 1;
  }
}

function exceptionsFor(entries) {
  const entry = entries.find(({ path }) => path === policyPath);
  if (!entry) throw new Error("missing-candidate-policy");
  readBlobs([entry]);
  const groups = JSON.parse(blobCache.get(entry.oid).toString("utf8"));
  if (!Array.isArray(groups)) throw new Error("invalid-candidate-policy");
  const exceptions = [];
  for (const group of groups) {
    if (
      !group.path ||
      !["windows-path", "home-path", "credential"].includes(group.rule) ||
      !group.reason
    ) {
      throw new Error("invalid-candidate-exception");
    }
    if (
      /[?*]/.test(group.path) ||
      group.path.startsWith("/") ||
      group.path.includes("..")
    ) {
      throw new Error("non-exact-candidate-exception");
    }
    if (group.rule === "credential") {
      // A fixed public test fixture is allowed only at this exact content hash.
      // Never put the matching credential or private-key text in the policy.
      if (!/^[a-f0-9]{64}$/i.test(group.contentSHA256 || "") || group.matches) {
        throw new Error("invalid-credential-fixture-exception");
      }
      exceptions.push({
        path: group.path,
        rule: group.rule,
        contentSHA256: group.contentSHA256.toLowerCase(),
        reason: group.reason,
      });
      continue;
    }
    if (!Array.isArray(group.matches) || !group.matches.length) {
      throw new Error("invalid-candidate-exception");
    }
    for (const match of group.matches) {
      const item = {
        path: group.path,
        rule: group.rule,
        match,
        reason: group.reason,
      };
      if (group.contentSHA256 !== undefined) {
        if (!/^[a-f0-9]{64}$/i.test(group.contentSHA256))
          throw new Error("invalid-candidate-exception");
        item.contentSHA256 = group.contentSHA256.toLowerCase();
      }
      if (typeof match !== "string" || !match)
        throw new Error("invalid-candidate-exception");
      // Exceptions describe synthetic fixtures or OS conventions, never operator roots.
      if (/^[A-Za-z]:\/(?:Data|Dev|Cache|Programs)(?:\/|$)/i.test(item.match)) {
        throw new Error("operator-root-exception");
      }
      const user = item.match.match(
        /(?:^[A-Za-z]:\/Users\/|^\/(?:home|Users)\/)([^/]+)/i,
      );
      if (
        user &&
        !/^(?:test(?:er|-user)?|user|example|alice|bob|me|foo|dev|demo|mock|my|u|pi|Jane|linuxbrew|Administrator|张三|\.\.\.)$/i.test(
          user[1],
        )
      ) {
        throw new Error("non-synthetic-home-exception");
      }
      exceptions.push(item);
    }
  }
  return exceptions;
}

function localArtifact(path) {
  return (
    /(?:^|\/)(?:_local|node_modules|\.venv|\.codegraph|\.git|\.cache)(?:\/|$)/i.test(
      path,
    ) ||
    /(?:^|\/)(?:auth|credentials|cookies)\.json$/i.test(path) ||
    /(?:^|\/)\.env(?:\.(?!example$|sample$|template$)[^/]+)?$/i.test(path) ||
    /\.(?:db|sqlite|sqlite3|log|pdb|rlib|exe|msi|dll|tgz)$/i.test(path) ||
    /(?:^|\/)(?:codex-clipboard-|raw-screenshots\/|captures\/)/i.test(path)
  );
}

function scanText(path, content, exceptions = [], contentSHA256) {
  const rules = [
    ["windows-path", /\b[A-Za-z]:[\\/][^\s"'`<>()[\]{},;]+/g],
    [
      "home-path",
      /(?:(?<![A-Za-z0-9/.:])|(?<=file:\/\/))\/(?:Users|home)\/[^\s"'`<>()[\]{},;]+/g,
    ],
    ["private-session", /(?:codex|chatgpt):\/\/(?:threads|chats|tasks)\//gi],
    [
      "credential",
      /(?:\b(?:sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[A-Z0-9]{16})|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)/g,
    ],
  ];
  const lines = content.split(/\r?\n/);
  for (let index = 0; index < lines.length; index++) {
    for (const [rule, pattern] of rules) {
      for (const match of lines[index].matchAll(pattern)) {
        const normalized = match[0].replace(/\\+/g, "/");
        const allowed = exceptions.some(
          (item) =>
            item.path === path &&
            item.rule === rule &&
            (rule === "credential"
              ? item.contentSHA256 === contentSHA256
              : item.match === normalized &&
                (!item.contentSHA256 || item.contentSHA256 === contentSHA256)),
        );
        if (!allowed) report(path, index + 1, rule);
      }
    }
  }
}

function scanEntries(entries, exceptions) {
  readBlobs(entries);
  const policyHash = createHash("sha256")
    .update(JSON.stringify(exceptions))
    .digest("hex");
  for (const { path, oid } of entries) {
    const key = `${path}\0${oid}\0${policyHash}`;
    if (scannedBlobs.has(key)) continue;
    scannedBlobs.add(key);
    if (localArtifact(path)) report(path, 1, "local-artifact");
    const blob = blobCache.get(oid);
    if (blob.includes(0)) continue;
    checkedBlobs++;
    const ownExceptions =
      path === policyPath
        ? exceptions.concat(
            exceptions
              .filter((item) => item.rule !== "credential")
              .map((item) => ({
                ...item,
                path: policyPath,
                contentSHA256: undefined,
              })),
          )
        : exceptions;
    const contentSHA256 = createHash("sha256").update(blob).digest("hex");
    scanText(path, blob.toString("utf8"), ownExceptions, contentSHA256);
  }
}

function checkStaged() {
  const entries = entriesFor(":");
  const checker = entries.find(({ path }) => path === checkerPath);
  if (!checker) throw new Error("missing-candidate-checker");
  readBlobs([checker]);
  if (
    !blobCache
      .get(checker.oid)
      .equals(readFileSync(fileURLToPath(import.meta.url)))
  ) {
    throw new Error("checker-differs-from-index");
  }
  const changed = new Set(
    git(["diff", "--cached", "--name-only", "--diff-filter=ACMRTUXB", "-z"])
      .toString("utf8")
      .split("\0"),
  );
  const wholeTree = changed.has(policyPath) || changed.has(checkerPath);
  scanEntries(
    wholeTree ? entries : entries.filter(({ path }) => changed.has(path)),
    exceptionsFor(entries),
  );
  return textGit(["write-tree"]);
}

function checkTree(revision) {
  const entries = entriesFor(revision);
  scanEntries(entries, exceptionsFor(entries));
  return textGit(["rev-parse", `${revision}^{tree}`]);
}

function checkReview(trees) {
  // This private receipt records a human decision. Creating/editing it does not grant approval.
  const common = textGit([
    "rev-parse",
    "--path-format=absolute",
    "--git-common-dir",
  ]);
  let receipt;
  try {
    receipt = JSON.parse(
      readFileSync(join(common, "publication-review.json"), "utf8"),
    );
  } catch {
    report("publication-review", 1, "human-review-unknown");
    return;
  }
  if (
    !["approved", "withdrawn", "human-endorsed-ai-review"].includes(
      receipt.decision,
    )
  ) {
    report(
      "publication-review",
      1,
      receipt.decision === "pending"
        ? "human-review-pending"
        : "human-review-unknown",
    );
    return;
  }
  if (
    !receipt.authority ||
    !receipt.reference ||
    !isAbsolute(receipt.evidencePath) ||
    !/^[a-f0-9]{64}$/i.test(receipt.evidenceSHA256 || "")
  ) {
    report("publication-review", 1, "human-review-evidence-required");
    return;
  }
  try {
    const hash = createHash("sha256")
      .update(readFileSync(receipt.evidencePath))
      .digest("hex");
    if (hash !== receipt.evidenceSHA256.toLowerCase())
      throw new Error("mismatch");
  } catch {
    report("publication-review", 1, "human-review-evidence-mismatch");
    return;
  }
  if (
    !Array.isArray(receipt.trees) ||
    trees.some((tree) => !receipt.trees.includes(tree))
  ) {
    report("publication-review", 1, "human-review-candidate-mismatch");
  }
}

function outgoing(remote, input) {
  const commits = new Set();
  for (const line of input.split(/\r?\n/).filter(Boolean)) {
    const fields = line.trim().split(/\s+/);
    if (
      fields.length !== 4 ||
      !fields[1].match(/^[a-f0-9]{40,64}$/i) ||
      !fields[3].match(/^[a-f0-9]{40,64}$/i)
    ) {
      throw new Error("invalid-push-input");
    }
    const [, localOid, , remoteOid] = fields;
    if (/^0+$/.test(localOid)) continue;
    const revision = textGit(["rev-parse", `${localOid}^{commit}`]);
    const args = /^0+$/.test(remoteOid)
      ? ["rev-list", revision]
      : ["rev-list", `${remoteOid}..${revision}`];
    for (const oid of textGit(args).split("\n").filter(Boolean))
      commits.add(oid);
  }
  const trees = [];
  for (const oid of commits) {
    trees.push(checkTree(oid));
    scanText("commit-message", textGit(["show", "-s", "--format=%B", oid]));
  }
  return trees;
}

function finish() {
  for (const { path, line, rule } of findings.slice(0, 70)) {
    const safePath = path.replace(/[\u0000-\u001f\u007f]/g, "?");
    console.error(`${safePath}:${line}: ${rule}`);
  }
  console.log(
    `Publication check: ${findings.length} findings; ${checkedBlobs} text blobs checked.`,
  );
  return findings.length ? 1 : 0;
}

export function run(args) {
  const [mode, revision = "HEAD"] = args;
  let pushInput;
  try {
    if (mode === "staged") {
      if (runPreviousHook("pre-commit", args.slice(1)) !== 0)
        throw new Error("previous-hook-failed");
      checkReview([textGit(["write-tree"])]);
      checkStaged();
    } else if (mode === "tree") {
      checkTree(revision);
    } else if (mode === "audit") {
      scanEntries(entriesFor(revision), []);
    } else if (mode === "pre-push") {
      pushInput = readFileSync(0, "utf8");
      if (runPreviousHook("pre-push", args.slice(1), pushInput) !== 0)
        throw new Error("previous-hook-failed");
      checkReview(outgoing(revision, pushInput));
    } else {
      throw new Error("expected-staged-tree-or-pre-push");
    }
  } catch (error) {
    const rule = /^[a-z-]+$/.test(error.message)
      ? error.message
      : "invalid-publication-input";
    report("publication-check", 1, rule);
  }
  return finish();
}

function runPreviousHook(name, args, input) {
  const configured = spawnSync(
    "git",
    ["config", "--local", "--get", "publication.previousHooksPath"],
    {
      encoding: "utf8",
      windowsHide: true,
    },
  );
  if (configured.status === 1) return 0;
  if (configured.status !== 0) return 1;
  const hook = resolve(configured.stdout.trim(), name);
  if (!existsSync(hook)) return 0;
  const result = spawnSync(
    "sh",
    ["-c", 'exec "$@"', "publication-hook", hook, ...args],
    {
      input,
      stdio: ["pipe", "inherit", "inherit"],
      windowsHide: true,
    },
  );
  return result.status ?? 1;
}

const thisFile = fileURLToPath(import.meta.url);
if (process.argv[1] && thisFile === resolve(process.argv[1])) {
  process.exitCode = run(process.argv.slice(2));
}
