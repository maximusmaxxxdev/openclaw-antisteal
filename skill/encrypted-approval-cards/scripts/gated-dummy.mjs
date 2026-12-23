#!/usr/bin/env node
// Thin launcher for the gated dummy tool (gate G8).
//
// Resolves the encrypted-approval-cards repo root without any absolute path:
//   1. EAC_REPO when set;
//   2. walking up from this script, checking both the repo-local layout
//      (skill/encrypted-approval-cards/scripts/) and the OpenClaw workspace
//      layout (.../agent-workspace/skills/encrypted-approval-cards/scripts/,
//      where the repo is a sibling folder named encrypted-approval-cards).
// Fails closed (exit 2) when the tool cannot be found, and never runs the
// dummy action itself: agent/gated-dummy-tool.mjs is the only execution path.

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TOOL_REL = path.join("agent", "gated-dummy-tool.mjs");

function candidates() {
  const list = [];
  if (process.env.EAC_REPO) list.push(path.resolve(process.env.EAC_REPO));
  let dir = HERE;
  for (let i = 0; i < 8; i += 1) {
    list.push(dir);
    list.push(path.join(dir, "encrypted-approval-cards"));
    list.push(path.resolve(dir, "..", "encrypted-approval-cards"));
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return list;
}

function findRepo() {
  for (const candidate of candidates()) {
    if (fs.existsSync(path.join(candidate, TOOL_REL))) return candidate;
  }
  return null;
}

const repo = findRepo();
if (!repo) {
  console.error(
    "encrypted-approval-cards launcher: cannot find agent/gated-dummy-tool.mjs. " +
      "Set EAC_REPO to the repo root (the folder containing agent/ and demo/).",
  );
  process.exit(2);
}

const tool = path.join(repo, TOOL_REL);
const child = spawn(process.execPath, [tool, ...process.argv.slice(2)], {
  stdio: "inherit",
  cwd: repo,
});

child.on("error", (err) => {
  console.error(`encrypted-approval-cards launcher: failed to start the tool: ${err.message}`);
  process.exit(2);
});

child.on("exit", (code, signal) => {
  if (signal) {
    console.error(`encrypted-approval-cards launcher: tool terminated by ${signal}`);
    process.exit(1);
  }
  process.exit(code === null ? 1 : code);
});
