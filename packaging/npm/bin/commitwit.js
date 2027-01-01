#!/usr/bin/env node
"use strict";

const path = require("node:path");
const fs = require("node:fs");
const { spawnSync } = require("node:child_process");

const platform = process.platform;
const arch = process.arch;
const exe = platform === "win32" ? "commitwit.exe" : "commitwit";
const binPath = path.join(__dirname, "..", "binaries", `${platform}-${arch}`, exe);

if (!fs.existsSync(binPath)) {
  console.error(`commitwit: unsupported platform ${platform}-${arch} (binary not bundled: ${binPath})`);
  process.exit(1);
}

const res = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
if (res.error) {
  console.error(`commitwit: failed to execute ${binPath}: ${res.error.message}`);
  process.exit(1);
}
if (res.signal) {
  process.kill(process.pid, res.signal);
}
process.exit(res.status === null ? 1 : res.status);
