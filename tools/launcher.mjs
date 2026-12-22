#!/usr/bin/env node
/**
 * dudu-core launchd 启动器。
 * 以 node 作为 launchd 主程序拉起 python3 -m dudu_core serve，使子进程继承 node 的 ~/Documents 访问权限；
 * 转发终止信号，并在子进程退出时以对应状态码退出。
 */
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const pythonBin = process.env.DUDU_PYTHON || "/usr/bin/python3";
const extraArgs = process.argv.slice(2);
const args = extraArgs[0] === "--probe"
  ? [path.join(rootDir, "tools", "probe_documents.py"), ...extraArgs.slice(1)]
  : (extraArgs.length > 0 ? ["-m", "dudu_core", ...extraArgs] : ["-m", "dudu_core", "serve"]);

const env = {
  ...process.env,
  PYTHONDONTWRITEBYTECODE: "1",
  PYTHONPATH: process.env.PYTHONPATH
    ? `${rootDir}${path.delimiter}${process.env.PYTHONPATH}`
    : rootDir,
};

const child = spawn(pythonBin, args, {
  cwd: rootDir,
  env,
  stdio: "inherit",
});

const SIGNALS = ["SIGTERM", "SIGINT", "SIGHUP"];
const SIGNAL_CODES = { SIGHUP: 1, SIGINT: 2, SIGTERM: 15 };

for (const sig of SIGNALS) {
  process.on(sig, () => {
    if (!child.killed && child.exitCode === null) {
      try {
        child.kill(sig);
      } catch {
        // 子进程已退出时忽略
      }
    }
  });
}

child.on("error", (err) => {
  process.stderr.write(`[dudu-launcher] 拉起 Python 内核失败: ${err.message}\n`);
  process.exit(127);
});

child.on("exit", (code, signal) => {
  if (typeof code === "number") {
    process.exit(code);
  }
  const sigOffset = (signal && SIGNAL_CODES[signal]) || 15;
  process.exit(128 + sigOffset);
});
