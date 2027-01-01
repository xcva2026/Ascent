/* Electron shell for the lowhunt console (F4).
 *
 * It is a window around the same local console the browser already opens: the
 * menu is gone, the URL bar is gone, and the scanner itself is unchanged. Three
 * rules keep it from becoming a second product:
 *
 *   1. it never re-implements scanning - it spawns `python run.py ui` and loads it;
 *   2. it never bypasses the token - the console decides what a client may do;
 *   3. it fails loudly when Electron or Python is missing, instead of opening a
 *      blank window that looks like a bug in the scanner.
 */
// The require itself has to be guarded. Under plain Node it resolves to the electron
// npm package, whose index.js starts downloading a runtime and fails with something
// like `EPERM: mkdtemp ...electron-download`, a message that says nothing about the
// real cause (observed where ELECTRON_RUN_AS_NODE is set globally and only the cached
// zip exists). Fail loudly with the actual reason instead.
// The one failure that cannot be caught below: the electron npm package resolves
// while running as Node and starts an async download whose rejection kills the
// process with an unrelated EPERM. Check the flag first, before touching require.
if (process.env.ELECTRON_RUN_AS_NODE) {
  console.error(
    "lowhunt desktop: this process is plain Node, not Electron.\n" +
    "  ELECTRON_RUN_AS_NODE is set (" + process.env.ELECTRON_RUN_AS_NODE + ").\n" +
    "  Launch through Electron instead:\n" +
    "    set ELECTRON_RUN_AS_NODE= && npx electron ."
  );
  process.exit(1);
}

let electron = null;
try {
  electron = require("electron");
} catch (error) {
  console.error(
    "lowhunt desktop: could not load the Electron API.\n" +
    "  " + error.message + "\n" +
    "  ELECTRON_RUN_AS_NODE is set (" + process.env.ELECTRON_RUN_AS_NODE + "), so this\n" +
    "  process is plain Node. Launch through Electron instead:\n" +
    "    set ELECTRON_RUN_AS_NODE= && npx electron ."
  );
  process.exit(1);
}
// Electron refuses to be a library: run the app with ELECTRON_RUN_AS_NODE=1 and
// require("electron") hands back the npm package's path string instead of the
// API, so app is undefined and the first line using it throws a TypeError that
// says nothing. Fail loudly, which is the whole point of rule 3 above.
if (!electron || typeof electron !== "object" || !electron.app) {
  console.error(
    "lowhunt desktop: Electron API unavailable.\n" +
    "  ELECTRON_RUN_AS_NODE is set (" + process.env.ELECTRON_RUN_AS_NODE + "), so this\n" +
    "  process is plain Node. Launch without it:\n" +
    "    set ELECTRON_RUN_AS_NODE= && npx electron ."
  );
  process.exit(1);
}
const { app, BrowserWindow, dialog } = electron;
const { spawn } = require("child_process");
const path = require("path");
const http = require("http");

const HOST = "127.0.0.1";
const PORT = process.env.LOWHUNT_PORT || "8808";
let child = null;

function waitForConsole(attempts = 40) {
  return new Promise((resolve, reject) => {
    const ping = (left) => {
      const request = http.get({ host: HOST, port: PORT, path: "/api/v1/meta" }, (res) => {
        res.resume();
        if (res.statusCode === 200) return resolve();
        retry(left);
      });
      request.on("error", () => retry(left));
    };
    const retry = (left) => {
      if (left <= 0) return reject(new Error("console did not answer on " + PORT));
      setTimeout(() => ping(left - 1), 500);
    };
    ping(attempts);
  });
}

function startConsole() {
  const root = path.resolve(__dirname, "..");
  const python = process.env.LOWHUNT_PYTHON || "python";
  child = spawn(python, ["run.py", "ui", "--port", PORT], { cwd: root, stdio: "ignore" });
  child.on("error", (error) => {
    dialog.showErrorBox("lowhunt", "cannot start python: " + error.message);
    app.quit();
  });
}

app.whenReady().then(async () => {
  startConsole();
  try {
    await waitForConsole();
  } catch (error) {
    dialog.showErrorBox("lowhunt", error.message);
    app.quit();
    return;
  }
  const window = new BrowserWindow({
    width: 1280,
    height: 900,
    backgroundColor: "#0b0f0d",
    title: "lowhunt",
  });
  window.loadURL("http://" + HOST + ":" + PORT + "/");
});

app.on("window-all-closed", () => {
  if (child) child.kill();
  app.quit();
});

app.on("before-quit", () => {
  if (child) child.kill();
});