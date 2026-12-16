const path = require("node:path");
const { app, BrowserWindow } = require("electron");

const exitOnReady = process.argv.includes("--selftest-exit");

function createWindow() {
  const win = new BrowserWindow({
    width: 480,
    height: 280,
    show: !exitOnReady,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  win.webContents.once("did-finish-load", () => {
    process.stdout.write("SELFTEST_READY\n");
    if (exitOnReady) {
      setTimeout(() => app.quit(), 150);
    }
  });

  win.loadFile(path.join(__dirname, "index.html"));
}

app.whenReady().then(createWindow);

app.on("window-all-closed", () => {
  app.quit();
});
