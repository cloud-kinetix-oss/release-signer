type CleanupFn = () => void;

const cleanups: CleanupFn[] = [];
let signalHandlersInstalled = false;
let exitingOnSignal = false;

export function runRegisteredCleanups(): void {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    if (!fn) continue;
    try {
      fn();
    } catch {
      // Continue running remaining cleanups so a single failure never orphans a keychain.
    }
  }
}

function handleSignal(signal: NodeJS.Signals): void {
  if (exitingOnSignal) return;
  exitingOnSignal = true;
  runRegisteredCleanups();
  process.exit(signal === "SIGINT" ? 130 : 143);
}

function syncSignalHandlers(): void {
  if (cleanups.length > 0 && !signalHandlersInstalled) {
    process.on("SIGINT", handleSignal);
    process.on("SIGTERM", handleSignal);
    signalHandlersInstalled = true;
  } else if (cleanups.length === 0 && signalHandlersInstalled) {
    process.off("SIGINT", handleSignal);
    process.off("SIGTERM", handleSignal);
    signalHandlersInstalled = false;
  }
}

export function registerCleanup(fn: CleanupFn): () => void {
  cleanups.push(fn);
  syncSignalHandlers();
  let removed = false;
  return () => {
    if (removed) return;
    removed = true;
    const idx = cleanups.lastIndexOf(fn);
    if (idx >= 0) {
      cleanups.splice(idx, 1);
    }
    syncSignalHandlers();
  };
}
