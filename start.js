'use strict';

process.on('uncaughtException', (err) => {
  console.error('CRITICAL UNCAUGHT EXCEPTION:', err && err.stack ? err.stack : err);
});

process.on('unhandledRejection', (reason) => {
  console.error('CRITICAL UNHANDLED REJECTION:', reason && reason.stack ? reason.stack : reason);
});

const fs = require('node:fs');
const path = require('node:path');
const { backupBeforeUpgrade } = require('./persistence');

function copySeedFilesIfMissing(targetDir) {
  const seedDir = path.join(__dirname, 'data');
  if (path.resolve(targetDir) === path.resolve(seedDir) || !fs.existsSync(seedDir)) return;
  const filesToSeed = ['users.json', 'app-data.json', 'shared-themes.json'];
  for (const file of filesToSeed) {
    const src = path.join(seedDir, file);
    const dest = path.join(targetDir, file);
    try {
      if (fs.existsSync(src) && !fs.existsSync(dest)) {
        fs.copyFileSync(src, dest, fs.constants.COPYFILE_EXCL);
        console.log(`[start.js] Seed file initialized: ${file} -> ${targetDir}`);
      }
    } catch (e) {
      console.warn(`[start.js] Could not seed ${file}:`, e.message);
    }
  }
}

const safeDataDir = process.env.BAUER_DATA_DIR || '/data';
process.env.BAUER_DATA_DIR = safeDataDir;
process.env.HOST = process.env.HOST || '0.0.0.0';
process.env.PORT = process.env.PORT || '3000';

const { createAppServer } = require('./server');

const port = Number(process.env.PORT) || 3000;
const host = process.env.HOST || '0.0.0.0';

try {
  fs.mkdirSync(safeDataDir, { recursive: true });
  // The existing Amvera deployment must not initialize a new, empty volume.
  backupBeforeUpgrade(safeDataDir, process.env.AMVERA === '1' && safeDataDir === '/data');
  copySeedFilesIfMissing(safeDataDir);
  const { server, store } = createAppServer({ dataDir: safeDataDir });

  let closing = false;
  function shutdown() {
    if (closing) return;
    closing = true;
    server.close(async () => {
      try {
        await store.flush();
      } catch (err) {
        console.error('[storage] shutdown flush failed', err.code || err.name);
        process.exitCode = 1;
      }
    });
  }
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);

  server.on('error', (err) => {
    console.error('SERVER HTTP ERROR:', err && err.stack ? err.stack : err);
  });

  server.listen(port, host, () => {
    let ownerLogin = 'не создан';
    try {
      const owner = store.getOwner();
      if (owner) ownerLogin = owner.login;
    } catch (e) {
      console.warn('Owner lookup warning:', e.message);
    }

    console.log('============================================================');
    console.log(`BAUER сервер запущен: http://${host}:${port}`);
    console.log(`Владелец (OWNER): ${ownerLogin}`);
    console.log(`Директория данных: ${safeDataDir}`);
    console.log('============================================================');
  });

} catch (err) {
  console.error('[startup] Cannot open or verify persistent storage:', err.code || err.name, err instanceof SyntaxError ? 'Invalid JSON' : err.message);
  process.exitCode = 1;
}
