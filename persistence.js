'use strict';

const fs = require('node:fs/promises');
const { randomUUID } = require('node:crypto');
const { AsyncLocalStorage } = require('node:async_hooks');
const path = require('node:path');

// Serialize replacements of the same file. Never truncate the last good copy.
async function replaceFile(file, json) {
  const temp = file + '.' + randomUUID() + '.tmp';
  try {
    await fs.writeFile(temp, json, { flag: 'wx', mode: 0o600 });
    await fs.rename(temp, file);
  } catch (err) {
    await fs.unlink(temp).catch(() => {});
    throw err;
  }
}

function createPersistence({ write = replaceFile, batchMs = 1000 } = {}) {
  const requests = new AsyncLocalStorage();
  const writers = [];

  function writer(file, snapshot) {
    let changed = 0, saved = 0, running, timer;
    let retryMs = 1000;

    function schedule(ms) {
      if (timer || running) return;
      timer = setTimeout(() => {
        timer = null;
        flush().catch(() => {}); // The writer itself logs and retries failures.
      }, ms);
      timer.unref();
    }

    async function flush(target = changed) {
      while (saved < target) {
        if (!running) {
          clearTimeout(timer);
          timer = null;
          const version = changed;
          running = Promise.resolve()
            .then(() => write(file, JSON.stringify(snapshot())))
            .then(() => {
              saved = version;
              retryMs = 1000;
            })
            .catch(err => {
              console.error('[storage] failed to save', path.basename(file), err.code || err.name);
              throw err;
            })
            .finally(() => {
              running = null;
              if (saved < version) {
                schedule(retryMs);
                retryMs = Math.min(30000, retryMs * 2);
              } else if (saved < changed) schedule(batchMs);
            });
        }
        await running;
      }
    }

    writers.push(flush);
    return function markChanged(background = false) {
      changed++;
      // Only the request changing a layout, account or login waits for its commit.
      // A slow audit write must not hold up unrelated reads or the health check.
      if (!background) requests.getStore()?.set(flush, changed);
      schedule(background ? batchMs : 0);
    };
  }

  return {
    writer,
    handle: fn => (req, res) => requests.run(new Map(), fn, req, res),
    async commit() {
      const pending = requests.getStore();
      if (!pending?.size) return;
      const jobs = [...pending];
      pending.clear();
      await Promise.all(jobs.map(([flush, version]) => flush(version)));
    },
    flushAll: () => Promise.all(writers.map(flush => flush()))
  };
}

// One local rollback copy for the storage upgrade, before any startup migration.
// Retain original bytes. Never replace an existing verified copy on restart.
function backupBeforeUpgrade(dataDir, requireExisting = false) {
  const io = require('node:fs');
  const target = path.join(dataDir, '.before-async-storage-v1');
  const files = ['app-data.json', 'users.json', 'audit.json', 'sessions.json', 'shared-themes.json'];
  const names = io.readdirSync(dataDir);
  if (!names.some(n => files.includes(n))) {
    if (requireExisting || names.includes(path.basename(target))) throw new Error('Missing live storage files');
    return;
  }
  if (!names.includes('app-data.json') || !names.includes('users.json')) {
    throw new Error('Incomplete BAUER data directory. Refusing to initialize over existing data.');
  }
  if (names.includes(path.basename(target))) return;
  const temp = io.mkdtempSync(target + '-');
  for (const name of files) {
    if (!names.includes(name)) continue;
    const bytes = io.readFileSync(path.join(dataDir, name));
    const parsed = JSON.parse(bytes.toString('utf8'));
    if (name === 'app-data.json' ? !Array.isArray(parsed?.layouts) : !Array.isArray(parsed)) {
      throw new Error('Invalid storage file: ' + name);
    }
    const dest = path.join(temp, name);
    io.writeFileSync(dest, bytes, { flag: 'wx', mode: 0o600 });
    if (!bytes.equals(io.readFileSync(dest))) throw new Error('Backup verification failed: ' + name);
  }
  io.renameSync(temp, target);
  console.log('[storage] Verified pre-upgrade backup: ' + path.basename(target));
}

module.exports = { createPersistence, replaceFile, backupBeforeUpgrade };
