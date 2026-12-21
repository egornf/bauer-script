'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const { gzip } = require('node:zlib');
const { createPersistence } = require('./persistence');
const createObjectionAssignments = require('./objection-assignments');
const mammoth = require('mammoth');
const { Document, Packer, Paragraph, HeadingLevel, ImageRun } = require('docx');

const ROOT_DIR = __dirname;
const INDEX_PATH = path.join(ROOT_DIR, 'index.html');
const DEFAULT_DATA_DIR = process.env.BAUER_DATA_DIR || path.join(ROOT_DIR, 'data');

const SESSION_COOKIE = 'bauer_sid';
const CSRF_COOKIE = 'bauer_csrf';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const MAX_BODY_BYTES = 25 * 1024 * 1024; // 25 MB (for base64 gift photos and full system backups)
const gzipAsync = promisify(gzip);
const BULK_READ_ROUTES = new Set([
  '/api/scripts', '/api/content', '/api/giftbase', '/api/directionbase', '/api/addresses',
  '/api/layouts', '/api/users', '/api/trainer/managers', '/api/audit', '/api/objection-assignments'
]);
const isLegacySnapshotLayout = layout => /^Перед изменением/i.test(String(layout?.name || ''));
const isAutosaveLayout = layout => Boolean(layout?.autoSaveOf) || /^Автосохранение ·/i.test(String(layout?.name || ''));
const isHiddenLayoutVersion = layout => isLegacySnapshotLayout(layout) || isAutosaveLayout(layout);

const ALL_PERMISSIONS = [
  'content.edit',
  'layouts.manage',
  'layouts.delete',
  'gifts.manage',
  'addresses.manage',
  'settings.manage',
  'users.view',
  'users.manage',
  'sessions.manage',
  'audit.view',
  'scripts.trainer-blocks'
];

const DEFAULT_ROLE_PERMISSIONS = {
  OWNER: [...ALL_PERMISSIONS, 'admins.manage', 'owner.full'],
  ADMIN: [...ALL_PERMISSIONS],
  EDITOR: ['content.edit', 'layouts.manage', 'layouts.delete', 'gifts.manage', 'addresses.manage', 'settings.manage'],
  HEAD: ['content.edit', 'layouts.manage', 'users.view', 'users.manage', 'sessions.manage', 'scripts.trainer-blocks'],
  TRAINER: ['content.edit', 'layouts.manage', 'users.view', 'scripts.trainer-blocks', 'settings.manage'],
  OPERATOR: ['settings.manage']
};

const DEFAULT_OWNER_USER = {
  "id": "usr_owner_melentyev_ea",
  "login": "МелентьевЕА",
  "displayName": "Мелентьев Е.А.",
  "role": "OWNER",
  "passwordHash": "scrypt$16384$8$1$0fdf9fa25649ad4b8df72268798a79c0$e6be6c83790f1e583c8992338cb571975faf8b4566bef6393fdf2f42f8970131289d940eabd62ca8086c0d4aef6208139a225831491d51e85786ec5d91705204",
  "blocked": false,
  "permissions": [
    "content.edit",
    "layouts.manage",
    "gifts.manage",
    "addresses.manage",
    "settings.manage",
    "users.view",
    "audit.view",
    "users.manage",
    "admins.manage",
    "sessions.manage",
    "owner.full"
  ],
  "recoverySalt": "162cd43facda08bbafa57045e1021526",
  "recoveryCodes": [
    {
      "id": 1,
      "hash": "25784949ae7bf50721d19844971bdc7a3123ccaecd8641812c07af5580841b82",
      "used": false,
      "usedAt": null
    },
    {
      "id": 2,
      "hash": "26b251ee262ed71d38a204c61b792ca2192e84f72683dcd5f7efd4408077b05c",
      "used": false,
      "usedAt": null
    },
    {
      "id": 3,
      "hash": "e6a149ee4e5142b0e4e582be3bd8cc9737efa12937ea4a1ca1fa7c543ad50de9",
      "used": false,
      "usedAt": null
    },
    {
      "id": 4,
      "hash": "11ee1b05df646928fecb6f4708174b99dfea42441f158f789a2c723ae3dd2041",
      "used": false,
      "usedAt": null
    },
    {
      "id": 5,
      "hash": "1ac34eb10d33efc0b24e3586dcc20130294739da02386d85e4f1bfe3b4fe7884",
      "used": false,
      "usedAt": null
    },
    {
      "id": 6,
      "hash": "c6e4e1ac2466463ed6ebad44a15e228efd6f561bed96c5927fbb9581f189ecfb",
      "used": false,
      "usedAt": null
    }
  ],
  "createdAt": 1793519400000,
  "updatedAt": 1793519400000,
  "lastLoginAt": null
};

function normalizeLogin(login) {
  return String(login || '').trim().toLocaleLowerCase('ru');
}

function validateLogin(login) {
  const trimmed = String(login || '').trim();
  return /^[a-zA-Zа-яА-ЯёЁ0-9_.\-\s]{2,64}$/u.test(trimmed) ? trimmed : null;
}

function validatePassword(password) {
  return typeof password === 'string' && password.length >= 4 && password.length <= 128;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const N = 16384, r = 8, p = 1, keylen = 64;
  const derived = crypto.scryptSync(String(password), salt, keylen, { N, r, p });
  return `scrypt$${N}$${r}$${p}$${salt.toString('hex')}$${derived.toString('hex')}`;
}

function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const N = Number(parts[1]), r = Number(parts[2]), p = Number(parts[3]);
  const salt = Buffer.from(parts[4], 'hex');
  const expected = Buffer.from(parts[5], 'hex');
  if (!salt.length || !expected.length) return false;
  try {
    const actual = crypto.scryptSync(password, salt, expected.length, { N, r, p });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function generateRecoveryCodes(count = 6) {
  const codes = [];
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  for (let i = 0; i < count; i++) {
    const bytes = crypto.randomBytes(12);
    let chars = '';
    for (let j = 0; j < 12; j++) {
      chars += alphabet[bytes[j] % alphabet.length];
    }
    codes.push(`${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`);
  }
  return codes;
}

function normalizeRecoveryCode(code) {
  return String(code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function hashRecoveryCode(code, saltHex) {
  const norm = normalizeRecoveryCode(code);
  return crypto.scryptSync(norm, Buffer.from(saltHex, 'hex'), 32, { N: 16384, r: 8, p: 1 }).toString('hex');
}

function embeddedJson(html, id) {
  const match = html.match(new RegExp(`<script\\s+id=["']${id}["'][^>]*>([\\s\\S]*?)<\\/script>`, 'i'));
  return match ? JSON.parse(match[1]) : null;
}

function extractSeedFromIndexHtml(htmlPath = INDEX_PATH) {
  const seed = {
    content: null,
    layouts: [],
    addresses: { revision: 0, venues: [] },
    gifts: []
  };
  try {
    const html = fs.readFileSync(htmlPath, 'utf8');
    const scriptData = embeddedJson(html, 'script-data');
    const layoutsData = embeddedJson(html, 'layouts-data');
    const smsData = embeddedJson(html, 'sms-data');

    if (scriptData && typeof scriptData === 'object') {
      seed.content = { data: scriptData, updatedAt: Number(scriptData.updatedAt) || Date.now() };
      if (Array.isArray(scriptData.gifts)) {
        seed.gifts.push(...scriptData.gifts);
      }
    }
    if (Array.isArray(layoutsData)) {
      const activeLayouts = layoutsData.filter(l => l && l.name && !isHiddenLayoutVersion(l));
      seed.layouts = activeLayouts;
      for (const l of activeLayouts) {
        if (l && l.data && Array.isArray(l.data.gifts)) {
          for (const g of l.data.gifts) {
            if (g && g.id && !seed.gifts.some(x => x.id === g.id)) {
              seed.gifts.push(g);
            }
          }
        }
      }
    }
    if (smsData && Array.isArray(smsData.venues)) {
      seed.addresses = { revision: 0, venues: smsData.venues };
    }
  } catch (err) {
    console.warn('Warning: could not parse seed from index.html:', err.message);
  }
  return seed;
}

function createStore(dataDir, htmlPath, seedDefaultOwner, persistence) {
  fs.mkdirSync(dataDir, { recursive: true });
  const files = {
    users: path.join(dataDir, 'users.json'),
    sessions: path.join(dataDir, 'sessions.json'),
    audit: path.join(dataDir, 'audit.json'),
    appData: path.join(dataDir, 'app-data.json'),
    sharedThemes: path.join(dataDir, 'shared-themes.json')
  };

  function readJson(filePath, fallback) {
    try {
      const value = JSON.parse(fs.readFileSync(filePath, 'utf8'));
      if (Array.isArray(fallback) ? !Array.isArray(value) : !value || typeof value !== 'object' || Array.isArray(value)) {
        throw new Error('Некорректное хранилище ' + path.basename(filePath));
      }
      return value;
    } catch (err) {
      if (err.code === 'ENOENT') return fallback;
      throw err;
    }
  }

  // Synchronous initialization only, before the server starts accepting traffic.
  function writeJsonAtomic(filePath, data) {
    const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
    try {
      fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { encoding: 'utf8' });
      fs.renameSync(tmp, filePath);
    } catch (err) {
      try { fs.unlinkSync(tmp); } catch {}
      throw err;
    }
  }

  let users = readJson(files.users, []);
  let sessions = readJson(files.sessions, []);
  let audit = readJson(files.audit, []);
  let appData = readJson(files.appData, null);
  let sharedThemes = readJson(files.sharedThemes, []);
  const saveSharedThemes = persistence.writer(files.sharedThemes, () => sharedThemes);
  const saveSessions = persistence.writer(files.sessions, () => sessions);
  const saveAppData = persistence.writer(files.appData, () => appData);
  const queueUsers = persistence.writer(files.users, () => users);
  const queueAudit = persistence.writer(files.audit, () => audit);

  if (!appData) {
    const seed = extractSeedFromIndexHtml(htmlPath);
    appData = {
      content: seed.content || { data: null, updatedAt: 0 },
      layouts: seed.layouts || [],
      addresses: seed.addresses || { revision: 0, venues: [] },
      giftbase: { gifts: seed.gifts || [], deleted: [], updatedAt: Date.now() },
      directionbase: { directions: [], updatedAt: Date.now() },
      trainerBlocks: []
    };
    writeJsonAtomic(files.appData, appData);
  }
  if (!Array.isArray(appData.trainerBlocks)) {
    appData.trainerBlocks = [];
  }

  if (appData && Array.isArray(appData.layouts)) {
    const prevCount = appData.layouts.length;
    // Старые служебные снимки удаляем, а новые автосохранения храним как версии макета.
    appData.layouts = appData.layouts.filter(l => l && l.name && !isLegacySnapshotLayout(l));
    if (appData.layouts.length !== prevCount) {
      writeJsonAtomic(files.appData, appData);
    }
  }

  function enforceOwnerInvariants() {
    if (seedDefaultOwner && !users.some(u => u.role === 'OWNER')) {
      users.unshift(structuredClone(DEFAULT_OWNER_USER));
      writeJsonAtomic(files.users, users);
    }
    const owners = users.filter(u => u.role === 'OWNER');
    if (owners.length > 1) {
      const primaryOwner = owners.sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0))[0];
      users.forEach(u => {
        if (u.role === 'OWNER' && u.id !== primaryOwner.id) {
          u.role = 'ADMIN';
        }
      });
      writeJsonAtomic(files.users, users);
    }
    if (owners.length >= 1) {
      const owner = owners[0];
      owner.blocked = false;
      owner.permissions = [...DEFAULT_ROLE_PERMISSIONS.OWNER];
    }
    let migrated = false;
    users.forEach(u => {
      if (u.role === 'ADMIN' && !u.permissionsMigratedV2) {
        u.permissions = [...new Set([...(u.permissions || []), ...DEFAULT_ROLE_PERMISSIONS.ADMIN])];
        u.permissionsMigratedV2 = true;
        migrated = true;
      } else if (u.role === 'EDITOR' && !u.permissionsMigratedV2) {
        if (Array.isArray(u.permissions) && u.permissions.includes('layouts.manage') && !u.permissions.includes('layouts.delete')) {
          u.permissions.push('layouts.delete');
        }
        u.permissionsMigratedV2 = true;
        migrated = true;
      } else if (u.role === 'OPERATOR' && !u.permissionsMigratedV3) {
        if (!Array.isArray(u.permissions) || !u.permissions.includes('settings.manage')) {
          u.permissions = [...new Set([...(u.permissions || []), 'settings.manage'])];
        }
        u.permissionsMigratedV3 = true;
        migrated = true;
      }
      if (u.role === 'HEAD' && !u.permissionsMigratedV5) {
        u.permissions = [...new Set([...(u.permissions || []), 'content.edit', 'layouts.manage', 'users.view', 'users.manage', 'sessions.manage', 'scripts.trainer-blocks'])];
        u.permissionsMigratedV5 = true;
        migrated = true;
      } else if (u.role === 'TRAINER' && !u.permissionsMigratedV4) {
        u.permissions = [...new Set([...(u.permissions || []), 'content.edit', 'layouts.manage', 'scripts.trainer-blocks', 'users.view', 'settings.manage'])];
        u.permissionsMigratedV4 = true;
        migrated = true;
      }
    });
    if (migrated) {
      writeJsonAtomic(files.users, users);
    }
  }
  enforceOwnerInvariants();

  function saveUsers() {
    const ownerCount = users.filter(u => u.role === 'OWNER').length;
    if (ownerCount > 1) {
      throw new Error('Нарушение инварианта: в системе может быть только один OWNER.');
    }
    queueUsers();
  }

  function saveAudit() {
    if (audit.length > 2500) {
      audit = audit.slice(-2500);
    }
    queueAudit(true);
  }

  function logEvent({ action, actor, target = null, ip = '', userAgent = '', details = {}, status = 'success' }, { persist = true } = {}) {
    const entry = {
      id: 'ev_' + crypto.randomUUID(),
      timestamp: Date.now(),
      action,
      status,
      actorId: actor?.id || null,
      actorLogin: actor?.login || (typeof actor === 'string' ? actor : 'anonymous'),
      actorName: actor?.displayName || actor?.login || (typeof actor === 'string' ? actor : 'anonymous'),
      actorRole: actor?.role || null,
      actorManagerId: actor?.managerId || null,
      target,
      ip: String(ip || '').slice(0, 100),
      userAgent: String(userAgent || '').slice(0, 250),
      details: { ...details, clicks: Math.max(1, Number(details?.clicks || details?.count || 1)) }
    };
    audit.push(entry);
    if (persist) saveAudit();
    return entry;
  }

  function cleanExpiredSessions() {
    const now = Date.now();
    const before = sessions.length;
    sessions = sessions.filter(s => s.expiresAt > now && !s.revoked);
    if (sessions.length !== before) saveSessions(true);
  }

  return {
    getUsers: () => users,
    getOwner: () => users.find(u => u.role === 'OWNER') || null,
    findUserById: (id) => users.find(u => u.id === id) || null,
    findUserByLogin: (login) => {
      const norm = normalizeLogin(login);
      return users.find(u => normalizeLogin(u.login) === norm) || null;
    },
    addUser: (user) => {
      if (user.role === 'OWNER' && users.some(u => u.role === 'OWNER')) {
        throw new Error('В системе уже существует учётная запись OWNER.');
      }
      users.push(user);
      saveUsers();
      return user;
    },
    removeUser: (id) => {
      const u = users.find(x => x.id === id);
      if (!u) return false;
      if (u.role === 'OWNER') {
        throw new Error('Невозможно удалить главную учётную запись OWNER.');
      }
      users = users.filter(x => x.id !== id);
      users.forEach(x => {
        if (x.managerId === id) x.managerId = null;
      });
      sessions = sessions.filter(s => s.userId !== id);
      if (Array.isArray(appData?.trainerBlocks)) {
        const beforeBlocks = appData.trainerBlocks.length;
        appData.trainerBlocks = appData.trainerBlocks.filter(b => b && b.userId !== id);
        if (appData.trainerBlocks.length !== beforeBlocks) {
          saveAppData();
        }
      }
      saveUsers();
      saveSessions();
      return true;
    },
    saveUsers,
    saveAudit,
    getSessions: () => {
      cleanExpiredSessions();
      return sessions;
    },
    createSession: (user, { ip, userAgent }) => {
      cleanExpiredSessions();
      const rawToken = crypto.randomBytes(32).toString('hex');
      const csrfToken = crypto.randomBytes(24).toString('hex');
      const now = Date.now();
      const session = {
        id: 'ses_' + crypto.randomUUID(),
        tokenHash: hashToken(rawToken),
        csrfToken,
        userId: user.id,
        userLogin: user.login,
        userRole: user.role,
        ip: String(ip || '').slice(0, 100),
        userAgent: String(userAgent || '').slice(0, 250),
        createdAt: now,
        lastActiveAt: now,
        expiresAt: now + SESSION_TTL_MS,
        revoked: false
      };
      sessions.push(session);
      saveSessions();
      return { rawToken, session };
    },
    findSessionByToken: (rawToken) => {
      if (!rawToken) return null;
      cleanExpiredSessions();
      const th = hashToken(rawToken);
      const s = sessions.find(x => x.tokenHash === th && !x.revoked);
      if (!s) return null;
      const u = users.find(x => x.id === s.userId);
      if (!u || (u.blocked && u.role !== 'OWNER')) {
        s.revoked = true;
        saveSessions();
        return null;
      }
      return { session: s, user: u };
    },
    touchSession: (session) => {
      const now = Date.now();
      const interval = 30000;
      if (now - session.lastActiveAt > interval) {
        session.lastActiveAt = now;
        saveSessions(true);
      }
    },
    revokeSessionById: (sessionId) => {
      const idx = sessions.findIndex(s => s.id === sessionId);
      if (idx < 0) return null;
      const [removed] = sessions.splice(idx, 1);
      saveSessions();
      return removed;
    },
    revokeUserSessions: (userId, exceptSessionId = null) => {
      const before = sessions.length;
      sessions = sessions.filter(s => s.userId !== userId || (exceptSessionId && s.id === exceptSessionId));
      const count = before - sessions.length;
      if (count > 0) saveSessions();
      return count;
    },
    getAudit: () => audit,
    logEvent,
    getAppData: () => appData,
    async saveAssignedLayouts(layouts) {
      const previous = appData.layouts;
      appData.layouts = layouts;
      saveAppData();
      try {
        await persistence.commit();
      } catch (err) {
        if (appData.layouts === layouts) appData.layouts = previous;
        throw err;
      }
    },
    flush: persistence.flushAll,
    saveAppData,
    getSharedThemes: () => sharedThemes,
    addSharedTheme: (t) => { sharedThemes.push(t); saveSharedThemes(); return t; },
    removeSharedTheme: (id) => {
      const before = sharedThemes.length;
      sharedThemes = sharedThemes.filter(x => x.id !== id);
      if (sharedThemes.length !== before) saveSharedThemes();
      return sharedThemes.length !== before;
    },
    updateSharedTheme: (id, patch) => {
      const item = sharedThemes.find(x => x.id === id);
      if (item) { Object.assign(item, patch); saveSharedThemes(); }
      return item;
    },
  };
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  header.split(';').forEach(part => {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  });
  return out;
}

function serializeCookie(name, value, options = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  parts.push(`Path=${options.path || '/'}`);
  if (options.httpOnly) parts.push('HttpOnly');
  if (options.sameSite) parts.push(`SameSite=${options.sameSite}`);
  if (options.maxAge !== undefined) parts.push(`Max-Age=${Math.floor(options.maxAge)}`);
  return parts.join('; ');
}

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || '127.0.0.1';
}

function hasPermission(user, perm) {
  if (!user) return false;
  if (user.role === 'OWNER') return true;
  if (user.blocked) return false;
  const perms = Array.isArray(user.permissions) ? user.permissions : (DEFAULT_ROLE_PERMISSIONS[user.role] || []);
  return perms.includes(perm);
}

function sanitizeUser(u) {
  if (!u) return null;
  const isOwner = u.role === 'OWNER';
  return {
    id: u.id,
    login: u.login,
    displayName: u.displayName || u.login,
    role: u.role,
    managerId: u.managerId || null,
    departmentScripts: Array.isArray(u.departmentScripts) ? u.departmentScripts : [],
    scriptAccess: Array.isArray(u.scriptAccess) ? u.scriptAccess.map(String) : null,
    mustChangePassword: Boolean(u.mustChangePassword),
    blocked: isOwner ? false : Boolean(u.blocked),
    permissions: isOwner ? [...DEFAULT_ROLE_PERMISSIONS.OWNER] : (Array.isArray(u.permissions) ? u.permissions : []),
    theme: u.theme || null,
    customThemes: Array.isArray(u.customThemes) ? u.customThemes : [],
    customColors: Array.isArray(u.customColors) ? u.customColors.filter(color => /^#[0-9a-fA-F]{6}$/.test(String(color))).slice(0, 8) : [],
    createdAt: u.createdAt || 0,
    updatedAt: u.updatedAt || 0,
    lastLoginAt: u.lastLoginAt || null,
    recoveryCodesRemaining: isOwner && Array.isArray(u.recoveryCodes) ? u.recoveryCodes.filter(c => !c.used).length : undefined
  };
}

function stripTrainerArtifactsFromData(data) {
  if (!data || typeof data !== 'object') return data;
  const clone = structuredClone(data);
  const oldToNewObjIdx = new Map();
  const trainerObjStringIds = new Set();
  if (Array.isArray(clone.objections)) {
    const cleanObs = [];
    clone.objections.forEach((o, oldIdx) => {
      if (o && (o.origin === 'trainer' || o.trainerBlockId || String(o.id || '').startsWith('tr_obj_'))) {
        if (o.id) trainerObjStringIds.add(String(o.id));
        return;
      }
      const newIdx = cleanObs.push(o) - 1;
      oldToNewObjIdx.set(oldIdx, newIdx);
    });
    clone.objections = cleanObs;
  }
  if (Array.isArray(clone.stages)) {
    clone.stages.forEach(st => {
      if (!st || typeof st !== 'object') return;
      if (Array.isArray(st.lines) && Array.isArray(st.lineKinds)) {
        const nextLines = [];
        const nextKinds = [];
        const nextFormats = Array.isArray(st.lineFormats) ? [] : undefined;
        const nextGifts = Array.isArray(st.lineGifts) ? [] : undefined;
        for (let i = 0; i < st.lines.length; i++) {
          const k = st.lineKinds[i] || 'speech';
          if (k === 'trainer-line' || k === 'trainer-tip') continue;
          nextLines.push(st.lines[i]);
          nextKinds.push(k);
          if (nextFormats) nextFormats.push(st.lineFormats[i] || { style: {}, ranges: [] });
          if (nextGifts) nextGifts.push(st.lineGifts[i] || '');
        }
        st.lines = nextLines;
        st.lineKinds = nextKinds;
        if (nextFormats) st.lineFormats = nextFormats;
        if (nextGifts) st.lineGifts = nextGifts;
      }
      delete st.lineTrainerMeta;
      if (Array.isArray(st.objectionIds)) {
        st.objectionIds = st.objectionIds
          .map(id => {
            if (typeof id === 'number' && oldToNewObjIdx.has(id)) return oldToNewObjIdx.get(id);
            if (typeof id === 'string' && trainerObjStringIds.has(id)) return undefined;
            return typeof id === 'number' && id < (clone.objections?.length || 0) ? id : undefined;
          })
          .filter(id => id !== undefined);
      }
    });
  }
  return clone;
}

function inspectTrainerBlockAnchor(layout, block) {
  const stages = Array.isArray(layout?.data?.stages) ? layout.data.stages : [];
  let stage = stages.find(s => String(s?.id) === String(block.stageId));
  let stageRelocated = false;
  if (!stage && stages.length > 0) {
    stage = stages[stages.length - 1];
    stageRelocated = true;
  }
  if (!stage) {
    return { valid: false, relocated: true, reason: 'stage_missing', stageId: null, insertIndex: 0 };
  }
  if (block.kind === 'objection') {
    return {
      valid: !stageRelocated,
      relocated: stageRelocated,
      reason: stageRelocated ? 'stage_missing' : null,
      stageId: stage.id,
      insertIndex: -1
    };
  }
  const origLines = Array.isArray(stage.lines) ? stage.lines : [];
  const pos = block.position || 'after';
  if (stageRelocated) {
    return {
      valid: false,
      relocated: true,
      reason: 'stage_missing',
      stageId: stage.id,
      insertIndex: origLines.length
    };
  }
  if (pos === 'start') {
    return { valid: true, relocated: false, reason: null, stageId: stage.id, insertIndex: 0 };
  }
  if (pos === 'end') {
    return { valid: true, relocated: false, reason: null, stageId: stage.id, insertIndex: origLines.length };
  }
  const anchorText = typeof block.afterLineText === 'string' ? block.afterLineText.trim() : '';
  const anchorIdx = Number.isInteger(block.afterLineIndex) ? block.afterLineIndex : -1;
  if (anchorText) {
    if (anchorIdx >= 0 && anchorIdx < origLines.length && String(origLines[anchorIdx] || '').trim() === anchorText) {
      return { valid: true, relocated: false, reason: null, stageId: stage.id, insertIndex: anchorIdx + 1 };
    }
    const foundIdx = origLines.findIndex(l => String(l || '').trim() === anchorText);
    if (foundIdx >= 0) {
      return { valid: true, relocated: false, reason: null, stageId: stage.id, insertIndex: foundIdx + 1 };
    }
    return {
      valid: false,
      relocated: true,
      reason: 'anchor_line_changed',
      stageId: stage.id,
      insertIndex: origLines.length
    };
  }
  if (anchorIdx >= 0 && anchorIdx < origLines.length) {
    return { valid: true, relocated: false, reason: null, stageId: stage.id, insertIndex: anchorIdx + 1 };
  }
  return {
    valid: false,
    relocated: true,
    reason: 'anchor_line_missing',
    stageId: stage.id,
    insertIndex: origLines.length
  };
}

function applyTrainerBlocksToLayout(layout, userBlocks = []) {
  if (!layout || !layout.data || !Array.isArray(userBlocks) || userBlocks.length === 0) {
    return layout;
  }
  const relevant = userBlocks.filter(b => b && String(b.layoutId) === String(layout.id));
  if (relevant.length === 0) return layout;

  const clone = structuredClone(layout);
  const data = clone.data || (clone.data = {});
  if (!Array.isArray(data.stages)) data.stages = [];
  if (!Array.isArray(data.objections)) data.objections = [];

  for (const st of data.stages) {
    if (!Array.isArray(st.lines)) st.lines = [];
    if (!Array.isArray(st.lineKinds)) st.lineKinds = [];
    while (st.lineKinds.length < st.lines.length) st.lineKinds.push('speech');
    if (!Array.isArray(st.lineTrainerMeta)) {
      st.lineTrainerMeta = new Array(st.lines.length).fill(null);
    }
  }

  const byStage = new Map();
  for (const b of relevant) {
    const info = inspectTrainerBlockAnchor(layout, b);
    if (!info.stageId) continue;
    if (b.kind === 'objection') {
      const objId = `tr_obj_${b.id}`;
      const newObj = {
        id: objId,
        title: String(b.title || 'Возражение (от тренера)'),
        text: String(b.text || ''),
        textFormat: { style: {}, ranges: [] },
        origin: 'trainer',
        nextStageId: '',
        trainerBlockId: b.id,
        authorName: b.authorName || 'Бизнес-тренер ДПК',
        relocated: info.relocated
      };
      let objIdx = data.objections.findIndex(o => o && (o.id === objId || o.trainerBlockId === b.id));
      if (objIdx < 0) {
        objIdx = data.objections.push(newObj) - 1;
      }
      const targetStage = data.stages.find(s => String(s?.id) === String(info.stageId));
      if (targetStage) {
        if (!Array.isArray(targetStage.objectionIds)) targetStage.objectionIds = [];
        if (!targetStage.objectionIds.includes(objIdx)) {
          targetStage.objectionIds.push(objIdx);
        }
      }
    } else {
      const key = String(info.stageId);
      if (!byStage.has(key)) byStage.set(key, []);
      byStage.get(key).push({ block: b, info });
    }
  }

  for (const [stageId, items] of byStage.entries()) {
    const st = data.stages.find(s => String(s?.id) === stageId);
    if (!st) continue;
    const origLines = [...st.lines];
    const origKinds = [...st.lineKinds];
    const origFormats = Array.isArray(st.lineFormats) ? [...st.lineFormats] : [];
    const origGifts = Array.isArray(st.lineGifts) ? [...st.lineGifts] : [];
    const buckets = new Map();
    for (let i = 0; i <= origLines.length; i++) buckets.set(i, []);
    for (const item of items) {
      const idx = Math.max(0, Math.min(origLines.length, item.info.insertIndex));
      buckets.get(idx).push(item);
    }
    const nextLines = [];
    const nextKinds = [];
    const nextFormats = [];
    const nextGifts = [];
    const nextMeta = [];
    const pushTrainerItem = ({ block, info }) => {
      const kind = block.kind === 'tip' ? 'trainer-tip' : 'trainer-line';
      nextLines.push(String(block.text || ''));
      nextKinds.push(kind);
      nextFormats.push({ style: {}, ranges: [] });
      nextGifts.push('');
      nextMeta.push({
        id: block.id,
        kind: block.kind,
        title: block.title || '',
        authorName: block.authorName || 'Бизнес-тренер ДПК',
        relocated: Boolean(info.relocated),
        updatedAt: block.updatedAt || block.createdAt || 0
      });
    };
    for (let i = 0; i < origLines.length; i++) {
      for (const it of buckets.get(i)) pushTrainerItem(it);
      nextLines.push(origLines[i]);
      nextKinds.push(origKinds[i] || 'speech');
      nextFormats.push(origFormats[i] || { style: {}, ranges: [] });
      nextGifts.push(origGifts[i] || '');
      nextMeta.push(null);
    }
    for (const it of buckets.get(origLines.length)) pushTrainerItem(it);
    st.lines = nextLines;
    st.lineKinds = nextKinds;
    st.lineFormats = nextFormats;
    st.lineGifts = nextGifts;
    st.lineTrainerMeta = nextMeta;
  }

  return clone;
}

function getEffectiveScriptIdsForOperator(opUser, allUsers, allLayouts) {
  const allIds = (allLayouts || []).map(l => String(l.id));
  if (!opUser) return allIds;
  let deptPool = allIds;
  if (opUser.managerId) {
    const mgr = (allUsers || []).find(u => u.id === opUser.managerId);
    if (mgr && Array.isArray(mgr.departmentScripts) && mgr.departmentScripts.length > 0) {
      const mgrSet = new Set(mgr.departmentScripts.map(String));
      const filtered = allIds.filter(id => mgrSet.has(id));
      if (filtered.length > 0) {
        deptPool = filtered;
      }
    }
  }
  if (Array.isArray(opUser.scriptAccess)) {
    const allowedSet = new Set(opUser.scriptAccess.map(String));
    return deptPool.filter(id => allowedSet.has(id));
  }
  return deptPool;
}

function isScriptTextUnchanged(originalData, nextData) {
  if (!originalData || !nextData) return false;
  const cleanOrig = stripTrainerArtifactsFromData(originalData);
  const cleanNext = stripTrainerArtifactsFromData(nextData);
  const origStages = Array.isArray(cleanOrig.stages) ? cleanOrig.stages : [];
  const nextStages = Array.isArray(cleanNext.stages) ? cleanNext.stages : [];
  if (origStages.length !== nextStages.length) return false;
  for (let i = 0; i < origStages.length; i++) {
    const o = origStages[i], n = nextStages[i];
    if (o.id !== n.id) return false;
    if (String(o.title || '') !== String(n.title || '')) return false;
    if (String(o.tip || '') !== String(n.tip || '')) return false;
    const oLines = Array.isArray(o.lines) ? o.lines : [];
    const nLines = Array.isArray(n.lines) ? n.lines : [];
    if (oLines.length !== nLines.length) return false;
    for (let j = 0; j < oLines.length; j++) {
      if (String(oLines[j] || '') !== String(nLines[j] || '')) return false;
    }
  }
  const origObs = Array.isArray(cleanOrig.objections) ? cleanOrig.objections : [];
  const nextObs = Array.isArray(cleanNext.objections) ? cleanNext.objections : [];
  if (origObs.length !== nextObs.length) return false;
  for (let i = 0; i < origObs.length; i++) {
    const o = origObs[i], n = nextObs[i];
    if (String(o.title || '') !== String(n.title || '')) return false;
    if (String(o.text || '') !== String(n.text || '')) return false;
  }
  return true;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', chunk => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Превышен допустимый размер запроса.'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error('Некорректный формат JSON.'), { status: 400 }));
      }
    });
    req.on('error', err => reject(err));
  });
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', chunk => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Превышен допустимый размер файла: 25 МБ.'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', err => reject(err));
  });
}

function decodeDocxHtml(value) {
  const text = String(value || '')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<[^>]+>/g, '')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#(\d+);/g, (_, code) => String.fromCodePoint(Number(code)))
    .replace(/&#x([\da-f]+);/gi, (_, code) => String.fromCodePoint(parseInt(code, 16)));
  return text.replace(/\r/g, '').split('\n').map(line => line.trim()).filter(Boolean).join('\n').slice(0, 16000);
}

function stageFromWord(title, lines, index) {
  const cleanLines = lines.map(line => String(line || '').trim()).filter(Boolean).slice(0, 120);
  return {
    id: `word-${Date.now().toString(36)}-${index}-${crypto.randomBytes(2).toString('hex')}`,
    guestGiftVersion: 2,
    giftPhoto: '',
    title: String(title || `Блок ${index + 1}`).trim().slice(0, 120),
    showTip: false,
    tip: '',
    tipFormat: { style: {}, ranges: [] },
    lines: cleanLines,
    lineKinds: cleanLines.map(() => 'speech'),
    lineFormats: cleanLines.map(() => ({ style: {}, ranges: [] })),
    lineGifts: cleanLines.map(() => ''),
    objectionIds: [],
    hidden: false,
    showGifts: false,
    showSms: false,
    giftIds: []
  };
}

function wordHtmlToLayout(html) {
  const blocks = String(html || '').match(/<(h[1-6]|p|li)\b[^>]*>[\s\S]*?<\/\1>/gi) || [];
  const stages = [];
  const gifts = [];
  const objections = [];
  let current = { title: '', lines: [], objectionIds: [] };
  let mode = 'stage';
  let currentGift = null;
  let currentObjection = null;
  const commit = () => {
    if (current.title || current.lines.length) {
      const stage = stageFromWord(current.title || `Блок ${stages.length + 1}`, current.lines, stages.length);
      stage.objectionIds = current.objectionIds;
      stages.push(stage);
    }
    current = { title: '', lines: [], objectionIds: [] };
  };
  for (const block of blocks) {
    if (/\bdoc-title\b/i.test(block)) continue;
    const heading = /^<h([1-6])\b/i.exec(block);
    const level = heading ? Number(heading[1]) : 0;
    const text = decodeDocxHtml(block);
    const image = /<img\b[^>]*\bsrc=["'](data:image\/(?:png|jpe?g|gif|bmp);base64,[^"']+)["']/i.exec(block)?.[1] || '';
    if (level === 1 && /^подарки$/i.test(text)) {
      commit(); mode = 'gifts'; currentGift = null; currentObjection = null; continue;
    }
    if (level === 1) {
      commit();
      mode = 'stage'; currentObjection = null; currentGift = null;
      current.title = text.replace(/^\d+[.)]\s*/, '');
      continue;
    }
    if (mode === 'stage' && level === 2 && /^возражения$/i.test(text)) {
      mode = 'objections'; currentObjection = null; continue;
    }
    if (mode === 'objections' && level >= 3) {
      if (!text) continue;
      currentObjection = { title: text.replace(/^клиент:\s*/i, '').slice(0, 300), text: '', textFormat: { style: {}, ranges: [] }, origin: 'document', nextStageId: '' };
      objections.push(currentObjection);
      current.objectionIds.push(objections.length - 1);
      continue;
    }
    if (mode === 'gifts' && level >= 2) {
      if (!text) continue;
      currentGift = { id: `word-gift-${Date.now().toString(36)}-${gifts.length}-${crypto.randomBytes(2).toString('hex')}`, title: text.replace(/^подарок:\s*/i, '').slice(0, 180) || 'Подарок', condition: '', script: '', scriptFormat: { style: {}, ranges: [] }, photo: '' };
      gifts.push(currentGift);
      continue;
    }
    if (mode === 'objections') {
      if (currentObjection && text) currentObjection.text = [currentObjection.text, text.replace(/^ответ:\s*/i, '')].filter(Boolean).join('\n').slice(0, 16000);
      continue;
    }
    if (mode === 'gifts') {
      if (!currentGift) continue;
      if (image) { currentGift.photo = image; continue; }
      if (/^условие:\s*/i.test(text)) currentGift.condition = text.replace(/^условие:\s*/i, '').slice(0, 1000);
      else if (/^текст подарка:\s*/i.test(text)) currentGift.script = text.replace(/^текст подарка:\s*/i, '').slice(0, 16000);
      continue;
    }
    if (!text) continue;
    const giftRef = /^подарок:\s*(.+)$/i.exec(text);
    if (giftRef) {
      current.lines.push(`__WORD_GIFT__:${giftRef[1].trim()}`);
    } else {
      current.lines.push(text);
    }
  }
  commit();
  if (!stages.length) throw Object.assign(new Error('В документе не найден текст для макета.'), { status: 400 });
  const cappedStages = stages.slice(0, 40);
  cappedStages.forEach(stage => {
    stage.lines.forEach((line, index) => {
      const match = /^__WORD_GIFT__:(.+)$/.exec(line);
      if (!match) return;
      const gift = gifts.find(item => item.title.trim().toLocaleLowerCase('ru') === match[1].trim().toLocaleLowerCase('ru'));
      stage.lines[index] = gift?.script || '';
      stage.lineKinds[index] = 'gift';
      stage.lineGifts[index] = gift?.id || '';
    });
  });
  return { stages: cappedStages, gifts, objections };
}

function imageRunFromDataUri(dataUri) {
  const match = /^data:image\/(png|jpe?g|gif|bmp);base64,([\s\S]+)$/i.exec(String(dataUri || ''));
  if (!match) return null;
  const type = /^jpe?g$/i.test(match[1]) ? 'jpg' : match[1].toLowerCase();
  const image = Buffer.from(match[2], 'base64');
  if (!image.length || image.length > 10 * 1024 * 1024) return null;
  return new ImageRun({ data: image, type, transformation: { width: 220, height: 220 } });
}

async function layoutToDocxBuffer(layout, giftBase = []) {
  const data = layout?.data || {};
  const giftsById = new Map((Array.isArray(giftBase) ? giftBase : []).map(gift => [gift.id, gift]));
  const includedGifts = new Map();
  const children = [
    new Paragraph({ text: String(layout?.name || 'Макет').slice(0, 120), heading: HeadingLevel.TITLE }),
    new Paragraph({ text: 'Скрипт BAUER. При импорте этого файла блоки, возражения и подарки будут восстановлены.' })
  ];
  (Array.isArray(data.stages) ? data.stages : []).forEach((stage, index) => {
    children.push(new Paragraph({ text: `${index + 1}. ${String(stage.title || `Блок ${index + 1}`)}`, heading: HeadingLevel.HEADING_1 }));
    (Array.isArray(stage.lines) ? stage.lines : []).forEach((line, lineIndex) => {
      const kind = stage.lineKinds?.[lineIndex] || 'speech';
      if (['gift', 'gift-plus-one', 'gift-plus-two'].includes(kind)) {
        const gift = giftsById.get(stage.lineGifts?.[lineIndex]);
        if (gift) {
          includedGifts.set(gift.id, gift);
          children.push(new Paragraph({ text: `Подарок: ${String(gift.title || 'Подарок')}` }));
          return;
        }
      }
      const text = String(line || '').trim();
      if (text) children.push(new Paragraph({ text }));
    });
    const objections = (Array.isArray(stage.objectionIds) ? stage.objectionIds : [])
      .map(id => Array.isArray(data.objections) ? data.objections[id] : null)
      .filter(Boolean);
    if (objections.length) {
      children.push(new Paragraph({ text: 'Возражения', heading: HeadingLevel.HEADING_2 }));
      objections.forEach(objection => {
        if (objection.title) children.push(new Paragraph({ text: `Клиент: ${String(objection.title)}` }));
        if (objection.text) children.push(new Paragraph({ text: `Ответ: ${String(objection.text)}` }));
      });
    }
  });
  if (includedGifts.size) {
    children.push(new Paragraph({ text: 'Подарки', heading: HeadingLevel.HEADING_1 }));
    includedGifts.forEach(gift => {
      children.push(new Paragraph({ text: `Подарок: ${String(gift.title || 'Подарок')}`, heading: HeadingLevel.HEADING_2 }));
      if (gift.condition) children.push(new Paragraph({ text: `Условие: ${String(gift.condition)}` }));
      const image = imageRunFromDataUri(gift.photo);
      if (image) children.push(new Paragraph({ children: [image] }));
      if (gift.script) children.push(new Paragraph({ text: `Текст подарка: ${String(gift.script)}` }));
    });
  }
  return Packer.toBuffer(new Document({ sections: [{ children }] }));
}

function acceptsGzip(header = '') {
  const encodings = new Map(header.toLowerCase().split(',').map(value => {
    const [encoding, ...params] = value.trim().split(';');
    const quality = params.map(param => param.trim()).find(param => param.startsWith('q='));
    return [encoding.trim(), quality ? Number(quality.slice(2)) : 1];
  }));
  return (encodings.get('gzip') ?? encodings.get('*') ?? 0) > 0;
}

function compressBody(body) {
  return gzipAsync(body, { level: 4 }).catch(() => null);
}

function createAppServer(options = {}) {
  const dataDir = options.dataDir || DEFAULT_DATA_DIR;
  const htmlPath = options.htmlPath || INDEX_PATH;
  const persistence = createPersistence(options.persistence);
  const store = createStore(dataDir, htmlPath, options.seedDefaultOwner !== false, persistence);
  let objectionBank;
  let indexResponse;

  // Brute-force rate limiter in memory (tracks failed attempts)
  const loginAttempts = new Map(); // key -> { count, resetAt }

  function checkRateLimit(key, maxAttempts = 30, windowMs = 5 * 60 * 1000) {
    const now = Date.now();
    const rec = loginAttempts.get(key);
    if (!rec || now > rec.resetAt) {
      return true;
    }
    return rec.count < maxAttempts;
  }

  function recordFailedLogin(key, windowMs = 5 * 60 * 1000) {
    const now = Date.now();
    const rec = loginAttempts.get(key);
    if (!rec || now > rec.resetAt) {
      loginAttempts.set(key, { count: 1, resetAt: now + windowMs });
    } else {
      rec.count += 1;
    }
  }

  function clearRateLimit(key) {
    loginAttempts.delete(key);
  }

  const lastWarning = new Map();
  const server = http.createServer(persistence.handle(async (req, res) => {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;
    const method = (req.method || 'GET').toUpperCase();
    const ip = getClientIp(req);
    const userAgent = req.headers['user-agent'] || '';
    const canGzip = acceptsGzip(req.headers['accept-encoding']);
    const bulkRead = method === 'GET' && BULK_READ_ROUTES.has(pathname);
    const started = Date.now();
    res.once('close', () => {
      const ms = Date.now() - started;
      if (ms < 3000 && res.statusCode < 500) return;
      // No query params, account IDs, request bodies or individual employee names.
      const route = bulkRead || ['/', '/health', '/api/health', '/api/admin/status', '/api/admin/login'].includes(pathname)
        ? pathname : 'other';
      if (Date.now() - (lastWarning.get(route) || 0) < 30000) return;
      lastWarning.set(route, Date.now());
      console.warn('[response]', route, res.writableFinished ? res.statusCode : 'disconnected', ms + 'ms');
    });

    async function sendJson(res, status, payload, extraHeaders = {}) {
      try {
        await persistence.commit();
      } catch {
        status = 503;
        extraHeaders = {};
        payload = { error: 'Не удалось подтвердить сохранение на сервере. Проверьте данные перед повтором.' };
      }
      let body = JSON.stringify(payload);
      const headers = {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'SAMEORIGIN',
        ...extraHeaders
      };
      if (bulkRead && status === 200) {
        headers.Vary = 'Accept-Encoding';
        if (canGzip && Buffer.byteLength(body) >= 1024) {
          const compressed = await compressBody(body);
          if (compressed) {
            headers['Content-Encoding'] = 'gzip';
            body = compressed;
          }
        }
      }
      res.writeHead(status, headers);
      res.end(body);
    }

    try {
      // Static files
      if (!pathname.startsWith('/api/') || pathname === '/api/health') {
        if (method !== 'GET' && method !== 'HEAD') {
          return sendJson(res, 405, { error: 'Метод не поддерживается.' });
        }
        if (pathname === '/health' || pathname === '/healthz' || pathname === '/ping' || pathname === '/api/health') {
          res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('ok');
          return;
        }
        if (pathname === '/' || pathname === '/index.html') {
          const { mtimeMs, size } = fs.statSync(htmlPath);
          if (indexResponse?.mtimeMs !== mtimeMs || indexResponse.size !== size) {
            indexResponse = { mtimeMs, size, body: fs.readFileSync(htmlPath), compressed: null };
          }
          const currentIndex = indexResponse;
          let compressed = null;
          if (canGzip) {
            currentIndex.compressed ??= compressBody(currentIndex.body);
            compressed = await currentIndex.compressed;
            if (!compressed) currentIndex.compressed = null;
          }
          const body = compressed || currentIndex.body;
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate',
            'Content-Length': body.length,
            Vary: 'Accept-Encoding',
            ...(compressed ? { 'Content-Encoding': 'gzip' } : {}),
            'Pragma': 'no-cache',
            'Expires': '0',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'SAMEORIGIN'
          });
          res.end(method === 'HEAD' ? undefined : body);
          return;
        }
        if (pathname === '/objection-assignments.js') {
          res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-cache' });
          res.end(method === 'HEAD' ? undefined : fs.readFileSync(path.join(ROOT_DIR, 'objection-assignments.js')));
          return;
        }
        if (pathname === '/bauer-favicon.png') {
          const icon = fs.readFileSync(path.join(ROOT_DIR, 'bauer-favicon.png'));
          res.writeHead(200, {
            'Content-Type': 'image/png',
            'Cache-Control': 'public, max-age=86400',
            'X-Content-Type-Options': 'nosniff'
          });
          res.end(method === 'HEAD' ? undefined : icon);
          return;
        }
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Не найдено');
        return;
      }

      const cookies = parseCookies(req);
      const auth = store.findSessionByToken(cookies[SESSION_COOKIE]);
      if (auth) {
        store.touchSession(auth.session);
      }

      // CSRF verification for state-changing requests with an active session
      const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
      const isPublicAuthRoute = ['/api/admin/login', '/api/admin/setup', '/api/owner/recover'].includes(pathname);
      if (isMutating && auth && !isPublicAuthRoute) {
        const csrfHeader = req.headers['x-csrf-token'];
        if (!csrfHeader || csrfHeader !== auth.session.csrfToken) {
          return sendJson(res, 403, { error: 'Ошибка проверки безопасности сессии (CSRF). Обновите страницу.' });
        }
        if (auth.user.mustChangePassword && pathname !== '/api/auth/change-password' && pathname !== '/api/admin/logout') {
          return sendJson(res, 403, {
            error: 'Вам необходимо сменить временный пароль на собственный перед выполнением действий в системе.',
            mustChangePassword: true
          });
        }
      }

      // 1. GET /api/admin/status
      if (pathname === '/api/admin/status' && method === 'GET') {
        const owner = store.getOwner();
        const configured = Boolean(owner);
        const user = auth ? sanitizeUser(auth.user) : null;
        return sendJson(res, 200, {
          unlocked: Boolean(auth),
          configured,
          signedIn: true,
          canSetup: !configured,
          user,
          sessionId: auth?.session?.id || null,
          csrfToken: auth?.session?.csrfToken || null,
          availablePermissions: ALL_PERMISSIONS,
          roleDefaults: DEFAULT_ROLE_PERMISSIONS
        });
      }

      // 2. POST /api/admin/setup (Initial OWNER creation — only when no OWNER exists)
      if (pathname === '/api/admin/setup' && method === 'POST') {
        if (store.getOwner()) {
          store.logEvent({
            action: 'owner.setup.denied',
            actor: auth?.user || 'anonymous',
            ip,
            userAgent,
            status: 'denied',
            details: { reason: 'OWNER already exists' }
          });
          return sendJson(res, 403, { error: 'Главная учётная запись OWNER уже создана. В системе может быть только один OWNER.' });
        }
        const body = await readBody(req);
        const login = validateLogin(body.login);
        if (!login) {
          return sendJson(res, 400, { error: 'Логин должен содержать от 2 до 64 символов (русские/латинские буквы, цифры, пробел, . _ -).' });
        }
        if (!validatePassword(body.password)) {
          return sendJson(res, 400, { error: 'Пароль должен содержать от 4 до 128 символов.' });
        }
        const rawCodes = generateRecoveryCodes(6);
        const recoverySalt = crypto.randomBytes(16).toString('hex');
        const now = Date.now();
        const ownerUser = {
          id: 'usr_owner_' + crypto.randomUUID(),
          login,
          displayName: String(body.displayName || login).trim().slice(0, 100) || login,
          role: 'OWNER',
          passwordHash: hashPassword(body.password),
          blocked: false,
          permissions: [...DEFAULT_ROLE_PERMISSIONS.OWNER],
          recoverySalt,
          recoveryCodes: rawCodes.map((code, idx) => ({
            id: idx + 1,
            hash: hashRecoveryCode(code, recoverySalt),
            used: false,
            usedAt: null
          })),
          createdAt: now,
          updatedAt: now,
          lastLoginAt: now
        };
        store.addUser(ownerUser);
        const { rawToken, session } = store.createSession(ownerUser, { ip, userAgent });
        store.logEvent({
          action: 'owner.setup',
          actor: ownerUser,
          target: ownerUser.login,
          ip,
          userAgent,
          details: { role: 'OWNER' }
        });
        return sendJson(
          res,
          200,
          {
            ok: true,
            user: sanitizeUser(ownerUser),
            sessionId: session.id,
            csrfToken: session.csrfToken,
            recoveryCodes: rawCodes
          },
          {
            'Set-Cookie': [
              serializeCookie(SESSION_COOKIE, rawToken, { httpOnly: true, sameSite: 'Strict', maxAge: SESSION_TTL_MS / 1000 }),
              serializeCookie(CSRF_COOKIE, session.csrfToken, { httpOnly: false, sameSite: 'Strict', maxAge: SESSION_TTL_MS / 1000 })
            ]
          }
        );
      }

      // 3. POST /api/admin/login
      if (pathname === '/api/admin/login' && method === 'POST') {
        const body = await readBody(req);
        const login = normalizeLogin(body.login);
        const password = String(body.password || '');
        const rateKey = `login:${ip}:${login}`;

        if (!checkRateLimit(rateKey, 30, 5 * 60 * 1000)) {
          store.logEvent({
            action: 'auth.login.rate_limited',
            actor: login || 'anonymous',
            ip,
            userAgent,
            status: 'failed',
            details: { login }
          });
          return sendJson(res, 429, { error: 'Слишком много неверных попыток входа. Подождите 5 минут и попробуйте снова.' });
        }

        if (!store.getOwner()) {
          return sendJson(res, 400, { error: 'Система ещё не инициализирована. Создайте учётную запись OWNER.' });
        }

        const user = store.findUserByLogin(login);
        if (!user || !verifyPassword(password, user.passwordHash)) {
          recordFailedLogin(rateKey, 5 * 60 * 1000);
          store.logEvent({
            action: 'auth.login.failed',
            actor: login || 'anonymous',
            target: login,
            ip,
            userAgent,
            status: 'failed',
            details: { reason: !user ? 'user_not_found' : 'invalid_password' }
          });
          return sendJson(res, 401, { error: 'Неверный логин или пароль.' });
        }

        if (user.blocked && user.role !== 'OWNER') {
          store.logEvent({
            action: 'auth.login.blocked',
            actor: user,
            target: user.login,
            ip,
            userAgent,
            status: 'denied',
            details: { reason: 'account_blocked' }
          });
          return sendJson(res, 403, { error: 'Учётная запись заблокирована владельцем системы (OWNER).' });
        }

        clearRateLimit(rateKey);
        user.lastLoginAt = Date.now();
        store.saveUsers();
        const { rawToken, session } = store.createSession(user, { ip, userAgent });
        store.logEvent({
          action: 'auth.login.success',
          actor: user,
          target: user.login,
          ip,
          userAgent,
          details: { sessionId: session.id, role: user.role }
        });

        return sendJson(
          res,
          200,
          {
            ok: true,
            user: sanitizeUser(user),
            sessionId: session.id,
            csrfToken: session.csrfToken
          },
          {
            'Set-Cookie': [
              serializeCookie(SESSION_COOKIE, rawToken, { httpOnly: true, sameSite: 'Strict', maxAge: SESSION_TTL_MS / 1000 }),
              serializeCookie(CSRF_COOKIE, session.csrfToken, { httpOnly: false, sameSite: 'Strict', maxAge: SESSION_TTL_MS / 1000 })
            ]
          }
        );
      }

      // 4. POST /api/admin/logout
      if (pathname === '/api/admin/logout' && method === 'POST') {
        if (auth) {
          store.revokeSessionById(auth.session.id);
          store.logEvent({
            action: 'auth.logout',
            actor: auth.user,
            target: auth.user.login,
            ip,
            userAgent,
            details: { sessionId: auth.session.id }
          });
        }
        return sendJson(
          res,
          200,
          { ok: true },
          {
            'Set-Cookie': [
              serializeCookie(SESSION_COOKIE, '', { httpOnly: true, sameSite: 'Strict', maxAge: 0 }),
              serializeCookie(CSRF_COOKIE, '', { httpOnly: false, sameSite: 'Strict', maxAge: 0 })
            ]
          }
        );
      }

      // 4.1. POST /api/auth/change-password (Employee sets their permanent password after first login)
      if (pathname === '/api/auth/change-password' && method === 'POST') {
        if (!auth) {
          return sendJson(res, 401, { error: 'Требуется авторизация.' });
        }
        const body = await readBody(req);
        const newPassword = String(body.newPassword || '');
        if (!validatePassword(newPassword)) {
          return sendJson(res, 400, { error: 'Новый пароль должен содержать от 4 до 128 символов.' });
        }
        const wasTemp = Boolean(auth.user.mustChangePassword);
        auth.user.passwordHash = hashPassword(newPassword);
        auth.user.mustChangePassword = false;
        auth.user.updatedAt = Date.now();
        store.saveUsers();
        store.logEvent({
          action: wasTemp ? 'auth.password.change_initial' : 'auth.password.change',
          actor: auth.user,
          target: auth.user.login,
          ip,
          userAgent,
          details: { wasTemp }
        });
        return sendJson(res, 200, {
          ok: true,
          user: sanitizeUser(auth.user)
        });
      }

      // 5. POST /api/owner/recover (Secure OWNER recovery using one-time recovery code)
      if (pathname === '/api/owner/recover' && method === 'POST') {
        const rateKey = `recover:${ip}`;
        if (!checkRateLimit(rateKey, 5, 15 * 60 * 1000)) {
          store.logEvent({
            action: 'owner.recovery.rate_limited',
            actor: 'anonymous',
            ip,
            userAgent,
            status: 'failed'
          });
          return sendJson(res, 429, { error: 'Слишком много попыток восстановления. Повторите через 15 минут.' });
        }

        const owner = store.getOwner();
        if (!owner) {
          return sendJson(res, 400, { error: 'Учётная запись OWNER ещё не создана.' });
        }

        const body = await readBody(req);
        const login = normalizeLogin(body.login);
        const recoveryCode = normalizeRecoveryCode(body.recoveryCode);
        const newPassword = body.newPassword;
        const newLogin = body.newLogin ? validateLogin(body.newLogin) : owner.login;

        if (login !== normalizeLogin(owner.login)) {
          store.logEvent({
            action: 'owner.recovery.failed',
            actor: login || 'anonymous',
            target: owner.login,
            ip,
            userAgent,
            status: 'failed',
            details: { reason: 'login_mismatch' }
          });
          return sendJson(res, 401, { error: 'Неверный логин OWNER или код восстановления.' });
        }

        if (!recoveryCode || recoveryCode.length < 8 || !owner.recoverySalt || !Array.isArray(owner.recoveryCodes)) {
          return sendJson(res, 401, { error: 'Неверный логин OWNER или код восстановления.' });
        }

        if (!validatePassword(newPassword)) {
          return sendJson(res, 400, { error: 'Новый пароль должен содержать от 4 до 128 символов.' });
        }
        if (!newLogin) {
          return sendJson(res, 400, { error: 'Некорректный формат нового логина.' });
        }
        if (normalizeLogin(newLogin) !== normalizeLogin(owner.login) && store.findUserByLogin(newLogin)) {
          return sendJson(res, 400, { error: 'Этот логин уже занят другим пользователем.' });
        }

        const candidateHash = hashRecoveryCode(recoveryCode, owner.recoverySalt);
        const matchedCode = owner.recoveryCodes.find(c => {
          if (c.used || !c.hash) return false;
          const a = Buffer.from(c.hash, 'hex');
          const b = Buffer.from(candidateHash, 'hex');
          return a.length === b.length && crypto.timingSafeEqual(a, b);
        });

        if (!matchedCode) {
          store.logEvent({
            action: 'owner.recovery.failed',
            actor: owner,
            target: owner.login,
            ip,
            userAgent,
            status: 'failed',
            details: { reason: 'invalid_or_used_recovery_code' }
          });
          return sendJson(res, 401, { error: 'Неверный или уже использованный резервный код восстановления.' });
        }

        clearRateLimit(rateKey);
        matchedCode.used = true;
        matchedCode.usedAt = Date.now();
        owner.passwordHash = hashPassword(newPassword);
        owner.login = newLogin;
        owner.blocked = false;
        owner.updatedAt = Date.now();
        owner.lastLoginAt = Date.now();
        store.saveUsers();

        // Terminate all old sessions of OWNER on recovery
        store.revokeUserSessions(owner.id);
        const { rawToken, session } = store.createSession(owner, { ip, userAgent });

        store.logEvent({
          action: 'owner.recovery.success',
          actor: owner,
          target: owner.login,
          ip,
          userAgent,
          details: { codeId: matchedCode.id, remainingCodes: owner.recoveryCodes.filter(c => !c.used).length }
        });

        return sendJson(
          res,
          200,
          {
            ok: true,
            user: sanitizeUser(owner),
            sessionId: session.id,
            csrfToken: session.csrfToken,
            remainingRecoveryCodes: owner.recoveryCodes.filter(c => !c.used).length
          },
          {
            'Set-Cookie': [
              serializeCookie(SESSION_COOKIE, rawToken, { httpOnly: true, sameSite: 'Strict', maxAge: SESSION_TTL_MS / 1000 }),
              serializeCookie(CSRF_COOKIE, session.csrfToken, { httpOnly: false, sameSite: 'Strict', maxAge: SESSION_TTL_MS / 1000 })
            ]
          }
        );
      }

      // 6. Public read endpoints for BAUER operator workspace + authenticated write endpoints
      const appData = store.getAppData();

      if (pathname === '/api/objection-assignments') {
        if (!auth) return sendJson(res, 401, { error: 'Войдите в аккаунт.' });
        if (!['OWNER', 'ADMIN', 'HEAD', 'TRAINER'].includes(auth.user.role) || !hasPermission(auth.user, 'layouts.manage')) {
          return sendJson(res, 403, { error: 'Недостаточно прав для настройки скриптов.' });
        }
        if (!['GET', 'POST'].includes(method)) return sendJson(res, 405, { error: 'Метод не поддерживается.' });
        const body = method === 'POST' ? await readBody(req) : null;
        objectionBank ??= embeddedJson(fs.readFileSync(htmlPath, 'utf8'), 'objection-data') || [];
        const model = createObjectionAssignments(objectionBank, appData.layouts || [], appData.content?.data, auth.user);
        if (method === 'GET') return sendJson(res, 200, model.catalog);
        const result = model.assign(body);
        if (result.added) {
          await store.saveAssignedLayouts(result.layouts);
          store.logEvent({ action: 'objections.assign', actor: auth.user, ip, userAgent, target: body.title,
            details: { added: result.added, targets: body.targets.map(t => ({ layoutId: t.layoutId, stage: t.title })) } });
        }
        return sendJson(res, 200, { added: result.added });
      }

      if (pathname === '/api/content') {
        if (method === 'GET') {
          return sendJson(res, 200, appData.content || { data: null, updatedAt: 0 });
        }
        if (method === 'PUT') {
          if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
          const hasContentEdit = hasPermission(auth.user, 'content.edit');
          const hasSettingsManage = hasPermission(auth.user, 'settings.manage');
          if (!hasContentEdit && !hasSettingsManage) {
            store.logEvent({ action: 'content.update.denied', actor: auth.user, ip, userAgent, status: 'denied' });
            return sendJson(res, 403, { error: 'Недостаточно прав для публикации изменений скрипта.' });
          }
          const body = await readBody(req);
          if (!body.data || typeof body.data !== 'object') {
            return sendJson(res, 400, { error: 'Некорректные данные скрипта.' });
          }
          // Strict text immutability check for operators (users without content.edit)
          if (!hasContentEdit) {
            if (!isScriptTextUnchanged(appData.content?.data, body.data)) {
              store.logEvent({ action: 'content.text_change_blocked', actor: auth.user, ip, userAgent, status: 'denied' });
              return sendJson(res, 403, { error: 'Менеджер обзвона не имеет права менять текст скрипта. Доступно только изменение оформления, цветов и шрифтов.' });
            }
          }
          const currentSettings = appData.content?.data?.settings;
          if (
            currentSettings &&
            body.data.settings &&
            JSON.stringify(body.data.settings) !== JSON.stringify(currentSettings) &&
            !hasSettingsManage
          ) {
            store.logEvent({ action: 'settings.update.denied', actor: auth.user, ip, userAgent, status: 'denied' });
            return sendJson(res, 403, { error: 'Недостаточно прав для изменения настроек оформления (settings.manage).' });
          }
          const updatedAt = Date.now();
          const cleanedData = stripTrainerArtifactsFromData(body.data);
          appData.content = { data: { ...cleanedData, gifts: [] }, updatedAt };
          store.saveAppData();
          store.logEvent({
            action: 'content.publish',
            actor: auth.user,
            ip,
            userAgent,
            details: { stagesCount: Array.isArray(body.data.stages) ? body.data.stages.length : 0, stylingOnly: !hasContentEdit }
          });
          return sendJson(res, 200, { updatedAt });
        }
      }

      if (pathname === '/api/scripts' && method === 'GET') {
        const allLayouts = (appData.layouts || []).filter(l => l && l.name && !isHiddenLayoutVersion(l));
        let resultLayouts = allLayouts;
        let deptScripts = [];
        let scriptAccess = null;
        if (auth && auth.user) {
          let mgr = null;
          const allUsers = store.getUsers();
          if (auth.user.role === 'OPERATOR') {
            if (auth.user.managerId) {
              mgr = allUsers.find(u => u.id === auth.user.managerId);
            }
          } else if (auth.user.role === 'HEAD' || auth.user.role === 'OWNER') {
            mgr = auth.user;
          }
          if (mgr && Array.isArray(mgr.departmentScripts) && mgr.departmentScripts.length > 0) {
            deptScripts = mgr.departmentScripts.map(String);
          }
          if (auth.user.role === 'OPERATOR') {
            scriptAccess = Array.isArray(auth.user.scriptAccess) ? auth.user.scriptAccess.map(String) : null;
            const effectiveIds = new Set(getEffectiveScriptIdsForOperator(auth.user, allUsers, allLayouts));
            const filtered = allLayouts.filter(l => effectiveIds.has(String(l.id)));
            const userBlocks = (appData.trainerBlocks || []).filter(b => b && b.userId === auth.user.id);
            resultLayouts = filtered.map(l => applyTrainerBlocksToLayout(l, userBlocks));
          }
        }
        return sendJson(res, 200, {
          layouts: resultLayouts,
          ...(url.searchParams.get('compact') === '1' ? {} : { allLayouts: resultLayouts }),
          departmentScripts: deptScripts,
          scriptAccess
        });
      }


      // Shared Themes: GET /api/themes/shared, POST /api/themes/shared, DELETE /api/themes/shared
      if (pathname === '/api/themes/shared') {
        if (!auth && method !== 'GET') return sendJson(res, 401, { error: 'Требуется авторизация.' });
        if (!auth && method === 'GET') return sendJson(res, 200, { ok: true, sharedThemes: [] });
        const allUsers = store.getUsers();
        const user = auth.user;
        const isOwner = user.role === 'OWNER';
        const isAdmin = user.role === 'ADMIN';
        const isHead = user.role === 'HEAD';

        if (method === 'GET') {
          const list = store.getSharedThemes();
          const visible = list.filter(t => {
            if (t.senderId === user.id) return true;
            if (t.targetUserId === user.id) return true;
            if (t.shareAll) {
              if (isOwner || isAdmin) return true;
              const sender = allUsers.find(u => u.id === t.senderId);
              if (!sender) return true;
              if (sender.role === 'OWNER' || sender.role === 'ADMIN' || sender.role === 'EDITOR') return true;
              if (sender.role === 'HEAD' && user.managerId === sender.id) return true;
              if (user.managerId && sender.managerId === user.managerId) return true;
              if (!user.managerId && !sender.managerId) return true;
              if (isHead && sender.managerId === user.id) return true;
              return false;
            }
            return false;
          });
          return sendJson(res, 200, { sharedThemes: visible });
        }

        if (method === 'POST') {
          const body = await readBody(req);
          if (!body || !body.theme || !body.theme.name) {
            return sendJson(res, 400, { error: 'Необходимо передать данные темы и название.' });
          }
          const item = {
            id: 'sh_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
            name: String(body.theme.name).trim().slice(0, 60),
            desc: String(body.theme.desc || '').slice(0, 120),
            themeData: body.theme,
            senderId: user.id,
            senderLogin: user.login,
            senderName: user.displayName || user.login,
            targetUserId: body.shareAll ? null : (body.targetUserId || null),
            targetUserName: body.targetUserName || null,
            shareAll: !!body.shareAll,
            createdAt: Date.now()
          };
          store.addSharedTheme(item);
          return sendJson(res, 201, { ok: true, theme: item });
        }

        if (method === 'DELETE') {
          const id = url.searchParams.get('id');
          if (!id) return sendJson(res, 400, { error: 'Не указан идентификатор темы.' });
          const list = store.getSharedThemes();
          const item = list.find(x => x.id === id);
          if (!item) return sendJson(res, 404, { error: 'Тема не найдена.' });
          if (item.senderId !== user.id && !isOwner && !isAdmin && item.targetUserId !== user.id) {
            return sendJson(res, 403, { error: 'Нет прав на удаление этой темы.' });
          }
          store.removeSharedTheme(id);
          return sendJson(res, 200, { ok: true, deleted: id });
        }

        return sendJson(res, 405, { error: 'Метод не поддерживается.' });
      }

      // Department colleagues for theme sharing & collaboration: GET /api/department/colleagues
      if (pathname === '/api/department/colleagues' && method === 'GET') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        const user = auth.user;
        const allUsers = store.getUsers();
        let colleagues = [];
        if (user.role === 'OWNER' || user.role === 'ADMIN' || user.role === 'EDITOR') {
          colleagues = allUsers.filter(u => u.id !== user.id && !u.blocked);
        } else if (user.role === 'HEAD') {
          colleagues = allUsers.filter(u => u.id !== user.id && !u.blocked && (u.managerId === user.id || u.role === 'HEAD' || u.role === 'OWNER'));
        } else {
          // Operator: their manager and peer operators under the same manager
          const myManagerId = user.managerId || null;
          colleagues = allUsers.filter(u => {
            if (u.id === user.id || u.blocked) return false;
            if (myManagerId) {
              return u.id === myManagerId || u.managerId === myManagerId;
            }
            return u.role === 'HEAD' || u.role === 'OWNER' || !u.managerId;
          });
        }
        return sendJson(res, 200, {
          colleagues: colleagues.map(u => ({
            id: u.id,
            login: u.login,
            displayName: u.displayName || u.login,
            role: u.role
          }))
        });
      }

      // Department scripts: GET /api/department/scripts, PUT /api/department/scripts
      if (pathname === '/api/department/scripts') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        const allUsers = store.getUsers();
        const allLayouts = (appData.layouts || []).filter(l => l && l.name && !isHiddenLayoutVersion(l));
        const isOwner = auth.user.role === 'OWNER';
        const isHead = auth.user.role === 'HEAD';
        const isAdmin = auth.user.role === 'ADMIN';

        if (method === 'GET') {
          let targetHead = null;
          const requestedHeadId = url.searchParams.get('headId');
          if (requestedHeadId && (isOwner || isAdmin)) {
            targetHead = allUsers.find(u => u.id === requestedHeadId && (u.role === 'HEAD' || u.role === 'OWNER'));
          } else if (isHead || isOwner) {
            targetHead = auth.user;
          } else if (isAdmin) {
            targetHead = allUsers.find(u => u.role === 'OWNER') || allUsers.find(u => u.role === 'HEAD') || null;
          } else if (auth.user.role === 'OPERATOR' && auth.user.managerId) {
            targetHead = allUsers.find(u => u.id === auth.user.managerId && (u.role === 'HEAD' || u.role === 'OWNER'));
          }
          const scriptIds = Array.isArray(targetHead?.departmentScripts) ? [...new Set(targetHead.departmentScripts.map(String))] : [];
          const trainerBlocks = Array.isArray(appData.trainerBlocks) ? appData.trainerBlocks : [];
          const deptEmployees = targetHead
            ? allUsers
                .filter(u => u.role === 'OPERATOR' && u.managerId === targetHead.id)
                .map(u => {
                  const userBlocks = trainerBlocks.filter(b => b && b.userId === u.id);
                  const trainerBlockLayouts = [...new Set(userBlocks.map(b => String(b.layoutId)))];
                  return {
                    id: u.id,
                    login: u.login,
                    displayName: u.displayName || u.login,
                    blocked: Boolean(u.blocked),
                    scriptAccess: Array.isArray(u.scriptAccess) ? u.scriptAccess.map(String) : null,
                    trainerBlockLayouts,
                    trainerBlocksCount: userBlocks.length
                  };
                })
            : [];
          return sendJson(res, 200, {
            headId: targetHead?.id || null,
            headLogin: targetHead?.login || null,
            headDisplayName: targetHead?.displayName || targetHead?.login || null,
            scriptIds,
            employees: deptEmployees,
            layouts: allLayouts.map(l => ({ id: l.id, name: l.name, channel: l.channel || '', variant: l.variant || '', savedAt: l.savedAt, stagesCount: l.data?.stages?.length || 0 }))
          });
        }

        if (method === 'PUT') {
          if (!isOwner && !isHead && !isAdmin) {
            return sendJson(res, 403, { error: 'Настройка скриптов отдела доступна только руководителю отдела и руководству.' });
          }
          const body = await readBody(req);
          if (!Array.isArray(body.scriptIds)) {
            return sendJson(res, 400, { error: 'Параметр scriptIds должен быть массивом идентификаторов макетов.' });
          }
          let targetHead = null;
          if (body.headId && (isOwner || isAdmin)) {
            targetHead = allUsers.find(u => u.id === body.headId && (u.role === 'HEAD' || u.role === 'OWNER'));
            if (!targetHead) {
              return sendJson(res, 404, { error: 'Указанный руководитель отдела не найден.' });
            }
          } else if (isHead || isOwner) {
            targetHead = auth.user;
          } else if (isAdmin) {
            targetHead = allUsers.find(u => u.role === 'OWNER') || allUsers.find(u => u.role === 'HEAD') || null;
          }
          if (!targetHead) {
            return sendJson(res, 400, { error: 'Не указан руководитель отдела.' });
          }
          const cleanIds = [...new Set(body.scriptIds.map(String).filter(Boolean))];
          targetHead.departmentScripts = cleanIds;
          targetHead.updatedAt = Date.now();
          const allLayoutIdSet = new Set(allLayouts.map(l => String(l.id)));
          const poolSet = cleanIds.length > 0 ? new Set(cleanIds) : allLayoutIdSet;
          if (body.employeeAccess && typeof body.employeeAccess === 'object') {
            for (const [empId, accessVal] of Object.entries(body.employeeAccess)) {
              const emp = allUsers.find(u => u.id === empId && u.role === 'OPERATOR' && u.managerId === targetHead.id);
              if (!emp) continue;
              if (accessVal === null) {
                emp.scriptAccess = null;
              } else if (Array.isArray(accessVal)) {
                emp.scriptAccess = [...new Set(accessVal.map(String).filter(id => poolSet.has(id)))];
              }
              emp.updatedAt = Date.now();
            }
          }
          store.saveUsers();
          store.logEvent({
            action: 'department.scripts.update',
            actor: auth.user,
            target: targetHead.login,
            ip,
            userAgent,
            details: { headId: targetHead.id, scriptIds: cleanIds, count: cleanIds.length }
          });
          return sendJson(res, 200, { ok: true, headId: targetHead.id, scriptIds: cleanIds });
        }
      }

      if (pathname === '/api/giftbase') {
        if (method === 'GET') {
          return sendJson(res, 200, appData.giftbase || { gifts: [], deleted: [], updatedAt: 0 });
        }
        if (method === 'PUT') {
          if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
          if (!hasPermission(auth.user, 'gifts.manage')) {
            store.logEvent({ action: 'gifts.update.denied', actor: auth.user, ip, userAgent, status: 'denied' });
            return sendJson(res, 403, { error: 'Недостаточно прав для изменения базы подарков.' });
          }
          const body = await readBody(req);
          const gifts = Array.isArray(body.gifts) ? body.gifts : [];
          const deleted = Array.isArray(body.deleted) ? body.deleted : [];
          appData.giftbase = { gifts, deleted, updatedAt: Date.now() };
          store.saveAppData();
          store.logEvent({
            action: 'gifts.update',
            actor: auth.user,
            ip,
            userAgent,
            details: { giftsCount: gifts.length }
          });
          return sendJson(res, 200, appData.giftbase);
        }
      }

      if (pathname === '/api/directionbase') {
        if (method === 'GET') {
          return sendJson(res, 200, appData.directionbase || { directions: [], updatedAt: 0 });
        }
        if (method === 'PUT') {
          if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
          if (!hasPermission(auth.user, 'gifts.manage') && !hasPermission(auth.user, 'layouts.manage')) {
            store.logEvent({ action: 'directions.update.denied', actor: auth.user, ip, userAgent, status: 'denied' });
            return sendJson(res, 403, { error: 'Недостаточно прав для изменения базы направлений.' });
          }
          const body = await readBody(req);
          const directions = Array.isArray(body.directions) ? body.directions : [];
          appData.directionbase = { directions, updatedAt: Date.now() };
          store.saveAppData();
          store.logEvent({
            action: 'directions.update',
            actor: auth.user,
            ip,
            userAgent,
            details: { directionsCount: directions.length }
          });
          return sendJson(res, 200, appData.directionbase);
        }
      }

      if (pathname === '/api/backup' && method === 'GET') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        if (auth.user.role !== 'OWNER') {
          store.logEvent({ action: 'backup.export.denied', actor: auth.user, ip, userAgent, status: 'denied' });
          return sendJson(res, 403, { error: 'Резервное копирование доступно только Владельцу.' });
        }
        const payload = {
          backupVersion: 1,
          exportedAt: Date.now(),
          exportedBy: auth.user.login,
          stats: {
            layouts: Array.isArray(appData.layouts) ? appData.layouts.length : 0,
            gifts: Array.isArray(appData.giftbase?.gifts) ? appData.giftbase.gifts.length : 0,
            directions: Array.isArray(appData.directionbase?.directions) ? appData.directionbase.directions.length : 0,
            venues: Array.isArray(appData.addresses?.venues) ? appData.addresses.venues.length : 0,
            trainerBlocks: Array.isArray(appData.trainerBlocks) ? appData.trainerBlocks.length : 0
          },
          data: {
            content: appData.content || null,
            layouts: Array.isArray(appData.layouts) ? appData.layouts : [],
            giftbase: appData.giftbase || { gifts: [], deleted: [], updatedAt: 0 },
            directionbase: appData.directionbase || { directions: [], updatedAt: 0 },
            addresses: appData.addresses || { venues: [], revision: 0, updatedAt: 0 },
            presentationPlan: appData.presentationPlan || null,
            sharedThemes: Array.isArray(appData.sharedThemes) ? appData.sharedThemes : [],
            trainerBlocks: Array.isArray(appData.trainerBlocks) ? appData.trainerBlocks : []
          }
        };
        store.logEvent({ action: 'backup.export', actor: auth.user, ip, userAgent, details: payload.stats });
        return sendJson(res, 200, payload);
      }

      if (pathname === '/api/backup/restore' && method === 'POST') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        if (auth.user.role !== 'OWNER') {
          store.logEvent({ action: 'backup.restore.denied', actor: auth.user, ip, userAgent, status: 'denied' });
          return sendJson(res, 403, { error: 'Восстановление из резервной копии доступно только Владельцу.' });
        }
        const body = await readBody(req);
        if (!body || body.backupVersion !== 1 || !body.data || typeof body.data !== 'object') {
          return sendJson(res, 400, { error: 'Неверный формат файла резервной копии.' });
        }
        const d = body.data;
        const restored = {};
        if (d.content && typeof d.content === 'object') {
          appData.content = d.content;
          restored.content = true;
        }
        if (Array.isArray(d.layouts)) {
          appData.layouts = d.layouts.filter(l => l && l.id && l.name);
          restored.layouts = appData.layouts.length;
        }
        if (d.giftbase && Array.isArray(d.giftbase.gifts)) {
          appData.giftbase = {
            gifts: d.giftbase.gifts,
            deleted: Array.isArray(d.giftbase.deleted) ? d.giftbase.deleted : [],
            updatedAt: Date.now()
          };
          restored.gifts = appData.giftbase.gifts.length;
        }
        if (d.directionbase && Array.isArray(d.directionbase.directions)) {
          appData.directionbase = {
            directions: d.directionbase.directions,
            updatedAt: Date.now()
          };
          restored.directions = appData.directionbase.directions.length;
        }
        if (d.addresses && Array.isArray(d.addresses.venues)) {
          appData.addresses = {
            venues: d.addresses.venues,
            revision: Number(d.addresses.revision || 0) + 1,
            updatedAt: Date.now()
          };
          restored.venues = appData.addresses.venues.length;
        }
        if (d.presentationPlan && typeof d.presentationPlan === 'object') {
          appData.presentationPlan = d.presentationPlan;
          restored.presentationPlan = true;
        }
        if (Array.isArray(d.sharedThemes)) {
          appData.sharedThemes = d.sharedThemes;
          restored.sharedThemes = appData.sharedThemes.length;
        }
        if (Array.isArray(d.trainerBlocks)) {
          appData.trainerBlocks = d.trainerBlocks;
          restored.trainerBlocks = appData.trainerBlocks.length;
        }
        store.saveAppData();
        store.logEvent({ action: 'backup.restore', actor: auth.user, ip, userAgent, details: restored });
        return sendJson(res, 200, { ok: true, restored });
      }

      if (pathname === '/api/addresses') {
        if (method === 'GET') {
          return sendJson(res, 200, appData.addresses || { revision: 0, venues: [] });
        }
        if (method === 'PUT') {
          if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
          if (!hasPermission(auth.user, 'addresses.manage')) {
            store.logEvent({ action: 'addresses.update.denied', actor: auth.user, ip, userAgent, status: 'denied' });
            return sendJson(res, 403, { error: 'Недостаточно прав для редактирования адресов площадок.' });
          }
          const body = await readBody(req);
          if (!Array.isArray(body.venues)) {
            return sendJson(res, 400, { error: 'Некорректный список площадок.' });
          }
          const rev = ((appData.addresses && appData.addresses.revision) || 0) + 1;
          appData.addresses = { revision: rev, venues: body.venues };
          store.saveAppData();
          store.logEvent({
            action: 'addresses.update',
            actor: auth.user,
            ip,
            userAgent,
            details: { venuesCount: body.venues.length, revision: rev }
          });
          return sendJson(res, 200, appData.addresses);
        }
      }

      if (pathname === '/api/presentation-plan') {
        const computeCurrentBauerWeek = () => {
          const now = new Date();
          const refTue = new Date(2026, 0, 6);
          const curIn2026 = new Date(2026, now.getMonth(), now.getDate());
          const diffDays = Math.floor((curIn2026.getTime() - refTue.getTime()) / 86400000);
          return diffDays < 0 ? 1 : Math.max(1, Math.min(52, Math.floor(diffDays / 7) + 1));
        };
        const computeWeekStartTuesday = (weekNum = 44, year = 2026) => {
          const wn = Math.max(1, Math.min(53, Number(weekNum) || 44));
          const d = new Date(year, 0, 6 + (wn - 1) * 7);
          const y = d.getFullYear();
          const m = String(d.getMonth() + 1).padStart(2, '0');
          const dt = String(d.getDate()).padStart(2, '0');
          return `${y}-${m}-${dt}`;
        };

        if (method === 'GET') {
          let plan = appData.presentationPlan || null;
          if (plan && Array.isArray(plan.cities) && plan.cities.length && plan.autoDuplicateNextWeek !== false) {
            const curWeek = computeCurrentBauerWeek();
            if (plan.weekNumber && plan.weekNumber < curWeek) {
              if (!plan.weeklyPlans || typeof plan.weeklyPlans !== 'object') {
                plan.weeklyPlans = {};
              }
              if (!plan.weeklyPlans[String(curWeek)]) {
                plan.weeklyPlans[String(curWeek)] = {
                  weekNumber: curWeek,
                  weekStart: computeWeekStartTuesday(curWeek, plan.calendarYear || 2026),
                  cities: JSON.parse(JSON.stringify(plan.cities)),
                  autoDuplicatedFromWeek: plan.weekNumber,
                  updatedAt: Date.now()
                };
              }
              plan.weekNumber = curWeek;
              plan.weekStart = computeWeekStartTuesday(curWeek, plan.calendarYear || 2026);
              plan.cities = JSON.parse(JSON.stringify(plan.weeklyPlans[String(curWeek)].cities));
              appData.presentationPlan = plan;
              store.saveAppData();
            }
          }
          return sendJson(res, 200, plan);
        }
        if (method === 'PUT' || method === 'POST') {
          if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
          if (!['OWNER', 'ADMIN', 'HEAD'].includes(auth.user.role) && !hasPermission(auth.user, 'addresses.manage')) {
            store.logEvent({ action: 'presentation_plan.update.denied', actor: auth.user, ip, userAgent, status: 'denied' });
            return sendJson(res, 403, { error: 'Недостаточно прав для редактирования плана презентаций.' });
          }
          const body = await readBody(req);
          if (!body || typeof body !== 'object') {
            return sendJson(res, 400, { error: 'Некорректные данные плана презентаций.' });
          }
          const wn = Number(body.weekNumber) || computeCurrentBauerWeek();
          const weekStart = body.weekStart || computeWeekStartTuesday(wn, body.calendarYear || 2026);
          const weeklyPlans = (body.weeklyPlans && typeof body.weeklyPlans === 'object') ? { ...body.weeklyPlans } : {};
          if (Array.isArray(body.cities)) {
            weeklyPlans[String(wn)] = {
              weekNumber: wn,
              weekStart,
              cities: body.cities,
              updatedAt: Date.now()
            };
            if (body.autoDuplicateNextWeek !== false && wn < 53) {
              for (let w = wn + 1; w <= 53; w++) {
                const existingW = weeklyPlans[String(w)];
                if (existingW && Array.isArray(existingW.cities) && existingW.cities.length && !existingW.autoDuplicatedFromWeek) {
                  break;
                }
                weeklyPlans[String(w)] = {
                  weekNumber: w,
                  weekStart: computeWeekStartTuesday(w, body.calendarYear || 2026),
                  cities: JSON.parse(JSON.stringify(body.cities)),
                  autoDuplicatedFromWeek: wn,
                  updatedAt: Date.now()
                };
              }
            }
          }
          const plan = {
            ...body,
            calendarYear: body.calendarYear || 2026,
            weekNumber: wn,
            weekStart,
            weeklyPlans,
            updatedAt: Date.now(),
            updatedBy: auth.user.displayName || auth.user.login || auth.user.name || auth.user.username,
            updatedByRole: auth.user.role
          };
          appData.presentationPlan = plan;
          store.saveAppData();
          store.logEvent({
            action: 'presentation_plan.update',
            actor: auth.user,
            ip,
            userAgent,
            details: {
              weekNumber: plan.weekNumber,
              weekStart: plan.weekStart,
              citiesCount: Array.isArray(plan.cities) ? plan.cities.length : 0
            }
          });
          return sendJson(res, 200, appData.presentationPlan);
        }
      }

      if (pathname === '/api/layouts-order' && method === 'PUT') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        if (!hasPermission(auth.user, 'layouts.manage')) {
          store.logEvent({ action: 'layouts.reorder.denied', actor: auth.user, ip, userAgent, status: 'denied' });
          return sendJson(res, 403, { error: 'Недостаточно прав для управления макетами.' });
        }
        const body = await readBody(req);
        const ids = Array.isArray(body.ids) ? body.ids : [];
        const all = appData.layouts || [];
        const byId = new Map(all.map(l => [l.id, l]));
        const head = ids.map(i => byId.get(i)).filter(Boolean);
        const rest = all.filter(l => !ids.includes(l.id));
        appData.layouts = [...head, ...rest];
        store.saveAppData();
        store.logEvent({
          action: 'layouts.reorder',
          actor: auth.user,
          ip,
          userAgent,
          details: { count: ids.length }
        });
        return sendJson(res, 200, { ok: true });
      }

      if (pathname === '/api/layouts/import-docx' && method === 'POST') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        if (!hasPermission(auth.user, 'layouts.manage')) {
          store.logEvent({ action: 'layouts.import_docx.denied', actor: auth.user, ip, userAgent, status: 'denied' });
          return sendJson(res, 403, { error: 'Недостаточно прав для импорта макетов.' });
        }
        const file = await readRawBody(req);
        if (file.length < 4 || file.subarray(0, 2).toString('ascii') !== 'PK') {
          return sendJson(res, 400, { error: 'Нужен файл Word в формате .docx.' });
        }
        let converted;
        try {
          converted = await mammoth.convertToHtml({ buffer: file }, { styleMap: ["p[style-name='Title'] => p.doc-title:fresh"] });
        } catch {
          return sendJson(res, 400, { error: 'Не удалось прочитать этот Word-файл. Загрузите документ в формате .docx.' });
        }
        const imported = wordHtmlToLayout(converted.value);
        const stages = imported.stages;
        const source = appData.content?.data || (appData.layouts || [])[0]?.data || {};
        const importedData = structuredClone(source);
        importedData.stages = stages;
        importedData.objections = imported.objections;
        importedData.gifts = [];
        importedData.schemaVersion = importedData.schemaVersion || 4;
        importedData.updatedAt = Date.now();
        let suppliedName = String(req.headers['x-layout-name'] || '');
        try { suppliedName = decodeURIComponent(suppliedName); } catch { suppliedName = ''; }
        suppliedName = suppliedName.replace(/\.[^.]+$/, '').trim();
        const layout = {
          id: 'l' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
          name: (suppliedName || stages[0].title || 'Импорт из Word').slice(0, 120),
          channel: '',
          variant: '',
          data: importedData,
          savedAt: Date.now()
        };
        const giftbase = appData.giftbase || { gifts: [], deleted: [], updatedAt: 0 };
        const existingGifts = Array.isArray(giftbase.gifts) ? giftbase.gifts : [];
        if (existingGifts.length + imported.gifts.length > 60) {
          return sendJson(res, 400, { error: `В базе подарков недостаточно места: сейчас ${existingGifts.length} из 60, импорт добавит ещё ${imported.gifts.length}.` });
        }
        giftbase.gifts = [...existingGifts, ...imported.gifts];
        giftbase.updatedAt = Date.now();
        appData.giftbase = giftbase;
        appData.layouts = [layout, ...(appData.layouts || [])].slice(0, 50);
        store.saveAppData();
        store.logEvent({
          action: 'layouts.import_docx',
          actor: auth.user,
          target: layout.name,
          ip,
          userAgent,
          details: { layoutId: layout.id, stages: stages.length, gifts: imported.gifts.length, objections: imported.objections.length, fileBytes: file.length }
        });
        return sendJson(res, 200, { layout, imported: { stages: stages.length, gifts: imported.gifts.length, objections: imported.objections.length } });
      }

      const docxExportMatch = pathname.match(/^\/api\/layouts\/([^/]+)\/export-docx$/);
      if (docxExportMatch && method === 'GET') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        if (!hasPermission(auth.user, 'layouts.manage')) {
          store.logEvent({ action: 'layouts.export_docx.denied', actor: auth.user, ip, userAgent, status: 'denied' });
          return sendJson(res, 403, { error: 'Недостаточно прав для выгрузки макетов.' });
        }
        const layout = (appData.layouts || []).find(item => item.id === docxExportMatch[1]);
        if (!layout) return sendJson(res, 404, { error: 'Макет не найден.' });
        const documentBuffer = await layoutToDocxBuffer(layout, appData.giftbase?.gifts || []);
        const downloadName = encodeURIComponent(`${String(layout.name || 'Макет').replace(/[\\/:*?"<>|]+/g, ' ').trim() || 'Макет'}.docx`);
        store.logEvent({ action: 'layouts.export_docx', actor: auth.user, target: layout.name, ip, userAgent, details: { layoutId: layout.id } });
        res.writeHead(200, {
          'Content-Type': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          'Content-Disposition': `attachment; filename*=UTF-8''${downloadName}`,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'SAMEORIGIN'
        });
        return res.end(documentBuffer);
      }

      if (pathname === '/api/layouts' || pathname.startsWith('/api/layouts/')) {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        const id = pathname.split('/')[3] || null;
        if (method === 'GET') {
          if (!hasPermission(auth.user, 'content.edit') && !hasPermission(auth.user, 'layouts.manage')) {
            return sendJson(res, 403, { error: 'Недостаточно прав для просмотра редактора макетов.' });
          }
          // Автосохранения нужны редактору для восстановления, но они не
          // выдаются через /api/scripts и потому не видны операторам как скрипты.
          const layouts = (appData.layouts || []).filter(l => l && l.name && !isLegacySnapshotLayout(l));
          return sendJson(res, 200, { layouts });
        }
        if (!hasPermission(auth.user, 'layouts.manage')) {
          store.logEvent({ action: 'layouts.modify.denied', actor: auth.user, ip, userAgent, status: 'denied' });
          return sendJson(res, 403, { error: 'Недостаточно прав для сохранения или удаления макетов.' });
        }
        if (pathname === '/api/layouts/autosave' && method === 'POST') {
          const body = await readBody(req);
          const sourceId = String(body?.sourceLayoutId || '');
          const source = (appData.layouts || []).find(item => item.id === sourceId && !isHiddenLayoutVersion(item));
          if (!source) return sendJson(res, 404, { error: 'Исходный макет для автосохранения не найден.' });
          const cleanedLayoutData = stripTrainerArtifactsFromData(body?.data || {});
          const savedAt = Date.now();
          const autosave = {
            id: 'a' + savedAt.toString(36) + crypto.randomBytes(3).toString('hex'),
            name: `Автосохранение · ${source.name}`.slice(0, 120),
            channel: source.channel || '',
            variant: source.variant || '',
            autoSaveOf: source.id,
            autoSaveReason: String(body?.reason || 'переход').slice(0, 40),
            data: { ...(cleanedLayoutData || {}), gifts: [] },
            savedAt
          };
          const previousForSource = (appData.layouts || [])
            .filter(item => isAutosaveLayout(item) && item.autoSaveOf === source.id)
            .sort((a, b) => Number(b.savedAt || 0) - Number(a.savedAt || 0));
          // Храним до восьми последних версий на каждый макет.
          const removeIds = new Set(previousForSource.slice(7).map(item => item.id));
          appData.layouts = [autosave, ...(appData.layouts || []).filter(item => !removeIds.has(item.id))];
          store.saveAppData();
          store.logEvent({
            action: 'layouts.autosave',
            actor: auth.user,
            target: source.name,
            ip,
            userAgent,
            details: { layoutId: source.id, autosaveId: autosave.id, reason: autosave.autoSaveReason }
          });
          return sendJson(res, 200, { layout: autosave });
        }
        if (method === 'DELETE') {
          if (!hasPermission(auth.user, 'layouts.delete')) {
            store.logEvent({ action: 'layouts.delete.denied', actor: auth.user, target: id, ip, userAgent, status: 'denied' });
            return sendJson(res, 403, { error: 'У вашей роли нет прав на удаление макетов.' });
          }
          const targetLayout = (appData.layouts || []).find(l => l.id === id);
          appData.layouts = (appData.layouts || []).filter(l => l.id !== id);
          store.saveAppData();
          store.logEvent({
            action: 'layouts.delete',
            actor: auth.user,
            target: targetLayout?.name || id,
            ip,
            userAgent,
            details: { layoutId: id }
          });
          return sendJson(res, 200, { ok: true });
        }
        if (method === 'PATCH' && pathname.endsWith('/meta')) {
          const metaId = pathname.split('/')[3] || null;
          const target = (appData.layouts || []).find(l => l.id === metaId);
          if (!target) return sendJson(res, 404, { error: 'Макет не найден.' });
          const body = await readBody(req);
          if (body.channel !== undefined) target.channel = String(body.channel || '').trim().slice(0, 60);
          if (body.variant !== undefined) target.variant = String(body.variant || '').trim().slice(0, 60);
          if (body.name !== undefined && String(body.name || '').trim()) {
            target.name = String(body.name).trim().slice(0, 120);
          }
          store.saveAppData();
          store.logEvent({
            action: 'layouts.meta.update',
            actor: auth.user,
            target: target.name,
            ip,
            userAgent,
            details: { layoutId: target.id, channel: target.channel || '', variant: target.variant || '' }
          });
          return sendJson(res, 200, { layout: target });
        }
        if (method === 'POST' || method === 'PUT') {
          const body = await readBody(req);
          const cleanedLayoutData = stripTrainerArtifactsFromData(body.data || {});
          const existing = id ? (appData.layouts || []).find(l => l.id === id) : null;
          const layout = {
            id: id || ('l' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex')),
            name: String(body.name || 'Без названия').slice(0, 120),
            channel: body.channel !== undefined ? String(body.channel || '').trim().slice(0, 60) : (existing?.channel || ''),
            variant: body.variant !== undefined ? String(body.variant || '').trim().slice(0, 60) : (existing?.variant || ''),
            data: { ...(cleanedLayoutData || {}), gifts: [] },
            savedAt: Date.now()
          };
          let list = appData.layouts || [];
          if (list.some(l => l.id === layout.id)) {
            list = list.map(l => (l.id === layout.id ? layout : l));
          } else {
            list = [layout, ...list];
          }
          appData.layouts = list;
          store.saveAppData();
          store.logEvent({
            action: method === 'POST' ? 'layouts.create' : 'layouts.update',
            actor: auth.user,
            target: layout.name,
            ip,
            userAgent,
            details: { layoutId: layout.id }
          });
          return sendJson(res, 200, { layout });
        }
      }

      // =====================================================================
      // OWNER & USER MANAGEMENT ENDPOINTS (Strict Server-Side Authorization)
      // =====================================================================

      // Self profile & password update for any authenticated user
      if (pathname === '/api/me/password' && method === 'POST') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        const body = await readBody(req);
        if (!verifyPassword(body.currentPassword, auth.user.passwordHash)) {
          store.logEvent({ action: 'user.password.failed', actor: auth.user, ip, userAgent, status: 'failed' });
          return sendJson(res, 401, { error: 'Текущий пароль введён неверно.' });
        }
        if (!validatePassword(body.newPassword)) {
          return sendJson(res, 400, { error: 'Новый пароль должен содержать от 4 до 128 символов.' });
        }
        auth.user.passwordHash = hashPassword(body.newPassword);
        auth.user.updatedAt = Date.now();
        store.saveUsers();
        store.revokeUserSessions(auth.user.id, auth.session.id);
        store.logEvent({
          action: 'user.password.changed',
          actor: auth.user,
          target: auth.user.login,
          ip,
          userAgent
        });
        return sendJson(res, 200, { ok: true });
      }

      // Regenerate OWNER recovery codes (OWNER only, requires current password)
      if (pathname === '/api/owner/recovery-codes' && method === 'POST') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        if (auth.user.role !== 'OWNER') {
          store.logEvent({ action: 'owner.recovery_codes.denied', actor: auth.user, ip, userAgent, status: 'denied' });
          return sendJson(res, 403, { error: 'Доступно только владельцу системы (OWNER).' });
        }
        const body = await readBody(req);
        if (!verifyPassword(body.password, auth.user.passwordHash)) {
          store.logEvent({ action: 'owner.recovery_codes.failed', actor: auth.user, ip, userAgent, status: 'failed' });
          return sendJson(res, 401, { error: 'Неверный пароль OWNER.' });
        }
        const rawCodes = generateRecoveryCodes(6);
        const recoverySalt = crypto.randomBytes(16).toString('hex');
        auth.user.recoverySalt = recoverySalt;
        auth.user.recoveryCodes = rawCodes.map((code, idx) => ({
          id: idx + 1,
          hash: hashRecoveryCode(code, recoverySalt),
          used: false,
          usedAt: null
        }));
        auth.user.updatedAt = Date.now();
        store.saveUsers();
        store.logEvent({
          action: 'owner.recovery_codes.regenerated',
          actor: auth.user,
          target: auth.user.login,
          ip,
          userAgent
        });
        return sendJson(res, 200, { ok: true, recoveryCodes: rawCodes });
      }

      // Update OWNER profile (login / displayName) - OWNER only
      if (pathname === '/api/owner/profile' && method === 'PATCH') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        if (auth.user.role !== 'OWNER') {
          return sendJson(res, 403, { error: 'Доступно только владельцу системы (OWNER).' });
        }
        const body = await readBody(req);
        if (body.login !== undefined) {
          const newLogin = validateLogin(body.login);
          if (!newLogin) {
            return sendJson(res, 400, { error: 'Логин должен содержать от 2 до 64 символов (русские/латинские буквы, цифры, пробел, . _ -).' });
          }
          const existing = store.findUserByLogin(newLogin);
          if (existing && existing.id !== auth.user.id) {
            return sendJson(res, 400, { error: 'Этот логин уже занят другим пользователем.' });
          }
          auth.user.login = newLogin;
        }
        if (body.displayName !== undefined) {
          auth.user.displayName = String(body.displayName || '').trim().slice(0, 100) || auth.user.login;
        }
        auth.user.updatedAt = Date.now();
        store.saveUsers();
        store.logEvent({
          action: 'owner.profile.updated',
          actor: auth.user,
          target: auth.user.login,
          ip,
          userAgent
        });
        return sendJson(res, 200, { ok: true, user: sanitizeUser(auth.user) });
      }

      // User personal preferences (Theme & Custom themes synced per user account across devices)
      if (pathname === '/api/user/preferences' && method === 'GET') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        return sendJson(res, 200, {
          ok: true,
          theme: auth.user.theme || null,
          customThemes: Array.isArray(auth.user.customThemes) ? auth.user.customThemes : [],
          customColors: Array.isArray(auth.user.customColors) ? auth.user.customColors.filter(color => /^#[0-9a-fA-F]{6}$/.test(String(color))).slice(0, 8) : []
        });
      }

      if (pathname === '/api/user/preferences' && method === 'POST') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        const body = await readBody(req);
        if (body.theme !== undefined && typeof body.theme === 'object') {
          auth.user.theme = body.theme;
        }
        if (Array.isArray(body.customThemes)) {
          auth.user.customThemes = body.customThemes.slice(0, 50);
        }
        if (Array.isArray(body.customColors)) {
          auth.user.customColors = [...new Set(body.customColors.map(color => String(color).toLowerCase()).filter(color => /^#[0-9a-f]{6}$/.test(color)))].slice(0, 8);
        }
        auth.user.updatedAt = Date.now();
        store.saveUsers();
        return sendJson(res, 200, {
          ok: true,
          theme: auth.user.theme || null,
          customThemes: Array.isArray(auth.user.customThemes) ? auth.user.customThemes : [],
          customColors: Array.isArray(auth.user.customColors) ? auth.user.customColors.filter(color => /^#[0-9a-fA-F]{6}$/.test(String(color))).slice(0, 8) : []
        });
      }

      // Users management: GET /api/users, POST /api/users, PATCH /api/users/:id, DELETE /api/users/:id, PUT /api/users/:id/script-access
      if (pathname === '/api/users' || pathname.startsWith('/api/users/')) {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        const parts = pathname.split('/');
        const targetId = parts[3] || null;
        const subAction = parts[4] || null;
        const isOwner = auth.user.role === 'OWNER';
        const isHead = auth.user.role === 'HEAD';
        const isTrainer = auth.user.role === 'TRAINER';
        const canManageAllUsers = isOwner || (!isHead && !isTrainer && hasPermission(auth.user, 'users.manage'));
        const canManageOwnTeam = isHead;

        // Per-employee script access checkboxes: PUT /api/users/:id/script-access
        if (method === 'PUT' && targetId && subAction === 'script-access') {
          if (!canManageAllUsers && !isHead) {
            store.logEvent({
              action: 'users.script_access.denied',
              actor: auth.user,
              target: targetId,
              ip,
              userAgent,
              status: 'denied'
            });
            return sendJson(res, 403, { error: 'Настройка доступных скриптов сотрудника разрешена только Руководителю отдела и Владельцу/Администратору.' });
          }
          const targetUser = store.findUserById(targetId);
          if (!targetUser) {
            return sendJson(res, 404, { error: 'Сотрудник не найден.' });
          }
          if (targetUser.role !== 'OPERATOR') {
            return sendJson(res, 400, { error: 'Индивидуальный доступ к скриптам настраивается только для Менеджеров обзвона (OPERATOR).' });
          }
          if (isHead && targetUser.managerId !== auth.user.id) {
            return sendJson(res, 403, { error: 'Руководитель отдела может настраивать доступ к скриптам только для сотрудников своего отдела.' });
          }
          const body = await readBody(req);
          if (body.scriptAccess !== null && !Array.isArray(body.scriptAccess)) {
            return sendJson(res, 400, { error: 'Поле scriptAccess должно быть массивом ID скриптов или null (все скрипты отдела).' });
          }
          const allUsers = store.getUsers();
          const allLayouts = (appData.layouts || []).filter(l => l && l.name && !isHiddenLayoutVersion(l));
          const allLayoutIds = allLayouts.map(l => String(l.id));
          let deptPool = allLayoutIds;
          if (targetUser.managerId) {
            const mgr = allUsers.find(u => u.id === targetUser.managerId);
            if (mgr && Array.isArray(mgr.departmentScripts) && mgr.departmentScripts.length > 0) {
              const mgrSet = new Set(mgr.departmentScripts.map(String));
              const filtered = allLayoutIds.filter(id => mgrSet.has(id));
              if (filtered.length > 0) deptPool = filtered;
            }
          }
          const poolSet = new Set(deptPool);
          if (body.scriptAccess === null) {
            targetUser.scriptAccess = null;
          } else {
            targetUser.scriptAccess = [...new Set(body.scriptAccess.map(String).filter(id => poolSet.has(id)))];
          }
          targetUser.updatedAt = Date.now();
          store.saveUsers();
          const effectiveScriptIds = getEffectiveScriptIdsForOperator(targetUser, allUsers, allLayouts);
          store.logEvent({
            action: 'users.script_access.update',
            actor: auth.user,
            target: targetUser.login,
            ip,
            userAgent,
            details: {
              userId: targetUser.id,
              scriptAccess: targetUser.scriptAccess,
              effectiveCount: effectiveScriptIds.length
            }
          });
          return sendJson(res, 200, {
            ok: true,
            user: sanitizeUser(targetUser),
            effectiveScriptIds
          });
        }

        // List users: OWNER, HEAD, TRAINER, or user with users.view / users.manage permission
        if (method === 'GET' && !targetId) {
          if (!isOwner && !isHead && !isTrainer && !hasPermission(auth.user, 'users.view') && !hasPermission(auth.user, 'users.manage')) {
            return sendJson(res, 403, { error: 'Доступ к списку пользователей разрешён только Владельцу, Администраторам, Бизнес-тренеру и Руководителям отдела.' });
          }
          const activeSessions = store.getSessions();
          const allUsers = store.getUsers();
          const headIds = new Set(allUsers.filter(u => u.role === 'HEAD' || u.role === 'OWNER').map(u => u.id));
          let visibleUsers = allUsers;
          if (isHead) {
            visibleUsers = allUsers.filter(u => u.id === auth.user.id || (u.role === 'OPERATOR' && u.managerId === auth.user.id));
          } else if (isTrainer && !canManageAllUsers) {
            visibleUsers = allUsers.filter(u =>
              u.id === auth.user.id ||
              u.role === 'HEAD' ||
              u.role === 'OWNER' ||
              (u.role === 'OPERATOR' && u.managerId && headIds.has(u.managerId))
            );
          }
          const list = visibleUsers.map(u => ({
            ...sanitizeUser(u),
            activeSessionsCount: activeSessions.filter(s => s.userId === u.id).length
          }));
          const heads = allUsers
            .filter(u => u.role === 'HEAD' || u.role === 'OWNER')
            .map(u => ({
              id: u.id,
              login: u.login,
              displayName: u.displayName || u.login,
              role: u.role,
              isOwner: u.role === 'OWNER',
              departmentScripts: Array.isArray(u.departmentScripts) ? u.departmentScripts : [],
              departmentScriptsCount: Array.isArray(u.departmentScripts) ? u.departmentScripts.length : 0
            }));
          const unassignedOperators = allUsers
            .filter(u => u.role === 'OPERATOR' && !u.managerId)
            .map(u => ({
              id: u.id,
              login: u.login,
              displayName: u.displayName || u.login,
              role: u.role,
              blocked: Boolean(u.blocked)
            }));
          return sendJson(res, 200, { users: list, heads, unassignedOperators, availablePermissions: ALL_PERMISSIONS, roleDefaults: DEFAULT_ROLE_PERMISSIONS });
        }

        if (!canManageAllUsers && !canManageOwnTeam) {
          store.logEvent({
            action: 'users.manage.denied',
            actor: auth.user,
            target: targetId,
            ip,
            userAgent,
            status: 'denied',
            details: { method, pathname }
          });
          return sendJson(res, 403, { error: 'Недостаточно прав для управления учётными записями.' });
        }

        // Create user (POST /api/users)
        if (method === 'POST' && !targetId) {
          const body = await readBody(req);
          if (body.role === 'OWNER') {
            store.logEvent({
              action: 'users.create.owner_duplicate_denied',
              actor: auth.user,
              ip,
              userAgent,
              status: 'denied'
            });
            return sendJson(res, 403, { error: 'В системе может быть только один OWNER. Создание второго OWNER запрещено.' });
          }
          if (isHead && body.role && body.role !== 'OPERATOR') {
            return sendJson(res, 403, { error: 'Руководитель отдела может добавлять только Менеджеров обзвона.' });
          }
          const login = validateLogin(body.login);
          if (!login) {
            return sendJson(res, 400, { error: 'Логин должен содержать от 2 до 64 символов (русские/латинские буквы, цифры, пробел, . _ -).' });
          }
          if (store.findUserByLogin(login)) {
            return sendJson(res, 400, { error: 'Пользователь с таким логином уже существует.' });
          }
          if (!validatePassword(body.password)) {
            return sendJson(res, 400, { error: 'Пароль должен содержать от 4 до 128 символов.' });
          }
          const role = isHead
            ? 'OPERATOR'
            : (['ADMIN', 'EDITOR', 'HEAD', 'TRAINER', 'OPERATOR'].includes(body.role) ? body.role : 'OPERATOR');
          const permissions = isHead
            ? [...(DEFAULT_ROLE_PERMISSIONS.OPERATOR || [])]
            : (Array.isArray(body.permissions)
                ? body.permissions.filter(p => ALL_PERMISSIONS.includes(p))
                : [...(DEFAULT_ROLE_PERMISSIONS[role] || [])]);
          let managerId = null;
          if (role === 'OPERATOR') {
            if (isHead) {
              managerId = auth.user.id;
            } else if (body.managerId) {
              const mgr = store.findUserById(String(body.managerId));
              if (mgr && (mgr.role === 'HEAD' || mgr.role === 'OWNER')) managerId = mgr.id;
            } else if (isOwner) {
              managerId = auth.user.id;
            }
          }
          const now = Date.now();
          const newUser = {
            id: 'usr_' + crypto.randomUUID(),
            login,
            displayName: String(body.displayName || login).trim().slice(0, 100) || login,
            role,
            managerId,
            scriptAccess: role === 'OPERATOR' && Array.isArray(body.scriptAccess) ? body.scriptAccess.map(String) : null,
            passwordHash: hashPassword(body.password),
            mustChangePassword: body.mustChangePassword !== undefined ? Boolean(body.mustChangePassword) : true,
            blocked: Boolean(body.blocked),
            permissions,
            permissionsMigratedV2: true,
            createdAt: now,
            updatedAt: now,
            lastLoginAt: null
          };
          store.addUser(newUser);
          store.logEvent({
            action: 'users.create',
            actor: auth.user,
            target: newUser.login,
            ip,
            userAgent,
            details: { userId: newUser.id, role: newUser.role, managerId: newUser.managerId, permissions: newUser.permissions, blocked: newUser.blocked }
          });
          return sendJson(res, 201, { user: sanitizeUser(newUser) });
        }

        // Modify user (PATCH /api/users/:id)
        if (method === 'PATCH' && targetId) {
          const targetUser = store.findUserById(targetId);
          if (!targetUser) {
            return sendJson(res, 404, { error: 'Пользователь не найден.' });
          }
          const body = await readBody(req);

          if (targetUser.role === 'OWNER') {
            // Protect OWNER from any modification by non-OWNER, and from self-demotion/self-block
            if (!isOwner || body.blocked === true || (body.role !== undefined && body.role !== 'OWNER') || body.permissions !== undefined) {
              store.logEvent({
                action: 'owner.protection.triggered',
                actor: auth.user,
                target: targetUser.login,
                ip,
                userAgent,
                status: 'denied',
                details: { attemptedChanges: Object.keys(body) }
              });
              return sendJson(res, 403, { error: 'Невозможно заблокировать, понизить роль или ограничить права главной учётной записи OWNER.' });
            }
          }

          if (isHead) {
            const isAttachingUnassigned = targetUser.role === 'OPERATOR' && !targetUser.managerId && body.managerId === auth.user.id;
            if (targetUser.role !== 'OPERATOR' || (targetUser.managerId !== auth.user.id && !isAttachingUnassigned)) {
              return sendJson(res, 403, { error: 'Руководитель отдела может управлять только своими Менеджерами обзвона или прикреплять свободных сотрудников к своему отделу.' });
            }
            if (body.role !== undefined && body.role !== 'OPERATOR') {
              return sendJson(res, 403, { error: 'Руководитель отдела не может менять роль сотрудника.' });
            }
          }

          if (body.role === 'OWNER' && targetUser.role !== 'OWNER') {
            store.logEvent({
              action: 'owner.promotion.denied',
              actor: auth.user,
              target: targetUser.login,
              ip,
              userAgent,
              status: 'denied'
            });
            return sendJson(res, 403, { error: 'В системе может быть только один OWNER. Назначение роли OWNER другому пользователю запрещено.' });
          }

          const changes = {};
          if (body.login !== undefined && body.login !== targetUser.login) {
            const newLogin = validateLogin(body.login);
            if (!newLogin) {
              return sendJson(res, 400, { error: 'Некорректный формат логина (2–64 символа: русские/латинские буквы, цифры, пробел, . _ -).' });
            }
            const existing = store.findUserByLogin(newLogin);
            if (existing && existing.id !== targetUser.id) {
              return sendJson(res, 400, { error: 'Этот логин уже используется другим пользователем.' });
            }
            changes.login = { from: targetUser.login, to: newLogin };
            targetUser.login = newLogin;
          }

          if (body.displayName !== undefined) {
            const dn = String(body.displayName || '').trim().slice(0, 100) || targetUser.login;
            changes.displayName = dn;
            targetUser.displayName = dn;
          }

          if (!isHead && body.role !== undefined && targetUser.role !== 'OWNER') {
            if (!['ADMIN', 'EDITOR', 'HEAD', 'TRAINER', 'OPERATOR'].includes(body.role)) {
              return sendJson(res, 400, { error: 'Недопустимая роль пользователя.' });
            }
            changes.role = { from: targetUser.role, to: body.role };
            targetUser.role = body.role;
            if (targetUser.role !== 'OPERATOR') {
              targetUser.managerId = null;
            }
          }

          if (body.managerId !== undefined && targetUser.role === 'OPERATOR') {
            if (isHead) {
              const nextMgr = body.managerId === auth.user.id ? auth.user.id : null;
              if ((targetUser.managerId || null) !== nextMgr) {
                changes.managerId = { from: targetUser.managerId || null, to: nextMgr };
                targetUser.managerId = nextMgr;
              }
            } else {
              let nextMgr = null;
              if (body.managerId) {
                const mgr = store.findUserById(String(body.managerId));
                if (mgr && (mgr.role === 'HEAD' || mgr.role === 'OWNER')) nextMgr = mgr.id;
              }
              if ((targetUser.managerId || null) !== nextMgr) {
                changes.managerId = { from: targetUser.managerId || null, to: nextMgr };
                targetUser.managerId = nextMgr;
              }
            }
          }

          if (body.departmentScripts !== undefined && (targetUser.role === 'HEAD' || targetUser.role === 'OWNER')) {
            targetUser.departmentScripts = Array.isArray(body.departmentScripts) ? body.departmentScripts.map(String) : [];
            changes.departmentScripts = targetUser.departmentScripts;
          }

          if (body.scriptAccess !== undefined && targetUser.role === 'OPERATOR') {
            targetUser.scriptAccess = Array.isArray(body.scriptAccess) ? [...new Set(body.scriptAccess.map(String))] : null;
            changes.scriptAccess = targetUser.scriptAccess;
          }

          if (!isHead && body.permissions !== undefined && targetUser.role !== 'OWNER') {
            if (!Array.isArray(body.permissions)) {
              return sendJson(res, 400, { error: 'Список прав должен быть массивом.' });
            }
            const cleanPerms = [...new Set(body.permissions.filter(p => ALL_PERMISSIONS.includes(p)))];
            changes.permissions = cleanPerms;
            targetUser.permissions = cleanPerms;
          }

          if (body.blocked !== undefined && targetUser.role !== 'OWNER') {
            const nextBlocked = Boolean(body.blocked);
            if (targetUser.blocked !== nextBlocked) {
              changes.blocked = nextBlocked;
              targetUser.blocked = nextBlocked;
              if (nextBlocked) {
                store.revokeUserSessions(targetUser.id);
              }
            }
          }

          if (body.password !== undefined && body.password !== '') {
            if (!validatePassword(body.password)) {
              return sendJson(res, 400, { error: 'Пароль должен содержать от 4 до 128 символов.' });
            }
            targetUser.passwordHash = hashPassword(body.password);
            targetUser.mustChangePassword = true;
            changes.passwordReset = true;
            changes.mustChangePassword = true;
            if (targetUser.id !== auth.user.id) {
              store.revokeUserSessions(targetUser.id);
            }
          }

          targetUser.updatedAt = Date.now();
          store.saveUsers();
          store.logEvent({
            action: 'users.update',
            actor: auth.user,
            target: targetUser.login,
            ip,
            userAgent,
            details: { userId: targetUser.id, changes }
          });
          return sendJson(res, 200, { user: sanitizeUser(targetUser) });
        }

        // Delete user (DELETE /api/users/:id)
        if (method === 'DELETE' && targetId) {
          if (isHead) {
            store.logEvent({
              action: 'users.delete.denied',
              actor: auth.user,
              target: targetId,
              ip,
              userAgent,
              status: 'denied'
            });
            return sendJson(res, 403, { error: 'Руководитель отдела не может удалять учётные записи (доступна блокировка).' });
          }
          const targetUser = store.findUserById(targetId);
          if (!targetUser) {
            return sendJson(res, 404, { error: 'Пользователь не найден.' });
          }
          if (targetUser.role === 'OWNER') {
            store.logEvent({
              action: 'owner.delete.denied',
              actor: auth.user,
              target: targetUser.login,
              ip,
              userAgent,
              status: 'denied'
            });
            return sendJson(res, 403, { error: 'Невозможно удалить главную учётную запись OWNER.' });
          }
          store.removeUser(targetId);
          store.logEvent({
            action: 'users.delete',
            actor: auth.user,
            target: targetUser.login,
            ip,
            userAgent,
            details: { deletedUserId: targetUser.id, deletedRole: targetUser.role }
          });
          return sendJson(res, 200, { ok: true });
        }
      }

      // =====================================================================
      // BUSINESS TRAINER DPK ENDPOINTS (/api/trainer/managers, /api/trainer/blocks)
      // =====================================================================
      if (pathname === '/api/trainer/managers' || pathname === '/api/trainer/blocks' || pathname.startsWith('/api/trainer/blocks/')) {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        const isHead = auth.user.role === 'HEAD';
        const canManageTrainerBlocks =
          auth.user.role === 'TRAINER' ||
          auth.user.role === 'OWNER' ||
          auth.user.role === 'ADMIN' ||
          isHead ||
          (auth.user.role !== 'OPERATOR' && hasPermission(auth.user, 'scripts.trainer-blocks'));
        if (!canManageTrainerBlocks) {
          store.logEvent({
            action: 'trainer.access.denied',
            actor: auth.user,
            ip,
            userAgent,
            status: 'denied',
            details: { method, pathname }
          });
          return sendJson(res, 403, { error: 'Доступ к персональным блокам и советам разрешён только Бизнес-тренеру ДПК, Руководителю отдела, Владельцу и Администраторам.' });
        }

        const allUsers = store.getUsers();
        const allLayouts = (appData.layouts || []).filter(l => l && l.name && !isHiddenLayoutVersion(l));
        if (!Array.isArray(appData.trainerBlocks)) appData.trainerBlocks = [];
        const trainerBlocks = appData.trainerBlocks;
        const headUsers = allUsers.filter(u => u.role === 'HEAD' || u.role === 'OWNER');
        const headMap = new Map(headUsers.map(h => [h.id, h]));

        if (pathname === '/api/trainer/managers' && method === 'GET') {
          const managersUnderHeads = allUsers
            .filter(u => u.role === 'OPERATOR' && u.managerId && headMap.has(u.managerId) && (!isHead || u.managerId === auth.user.id))
            .map(u => {
              const head = headMap.get(u.managerId);
              const effectiveScriptIds = getEffectiveScriptIdsForOperator(u, allUsers, allLayouts);
              const userBlocks = trainerBlocks.filter(b => b && b.userId === u.id);
              let relocatedBlocksCount = 0;
              for (const b of userBlocks) {
                const origL = allLayouts.find(l => String(l.id) === String(b.layoutId));
                if (!origL || inspectTrainerBlockAnchor(origL, b).relocated) {
                  relocatedBlocksCount++;
                }
              }
              return {
                id: u.id,
                login: u.login,
                displayName: u.displayName || u.login,
                blocked: Boolean(u.blocked),
                managerId: u.managerId,
                managerLogin: head ? head.login : null,
                managerDisplayName: head ? (head.displayName || head.login) : '—',
                managerName: head ? (head.displayName || head.login) : '—',
                scriptAccess: Array.isArray(u.scriptAccess) ? u.scriptAccess.map(String) : null,
                effectiveScriptIds,
                trainerBlocksCount: userBlocks.length,
                relocatedBlocksCount,
                trainerBlockLayouts: [...new Set(userBlocks.map(b => String(b.layoutId)))]
              };
            });

          const visibleHeads = isHead ? headUsers.filter(h => h.id === auth.user.id) : headUsers;
          return sendJson(res, 200, {
            heads: visibleHeads.map(h => ({
              id: h.id,
              login: h.login,
              displayName: h.displayName || h.login,
              role: h.role,
              departmentScripts: Array.isArray(h.departmentScripts) ? h.departmentScripts.map(String) : []
            })),
            managers: managersUnderHeads,
            layouts: allLayouts.map(l => ({
              id: l.id,
              name: l.name,
              channel: l.channel || '',
              variant: l.variant || '',
              savedAt: l.savedAt,
              stages: (l.data?.stages || []).map(s => ({
                id: s.id,
                title: s.title,
                tip: s.tip || '',
                lines: Array.isArray(s.lines) ? s.lines : [],
                lineKinds: Array.isArray(s.lineKinds) ? s.lineKinds : [],
                objectionIds: Array.isArray(s.objectionIds) ? s.objectionIds : []
              })),
              objections: Array.isArray(l.data?.objections) ? l.data.objections : []
            }))
          });
        }

        const blockId = pathname.split('/')[4] || null;

        // A recommendation can be sent at once to several managers and/or placed
        // into several scripts.  It remains an ordinary personal trainer block,
        // so operators receive it through the existing script rendering path.
        if (pathname === '/api/trainer/blocks/bulk' && method === 'POST') {
          const body = await readBody(req);
          const requestedUserIds = [...new Set((Array.isArray(body.userIds) ? body.userIds : []).map(String).filter(Boolean))];
          const requestedLayoutIds = [...new Set((Array.isArray(body.layoutIds) ? body.layoutIds : []).map(String).filter(Boolean))];
          const text = String(body.text || '').trim();
          const title = String(body.title || '').trim().slice(0, 160);

          if (!requestedUserIds.length || !requestedLayoutIds.length) {
            return sendJson(res, 400, { error: 'Выберите хотя бы одного сотрудника и один скрипт.' });
          }
          if (!text) {
            return sendJson(res, 400, { error: 'Текст рекомендации не может быть пустым.' });
          }

          const targetUsers = requestedUserIds
            .map(id => allUsers.find(u => u.id === id && u.role === 'OPERATOR' && u.managerId && headMap.has(u.managerId)))
            .filter(Boolean);
          if (targetUsers.length !== requestedUserIds.length) {
            return sendJson(res, 404, { error: 'Один или несколько выбранных сотрудников не найдены.' });
          }
          if (isHead && targetUsers.some(u => u.managerId !== auth.user.id)) {
            return sendJson(res, 403, { error: 'Руководитель отдела может добавлять рекомендации только сотрудникам своего отдела.' });
          }

          const targetLayouts = requestedLayoutIds
            .map(id => allLayouts.find(l => String(l.id) === id))
            .filter(Boolean);
          if (targetLayouts.length !== requestedLayoutIds.length) {
            return sendJson(res, 404, { error: 'Один или несколько выбранных скриптов не найдены.' });
          }
          const layoutsWithoutStages = targetLayouts.filter(l => !(l.data?.stages || []).length);
          if (layoutsWithoutStages.length) {
            return sendJson(res, 400, { error: 'В выбранных скриптах нет этапов: ' + layoutsWithoutStages.map(l => l.name).join(', ') });
          }

          const total = targetUsers.length * targetLayouts.length;
          if (total > 500) {
            return sendJson(res, 400, { error: 'Слишком много рекомендаций за один раз. Выберите не более 500 сочетаний сотрудник–скрипт.' });
          }

          const now = Date.now();
          const authorDisplay = auth.user.displayName || auth.user.login;
          const created = [];
          for (const targetUser of targetUsers) {
            for (const origLayout of targetLayouts) {
              const stage = origLayout.data.stages[0];
              const newBlock = {
                id: 'tb_' + crypto.randomUUID(),
                userId: targetUser.id,
                layoutId: String(origLayout.id),
                stageId: String(stage.id),
                kind: 'tip',
                type: 'tip',
                position: 'start',
                afterLineIndex: -1,
                afterLineText: '',
                anchorLineSnapshot: '',
                title,
                text,
                authorId: auth.user.id,
                authorRole: auth.user.role,
                authorName: authorDisplay,
                createdBy: auth.user.id,
                createdByLogin: authorDisplay,
                createdAt: now,
                updatedAt: now
              };
              trainerBlocks.push(newBlock);
              created.push(newBlock);
            }
          }
          store.saveAppData();
          store.logEvent({
            action: 'trainer.block.bulk_create',
            actor: auth.user,
            ip,
            userAgent,
            details: { usersCount: targetUsers.length, layoutsCount: targetLayouts.length, blocksCount: created.length }
          });
          return sendJson(res, 201, { ok: true, createdCount: created.length, blocks: created });
        }

        if (pathname === '/api/trainer/blocks' && method === 'GET') {
          const qUserId = url.searchParams.get('userId') || '';
          const qLayoutId = url.searchParams.get('layoutId') || '';
          const filtered = trainerBlocks
            .filter(b => {
              if (!b) return false;
              if (qUserId && b.userId !== qUserId) return false;
              if (qLayoutId && String(b.layoutId) !== String(qLayoutId)) return false;
              if (isHead) {
                const tu = allUsers.find(u => u.id === b.userId);
                if (!tu || tu.managerId !== auth.user.id) return false;
              }
              return true;
            })
            .map(b => {
              const origL = allLayouts.find(l => String(l.id) === String(b.layoutId));
              const anchor = origL
                ? inspectTrainerBlockAnchor(origL, b)
                : { valid: false, relocated: true, reason: 'layout_missing', stageId: b.stageId, insertIndex: 0 };
              return {
                ...b,
                type: b.type || b.kind || 'line',
                kind: b.kind || b.type || 'line',
                anchorLineSnapshot: b.anchorLineSnapshot !== undefined ? b.anchorLineSnapshot : (b.afterLineText || ''),
                createdByLogin: b.createdByLogin || b.authorName || 'Бизнес-тренер ДПК',
                relocated: anchor.relocated,
                relocatedReason: anchor.reason,
                resolvedStageId: anchor.stageId,
                resolvedInsertIndex: anchor.insertIndex
              };
            });
          let originalLayout = null;
          let previewLayout = null;
          if (qLayoutId) {
            originalLayout = allLayouts.find(l => String(l.id) === String(qLayoutId)) || null;
            if (originalLayout && qUserId) {
              const userBlocks = trainerBlocks.filter(b => b && b.userId === qUserId && String(b.layoutId) === String(qLayoutId));
              previewLayout = applyTrainerBlocksToLayout(originalLayout, userBlocks);
            }
          }
          return sendJson(res, 200, {
            blocks: filtered,
            originalLayout,
            previewLayout
          });
        }

        if (pathname === '/api/trainer/blocks' && method === 'POST') {
          const body = await readBody(req);
          const userId = String(body.userId || '').trim();
          const layoutId = String(body.layoutId || '').trim();
          const stageId = String(body.stageId || '').trim();
          const rawKind = body.kind || body.type;
          const kind = ['line', 'tip', 'objection'].includes(rawKind) ? rawKind : (isHead ? 'tip' : 'line');
          const text = String(body.text || '').trim();
          const title = String(body.title || '').trim().slice(0, 160);

          if (!userId || !layoutId || !stageId) {
            return sendJson(res, 400, { error: 'Необходимо указать сотрудника (userId), скрипт (layoutId) и этап (stageId).' });
          }
          if (!text) {
            return sendJson(res, 400, { error: 'Текст блока или совета не может быть пустым.' });
          }
          const targetUser = allUsers.find(u => u.id === userId && u.role === 'OPERATOR' && u.managerId && headMap.has(u.managerId));
          if (!targetUser) {
            return sendJson(res, 404, { error: 'Менеджер под руководителем не найден.' });
          }
          if (isHead && targetUser.managerId !== auth.user.id) {
            return sendJson(res, 403, { error: 'Руководитель отдела может добавлять советы только сотрудникам своего отдела.' });
          }
          const origLayout = allLayouts.find(l => String(l.id) === layoutId);
          if (!origLayout) {
            return sendJson(res, 404, { error: 'Скрипт (макет) не найден.' });
          }
          const stage = (origLayout.data?.stages || []).find(s => String(s?.id) === stageId);
          if (!stage) {
            return sendJson(res, 404, { error: 'Этап скрипта не найден.' });
          }

          let position = 'end';
          if (kind !== 'objection') {
            if (['start', 'after', 'end'].includes(body.position)) {
              position = body.position;
            } else if (body.afterLineIndex === -1) {
              position = 'start';
            } else if (typeof body.afterLineIndex === 'number' && Number.isInteger(body.afterLineIndex) && body.afterLineIndex >= 0) {
              position = 'after';
            } else {
              position = 'end';
            }
          }
          const origLines = Array.isArray(stage.lines) ? stage.lines : [];
          let afterLineIndex = position === 'start' ? -1 : null;
          let afterLineText = '';
          if (position === 'after') {
            const reqIdx = Number(body.afterLineIndex);
            if (Number.isInteger(reqIdx) && reqIdx >= 0 && reqIdx < origLines.length) {
              afterLineIndex = reqIdx;
              afterLineText = String(origLines[reqIdx] || '').trim();
            } else if (typeof body.afterLineText === 'string' && body.afterLineText.trim()) {
              afterLineText = body.afterLineText.trim();
              afterLineIndex = origLines.findIndex(l => String(l || '').trim() === afterLineText);
            }
          }

          const now = Date.now();
          const authorDisplay = auth.user.displayName || auth.user.login;
          const newBlock = {
            id: 'tb_' + crypto.randomUUID(),
            userId: targetUser.id,
            layoutId: String(origLayout.id),
            stageId: String(stage.id),
            kind,
            type: kind,
            position,
            afterLineIndex,
            afterLineText,
            anchorLineSnapshot: afterLineText,
            title: kind === 'objection' ? (title || 'Возражение (от тренера)') : title,
            text,
            authorId: auth.user.id,
            authorRole: auth.user.role,
            authorName: authorDisplay,
            createdBy: auth.user.id,
            createdByLogin: authorDisplay,
            createdAt: now,
            updatedAt: now
          };

          appData.trainerBlocks.push(newBlock);
          store.saveAppData();
          store.logEvent({
            action: 'trainer.block.create',
            actor: auth.user,
            target: targetUser.login,
            ip,
            userAgent,
            details: {
              blockId: newBlock.id,
              userId: targetUser.id,
              layoutId: origLayout.id,
              stageId: stage.id,
              kind
            }
          });
          const anchor = inspectTrainerBlockAnchor(origLayout, newBlock);
          const userBlocks = appData.trainerBlocks.filter(b => b && b.userId === targetUser.id && String(b.layoutId) === String(origLayout.id));
          return sendJson(res, 201, {
            ok: true,
            block: { ...newBlock, relocated: anchor.relocated, relocatedReason: anchor.reason },
            previewLayout: applyTrainerBlocksToLayout(origLayout, userBlocks)
          });
        }

        if (method === 'PUT' && blockId) {
          const existing = appData.trainerBlocks.find(b => b && b.id === blockId);
          if (!existing) {
            return sendJson(res, 404, { error: 'Блок тренера не найден.' });
          }
          if (isHead && existing.authorId !== auth.user.id && existing.createdBy !== auth.user.id) {
            return sendJson(res, 403, { error: 'Руководитель отдела может редактировать только свои собственные советы, но не блоки бизнес-тренера ДПК.' });
          }
          const body = await readBody(req);
          const origLayout = allLayouts.find(l => String(l.id) === String(existing.layoutId));
          if (body.stageId !== undefined && origLayout) {
            const st = (origLayout.data?.stages || []).find(s => String(s?.id) === String(body.stageId));
            if (st) existing.stageId = String(st.id);
          }
          const nextKind = body.kind || body.type;
          if (nextKind !== undefined && ['line', 'tip', 'objection'].includes(nextKind)) {
            existing.kind = nextKind;
            existing.type = nextKind;
          }
          if (body.text !== undefined) {
            const nextText = String(body.text || '').trim();
            if (!nextText) {
              return sendJson(res, 400, { error: 'Текст блока тренера не может быть пустым.' });
            }
            existing.text = nextText;
          }
          if (body.title !== undefined) {
            existing.title = String(body.title || '').trim().slice(0, 160);
          }
          const stage = (origLayout?.data?.stages || []).find(s => String(s?.id) === String(existing.stageId));
          const origLines = Array.isArray(stage?.lines) ? stage.lines : [];
          if (existing.kind === 'objection') {
            existing.position = 'end';
            existing.afterLineIndex = null;
            existing.afterLineText = '';
            existing.anchorLineSnapshot = '';
          } else if (body.position !== undefined || body.afterLineIndex !== undefined || body.afterLineText !== undefined) {
            let nextPos = existing.position || 'end';
            if (['start', 'after', 'end'].includes(body.position)) {
              nextPos = body.position;
            } else if (body.afterLineIndex === -1) {
              nextPos = 'start';
            } else if (typeof body.afterLineIndex === 'number' && Number.isInteger(body.afterLineIndex) && body.afterLineIndex >= 0) {
              nextPos = 'after';
            } else if (body.afterLineIndex === null) {
              nextPos = 'end';
            }
            existing.position = nextPos;
            if (nextPos === 'after') {
              const reqIdx = body.afterLineIndex !== undefined ? Number(body.afterLineIndex) : existing.afterLineIndex;
              if (Number.isInteger(reqIdx) && reqIdx >= 0 && reqIdx < origLines.length) {
                existing.afterLineIndex = reqIdx;
                existing.afterLineText = String(origLines[reqIdx] || '').trim();
              } else if (typeof body.afterLineText === 'string') {
                existing.afterLineText = body.afterLineText.trim();
                existing.afterLineIndex = origLines.findIndex(l => String(l || '').trim() === existing.afterLineText);
              }
              existing.anchorLineSnapshot = existing.afterLineText;
            } else {
              existing.afterLineIndex = nextPos === 'start' ? -1 : null;
              existing.afterLineText = '';
              existing.anchorLineSnapshot = '';
            }
          }
          existing.updatedAt = Date.now();
          store.saveAppData();
          const targetUser = store.findUserById(existing.userId);
          store.logEvent({
            action: 'trainer.block.update',
            actor: auth.user,
            target: targetUser?.login || existing.userId,
            ip,
            userAgent,
            details: { blockId: existing.id, userId: existing.userId, layoutId: existing.layoutId, stageId: existing.stageId, kind: existing.kind }
          });
          const anchor = origLayout ? inspectTrainerBlockAnchor(origLayout, existing) : { relocated: false, reason: null };
          const userBlocks = appData.trainerBlocks.filter(b => b && b.userId === existing.userId && String(b.layoutId) === String(existing.layoutId));
          return sendJson(res, 200, {
            ok: true,
            block: { ...existing, relocated: anchor.relocated, relocatedReason: anchor.reason },
            previewLayout: origLayout ? applyTrainerBlocksToLayout(origLayout, userBlocks) : null
          });
        }

        if (method === 'DELETE' && blockId) {
          const idx = appData.trainerBlocks.findIndex(b => b && b.id === blockId);
          if (idx < 0) {
            return sendJson(res, 404, { error: 'Блок тренера не найден.' });
          }
          const existing = appData.trainerBlocks[idx];
          if (isHead && existing.authorId !== auth.user.id && existing.createdBy !== auth.user.id) {
            return sendJson(res, 403, { error: 'Руководитель отдела может удалять только свои собственные советы, но не блоки бизнес-тренера ДПК.' });
          }
          const [removed] = appData.trainerBlocks.splice(idx, 1);
          store.saveAppData();
          const targetUser = store.findUserById(removed.userId);
          store.logEvent({
            action: 'trainer.block.delete',
            actor: auth.user,
            target: targetUser?.login || removed.userId,
            ip,
            userAgent,
            details: { blockId: removed.id, userId: removed.userId, layoutId: removed.layoutId }
          });
          return sendJson(res, 200, { ok: true, deletedId: removed.id });
        }
      }

      // Sessions management: GET /api/sessions, DELETE /api/sessions/:id, POST /api/sessions/revoke-user
      if (pathname === '/api/sessions' || pathname.startsWith('/api/sessions/')) {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        const isOwner = auth.user.role === 'OWNER';
        const isHead = auth.user.role === 'HEAD';
        if (!isOwner && !isHead && !hasPermission(auth.user, 'sessions.manage')) {
          store.logEvent({ action: 'sessions.access.denied', actor: auth.user, ip, userAgent, status: 'denied' });
          return sendJson(res, 403, { error: 'Недостаточно прав для управления сессиями.' });
        }
        const canAccessUserSession = (u) => {
          if (!u) return !isHead;
          if (isOwner) return true;
          if (isHead) return u.id === auth.user.id || (u.role === 'OPERATOR' && u.managerId === auth.user.id);
          return u.role !== 'OWNER';
        };

        const sub = pathname.split('/')[3] || null;
        if (method === 'GET' && !sub) {
          const list = store.getSessions()
            .filter(s => {
              const u = store.findUserById(s.userId);
              return isOwner || canAccessUserSession(u);
            })
            .map(s => {
              const u = store.findUserById(s.userId);
              return {
                id: s.id,
                userId: s.userId,
                userLogin: u?.login || s.userLogin,
                displayName: u?.displayName || s.userLogin,
                userRole: u?.role || s.userRole,
                ip: s.ip,
                userAgent: s.userAgent,
                createdAt: s.createdAt,
                lastActiveAt: s.lastActiveAt,
                expiresAt: s.expiresAt,
                current: s.id === auth.session.id
              };
            }).sort((a, b) => b.lastActiveAt - a.lastActiveAt);
          return sendJson(res, 200, { sessions: list });
        }

        if (method === 'POST' && sub === 'revoke-user') {
          const body = await readBody(req);
          const userId = body.userId;
          const targetUser = store.findUserById(userId);
          if (!targetUser) return sendJson(res, 404, { error: 'Пользователь не найден.' });
          if (!canAccessUserSession(targetUser)) {
            return sendJson(res, 403, { error: 'Недостаточно прав для сброса сессий этого пользователя.' });
          }
          const exceptId = userId === auth.user.id ? auth.session.id : null;
          const count = store.revokeUserSessions(userId, exceptId);
          store.logEvent({
            action: 'sessions.revoke_user',
            actor: auth.user,
            target: targetUser.login,
            ip,
            userAgent,
            details: { userId, revokedCount: count }
          });
          return sendJson(res, 200, { ok: true, revokedCount: count });
        }

        if (method === 'DELETE' && sub) {
          const targetSes = store.getSessions().find(s => s.id === sub);
          if (!targetSes) return sendJson(res, 404, { error: 'Сессия не найдена или уже завершена.' });
          const targetUser = store.findUserById(targetSes.userId);
          if (!canAccessUserSession(targetUser)) {
            return sendJson(res, 403, { error: 'Недостаточно прав для завершения этой сессии.' });
          }
          const removed = store.revokeSessionById(sub);
          store.logEvent({
            action: 'sessions.revoke',
            actor: auth.user,
            target: removed.userLogin,
            ip,
            userAgent,
            details: { sessionId: removed.id, targetUserId: removed.userId }
          });
          return sendJson(res, 200, { ok: true });
        }
      }

      // Activity tracking: POST /api/audit/track
      if (pathname === '/api/audit/track' && method === 'POST') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        const body = await readBody(req);
        const rawEvents = Array.isArray(body.events) ? body.events.slice(0, 50) : [body];
        if (!rawEvents.length) return sendJson(res, 400, { error: 'Нет событий для сохранения.' });
        const entries = rawEvents.map(raw => {
          const action = String(raw?.action || 'activity.clicks').trim().slice(0, 120);
          const target = raw?.target ? String(raw.target).slice(0, 200) : null;
          const details = (typeof raw?.details === 'object' && raw.details !== null) ? raw.details : {};
          const clicks = Math.max(1, Math.min(1000, Number(raw?.clicks || details.count || 1)));
          details.clicks = clicks;
          return store.logEvent({ action, actor: auth.user, target, ip, userAgent, details, status: 'success' }, { persist: false });
        });
        store.saveAudit();
        return sendJson(res, 200, { ok: true, id: entries[0]?.id || null, ids: entries.map(entry => entry.id) });
      }

      // Audit log: GET /api/audit
      if (pathname === '/api/audit' && method === 'GET') {
        if (!auth) return sendJson(res, 401, { error: 'Требуется авторизация.' });
        const isOwner = auth.user.role === 'OWNER';
        const isHead = auth.user.role === 'HEAD';
        const isAdmin = auth.user.role === 'ADMIN';
        const hasAuditPerm = hasPermission(auth.user, 'audit.view');

        if (!isOwner && !isHead && !hasAuditPerm) {
          store.logEvent({ action: 'audit.access.denied', actor: auth.user, ip, userAgent, status: 'denied' });
          return sendJson(res, 403, { error: 'Журнал действий доступен только Владельцу, Администраторам и Руководителям отдела.' });
        }

        const limit = Math.min(1000, Math.max(10, Number(url.searchParams.get('limit')) || 300));
        const filterUser = (url.searchParams.get('user') || '').trim().toLowerCase();
        const filterAction = (url.searchParams.get('action') || '').trim().toLowerCase();
        const filterDepartment = (url.searchParams.get('department') || '').trim();
        const filterPeriod = (url.searchParams.get('period') || 'all').trim().toLowerCase();

        const allUsers = store.getUsers();
        const heads = allUsers.filter(u => u.role === 'HEAD' || u.role === 'OWNER');

        // Department isolation for HEAD (unless has global audit.view)
        const isRestrictedHead = isHead && !isOwner && !hasAuditPerm;
        let visibleUsers = allUsers;
        let departments = [];

        if (isRestrictedHead) {
          visibleUsers = allUsers.filter(u => u.id === auth.user.id || (u.role === 'OPERATOR' && u.managerId === auth.user.id));
          departments = [{ id: auth.user.id, name: 'Мой отдел (' + (auth.user.displayName || auth.user.login) + ')' }];
        } else {
          departments = heads.map(h => ({
            id: h.id,
            name: (h.displayName || h.login) + (h.role === 'OWNER' ? ' (Владелец)' : ' (Руководитель отдела)')
          }));
        }

        const visibleLogins = new Set(visibleUsers.map(u => normalizeLogin(u.login)));
        const visibleIds = new Set(visibleUsers.map(u => u.id));

        let entries = [...store.getAudit()].reverse();

        // 1. Enforce team/department restriction for HEAD
        if (isRestrictedHead) {
          entries = entries.filter(e =>
            visibleIds.has(e.actorId) ||
            visibleLogins.has(normalizeLogin(e.actorLogin)) ||
            visibleLogins.has(normalizeLogin(e.target))
          );
        } else if (filterDepartment) {
          if (filterDepartment === 'none') {
            const unassignedUsers = allUsers.filter(u => !u.managerId && u.role !== 'OWNER');
            const unassignedLogins = new Set(unassignedUsers.map(u => normalizeLogin(u.login)));
            entries = entries.filter(e => unassignedLogins.has(normalizeLogin(e.actorLogin)));
          } else {
            const deptUsers = allUsers.filter(u => u.id === filterDepartment || u.managerId === filterDepartment);
            const deptLogins = new Set(deptUsers.map(u => normalizeLogin(u.login)));
            entries = entries.filter(e => deptLogins.has(normalizeLogin(e.actorLogin)) || deptLogins.has(normalizeLogin(e.target)));
          }
        }

        // 2. Period filtering
        const now = Date.now();
        const todayStart = new Date();
        todayStart.setHours(0, 0, 0, 0);
        const todayTs = todayStart.getTime();

        if (filterPeriod === 'today') {
          entries = entries.filter(e => e.timestamp >= todayTs);
        } else if (filterPeriod === '3days') {
          entries = entries.filter(e => e.timestamp >= (now - 3 * 86400000));
        } else if (filterPeriod === 'week') {
          entries = entries.filter(e => e.timestamp >= (now - 7 * 86400000));
        }

        // 3. User / Search filtering
        if (filterUser) {
          entries = entries.filter(e =>
            (e.actorLogin || '').toLowerCase().includes(filterUser) ||
            (e.actorName || '').toLowerCase().includes(filterUser) ||
            (e.target || '').toLowerCase().includes(filterUser)
          );
        }

        // 4. Action filtering
        if (filterAction) {
          if (filterAction === 'operator') {
            entries = entries.filter(e => (e.action || '').startsWith('activity.'));
          } else if (filterAction === 'auth') {
            entries = entries.filter(e => (e.action || '').startsWith('auth.') || (e.action || '').startsWith('owner.recovery'));
          } else if (filterAction === 'users') {
            entries = entries.filter(e => (e.action || '').startsWith('users.') || e.action === 'user.password.changed');
          } else if (filterAction === 'layouts') {
            entries = entries.filter(e => (e.action || '').startsWith('layouts.') || e.action === 'content.publish');
          } else {
            entries = entries.filter(e => (e.action || '').toLowerCase().includes(filterAction));
          }
        }

        // 5. Aggregate employee activity and click statistics
        const statsMap = new Map();
        visibleUsers.forEach(u => {
          const mgr = heads.find(h => h.id === u.managerId);
          statsMap.set(u.id, {
            id: u.id,
            login: u.login,
            displayName: u.displayName || u.login,
            role: u.role,
            managerId: u.managerId || null,
            managerName: mgr ? (mgr.displayName || mgr.login) : (u.role === 'OWNER' ? 'Владелец' : '—'),
            clicksToday: 0,
            clicksPeriod: 0,
            lastAction: null,
            lastActionDetails: null,
            lastTimestamp: null,
            isOnline: false
          });
        });

        const fullAudit = store.getAudit();
        for (let i = 0; i < fullAudit.length; i++) {
          const ev = fullAudit[i];
          const stat = statsMap.get(ev.actorId) || [...statsMap.values()].find(s => normalizeLogin(s.login) === normalizeLogin(ev.actorLogin));
          if (!stat) continue;

          const clicks = Number(ev.details?.clicks || ev.details?.count || 1);
          if (ev.timestamp >= todayTs) {
            stat.clicksToday += clicks;
          }
          if (filterPeriod === 'today') {
            if (ev.timestamp >= todayTs) stat.clicksPeriod += clicks;
          } else if (filterPeriod === '3days') {
            if (ev.timestamp >= (now - 3 * 86400000)) stat.clicksPeriod += clicks;
          } else if (filterPeriod === 'week') {
            if (ev.timestamp >= (now - 7 * 86400000)) stat.clicksPeriod += clicks;
          } else {
            stat.clicksPeriod += clicks;
          }

          if (!stat.lastTimestamp || ev.timestamp > stat.lastTimestamp) {
            stat.lastTimestamp = ev.timestamp;
            stat.lastAction = ev.action;
            stat.lastActionDetails = ev.details;
          }
        }

        const stats = [...statsMap.values()].map(s => {
          s.isOnline = s.lastTimestamp ? (now - s.lastTimestamp) < 5 * 60 * 1000 : false;
          return s;
        }).sort((a, b) => (b.clicksToday - a.clicksToday) || ((b.lastTimestamp || 0) - (a.lastTimestamp || 0)));

        return sendJson(res, 200, {
          events: entries.slice(0, limit),
          total: entries.length,
          stats,
          departments,
          isHead: isRestrictedHead
        });
      }

      return sendJson(res, 404, { error: 'Маршрут API не найден.' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, { error: err.message || 'Внутренняя ошибка сервера.' });
    }
  }));

  return { server, store };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  const host = process.env.HOST || '0.0.0.0';
  const { server, store } = createAppServer();
  server.listen(port, host, () => {
    const owner = store.getOwner();
    console.log(`============================================================`);
    console.log(`BAUER Навигатор разговора запущен: http://${host}:${port}`);
    console.log(`Статус главной записи OWNER: ${owner ? `активна (${owner.login})` : 'ожидает первичной настройки при первом входе'}`);
    console.log(`Хранилище данных: ${DEFAULT_DATA_DIR}`);
    console.log(`============================================================`);
  });
}

let defaultVercelApp = null;
function vercelHandler(req, res) {
  if (!defaultVercelApp) {
    defaultVercelApp = createAppServer({ dataDir: DEFAULT_DATA_DIR, htmlPath: INDEX_PATH });
  }
  defaultVercelApp.server.emit('request', req, res);
}

vercelHandler.createAppServer = createAppServer;
vercelHandler.ALL_PERMISSIONS = ALL_PERMISSIONS;
vercelHandler.DEFAULT_ROLE_PERMISSIONS = DEFAULT_ROLE_PERMISSIONS;
vercelHandler.hashPassword = hashPassword;
vercelHandler.verifyPassword = verifyPassword;
vercelHandler.default = vercelHandler;

module.exports = vercelHandler;
