import { storageGet, storageSet } from './settings.js';

const LOG_KEY = 'activityLog';
const MAX_LOG_ENTRIES = 100;

export async function getActivityLog() {
  const data = await storageGet({ [LOG_KEY]: [] });
  return Array.isArray(data[LOG_KEY]) ? data[LOG_KEY] : [];
}

export async function appendActivityLog(event, details = {}) {
  const existing = await getActivityLog();
  const entry = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: Date.now(),
    event,
    status: details.status || null,
    profile: details.profile || null,
    policy: details.policy || null,
    message: details.message || ''
  };

  const next = [entry, ...existing].slice(0, MAX_LOG_ENTRIES);
  await storageSet({ [LOG_KEY]: next });
  return entry;
}

export async function clearActivityLog() {
  await storageSet({ [LOG_KEY]: [] });
  return [];
}
