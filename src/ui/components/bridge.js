import { MESSAGE_TYPES } from '../../background/lifecycle.js';
import {
  activateLockdownMode,
  getFullState,
  importSettingsBundle,
  recordDiagnosticEvent,
  resetActivityLogs,
  setAutoRecoverEnabled,
  setCustomStunServer,
  setHardeningPreference,
  setNetworkContext,
  setProtectionEnabled,
  setUserPreferences,
  triggerActiveTabXray,
  updatePageShield,
  updateProtectionProfile,
  verifyAndRecoverProtection
} from '../../background/protection-manager.js';
import { isExtensionContext } from '../../core/browser-detection.js';

export async function dispatchAction(type, payload = {}) {
  if (isExtensionContext() && chrome?.runtime?.sendMessage) {
    try {
      const response = await new Promise((resolve) => {
        chrome.runtime.sendMessage({ type, ...payload }, (res) => {
          if (chrome.runtime.lastError) {
            resolve(null);
            return;
          }
          resolve(res);
        });
      });
      if (response) {
        if (!response.ok) {
          throw new Error(response.error || 'Action failed');
        }
        return response.data;
      }
    } catch (err) {
      if (err?.message && !err.message.includes('Receiving end does not exist')) {
        throw err;
      }
    }
  }

  switch (type) {
    case MESSAGE_TYPES.GET_STATE:
      return getFullState();
    case MESSAGE_TYPES.SET_PROFILE:
      return updateProtectionProfile(payload.activeProfile, payload.customPolicy);
    case MESSAGE_TYPES.SET_ENABLED:
      return setProtectionEnabled(payload.enabled);
    case MESSAGE_TYPES.SET_NETWORK_CONTEXT:
      return setNetworkContext(payload.networkContext);
    case MESSAGE_TYPES.SET_HARDENING:
      return setHardeningPreference(payload.key, payload.disabled);
    case MESSAGE_TYPES.ACTIVATE_LOCKDOWN:
      return activateLockdownMode();
    case MESSAGE_TYPES.SET_AUTO_RECOVER:
      return setAutoRecoverEnabled(payload.autoRecover);
    case MESSAGE_TYPES.SET_PREFERENCES:
      return setUserPreferences(payload.preferences || {});
    case MESSAGE_TYPES.SET_CUSTOM_STUN:
      return setCustomStunServer(payload.customStunServer);
    case MESSAGE_TYPES.IMPORT_SETTINGS:
      return importSettingsBundle(payload.bundle);
    case MESSAGE_TYPES.UPDATE_PAGE_SHIELD:
      return updatePageShield(payload.pageShield || {});
    case MESSAGE_TYPES.RUN_XRAY_ACTIVE_TAB:
      return triggerActiveTabXray(payload.options || {});
    case MESSAGE_TYPES.RECORD_DIAGNOSTIC:
      return recordDiagnosticEvent(payload.summary || {});
    case MESSAGE_TYPES.VERIFY_NOW:
      return verifyAndRecoverProtection('manual_verify');
    case MESSAGE_TYPES.CLEAR_LOGS:
      return resetActivityLogs();
    default:
      return getFullState();
  }
}

export function applyTheme(theme) {
  const isDark = theme === 'dark';
  document.documentElement.classList.toggle('dark', isDark);
}

export function formatTimestamp(ts) {
  if (!ts) return 'Never';
  try {
    return new Date(ts).toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });
  } catch {
    return String(ts);
  }
}

export function formatShortTime(ts) {
  if (!ts) return 'Never';
  try {
    return new Date(ts).toLocaleTimeString();
  } catch {
    return String(ts);
  }
}

export function openFullDashboard() {
  if (isExtensionContext() && chrome?.runtime) {
    if (typeof chrome.runtime.openOptionsPage === 'function') {
      chrome.runtime.openOptionsPage();
      return;
    }
    if (chrome.tabs?.create) {
      chrome.tabs.create({ url: chrome.runtime.getURL('src/ui/dashboard/dashboard.html') });
      return;
    }
  }
  window.location.href = '/dashboard';
}

export function getStatusSvg(status) {
  switch (status) {
    case 'protected':
      return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`;
    case 'limited':
      return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`;
    case 'conflict':
    case 'disabled':
      return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`;
    default:
      return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`;
  }
}
