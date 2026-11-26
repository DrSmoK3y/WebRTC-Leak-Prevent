import { getApiRoot } from '../core/capabilities.js';
import { appendActivityLog } from '../storage/activity-log.js';
import { loadSettings, saveSettings } from '../storage/settings.js';
import {
  activateLockdownMode,
  applyConfiguredProtection,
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
} from './protection-manager.js';
import { initSettingsMonitor } from './settings-monitor.js';
import { syncPageShieldRegistration } from './trap-shield-manager.js';

let lifecycleInitialized = false;

export const MESSAGE_TYPES = {
  GET_STATE: 'WEBRTC_LP_GET_STATE',
  SET_PROFILE: 'WEBRTC_LP_SET_PROFILE',
  SET_ENABLED: 'WEBRTC_LP_SET_ENABLED',
  SET_NETWORK_CONTEXT: 'WEBRTC_LP_SET_NETWORK_CONTEXT',
  SET_HARDENING: 'WEBRTC_LP_SET_HARDENING',
  ACTIVATE_LOCKDOWN: 'WEBRTC_LP_ACTIVATE_LOCKDOWN',
  SET_AUTO_RECOVER: 'WEBRTC_LP_SET_AUTO_RECOVER',
  SET_PREFERENCES: 'WEBRTC_LP_SET_PREFERENCES',
  SET_CUSTOM_STUN: 'WEBRTC_LP_SET_CUSTOM_STUN',
  IMPORT_SETTINGS: 'WEBRTC_LP_IMPORT_SETTINGS',
  UPDATE_PAGE_SHIELD: 'WEBRTC_LP_UPDATE_PAGE_SHIELD',
  RUN_XRAY_ACTIVE_TAB: 'WEBRTC_LP_RUN_XRAY_ACTIVE_TAB',
  RECORD_DIAGNOSTIC: 'WEBRTC_LP_RECORD_DIAGNOSTIC',
  VERIFY_NOW: 'WEBRTC_LP_VERIFY_NOW',
  CLEAR_LOGS: 'WEBRTC_LP_CLEAR_LOGS'
};

async function handleInstallOrUpdate(details) {
  const reason = details?.reason || 'install';
  const settings = await loadSettings();

  if (reason === 'install') {
    await saveSettings({
      installedAt: settings.installedAt || Date.now()
    });
    await appendActivityLog('initialized', {
      profile: settings.activeProfile,
      message: 'Extension installed with Balanced default protection.'
    });
    await applyConfiguredProtection('install');
    await syncPageShieldRegistration(settings);
    return;
  }

  // On extension update or browser update: verify and restore silently — NEVER open tabs unexpectedly
  await appendActivityLog('extension_updated', {
    profile: settings.activeProfile,
    message: `Lifecycle event (${reason}) verified silently.`
  });
  await verifyAndRecoverProtection(reason);
  await syncPageShieldRegistration(settings);
}

export function initLifecycle() {
  if (lifecycleInitialized) {
    return;
  }
  lifecycleInitialized = true;

  const api = getApiRoot();
  initSettingsMonitor();

  if (api?.runtime?.onInstalled?.addListener) {
    api.runtime.onInstalled.addListener((details) => {
      handleInstallOrUpdate(details).catch(() => {});
    });
  }

  if (api?.runtime?.onStartup?.addListener) {
    api.runtime.onStartup.addListener(() => {
      verifyAndRecoverProtection('startup').catch(() => {});
      loadSettings().then((s) => syncPageShieldRegistration(s)).catch(() => {});
    });
  }

  if (api?.runtime?.onMessage?.addListener) {
    api.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (!message || typeof message.type !== 'string') {
        return false;
      }

      const handle = async () => {
        switch (message.type) {
          case MESSAGE_TYPES.GET_STATE:
            return getFullState();
          case MESSAGE_TYPES.SET_PROFILE:
            return updateProtectionProfile(message.activeProfile, message.customPolicy);
          case MESSAGE_TYPES.SET_ENABLED:
            return setProtectionEnabled(message.enabled);
          case MESSAGE_TYPES.SET_NETWORK_CONTEXT:
            return setNetworkContext(message.networkContext);
          case MESSAGE_TYPES.SET_HARDENING:
            return setHardeningPreference(message.key, message.disabled);
          case MESSAGE_TYPES.ACTIVATE_LOCKDOWN:
            return activateLockdownMode();
          case MESSAGE_TYPES.SET_AUTO_RECOVER:
            return setAutoRecoverEnabled(message.autoRecover);
          case MESSAGE_TYPES.SET_PREFERENCES:
            return setUserPreferences(message.preferences || {});
          case MESSAGE_TYPES.SET_CUSTOM_STUN:
            return setCustomStunServer(message.customStunServer);
          case MESSAGE_TYPES.IMPORT_SETTINGS:
            return importSettingsBundle(message.bundle);
          case MESSAGE_TYPES.UPDATE_PAGE_SHIELD:
            return updatePageShield(message.pageShield || {});
          case MESSAGE_TYPES.RUN_XRAY_ACTIVE_TAB:
            return triggerActiveTabXray(message.options || {});
          case MESSAGE_TYPES.RECORD_DIAGNOSTIC:
            return recordDiagnosticEvent(message.summary || {});
          case MESSAGE_TYPES.VERIFY_NOW:
            return verifyAndRecoverProtection('manual_verify');
          case MESSAGE_TYPES.CLEAR_LOGS:
            return resetActivityLogs();
          default:
            return { error: `Unknown message type: ${message.type}` };
        }
      };

      handle()
        .then((payload) => sendResponse({ ok: true, data: payload }))
        .catch((err) => sendResponse({ ok: false, error: err?.message || String(err) }));

      return true;
    });
  }

  // Ensure badge and state are synchronized when service worker wakes up
  verifyAndRecoverProtection('worker_boot').catch(() => {});
  loadSettings().then((s) => syncPageShieldRegistration(s)).catch(() => {});
}
