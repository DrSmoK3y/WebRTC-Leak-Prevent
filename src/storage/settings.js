import { POLICY_VALUES, getApiRoot } from '../core/capabilities.js';
import { PROFILE_IDS, mapLegacyPolicyToProfile } from '../profiles/protection-profiles.js';

export const SETTINGS_SCHEMA_VERSION = 2;

export const DEFAULT_SETTINGS = {
  schemaVersion: SETTINGS_SCHEMA_VERSION,
  enabled: true,
  activeProfile: PROFILE_IDS.BALANCED,
  customPolicy: POLICY_VALUES.DEFAULT_PUBLIC_ONLY,
  networkContext: 'system_vpn', // 'system_vpn' | 'browser_proxy' | 'direct'
  autoRecover: true,
  notifyOnExternalChange: true,
  theme: 'light',
  customStunServer: '',
  hardening: {
    networkPredictionDisabled: false,
    hyperlinkAuditingDisabled: false,
    referrersDisabled: false,
    alternateErrorPagesDisabled: false,
    searchSuggestDisabled: false
  },
  pageShield: {
    enabled: false,
    blockPopups: true,
    blockHistoryTrap: true,
    blockClipboardHijack: true,
    xrayHighlightOverlays: true,
    neutralizeHiddenOverlays: false
  },
  installedAt: null,
  lastCheckedAt: null,
  lastVerifiedState: null
};

function getStorageLocal() {
  const api = getApiRoot();
  return api?.storage?.local || null;
}

export function storageGet(keys) {
  return new Promise((resolve) => {
    const storage = getStorageLocal();
    if (!storage) {
      resolve({});
      return;
    }

    try {
      const maybePromise = storage.get(keys, (items) => {
        resolve(items || {});
      });
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then((items) => resolve(items || {})).catch(() => resolve({}));
      }
    } catch {
      resolve({});
    }
  });
}

export function storageSet(items) {
  return new Promise((resolve) => {
    const storage = getStorageLocal();
    if (!storage) {
      resolve(false);
      return;
    }

    try {
      const maybePromise = storage.set(items, () => {
        resolve(true);
      });
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then(() => resolve(true)).catch(() => resolve(false));
      }
    } catch {
      resolve(false);
    }
  });
}

export async function loadSettings() {
  const raw = await storageGet(null);

  if (raw && raw.schemaVersion === SETTINGS_SCHEMA_VERSION) {
    return {
      ...DEFAULT_SETTINGS,
      ...raw,
      hardening: {
        ...DEFAULT_SETTINGS.hardening,
        ...(raw.hardening || {})
      },
      pageShield: {
        ...DEFAULT_SETTINGS.pageShield,
        ...(raw.pageShield || {})
      }
    };
  }

  // Migrate v1 storage (`rtcIPHandling`) without losing user preference
  if (raw && typeof raw.rtcIPHandling === 'string') {
    const mapped = mapLegacyPolicyToProfile(raw.rtcIPHandling);
    const migrated = {
      ...DEFAULT_SETTINGS,
      ...mapped,
      enabled: raw.rtcIPHandling !== POLICY_VALUES.DEFAULT,
      installedAt: raw.installedAt || Date.now()
    };
    await saveSettings(migrated);
    return migrated;
  }

  return {
    ...DEFAULT_SETTINGS,
    hardening: { ...DEFAULT_SETTINGS.hardening },
    pageShield: { ...DEFAULT_SETTINGS.pageShield }
  };
}

export async function saveSettings(partialOrFull) {
  const current = await storageGet([
    'schemaVersion',
    'enabled',
    'activeProfile',
    'customPolicy',
    'networkContext',
    'autoRecover',
    'notifyOnExternalChange',
    'theme',
    'customStunServer',
    'hardening',
    'pageShield',
    'installedAt',
    'lastCheckedAt',
    'lastVerifiedState'
  ]);
  const next = {
    ...DEFAULT_SETTINGS,
    ...current,
    ...partialOrFull,
    hardening: {
      ...DEFAULT_SETTINGS.hardening,
      ...(current?.hardening || {}),
      ...(partialOrFull?.hardening || {})
    },
    pageShield: {
      ...DEFAULT_SETTINGS.pageShield,
      ...(current?.pageShield || {}),
      ...(partialOrFull?.pageShield || {})
    },
    schemaVersion: SETTINGS_SCHEMA_VERSION
  };

  // Keep legacy key synced for compatibility
  const legacyPolicy =
    next.enabled === false
      ? POLICY_VALUES.DEFAULT
      : next.activeProfile === PROFILE_IDS.CUSTOM
        ? next.customPolicy
        : next.activeProfile === PROFILE_IDS.STRICT
          ? POLICY_VALUES.DISABLE_NON_PROXIED_UDP
          : next.activeProfile === PROFILE_IDS.PROXY_ONLY
            ? POLICY_VALUES.PROXY_ONLY
            : POLICY_VALUES.DEFAULT_PUBLIC_ONLY;

  await storageSet({
    ...next,
    rtcIPHandling: legacyPolicy
  });

  return next;
}
