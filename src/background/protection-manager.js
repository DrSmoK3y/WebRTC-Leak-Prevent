import { detectCapabilities } from '../core/capabilities.js';
import {
  applyPolicy,
  checkIncognitoAccess,
  clearManagedPolicy,
  readEffectivePolicy
} from '../core/policy-engine.js';
import {
  HARDENING_CONTROLS,
  applyHardeningSettings,
  readHardeningStates
} from '../core/privacy-hardening.js';
import {
  PROTECTION_STATUS,
  evaluateProtectionStatus,
  updateActionBadge
} from '../core/status-manager.js';
import {
  PROFILE_IDS,
  getAvailableProfiles,
  getProfileById,
  resolvePolicyForProfile
} from '../profiles/protection-profiles.js';
import { appendActivityLog, clearActivityLog, getActivityLog } from '../storage/activity-log.js';
import { loadSettings, saveSettings } from '../storage/settings.js';
import {
  getPageShieldStatus,
  runXrayOnActiveTab,
  updatePageShieldSettings
} from './trap-shield-manager.js';

let operationQueue = Promise.resolve();
let suppressMonitorUntil = 0;
let externalChangeTimestamps = [];
let tamperLoopDetected = false;
const TAMPER_WINDOW_MS = 15000;
const TAMPER_MAX_RESETS = 3;

function enqueue(task) {
  const run = operationQueue.then(task, task);
  operationQueue = run.catch(() => {});
  return run;
}

export function isMonitorSuppressed() {
  return Date.now() < suppressMonitorUntil;
}

function suppressMonitorBriefly(ms = 600) {
  suppressMonitorUntil = Date.now() + ms;
}

function resetTamperBreaker() {
  externalChangeTimestamps = [];
  tamperLoopDetected = false;
}

function recordExternalChangeAndCheckLoop() {
  const now = Date.now();
  externalChangeTimestamps = externalChangeTimestamps.filter(
    (ts) => now - ts <= TAMPER_WINDOW_MS
  );
  externalChangeTimestamps.push(now);
  if (externalChangeTimestamps.length > TAMPER_MAX_RESETS) {
    tamperLoopDetected = true;
  }
  return tamperLoopDetected;
}

async function buildSnapshot(settings, effectivePolicy, capabilities, incognitoAllowed, extra = {}) {
  const evaluated = evaluateProtectionStatus({
    settings,
    effectivePolicy,
    capabilities,
    incognitoAllowed,
    tamperLoopDetected
  });

  const activeProfileObj = getProfileById(settings.activeProfile);
  await updateActionBadge(evaluated, settings.enabled ? activeProfileObj.shortLabel : 'Off');

  const hardeningStates = await readHardeningStates();
  const pageShieldState = await getPageShieldStatus(settings);

  const snapshot = {
    checkedAt: Date.now(),
    browser: capabilities.browser,
    capabilities,
    availableProfiles: getAvailableProfiles(capabilities),
    settings: {
      enabled: settings.enabled,
      activeProfile: settings.activeProfile,
      customPolicy: settings.customPolicy,
      networkContext: settings.networkContext || 'system_vpn',
      autoRecover: settings.autoRecover,
      notifyOnExternalChange: settings.notifyOnExternalChange !== false,
      theme: settings.theme === 'dark' ? 'dark' : 'light',
      customStunServer: settings.customStunServer || '',
      hardening: settings.hardening || {},
      pageShield: settings.pageShield || {},
      installedAt: settings.installedAt
    },
    effectivePolicy,
    hardeningStates,
    pageShieldState,
    tamperLoopDetected,
    incognitoAllowed,
    evaluation: evaluated,
    ...extra
  };

  await saveSettings({
    lastCheckedAt: snapshot.checkedAt,
    lastVerifiedState: {
      status: evaluated.status,
      label: evaluated.label,
      policy: effectivePolicy.value,
      levelOfControl: effectivePolicy.levelOfControl,
      checkedAt: snapshot.checkedAt
    }
  });

  return snapshot;
}

export function getFullState() {
  return enqueue(async () => {
    const settings = await loadSettings();
    const capabilities = detectCapabilities();
    const effectivePolicy = await readEffectivePolicy();
    const incognitoAllowed = await checkIncognitoAccess();
    const logs = await getActivityLog();
    const snapshot = await buildSnapshot(settings, effectivePolicy, capabilities, incognitoAllowed);
    return { ...snapshot, logs };
  });
}

export function applyConfiguredProtection(reason = 'manual') {
  return enqueue(async () => {
    const settings = await loadSettings();
    const capabilities = detectCapabilities();
    const incognitoAllowed = await checkIncognitoAccess();

    if (!settings.enabled) {
      suppressMonitorBriefly();
      const clearRes = await clearManagedPolicy();
      const snapshot = await buildSnapshot(
        settings,
        clearRes.effective,
        capabilities,
        incognitoAllowed
      );
      await appendActivityLog('protection_disabled', {
        status: snapshot.evaluation.status,
        message: clearRes.ok
          ? 'Protection disabled; extension relinquished policy control.'
          : clearRes.reason
      });
      return { ...snapshot, logs: await getActivityLog() };
    }

    const resolved = resolvePolicyForProfile(
      settings.activeProfile,
      settings.customPolicy,
      capabilities
    );

    if (!resolved.supported) {
      const effectivePolicy = await readEffectivePolicy();
      const snapshot = await buildSnapshot(
        settings,
        effectivePolicy,
        capabilities,
        incognitoAllowed
      );
      await appendActivityLog('unsupported_profile', {
        status: snapshot.evaluation.status,
        profile: settings.activeProfile,
        policy: resolved.policy,
        message: resolved.reason
      });
      return { ...snapshot, logs: await getActivityLog() };
    }

    suppressMonitorBriefly();
    const applyRes = await applyPolicy(resolved.policy, {
      disablesPeerConnection: resolved.disablesPeerConnection
    });

    await applyHardeningSettings(settings.hardening);

    const snapshot = await buildSnapshot(
      settings,
      applyRes.effective,
      capabilities,
      incognitoAllowed,
      { lastApplyError: applyRes.ok ? null : applyRes.reason }
    );

    const eventName =
      snapshot.evaluation.status === PROTECTION_STATUS.CONFLICT
        ? 'conflict_detected'
        : reason === 'lockdown'
          ? 'lockdown_activated'
          : reason === 'auto_recover'
            ? 'auto_recovered'
            : reason === 'startup'
              ? 'startup_verified'
              : 'profile_applied';

    await appendActivityLog(eventName, {
      status: snapshot.evaluation.status,
      profile: settings.activeProfile,
      policy: applyRes.effective?.value || resolved.policy,
      message: applyRes.ok
        ? `${resolved.profile.name} verified (${resolved.policy}).`
        : applyRes.reason
    });

    return { ...snapshot, logs: await getActivityLog() };
  });
}

export function verifyAndRecoverProtection(reason = 'startup') {
  return enqueue(async () => {
    if (reason === 'manual_verify') {
      resetTamperBreaker();
    }

    let loopTripped = false;
    if (reason === 'external_change') {
      loopTripped = recordExternalChangeAndCheckLoop();
    }

    const settings = await loadSettings();
    const capabilities = detectCapabilities();
    const effectivePolicy = await readEffectivePolicy();
    const incognitoAllowed = await checkIncognitoAccess();

    const preEval = evaluateProtectionStatus({
      settings,
      effectivePolicy,
      capabilities,
      incognitoAllowed,
      tamperLoopDetected
    });

    const resolved = resolvePolicyForProfile(
      settings.activeProfile,
      settings.customPolicy,
      capabilities
    );

    const needsRecovery =
      !tamperLoopDetected &&
      settings.enabled &&
      settings.autoRecover &&
      resolved.supported &&
      effectivePolicy.controllableByThisExtension &&
      (effectivePolicy.value !== resolved.policy || !effectivePolicy.controlledByThisExtension);

    if (needsRecovery) {
      suppressMonitorBriefly();
      const applyRes = await applyPolicy(resolved.policy, {
        disablesPeerConnection: resolved.disablesPeerConnection
      });
      const snapshot = await buildSnapshot(
        settings,
        applyRes.effective,
        capabilities,
        incognitoAllowed,
        { recovered: applyRes.ok }
      );

      await appendActivityLog(applyRes.ok ? 'auto_recovered' : 'recovery_failed', {
        status: snapshot.evaluation.status,
        profile: settings.activeProfile,
        policy: applyRes.effective?.value || resolved.policy,
        message: applyRes.ok
          ? `Restored ${resolved.profile.name} (${resolved.policy}) during ${reason}.`
          : applyRes.reason
      });

      return { ...snapshot, logs: await getActivityLog() };
    }

    const snapshot = await buildSnapshot(settings, effectivePolicy, capabilities, incognitoAllowed);

    if (loopTripped) {
      await appendActivityLog('tamper_loop_detected', {
        status: snapshot.evaluation.status,
        profile: settings.activeProfile,
        policy: effectivePolicy.value,
        message: 'Auto-recovery paused after >3 external resets within 15 seconds.'
      });
    } else if (reason === 'startup' || reason === 'external_change') {
      const eventName =
        preEval.status === PROTECTION_STATUS.CONFLICT
          ? 'conflict_detected'
          : reason === 'external_change'
            ? 'external_change_detected'
            : 'startup_verified';

      await appendActivityLog(eventName, {
        status: snapshot.evaluation.status,
        profile: settings.activeProfile,
        policy: effectivePolicy.value,
        message:
          snapshot.evaluation.reasons[0] ||
          `Verified ${snapshot.evaluation.label} (${effectivePolicy.value || 'none'}).`
      });
    }

    return { ...snapshot, logs: await getActivityLog() };
  });
}

export async function updateProtectionProfile(activeProfile, customPolicy) {
  resetTamperBreaker();
  const current = await loadSettings();
  await saveSettings({
    enabled: true,
    activeProfile,
    customPolicy: customPolicy || current.customPolicy
  });
  return applyConfiguredProtection('profile_change');
}

export async function setProtectionEnabled(enabled) {
  resetTamperBreaker();
  await saveSettings({ enabled: Boolean(enabled) });
  return applyConfiguredProtection(enabled ? 'enabled' : 'disabled');
}

export async function setAutoRecoverEnabled(autoRecover) {
  await saveSettings({ autoRecover: Boolean(autoRecover) });
  return getFullState();
}

export async function setNetworkContext(networkContext) {
  const allowed = ['system_vpn', 'browser_proxy', 'direct'];
  const valid = allowed.includes(networkContext) ? networkContext : 'system_vpn';
  await saveSettings({ networkContext: valid });
  await appendActivityLog('network_context_changed', {
    message: `Network context set to ${valid}.`
  });
  return getFullState();
}

export async function setHardeningPreference(key, disabled) {
  const validKeys = HARDENING_CONTROLS.map((c) => c.key);
  if (!validKeys.includes(key)) {
    return getFullState();
  }
  const current = await loadSettings();
  const nextHardening = {
    ...(current.hardening || {}),
    [key]: Boolean(disabled)
  };
  await saveSettings({ hardening: nextHardening });
  await applyHardeningSettings(nextHardening);
  await appendActivityLog('hardening_updated', {
    message: `${key} set to ${Boolean(disabled) ? 'enabled' : 'default'}.`
  });
  return getFullState();
}

export async function activateLockdownMode() {
  resetTamperBreaker();
  const capabilities = detectCapabilities();
  const targetProfile = capabilities.peerConnectionDisableSupported
    ? PROFILE_IDS.EMERGENCY_DISABLE
    : PROFILE_IDS.STRICT;

  const allHardening = {};
  for (const ctrl of HARDENING_CONTROLS) {
    allHardening[ctrl.key] = true;
  }

  await saveSettings({
    enabled: true,
    activeProfile: targetProfile,
    hardening: allHardening
  });

  return applyConfiguredProtection('lockdown');
}

export async function resetActivityLogs() {
  await clearActivityLog();
  return getFullState();
}

export async function updatePageShield(partial = {}) {
  await updatePageShieldSettings(partial);
  return getFullState();
}

export async function triggerActiveTabXray(options = {}) {
  return runXrayOnActiveTab(options);
}

export async function setCustomStunServer(customStunServer) {
  await saveSettings({ customStunServer: (customStunServer || '').trim() });
  return getFullState();
}

export async function recordDiagnosticEvent({ mode, counts, gatheringState }) {
  const c = counts || {};
  const eventName = mode === 'remote_stun' ? 'diagnostic_remote_stun' : 'diagnostic_local';
  const summaryParts = [
    `state=${gatheringState || 'complete'}`,
    `host=${c.host || 0}`,
    `mdns=${c.mdns || 0}`,
    `srflx=${c.srflx || 0}`,
    `relay=${c.relay || 0}`
  ];
  await appendActivityLog(eventName, {
    message: `Diagnostic run (${summaryParts.join(', ')}).`
  });
  return getFullState();
}

export async function setUserPreferences(prefs = {}) {
  const next = {};
  if (typeof prefs.autoRecover === 'boolean') {
    next.autoRecover = prefs.autoRecover;
  }
  if (typeof prefs.notifyOnExternalChange === 'boolean') {
    next.notifyOnExternalChange = prefs.notifyOnExternalChange;
  }
  if (prefs.theme === 'light' || prefs.theme === 'dark') {
    next.theme = prefs.theme;
  }
  if (Object.keys(next).length > 0) {
    await saveSettings(next);
  }
  return getFullState();
}

export async function importSettingsBundle(bundle) {
  if (!bundle || typeof bundle !== 'object') {
    throw new Error('Invalid settings file: expected a JSON object.');
  }
  const source = bundle.settings && typeof bundle.settings === 'object' ? bundle.settings : bundle;
  const capabilities = detectCapabilities();
  const validProfileIds = getAvailableProfiles(capabilities).map((p) => p.id);

  const updates = {};
  if (typeof source.enabled === 'boolean') {
    updates.enabled = source.enabled;
  }
  if (typeof source.activeProfile === 'string' && validProfileIds.includes(source.activeProfile)) {
    updates.activeProfile = source.activeProfile;
  }
  if (
    typeof source.customPolicy === 'string' &&
    capabilities.supportedPolicies.includes(source.customPolicy)
  ) {
    updates.customPolicy = source.customPolicy;
  }
  if (['system_vpn', 'browser_proxy', 'direct'].includes(source.networkContext)) {
    updates.networkContext = source.networkContext;
  }
  if (typeof source.autoRecover === 'boolean') {
    updates.autoRecover = source.autoRecover;
  }
  if (typeof source.notifyOnExternalChange === 'boolean') {
    updates.notifyOnExternalChange = source.notifyOnExternalChange;
  }
  if (source.theme === 'light' || source.theme === 'dark') {
    updates.theme = source.theme;
  }
  if (typeof source.customStunServer === 'string') {
    const trimmed = source.customStunServer.trim();
    if (!trimmed || /^stuns?:[a-zA-Z0-9.-]+(:\d{1,5})?$/i.test(trimmed)) {
      updates.customStunServer = trimmed;
    }
  }
  if (source.hardening && typeof source.hardening === 'object') {
    const cleanHardening = {};
    for (const ctrl of HARDENING_CONTROLS) {
      if (typeof source.hardening[ctrl.key] === 'boolean') {
        cleanHardening[ctrl.key] = source.hardening[ctrl.key];
      }
    }
    updates.hardening = cleanHardening;
  }
  if (source.pageShield && typeof source.pageShield === 'object') {
    const shieldKeys = [
      'enabled',
      'blockPopups',
      'blockHistoryTrap',
      'blockClipboardHijack',
      'xrayHighlightOverlays',
      'neutralizeHiddenOverlays'
    ];
    const cleanShield = {};
    for (const k of shieldKeys) {
      if (typeof source.pageShield[k] === 'boolean') {
        cleanShield[k] = source.pageShield[k];
      }
    }
    updates.pageShield = cleanShield;
  }

  await saveSettings(updates);
  await appendActivityLog('settings_imported', {
    profile: updates.activeProfile || null,
    message: 'Imported verified local settings configuration.'
  });
  return applyConfiguredProtection('import');
}
