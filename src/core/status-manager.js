import { POLICY_VALUES, getApiRoot } from './capabilities.js';
import { PROFILE_IDS, resolvePolicyForProfile } from '../profiles/protection-profiles.js';

export const PROTECTION_STATUS = {
  PROTECTED: 'protected',
  LIMITED: 'limited',
  CONFLICT: 'conflict',
  DISABLED: 'disabled',
  UNSUPPORTED: 'unsupported'
};

export const STATUS_META = {
  [PROTECTION_STATUS.PROTECTED]: {
    label: 'Protected',
    badgeText: 'ON',
    badgeColor: '#16a34a',
    description: 'Configured WebRTC privacy policy is active and controlled by this extension.'
  },
  [PROTECTION_STATUS.LIMITED]: {
    label: 'Limited',
    badgeText: 'LIM',
    badgeColor: '#ca8a04',
    description: 'Protection is active, but restrictions or partial exposure remain.'
  },
  [PROTECTION_STATUS.CONFLICT]: {
    label: 'Conflict',
    badgeText: '!',
    badgeColor: '#dc2626',
    description: 'Another extension or browser policy controls your WebRTC privacy setting.'
  },
  [PROTECTION_STATUS.DISABLED]: {
    label: 'Disabled',
    badgeText: 'OFF',
    badgeColor: '#dc2626',
    description: 'WebRTC leak protection is currently disabled.'
  },
  [PROTECTION_STATUS.UNSUPPORTED]: {
    label: 'Unsupported',
    badgeText: 'N/A',
    badgeColor: '#6b7280',
    description: 'This browser does not support the required WebRTC privacy API.'
  }
};

export function evaluateProtectionStatus({
  settings,
  effectivePolicy,
  capabilities,
  incognitoAllowed,
  tamperLoopDetected = false
}) {
  if (!capabilities.webRTCIPHandlingSupported || !effectivePolicy?.supported) {
    return {
      status: PROTECTION_STATUS.UNSUPPORTED,
      ...STATUS_META[PROTECTION_STATUS.UNSUPPORTED],
      reasons: [effectivePolicy?.error || 'WebRTC privacy API is unavailable in this browser.'],
      expectedPolicy: null
    };
  }

  const reasons = [];

  if (tamperLoopDetected) {
    return {
      status: PROTECTION_STATUS.CONFLICT,
      ...STATUS_META[PROTECTION_STATUS.CONFLICT],
      reasons: [
        'Rapid external policy resets detected. Auto-recovery was paused to prevent a loop with another extension or script.'
      ],
      expectedPolicy: null
    };
  }

  if (effectivePolicy.controlledByOther) {
    return {
      status: PROTECTION_STATUS.CONFLICT,
      ...STATUS_META[PROTECTION_STATUS.CONFLICT],
      reasons: ['Another browser extension currently controls WebRTC IP handling.'],
      expectedPolicy: null
    };
  }

  if (effectivePolicy.managedByPolicy) {
    return {
      status: PROTECTION_STATUS.CONFLICT,
      ...STATUS_META[PROTECTION_STATUS.CONFLICT],
      reasons: ['Browser or enterprise administrator policy controls WebRTC IP handling.'],
      expectedPolicy: null
    };
  }

  if (!settings.enabled) {
    return {
      status: PROTECTION_STATUS.DISABLED,
      ...STATUS_META[PROTECTION_STATUS.DISABLED],
      reasons: ['Protection is turned off by user settings.'],
      expectedPolicy: POLICY_VALUES.DEFAULT
    };
  }

  const resolved = resolvePolicyForProfile(
    settings.activeProfile,
    settings.customPolicy,
    capabilities
  );

  if (!resolved.supported) {
    return {
      status: PROTECTION_STATUS.UNSUPPORTED,
      ...STATUS_META[PROTECTION_STATUS.UNSUPPORTED],
      reasons: [resolved.reason || 'Selected profile is unsupported on this browser.'],
      expectedPolicy: resolved.policy
    };
  }

  if (effectivePolicy.value === POLICY_VALUES.DEFAULT) {
    return {
      status: PROTECTION_STATUS.DISABLED,
      ...STATUS_META[PROTECTION_STATUS.DISABLED],
      reasons: ['Browser WebRTC IP handling policy is set to unrestricted default.'],
      expectedPolicy: resolved.policy
    };
  }

  if (effectivePolicy.value !== resolved.policy || !effectivePolicy.controlledByThisExtension) {
    reasons.push(
      `Expected policy "${resolved.policy}" controlled by this extension, but found "${effectivePolicy.value}" (${effectivePolicy.levelOfControl || 'unknown'}).`
    );
    return {
      status: PROTECTION_STATUS.LIMITED,
      ...STATUS_META[PROTECTION_STATUS.LIMITED],
      reasons,
      expectedPolicy: resolved.policy
    };
  }

  if (
    settings.networkContext === 'browser_proxy' &&
    (effectivePolicy.value === POLICY_VALUES.DEFAULT_PUBLIC_ONLY ||
      effectivePolicy.value === POLICY_VALUES.DEFAULT_PUBLIC_AND_PRIVATE)
  ) {
    reasons.push(
      'Browser Proxy / Extension VPN mode is selected, but Balanced policy still routes WebRTC UDP over the OS public adapter. Switch to Strict (disable_non_proxied_udp) to prevent ISP IP leaks.'
    );
  }

  if (effectivePolicy.value === POLICY_VALUES.DEFAULT_PUBLIC_AND_PRIVATE) {
    reasons.push('Private/local network interfaces remain exposed under this custom policy.');
  }

  if (incognitoAllowed === false) {
    reasons.push('Incognito protection is disabled. Allow this extension in Incognito/Private windows for coverage there.');
  }

  if (
    settings.activeProfile === PROFILE_IDS.EMERGENCY_DISABLE &&
    capabilities.peerConnectionDisableSupported &&
    effectivePolicy.peerConnectionEnabled !== false
  ) {
    reasons.push('RTCPeerConnection could not be fully disabled.');
  }

  if (reasons.length > 0) {
    return {
      status: PROTECTION_STATUS.LIMITED,
      ...STATUS_META[PROTECTION_STATUS.LIMITED],
      reasons,
      expectedPolicy: resolved.policy
    };
  }

  return {
    status: PROTECTION_STATUS.PROTECTED,
    ...STATUS_META[PROTECTION_STATUS.PROTECTED],
    reasons: [],
    expectedPolicy: resolved.policy
  };
}

export async function updateActionBadge(evaluatedStatus, profileName = '') {
  const api = getApiRoot();
  if (!api?.action?.setBadgeText) {
    return;
  }

  try {
    await api.action.setBadgeText({ text: evaluatedStatus.badgeText || '' });
    if (api.action.setBadgeBackgroundColor) {
      await api.action.setBadgeBackgroundColor({
        color: evaluatedStatus.badgeColor || '#6b7280'
      });
    }
    if (api.action.setBadgeTextColor) {
      await api.action.setBadgeTextColor({ color: '#ffffff' }).catch(() => {});
    }
    if (api.action.setTitle) {
      const profileSuffix = profileName ? ` (${profileName})` : '';
      await api.action.setTitle({
        title: `WebRTC Leak Prevent — ${evaluatedStatus.label}${profileSuffix}: ${evaluatedStatus.description}`
      });
    }
  } catch {
    // Ignore badge API errors in environments with partial action support
  }
}
