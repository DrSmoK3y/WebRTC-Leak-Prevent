import { POLICY_VALUES, detectCapabilities, isPolicySupported } from '../core/capabilities.js';

export const PROFILE_IDS = {
  BALANCED: 'balanced',
  STRICT: 'strict',
  PROXY_ONLY: 'proxy_only',
  CUSTOM: 'custom',
  EMERGENCY_DISABLE: 'emergency_disable'
};

export const PROTECTION_PROFILES = {
  [PROFILE_IDS.BALANCED]: {
    id: PROFILE_IDS.BALANCED,
    name: 'Balanced Protection',
    shortLabel: 'Balanced',
    recommended: true,
    policy: POLICY_VALUES.DEFAULT_PUBLIC_ONLY,
    disablesPeerConnection: false,
    description:
      'Routes WebRTC via the default public interface only, restricting local/private IP exposure while keeping normal WebRTC calls compatible.'
  },
  [PROFILE_IDS.STRICT]: {
    id: PROFILE_IDS.STRICT,
    name: 'Strict Protection',
    shortLabel: 'Strict',
    recommended: false,
    policy: POLICY_VALUES.DISABLE_NON_PROXIED_UDP,
    disablesPeerConnection: false,
    description:
      'Blocks non-proxied UDP traffic and only allows WebRTC over supported UDP proxies. May break video or voice calls.'
  },
  [PROFILE_IDS.PROXY_ONLY]: {
    id: PROFILE_IDS.PROXY_ONLY,
    name: 'Proxy Only (Firefox)',
    shortLabel: 'Proxy Only',
    recommended: false,
    policy: POLICY_VALUES.PROXY_ONLY,
    disablesPeerConnection: false,
    firefoxOnly: true,
    description:
      'Restricts WebRTC to proxy-compatible routes only. Supported on Mozilla Firefox.'
  },
  [PROFILE_IDS.CUSTOM]: {
    id: PROFILE_IDS.CUSTOM,
    name: 'Custom Protection',
    shortLabel: 'Custom',
    recommended: false,
    policy: null,
    disablesPeerConnection: false,
    description:
      'Manually select any browser-supported WebRTC IP handling policy.'
  },
  [PROFILE_IDS.EMERGENCY_DISABLE]: {
    id: PROFILE_IDS.EMERGENCY_DISABLE,
    name: 'Emergency WebRTC Disable',
    shortLabel: 'WebRTC Off',
    recommended: false,
    policy: POLICY_VALUES.DISABLE_NON_PROXIED_UDP,
    disablesPeerConnection: true,
    requiresCapability: 'peerConnectionDisableSupported',
    description:
      'Disables RTCPeerConnection where supported by the browser API. Stops WebRTC video and voice calls.'
  }
};

export const POLICY_LABELS = {
  [POLICY_VALUES.DEFAULT_PUBLIC_ONLY]: 'Use the default public interface only',
  [POLICY_VALUES.DISABLE_NON_PROXIED_UDP]: 'Disable non-proxied UDP (force proxy)',
  [POLICY_VALUES.DEFAULT_PUBLIC_AND_PRIVATE]: 'Use both public and private interfaces',
  [POLICY_VALUES.PROXY_ONLY]: 'Proxy only (Firefox)',
  [POLICY_VALUES.DEFAULT]: 'Browser default (unrestricted)'
};

export function getProfileById(profileId) {
  return PROTECTION_PROFILES[profileId] || PROTECTION_PROFILES[PROFILE_IDS.BALANCED];
}

export function getAvailableProfiles(capabilities = detectCapabilities()) {
  return Object.values(PROTECTION_PROFILES).filter((profile) => {
    if (profile.firefoxOnly && !capabilities.browser.isFirefox) {
      return false;
    }
    if (profile.requiresCapability && !capabilities[profile.requiresCapability]) {
      return false;
    }
    if (profile.policy && !isPolicySupported(profile.policy, capabilities)) {
      return false;
    }
    return true;
  });
}

export function resolvePolicyForProfile(
  profileId,
  customPolicy = POLICY_VALUES.DEFAULT_PUBLIC_ONLY,
  capabilities = detectCapabilities()
) {
  const profile = getProfileById(profileId);

  if (profile.id === PROFILE_IDS.CUSTOM) {
    if (isPolicySupported(customPolicy, capabilities)) {
      return {
        supported: true,
        policy: customPolicy,
        disablesPeerConnection: false,
        profile
      };
    }
    return {
      supported: false,
      policy: customPolicy,
      disablesPeerConnection: false,
      profile,
      reason: `Policy "${customPolicy}" is not supported in ${capabilities.browser.name}.`
    };
  }

  if (profile.firefoxOnly && !capabilities.browser.isFirefox) {
    return {
      supported: false,
      policy: profile.policy,
      disablesPeerConnection: false,
      profile,
      reason: `${profile.name} is only supported in Mozilla Firefox.`
    };
  }

  if (profile.requiresCapability && !capabilities[profile.requiresCapability]) {
    return {
      supported: false,
      policy: profile.policy,
      disablesPeerConnection: false,
      profile,
      reason: `${profile.name} is not supported by ${capabilities.browser.name}'s privacy API.`
    };
  }

  const supported = isPolicySupported(profile.policy, capabilities);
  return {
    supported,
    policy: profile.policy,
    disablesPeerConnection: Boolean(profile.disablesPeerConnection),
    profile,
    reason: supported ? null : `Policy "${profile.policy}" is not supported.`
  };
}

export function mapLegacyPolicyToProfile(legacyPolicy) {
  switch (legacyPolicy) {
    case POLICY_VALUES.DISABLE_NON_PROXIED_UDP:
      return {
        activeProfile: PROFILE_IDS.STRICT,
        customPolicy: POLICY_VALUES.DISABLE_NON_PROXIED_UDP
      };
    case POLICY_VALUES.PROXY_ONLY:
      return {
        activeProfile: PROFILE_IDS.PROXY_ONLY,
        customPolicy: POLICY_VALUES.DEFAULT_PUBLIC_ONLY
      };
    case POLICY_VALUES.DEFAULT_PUBLIC_AND_PRIVATE:
      return {
        activeProfile: PROFILE_IDS.CUSTOM,
        customPolicy: POLICY_VALUES.DEFAULT_PUBLIC_AND_PRIVATE
      };
    case POLICY_VALUES.DEFAULT_PUBLIC_ONLY:
    default:
      return {
        activeProfile: PROFILE_IDS.BALANCED,
        customPolicy: POLICY_VALUES.DEFAULT_PUBLIC_ONLY
      };
  }
}
