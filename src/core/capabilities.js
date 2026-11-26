import { detectBrowser } from './browser-detection.js';

/**
 * Known WebRTC IP handling policies across browsers.
 * 'proxy_only' is Firefox-only and must not be exposed on Chromium.
 */
export const POLICY_VALUES = {
  DEFAULT: 'default',
  DEFAULT_PUBLIC_AND_PRIVATE: 'default_public_and_private_interfaces',
  DEFAULT_PUBLIC_ONLY: 'default_public_interface_only',
  DISABLE_NON_PROXIED_UDP: 'disable_non_proxied_udp',
  PROXY_ONLY: 'proxy_only'
};

export function getApiRoot() {
  if (typeof browser !== 'undefined' && browser?.privacy?.network) {
    return browser;
  }
  if (typeof chrome !== 'undefined') {
    return chrome;
  }
  return null;
}

export function detectCapabilities() {
  const browserInfo = detectBrowser();
  const api = getApiRoot();

  const storageAvailable = Boolean(api?.storage?.local);
  const privacyNetwork = api?.privacy?.network || null;
  const privacyWebsites = api?.privacy?.websites || null;
  const privacyServices = api?.privacy?.services || null;

  const webRTCIPHandlingSupported = Boolean(privacyNetwork?.webRTCIPHandlingPolicy);
  const peerConnectionDisableSupported = Boolean(
    browserInfo.isFirefox && privacyNetwork?.peerConnectionEnabled
  );
  const actionBadgeSupported = Boolean(api?.action?.setBadgeText);
  const incognitoCheckSupported = Boolean(
    api?.extension?.isAllowedIncognitoAccess
  );
  const policyChangeEventsSupported = Boolean(
    privacyNetwork?.webRTCIPHandlingPolicy?.onChange?.addListener
  );

  const hardeningApis = {
    networkPrediction: Boolean(privacyNetwork?.networkPredictionEnabled),
    hyperlinkAuditing: Boolean(privacyWebsites?.hyperlinkAuditingEnabled),
    referrers: Boolean(privacyWebsites?.referrersEnabled),
    alternateErrorPages: Boolean(privacyServices?.alternateErrorPagesEnabled),
    searchSuggest: Boolean(privacyServices?.searchSuggestEnabled)
  };

  const supportedPolicies = [
    POLICY_VALUES.DEFAULT_PUBLIC_ONLY,
    POLICY_VALUES.DISABLE_NON_PROXIED_UDP,
    POLICY_VALUES.DEFAULT_PUBLIC_AND_PRIVATE,
    POLICY_VALUES.DEFAULT
  ];

  if (browserInfo.isFirefox) {
    supportedPolicies.push(POLICY_VALUES.PROXY_ONLY);
  }

  return {
    browser: browserInfo,
    storageAvailable,
    webRTCIPHandlingSupported,
    peerConnectionDisableSupported,
    actionBadgeSupported,
    incognitoCheckSupported,
    policyChangeEventsSupported,
    hardeningApis,
    supportedPolicies
  };
}

export function isPolicySupported(policyValue, capabilities = detectCapabilities()) {
  if (!capabilities.webRTCIPHandlingSupported) {
    return false;
  }
  return capabilities.supportedPolicies.includes(policyValue);
}
