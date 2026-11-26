import { detectBrowser } from './browser-detection.js';
import { detectCapabilities, getApiRoot } from './capabilities.js';

/**
 * Cross-browser adapter unifying WebExtensions (`browser.*`) and
 * Chromium MV3 (`chrome.*`) API differences.
 */
export async function getRuntimeBrowserInfo() {
  const detected = detectBrowser();
  const api = getApiRoot();

  if (typeof api?.runtime?.getBrowserInfo === 'function') {
    try {
      const info = await api.runtime.getBrowserInfo();
      return {
        ...detected,
        vendor: info?.vendor || null,
        version: info?.version || null,
        buildID: info?.buildID || null
      };
    } catch {
      return detected;
    }
  }

  return detected;
}

export function getBrowserSupportMatrix(capabilities = detectCapabilities()) {
  const isFirefox = capabilities.browser.isFirefox;
  return {
    browserFamily: capabilities.browser.family,
    browserName: capabilities.browser.name,
    supportsProxyOnlyPolicy: isFirefox,
    supportsPeerConnectionDisable: capabilities.peerConnectionDisableSupported,
    supportsActionBadge: capabilities.actionBadgeSupported,
    supportsPolicyChangeEvents: capabilities.policyChangeEventsSupported,
    supportsIncognitoCheck: capabilities.incognitoCheckSupported
  };
}
