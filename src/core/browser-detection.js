/**
 * Browser and runtime environment detection.
 * Works in MV3 service workers, extension pages, and preview environments.
 */

export function isExtensionContext() {
  return (
    typeof chrome !== 'undefined' &&
    Boolean(chrome.runtime && chrome.runtime.id)
  );
}

export function detectBrowser() {
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent || '' : '';

  let family = 'unknown';
  let name = 'Unknown Browser';

  if (/Firefox\//i.test(ua) && !/Seamonkey\//i.test(ua)) {
    family = 'firefox';
    name = 'Mozilla Firefox';
  } else if (/Edg\//i.test(ua) || /EdgA\//i.test(ua) || /EdgiOS\//i.test(ua)) {
    family = 'edge';
    name = 'Microsoft Edge';
  } else if (/OPR\//i.test(ua) || /Opera\//i.test(ua)) {
    family = 'opera';
    name = 'Opera';
  } else if (
    (typeof navigator !== 'undefined' && navigator.brave) ||
    /Brave\//i.test(ua)
  ) {
    family = 'brave';
    name = 'Brave';
  } else if (/Chrome\//i.test(ua) || /Chromium\//i.test(ua)) {
    family = 'chrome';
    name = /Chromium\//i.test(ua) ? 'Chromium' : 'Google Chrome';
  }

  const isFirefox = family === 'firefox';
  const isChromium =
    family === 'chrome' ||
    family === 'edge' ||
    family === 'brave' ||
    family === 'opera';

  return {
    family,
    name,
    isFirefox,
    isChromium,
    isExtension: isExtensionContext()
  };
}
