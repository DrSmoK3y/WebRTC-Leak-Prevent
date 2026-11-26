/* Isolated-world config bridge for Page Trap Shield (zero network requests) */
(function () {
  const EVENT_NAME = 'webrtc-lp-shield-config';

  function dispatchConfig(cfg) {
    if (!cfg || typeof cfg !== 'object') return;
    try {
      document.dispatchEvent(
        new CustomEvent(EVENT_NAME, {
          detail: JSON.stringify({
            enabled: Boolean(cfg.enabled),
            blockPopups: cfg.blockPopups !== false,
            blockHistoryTrap: cfg.blockHistoryTrap !== false,
            blockClipboardHijack: cfg.blockClipboardHijack !== false
          })
        })
      );
    } catch {
      // Ignore dispatch errors
    }
  }

  try {
    chrome.storage.local.get(['pageShield'], (res) => {
      if (res?.pageShield) {
        dispatchConfig(res.pageShield);
      }
    });

    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === 'local' && changes?.pageShield?.newValue) {
        dispatchConfig(changes.pageShield.newValue);
      }
    });
  } catch {
    // Ignore when storage API unavailable
  }
})();
