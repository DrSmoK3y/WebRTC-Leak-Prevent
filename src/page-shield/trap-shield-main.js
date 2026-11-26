/* Page Trap Shield — runs in MAIN world when user enables optional Page Shield permissions */
(function () {
  if (typeof window === 'undefined' || window.__webrtcLPShieldInstalled) {
    return;
  }

  const state = {
    enabled: true,
    blockPopups: true,
    blockHistoryTrap: true,
    blockClipboardHijack: true,
    blockedCount: 0,
    recentEvents: [],
    inCopyEvent: false,
    pushTimestamps: []
  };

  const nativeOpen = window.open.bind(window);
  const nativeAnchorClick = HTMLAnchorElement.prototype.click;
  const nativeDispatchEvent = EventTarget.prototype.dispatchEvent;
  const nativeFormSubmit = HTMLFormElement.prototype.submit;
  const nativeFormRequestSubmit = HTMLFormElement.prototype.requestSubmit;
  const nativePushState = history.pushState.bind(history);
  const nativeClipboardWrite = navigator.clipboard?.writeText
    ? navigator.clipboard.writeText.bind(navigator.clipboard)
    : null;

  let toastHost = null;
  let toastRoot = null;

  function ensureToastContainer() {
    if (toastHost && document.documentElement.contains(toastHost)) {
      return toastRoot;
    }
    toastHost = document.createElement('div');
    toastHost.setAttribute('data-webrtc-lp-ui', '1');
    toastHost.style.position = 'fixed';
    toastHost.style.bottom = '16px';
    toastHost.style.right = '16px';
    toastHost.style.zIndex = '2147483647';
    toastHost.style.maxWidth = '380px';

    toastRoot = toastHost.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = `
      .toast-stack { display: flex; flex-direction: column; gap: 8px; font-family: system-ui, -apple-system, sans-serif; }
      .toast {
        background: #0f172a; color: #f8fafc; border: 1px solid #334155;
        border-radius: 8px; padding: 12px 14px; font-size: 13px; line-height: 1.4;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.25);
      }
      .title { font-weight: 700; margin-bottom: 4px; color: #f87171; }
      .url {
        word-break: break-all; font-family: ui-monospace, monospace; font-size: 11px;
        color: #cbd5e1; background: #1e293b; padding: 4px 6px; border-radius: 4px; margin: 6px 0;
      }
      .actions { display: flex; gap: 8px; margin-top: 8px; }
      button {
        padding: 5px 10px; border-radius: 5px; border: 1px solid #475569;
        background: #1e293b; color: #f8fafc; font-size: 12px; font-weight: 600; cursor: pointer;
      }
      button.allow { background: #16a34a; border-color: #16a34a; color: #ffffff; }
    `;
    const stack = document.createElement('div');
    stack.className = 'toast-stack';
    toastRoot.appendChild(style);
    toastRoot.appendChild(stack);
    (document.body || document.documentElement).appendChild(toastHost);
    return toastRoot;
  }

  function showBlockedToast({ title, detail, targetUrl, onAllow }) {
    // When running inside a nested iframe, delegate toast display to top window if same-origin
    if (window.top && window.top !== window) {
      try {
        if (window.top.__webrtcLPShield?.showToast) {
          window.top.__webrtcLPShield.showToast({ title, detail, targetUrl, onAllow });
          return;
        }
      } catch {
        // Cross-origin top frame: show inside current frame
      }
    }

    const root = ensureToastContainer();
    const stack = root.querySelector('.toast-stack');
    if (!stack) return;

    while (stack.children.length >= 3) {
      stack.firstChild.remove();
    }

    const card = document.createElement('div');
    card.className = 'toast';

    const titleEl = document.createElement('div');
    titleEl.className = 'title';
    titleEl.textContent = title;
    card.appendChild(titleEl);

    if (detail) {
      const detailEl = document.createElement('div');
      detailEl.textContent = detail;
      card.appendChild(detailEl);
    }

    if (targetUrl) {
      const urlEl = document.createElement('div');
      urlEl.className = 'url';
      urlEl.textContent = targetUrl;
      card.appendChild(urlEl);
    }

    const actions = document.createElement('div');
    actions.className = 'actions';

    if (typeof onAllow === 'function') {
      const allowBtn = document.createElement('button');
      allowBtn.type = 'button';
      allowBtn.className = 'allow';
      allowBtn.textContent = 'Open Anyway';
      allowBtn.addEventListener('click', () => {
        card.remove();
        onAllow();
      });
      actions.appendChild(allowBtn);
    }

    const dismissBtn = document.createElement('button');
    dismissBtn.type = 'button';
    dismissBtn.textContent = 'Block & Dismiss';
    dismissBtn.addEventListener('click', () => card.remove());
    actions.appendChild(dismissBtn);

    card.appendChild(actions);
    stack.appendChild(card);

    setTimeout(() => {
      if (card.parentNode) card.remove();
    }, 12000);
  }

  function recordTrapEvent(kind, detail) {
    state.blockedCount += 1;
    state.recentEvents.unshift({ timestamp: Date.now(), kind, detail });
    if (state.recentEvents.length > 25) state.recentEvents.length = 25;
  }

  function isSameOriginUrl(rawUrl) {
    if (!rawUrl || rawUrl === 'about:blank') return false;
    try {
      const parsed = new URL(rawUrl, window.location.href);
      return parsed.origin === window.location.origin;
    } catch {
      return false;
    }
  }

  function isHiddenOrOverlayAnchor(anchor) {
    if (!anchor) return false;
    const inDom = document.documentElement.contains(anchor);
    if (!inDom) return true;

    const rect = anchor.getBoundingClientRect();
    const cs = window.getComputedStyle(anchor);
    const opacity = Number(cs.opacity);
    if (opacity < 0.15 || cs.visibility === 'hidden' || cs.display === 'none') {
      return true;
    }
    if ((rect.width <= 2 && rect.height <= 2) || rect.left < -400 || rect.top < -400) {
      return true;
    }

    const area = Math.max(0, rect.width) * Math.max(0, rect.height);
    const vpArea = Math.max(1, (window.innerWidth || 1280) * (window.innerHeight || 720));
    const coversScreen =
      (cs.position === 'fixed' || cs.position === 'absolute') && area / vpArea >= 0.3;
    if (coversScreen) {
      const hasVisibleText = (anchor.textContent || '').trim().length > 0;
      const hasMedia = Boolean(anchor.querySelector('img, svg, video, canvas, picture'));
      if (!hasVisibleText && !hasMedia) {
        return true;
      }
    }

    return false;
  }

  function enforceNoopener(anchor) {
    if (anchor && anchor.target === '_blank') {
      const rel = (anchor.getAttribute('rel') || '').toLowerCase();
      if (!rel.includes('noopener')) {
        anchor.setAttribute('rel', `${rel} noopener noreferrer`.trim());
      }
    }
  }

  // 1. Guard window.open AND Window.prototype.open against pop-unders & `delete window.open` bypasses
  function guardedOpen(url, target, features) {
    if (!state.enabled || !state.blockPopups) {
      return nativeOpen(url, target, features);
    }

    const resolvedUrl = url ? String(url) : 'about:blank';
    recordTrapEvent('popup_blocked', resolvedUrl);

    showBlockedToast({
      title: 'Blocked Pop-under / New-Tab Redirect',
      detail: 'A page script tried to open a new window or tab:',
      targetUrl: resolvedUrl,
      onAllow: () => nativeOpen(url, target || '_blank', features)
    });

    return null;
  }

  function lockOpenProperty(obj) {
    if (!obj) return;
    try {
      Object.defineProperty(obj, 'open', {
        configurable: false,
        enumerable: true,
        get() {
          return guardedOpen;
        },
        set() {
          // Ignore attempts by ad scripts to overwrite window.open
        }
      });
    } catch {
      try {
        obj.open = guardedOpen;
      } catch {
        // Ignore if host object is frozen
      }
    }
  }

  lockOpenProperty(window);
  if (typeof Window !== 'undefined' && Window.prototype) {
    lockOpenProperty(Window.prototype);
  }

  // 2. Patch dynamically created same-origin / about:blank iframes (classic pop-under vector)
  function wrapIframeWindow(win) {
    if (!win || win.__webrtcLPIframeWrapped) return;
    try {
      const frameNativeOpen = win.open.bind(win);
      Object.defineProperty(win, 'open', {
        configurable: false,
        get() {
          return function (url, target, features) {
            if (!state.enabled || !state.blockPopups) {
              return frameNativeOpen(url, target, features);
            }
            const resolvedUrl = url ? String(url) : 'about:blank';
            recordTrapEvent('iframe_popup_blocked', resolvedUrl);
            showBlockedToast({
              title: 'Blocked Iframe Pop-under Attempt',
              detail: 'An embedded iframe tried to launch a popup/new tab:',
              targetUrl: resolvedUrl,
              onAllow: () => nativeOpen(url, target || '_blank', features)
            });
            return null;
          };
        },
        set() {}
      });
      win.__webrtcLPIframeWrapped = true;
    } catch {
      // Cross-origin iframe cannot be accessed synchronously (handled by allFrames registration)
    }
  }

  if (typeof HTMLIFrameElement !== 'undefined') {
    const desc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
    if (desc?.get && desc.configurable) {
      Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
        configurable: true,
        enumerable: desc.enumerable,
        get() {
          const cw = desc.get.call(this);
          if (cw) wrapIframeWindow(cw);
          return cw;
        }
      });
    }
  }

  // 3. Intercept programmatic <a target="_blank">.click() AND dispatchEvent(new MouseEvent('click'))
  HTMLAnchorElement.prototype.click = function () {
    if (state.enabled && state.blockPopups) {
      const isBlank = (this.target || '').toLowerCase() === '_blank';
      const hiddenOrOverlay = isHiddenOrOverlayAnchor(this);

      if ((hiddenOrOverlay || (isBlank && !isSameOriginUrl(this.href))) && this.href) {
        const targetHref = this.href;
        recordTrapEvent('programmatic_link_blocked', targetHref);
        showBlockedToast({
          title: 'Blocked Scripted New-Tab Redirect',
          detail: 'A script tried to auto-click a redirect link:',
          targetUrl: targetHref,
          onAllow: () => nativeOpen(targetHref, '_blank', 'noopener,noreferrer')
        });
        return;
      }
    }

    enforceNoopener(this);
    return nativeAnchorClick.apply(this, arguments);
  };

  EventTarget.prototype.dispatchEvent = function (event) {
    if (
      state.enabled &&
      state.blockPopups &&
      event &&
      (event.type === 'click' || event.type === 'mouseup' || event.type === 'auxclick')
    ) {
      if (this instanceof HTMLAnchorElement && this.href) {
        const isBlank = (this.target || '').toLowerCase() === '_blank';
        if (isBlank || isHiddenOrOverlayAnchor(this)) {
          const targetHref = this.href;
          recordTrapEvent('synthetic_click_blocked', targetHref);
          showBlockedToast({
            title: 'Blocked Synthetic Link Click Trap',
            detail: 'An ad script dispatched a fake click event to open:',
            targetUrl: targetHref,
            onAllow: () => nativeOpen(targetHref, '_blank', 'noopener,noreferrer')
          });
          return false;
        }
      }
      if (
        this instanceof HTMLFormElement &&
        (this.target || '').toLowerCase() === '_blank'
      ) {
        const actionUrl = this.action || window.location.href;
        recordTrapEvent('synthetic_form_blocked', actionUrl);
        showBlockedToast({
          title: 'Blocked New-Tab Form Redirect',
          detail: 'A script tried to submit a new-tab form to:',
          targetUrl: actionUrl,
          onAllow: () => nativeFormSubmit.call(this)
        });
        return false;
      }
    }
    return nativeDispatchEvent.apply(this, arguments);
  };

  // 4. Intercept <form target="_blank"> submit() / requestSubmit() pop-unders
  HTMLFormElement.prototype.submit = function () {
    if (state.enabled && state.blockPopups && (this.target || '').toLowerCase() === '_blank') {
      const actionUrl = this.action || window.location.href;
      recordTrapEvent('form_popup_blocked', actionUrl);
      showBlockedToast({
        title: 'Blocked New-Tab Form Pop-under',
        detail: 'A form tried to open a new tab at:',
        targetUrl: actionUrl,
        onAllow: () => nativeFormSubmit.call(this)
      });
      return;
    }
    return nativeFormSubmit.apply(this, arguments);
  };

  if (typeof nativeFormRequestSubmit === 'function') {
    HTMLFormElement.prototype.requestSubmit = function () {
      if (state.enabled && state.blockPopups && (this.target || '').toLowerCase() === '_blank') {
        const actionUrl = this.action || window.location.href;
        recordTrapEvent('form_popup_blocked', actionUrl);
        showBlockedToast({
          title: 'Blocked New-Tab Form Pop-under',
          detail: 'A form tried to open a new tab at:',
          targetUrl: actionUrl,
          onAllow: () => nativeFormRequestSubmit.apply(this, arguments)
        });
        return;
      }
      return nativeFormRequestSubmit.apply(this, arguments);
    };
  }

  // 5. Intercept trusted clicks on invisible / full-screen overlay <a> traps & enforce noopener
  document.addEventListener(
    'click',
    (event) => {
      if (!state.enabled) return;
      const anchor = event.target?.closest?.('a');
      if (!anchor) return;

      enforceNoopener(anchor);

      if (state.blockPopups && anchor.href && isHiddenOrOverlayAnchor(anchor)) {
        event.preventDefault();
        event.stopImmediatePropagation();
        const targetHref = anchor.href;
        recordTrapEvent('overlay_anchor_blocked', targetHref);
        showBlockedToast({
          title: 'Blocked Invisible Overlay Link Trap',
          detail: 'You clicked a hidden or transparent overlay covering the page:',
          targetUrl: targetHref,
          onAllow: () => nativeOpen(targetHref, '_blank', 'noopener,noreferrer')
        });
      }
    },
    true
  );

  // 6. Guard against rapid history.pushState back-button traps
  history.pushState = function (data, unused, url) {
    if (state.enabled && state.blockHistoryTrap) {
      const now = Date.now();
      state.pushTimestamps = state.pushTimestamps.filter((t) => now - t <= 2000);
      state.pushTimestamps.push(now);
      if (state.pushTimestamps.length > 4) {
        recordTrapEvent('history_trap_blocked', url ? String(url) : 'pushState flood');
        showBlockedToast({
          title: 'Blocked Back-Button History Trap',
          detail: 'Page attempted rapid history.pushState entries to hijack your Back button.'
        });
        return;
      }
    }
    return nativePushState(data, unused, url);
  };

  // 7. Guard against copy-event clipboard hijacking
  document.addEventListener(
    'copy',
    () => {
      state.inCopyEvent = true;
      setTimeout(() => {
        state.inCopyEvent = false;
      }, 50);
    },
    true
  );

  if (nativeClipboardWrite && navigator.clipboard) {
    try {
      navigator.clipboard.writeText = function (text) {
        if (state.enabled && state.blockClipboardHijack && state.inCopyEvent) {
          recordTrapEvent('clipboard_hijack_blocked', 'Blocked writeText during copy event');
          showBlockedToast({
            title: 'Blocked Clipboard Hijack Attempt',
            detail: 'A script tried to alter your clipboard while you copied text.'
          });
          return Promise.reject(new Error('Blocked by WebRTC Leak Prevent Clipboard Guard'));
        }
        return nativeClipboardWrite(text);
      };
    } catch {
      // Ignore if clipboard object is read-only
    }
  }

  window.__webrtcLPShieldInstalled = true;
  window.__webrtcLPShield = {
    state,
    showToast: showBlockedToast,
    setConfig(cfg = {}) {
      if (typeof cfg.enabled === 'boolean') state.enabled = cfg.enabled;
      if (typeof cfg.blockPopups === 'boolean') state.blockPopups = cfg.blockPopups;
      if (typeof cfg.blockHistoryTrap === 'boolean') state.blockHistoryTrap = cfg.blockHistoryTrap;
      if (typeof cfg.blockClipboardHijack === 'boolean') {
        state.blockClipboardHijack = cfg.blockClipboardHijack;
      }
    },
    getStats() {
      return {
        enabled: state.enabled,
        blockedCount: state.blockedCount,
        recentEvents: [...state.recentEvents]
      };
    }
  };

  document.addEventListener('webrtc-lp-shield-config', (event) => {
    try {
      const parsed = typeof event.detail === 'string' ? JSON.parse(event.detail) : event.detail;
      if (parsed && typeof parsed === 'object') {
        window.__webrtcLPShield.setConfig(parsed);
      }
    } catch {
      // Ignore malformed config payload
    }
  });
})();
