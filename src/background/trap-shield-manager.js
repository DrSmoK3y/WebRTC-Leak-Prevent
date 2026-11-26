import { detectBrowser } from '../core/browser-detection.js';
import { getApiRoot } from '../core/capabilities.js';
import { appendActivityLog } from '../storage/activity-log.js';
import { loadSettings, saveSettings } from '../storage/settings.js';

const SHIELD_SCRIPT_ID = 'webrtc-lp-page-trap-shield';
const SHIELD_CONFIG_ID = 'webrtc-lp-page-trap-config';

export const PAGE_SHIELD_PERMISSIONS = {
  permissions: ['scripting', 'tabs'],
  origins: ['<all_urls>']
};

export async function hasPageShieldPermission() {
  const api = getApiRoot();
  if (!api?.permissions?.contains) {
    return false;
  }
  return new Promise((resolve) => {
    try {
      api.permissions.contains(PAGE_SHIELD_PERMISSIONS, (granted) => {
        resolve(Boolean(granted));
      });
    } catch {
      resolve(false);
    }
  });
}

export async function syncPageShieldRegistration(settings) {
  const api = getApiRoot();
  const permitted = await hasPageShieldPermission();

  if (!api?.scripting?.registerContentScripts) {
    return { registered: false, permitted, reason: 'Scripting API unavailable.' };
  }

  const shouldRegister = Boolean(settings?.pageShield?.enabled) && permitted;

  try {
    const existing = await api.scripting.getRegisteredContentScripts({
      ids: [SHIELD_SCRIPT_ID, SHIELD_CONFIG_ID]
    });
    if (existing && existing.length > 0) {
      await api.scripting.unregisterContentScripts({
        ids: existing.map((s) => s.id)
      });
    }
  } catch {
    // Ignore if not previously registered
  }

  if (!shouldRegister) {
    return { registered: false, permitted };
  }

  const buildEntries = (includeMatchOriginAsFallback) => {
    const extra = includeMatchOriginAsFallback ? { matchOriginAsFallback: true } : {};
    return [
      {
        id: SHIELD_CONFIG_ID,
        matches: ['http://*/*', 'https://*/*'],
        js: ['src/page-shield/trap-shield-config.js'],
        runAt: 'document_start',
        world: 'ISOLATED',
        allFrames: true,
        persistAcrossSessions: true,
        ...extra
      },
      {
        id: SHIELD_SCRIPT_ID,
        matches: ['http://*/*', 'https://*/*'],
        js: ['src/page-shield/trap-shield-main.js'],
        runAt: 'document_start',
        world: 'MAIN',
        allFrames: true,
        persistAcrossSessions: true,
        ...extra
      }
    ];
  };

  const { isChromium } = detectBrowser();
  try {
    await api.scripting.registerContentScripts(buildEntries(isChromium));
    return { registered: true, permitted: true };
  } catch (err) {
    if (isChromium) {
      try {
        await api.scripting.registerContentScripts(buildEntries(false));
        return { registered: true, permitted: true };
      } catch (fallbackErr) {
        return { registered: false, permitted, reason: fallbackErr?.message || String(fallbackErr) };
      }
    }
    return { registered: false, permitted, reason: err?.message || String(err) };
  }
}

async function injectShieldIntoOpenTabs() {
  const api = getApiRoot();
  if (!api?.tabs?.query || !api?.scripting?.executeScript) return;
  try {
    const tabs = await new Promise((resolve) => {
      api.tabs.query({ url: ['http://*/*', 'https://*/*'] }, (res) => resolve(res || []));
    });
    for (const tab of tabs) {
      if (!tab?.id) continue;
      api.scripting
        .executeScript({
          target: { tabId: tab.id, allFrames: true },
          files: ['src/page-shield/trap-shield-main.js'],
          world: 'MAIN'
        })
        .catch(() => {});
      api.scripting
        .executeScript({
          target: { tabId: tab.id, allFrames: true },
          files: ['src/page-shield/trap-shield-config.js'],
          world: 'ISOLATED'
        })
        .catch(() => {});
    }
  } catch {
    // Ignore tab query/injection errors on restricted pages
  }
}

export async function getPageShieldStatus(settingsOverride) {
  const settings = settingsOverride || (await loadSettings());
  const api = getApiRoot();
  const hasPermission = await hasPageShieldPermission();

  let registered = false;
  if (api?.scripting?.getRegisteredContentScripts && hasPermission) {
    try {
      const scripts = await api.scripting.getRegisteredContentScripts({
        ids: [SHIELD_SCRIPT_ID]
      });
      registered = Boolean(scripts && scripts.length > 0);
    } catch {
      registered = false;
    }
  }

  return {
    hasPermission,
    registered,
    config: settings.pageShield
  };
}

export async function updatePageShieldSettings(partial = {}) {
  const current = await loadSettings();
  const nextShield = {
    ...(current.pageShield || {}),
    ...partial
  };

  await saveSettings({ pageShield: nextShield });
  const reg = await syncPageShieldRegistration({ ...current, pageShield: nextShield });
  if (reg.registered && nextShield.enabled) {
    await injectShieldIntoOpenTabs();
  }

  await appendActivityLog('page_shield_updated', {
    message: `Page Trap Shield ${nextShield.enabled ? 'enabled' : 'disabled'} (registered=${reg.registered}).`
  });

  return reg;
}

export async function runXrayOnActiveTab({
  highlight = true,
  neutralizeOverlays = false,
  clearOnly = false
} = {}) {
  const api = getApiRoot();
  const hasPermission = await hasPageShieldPermission();
  if (!hasPermission || !api?.tabs?.query || !api?.scripting?.executeScript) {
    return {
      ok: false,
      reason: 'Optional Page Trap Shield permission is not granted yet.'
    };
  }

  const tabs = await new Promise((resolve) => {
    try {
      api.tabs.query({ active: true, currentWindow: true }, (res) => resolve(res || []));
    } catch {
      resolve([]);
    }
  });

  const activeTab = tabs[0];
  if (!activeTab?.id || !activeTab.url || !/^https?:\/\//i.test(activeTab.url)) {
    return {
      ok: false,
      reason: 'Open a standard http:// or https:// web page tab to run X-Ray inspection.'
    };
  }

  try {
    const results = await api.scripting.executeScript({
      target: { tabId: activeTab.id },
      args: [{ highlight: Boolean(highlight), neutralizeOverlays: Boolean(neutralizeOverlays), clearOnly: Boolean(clearOnly) }],
      func: (opts) => {
        const doc = document;
        const clearAll = () => {
          doc.querySelectorAll('[data-webrtc-lp-xray]').forEach((el) => {
            el.style.outline = el.dataset.webrtcLpPrevOutline || '';
            el.style.outlineOffset = el.dataset.webrtcLpPrevOutlineOffset || '';
            if (el.dataset.webrtcLpPrevPointer !== undefined) {
              el.style.pointerEvents = el.dataset.webrtcLpPrevPointer;
            }
            delete el.dataset.webrtcLpXray;
            delete el.dataset.webrtcLpPrevOutline;
            delete el.dataset.webrtcLpPrevOutlineOffset;
            delete el.dataset.webrtcLpPrevPointer;
          });
        };

        if (opts.clearOnly || !opts.highlight) {
          clearAll();
        }
        if (opts.clearOnly) {
          return {
            transparentOverlays: 0,
            tinyHidden: 0,
            offscreenHidden: 0,
            scriptCount: doc.querySelectorAll('script').length,
            totalTraps: 0,
            findings: [],
            cleared: true
          };
        }

        const isTransparent = (bgColor) => {
          if (!bgColor || typeof bgColor !== 'string') return true;
          const n = bgColor.trim().toLowerCase();
          if (n === 'transparent') return true;
          const m = n.match(/^rgba?\(\s*[\d.]+\s*,\s*[\d.]+\s*,\s*[\d.]+\s*(?:,\s*([\d.]+)\s*)?\)$/);
          return Boolean(m && m[1] !== undefined && Number(m[1]) <= 0.08);
        };

        const viewport = {
          width: window.innerWidth || 1280,
          height: window.innerHeight || 720
        };
        const viewportArea = Math.max(1, viewport.width * viewport.height);

        let transparentOverlays = 0;
        let tinyHidden = 0;
        let offscreenHidden = 0;
        const findings = [];

        const candidates = doc.querySelectorAll('div, a, button, iframe, span, section');
        for (const el of candidates) {
          if (el.closest?.('[data-webrtc-lp-ui]')) continue;
          const rect = el.getBoundingClientRect();
          const cs = window.getComputedStyle(el);
          if (cs.display === 'none') continue;

          const tag = el.tagName.toLowerCase();
          const opacity = cs.opacity !== undefined ? Number(cs.opacity) : 1;
          const pos = (cs.position || 'static').toLowerCase();
          const zIndex = Number(cs.zIndex);
          const hasClick =
            typeof el.onclick === 'function' ||
            el.hasAttribute('onclick') ||
            cs.cursor === 'pointer' ||
            tag === 'a' ||
            tag === 'button';

          let trapType = null;
          if ((tag === 'iframe' || tag === 'a' || tag === 'button') && (rect.left < -400 || rect.top < -400)) {
            trapType = 'offscreen_hidden';
          } else if ((tag === 'iframe' || (tag === 'a' && el.hasAttribute('href'))) && rect.width <= 2 && rect.height <= 2) {
            trapType = 'tiny_hidden';
          } else {
            const area = Math.max(0, rect.width) * Math.max(0, rect.height);
            const coversLarge = area >= 14400 || area / viewportArea >= 0.2;
            const isPos = pos === 'fixed' || pos === 'absolute';
            const highLayer = Number.isFinite(zIndex) && zIndex >= 10;
            const nearlyInvis = opacity < 0.15 || cs.visibility === 'hidden' || (isTransparent(cs.backgroundColor) && hasClick);
            if (isPos && cs.pointerEvents !== 'none' && coversLarge && (highLayer || opacity < 0.15) && nearlyInvis && (hasClick || tag === 'iframe' || tag === 'a' || opacity < 0.15)) {
              trapType = 'transparent_overlay';
            }
          }

          if (!trapType) continue;
          if (trapType === 'transparent_overlay') transparentOverlays += 1;
          if (trapType === 'tiny_hidden') tinyHidden += 1;
          if (trapType === 'offscreen_hidden') offscreenHidden += 1;

          findings.push({
            trapType,
            tag,
            id: el.id || null,
            href: el.getAttribute('href') || el.getAttribute('src') || null,
            opacity: cs.opacity ?? '1',
            zIndex: cs.zIndex ?? 'auto'
          });

          if (opts.highlight && !el.dataset.webrtcLpXray) {
            el.dataset.webrtcLpXray = trapType;
            el.dataset.webrtcLpPrevOutline = el.style.outline || '';
            el.dataset.webrtcLpPrevOutlineOffset = el.style.outlineOffset || '';
            el.style.outline = '2px dashed #dc2626';
            el.style.outlineOffset = '-2px';
            if (opts.neutralizeOverlays && trapType === 'transparent_overlay') {
              el.dataset.webrtcLpPrevPointer = el.style.pointerEvents || '';
              el.style.pointerEvents = 'none';
            }
          }
        }

        return {
          transparentOverlays,
          tinyHidden,
          offscreenHidden,
          scriptCount: doc.querySelectorAll('script').length,
          totalTraps: transparentOverlays + tinyHidden + offscreenHidden,
          findings: findings.slice(0, 40)
        };
      }
    });

    const report = results?.[0]?.result;
    if (!report) {
      return { ok: false, reason: 'No scan result returned from active tab.' };
    }

    if (!clearOnly) {
      await appendActivityLog('xray_scan', {
        message: `X-Ray scan: ${report.transparentOverlays} transparent overlays, ${report.tinyHidden + report.offscreenHidden} hidden elements, ${report.scriptCount} scripts.`
      });
    }

    return { ok: true, report };
  } catch (err) {
    return {
      ok: false,
      reason: err?.message || 'Unable to inspect active tab.'
    };
  }
}
