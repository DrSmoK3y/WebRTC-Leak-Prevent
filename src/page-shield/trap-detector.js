/**
 * Pure DOM & URL trap analysis helpers + X-Ray scanner.
 * Zero network requests, zero telemetry.
 */

export function isTransparentBackground(bgColor) {
  if (!bgColor || typeof bgColor !== 'string') return true;
  const normalized = bgColor.trim().toLowerCase();
  if (normalized === 'transparent') return true;
  const rgbaMatch = normalized.match(/^rgba?\(\s*[\d.]+\s*,\s*[\d.]+\s*,\s*[\d.]+\s*(?:,\s*([\d.]+)\s*)?\)$/);
  if (rgbaMatch && rgbaMatch[1] !== undefined) {
    return Number(rgbaMatch[1]) <= 0.08;
  }
  return false;
}

export function classifyElementTrap({
  tagName = 'div',
  rect = { width: 0, height: 0, left: 0, top: 0 },
  style = {},
  viewport = { width: 1280, height: 720 },
  hasClickBehavior = false,
  hasHref = false
}) {
  const tag = tagName.toLowerCase();
  const opacity = style.opacity !== undefined ? Number(style.opacity) : 1;
  const position = (style.position || 'static').toLowerCase();
  const zIndex = Number(style.zIndex);
  const pointerEvents = (style.pointerEvents || 'auto').toLowerCase();
  const display = (style.display || 'block').toLowerCase();
  const visibility = (style.visibility || 'visible').toLowerCase();

  if (display === 'none') {
    return null;
  }

  // 1. Off-screen hidden interactive elements / iframes
  if (
    (tag === 'iframe' || tag === 'a' || tag === 'button') &&
    (rect.left < -400 || rect.top < -400)
  ) {
    return 'offscreen_hidden';
  }

  // 2. Tiny 0x0 / 1x1 / 2x2 hidden iframes or links
  if (
    (tag === 'iframe' || (tag === 'a' && hasHref)) &&
    rect.width <= 2 &&
    rect.height <= 2
  ) {
    return 'tiny_hidden';
  }

  // 3. Large invisible click-jacking / pop-under overlay
  const area = Math.max(0, rect.width) * Math.max(0, rect.height);
  const viewportArea = Math.max(1, viewport.width * viewport.height);
  const coversLargeArea = area >= 14400 || area / viewportArea >= 0.2;
  const isPositioned = position === 'fixed' || position === 'absolute';
  const highLayer = Number.isFinite(zIndex) && zIndex >= 10;
  const nearlyInvisible =
    opacity < 0.15 ||
    visibility === 'hidden' ||
    (isTransparentBackground(style.backgroundColor) && hasClickBehavior);

  if (
    isPositioned &&
    pointerEvents !== 'none' &&
    coversLargeArea &&
    (highLayer || opacity < 0.15) &&
    nearlyInvisible &&
    (hasClickBehavior || tag === 'iframe' || tag === 'a' || opacity < 0.15)
  ) {
    return 'transparent_overlay';
  }

  return null;
}

export function isSuspiciousOverlayAnchor({
  rect = { width: 0, height: 0, left: 0, top: 0 },
  style = {},
  viewport = { width: 1280, height: 720 },
  hasVisibleContent = true,
  inDom = true
}) {
  if (!inDom) return true;
  const opacity = style.opacity !== undefined ? Number(style.opacity) : 1;
  const visibility = (style.visibility || 'visible').toLowerCase();
  const position = (style.position || 'static').toLowerCase();

  if (opacity < 0.15 || visibility === 'hidden') return true;
  if (rect.width <= 2 && rect.height <= 2) return true;
  if (rect.left < -400 || rect.top < -400) return true;

  const area = Math.max(0, rect.width) * Math.max(0, rect.height);
  const vpArea = Math.max(1, viewport.width * viewport.height);
  const coversScreen = (position === 'fixed' || position === 'absolute') && area / vpArea >= 0.3;

  return coversScreen && !hasVisibleContent;
}

export function clearXrayHighlights(doc = document, root = null) {
  if (!doc) return;
  const scope = root || doc;
  scope.querySelectorAll('[data-webrtc-lp-xray]').forEach((el) => {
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
  scope.querySelectorAll('[data-webrtc-lp-xray-badge]').forEach((el) => el.remove());
}

export function scanDocumentTraps(doc = document, options = {}) {
  const { highlight = false, neutralizeOverlays = false, root = null } = options;
  if (!doc || !doc.body) {
    return {
      transparentOverlays: 0,
      tinyHidden: 0,
      offscreenHidden: 0,
      scriptCount: 0,
      findings: []
    };
  }

  const scope = root || doc;
  if (!highlight) {
    clearXrayHighlights(doc, scope);
  }

  const win = doc.defaultView || (typeof window !== 'undefined' ? window : null);
  const viewport = {
    width: win?.innerWidth || 1280,
    height: win?.innerHeight || 720
  };

  let transparentOverlays = 0;
  let tinyHidden = 0;
  let offscreenHidden = 0;
  const findings = [];

  const candidates = scope.querySelectorAll('div, a, button, iframe, span, section');
  for (const el of candidates) {
    if (el.closest?.('[data-webrtc-lp-ui]') || el.hasAttribute('data-webrtc-lp-xray-badge')) {
      continue;
    }
    const rect = el.getBoundingClientRect();
    const cs = win?.getComputedStyle ? win.getComputedStyle(el) : {};
    const hasClickBehavior =
      typeof el.onclick === 'function' ||
      el.hasAttribute('onclick') ||
      cs.cursor === 'pointer' ||
      el.tagName === 'A' ||
      el.tagName === 'BUTTON';

    const trapType = classifyElementTrap({
      tagName: el.tagName,
      rect,
      style: {
        opacity: cs.opacity,
        position: cs.position,
        zIndex: cs.zIndex,
        pointerEvents: cs.pointerEvents,
        display: cs.display,
        visibility: cs.visibility,
        backgroundColor: cs.backgroundColor
      },
      viewport,
      hasClickBehavior,
      hasHref: el.hasAttribute('href')
    });

    if (!trapType) continue;

    if (trapType === 'transparent_overlay') transparentOverlays += 1;
    if (trapType === 'tiny_hidden') tinyHidden += 1;
    if (trapType === 'offscreen_hidden') offscreenHidden += 1;

    findings.push({
      trapType,
      tag: el.tagName.toLowerCase(),
      id: el.id || null,
      href: el.getAttribute('href') || el.getAttribute('src') || null,
      opacity: cs.opacity ?? '1',
      zIndex: cs.zIndex ?? 'auto'
    });

    if (highlight && !el.dataset.webrtcLpXray) {
      el.dataset.webrtcLpXray = trapType;
      el.dataset.webrtcLpPrevOutline = el.style.outline || '';
      el.dataset.webrtcLpPrevOutlineOffset = el.style.outlineOffset || '';
      el.style.outline = '2px dashed #dc2626';
      el.style.outlineOffset = '-2px';

      if (neutralizeOverlays && trapType === 'transparent_overlay') {
        el.dataset.webrtcLpPrevPointer = el.style.pointerEvents || '';
        el.style.pointerEvents = 'none';
      }
    }
  }

  const scriptCount = doc.querySelectorAll('script').length;

  return {
    transparentOverlays,
    tinyHidden,
    offscreenHidden,
    scriptCount,
    totalTraps: transparentOverlays + tinyHidden + offscreenHidden,
    findings: findings.slice(0, 40)
  };
}
