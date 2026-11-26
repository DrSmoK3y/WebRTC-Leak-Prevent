import { detectCapabilities, getApiRoot } from './capabilities.js';

export const HARDENING_CONTROLS = [
  {
    key: 'networkPredictionDisabled',
    capabilityKey: 'networkPrediction',
    label: 'Disable DNS & Network Prefetching',
    description: 'Stops speculative DNS lookups and background TCP preconnects before you click links.',
    getSetting: (api) => api?.privacy?.network?.networkPredictionEnabled,
    disableValue: false
  },
  {
    key: 'hyperlinkAuditingDisabled',
    capabilityKey: 'hyperlinkAuditing',
    label: 'Block Hyperlink Auditing (<a ping>)',
    description: 'Prevents browsers from sending background ping tracking requests when clicking links.',
    getSetting: (api) => api?.privacy?.websites?.hyperlinkAuditingEnabled,
    disableValue: false
  },
  {
    key: 'referrersDisabled',
    capabilityKey: 'referrers',
    label: 'Disable Cross-Origin Referer Headers',
    description: 'Stops sending the current page URL in Referer headers when navigating to other sites.',
    getSetting: (api) => api?.privacy?.websites?.referrersEnabled,
    disableValue: false
  },
  {
    key: 'alternateErrorPagesDisabled',
    capabilityKey: 'alternateErrorPages',
    label: 'Disable Alternate Error Page Lookups',
    description: 'Prevents sending mistyped or unreachable URLs to browser vendor error-suggestion services.',
    getSetting: (api) => api?.privacy?.services?.alternateErrorPagesEnabled,
    disableValue: false
  },
  {
    key: 'searchSuggestDisabled',
    capabilityKey: 'searchSuggest',
    label: 'Disable Omnibox Search Suggestions',
    description: 'Prevents sending address bar keystrokes to your default search provider as you type.',
    getSetting: (api) => api?.privacy?.services?.searchSuggestEnabled,
    disableValue: false
  }
];

function invokeSetting(setting, method, arg) {
  return new Promise((resolve) => {
    const api = getApiRoot();
    if (!setting || typeof setting[method] !== 'function') {
      resolve({ ok: false, error: 'Setting API unavailable' });
      return;
    }
    try {
      let done = false;
      const finish = (res) => {
        if (done) return;
        done = true;
        resolve(res);
      };
      const cb = (details) => {
        const err = api?.runtime?.lastError?.message;
        finish(err ? { ok: false, error: err } : { ok: true, details: details || null });
      };
      const p =
        method === 'get' || method === 'clear'
          ? setting[method](arg || {}, cb)
          : setting[method](arg, cb);
      if (p && typeof p.then === 'function') {
        p.then((details) => finish({ ok: true, details: details || null }))
          .catch((err) => finish({ ok: false, error: err?.message || String(err) }));
      }
    } catch (err) {
      resolve({ ok: false, error: err?.message || String(err) });
    }
  });
}

export async function readHardeningStates() {
  const api = getApiRoot();
  const capabilities = detectCapabilities();
  const results = [];

  for (const ctrl of HARDENING_CONTROLS) {
    const supported = Boolean(capabilities.hardeningApis?.[ctrl.capabilityKey]);
    const setting = ctrl.getSetting(api);
    if (!supported || !setting) {
      results.push({
        key: ctrl.key,
        label: ctrl.label,
        description: ctrl.description,
        supported: false,
        hardened: false,
        browserValue: null,
        levelOfControl: null
      });
      continue;
    }

    const res = await invokeSetting(setting, 'get', {});
    const val = res.ok ? res.details?.value : null;
    const loc = res.ok ? res.details?.levelOfControl : null;

    results.push({
      key: ctrl.key,
      label: ctrl.label,
      description: ctrl.description,
      supported: true,
      hardened: val === ctrl.disableValue,
      browserValue: val,
      levelOfControl: loc || null
    });
  }

  return results;
}

export async function applyHardeningSettings(hardeningPrefs = {}) {
  const api = getApiRoot();
  const capabilities = detectCapabilities();
  const outcomes = [];

  for (const ctrl of HARDENING_CONTROLS) {
    const supported = Boolean(capabilities.hardeningApis?.[ctrl.capabilityKey]);
    const setting = ctrl.getSetting(api);
    if (!supported || !setting) continue;

    const current = await invokeSetting(setting, 'get', {});
    const loc = current.details?.levelOfControl;
    if (loc === 'controlled_by_other_extensions' || loc === 'not_controllable') {
      outcomes.push({ key: ctrl.key, ok: false, reason: `Controlled externally (${loc})` });
      continue;
    }

    const wantDisabled = Boolean(hardeningPrefs[ctrl.key]);
    if (wantDisabled) {
      const res = await invokeSetting(setting, 'set', { value: ctrl.disableValue });
      outcomes.push({ key: ctrl.key, ok: res.ok, reason: res.error || null });
    } else if (loc === 'controlled_by_this_extension') {
      const res = await invokeSetting(setting, 'clear', {});
      outcomes.push({ key: ctrl.key, ok: res.ok, reason: res.error || null });
    }
  }

  return outcomes;
}
