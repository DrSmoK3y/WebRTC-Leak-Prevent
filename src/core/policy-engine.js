import { detectCapabilities, getApiRoot, isPolicySupported } from './capabilities.js';

export const LEVEL_OF_CONTROL = {
  CONTROLLED_BY_THIS: 'controlled_by_this_extension',
  CONTROLLABLE_BY_THIS: 'controllable_by_this_extension',
  CONTROLLED_BY_OTHER: 'controlled_by_other_extensions',
  NOT_CONTROLLABLE: 'not_controllable'
};

function callPrivacyMethod(setting, method, arg) {
  return new Promise((resolve) => {
    const api = getApiRoot();
    if (!setting || typeof setting[method] !== 'function') {
      resolve({ ok: false, error: `Privacy API method "${method}" is unavailable.` });
      return;
    }

    try {
      let settled = false;
      const finish = (result) => {
        if (settled) return;
        settled = true;
        resolve(result);
      };

      const callback = (details) => {
        const lastError = api?.runtime?.lastError?.message;
        if (lastError) {
          finish({ ok: false, error: lastError, details: details || null });
        } else {
          finish({ ok: true, details: details || null });
        }
      };

      const maybePromise =
        method === 'get' || method === 'clear'
          ? setting[method](arg || {}, callback)
          : setting[method](arg, callback);

      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise
          .then((details) => finish({ ok: true, details: details || null }))
          .catch((err) => finish({ ok: false, error: err?.message || String(err) }));
      }
    } catch (err) {
      resolve({ ok: false, error: err?.message || String(err) });
    }
  });
}

export function interpretLevelOfControl(levelOfControl) {
  return {
    levelOfControl: levelOfControl || null,
    controlledByThisExtension: levelOfControl === LEVEL_OF_CONTROL.CONTROLLED_BY_THIS,
    controllableByThisExtension:
      levelOfControl === LEVEL_OF_CONTROL.CONTROLLED_BY_THIS ||
      levelOfControl === LEVEL_OF_CONTROL.CONTROLLABLE_BY_THIS,
    controlledByOther: levelOfControl === LEVEL_OF_CONTROL.CONTROLLED_BY_OTHER,
    managedByPolicy: levelOfControl === LEVEL_OF_CONTROL.NOT_CONTROLLABLE
  };
}

export async function readEffectivePolicy() {
  const capabilities = detectCapabilities();
  const api = getApiRoot();
  const policySetting = api?.privacy?.network?.webRTCIPHandlingPolicy;

  if (!capabilities.webRTCIPHandlingSupported || !policySetting) {
    return {
      supported: false,
      value: null,
      ...interpretLevelOfControl(null),
      peerConnectionEnabled: null,
      error: 'WebRTC privacy API is not supported in this browser.'
    };
  }

  const res = await callPrivacyMethod(policySetting, 'get', {});
  if (!res.ok || !res.details) {
    return {
      supported: true,
      value: null,
      ...interpretLevelOfControl(null),
      peerConnectionEnabled: null,
      error: res.error || 'Failed to read WebRTC IP handling policy.'
    };
  }

  let peerConnectionEnabled = null;
  if (capabilities.peerConnectionDisableSupported && api?.privacy?.network?.peerConnectionEnabled) {
    const pcRes = await callPrivacyMethod(api.privacy.network.peerConnectionEnabled, 'get', {});
    if (pcRes.ok && pcRes.details) {
      peerConnectionEnabled = pcRes.details.value;
    }
  }

  return {
    supported: true,
    value: res.details.value ?? null,
    ...interpretLevelOfControl(res.details.levelOfControl),
    peerConnectionEnabled,
    error: null
  };
}

export async function applyPolicy(targetPolicy, options = {}) {
  const capabilities = detectCapabilities();
  const api = getApiRoot();
  const policySetting = api?.privacy?.network?.webRTCIPHandlingPolicy;

  if (!capabilities.webRTCIPHandlingSupported || !policySetting) {
    return {
      ok: false,
      verified: false,
      expectedPolicy: targetPolicy,
      effective: await readEffectivePolicy(),
      reason: 'WebRTC privacy API is not supported in this browser.'
    };
  }

  if (!isPolicySupported(targetPolicy, capabilities)) {
    return {
      ok: false,
      verified: false,
      expectedPolicy: targetPolicy,
      effective: await readEffectivePolicy(),
      reason: `Policy "${targetPolicy}" is not supported in ${capabilities.browser.name}.`
    };
  }

  // Check current control before attempting write so we do not fight conflicts
  const preState = await readEffectivePolicy();
  if (preState.controlledByOther || preState.managedByPolicy) {
    return {
      ok: false,
      verified: false,
      expectedPolicy: targetPolicy,
      effective: preState,
      reason: preState.controlledByOther
        ? 'Another extension currently controls WebRTC privacy settings.'
        : 'WebRTC privacy settings are managed by browser or enterprise policy.'
    };
  }

  const setResult = await callPrivacyMethod(policySetting, 'set', { value: targetPolicy });
  if (!setResult.ok) {
    const postErrorState = await readEffectivePolicy();
    return {
      ok: false,
      verified: false,
      expectedPolicy: targetPolicy,
      effective: postErrorState,
      reason: setResult.error || 'Browser rejected WebRTC policy update.'
    };
  }

  // Handle Firefox peerConnectionEnabled when Emergency Disable is requested
  if (
    capabilities.peerConnectionDisableSupported &&
    api?.privacy?.network?.peerConnectionEnabled &&
    typeof options.disablesPeerConnection === 'boolean'
  ) {
    await callPrivacyMethod(api.privacy.network.peerConnectionEnabled, 'set', {
      value: !options.disablesPeerConnection
    });
  }

  // Read-back verification: confirm browser actually accepted and enforces targetPolicy
  const verifiedState = await readEffectivePolicy();
  const policyMatches = verifiedState.value === targetPolicy;
  const stillControlled = verifiedState.controlledByThisExtension;
  const peerConnMatches =
    !options.disablesPeerConnection ||
    !capabilities.peerConnectionDisableSupported ||
    verifiedState.peerConnectionEnabled === false;

  const verified = policyMatches && stillControlled && peerConnMatches;

  return {
    ok: verified,
    verified,
    expectedPolicy: targetPolicy,
    effective: verifiedState,
    reason: verified
      ? null
      : verifiedState.controlledByOther
        ? 'Another extension overrode the WebRTC privacy setting.'
        : verifiedState.managedByPolicy
          ? 'Browser policy prevented applying this setting.'
          : `Expected "${targetPolicy}" but browser reported "${verifiedState.value}".`
  };
}

export async function clearManagedPolicy() {
  const capabilities = detectCapabilities();
  const api = getApiRoot();
  const policySetting = api?.privacy?.network?.webRTCIPHandlingPolicy;

  if (!capabilities.webRTCIPHandlingSupported || !policySetting) {
    return {
      ok: false,
      effective: await readEffectivePolicy(),
      reason: 'WebRTC privacy API is unavailable.'
    };
  }

  const preState = await readEffectivePolicy();
  if (preState.controlledByOther || preState.managedByPolicy) {
    return {
      ok: false,
      effective: preState,
      reason: preState.controlledByOther
        ? 'Cannot release control because another extension controls the setting.'
        : 'Setting is managed by browser or enterprise policy.'
    };
  }

  const clearRes = await callPrivacyMethod(policySetting, 'clear', {});
  if (capabilities.peerConnectionDisableSupported && api?.privacy?.network?.peerConnectionEnabled) {
    await callPrivacyMethod(api.privacy.network.peerConnectionEnabled, 'clear', {});
  }

  const effective = await readEffectivePolicy();
  return {
    ok: clearRes.ok,
    effective,
    reason: clearRes.ok ? null : clearRes.error
  };
}

export function checkIncognitoAccess() {
  return new Promise((resolve) => {
    const api = getApiRoot();
    if (!api?.extension?.isAllowedIncognitoAccess) {
      resolve(null);
      return;
    }

    try {
      const maybePromise = api.extension.isAllowedIncognitoAccess((allowed) => {
        resolve(Boolean(allowed));
      });
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then((allowed) => resolve(Boolean(allowed))).catch(() => resolve(null));
      }
    } catch {
      resolve(null);
    }
  });
}
