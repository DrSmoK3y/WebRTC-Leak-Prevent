import { POLICY_LABELS, PROFILE_IDS } from '../src/profiles/protection-profiles.js';
import { isExtensionContext } from '../src/core/browser-detection.js';
import { MESSAGE_TYPES } from '../src/background/lifecycle.js';
import {
  getFullState,
  recordDiagnosticEvent,
  resetActivityLogs,
  setAutoRecoverEnabled,
  setCustomStunServer,
  setProtectionEnabled,
  updateProtectionProfile,
  verifyAndRecoverProtection
} from '../src/background/protection-manager.js';
import {
  DEFAULT_STUN_PROVIDER,
  DEFAULT_STUN_SERVER,
  runIceDiagnostic,
  validateStunUrl
} from '../src/diagnostics/ice-tester.js';
import { analyzeDiagnosticResult } from '../src/diagnostics/leak-analyzer.js';

let latestState = null;

async function dispatchAction(type, payload = {}) {
  if (isExtensionContext() && chrome?.runtime?.sendMessage) {
    try {
      const response = await new Promise((resolve) => {
        chrome.runtime.sendMessage({ type, ...payload }, (res) => {
          if (chrome.runtime.lastError) {
            resolve(null);
            return;
          }
          resolve(res);
        });
      });
      if (response?.ok && response.data) {
        return response.data;
      }
    } catch {
      // Fallback to direct core call if service worker is waking up
    }
  }

  switch (type) {
    case MESSAGE_TYPES.GET_STATE:
      return getFullState();
    case MESSAGE_TYPES.SET_PROFILE:
      return updateProtectionProfile(payload.activeProfile, payload.customPolicy);
    case MESSAGE_TYPES.SET_ENABLED:
      return setProtectionEnabled(payload.enabled);
    case MESSAGE_TYPES.SET_AUTO_RECOVER:
      return setAutoRecoverEnabled(payload.autoRecover);
    case MESSAGE_TYPES.SET_CUSTOM_STUN:
      return setCustomStunServer(payload.customStunServer);
    case MESSAGE_TYPES.RECORD_DIAGNOSTIC:
      return recordDiagnosticEvent(payload.summary || {});
    case MESSAGE_TYPES.VERIFY_NOW:
      return verifyAndRecoverProtection('manual_verify');
    case MESSAGE_TYPES.CLEAR_LOGS:
      return resetActivityLogs();
    default:
      return getFullState();
  }
}

function formatTime(ts) {
  if (!ts) return 'Never';
  try {
    return new Date(ts).toLocaleTimeString();
  } catch {
    return String(ts);
  }
}

function renderState(state) {
  latestState = state;
  const statusPill = document.getElementById('statusBadge');
  const statusDesc = document.getElementById('statusDescription');
  const statusReasons = document.getElementById('statusReasons');
  const browserNameEl = document.getElementById('browserName');
  const effectivePolicyEl = document.getElementById('effectivePolicy');
  const levelOfControlEl = document.getElementById('levelOfControl');
  const lastCheckedEl = document.getElementById('lastChecked');
  const enabledToggle = document.getElementById('protectionEnabled');
  const autoRecoverToggle = document.getElementById('autoRecover');
  const profileSelect = document.getElementById('profileSelect');
  const customPolicyWrapper = document.getElementById('customPolicyWrapper');
  const customPolicySelect = document.getElementById('policy');
  const profileDescription = document.getElementById('profileDescription');
  const conflictBanner = document.getElementById('conflictBanner');
  const conflictMessage = document.getElementById('conflictMessage');
  const incognitoAllowedEl = document.getElementById('incognitoAllowed');
  const incognitoDisallowedEl = document.getElementById('incognitoDisallowed');
  const customStunInput = document.getElementById('customStunInput');
  const activityLogList = document.getElementById('activityLogList');

  const {
    evaluation,
    settings,
    effectivePolicy,
    browser,
    capabilities,
    availableProfiles,
    incognitoAllowed,
    logs
  } = state;

  statusPill.textContent = evaluation.label;
  statusPill.style.backgroundColor = evaluation.badgeColor;
  statusDesc.textContent = evaluation.description;

  statusReasons.innerHTML = '';
  for (const reason of evaluation.reasons || []) {
    const li = document.createElement('li');
    li.textContent = reason;
    statusReasons.appendChild(li);
  }
  statusReasons.style.display = evaluation.reasons?.length ? 'block' : 'none';

  browserNameEl.textContent = `${browser.name}${browser.isExtension ? '' : ' (Preview Shim)'}`;
  effectivePolicyEl.textContent = effectivePolicy.value
    ? `${POLICY_LABELS[effectivePolicy.value] || effectivePolicy.value} (${effectivePolicy.value})`
    : 'Unavailable';
  levelOfControlEl.textContent = effectivePolicy.levelOfControl || 'unknown';
  lastCheckedEl.textContent = formatTime(state.checkedAt);

  enabledToggle.checked = Boolean(settings.enabled);
  autoRecoverToggle.checked = Boolean(settings.autoRecover);

  if (customStunInput && document.activeElement !== customStunInput) {
    customStunInput.value = settings.customStunServer || '';
  }

  profileSelect.innerHTML = '';
  for (const profile of availableProfiles) {
    const option = document.createElement('option');
    option.value = profile.id;
    option.textContent = profile.recommended ? `${profile.name} (Recommended)` : profile.name;
    profileSelect.appendChild(option);
  }
  profileSelect.value = availableProfiles.some((p) => p.id === settings.activeProfile)
    ? settings.activeProfile
    : PROFILE_IDS.BALANCED;
  profileSelect.disabled = !settings.enabled;

  const selectedProfile = availableProfiles.find((p) => p.id === profileSelect.value);
  profileDescription.textContent = selectedProfile?.description || '';

  customPolicySelect.innerHTML = '';
  for (const policyVal of capabilities.supportedPolicies) {
    const opt = document.createElement('option');
    opt.value = policyVal;
    opt.textContent = POLICY_LABELS[policyVal] || policyVal;
    customPolicySelect.appendChild(opt);
  }
  customPolicySelect.value = capabilities.supportedPolicies.includes(settings.customPolicy)
    ? settings.customPolicy
    : capabilities.supportedPolicies[0];
  customPolicyWrapper.style.display =
    settings.enabled && profileSelect.value === PROFILE_IDS.CUSTOM ? 'block' : 'none';

  if (evaluation.status === 'conflict') {
    conflictBanner.style.display = 'block';
    conflictMessage.textContent =
      evaluation.reasons[0] ||
      'Another browser extension or administrator policy controls your WebRTC settings.';
  } else {
    conflictBanner.style.display = 'none';
  }

  if (incognitoAllowed === true) {
    incognitoAllowedEl.style.display = 'block';
    incognitoDisallowedEl.style.display = 'none';
  } else {
    incognitoAllowedEl.style.display = 'none';
    incognitoDisallowedEl.style.display = 'block';
  }

  activityLogList.innerHTML = '';
  const recentLogs = (logs || []).slice(0, 8);
  if (recentLogs.length === 0) {
    const li = document.createElement('li');
    li.textContent = 'No events recorded yet.';
    activityLogList.appendChild(li);
  } else {
    for (const item of recentLogs) {
      const li = document.createElement('li');
      li.textContent = `[${formatTime(item.timestamp)}] ${item.event}: ${item.message}`;
      activityLogList.appendChild(li);
    }
  }
}

function renderDiagnosticResult(run, analysis) {
  const resultsEl = document.getElementById('diagResults');
  const highlightsEl = document.getElementById('diagHighlights');
  const candidatesEl = document.getElementById('diagCandidates');
  const findingsEl = document.getElementById('diagFindings');

  resultsEl.style.display = 'block';

  const { highlights, findings } = analysis;
  highlightsEl.innerHTML = `
    <div><strong>WebRTC availability:</strong> ${highlights.webrtcAvailability}</div>
    <div><strong>ICE gathering:</strong> ${highlights.iceGathering} (${run.durationMs} ms)</div>
    <div><strong>Raw local IP candidate:</strong> ${highlights.rawLocalIpExposure}</div>
    <div><strong>mDNS candidate:</strong> ${highlights.mdnsObfuscation}</div>
    <div><strong>Public IP exposure:</strong> ${highlights.publicIpExposure}</div>
  `;

  const counts = run.summary?.counts || {};
  const addrs = run.summary?.addresses || {};
  const lines = [
    `Host candidates: ${counts.host || 0}`,
    `Private IPv4: ${addrs.privateIPv4?.length ? addrs.privateIPv4.join(', ') : 'None'}`,
    `Private IPv6: ${addrs.privateIPv6?.length ? addrs.privateIPv6.join(', ') : 'None'}`,
    `mDNS (.local): ${addrs.mdns?.length ? addrs.mdns.join(', ') : 'None'}`,
    `Server-reflexive (srflx): ${addrs.srflx?.length ? addrs.srflx.join(', ') : 'None'}`,
    `Relay: ${addrs.relay?.length ? addrs.relay.join(', ') : 'None'}`,
    `ICE errors: ${run.errors?.length || 0}`
  ];

  candidatesEl.innerHTML = '';
  for (const line of lines) {
    const li = document.createElement('li');
    li.textContent = line;
    candidatesEl.appendChild(li);
  }

  findingsEl.innerHTML = '';
  for (const item of findings || []) {
    const li = document.createElement('li');
    const strong = document.createElement('strong');
    strong.textContent = `[${item.severity.toUpperCase()}] ${item.title}: `;
    li.appendChild(strong);
    li.appendChild(document.createTextNode(item.detail));
    findingsEl.appendChild(li);
  }
}

async function executeDiagnostics(mode) {
  const localBtn = document.getElementById('runLocalDiagBtn');
  const stunBtn = document.getElementById('runStunDiagBtn');
  const stunStatusEl = document.getElementById('diagStatusText');
  const optInCheckbox = document.getElementById('remoteStunOptIn');
  const customStunInput = document.getElementById('customStunInput');

  let stunServer = DEFAULT_STUN_SERVER;
  if (mode === 'remote_stun') {
    if (!optInCheckbox.checked) {
      stunStatusEl.textContent = 'Check the opt-in consent box before running the remote STUN test.';
      return;
    }
    const entered = (customStunInput.value || '').trim();
    if (entered) {
      const check = validateStunUrl(entered);
      if (!check.valid) {
        stunStatusEl.textContent = check.reason;
        return;
      }
      stunServer = check.normalized;
    }
  }

  localBtn.disabled = true;
  stunBtn.disabled = true;
  stunStatusEl.textContent =
    mode === 'remote_stun'
      ? `Running opt-in STUN diagnostic via ${stunServer}...`
      : 'Running offline local ICE diagnostic...';

  try {
    const run = await runIceDiagnostic({
      mode,
      optIn: mode === 'remote_stun' ? optInCheckbox.checked : false,
      stunServer
    });
    const analysis = analyzeDiagnosticResult(run, latestState);
    renderDiagnosticResult(run, analysis);

    const updated = await dispatchAction(MESSAGE_TYPES.RECORD_DIAGNOSTIC, {
      summary: {
        mode: run.mode,
        counts: run.summary?.counts,
        gatheringState: run.gatheringState
      }
    });
    renderState(updated);
    stunStatusEl.textContent = run.executed
      ? `Completed (${run.summary?.totalCandidates || 0} candidates gathered).`
      : run.abortedReason || 'Diagnostic did not run.';
  } finally {
    localBtn.disabled = false;
    stunBtn.disabled = false;
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  const defaultStunInfo = document.getElementById('defaultStunInfo');
  if (defaultStunInfo) {
    defaultStunInfo.textContent = `Default STUN provider: ${DEFAULT_STUN_PROVIDER}. STUN servers can observe your public IP when opted in.`;
  }

  const initialState = await dispatchAction(MESSAGE_TYPES.GET_STATE);
  renderState(initialState);

  document.getElementById('protectionEnabled').addEventListener('change', async (e) => {
    const next = await dispatchAction(MESSAGE_TYPES.SET_ENABLED, { enabled: e.target.checked });
    renderState(next);
  });

  document.getElementById('profileSelect').addEventListener('change', async (e) => {
    const customPolicy = document.getElementById('policy').value;
    const next = await dispatchAction(MESSAGE_TYPES.SET_PROFILE, {
      activeProfile: e.target.value,
      customPolicy
    });
    renderState(next);
  });

  document.getElementById('policy').addEventListener('change', async (e) => {
    const next = await dispatchAction(MESSAGE_TYPES.SET_PROFILE, {
      activeProfile: PROFILE_IDS.CUSTOM,
      customPolicy: e.target.value
    });
    renderState(next);
  });

  document.getElementById('autoRecover').addEventListener('change', async (e) => {
    const next = await dispatchAction(MESSAGE_TYPES.SET_AUTO_RECOVER, {
      autoRecover: e.target.checked
    });
    renderState(next);
  });

  document.getElementById('verifyNowBtn').addEventListener('click', async () => {
    const next = await dispatchAction(MESSAGE_TYPES.VERIFY_NOW);
    renderState(next);
  });

  document.getElementById('clearLogsBtn').addEventListener('click', async () => {
    const next = await dispatchAction(MESSAGE_TYPES.CLEAR_LOGS);
    renderState(next);
  });

  document.getElementById('saveStunBtn').addEventListener('click', async () => {
    const input = document.getElementById('customStunInput');
    const statusEl = document.getElementById('diagStatusText');
    const val = (input.value || '').trim();
    if (val) {
      const check = validateStunUrl(val);
      if (!check.valid) {
        statusEl.textContent = check.reason;
        return;
      }
      const next = await dispatchAction(MESSAGE_TYPES.SET_CUSTOM_STUN, {
        customStunServer: check.normalized
      });
      renderState(next);
      statusEl.textContent = `Saved custom STUN server: ${check.normalized}`;
    } else {
      const next = await dispatchAction(MESSAGE_TYPES.SET_CUSTOM_STUN, {
        customStunServer: ''
      });
      renderState(next);
      statusEl.textContent = 'Reset to default STUN server.';
    }
  });

  document.getElementById('runLocalDiagBtn').addEventListener('click', () => {
    executeDiagnostics('local');
  });

  document.getElementById('runStunDiagBtn').addEventListener('click', () => {
    executeDiagnostics('remote_stun');
  });
});
