import { MESSAGE_TYPES } from '../../background/lifecycle.js';
import { PAGE_SHIELD_PERMISSIONS } from '../../background/trap-shield-manager.js';
import {
  DEFAULT_STUN_PROVIDER,
  DEFAULT_STUN_SERVER,
  runIceDiagnostic,
  validateStunUrl
} from '../../diagnostics/ice-tester.js';
import { analyzeDiagnosticResult } from '../../diagnostics/leak-analyzer.js';
import {
  clearXrayHighlights,
  scanDocumentTraps
} from '../../page-shield/trap-detector.js';
import {
  POLICY_LABELS,
  PROFILE_IDS,
  getProfileById
} from '../../profiles/protection-profiles.js';
import {
  applyTheme,
  dispatchAction,
  formatShortTime,
  formatTimestamp,
  getStatusSvg
} from '../components/bridge.js';

const VIEW_LABELS = {
  overview: 'Overview',
  profiles: 'Profiles & Settings',
  shield: 'Page Trap Shield',
  diagnostics: 'Diagnostics',
  activity: 'Activity Log',
  docs: 'Guide & Docs',
  privacy: 'Privacy & About'
};

let currentState = null;
let lastDiagnosticReport = null;
let activeLogFilter = 'all';

function setActiveView(viewId) {
  const validView = VIEW_LABELS[viewId] ? viewId : 'overview';

  document.querySelectorAll('.view-panel').forEach((panel) => {
    panel.hidden = panel.id !== `view-${validView}`;
  });

  document.querySelectorAll('.nav-item').forEach((btn) => {
    if (btn.dataset.view === validView) {
      btn.setAttribute('aria-current', 'page');
    } else {
      btn.removeAttribute('aria-current');
    }
  });

  document.getElementById('breadcrumbTitle').textContent =
    `WebRTC Leak Prevent / ${VIEW_LABELS[validView]}`;
}

function classifyLogCategory(eventName) {
  if (!eventName) return 'protection';
  if (eventName.startsWith('diagnostic_') || eventName === 'xray_scan') return 'diagnostic';
  if (eventName.includes('conflict') || eventName.includes('external_change') || eventName.includes('recover')) {
    return 'conflict';
  }
  return 'protection';
}

function renderActivityTable(logs = []) {
  const tbody = document.getElementById('activityTableBody');
  const emptyState = document.getElementById('activityEmptyState');
  const query = (document.getElementById('logSearchInput').value || '').trim().toLowerCase();

  const filtered = logs.filter((entry) => {
    const cat = classifyLogCategory(entry.event);
    if (activeLogFilter !== 'all' && cat !== activeLogFilter) {
      return false;
    }
    if (query) {
      const hay = `${entry.event} ${entry.status || ''} ${entry.message || ''}`.toLowerCase();
      return hay.includes(query);
    }
    return true;
  });

  tbody.innerHTML = '';
  if (filtered.length === 0) {
    emptyState.hidden = false;
    return;
  }

  emptyState.hidden = true;
  for (const entry of filtered) {
    const tr = document.createElement('tr');

    const tdTime = document.createElement('td');
    tdTime.className = 'tabular';
    tdTime.textContent = formatTimestamp(entry.timestamp);

    const tdEvent = document.createElement('td');
    tdEvent.className = 'mono';
    tdEvent.textContent = entry.event;

    const tdStatus = document.createElement('td');
    tdStatus.textContent = entry.status || '-';

    const tdMsg = document.createElement('td');
    tdMsg.textContent = entry.message || '';

    tr.appendChild(tdTime);
    tr.appendChild(tdEvent);
    tr.appendChild(tdStatus);
    tr.appendChild(tdMsg);
    tbody.appendChild(tr);
  }
}

function renderCapabilitiesTable(state) {
  const tbody = document.getElementById('capabilitiesTableBody');
  const { browser, capabilities } = state;

  const rows = [
    ['Detected Browser', `${browser.name}${browser.isExtension ? '' : ' (Web Preview Shim)'}`],
    ['Privacy API (`webRTCIPHandlingPolicy`)', capabilities.webRTCIPHandlingSupported ? 'Supported' : 'Unavailable'],
    ['Firefox `proxy_only` Policy', capabilities.browser.isFirefox ? 'Supported' : 'Not exposed on Chromium'],
    ['PeerConnection Disable API', capabilities.peerConnectionDisableSupported ? 'Supported' : 'Not exposed on Chromium'],
    ['Policy Change Listener (`onChange`)', capabilities.policyChangeEventsSupported ? 'Supported' : 'Unavailable'],
    ['Toolbar Badge Status', capabilities.actionBadgeSupported ? 'Supported' : 'Unavailable']
  ];

  tbody.innerHTML = '';
  for (const [label, value] of rows) {
    const tr = document.createElement('tr');
    const th = document.createElement('td');
    th.textContent = label;
    const td = document.createElement('td');
    td.textContent = value;
    tr.appendChild(th);
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
}

function renderProfiles(state) {
  const grid = document.getElementById('profileCardsGrid');
  const customPanel = document.getElementById('customPolicyPanel');
  const customSelect = document.getElementById('customPolicySelect');
  const { availableProfiles, settings, capabilities } = state;

  grid.innerHTML = '';
  for (const profile of availableProfiles) {
    const card = document.createElement('button');
    card.type = 'button';
    card.className = 'profile-card';
    card.disabled = !settings.enabled;
    card.setAttribute('aria-pressed', String(settings.activeProfile === profile.id));

    const title = document.createElement('div');
    title.className = 'profile-card-title';
    title.textContent = profile.recommended ? `${profile.name} (Recommended)` : profile.name;

    const meta = document.createElement('div');
    meta.className = 'profile-card-meta mono';
    meta.textContent = profile.policy || 'custom policy';

    const desc = document.createElement('div');
    desc.className = 'profile-card-desc';
    desc.textContent = profile.description;

    card.appendChild(title);
    card.appendChild(meta);
    card.appendChild(desc);

    card.addEventListener('click', async () => {
      const next = await dispatchAction(MESSAGE_TYPES.SET_PROFILE, {
        activeProfile: profile.id,
        customPolicy: customSelect.value
      });
      renderDashboard(next);
    });

    grid.appendChild(card);
  }

  customSelect.innerHTML = '';
  for (const policyVal of capabilities.supportedPolicies) {
    const opt = document.createElement('option');
    opt.value = policyVal;
    opt.textContent = `${POLICY_LABELS[policyVal] || policyVal} (${policyVal})`;
    customSelect.appendChild(opt);
  }
  customSelect.value = capabilities.supportedPolicies.includes(settings.customPolicy)
    ? settings.customPolicy
    : capabilities.supportedPolicies[0];

  customPanel.hidden = !(
    settings.enabled && settings.activeProfile === PROFILE_IDS.CUSTOM
  );
}

function renderHardeningControls(state) {
  const container = document.getElementById('hardeningList');
  const items = state.hardeningStates || [];
  container.innerHTML = '';

  for (const item of items) {
    const row = document.createElement('div');
    row.className = 'hardening-row';

    const textCol = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'setting-title';
    title.textContent = item.label;

    const desc = document.createElement('div');
    desc.className = 'muted-copy';
    desc.textContent = item.description;

    const meta = document.createElement('div');
    meta.className = 'hardening-meta mono';
    meta.textContent = !item.supported
      ? 'Unsupported in this browser'
      : `state: ${item.hardened ? 'hardened' : 'default'} · ${item.levelOfControl || 'unknown'}`;

    textCol.appendChild(title);
    textCol.appendChild(desc);
    textCol.appendChild(meta);

    const switchLabel = document.createElement('label');
    switchLabel.className = 'switch';

    const input = document.createElement('input');
    input.type = 'checkbox';
    input.checked = Boolean(item.hardened);
    input.disabled =
      !item.supported ||
      item.levelOfControl === 'controlled_by_other_extensions' ||
      item.levelOfControl === 'not_controllable';
    input.setAttribute('aria-label', item.label);

    input.addEventListener('change', async (e) => {
      const next = await dispatchAction(MESSAGE_TYPES.SET_HARDENING, {
        key: item.key,
        disabled: e.target.checked
      });
      renderDashboard(next);
    });

    const track = document.createElement('span');
    track.className = 'switch-track';
    switchLabel.appendChild(input);
    switchLabel.appendChild(track);

    row.appendChild(textCol);
    row.appendChild(switchLabel);
    container.appendChild(row);
  }
}

async function syncPreviewShieldScript(pageShieldConfig) {
  if (typeof window === 'undefined' || currentState?.browser?.isExtension) {
    return;
  }
  const cfg = {
    enabled: Boolean(pageShieldConfig?.enabled),
    blockPopups: pageShieldConfig?.blockPopups !== false,
    blockHistoryTrap: pageShieldConfig?.blockHistoryTrap !== false,
    blockClipboardHijack: pageShieldConfig?.blockClipboardHijack !== false
  };

  if (cfg.enabled && !window.__webrtcLPShieldInstalled) {
    await new Promise((resolve) => {
      const s = document.createElement('script');
      s.src = '/src/page-shield/trap-shield-main.js';
      s.onload = resolve;
      s.onerror = resolve;
      document.head.appendChild(s);
    });
  }

  if (window.__webrtcLPShield?.setConfig) {
    window.__webrtcLPShield.setConfig(cfg);
  }
}

function renderPageShieldView(state) {
  const shield = state.settings?.pageShield || {};
  const psState = state.pageShieldState || {};
  const enabled = Boolean(shield.enabled);

  document.getElementById('shieldEnabledToggle').checked = enabled;
  document.getElementById('shieldEnabledText').textContent = enabled ? 'Shield Active' : 'Shield Off';

  const metaLine = document.getElementById('shieldMetaLine');
  if (!state.browser.isExtension) {
    metaLine.textContent = enabled
      ? 'Web Preview: Page Trap Shield active in preview environment (install extension to protect external sites).'
      : 'Web Preview: Install the Chromium or Firefox extension package to enforce Page Trap Shield across websites.';
  } else if (!psState.hasPermission) {
    metaLine.textContent = 'Optional permission not granted yet (will prompt only when turned on).';
  } else {
    metaLine.textContent = psState.registered
      ? 'Optional permissions granted · Registered on http/https websites.'
      : 'Optional permissions granted · Shield currently paused.';
  }

  document.getElementById('shieldPopupsToggle').checked = shield.blockPopups !== false;
  document.getElementById('shieldHistoryToggle').checked = shield.blockHistoryTrap !== false;
  document.getElementById('shieldClipboardToggle').checked = shield.blockClipboardHijack !== false;
  document.getElementById('shieldXrayHighlightToggle').checked = shield.xrayHighlightOverlays !== false;
  document.getElementById('shieldNeutralizeToggle').checked = Boolean(shield.neutralizeHiddenOverlays);

  document.getElementById('xraySubtitle').textContent = state.browser.isExtension
    ? 'Scans the currently open website tab for invisible overlays, hidden 1x1/off-screen elements, and active scripts.'
    : 'In web preview, scans the current page DOM; install the extension to inspect any active website tab.';

  syncPreviewShieldScript(shield).catch(() => {});
}

function renderXrayReport(report) {
  document.getElementById('xrayOverlaysCount').textContent = String(report.transparentOverlays || 0);
  document.getElementById('xrayTinyCount').textContent = String(report.tinyHidden || 0);
  document.getElementById('xrayOffscreenCount').textContent = String(report.offscreenHidden || 0);
  document.getElementById('xrayScriptCount').textContent = String(report.scriptCount || 0);

  const tbody = document.getElementById('xrayFindingsBody');
  tbody.innerHTML = '';

  if (!report.findings || report.findings.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 4;
    td.className = 'muted-copy';
    td.textContent = report.cleared
      ? 'X-Ray highlights cleared.'
      : 'No suspicious transparent overlays or hidden elements detected.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const item of report.findings) {
    const tr = document.createElement('tr');

    const tdType = document.createElement('td');
    tdType.className = 'mono';
    tdType.textContent = item.trapType;

    const tdTag = document.createElement('td');
    tdTag.className = 'mono';
    tdTag.textContent = `<${item.tag}>`;

    const tdStyle = document.createElement('td');
    tdStyle.className = 'mono';
    tdStyle.textContent = `opacity:${item.opacity} · z:${item.zIndex}`;

    const tdTarget = document.createElement('td');
    tdTarget.className = 'mono';
    tdTarget.textContent = item.href || (item.id ? `#${item.id}` : '(no target)');

    tr.appendChild(tdType);
    tr.appendChild(tdTag);
    tr.appendChild(tdStyle);
    tr.appendChild(tdTarget);
    tbody.appendChild(tr);
  }
}

function renderDashboard(state) {
  currentState = state;
  const {
    evaluation,
    settings,
    effectivePolicy,
    browser,
    incognitoAllowed,
    checkedAt,
    logs
  } = state;

  applyTheme(settings.theme);
  document.getElementById('themeToggleBtn').textContent =
    settings.theme === 'dark' ? 'Light mode' : 'Dark mode';

  document.getElementById('previewPopupLink').hidden = browser.isExtension;
  document.getElementById('downloadZipTopBtn').hidden = browser.isExtension;
  document.getElementById('webDownloadBanner').hidden = browser.isExtension;

  const statusCard = document.getElementById('overviewStatusCard');
  statusCard.dataset.status = evaluation.status;
  document.getElementById('overviewStatusIcon').innerHTML = getStatusSvg(evaluation.status);
  document.getElementById('overviewStatusLabel').textContent = evaluation.label;
  document.getElementById('overviewStatusDesc').textContent = evaluation.description;

  const reasonsList = document.getElementById('overviewReasons');
  reasonsList.innerHTML = '';
  if (evaluation.reasons?.length) {
    for (const r of evaluation.reasons) {
      const li = document.createElement('li');
      li.textContent = r;
      reasonsList.appendChild(li);
    }
    reasonsList.hidden = false;
  } else {
    reasonsList.hidden = true;
  }

  document.getElementById('protectionEnabled').checked = Boolean(settings.enabled);
  document.getElementById('enabledStateText').textContent = settings.enabled
    ? 'Protection Active'
    : 'Protection Off';

  const conflictCallout = document.getElementById('conflictCallout');
  if (evaluation.status === 'conflict') {
    conflictCallout.hidden = false;
    document.getElementById('conflictDetails').textContent =
      evaluation.reasons[0] ||
      'Another extension or administrator policy is currently controlling WebRTC privacy settings. Review your installed extensions or managed browser settings.';
  } else {
    conflictCallout.hidden = true;
  }

  const profileObj = getProfileById(settings.activeProfile);
  document.getElementById('kpiProfile').textContent = settings.enabled
    ? profileObj.name
    : 'Disabled';
  document.getElementById('kpiPolicy').textContent = effectivePolicy.value || 'unavailable';
  document.getElementById('kpiControl').textContent = effectivePolicy.levelOfControl || 'unknown';
  document.getElementById('kpiChecked').textContent = formatShortTime(checkedAt);

  const incognitoCopy = document.getElementById('incognitoStatusCopy');
  if (incognitoAllowed === true) {
    incognitoCopy.textContent = 'Enabled — Extension is permitted to enforce policy in Incognito/Private windows.';
  } else if (incognitoAllowed === false) {
    incognitoCopy.textContent = 'Not enabled — Private/Incognito windows are not covered until allowed in browser extension settings.';
  } else {
    incognitoCopy.textContent = 'Unavailable in this environment.';
  }

  document.getElementById('networkContextSelect').value =
    settings.networkContext || 'system_vpn';
  document.getElementById('autoRecoverToggle').checked = Boolean(settings.autoRecover);
  document.getElementById('notifyExternalToggle').checked =
    settings.notifyOnExternalChange !== false;

  const stunInput = document.getElementById('customStunInput');
  if (document.activeElement !== stunInput) {
    stunInput.value = settings.customStunServer || '';
  }

  renderCapabilitiesTable(state);
  renderProfiles(state);
  renderHardeningControls(state);
  renderPageShieldView(state);
  renderActivityTable(logs || []);
}

function renderDiagnosticResults(run, analysis) {
  lastDiagnosticReport = {
    generatedAt: new Date().toISOString(),
    mode: run.mode,
    stunServer: run.stunServer,
    durationMs: run.durationMs,
    gatheringState: run.gatheringState,
    protectionStatus: currentState?.evaluation?.status || null,
    effectivePolicy: currentState?.effectivePolicy?.value || null,
    highlights: analysis.highlights,
    summary: run.summary,
    findings: analysis.findings,
    errors: run.errors
  };

  document.getElementById('copyDiagReportBtn').disabled = false;
  document.getElementById('diagEmptyState').hidden = true;
  document.getElementById('diagResultWrapper').hidden = false;

  const h = analysis.highlights;
  document.getElementById('diagAvail').textContent = h.webrtcAvailability;
  document.getElementById('diagGather').textContent = `${h.iceGathering} (${run.durationMs} ms)`;
  document.getElementById('diagRawLocal').textContent = h.rawLocalIpExposure;
  document.getElementById('diagMdns').textContent = h.mdnsObfuscation;
  document.getElementById('diagPublicIp').textContent = h.publicIpExposure;

  const tbody = document.getElementById('diagCandidatesTableBody');
  tbody.innerHTML = '';

  if (!run.candidates || run.candidates.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 4;
    td.textContent = 'No ICE candidates gathered.';
    tr.appendChild(td);
    tbody.appendChild(tr);
  } else {
    for (const c of run.candidates) {
      const tr = document.createElement('tr');
      const tdType = document.createElement('td');
      tdType.className = 'mono';
      tdType.textContent = `${c.type}/${c.protocol}`;

      const tdAddr = document.createElement('td');
      tdAddr.className = 'mono';
      tdAddr.textContent = c.address;

      const tdCat = document.createElement('td');
      tdCat.textContent = c.addressCategory;

      const tdPort = document.createElement('td');
      tdPort.className = 'num-col mono';
      tdPort.textContent = c.port !== null ? String(c.port) : '-';

      tr.appendChild(tdType);
      tr.appendChild(tdAddr);
      tr.appendChild(tdCat);
      tr.appendChild(tdPort);
      tbody.appendChild(tr);
    }
  }

  const findingsList = document.getElementById('diagFindingsList');
  findingsList.innerHTML = '';
  for (const f of analysis.findings || []) {
    const li = document.createElement('li');
    const strong = document.createElement('strong');
    strong.textContent = `${f.title}: `;
    li.appendChild(strong);
    li.appendChild(document.createTextNode(f.detail));
    findingsList.appendChild(li);
  }
}

async function runDiagnosticsFlow(mode) {
  const localBtn = document.getElementById('runLocalDiagBtn');
  const stunBtn = document.getElementById('runStunDiagBtn');
  const statusText = document.getElementById('diagStatusText');
  const optIn = document.getElementById('remoteStunOptIn').checked;

  let stunServer = currentState?.settings?.customStunServer || DEFAULT_STUN_SERVER;
  if (mode === 'remote_stun') {
    if (!optIn) {
      statusText.textContent = 'Please check the opt-in consent box before running remote STUN testing.';
      return;
    }
    const validation = validateStunUrl(stunServer);
    if (!validation.valid) {
      statusText.textContent = validation.reason;
      return;
    }
    stunServer = validation.normalized;
  }

  localBtn.disabled = true;
  stunBtn.disabled = true;
  statusText.textContent =
    mode === 'remote_stun'
      ? `Running opt-in remote STUN diagnostic via ${stunServer}...`
      : 'Running offline local ICE gathering test...';

  try {
    const run = await runIceDiagnostic({
      mode,
      optIn: mode === 'remote_stun' ? optIn : false,
      stunServer
    });
    const analysis = analyzeDiagnosticResult(run, currentState);
    renderDiagnosticResults(run, analysis);

    const next = await dispatchAction(MESSAGE_TYPES.RECORD_DIAGNOSTIC, {
      summary: {
        mode: run.mode,
        counts: run.summary?.counts,
        gatheringState: run.gatheringState
      }
    });
    renderDashboard(next);
    statusText.textContent = run.executed
      ? `Completed in ${run.durationMs} ms (${run.summary?.totalCandidates || 0} candidates).`
      : run.abortedReason || 'Diagnostic did not run.';
  } finally {
    localBtn.disabled = false;
    stunBtn.disabled = false;
  }
}

async function requestShieldPermissionsFromUserGesture() {
  if (!currentState?.browser?.isExtension) {
    return true;
  }
  if (!chrome?.permissions?.request) {
    return false;
  }
  return new Promise((resolve) => {
    try {
      chrome.permissions.request(PAGE_SHIELD_PERMISSIONS, (granted) => {
        resolve(Boolean(granted));
      });
    } catch {
      resolve(false);
    }
  });
}

document.addEventListener('DOMContentLoaded', async () => {
  const initialHash = (window.location.hash || '').replace('#', '');
  setActiveView(initialHash || 'overview');

  document.getElementById('stunDisclosureText').textContent =
    `Opt-in STUN testing contacts ${DEFAULT_STUN_PROVIDER} (or your custom STUN server configured in Profiles & Settings). The STUN server can observe your public IP address during the test.`;

  const initialState = await dispatchAction(MESSAGE_TYPES.GET_STATE);
  renderDashboard(initialState);

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      setActiveView(btn.dataset.view);
    });
  });

  document.getElementById('goDiagnosticsBtn').addEventListener('click', () => setActiveView('diagnostics'));
  document.getElementById('goProfilesBtn').addEventListener('click', () => setActiveView('profiles'));
  document.getElementById('goDocsBtn').addEventListener('click', () => setActiveView('docs'));

  document.getElementById('themeToggleBtn').addEventListener('click', async () => {
    const nextTheme = currentState?.settings?.theme === 'dark' ? 'light' : 'dark';
    const next = await dispatchAction(MESSAGE_TYPES.SET_PREFERENCES, {
      preferences: { theme: nextTheme }
    });
    renderDashboard(next);
  });

  document.getElementById('verifyNowBtn').addEventListener('click', async () => {
    const next = await dispatchAction(MESSAGE_TYPES.VERIFY_NOW);
    renderDashboard(next);
  });

  const handleLockdown = async () => {
    const next = await dispatchAction(MESSAGE_TYPES.ACTIVATE_LOCKDOWN);
    renderDashboard(next);
  };
  document.getElementById('lockdownModeBtn').addEventListener('click', handleLockdown);
  document.getElementById('lockdownHardeningBtn').addEventListener('click', handleLockdown);

  document.getElementById('protectionEnabled').addEventListener('change', async (e) => {
    const next = await dispatchAction(MESSAGE_TYPES.SET_ENABLED, { enabled: e.target.checked });
    renderDashboard(next);
  });

  document.getElementById('networkContextSelect').addEventListener('change', async (e) => {
    const next = await dispatchAction(MESSAGE_TYPES.SET_NETWORK_CONTEXT, {
      networkContext: e.target.value
    });
    renderDashboard(next);
  });

  document.getElementById('customPolicySelect').addEventListener('change', async (e) => {
    const next = await dispatchAction(MESSAGE_TYPES.SET_PROFILE, {
      activeProfile: PROFILE_IDS.CUSTOM,
      customPolicy: e.target.value
    });
    renderDashboard(next);
  });

  document.getElementById('autoRecoverToggle').addEventListener('change', async (e) => {
    const next = await dispatchAction(MESSAGE_TYPES.SET_PREFERENCES, {
      preferences: { autoRecover: e.target.checked }
    });
    renderDashboard(next);
  });

  document.getElementById('notifyExternalToggle').addEventListener('change', async (e) => {
    const next = await dispatchAction(MESSAGE_TYPES.SET_PREFERENCES, {
      preferences: { notifyOnExternalChange: e.target.checked }
    });
    renderDashboard(next);
  });

  // Page Trap Shield controls
  document.getElementById('shieldEnabledToggle').addEventListener('change', async (e) => {
    const feedback = document.getElementById('shieldFeedback');
    const wantEnable = e.target.checked;
    feedback.hidden = true;

    if (wantEnable) {
      const granted = await requestShieldPermissionsFromUserGesture();
      if (!granted) {
        e.target.checked = false;
        feedback.hidden = false;
        feedback.textContent =
          'Optional scripting & tabs permissions were declined. Page Trap Shield remains off while WebRTC leak protection stays active.';
        return;
      }
    }

    const next = await dispatchAction(MESSAGE_TYPES.UPDATE_PAGE_SHIELD, {
      pageShield: { enabled: wantEnable }
    });
    renderDashboard(next);
  });

  const shieldOptionBindings = [
    ['shieldPopupsToggle', 'blockPopups'],
    ['shieldHistoryToggle', 'blockHistoryTrap'],
    ['shieldClipboardToggle', 'blockClipboardHijack'],
    ['shieldXrayHighlightToggle', 'xrayHighlightOverlays'],
    ['shieldNeutralizeToggle', 'neutralizeHiddenOverlays']
  ];
  for (const [elId, prop] of shieldOptionBindings) {
    document.getElementById(elId).addEventListener('change', async (e) => {
      const next = await dispatchAction(MESSAGE_TYPES.UPDATE_PAGE_SHIELD, {
        pageShield: { [prop]: e.target.checked }
      });
      renderDashboard(next);
    });
  }

  document.getElementById('runXrayBtn').addEventListener('click', async () => {
    const statusLine = document.getElementById('xrayStatusLine');
    const shieldCfg = currentState?.settings?.pageShield || {};
    const opts = {
      highlight: shieldCfg.xrayHighlightOverlays !== false,
      neutralizeOverlays: Boolean(shieldCfg.neutralizeHiddenOverlays)
    };

    if (currentState?.browser?.isExtension) {
      if (!currentState?.pageShieldState?.hasPermission) {
        const granted = await requestShieldPermissionsFromUserGesture();
        if (!granted) {
          statusLine.textContent = 'Grant optional permissions (enable Page Trap Shield) to scan active browser tabs.';
          return;
        }
      }
      const res = await dispatchAction(MESSAGE_TYPES.RUN_XRAY_ACTIVE_TAB, { options: opts });
      if (!res?.ok) {
        statusLine.textContent = res?.reason || 'Could not scan active tab.';
        return;
      }
      renderXrayReport(res.report);
      statusLine.textContent = `Scanned active tab: found ${res.report.totalTraps} trap elements and ${res.report.scriptCount} scripts.`;
      const refreshed = await dispatchAction(MESSAGE_TYPES.GET_STATE);
      renderDashboard(refreshed);
      return;
    }

    const report = scanDocumentTraps(document, opts);
    renderXrayReport(report);
    statusLine.textContent = `Scanned preview page: found ${report.totalTraps} trap elements and ${report.scriptCount} page scripts.`;
  });

  document.getElementById('clearXrayBtn').addEventListener('click', async () => {
    const statusLine = document.getElementById('xrayStatusLine');
    if (currentState?.browser?.isExtension) {
      await dispatchAction(MESSAGE_TYPES.RUN_XRAY_ACTIVE_TAB, { options: { clearOnly: true } });
      statusLine.textContent = 'Cleared X-Ray highlights on active tab.';
      return;
    }
    clearXrayHighlights(document);
    statusLine.textContent = 'Cleared X-Ray highlights.';
  });

  // Docs Search
  document.getElementById('docsSearchInput').addEventListener('input', (e) => {
    const q = (e.target.value || '').trim().toLowerCase();
    document.querySelectorAll('#docsCardsContainer .doc-card').forEach((card) => {
      card.hidden = q ? !card.textContent.toLowerCase().includes(q) : false;
    });
  });

  document.getElementById('saveStunBtn').addEventListener('click', async () => {
    const input = document.getElementById('customStunInput');
    const feedback = document.getElementById('stunSaveFeedback');
    const val = (input.value || '').trim();
    feedback.hidden = false;

    if (val) {
      const check = validateStunUrl(val);
      if (!check.valid) {
        feedback.textContent = check.reason;
        return;
      }
      const next = await dispatchAction(MESSAGE_TYPES.SET_CUSTOM_STUN, {
        customStunServer: check.normalized
      });
      renderDashboard(next);
      feedback.textContent = `Saved custom STUN server: ${check.normalized}`;
    } else {
      const next = await dispatchAction(MESSAGE_TYPES.SET_CUSTOM_STUN, {
        customStunServer: ''
      });
      renderDashboard(next);
      feedback.textContent = 'Reset to default STUN server.';
    }
  });

  document.getElementById('exportSettingsBtn').addEventListener('click', () => {
    if (!currentState?.settings) return;
    const payload = {
      schemaVersion: 2,
      exportedAt: new Date().toISOString(),
      settings: {
        enabled: currentState.settings.enabled,
        activeProfile: currentState.settings.activeProfile,
        customPolicy: currentState.settings.customPolicy,
        networkContext: currentState.settings.networkContext,
        autoRecover: currentState.settings.autoRecover,
        notifyOnExternalChange: currentState.settings.notifyOnExternalChange,
        theme: currentState.settings.theme,
        customStunServer: currentState.settings.customStunServer,
        hardening: currentState.settings.hardening,
        pageShield: currentState.settings.pageShield
      }
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'webrtc-leak-prevent-settings.json';
    a.click();
    URL.revokeObjectURL(url);
  });

  document.getElementById('importSettingsInput').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    const feedback = document.getElementById('importFeedback');
    feedback.hidden = false;
    if (!file) return;

    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const next = await dispatchAction(MESSAGE_TYPES.IMPORT_SETTINGS, { bundle: parsed });
      renderDashboard(next);
      feedback.textContent = 'Settings imported and applied successfully.';
    } catch (err) {
      feedback.textContent = `Import failed: ${err?.message || 'Invalid JSON file'}`;
    } finally {
      e.target.value = '';
    }
  });

  document.getElementById('runLocalDiagBtn').addEventListener('click', () => runDiagnosticsFlow('local'));
  document.getElementById('runStunDiagBtn').addEventListener('click', () => runDiagnosticsFlow('remote_stun'));

  document.getElementById('copyDiagReportBtn').addEventListener('click', async () => {
    if (!lastDiagnosticReport) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(lastDiagnosticReport, null, 2));
      document.getElementById('diagStatusText').textContent = 'Diagnostic JSON report copied to clipboard.';
    } catch {
      document.getElementById('diagStatusText').textContent = 'Clipboard permission unavailable in this context.';
    }
  });

  document.querySelectorAll('[data-log-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeLogFilter = btn.dataset.logFilter || 'all';
      document.querySelectorAll('[data-log-filter]').forEach((b) => {
        b.classList.toggle('active', b === btn);
      });
      renderActivityTable(currentState?.logs || []);
    });
  });

  document.getElementById('logSearchInput').addEventListener('input', () => {
    renderActivityTable(currentState?.logs || []);
  });

  document.getElementById('clearLogsBtn').addEventListener('click', async () => {
    const next = await dispatchAction(MESSAGE_TYPES.CLEAR_LOGS);
    renderDashboard(next);
  });
});
