import { MESSAGE_TYPES } from '../../background/lifecycle.js';
import { POLICY_LABELS, PROFILE_IDS } from '../../profiles/protection-profiles.js';
import {
  applyTheme,
  dispatchAction,
  formatShortTime,
  getStatusSvg,
  openFullDashboard
} from '../components/bridge.js';

let currentState = null;

function renderPopup(state) {
  currentState = state;
  applyTheme(state.settings?.theme);

  const statusSection = document.getElementById('statusSection');
  const statusIcon = document.getElementById('statusIcon');
  const statusLabel = document.getElementById('statusLabel');
  const statusDescription = document.getElementById('statusDescription');
  const statusReasons = document.getElementById('statusReasons');
  const enabledToggle = document.getElementById('protectionEnabled');
  const browserName = document.getElementById('browserName');
  const incognitoText = document.getElementById('incognitoText');
  const lastChecked = document.getElementById('lastChecked');
  const effectivePolicy = document.getElementById('effectivePolicy');
  const profileList = document.getElementById('profileList');
  const customPolicyBox = document.getElementById('customPolicyBox');
  const customPolicySelect = document.getElementById('customPolicySelect');

  const {
    evaluation,
    settings,
    browser,
    capabilities,
    availableProfiles,
    effectivePolicy: policyState,
    incognitoAllowed,
    checkedAt
  } = state;

  statusSection.dataset.status = evaluation.status;
  statusIcon.innerHTML = getStatusSvg(evaluation.status);
  statusLabel.textContent = evaluation.label;
  statusDescription.textContent = evaluation.description;

  statusReasons.innerHTML = '';
  if (evaluation.reasons?.length) {
    for (const reason of evaluation.reasons) {
      const li = document.createElement('li');
      li.textContent = reason;
      statusReasons.appendChild(li);
    }
    statusReasons.hidden = false;
  } else {
    statusReasons.hidden = true;
  }

  enabledToggle.checked = Boolean(settings.enabled);
  browserName.textContent = browser.name;
  incognitoText.textContent =
    incognitoAllowed === true
      ? 'Incognito: Allowed'
      : incognitoAllowed === false
        ? 'Incognito: Not enabled'
        : 'Incognito: N/A';
  lastChecked.textContent = `Checked: ${formatShortTime(checkedAt)}`;
  effectivePolicy.textContent = policyState.value || 'unavailable';

  profileList.innerHTML = '';
  for (const profile of availableProfiles) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'profile-item';
    btn.setAttribute('role', 'radio');
    const isActive = settings.activeProfile === profile.id;
    btn.setAttribute('aria-checked', String(isActive));
    btn.disabled = !settings.enabled;

    const radio = document.createElement('span');
    radio.className = 'profile-radio';
    radio.setAttribute('aria-hidden', 'true');

    const textWrap = document.createElement('span');
    textWrap.className = 'profile-text';

    const title = document.createElement('span');
    title.className = 'profile-name';
    title.textContent = profile.recommended ? `${profile.name} · Recommended` : profile.name;

    const sub = document.createElement('span');
    sub.className = 'profile-meta';
    sub.textContent = profile.policy
      ? POLICY_LABELS[profile.policy] || profile.policy
      : 'Select any supported policy';

    textWrap.appendChild(title);
    textWrap.appendChild(sub);
    btn.appendChild(radio);
    btn.appendChild(textWrap);

    btn.addEventListener('click', async () => {
      const customPolicy = document.getElementById('customPolicySelect').value;
      const next = await dispatchAction(MESSAGE_TYPES.SET_PROFILE, {
        activeProfile: profile.id,
        customPolicy
      });
      renderPopup(next);
    });

    profileList.appendChild(btn);
  }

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

  customPolicyBox.hidden = !(
    settings.enabled && settings.activeProfile === PROFILE_IDS.CUSTOM
  );
}

document.addEventListener('DOMContentLoaded', async () => {
  const initial = await dispatchAction(MESSAGE_TYPES.GET_STATE);
  renderPopup(initial);

  document.getElementById('protectionEnabled').addEventListener('change', async (e) => {
    const next = await dispatchAction(MESSAGE_TYPES.SET_ENABLED, { enabled: e.target.checked });
    renderPopup(next);
  });

  document.getElementById('customPolicySelect').addEventListener('change', async (e) => {
    const next = await dispatchAction(MESSAGE_TYPES.SET_PROFILE, {
      activeProfile: PROFILE_IDS.CUSTOM,
      customPolicy: e.target.value
    });
    renderPopup(next);
  });

  document.getElementById('verifyNowBtn').addEventListener('click', async () => {
    const next = await dispatchAction(MESSAGE_TYPES.VERIFY_NOW);
    renderPopup(next);
  });

  document.getElementById('lockdownBtn').addEventListener('click', async () => {
    const next = await dispatchAction(MESSAGE_TYPES.ACTIVATE_LOCKDOWN);
    renderPopup(next);
  });

  document.getElementById('openDashboardBtn').addEventListener('click', openFullDashboard);
  document.getElementById('footerDiagBtn').addEventListener('click', () => {
    if (currentState?.browser?.isExtension && chrome?.tabs?.create) {
      chrome.tabs.create({
        url: chrome.runtime.getURL('src/ui/dashboard/dashboard.html#diagnostics')
      });
      return;
    }
    window.location.href = '/dashboard#diagnostics';
  });
});
