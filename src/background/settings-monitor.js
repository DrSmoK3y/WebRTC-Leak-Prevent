import { getApiRoot } from '../core/capabilities.js';
import {
  isMonitorSuppressed,
  verifyAndRecoverProtection
} from './protection-manager.js';

let monitorRegistered = false;

export function initSettingsMonitor() {
  if (monitorRegistered) {
    return;
  }

  const api = getApiRoot();
  const policySetting = api?.privacy?.network?.webRTCIPHandlingPolicy;

  if (policySetting?.onChange?.addListener) {
    policySetting.onChange.addListener(() => {
      if (isMonitorSuppressed()) {
        return;
      }
      verifyAndRecoverProtection('external_change').catch(() => {});
    });
  }

  monitorRegistered = true;
}
