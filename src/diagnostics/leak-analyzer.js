import { POLICY_VALUES } from '../core/capabilities.js';

export const FINDING_SEVERITY = {
  INFO: 'info',
  OK: 'ok',
  NOTICE: 'notice',
  WARNING: 'warning'
};

/**
 * Produces technically accurate diagnostic interpretations without
 * making misleading security guarantees or fake VPN claims.
 */
export function analyzeDiagnosticResult(diagnosticRun, protectionSnapshot = null) {
  const findings = [];
  const summary = diagnosticRun?.summary || {
    totalCandidates: 0,
    counts: {
      host: 0,
      srflx: 0,
      prflx: 0,
      relay: 0,
      mdns: 0,
      privateIPv4: 0,
      privateIPv6: 0,
      publicIPv4: 0,
      publicIPv6: 0
    },
    addresses: {
      mdns: [],
      privateIPv4: [],
      privateIPv6: [],
      publicIPv4: [],
      publicIPv6: [],
      srflx: [],
      relay: []
    }
  };

  const effectivePolicy = protectionSnapshot?.effectivePolicy?.value || null;
  const incognitoAllowed = protectionSnapshot?.incognitoAllowed;

  if (!diagnosticRun?.webrtcAvailable) {
    findings.push({
      severity: FINDING_SEVERITY.OK,
      title: 'WebRTC PeerConnection Unavailable or Disabled',
      detail:
        diagnosticRun?.abortedReason ||
        'RTCPeerConnection is disabled or unavailable in this browser context, so no ICE IP candidates were gathered.'
    });
    return {
      findings,
      highlights: {
        webrtcAvailability: 'Unavailable / Disabled',
        iceGathering: diagnosticRun?.gatheringState || 'unavailable',
        rawLocalIpExposure: 'Not detected',
        mdnsObfuscation: 'Not detected',
        publicIpExposure: diagnosticRun?.mode === 'remote_stun' ? 'Not detected' : 'Not tested'
      }
    };
  }

  if (diagnosticRun.mode === 'remote_stun' && !diagnosticRun.executed) {
    findings.push({
      severity: FINDING_SEVERITY.INFO,
      title: 'Remote STUN Test Not Executed',
      detail: diagnosticRun.abortedReason || 'Opt-in consent is required for remote STUN testing.'
    });
  }

  const hasRawPrivate = summary.counts.privateIPv4 > 0 || summary.counts.privateIPv6 > 0;
  const hasMdns = summary.counts.mdns > 0;
  const hasSrflx = summary.counts.srflx > 0;
  const hasRelay = summary.counts.relay > 0;

  if (hasRawPrivate) {
    findings.push({
      severity: FINDING_SEVERITY.WARNING,
      title: 'Raw Private/Local IP Candidates Detected',
      detail:
        'WebRTC gathered raw local network IP candidates (host). This commonly happens when the policy allows private interfaces (e.g., default_public_and_private_interfaces or unrestricted default).'
    });
  } else {
    findings.push({
      severity: FINDING_SEVERITY.OK,
      title: 'No Raw Private IP Candidates Detected',
      detail:
        'No raw RFC1918/private IPv4 or local IPv6 host candidates were exposed during this ICE gathering run.'
    });
  }

  if (hasMdns) {
    findings.push({
      severity: FINDING_SEVERITY.INFO,
      title: 'mDNS (.local) Candidates Detected',
      detail:
        'Browser obfuscated local addresses using mDNS (.local) identifiers. Detecting mDNS candidates is normal privacy behavior and is not a raw local IP leak.'
    });
  }

  if (diagnosticRun.mode === 'remote_stun' && diagnosticRun.executed) {
    const hasPublicIPv4 = summary.counts.publicIPv4 > 0;
    const hasPublicIPv6 = summary.counts.publicIPv6 > 0;

    if (hasPublicIPv4 && hasPublicIPv6) {
      findings.push({
        severity: FINDING_SEVERITY.WARNING,
        title: 'Dual-Stack IPv4 + IPv6 Public Candidates Detected',
        detail:
          'WebRTC gathered both IPv4 and IPv6 public candidates. If your VPN only tunnels IPv4, the IPv6 address may expose your native ISP connection.'
      });
    }

    if (hasSrflx) {
      findings.push({
        severity: FINDING_SEVERITY.NOTICE,
        title: 'Server-Reflexive (Public-Facing) Candidate Observed',
        detail:
          'A server-reflexive (srflx) candidate was returned via the selected STUN server. Note: Seeing a srflx candidate does not automatically prove a leak — if using a VPN, verify whether this IP matches your VPN exit IP rather than your ISP IP.'
      });
    } else if (effectivePolicy === POLICY_VALUES.DISABLE_NON_PROXIED_UDP || effectivePolicy === POLICY_VALUES.PROXY_ONLY) {
      findings.push({
        severity: FINDING_SEVERITY.OK,
        title: 'No Non-Proxied Public STUN Candidates Observed',
        detail:
          'No server-reflexive (srflx) candidates were returned during the STUN test, consistent with non-proxied UDP restriction.'
      });
    } else {
      findings.push({
        severity: FINDING_SEVERITY.INFO,
        title: 'No Server-Reflexive Candidates Returned',
        detail:
          'The STUN server did not return a srflx candidate (UDP may be blocked by firewall, proxy policy, or network restrictions).'
      });
    }
  }

  if (hasRelay) {
    findings.push({
      severity: FINDING_SEVERITY.INFO,
      title: 'Relay Candidates Detected',
      detail: 'ICE gathering reported TURN relay candidates.'
    });
  }

  if (diagnosticRun.errors?.length > 0) {
    findings.push({
      severity: FINDING_SEVERITY.INFO,
      title: `ICE Candidate Errors Recorded (${diagnosticRun.errors.length})`,
      detail:
        'Some ICE servers or interfaces returned candidate errors during gathering. This is normal when non-proxied UDP or STUN is restricted by policy.'
    });
  }

  if (incognitoAllowed === false) {
    findings.push({
      severity: FINDING_SEVERITY.NOTICE,
      title: 'Incognito Coverage Note',
      detail:
        'Allow this extension in Incognito/Private mode from browser extension settings if you want the same WebRTC policy enforced in private windows.'
    });
  }

  return {
    findings,
    highlights: {
      webrtcAvailability: 'Available',
      iceGathering: diagnosticRun.timedOut
        ? 'Completed (Timed out)'
        : diagnosticRun.gatheringState || 'complete',
      rawLocalIpExposure: hasRawPrivate ? 'Detected' : 'Not detected',
      mdnsObfuscation: hasMdns ? 'Detected' : 'Not detected',
      publicIpExposure:
        diagnosticRun.mode !== 'remote_stun' || !diagnosticRun.executed
          ? 'Not tested (local mode)'
          : hasSrflx || summary.counts.publicIPv4 > 0 || summary.counts.publicIPv6 > 0
            ? 'Observed via STUN'
            : 'Not detected'
    }
  };
}
