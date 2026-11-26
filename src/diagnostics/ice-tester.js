import { parseIceCandidate, summarizeCandidates } from './candidate-parser.js';

export const DEFAULT_STUN_SERVER = 'stun:stun.l.google.com:19302';
export const DEFAULT_STUN_PROVIDER = 'Google Public STUN (stun.l.google.com:19302)';

export function validateStunUrl(url) {
  if (!url || typeof url !== 'string') {
    return { valid: false, normalized: null, reason: 'STUN URL is empty.' };
  }
  const trimmed = url.trim();
  const match = trimmed.match(/^(stuns?):([a-zA-Z0-9.-]+)(?::(\d{1,5}))?$/i);
  if (!match) {
    return {
      valid: false,
      normalized: null,
      reason: 'Use format stun:host:port or stuns:host:port (e.g., stun:stun.l.google.com:19302).'
    };
  }
  if (match[3]) {
    const port = Number(match[3]);
    if (port < 1 || port > 65535) {
      return { valid: false, normalized: null, reason: 'STUN port must be between 1 and 65535.' };
    }
  }
  return {
    valid: true,
    normalized: `${match[1].toLowerCase()}:${match[2]}${match[3] ? `:${match[3]}` : ''}`,
    reason: null
  };
}

export function checkWebRTCAvailability() {
  const globalObj = typeof globalThis !== 'undefined' ? globalThis : {};
  const PeerConn =
    globalObj.RTCPeerConnection ||
    globalObj.webkitRTCPeerConnection ||
    globalObj.mozRTCPeerConnection ||
    null;

  return {
    supported: Boolean(PeerConn),
    constructorName: PeerConn ? PeerConn.name || 'RTCPeerConnection' : null,
    PeerConnection: PeerConn
  };
}

/**
 * Runs a real browser ICE candidate gathering diagnostic.
 * - mode: 'local' uses iceServers: [] (zero external requests)
 * - mode: 'remote_stun' requires explicit optIn: true and sends STUN binding requests only to the configured STUN server
 */
export async function runIceDiagnostic(options = {}) {
  const {
    mode = 'local',
    optIn = false,
    stunServer = DEFAULT_STUN_SERVER,
    timeoutMs = 3500
  } = options;

  const startedAt = Date.now();
  const availability = checkWebRTCAvailability();

  if (mode === 'remote_stun' && !optIn) {
    return {
      mode,
      executed: false,
      abortedReason: 'Opt-in consent is required before contacting a remote STUN server.',
      webrtcAvailable: availability.supported,
      gatheringState: 'not_started',
      timedOut: false,
      durationMs: 0,
      stunServer: null,
      candidates: [],
      summary: summarizeCandidates([]),
      errors: []
    };
  }

  let iceServers = [];
  let activeStunServer = null;

  if (mode === 'remote_stun') {
    const validation = validateStunUrl(stunServer || DEFAULT_STUN_SERVER);
    if (!validation.valid) {
      return {
        mode,
        executed: false,
        abortedReason: validation.reason,
        webrtcAvailable: availability.supported,
        gatheringState: 'not_started',
        timedOut: false,
        durationMs: 0,
        stunServer: stunServer || null,
        candidates: [],
        summary: summarizeCandidates([]),
        errors: [{ errorCode: null, errorText: validation.reason, url: stunServer || '' }]
      };
    }
    activeStunServer = validation.normalized;
    iceServers = [{ urls: [activeStunServer] }];
  }

  if (!availability.supported || !availability.PeerConnection) {
    return {
      mode,
      executed: false,
      abortedReason: 'RTCPeerConnection is unavailable or disabled in this browser context.',
      webrtcAvailable: false,
      gatheringState: 'unavailable',
      timedOut: false,
      durationMs: Date.now() - startedAt,
      stunServer: activeStunServer,
      candidates: [],
      summary: summarizeCandidates([]),
      errors: []
    };
  }

  const PeerConnection = availability.PeerConnection;
  const rawCandidates = [];
  const parsedCandidates = [];
  const errors = [];
  let gatheringState = 'new';
  let timedOut = false;
  let pc = null;

  try {
    pc = new PeerConnection({ iceServers });
  } catch (err) {
    return {
      mode,
      executed: false,
      abortedReason: err?.message || 'Failed to initialize RTCPeerConnection (WebRTC may be disabled).',
      webrtcAvailable: false,
      gatheringState: 'blocked',
      timedOut: false,
      durationMs: Date.now() - startedAt,
      stunServer: activeStunServer,
      candidates: [],
      summary: summarizeCandidates([]),
      errors: [{ errorCode: null, errorText: err?.message || String(err), url: activeStunServer || '' }]
    };
  }

  await new Promise((resolve) => {
    let finished = false;
    const done = () => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      resolve();
    };

    const timer = setTimeout(() => {
      timedOut = true;
      done();
    }, timeoutMs);

    pc.onicegatheringstatechange = () => {
      gatheringState = pc.iceGatheringState || gatheringState;
      if (gatheringState === 'complete') {
        done();
      }
    };

    pc.onicecandidate = (event) => {
      if (!event.candidate) {
        gatheringState = pc.iceGatheringState || 'complete';
        done();
        return;
      }
      const candidateStr = event.candidate.candidate;
      if (candidateStr) {
        rawCandidates.push(candidateStr);
        const parsed = parseIceCandidate(candidateStr);
        if (parsed) {
          parsedCandidates.push(parsed);
        }
      }
    };

    pc.onicecandidateerror = (event) => {
      errors.push({
        errorCode: event?.errorCode ?? null,
        errorText: event?.errorText || 'ICE candidate gathering error',
        url: event?.url || ''
      });
    };

    try {
      pc.createDataChannel('webrtc-leak-prevent-diagnostic');
      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch((err) => {
          errors.push({
            errorCode: null,
            errorText: err?.message || 'Failed to create local WebRTC offer.',
            url: ''
          });
          done();
        });
    } catch (err) {
      errors.push({
        errorCode: null,
        errorText: err?.message || 'Failed to start ICE gathering.',
        url: ''
      });
      done();
    }
  });

  try {
    pc.close();
  } catch {
    // Ignore close errors
  }

  return {
    mode,
    executed: true,
    abortedReason: null,
    webrtcAvailable: true,
    gatheringState: gatheringState || (timedOut ? 'timeout' : 'complete'),
    timedOut,
    durationMs: Date.now() - startedAt,
    stunServer: activeStunServer,
    candidates: parsedCandidates,
    rawCount: rawCandidates.length,
    summary: summarizeCandidates(parsedCandidates),
    errors
  };
}
