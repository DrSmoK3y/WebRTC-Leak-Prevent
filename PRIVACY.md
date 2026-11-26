# Privacy Policy — WebRTC Leak Prevent (v2.5)

WebRTC Leak Prevent is built with a **zero-telemetry architecture**:

1. **No Data Collection:** We do not collect, transmit, or sell personal data, IP addresses, browsing history, or usage analytics.
2. **Minimal Permissions:** The extension requests only `storage` and `privacy`, with zero host permissions (`host_permissions: []`).
3. **Local Storage Only:** All preferences, profile selections, custom STUN configuration, and activity log entries (non-PII event summaries) are stored locally in `chrome.storage.local` and can be cleared at any time.
4. **No Hidden Network Requests:** Offline local diagnostics use `iceServers: []`. External STUN requests occur **only** when you explicitly opt in and trigger a remote STUN diagnostic test against your chosen STUN server.
