# WebRTC Leak Prevent
**Version 2.5**

A privacy-first, zero-telemetry browser extension for managing WebRTC IP handling policies, verifying browser enforcement (`levelOfControl`), detecting conflicts with other extensions, and running honest ICE candidate diagnostics.

---

## Features (v2.5)

- **Protection Profiles:**
  - **Balanced Protection** (`default_public_interface_only`, recommended default)
  - **Strict Protection** (`disable_non_proxied_udp`)
  - **Proxy Only** (`proxy_only` — exposed on Mozilla Firefox only)
  - **Custom Protection** & **Emergency WebRTC Disable** (where supported by browser API)
- **Smart Verification & Conflict Detection:** Reads back the effective browser policy and `levelOfControl` (`Protected`, `Limited`, `Conflict`, `Disabled`, `Unsupported`), updates the toolbar badge, and never fights conflicting extensions.
- **Automatic Recovery & Lifecycle Fix:** Verifies state on browser startup and external `onChange` events without opening unexpected tabs on updates.
- **WebRTC Diagnostics:**
  - **Local Offline Diagnostics** (`iceServers: []`): detects raw private IPv4/IPv6 host candidates vs `.local` mDNS obfuscation.
  - **Opt-in Remote STUN Test:** runs only with explicit user consent and full STUN provider disclosure.
- **Privacy Hardening (Zero Extra Permissions):** Toggle protection against network prefetching, hyperlink auditing (`<a ping>`), HTTP referrers, alternate error pages, and address-bar search suggestions, plus one-click **Lockdown Mode**.
- **Page Trap Shield & X-Ray Inspector *(Optional)*:** Requests optional `scripting` + `tabs` permissions only if enabled — catches transparent clickjacking overlays, `1x1`/off-screen traps, unexpected `window.open` / pop-under redirects (with URL preview + Allow/Block toast), Back-button `history.pushState` traps, and clipboard hijacking.
- **Zero-Telemetry UI:** Popup + full Dashboard (Overview, Profiles & Hardening, Page Trap Shield, Diagnostics, Activity Log, Simplified Guide & Docs, Light/Dark theme, JSON export/import).

---

## Browser Compatibility

| Browser | Build Target | Policy Support | Notes |
| --- | --- | --- | --- |
| Google Chrome (102+) | `dist/chromium` | Balanced, Strict, Custom | Incognito requires enabling "Allow in Incognito"; Chrome 102+ supports optional `MAIN`-world Page Trap Shield |
| Brave | `dist/chromium` | Balanced, Strict, Custom | Built-in WebRTC settings respected |
| Microsoft Edge | `dist/chromium` | Balanced, Strict, Custom | Enterprise/managed policies detected as Conflict |
| Mozilla Firefox (115+) | `dist/firefox` | Balanced, Strict, Proxy Only, Custom, Emergency Disable | `proxy_only` and `peerConnectionEnabled` adapter included |

---

## Build & Test

```bash
# Run automated unit tests
npm test

# Build Chromium and Firefox packages into Extension/dist/
npm run build
```

### Load Unpacked in Chromium (Chrome / Brave / Edge)
1. Run `npm run build` (or load `Extension/dist/chromium` directly).
2. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `Extension/dist/chromium`.

### Load Temporarily in Firefox
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on...** and select `Extension/dist/firefox/manifest.json`.

---

## Credits & License

- [WebRTC Leak Prevent](https://github.com/a8763506128977812212307169331690/WebRTC-Leak-Prevent)
- [DrSmoK3y](https://github.com/DrSmoK3y/WebRTC-Leak-Prevent)

Licensed under the Apache License, Version 2.0. See [LICENSE](./LICENSE).
