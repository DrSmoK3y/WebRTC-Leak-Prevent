# Changelog

## Version 2.5

### Added
- **Protection Profiles:** Balanced (`default_public_interface_only`), Strict (`disable_non_proxied_udp`), Firefox-only Proxy Only (`proxy_only`), Custom, and capability-gated Emergency Disable.
- **Smart Policy Verification & Conflict Detection:** Read-back verification after every policy change, `levelOfControl` inspection, external `onChange` listener, and non-intrusive conflict reporting.
- **Automatic Recovery & Lifecycle Fixes:** Startup verification and optional auto-recovery when controllable; eliminated unexpected options-tab popups on extension/browser updates (addressing PR #17 lifecycle feedback).
- **Toolbar Status Badges:** Live Green / Yellow / Red / Grey badge and tooltip status indicators.
- **WebRTC ICE Diagnostics:** Offline local ICE gathering test (`iceServers: []`), IPv4/IPv6/mDNS/`srflx`/`relay` candidate parser, technically accurate leak analyzer, and explicit opt-in remote STUN test with custom STUN URL validation.
- **Redesigned UI:** Compact Popup Dashboard and Full Workspace Dashboard with Light/Dark theme, filterable local Activity Log, and JSON Settings Export/Import.
- **Cross-Browser Packaging & Tests:** Separate Chromium MV3 and Firefox manifests, automated `node:test` suite, and zero-dependency release package builder (`Extension/scripts/build-packages.mjs`).
