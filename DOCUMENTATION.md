# WebRTC Leak Prevent v2.5 — Simple User Guide

This guide explains **every single button, toggle, status, and feature** inside the extension in plain, easy-to-understand language.

---

## 1. Top Bar Buttons & Master Switch

| Control | What It Does |
| --- | --- |
| **Protection Switch (On / Off)** | Turns WebRTC IP leak protection on or off. When turned **Off**, your browser goes back to its normal default setting. |
| **Lockdown Mode** | A one-click emergency button. It turns on the strictest WebRTC rule allowed by your browser (**Strict** on Chrome/Edge/Brave, **Emergency Disable** on Firefox) and turns **On** all 5 Privacy Hardening protections at the same time. |
| **Verify Protection** | Checks the browser right now to make sure your protection is active and not overridden by another extension. Also clears any temporary pause caused by repeated external resets. |
| **Dark / Light Mode** | Switches the dashboard and popup between dark and light colors. |
| **Download Extension (.zip)** | Appears only on the web preview page so you can download the clean Chromium or Firefox extension zip package. |

---

## 2. WebRTC Protection Profiles

WebRTC is the technology browsers use for voice/video calls (like Google Meet, Discord, or Zoom). Sometimes websites abuse WebRTC to peek at your real local IP or ISP IP even when you use a VPN.

| Profile | Plain-Language Meaning | Best For |
| --- | --- | --- |
| **Balanced Protection** *(Recommended)* | Hides your private home/office Wi-Fi IP while keeping normal voice and video calls working smoothly. | Daily browsing + System VPNs (Nord, Mullvad, WireGuard, Proton, etc.). |
| **Strict Protection** | Blocks direct UDP WebRTC traffic unless it passes through a UDP proxy. May stop some peer-to-peer calls if no UDP proxy exists. | Users on **Browser Extension VPNs / Proxies** or maximum leak safety. |
| **Proxy Only** *(Firefox only)* | Forces WebRTC through Firefox's configured proxy only. Hidden on Chrome/Brave/Edge because Chromium does not have this policy. | Firefox users using a browser proxy. |
| **Custom Protection** | Lets advanced users pick any WebRTC policy supported by their browser manually. | Testing or special setups. |
| **Emergency WebRTC Disable** *(Firefox only)* | Completely disables WebRTC (`RTCPeerConnection`) in Firefox so websites cannot run WebRTC at all. | Maximum lockdown in Firefox. |

### Your Connection Setup (Proxy-Leak Warning)
- **System / OS-level VPN:** VPN runs on your whole computer (TUN/TAP adapter). **Balanced** mode is usually enough.
- **Browser Extension VPN or HTTP/SOCKS Proxy:** Only browser web traffic goes through the proxy. **Balanced** mode can still leak your real ISP IP over WebRTC UDP — so the extension warns you (`Limited` status) unless you switch to **Strict Protection**.
- **Direct Connection:** Regular Wi-Fi/ISP without a VPN. **Balanced** mode still hides your private local IP.

---

## 3. Protection Status Labels & Incognito

| Status | What It Means |
| --- | --- |
| **Protected** | Your chosen WebRTC rule is active and controlled by this extension. |
| **Limited** | Protection is on, **but** either Incognito windows are not covered yet, or you selected Browser Proxy with Balanced mode. |
| **Conflict** | Another extension or company/school administrator controls WebRTC right now. Disable the conflicting extension's WebRTC option to let this extension take control. |
| **Disabled** | Protection is turned off by you, or browser policy is still set to `default`. |
| **Unsupported** | Your current browser does not support that specific setting or API. |

### Incognito / Private Windows
On Chrome, Edge, and Brave, extensions are blocked from private tabs by default. Open `chrome://extensions`, click **Details** on WebRTC Leak Prevent, and turn on **Allow in Incognito** so private windows are protected too.

---

## 4. Browser Privacy Hardening (Zero Extra Permissions)

These 5 switches use your existing `privacy` permission to block extra leaks without asking for any website-reading permissions:

| Setting | What It Stops |
| --- | --- |
| **Disable Network Prediction / Prefetching** | Stops the browser from pre-loading DNS/pages before you click them (which can bypass some privacy rules). |
| **Disable Hyperlink Auditing (`<a ping>`)** | Stops websites from sending secret background tracking pings when you click a link. |
| **Disable HTTP Referrers** | Hides the address of the page you came from when you click a link to a new site. |
| **Disable Alternate Error Pages** | Prevents mistyped website addresses from being sent to a web service for suggestions. |
| **Disable Search Suggestions** | Stops your browser address bar from sending every letter you type to a search engine before you press Enter. |

---

## 5. Page Trap Shield & X-Ray Inspector *(Optional)*

Default installation never asks to read websites. If you turn on **Page Trap Shield**, the browser asks for optional permissions (`scripting` + `tabs` + site access) so it can defend you against sneaky webpage traps:

| Defense / Tool | What Trap It Catches & How It Helps |
| --- | --- |
| **Transparent Overlay / Clickjacking Detector** | Some shady sites put an invisible box (`opacity: 0`) over a "Download" or "Play" button so your click hits an ad instead. **X-Ray** highlights these invisible traps with a dashed red outline. *(We highlight/neutralize overlays instead of forcing `opacity: 1` on everything so normal website menus and animations don't break.)* |
| **Neutralize Invisible Overlay Clicks** | Sets `pointer-events: none` on flagged transparent overlays during an X-Ray scan so your clicks pass straight through to the real button underneath. |
| **New-Tab / Pop-under Redirect Guard** | Catches sneaky `window.open()` and hidden link `.click()` redirects. Instead of jumping to a mystery site, a small box shows you the destination URL and lets you click **Open Anyway** or **Block & Dismiss**. |
| **Tabnabbing Guard (`noopener`)** | Automatically adds `rel="noopener noreferrer"` to `_blank` links so a newly opened tab cannot secretly redirect your original tab. |
| **Back-Button History Trap Guard** | Blocks pages from spamming `history.pushState()` (>4 pushes in 2 seconds) to lock your Back button on an ad page. |
| **Clipboard Hijack Guard** | Stops pages from silently replacing your copied text when you press Copy. |
| **Tiny `1x1` & Off-Screen Traps + Script Count** | **Run X-Ray Scan** also lists microscopic (`0x0` / `1x1`) iframes, off-screen links (`left < -400px`), and shows how many `<script>` tags are running on the page. |

---

## 6. Diagnostics, Recovery & Backups

### WebRTC Diagnostics
- **Run Local Diagnostics (Offline):** Runs completely offline (`iceServers: []`, sends zero network packets). Checks whether WebRTC shows your real local Wi-Fi IP or safely masks it with a `.local` mDNS name.
  - **mDNS (`.local`)** = Safe browser masking (not a leak).
  - **Raw Private IP (`192.168.x.x` / `10.x.x.x`)** = Your private LAN IP appeared.
- **Run Opt-in Remote STUN Test:** Contacts a STUN server **only after you check the consent box**. The STUN server can see your public IP — if your VPN is working, you should see your **VPN exit IP**, not your real ISP IP.
  - **Dual-Stack IPv4 + IPv6 Warning:** Warns you if both IPv4 and IPv6 public addresses appear (which can mean an IPv4-only VPN is leaking IPv6).
- **Copy Report JSON:** Copies the full diagnostic result so you can inspect or save it.

### Recovery, STUN Server, Backups & Activity Log
- **Automatic Profile Recovery:** Automatically puts your WebRTC rule back if another script resets it. Includes an **Anti-Tamper Circuit Breaker** that pauses auto-recovery if something resets the setting more than 3 times in 15 seconds (preventing infinite fighting).
- **Record External Change Alerts:** Saves a local log entry whenever another extension or policy changes your WebRTC setting.
- **Custom STUN Server:** Lets you enter your own `stun:...` or `stuns:...` address for opt-in diagnostics.
- **Export / Import JSON:** Saves or restores all your settings locally as a `.json` file.
- **Local Activity Log:** Filterable history of protection changes and scans stored only on your computer (never stores URLs, browsing history, or IPs).

---

## Known Limitations
- This extension does not replace a full OS VPN or firewall, and does not block non-browser traffic or OS-level DNS leaks.
- **Zero telemetry:** No analytics, no crash uploads, no hidden tracking requests.

---

## Credits
- [WebRTC Leak Prevent](https://github.com/a8763506128977812212307169331690/WebRTC-Leak-Prevent)
- [DrSmoK3y](https://github.com/DrSmoK3y/WebRTC-Leak-Prevent)
