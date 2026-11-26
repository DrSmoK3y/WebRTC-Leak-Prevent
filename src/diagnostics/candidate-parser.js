/**
 * Parses and classifies WebRTC ICE candidate strings.
 * Pure functions — zero network access, zero telemetry.
 */

export const ADDRESS_CATEGORY = {
  MDNS: 'mdns',
  IPV4_PRIVATE: 'ipv4_private',
  IPV4_PUBLIC: 'ipv4_public',
  IPV6_PRIVATE: 'ipv6_private',
  IPV6_PUBLIC: 'ipv6_public',
  HOSTNAME: 'hostname',
  UNKNOWN: 'unknown'
};

export function isValidIPv4(ip) {
  if (typeof ip !== 'string') return false;
  const match = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return false;
  for (let i = 1; i <= 4; i += 1) {
    const n = Number(match[i]);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

export function isPrivateOrSpecialIPv4(ip) {
  if (!isValidIPv4(ip)) return false;
  const [a, b] = ip.split('.').map(Number);
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT RFC 6598
  if (a === 0) return true;
  return false;
}

export function isValidIPv6(ip) {
  if (typeof ip !== 'string') return false;
  const clean = ip.split('%')[0].trim();
  if (!clean.includes(':')) return false;
  // Basic structural validation for standard & compressed IPv6 (including v4-mapped)
  if (clean.split('::').length > 2) return false;
  const parts = clean.split(':');
  if (parts.length < 3 || parts.length > 8) return false;
  const last = parts[parts.length - 1];
  if (last.includes('.')) {
    if (!isValidIPv4(last)) return false;
    return parts.slice(0, -1).every((p) => p === '' || /^[0-9a-fA-F]{1,4}$/.test(p));
  }
  return parts.every((p) => p === '' || /^[0-9a-fA-F]{1,4}$/.test(p));
}

export function isPrivateOrSpecialIPv6(ip) {
  if (!isValidIPv6(ip)) return false;
  const clean = ip.split('%')[0].toLowerCase().trim();

  if (clean === '::1' || clean === '::') return true;

  // IPv4-mapped IPv6 (::ffff:a.b.c.d)
  const v4Mapped = clean.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (v4Mapped) {
    return isPrivateOrSpecialIPv4(v4Mapped[1]);
  }

  // Expand first hextet if not starting with ::
  const firstHextet = clean.split(':')[0];
  if (!firstHextet) {
    // Starts with :: -> check loopback / unspecified
    return /^::0*1?$/.test(clean);
  }
  const value = parseInt(firstHextet, 16);
  // fc00::/7 Unique Local Address (0xfc00 .. 0xfdff)
  if ((value & 0xfe00) === 0xfc00) return true;
  // fe80::/10 Link-Local (0xfe80 .. 0xfebf)
  if ((value & 0xffc0) === 0xfe80) return true;
  // ff00::/8 Multicast
  if ((value & 0xff00) === 0xff00) return true;

  return false;
}

export function classifyAddress(address) {
  if (!address || typeof address !== 'string') {
    return ADDRESS_CATEGORY.UNKNOWN;
  }
  const trimmed = address.trim();
  if (trimmed.toLowerCase().endsWith('.local')) {
    return ADDRESS_CATEGORY.MDNS;
  }
  if (isValidIPv4(trimmed)) {
    return isPrivateOrSpecialIPv4(trimmed)
      ? ADDRESS_CATEGORY.IPV4_PRIVATE
      : ADDRESS_CATEGORY.IPV4_PUBLIC;
  }
  if (isValidIPv6(trimmed)) {
    return isPrivateOrSpecialIPv6(trimmed)
      ? ADDRESS_CATEGORY.IPV6_PRIVATE
      : ADDRESS_CATEGORY.IPV6_PUBLIC;
  }
  if (/^[a-zA-Z0-9.-]+$/.test(trimmed)) {
    return ADDRESS_CATEGORY.HOSTNAME;
  }
  return ADDRESS_CATEGORY.UNKNOWN;
}

export function parseIceCandidate(rawCandidate) {
  if (!rawCandidate || typeof rawCandidate !== 'string') {
    return null;
  }

  const normalized = rawCandidate.trim().replace(/^a=/i, '');
  if (!normalized.startsWith('candidate:')) {
    return null;
  }

  const tokens = normalized.split(/\s+/);
  if (tokens.length < 8) {
    return null;
  }

  const foundation = tokens[0].slice('candidate:'.length);
  const componentId = Number(tokens[1]);
  const protocol = (tokens[2] || '').toLowerCase();
  const priority = Number(tokens[3]);
  const address = tokens[4];
  const port = Number(tokens[5]);

  let type = 'unknown';
  let relatedAddress = null;
  let relatedPort = null;
  let tcpType = null;

  for (let i = 6; i < tokens.length; i += 1) {
    const key = tokens[i];
    const val = tokens[i + 1];
    if (key === 'typ' && val) {
      type = val.toLowerCase();
      i += 1;
    } else if (key === 'raddr' && val) {
      relatedAddress = val;
      i += 1;
    } else if (key === 'rport' && val) {
      relatedPort = Number(val);
      i += 1;
    } else if (key === 'tcptype' && val) {
      tcpType = val.toLowerCase();
      i += 1;
    }
  }

  const addressCategory = classifyAddress(address);
  const relatedAddressCategory = relatedAddress ? classifyAddress(relatedAddress) : null;

  return {
    foundation,
    component: componentId === 1 ? 'rtp' : componentId === 2 ? 'rtcp' : String(componentId),
    protocol,
    priority: Number.isFinite(priority) ? priority : null,
    address,
    port: Number.isFinite(port) ? port : null,
    type, // 'host' | 'srflx' | 'prflx' | 'relay'
    relatedAddress,
    relatedPort: Number.isFinite(relatedPort) ? relatedPort : null,
    tcpType,
    addressCategory,
    relatedAddressCategory
  };
}

export function summarizeCandidates(parsedCandidates = []) {
  const uniqueAddresses = (predicate) => {
    const set = new Set();
    for (const c of parsedCandidates) {
      if (c && predicate(c)) {
        set.add(c.address);
      }
    }
    return Array.from(set);
  };

  const hostCandidates = parsedCandidates.filter((c) => c.type === 'host');
  const srflxCandidates = parsedCandidates.filter((c) => c.type === 'srflx');
  const prflxCandidates = parsedCandidates.filter((c) => c.type === 'prflx');
  const relayCandidates = parsedCandidates.filter((c) => c.type === 'relay');

  const mdnsAddresses = uniqueAddresses((c) => c.addressCategory === ADDRESS_CATEGORY.MDNS);
  const privateIPv4 = uniqueAddresses((c) => c.addressCategory === ADDRESS_CATEGORY.IPV4_PRIVATE);
  const privateIPv6 = uniqueAddresses((c) => c.addressCategory === ADDRESS_CATEGORY.IPV6_PRIVATE);
  const publicIPv4 = uniqueAddresses((c) => c.addressCategory === ADDRESS_CATEGORY.IPV4_PUBLIC);
  const publicIPv6 = uniqueAddresses((c) => c.addressCategory === ADDRESS_CATEGORY.IPV6_PUBLIC);

  const srflxAddresses = uniqueAddresses((c) => c.type === 'srflx');
  const relayAddresses = uniqueAddresses((c) => c.type === 'relay');

  return {
    totalCandidates: parsedCandidates.length,
    counts: {
      host: hostCandidates.length,
      srflx: srflxCandidates.length,
      prflx: prflxCandidates.length,
      relay: relayCandidates.length,
      mdns: mdnsAddresses.length,
      privateIPv4: privateIPv4.length,
      privateIPv6: privateIPv6.length,
      publicIPv4: publicIPv4.length,
      publicIPv6: publicIPv6.length
    },
    addresses: {
      mdns: mdnsAddresses,
      privateIPv4,
      privateIPv6,
      publicIPv4,
      publicIPv6,
      srflx: srflxAddresses,
      relay: relayAddresses
    }
  };
}
