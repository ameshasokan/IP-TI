import dns from 'node:dns/promises';
import net from 'node:net';
import type {
  DnsblCheck,
  GeolocationInfo,
  GreyNoiseReport,
  IpIntelligenceReport,
  NetworkInfo,
  OpenPortEntry,
  OtxPulseReport,
  OtxValidation,
  ParsedCpe,
  PortExposure,
  SourceStatus,
  ThreatVerdict,
  VulnerabilityEntry,
} from '../src/types/threatIntel.ts';

const USER_AGENT = 'MeridianTI-Workbench/1.0 (+https://meridian-ti.local)';
const FETCH_TIMEOUT_MS = 6500;
const CACHE_TTL_MS = 5 * 60 * 1000;
const MAX_CACHE_ENTRIES = 500;

interface CacheEntry {
  report: IpIntelligenceReport;
  expiresAt: number;
}

const reportCache = new Map<string, CacheEntry>();

// Standard IANA & security-relevant port metadata
const PORT_CATALOG: Record<
  number,
  { protocol: string; service: string; category: string; exposure: PortExposure; note: string }
> = {
  20: { protocol: 'TCP', service: 'FTP-Data', category: 'File Transfer', exposure: 'elevated', note: 'Cleartext file transfer data channel' },
  21: { protocol: 'TCP', service: 'FTP', category: 'File Transfer', exposure: 'elevated', note: 'Unencrypted file transfer control; verify anonymous access disabled' },
  22: { protocol: 'TCP', service: 'SSH', category: 'Remote Access', exposure: 'elevated', note: 'Remote shell access; frequent target for credential stuffing' },
  23: { protocol: 'TCP', service: 'Telnet', category: 'Remote Access', exposure: 'high', note: 'Legacy unencrypted remote terminal; high compromise risk' },
  25: { protocol: 'TCP', service: 'SMTP', category: 'Mail', exposure: 'standard', note: 'Mail transfer agent; verify open-relay protections' },
  53: { protocol: 'TCP/UDP', service: 'DNS', category: 'Infrastructure', exposure: 'standard', note: 'Domain name resolution; verify recursion restrictions' },
  67: { protocol: 'UDP', service: 'DHCP', category: 'Infrastructure', exposure: 'elevated', note: 'Dynamic host configuration normally restricted to LAN' },
  69: { protocol: 'UDP', service: 'TFTP', category: 'File Transfer', exposure: 'high', note: 'Unauthenticated trivial file transfer protocol' },
  80: { protocol: 'TCP', service: 'HTTP', category: 'Web', exposure: 'standard', note: 'Unencrypted web service' },
  88: { protocol: 'TCP/UDP', service: 'Kerberos', category: 'Identity', exposure: 'high', note: 'Active Directory authentication service exposed externally' },
  110: { protocol: 'TCP', service: 'POP3', category: 'Mail', exposure: 'elevated', note: 'Cleartext mailbox retrieval protocol' },
  111: { protocol: 'TCP/UDP', service: 'RPCbind', category: 'System', exposure: 'high', note: 'Unix RPC portmapper; commonly abused for DDoS reflection & enumeration' },
  123: { protocol: 'UDP', service: 'NTP', category: 'Infrastructure', exposure: 'standard', note: 'Network time sync; check monlist amplification hardening' },
  135: { protocol: 'TCP', service: 'MS-RPC', category: 'Windows', exposure: 'high', note: 'Microsoft RPC endpoint mapper exposed to public internet' },
  137: { protocol: 'UDP', service: 'NetBIOS-NS', category: 'Windows', exposure: 'high', note: 'NetBIOS name service leaks internal host metadata' },
  139: { protocol: 'TCP', service: 'NetBIOS-SSN', category: 'Windows', exposure: 'high', note: 'Legacy Windows file sharing session service' },
  143: { protocol: 'TCP', service: 'IMAP', category: 'Mail', exposure: 'elevated', note: 'Unencrypted mail access; prefer IMAPS 993' },
  161: { protocol: 'UDP', service: 'SNMP', category: 'Management', exposure: 'high', note: 'Network management protocol; DDoS amplification & community string risk' },
  179: { protocol: 'TCP', service: 'BGP', category: 'Routing', exposure: 'standard', note: 'Border Gateway Protocol routing peer' },
  389: { protocol: 'TCP', service: 'LDAP', category: 'Identity', exposure: 'high', note: 'Directory service exposed externally; check anonymous binds' },
  443: { protocol: 'TCP', service: 'HTTPS', category: 'Web', exposure: 'standard', note: 'TLS-encrypted web service' },
  445: { protocol: 'TCP', service: 'SMB', category: 'File Sharing', exposure: 'high', note: 'Server Message Block; primary vector for ransomware & worm propagation' },
  465: { protocol: 'TCP', service: 'SMTPS', category: 'Mail', exposure: 'standard', note: 'TLS-wrapped mail submission' },
  500: { protocol: 'UDP', service: 'IKE / IPsec', category: 'VPN', exposure: 'standard', note: 'IPsec VPN key exchange endpoint' },
  514: { protocol: 'UDP', service: 'Syslog', category: 'Logging', exposure: 'elevated', note: 'Remote log collector exposed to external senders' },
  587: { protocol: 'TCP', service: 'SMTP-Sub', category: 'Mail', exposure: 'standard', note: 'Authenticated mail submission port' },
  636: { protocol: 'TCP', service: 'LDAPS', category: 'Identity', exposure: 'elevated', note: 'TLS-encrypted directory service' },
  873: { protocol: 'TCP', service: 'Rsync', category: 'File Transfer', exposure: 'high', note: 'File synchronization daemon; check unauthenticated module exposure' },
  993: { protocol: 'TCP', service: 'IMAPS', category: 'Mail', exposure: 'standard', note: 'TLS-encrypted IMAP mailbox access' },
  995: { protocol: 'TCP', service: 'POP3S', category: 'Mail', exposure: 'standard', note: 'TLS-encrypted POP3 mailbox access' },
  1194: { protocol: 'UDP', service: 'OpenVPN', category: 'VPN', exposure: 'standard', note: 'OpenVPN remote access endpoint' },
  1433: { protocol: 'TCP', service: 'MSSQL', category: 'Database', exposure: 'high', note: 'Microsoft SQL Server directly reachable from internet' },
  1521: { protocol: 'TCP', service: 'Oracle DB', category: 'Database', exposure: 'high', note: 'Oracle database listener exposed publicly' },
  1723: { protocol: 'TCP', service: 'PPTP', category: 'VPN', exposure: 'high', note: 'Deprecated VPN protocol with known cryptographic weaknesses' },
  1883: { protocol: 'TCP', service: 'MQTT', category: 'IoT', exposure: 'elevated', note: 'Unencrypted IoT message broker' },
  2049: { protocol: 'TCP/UDP', service: 'NFS', category: 'File Sharing', exposure: 'high', note: 'Network File System export reachable externally' },
  2222: { protocol: 'TCP', service: 'SSH-Alt', category: 'Remote Access', exposure: 'elevated', note: 'Alternate SSH or DirectAdmin management port' },
  2375: { protocol: 'TCP', service: 'Docker API', category: 'Container', exposure: 'high', note: 'Unauthenticated Docker daemon API; critical remote takeover risk' },
  2376: { protocol: 'TCP', service: 'Docker TLS', category: 'Container', exposure: 'elevated', note: 'TLS-enabled Docker daemon API' },
  3000: { protocol: 'TCP', service: 'Web/Dev', category: 'Application', exposure: 'elevated', note: 'Common web application or Grafana dashboard port' },
  3306: { protocol: 'TCP', service: 'MySQL', category: 'Database', exposure: 'high', note: 'MySQL / MariaDB database exposed to public internet' },
  3389: { protocol: 'TCP', service: 'RDP', category: 'Remote Access', exposure: 'high', note: 'Windows Remote Desktop; high-value target for brute-force & exploits' },
  4443: { protocol: 'TCP', service: 'HTTPS-Alt', category: 'Web', exposure: 'standard', note: 'Alternate TLS web management or proxy port' },
  4500: { protocol: 'UDP', service: 'IPsec NAT-T', category: 'VPN', exposure: 'standard', note: 'IPsec VPN NAT traversal' },
  5060: { protocol: 'TCP/UDP', service: 'SIP', category: 'VoIP', exposure: 'elevated', note: 'VoIP signaling; frequently targeted for toll fraud' },
  5432: { protocol: 'TCP', service: 'PostgreSQL', category: 'Database', exposure: 'high', note: 'PostgreSQL database exposed externally' },
  5672: { protocol: 'TCP', service: 'AMQP', category: 'Messaging', exposure: 'elevated', note: 'RabbitMQ / AMQP message broker' },
  5900: { protocol: 'TCP', service: 'VNC', category: 'Remote Access', exposure: 'high', note: 'Virtual Network Computing remote desktop service' },
  5985: { protocol: 'TCP', service: 'WinRM-HTTP', category: 'Remote Access', exposure: 'high', note: 'Windows Remote Management over HTTP' },
  5986: { protocol: 'TCP', service: 'WinRM-HTTPS', category: 'Remote Access', exposure: 'elevated', note: 'Windows Remote Management over HTTPS' },
  6379: { protocol: 'TCP', service: 'Redis', category: 'Database', exposure: 'high', note: 'In-memory datastore; critical risk if unauthenticated' },
  6443: { protocol: 'TCP', service: 'Kubernetes API', category: 'Container', exposure: 'elevated', note: 'Kubernetes control-plane API server' },
  8000: { protocol: 'TCP', service: 'HTTP-Alt', category: 'Web', exposure: 'standard', note: 'Alternate HTTP application service' },
  8080: { protocol: 'TCP', service: 'HTTP-Proxy', category: 'Web', exposure: 'standard', note: 'Alternate HTTP web server or proxy' },
  8081: { protocol: 'TCP', service: 'HTTP-Alt', category: 'Web', exposure: 'standard', note: 'Alternate HTTP application port' },
  8443: { protocol: 'TCP', service: 'HTTPS-Alt', category: 'Web', exposure: 'standard', note: 'Alternate HTTPS web or admin console' },
  8888: { protocol: 'TCP', service: 'HTTP-Alt', category: 'Application', exposure: 'elevated', note: 'Common proxy or Jupyter/admin interface' },
  9000: { protocol: 'TCP', service: 'App/Admin', category: 'Application', exposure: 'elevated', note: 'Common Portainer, SonarQube, or PHP-FPM port' },
  9001: { protocol: 'TCP', service: 'Tor ORPort', category: 'Anonymizer', exposure: 'elevated', note: 'Common Tor relay onion routing port or Supervisord' },
  9030: { protocol: 'TCP', service: 'Tor DirPort', category: 'Anonymizer', exposure: 'elevated', note: 'Common Tor directory service port' },
  9090: { protocol: 'TCP', service: 'Web/Metrics', category: 'Monitoring', exposure: 'elevated', note: 'Common Prometheus, Cockpit, or admin web console' },
  9200: { protocol: 'TCP', service: 'Elasticsearch', category: 'Database', exposure: 'high', note: 'Elasticsearch HTTP API; high data exposure risk' },
  9929: { protocol: 'TCP', service: 'Nping-Echo', category: 'Diagnostic', exposure: 'standard', note: 'Nmap Nping echo diagnostic service' },
  11211: { protocol: 'TCP/UDP', service: 'Memcached', category: 'Database', exposure: 'high', note: 'Caching server; severe DDoS amplification & data leak vector' },
  27017: { protocol: 'TCP', service: 'MongoDB', category: 'Database', exposure: 'high', note: 'MongoDB datastore directly exposed to internet' },
  31337: { protocol: 'TCP', service: 'Elite / Custom', category: 'Diagnostic', exposure: 'elevated', note: 'Non-standard high port (historically Back Orifice or Nmap test service)' },
  51820: { protocol: 'UDP', service: 'WireGuard', category: 'VPN', exposure: 'standard', note: 'WireGuard VPN tunnel endpoint' },
};

const DNSBL_ZONES: Array<{ zone: string; provider: string; category: string }> = [
  { zone: 'zen.spamhaus.org', provider: 'Spamhaus ZEN', category: 'Spam / Botnet / Exploits' },
  { zone: 'bl.spamcop.net', provider: 'SpamCop', category: 'Spam & Abuse Reports' },
  { zone: 'b.barracudacentral.org', provider: 'Barracuda Central', category: 'Reputation Blocklist' },
  { zone: 'dnsbl.dronebl.org', provider: 'DroneBL', category: 'Botnet & Compromised Hosts' },
  { zone: 'cbl.abuseat.org', provider: 'Abuseat CBL', category: 'Malware & Open Proxies' },
  { zone: 'tor.dan.me.uk', provider: 'Tor Exit List', category: 'Tor Anonymizer Node' },
  { zone: 'psbl.surriel.com', provider: 'PSBL', category: 'Passive Spam Blocklist' },
];

const HOSTNAME_REGEX =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function inIpv4Cidr(ip: string, cidrBase: string, prefixLen: number): boolean {
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(cidrBase) & mask);
}

export function classifyReservedIp(ip: string): {
  isReserved: boolean;
  range: string | null;
  reason: string | null;
} {
  const ver = net.isIP(ip);
  if (ver === 4) {
    const reservedRanges: Array<[string, number, string]> = [
      ['0.0.0.0', 8, 'RFC 1122 — Current network / Unspecified address space'],
      ['10.0.0.0', 8, 'RFC 1918 — Private internal network (Class A)'],
      ['100.64.0.0', 10, 'RFC 6598 — Shared Carrier-Grade NAT (CGNAT) address space'],
      ['127.0.0.0', 8, 'RFC 1122 — Loopback interface (localhost)'],
      ['169.254.0.0', 16, 'RFC 3927 — Link-local / Cloud instance metadata range'],
      ['172.16.0.0', 12, 'RFC 1918 — Private internal network (Class B)'],
      ['192.0.0.0', 24, 'RFC 6890 — IETF Protocol Assignments'],
      ['192.0.2.0', 24, 'RFC 5737 — TEST-NET-1 documentation range'],
      ['192.168.0.0', 16, 'RFC 1918 — Private internal network (Class C)'],
      ['198.18.0.0', 15, 'RFC 2544 — Network benchmark testing'],
      ['198.51.100.0', 24, 'RFC 5737 — TEST-NET-2 documentation range'],
      ['203.0.113.0', 24, 'RFC 5737 — TEST-NET-3 documentation range'],
      ['224.0.0.0', 4, 'RFC 5771 — IPv4 Multicast address block'],
      ['240.0.0.0', 4, 'RFC 1112 — Reserved for future use / Broadcast'],
    ];
    for (const [base, bits, reason] of reservedRanges) {
      if (inIpv4Cidr(ip, base, bits)) {
        return { isReserved: true, range: `${base}/${bits}`, reason };
      }
    }
    return { isReserved: false, range: null, reason: null };
  }

  if (ver === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '0:0:0:0:0:0:0:1') {
      return { isReserved: true, range: '::1/128', reason: 'RFC 4291 — IPv6 Loopback address' };
    }
    if (lower === '::' || lower === '0:0:0:0:0:0:0:0') {
      return { isReserved: true, range: '::/128', reason: 'RFC 4291 — IPv6 Unspecified address' };
    }
    if (/^fe[89ab][0-9a-f]:/i.test(lower)) {
      return { isReserved: true, range: 'fe80::/10', reason: 'RFC 4291 — IPv6 Link-local unicast' };
    }
    if (/^f[cd][0-9a-f]{2}:/i.test(lower)) {
      return { isReserved: true, range: 'fc00::/7', reason: 'RFC 4193 — IPv6 Unique Local Address (private)' };
    }
    if (/^ff[0-9a-f]{2}:/i.test(lower)) {
      return { isReserved: true, range: 'ff00::/8', reason: 'RFC 4291 — IPv6 Multicast address' };
    }
    if (lower.startsWith('2001:db8:')) {
      return { isReserved: true, range: '2001:db8::/32', reason: 'RFC 3849 — IPv6 Documentation range' };
    }
    if (lower.startsWith('::ffff:') || lower.startsWith('0:0:0:0:0:ffff:')) {
      const mapped = lower.replace(/^(?:0:0:0:0:0|::)ffff:/, '');
      if (net.isIPv4(mapped)) {
        return classifyReservedIp(mapped);
      }
      const hexParts = mapped.split(':');
      if (hexParts.length === 2 && /^[0-9a-f]{1,4}$/.test(hexParts[0]) && /^[0-9a-f]{1,4}$/.test(hexParts[1])) {
        const hi = Number.parseInt(hexParts[0], 16);
        const lo = Number.parseInt(hexParts[1], 16);
        const dotted = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        return classifyReservedIp(dotted);
      }
      return { isReserved: true, range: '::ffff:0:0/96', reason: 'RFC 4291 — IPv4-mapped IPv6 address' };
    }
    return { isReserved: false, range: null, reason: null };
  }

  return { isReserved: true, range: null, reason: 'Invalid IP syntax' };
}

export async function resolveTargetInput(rawInput: string): Promise<{
  ip: string;
  ipVersion: 4 | 6;
  resolvedFromHostname: string | null;
}> {
  const cleaned = rawInput.trim().replace(/^https?:\/\//i, '').split('/')[0].trim();
  if (!cleaned || cleaned.length > 253) {
    throw new Error('Enter a valid IPv4 address, IPv6 address, or domain hostname.');
  }

  // Handle bracketed IPv6 like [2606:4700:4700::1111]
  const unwrapped =
    cleaned.startsWith('[') && cleaned.endsWith(']') ? cleaned.slice(1, -1) : cleaned;

  const ipVer = net.isIP(unwrapped);
  if (ipVer === 4 || ipVer === 6) {
    return { ip: unwrapped, ipVersion: ipVer, resolvedFromHostname: null };
  }

  // Allow safe hostname resolution for analyst convenience (e.g. scanme.nmap.org)
  if (!HOSTNAME_REGEX.test(unwrapped)) {
    throw new Error(
      'Invalid format. Provide a valid IPv4 (e.g. 45.33.32.156), IPv6, or public domain name.'
    );
  }

  try {
    const resolved = await dns.lookup(unwrapped, { verbatim: false });
    const family = resolved.family === 6 ? 6 : 4;
    return { ip: resolved.address, ipVersion: family, resolvedFromHostname: unwrapped };
  } catch {
    throw new Error(`Could not resolve hostname "${unwrapped}" to an IP address.`);
  }
}

async function fetchJsonSafe<T>(url: string, extraHeaders?: Record<string, string>): Promise<{
  ok: boolean;
  status: number;
  data: T | null;
  error?: string;
}> {
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'application/json',
        ...extraHeaders,
      },
    });
    const text = await res.text();
    let parsed: T | null = null;
    try {
      parsed = JSON.parse(text) as T;
    } catch {
      parsed = null;
    }
    return { ok: res.ok, status: res.status, data: parsed };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      data: null,
      error: err instanceof Error ? err.message : 'Request failed',
    };
  }
}

function parseCpeString(raw: string): ParsedCpe {
  // Handle CPE 2.2 (cpe:/a:vendor:product:version) and CPE 2.3 (cpe:2.3:a:vendor:product:version:...)
  const partMap: Record<string, string> = {
    a: 'Application',
    o: 'Operating System',
    h: 'Hardware',
  };

  if (raw.startsWith('cpe:2.3:')) {
    const segs = raw.split(':');
    return {
      raw,
      part: partMap[segs[2]] ?? 'Software',
      vendor: formatIdentifier(segs[3] || 'Unknown'),
      product: formatIdentifier(segs[4] || 'Unknown'),
      version: segs[5] && segs[5] !== '*' && segs[5] !== '-' ? segs[5] : null,
    };
  }

  const trimmed = raw.replace(/^cpe:\//, '');
  const segs = trimmed.split(':');
  return {
    raw,
    part: partMap[segs[0]] ?? 'Software',
    vendor: formatIdentifier(segs[1] || 'Unknown'),
    product: formatIdentifier(segs[2] || 'Unknown'),
    version: segs[3] && segs[3] !== '*' && segs[3] !== '-' ? segs[3] : null,
  };
}

function formatIdentifier(val: string): string {
  return val
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function mapPort(port: number): OpenPortEntry {
  const known = PORT_CATALOG[port];
  if (known) {
    return { port, ...known };
  }
  return {
    port,
    protocol: 'TCP',
    service: `Port ${port}`,
    category: 'Unassigned / Custom',
    exposure: port >= 1024 ? 'standard' : 'elevated',
    note: 'Custom or non-standard listening service observed by Shodan',
  };
}

function mapVulnerabilities(vulns: string[]): VulnerabilityEntry[] {
  return vulns
    .filter((v) => /^CVE-\d{4}-\d{4,}$/i.test(v))
    .map((cve) => {
      const upper = cve.toUpperCase();
      const yearMatch = /^CVE-(\d{4})-/.exec(upper);
      return {
        cveId: upper,
        year: yearMatch ? Number.parseInt(yearMatch[1], 10) : null,
        nvdUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(upper)}`,
      };
    })
    .sort((a, b) => {
      if ((b.year ?? 0) !== (a.year ?? 0)) {
        return (b.year ?? 0) - (a.year ?? 0);
      }
      return b.cveId.localeCompare(a.cveId);
    });
}

async function queryDnsbl(ip: string, ipVersion: 4 | 6): Promise<DnsblCheck[]> {
  if (ipVersion !== 4) {
    return DNSBL_ZONES.map((z) => ({
      ...z,
      status: 'unavailable' as const,
      responseCodes: [],
    }));
  }

  const reversed = ip.split('.').reverse().join('.');
  return Promise.all(
    DNSBL_ZONES.map(async (item): Promise<DnsblCheck> => {
      try {
        const records = await Promise.race([
          dns.resolve4(`${reversed}.${item.zone}`),
          new Promise<never>((_, reject) =>
            setTimeout(() => reject(new Error('ETIMEOUT')), 3500)
          ),
        ]);
        // Filter out Spamhaus / DNSBL query-error return codes (127.255.255.x)
        const validListings = records.filter(
          (code) => code.startsWith('127.') && !code.startsWith('127.255.255.')
        );
        if (validListings.length === 0) {
          // If only 127.255.255.x returned, the public resolver was rate-limited
          return {
            ...item,
            status: 'unavailable',
            responseCodes: [],
          };
        }
        return {
          ...item,
          status: 'listed',
          responseCodes: validListings,
        };
      } catch (err: unknown) {
        const code = (err as { code?: string })?.code;
        if (code === 'ENOTFOUND' || code === 'ENODATA') {
          return { ...item, status: 'clean', responseCodes: [] };
        }
        return { ...item, status: 'unavailable', responseCodes: [] };
      }
    })
  );
}

function extractRdapDetails(rdap: Record<string, unknown> | null): {
  rir: string | null;
  handle: string | null;
  name: string | null;
  range: string | null;
  cidrs: string[];
  status: string[];
  abuseEmail: string | null;
} {
  if (!rdap) {
    return {
      rir: null,
      handle: null,
      name: null,
      range: null,
      cidrs: [],
      status: [],
      abuseEmail: null,
    };
  }

  const handle = typeof rdap.handle === 'string' ? rdap.handle : null;
  const name = typeof rdap.name === 'string' ? rdap.name : null;
  const start = typeof rdap.startAddress === 'string' ? rdap.startAddress : null;
  const end = typeof rdap.endAddress === 'string' ? rdap.endAddress : null;
  const range = start && end ? `${start} – ${end}` : null;

  const cidrs: string[] = [];
  if (Array.isArray(rdap.cidr0_cidrs)) {
    for (const entry of rdap.cidr0_cidrs as Array<Record<string, unknown>>) {
      if (typeof entry.v4prefix === 'string' && typeof entry.length === 'number') {
        cidrs.push(`${entry.v4prefix}/${entry.length}`);
      } else if (typeof entry.v6prefix === 'string' && typeof entry.length === 'number') {
        cidrs.push(`${entry.v6prefix}/${entry.length}`);
      }
    }
  }

  const status = Array.isArray(rdap.status)
    ? rdap.status.filter((s): s is string => typeof s === 'string')
    : [];

  let rir: string | null = null;
  const port43 = typeof rdap.port43 === 'string' ? rdap.port43.toLowerCase() : '';
  if (port43.includes('arin')) rir = 'ARIN';
  else if (port43.includes('ripe')) rir = 'RIPE NCC';
  else if (port43.includes('apnic')) rir = 'APNIC';
  else if (port43.includes('lacnic')) rir = 'LACNIC';
  else if (port43.includes('afrinic')) rir = 'AFRINIC';

  // Walk nested RDAP entities for abuse contact email
  let abuseEmail: string | null = null;
  const walkEntities = (entities: unknown) => {
    if (!Array.isArray(entities) || abuseEmail) return;
    for (const ent of entities as Array<Record<string, unknown>>) {
      const roles = Array.isArray(ent.roles) ? ent.roles : [];
      const isAbuse = roles.includes('abuse');
      const vcard = ent.vcardArray;
      if (isAbuse && Array.isArray(vcard) && Array.isArray(vcard[1])) {
        for (const field of vcard[1] as Array<unknown>) {
          if (Array.isArray(field) && field[0] === 'email' && typeof field[3] === 'string') {
            abuseEmail = field[3];
            return;
          }
        }
      }
      if (ent.entities) {
        walkEntities(ent.entities);
      }
    }
  };
  walkEntities(rdap.entities);

  return { rir, handle, name, range, cidrs, status, abuseEmail };
}

function buildVerdict(params: {
  greynoise: GreyNoiseReport;
  dnsblListed: DnsblCheck[];
  otxPulseCount: number;
  otxValidatedBenign: boolean;
  shodanTags: string[];
  vulnCount: number;
  highExposurePorts: OpenPortEntry[];
}): ThreatVerdict {
  const reasons: string[] = [];
  const lowerTags = params.shodanTags.map((t) => t.toLowerCase());
  const riskyTags = lowerTags.filter((t) =>
    ['compromised', 'malware', 'c2', 'botnet', 'tor', 'ransomware', 'doublepulsar', 'honeypot'].includes(t)
  );

  const isMaliciousGreyNoise = params.greynoise.classification === 'malicious';
  const isRiotBenign = params.greynoise.riot || params.greynoise.classification === 'benign';

  if (isMaliciousGreyNoise) {
    reasons.push('Classified as malicious internet scanner by GreyNoise');
  }
  if (params.dnsblListed.length > 0) {
    const names = params.dnsblListed.map((d) => d.provider).join(', ');
    reasons.push(`Listed on ${params.dnsblListed.length} live DNSBL blocklist${params.dnsblListed.length > 1 ? 's' : ''} (${names})`);
  }
  if (riskyTags.length > 0) {
    reasons.push(`Flagged with Shodan risk tags: ${riskyTags.join(', ')}`);
  }
  if (params.otxPulseCount > 0) {
    reasons.push(`Referenced in ${params.otxPulseCount} AlienVault OTX threat intelligence pulse${params.otxPulseCount > 1 ? 's' : ''}`);
  }
  if (params.vulnCount > 0) {
    reasons.push(`${params.vulnCount} associated CVE${params.vulnCount > 1 ? 's' : ''} mapped to observed service banners`);
  }
  if (params.highExposurePorts.length > 0) {
    const portList = params.highExposurePorts
      .slice(0, 4)
      .map((p) => `${p.port}/${p.service}`)
      .join(', ');
    reasons.push(`Sensitive service ports exposed publicly (${portList})`);
  }
  if (isRiotBenign) {
    reasons.push(
      params.greynoise.name
        ? `Verified benign service in GreyNoise RIOT (${params.greynoise.name})`
        : 'Verified benign infrastructure by GreyNoise'
    );
  }
  if (params.otxValidatedBenign) {
    reasons.push('Present on AlienVault OTX trusted/allowlisted infrastructure lists');
  }

  // Decision logic grounded purely in real observed intelligence
  if (
    isMaliciousGreyNoise ||
    params.dnsblListed.length >= 2 ||
    riskyTags.some((t) => ['compromised', 'malware', 'c2', 'botnet', 'ransomware'].includes(t)) ||
    (params.dnsblListed.length >= 1 && params.otxPulseCount >= 3 && !isRiotBenign && !params.otxValidatedBenign)
  ) {
    return {
      level: 'high_risk',
      label: 'High Risk',
      summary: 'Active threat indicators, malicious scanner telemetry, or multiple blocklist hits detected.',
      reasons,
    };
  }

  if (
    params.dnsblListed.length === 1 ||
    riskyTags.length > 0 ||
    (params.otxPulseCount > 0 && !isRiotBenign && !params.otxValidatedBenign) ||
    params.vulnCount >= 5 ||
    params.highExposurePorts.length > 0 ||
    params.greynoise.noise
  ) {
    return {
      level: 'elevated',
      label: 'Elevated Exposure',
      summary: 'Exposure signals, threat pulse mentions, or internet scanning behavior observed across intelligence feeds.',
      reasons: reasons.length > 0 ? reasons : ['Observed in internet-wide scan telemetry'],
    };
  }

  if (isRiotBenign || params.otxValidatedBenign) {
    return {
      level: 'benign_service',
      label: 'Known Benign Service',
      summary: 'Associated with verified public infrastructure with no malicious reputation hits.',
      reasons: reasons.length > 0 ? reasons : ['Recognized public infrastructure'],
    };
  }

  return {
    level: 'clean',
    label: 'No Threat Indicators',
    summary: 'No blocklist hits, malicious scanner classifications, or high-risk threat pulses found.',
    reasons:
      reasons.length > 0
        ? reasons
        : ['Clean across queried DNSBL zones, GreyNoise Community, and AlienVault OTX'],
  };
}

export async function lookupIpIntelligence(
  rawInput: string,
  bypassCache = false
): Promise<IpIntelligenceReport> {
  const { ip, ipVersion, resolvedFromHostname } = await resolveTargetInput(rawInput);

  // Check private/reserved ranges BEFORE any outbound network request (SSRF defense)
  const reserved = classifyReservedIp(ip);
  if (reserved.isReserved) {
    return {
      ip,
      ipVersion,
      queriedInput: rawInput.trim(),
      resolvedFromHostname,
      isPrivateOrReserved: true,
      reservedRange: reserved.range,
      reservedReason: reserved.reason,
      queriedAt: new Date().toISOString(),
      cached: false,
      verdict: {
        level: 'reserved',
        label: 'Private / Reserved',
        summary: 'Non-routable internal or reserved IP range. External threat lookups are skipped.',
        reasons: [reserved.reason ?? 'Reserved address space'],
      },
      geolocation: {
        continent: null,
        continentCode: null,
        country: null,
        countryCode: null,
        region: null,
        regionCode: null,
        city: null,
        postal: null,
        latitude: null,
        longitude: null,
        isEu: null,
        callingCode: null,
        timezoneId: null,
        timezoneAbbr: null,
        timezoneUtcOffset: null,
      },
      network: {
        asn: null,
        org: 'Local / Reserved Scope',
        isp: null,
        domain: null,
        announcedPrefix: reserved.range,
        abuseEmail: null,
        rir: 'IANA Special-Purpose Registry',
        rdapHandle: null,
        rdapName: reserved.range,
        rdapRange: reserved.range,
        rdapCidrs: reserved.range ? [reserved.range] : [],
        rdapStatus: ['reserved'],
        ptrRecords: [],
        hostnames: [],
        tags: [],
      },
      openPorts: [],
      cpes: [],
      vulnerabilities: [],
      threatReports: {
        greynoise: {
          available: false,
          noise: false,
          riot: false,
          classification: 'unknown',
          name: null,
          lastSeen: null,
          message: 'Not applicable to private or reserved IP ranges.',
          link: null,
        },
        dnsbl: { checked: 0, listedCount: 0, checks: [] },
        otx: {
          available: false,
          pulseCount: 0,
          reputation: null,
          validations: [],
          pulses: [],
          otxUrl: '',
        },
      },
      sources: [
        { name: 'RFC Address Classifier', ok: true, note: reserved.range ?? 'Reserved range' },
      ],
    };
  }

  // Return cached report if fresh
  if (!bypassCache) {
    const cached = reportCache.get(ip);
    if (cached && cached.expiresAt > Date.now()) {
      return {
        ...cached.report,
        queriedInput: rawInput.trim(),
        resolvedFromHostname,
        cached: true,
      };
    }
  }

  const encodedIp = encodeURIComponent(ip);
  const otxSection = ipVersion === 6 ? 'IPv6' : 'IPv4';

  // Execute all allowlisted intelligence queries concurrently
  const [
    ipwhoisRes,
    shodanRes,
    greynoiseRes,
    otxRes,
    ripeNetRes,
    ripeAbuseRes,
    rdapRes,
    ptrRecords,
    dnsblChecks,
  ] = await Promise.all([
    fetchJsonSafe<Record<string, unknown>>(`https://ipwho.is/${encodedIp}`),
    ipVersion === 4
      ? fetchJsonSafe<{
          ports?: number[];
          cpes?: string[];
          hostnames?: string[];
          tags?: string[];
          vulns?: string[];
          detail?: string;
        }>(`https://internetdb.shodan.io/${encodedIp}`)
      : Promise.resolve({ ok: false, status: 404, data: null }),
    ipVersion === 4
      ? fetchJsonSafe<{
          ip?: string;
          noise?: boolean;
          riot?: boolean;
          classification?: string;
          name?: string;
          link?: string;
          last_seen?: string;
          message?: string;
        }>(`https://api.greynoise.io/v3/community/${encodedIp}`)
      : Promise.resolve({ ok: false, status: 404, data: null }),
    fetchJsonSafe<{
      reputation?: number;
      validation?: Array<{ source?: string; name?: string; message?: string }>;
      pulse_info?: {
        count?: number;
        pulses?: Array<{
          id?: string;
          name?: string;
          description?: string;
          author?: { username?: string };
          TLP?: string;
          created?: string;
          modified?: string;
          tags?: string[];
          adversary?: string;
          malware_families?: Array<string | { display_name?: string }>;
          attack_ids?: Array<string | { id?: string; display_name?: string }>;
          targeted_countries?: string[];
          industries?: string[];
          indicator_count?: number;
        }>;
      };
    }>(`https://otx.alienvault.com/api/v1/indicators/${otxSection}/${encodedIp}/general`),
    fetchJsonSafe<{
      data?: { asns?: string[]; prefix?: string };
    }>(`https://stat.ripe.net/data/network-info/data.json?resource=${encodedIp}`),
    fetchJsonSafe<{
      data?: { abuse_contacts?: string[] };
    }>(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${encodedIp}`),
    fetchJsonSafe<Record<string, unknown>>(`https://rdap.arin.net/registry/ip/${encodedIp}`),
    dns.reverse(ip).catch(() => [] as string[]),
    queryDnsbl(ip, ipVersion),
  ]);

  // 1. Parse Geolocation (ipwho.is)
  const geoRaw = ipwhoisRes.ok && ipwhoisRes.data?.success !== false ? ipwhoisRes.data : null;
  const connRaw = (geoRaw?.connection as Record<string, unknown> | undefined) ?? {};
  const tzRaw = (geoRaw?.timezone as Record<string, unknown> | undefined) ?? {};

  const geolocation: GeolocationInfo = {
    continent: typeof geoRaw?.continent === 'string' ? geoRaw.continent : null,
    continentCode: typeof geoRaw?.continent_code === 'string' ? geoRaw.continent_code : null,
    country: typeof geoRaw?.country === 'string' ? geoRaw.country : null,
    countryCode: typeof geoRaw?.country_code === 'string' ? geoRaw.country_code : null,
    region: typeof geoRaw?.region === 'string' ? geoRaw.region : null,
    regionCode: typeof geoRaw?.region_code === 'string' ? geoRaw.region_code : null,
    city: typeof geoRaw?.city === 'string' ? geoRaw.city : null,
    postal: typeof geoRaw?.postal === 'string' && geoRaw.postal ? geoRaw.postal : null,
    latitude: typeof geoRaw?.latitude === 'number' ? geoRaw.latitude : null,
    longitude: typeof geoRaw?.longitude === 'number' ? geoRaw.longitude : null,
    isEu: typeof geoRaw?.is_eu === 'boolean' ? geoRaw.is_eu : null,
    callingCode: typeof geoRaw?.calling_code === 'string' ? geoRaw.calling_code : null,
    timezoneId: typeof tzRaw?.id === 'string' ? tzRaw.id : null,
    timezoneAbbr: typeof tzRaw?.abbr === 'string' ? tzRaw.abbr : null,
    timezoneUtcOffset: typeof tzRaw?.utc === 'string' ? tzRaw.utc : null,
  };

  // 2. Parse Shodan InternetDB (Open Ports, CPEs, Vulnerabilities, Hostnames, Tags)
  const shodanData = shodanRes.ok ? shodanRes.data : null;
  const openPorts: OpenPortEntry[] = Array.isArray(shodanData?.ports)
    ? [...shodanData.ports].sort((a, b) => a - b).map(mapPort)
    : [];
  const cpes: ParsedCpe[] = Array.isArray(shodanData?.cpes)
    ? shodanData.cpes.map(parseCpeString)
    : [];
  const vulnerabilities: VulnerabilityEntry[] = Array.isArray(shodanData?.vulns)
    ? mapVulnerabilities(shodanData.vulns)
    : [];
  const shodanHostnames = Array.isArray(shodanData?.hostnames) ? shodanData.hostnames : [];
  const shodanTags = Array.isArray(shodanData?.tags) ? shodanData.tags : [];

  // 3. Parse Network, BGP, RIPEstat, RDAP
  const rdapInfo = extractRdapDetails(rdapRes.ok ? rdapRes.data : null);
  const ripeAsns = ripeNetRes.ok ? ripeNetRes.data?.data?.asns ?? [] : [];
  const ripePrefix = ripeNetRes.ok ? ripeNetRes.data?.data?.prefix ?? null : null;
  const ripeAbuse = ripeAbuseRes.ok ? ripeAbuseRes.data?.data?.abuse_contacts?.[0] ?? null : null;

  const rawAsn =
    typeof connRaw.asn === 'number' && connRaw.asn > 0
      ? `AS${connRaw.asn}`
      : ripeAsns[0]
      ? `AS${ripeAsns[0]}`
      : null;

  const mergedHostnames = Array.from(new Set([...ptrRecords, ...shodanHostnames]));

  const network: NetworkInfo = {
    asn: rawAsn,
    org: typeof connRaw.org === 'string' && connRaw.org ? connRaw.org : rdapInfo.name,
    isp: typeof connRaw.isp === 'string' && connRaw.isp ? connRaw.isp : null,
    domain: typeof connRaw.domain === 'string' && connRaw.domain ? connRaw.domain : null,
    announcedPrefix: ripePrefix ?? rdapInfo.cidrs[0] ?? null,
    abuseEmail: ripeAbuse ?? rdapInfo.abuseEmail,
    rir: rdapInfo.rir,
    rdapHandle: rdapInfo.handle,
    rdapName: rdapInfo.name,
    rdapRange: rdapInfo.range,
    rdapCidrs: rdapInfo.cidrs,
    rdapStatus: rdapInfo.status,
    ptrRecords,
    hostnames: mergedHostnames,
    tags: shodanTags,
  };

  // 4. Parse GreyNoise Community API
  const gnData = greynoiseRes.data;
  const gnAvailable =
    ipVersion === 4 && (greynoiseRes.status === 200 || greynoiseRes.status === 404) && gnData !== null;
  const gnClass =
    gnData?.classification === 'benign' || gnData?.classification === 'malicious'
      ? gnData.classification
      : 'unknown';
  const safeGnLink =
    typeof gnData?.link === 'string' && gnData.link.startsWith('https://') ? gnData.link : null;

  const greynoise: GreyNoiseReport = {
    available: gnAvailable,
    noise: Boolean(gnData?.noise),
    riot: Boolean(gnData?.riot),
    classification: gnClass,
    name: typeof gnData?.name === 'string' && gnData.name ? gnData.name : null,
    lastSeen: typeof gnData?.last_seen === 'string' ? gnData.last_seen : null,
    message:
      typeof gnData?.message === 'string'
        ? gnData.message
        : ipVersion === 6
        ? 'GreyNoise Community currently indexes IPv4 addresses only.'
        : 'GreyNoise Community rate-limited or temporarily unavailable.',
    link: safeGnLink ?? (ipVersion === 4 ? `https://viz.greynoise.io/ip/${encodedIp}` : null),
  };

  // 5. Parse AlienVault OTX Threat Pulses
  const otxData = otxRes.ok ? otxRes.data : null;
  const otxValidations: OtxValidation[] = Array.isArray(otxData?.validation)
    ? otxData.validation
        .filter((v) => v && typeof v.name === 'string')
        .map((v) => ({
          source: v.source ?? 'OTX',
          name: v.name ?? '',
          message: v.message ?? '',
        }))
    : [];

  const rawPulses = Array.isArray(otxData?.pulse_info?.pulses) ? otxData.pulse_info.pulses : [];
  const otxPulses: OtxPulseReport[] = rawPulses.slice(0, 40).map((p) => ({
    id: p.id ?? '',
    name: p.name ?? 'Untitled Threat Pulse',
    description: p.description ?? '',
    author: p.author?.username ?? 'Community Researcher',
    tlp: (p.TLP ?? 'white').toUpperCase(),
    created: p.created ?? '',
    modified: p.modified ?? '',
    tags: Array.isArray(p.tags) ? p.tags.slice(0, 12) : [],
    adversary: p.adversary && p.adversary.trim() ? p.adversary.trim() : null,
    malwareFamilies: Array.isArray(p.malware_families)
      ? p.malware_families
          .map((m) => (typeof m === 'string' ? m : m?.display_name ?? ''))
          .filter(Boolean)
      : [],
    attackIds: Array.isArray(p.attack_ids)
      ? p.attack_ids
          .map((a) => (typeof a === 'string' ? a : a?.display_name || a?.id || ''))
          .filter(Boolean)
      : [],
    targetedCountries: Array.isArray(p.targeted_countries) ? p.targeted_countries : [],
    industries: Array.isArray(p.industries) ? p.industries : [],
    indicatorCount: typeof p.indicator_count === 'number' ? p.indicator_count : 0,
    url: p.id ? `https://otx.alienvault.com/pulse/${encodeURIComponent(p.id)}` : `https://otx.alienvault.com/indicator/ip/${encodedIp}`,
  }));

  const otxPulseCount =
    typeof otxData?.pulse_info?.count === 'number' ? otxData.pulse_info.count : otxPulses.length;
  const otxValidatedBenign = otxValidations.some((v) =>
    /whitelist|akamai|cloudflare|google|rfc|false/i.test(`${v.source} ${v.name} ${v.message}`)
  );

  // 6. DNSBL summary & Verdict
  const dnsblListed = dnsblChecks.filter((c) => c.status === 'listed');
  const highExposurePorts = openPorts.filter((p) => p.exposure === 'high');

  const verdict = buildVerdict({
    greynoise,
    dnsblListed,
    otxPulseCount,
    otxValidatedBenign,
    shodanTags,
    vulnCount: vulnerabilities.length,
    highExposurePorts,
  });

  const sources: SourceStatus[] = [
    {
      name: 'ipwho.is',
      ok: geoRaw !== null,
      note: geoRaw ? 'Geolocation & ASN' : 'Unavailable',
    },
    {
      name: 'Shodan InternetDB',
      ok: shodanRes.ok || shodanRes.status === 404,
      note: shodanRes.ok
        ? `${openPorts.length} ports · ${vulnerabilities.length} CVEs`
        : shodanRes.status === 404
        ? 'No open ports indexed'
        : 'Unavailable',
    },
    {
      name: 'AlienVault OTX',
      ok: otxRes.ok,
      note: otxRes.ok ? `${otxPulseCount} threat pulses` : 'Unavailable',
    },
    {
      name: 'GreyNoise Community',
      ok: gnAvailable,
      note: gnAvailable ? (greynoise.noise ? 'Scanner activity' : greynoise.riot ? 'RIOT benign' : 'Not observed') : 'Rate limited / IPv6',
    },
    {
      name: 'DNSBL Live',
      ok: dnsblChecks.some((c) => c.status !== 'unavailable'),
      note: `${dnsblListed.length}/${dnsblChecks.filter((c) => c.status !== 'unavailable').length} listed`,
    },
    {
      name: 'RIPEstat & RDAP',
      ok: ripeNetRes.ok || rdapRes.ok,
      note: ripePrefix ? ripePrefix : rdapInfo.handle ?? 'Registry data',
    },
  ];

  const report: IpIntelligenceReport = {
    ip,
    ipVersion,
    queriedInput: rawInput.trim(),
    resolvedFromHostname,
    isPrivateOrReserved: false,
    reservedRange: null,
    reservedReason: null,
    queriedAt: new Date().toISOString(),
    cached: false,
    verdict,
    geolocation,
    network,
    openPorts,
    cpes,
    vulnerabilities,
    threatReports: {
      greynoise,
      dnsbl: {
        checked: dnsblChecks.filter((c) => c.status !== 'unavailable').length,
        listedCount: dnsblListed.length,
        checks: dnsblChecks,
      },
      otx: {
        available: otxRes.ok,
        pulseCount: otxPulseCount,
        reputation: typeof otxData?.reputation === 'number' ? otxData.reputation : null,
        validations: otxValidations,
        pulses: otxPulses,
        otxUrl: `https://otx.alienvault.com/indicator/ip/${encodedIp}`,
      },
    },
    sources,
  };

  // Bounded TTL cache
  if (reportCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = reportCache.keys().next().value;
    if (oldestKey) reportCache.delete(oldestKey);
  }
  reportCache.set(ip, { report, expiresAt: Date.now() + CACHE_TTL_MS });

  return report;
}
