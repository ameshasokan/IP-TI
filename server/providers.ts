import type {
  ProviderEngineResult,
  PulsediveReport,
} from '../src/types/threatIntel.ts';
import { recordProviderCall } from './apiUsage.ts';

const USER_AGENT = 'MY-TI-Workbench/1.0';
const FETCH_TIMEOUT_MS = 6500;

export interface ProviderEnrichmentSignals {
  outboundCalls: number;
  abuseConfidenceScore: number | null;
  abuseReports: number | null;
  vtMalicious: number | null;
  vtSuspicious: number | null;
  vtTotal: number | null;
  ipqsFraudScore: number | null;
  criminalInboundScore: string | null;
  pulsediveRisk: string | null;
  isVpn: boolean;
  isProxy: boolean;
  isTor: boolean;
  isHosting: boolean;
  isMobile: boolean;
  isBot: boolean;
  isScanner: boolean;
  isDarkweb: boolean;
  extraPorts: number[];
  pulsedive: PulsediveReport;
  providers: {
    abuseipdb: ProviderEngineResult;
    virustotal: ProviderEngineResult;
    talos: ProviderEngineResult;
    criminalip: ProviderEngineResult;
    ipqs: ProviderEngineResult;
    pulsedive: ProviderEngineResult;
    censys: ProviderEngineResult;
  };
}

async function fetchJsonAuth<T>(
  providerId: string,
  url: string,
  headers: Record<string, string> = {}
): Promise<{ ok: boolean; status: number; data: T | null }> {
  const startedAt = Date.now();
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'application/json',
        ...headers,
      },
    });
    const latencyMs = Date.now() - startedAt;
    const text = await res.text();
    let parsed: T | null = null;
    try {
      parsed = JSON.parse(text) as T;
    } catch {
      parsed = null;
    }

    // Detect API-level errors returned inside HTTP 200 JSON (e.g. IPQS / Criminal IP / Pulsedive)
    const obj = parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
    let effectiveOk = res.ok;
    let errorMessage: string | null = null;
    if (providerId === 'pulsedive' && (res.status === 404 || obj?.error === 'Indicator not found.')) {
      effectiveOk = true;
    } else if (providerId === 'ipqs' && obj && obj.success === false) {
      effectiveOk = false;
      errorMessage = typeof obj.message === 'string' ? obj.message : 'IPQS request rejected';
    } else if (
      providerId === 'criminalip' &&
      obj &&
      typeof obj.status === 'number' &&
      obj.status !== 200
    ) {
      effectiveOk = false;
      errorMessage = typeof obj.message === 'string' ? obj.message : `Criminal IP status ${obj.status}`;
    } else if (!res.ok && obj && typeof obj.message === 'string') {
      errorMessage = obj.message;
    }

    recordProviderCall({
      providerId,
      ok: effectiveOk,
      status: res.status,
      latencyMs,
      headers: res.headers,
      errorMessage,
    });

    return { ok: res.ok, status: res.status, data: parsed };
  } catch {
    recordProviderCall({
      providerId,
      ok: false,
      status: 0,
      latencyMs: Date.now() - startedAt,
      errorMessage: 'Request timed out or failed',
    });
    return { ok: false, status: 0, data: null };
  }
}

function toBase64UrlSafe(value: string): string {
  return Buffer.from(value, 'utf8').toString('base64');
}

function normalizePulsediveVerdict(
  risk: string | null
): ProviderEngineResult['verdict'] {
  switch ((risk ?? '').toLowerCase()) {
    case 'critical':
    case 'high':
      return 'malicious';
    case 'medium':
      return 'suspicious';
    case 'low':
    case 'none':
      return 'clean';
    default:
      return 'unobserved';
  }
}

export async function queryAdditionalProviders(
  ip: string
): Promise<ProviderEnrichmentSignals> {
  const encodedIp = encodeURIComponent(ip);
  const pulsediveUrl = `https://pulsedive.com/indicator/?ioc=${encodeURIComponent(toBase64UrlSafe(ip))}`;

  const abuseKey = process.env.ABUSEIPDB_API_KEY?.trim() || '';
  const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim() || '';
  const criminalKey = process.env.CRIMINALIP_API_KEY?.trim() || '';
  const ipqsKey = process.env.IPQS_API_KEY?.trim() || '';
  const pulsediveKey = process.env.PULSEDIVE_API_KEY?.trim() || '';
  const censysId = process.env.CENSYS_API_ID?.trim() || '';
  const censysSecret = process.env.CENSYS_API_SECRET?.trim() || '';

  const outboundCalls =
    (abuseKey ? 1 : 0) +
    (vtKey ? 1 : 0) +
    (criminalKey ? 1 : 0) +
    (ipqsKey ? 1 : 0) +
    1 + // Pulsedive
    (censysId && censysSecret ? 1 : 0);

  const [abuseRes, vtRes, criminalRes, ipqsRes, pulsediveRes, censysRes] =
    await Promise.all([
      // 1. AbuseIPDB
      abuseKey
        ? fetchJsonAuth<{
            data?: {
              abuseConfidenceScore?: number;
              totalReports?: number;
              numDistinctUsers?: number;
              isTor?: boolean;
              isWhitelisted?: boolean;
              usageType?: string;
              isp?: string;
              lastReportedAt?: string;
            };
          }>(
            'abuseipdb',
            `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodedIp}&maxAgeInDays=90`,
            { Key: abuseKey }
          )
        : Promise.resolve(null),

      // 2. VirusTotal
      vtKey
        ? fetchJsonAuth<{
            data?: {
              attributes?: {
                reputation?: number;
                last_analysis_stats?: {
                  malicious?: number;
                  suspicious?: number;
                  harmless?: number;
                  undetected?: number;
                };
                as_owner?: string;
                tags?: string[];
              };
            };
          }>('virustotal', `https://www.virustotal.com/api/v3/ip_addresses/${encodedIp}`, {
            'x-apikey': vtKey,
          })
        : Promise.resolve(null),

      // 3. Criminal IP
      criminalKey
        ? fetchJsonAuth<{
            status?: number;
            score?: { inbound?: string; outbound?: string };
            issues?: {
              is_vpn?: boolean;
              is_proxy?: boolean;
              is_tor?: boolean;
              is_cloud?: boolean;
              is_hosting?: boolean;
              is_mobile?: boolean;
              is_darkweb?: boolean;
              is_scanner?: boolean;
              is_snort?: boolean;
              is_anonymous_vpn?: boolean;
            };
            current_opened_port?: { count?: number; data?: Array<{ port?: number }> };
          }>(
            'criminalip',
            `https://api.criminalip.io/v1/asset/ip/report/summary?ip=${encodedIp}`,
            { 'x-api-key': criminalKey }
          )
        : Promise.resolve(null),

      // 4. IPQualityScore (IPQS)
      ipqsKey
        ? fetchJsonAuth<{
            success?: boolean;
            message?: string;
            fraud_score?: number;
            vpn?: boolean;
            active_vpn?: boolean;
            tor?: boolean;
            active_tor?: boolean;
            proxy?: boolean;
            bot_status?: boolean;
            recent_abuse?: boolean;
            abuse_velocity?: string;
            mobile?: boolean;
            connection_type?: string;
            ISP?: string;
          }>(
            'ipqs',
            `https://ipqualityscore.com/api/json/ip/${encodeURIComponent(ipqsKey)}/${encodedIp}?strictness=1&allow_public_access_points=true&fast=true`
          )
        : Promise.resolve(null),

      // 5. Pulsedive (works live free without key, and supports optional key)
      fetchJsonAuth<{
        error?: string;
        risk?: string;
        risk_recommended?: string;
        stamp_seen?: string;
        threats?: Array<{ name?: string; category?: string; risk?: string }>;
        feeds?: Array<{ name?: string; organization?: string; category?: string }>;
        riskfactors?: Array<{ description?: string; risk?: string }>;
      }>(
        'pulsedive',
        pulsediveKey
          ? `https://pulsedive.com/api/info.php?indicator=${encodedIp}&key=${encodeURIComponent(pulsediveKey)}`
          : `https://pulsedive.com/api/info.php?indicator=${encodedIp}`
      ),

      // 6. Censys Search API v2
      censysId && censysSecret
        ? fetchJsonAuth<{
            result?: {
              services?: Array<{ port?: number; service_name?: string; transport_protocol?: string }>;
              operating_system?: { product?: string };
              labels?: string[];
            };
          }>('censys', `https://search.censys.io/api/v2/hosts/${encodedIp}`, {
            Authorization: `Basic ${Buffer.from(`${censysId}:${censysSecret}`).toString('base64')}`,
          })
        : Promise.resolve(null),
    ]);

  let isVpn = false;
  let isProxy = false;
  let isTor = false;
  let isHosting = false;
  let isMobile = false;
  let isBot = false;
  let isScanner = false;
  let isDarkweb = false;
  const extraPorts: number[] = [];

  // Parse AbuseIPDB
  let abuseConfidenceScore: number | null = null;
  let abuseReports: number | null = null;
  let abuseipdb: ProviderEngineResult;
  if (!abuseKey) {
    abuseipdb = {
      id: 'abuseipdb',
      name: 'AbuseIPDB',
      website: 'https://www.abuseipdb.com/',
      lookupUrl: `https://www.abuseipdb.com/check/${encodedIp}`,
      status: 'needs_key',
      verdict: 'unconfigured',
      score: null,
      summary: 'Configure ABUSEIPDB_API_KEY in server secrets for live abuse confidence scoring.',
      highlights: [],
      secretName: 'ABUSEIPDB_API_KEY',
    };
  } else if (abuseRes?.ok && abuseRes.data?.data) {
    const d = abuseRes.data.data;
    abuseConfidenceScore = typeof d.abuseConfidenceScore === 'number' ? d.abuseConfidenceScore : 0;
    abuseReports = typeof d.totalReports === 'number' ? d.totalReports : 0;
    if (d.isTor) isTor = true;
    const highlights: string[] = [];
    if (d.usageType) highlights.push(`Usage: ${d.usageType}`);
    if (d.isTor) highlights.push('Tor Exit Node');
    if (d.numDistinctUsers) highlights.push(`${d.numDistinctUsers} reporting users`);
    if (d.isWhitelisted) highlights.push('Whitelisted');
    abuseipdb = {
      id: 'abuseipdb',
      name: 'AbuseIPDB',
      website: 'https://www.abuseipdb.com/',
      lookupUrl: `https://www.abuseipdb.com/check/${encodedIp}`,
      status: 'live',
      verdict:
        abuseConfidenceScore >= 50
          ? 'malicious'
          : abuseConfidenceScore >= 15 || abuseReports > 0
          ? 'suspicious'
          : d.isWhitelisted
          ? 'benign'
          : 'clean',
      score: `${abuseConfidenceScore}% confidence`,
      summary: `${abuseReports} report${abuseReports === 1 ? '' : 's'} in last 90 days`,
      highlights,
    };
  } else {
    abuseipdb = {
      id: 'abuseipdb',
      name: 'AbuseIPDB',
      website: 'https://www.abuseipdb.com/',
      lookupUrl: `https://www.abuseipdb.com/check/${encodedIp}`,
      status: 'unavailable',
      verdict: 'unobserved',
      score: null,
      summary: 'AbuseIPDB API returned an error or rate limit.',
      highlights: [],
    };
  }

  // Parse VirusTotal
  let vtMalicious: number | null = null;
  let vtSuspicious: number | null = null;
  let vtTotal: number | null = null;
  let virustotal: ProviderEngineResult;
  if (!vtKey) {
    virustotal = {
      id: 'virustotal',
      name: 'VirusTotal',
      website: 'https://www.virustotal.com/',
      lookupUrl: `https://www.virustotal.com/gui/ip-address/${encodedIp}`,
      status: 'needs_key',
      verdict: 'unconfigured',
      score: null,
      summary: 'Configure VIRUSTOTAL_API_KEY in server secrets for 90+ vendor detection counts.',
      highlights: [],
      secretName: 'VIRUSTOTAL_API_KEY',
    };
  } else if (vtRes?.ok && vtRes.data?.data?.attributes) {
    const attrs = vtRes.data.data.attributes;
    const stats = attrs.last_analysis_stats ?? {};
    vtMalicious = stats.malicious ?? 0;
    vtSuspicious = stats.suspicious ?? 0;
    vtTotal =
      (stats.malicious ?? 0) +
      (stats.suspicious ?? 0) +
      (stats.harmless ?? 0) +
      (stats.undetected ?? 0);
    const highlights: string[] = [];
    if (typeof attrs.reputation === 'number') highlights.push(`Community reputation: ${attrs.reputation}`);
    if (attrs.as_owner) highlights.push(`AS Owner: ${attrs.as_owner}`);
    if (Array.isArray(attrs.tags) && attrs.tags.length > 0) {
      highlights.push(`Tags: ${attrs.tags.slice(0, 4).join(', ')}`);
    }
    virustotal = {
      id: 'virustotal',
      name: 'VirusTotal',
      website: 'https://www.virustotal.com/',
      lookupUrl: `https://www.virustotal.com/gui/ip-address/${encodedIp}`,
      status: 'live',
      verdict:
        vtMalicious >= 3
          ? 'malicious'
          : vtMalicious >= 1 || vtSuspicious >= 1
          ? 'suspicious'
          : 'clean',
      score: `${vtMalicious}/${vtTotal} malicious`,
      summary:
        vtMalicious > 0
          ? `Flagged by ${vtMalicious} security vendor${vtMalicious === 1 ? '' : 's'} (${vtSuspicious} suspicious)`
          : `0 of ${vtTotal} security vendors flagged this IP`,
      highlights,
    };
  } else {
    virustotal = {
      id: 'virustotal',
      name: 'VirusTotal',
      website: 'https://www.virustotal.com/',
      lookupUrl: `https://www.virustotal.com/gui/ip-address/${encodedIp}`,
      status: 'unavailable',
      verdict: 'unobserved',
      score: null,
      summary: 'VirusTotal API returned an error or rate limit.',
      highlights: [],
    };
  }

  // Parse Criminal IP
  let criminalInboundScore: string | null = null;
  let criminalip: ProviderEngineResult;
  if (!criminalKey) {
    criminalip = {
      id: 'criminalip',
      name: 'Criminal IP',
      website: 'https://www.criminalip.io/',
      lookupUrl: `https://www.criminalip.io/asset/report/${encodedIp}`,
      status: 'needs_key',
      verdict: 'unconfigured',
      score: null,
      summary: 'Configure CRIMINALIP_API_KEY in server secrets for inbound/outbound & darkweb scores.',
      highlights: [],
      secretName: 'CRIMINALIP_API_KEY',
    };
  } else if (
    criminalRes?.ok &&
    criminalRes.data &&
    criminalRes.data.status === 200 &&
    (criminalRes.data.score?.inbound || criminalRes.data.score?.outbound)
  ) {
    const d = criminalRes.data;
    criminalInboundScore = d.score?.inbound ?? null;
    const issues = d.issues ?? {};
    if (issues.is_vpn || issues.is_anonymous_vpn) isVpn = true;
    if (issues.is_proxy) isProxy = true;
    if (issues.is_tor) isTor = true;
    if (issues.is_hosting || issues.is_cloud) isHosting = true;
    if (issues.is_mobile) isMobile = true;
    if (issues.is_scanner) isScanner = true;
    if (issues.is_darkweb) isDarkweb = true;
    if (Array.isArray(d.current_opened_port?.data)) {
      for (const p of d.current_opened_port.data) {
        if (typeof p.port === 'number') extraPorts.push(p.port);
      }
    }
    const flags = [
      issues.is_vpn || issues.is_anonymous_vpn ? 'VPN' : null,
      issues.is_tor ? 'Tor' : null,
      issues.is_proxy ? 'Proxy' : null,
      issues.is_darkweb ? 'Darkweb' : null,
      issues.is_scanner ? 'Scanner' : null,
      issues.is_hosting || issues.is_cloud ? 'Hosting' : null,
    ].filter((x): x is string => Boolean(x));

    const scoreLower = (criminalInboundScore ?? '').toLowerCase();
    criminalip = {
      id: 'criminalip',
      name: 'Criminal IP',
      website: 'https://www.criminalip.io/',
      lookupUrl: `https://www.criminalip.io/asset/report/${encodedIp}`,
      status: 'live',
      verdict:
        scoreLower === 'critical' || scoreLower === 'dangerous'
          ? 'malicious'
          : scoreLower === 'moderate' || flags.length > 0
          ? 'suspicious'
          : 'clean',
      score: criminalInboundScore ? `Inbound: ${criminalInboundScore}` : 'Scored',
      summary:
        flags.length > 0
          ? `Flags: ${flags.join(', ')}${d.score?.outbound ? ` · Outbound: ${d.score.outbound}` : ''}`
          : `Inbound: ${d.score?.inbound ?? 'Safe'} · Outbound: ${d.score?.outbound ?? 'Safe'}`,
      highlights: flags,
    };
  } else {
    criminalip = {
      id: 'criminalip',
      name: 'Criminal IP',
      website: 'https://www.criminalip.io/',
      lookupUrl: `https://www.criminalip.io/asset/report/${encodedIp}`,
      status: 'unavailable',
      verdict: 'unobserved',
      score: null,
      summary: 'Criminal IP API returned an error or rate limit.',
      highlights: [],
    };
  }

  // Parse IPQualityScore (IPQS)
  let ipqsFraudScore: number | null = null;
  let ipqs: ProviderEngineResult;
  if (!ipqsKey) {
    ipqs = {
      id: 'ipqs',
      name: 'IPQualityScore',
      website: 'https://www.ipqualityscore.com/',
      lookupUrl: `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${encodedIp}`,
      status: 'needs_key',
      verdict: 'unconfigured',
      score: null,
      summary: 'Configure IPQS_API_KEY in server secrets for fraud score, active VPN & bot detection.',
      highlights: [],
      secretName: 'IPQS_API_KEY',
    };
  } else if (ipqsRes?.ok && ipqsRes.data?.success) {
    const d = ipqsRes.data;
    ipqsFraudScore = typeof d.fraud_score === 'number' ? d.fraud_score : 0;
    if (d.vpn || d.active_vpn) isVpn = true;
    if (d.proxy) isProxy = true;
    if (d.tor || d.active_tor) isTor = true;
    if (d.mobile) isMobile = true;
    if (d.bot_status) isBot = true;
    const connectionType =
      typeof d.connection_type === 'string' &&
      d.connection_type.trim() &&
      !/premium|required|upgrade/i.test(d.connection_type)
        ? d.connection_type.trim()
        : null;
    const flags = [
      d.active_vpn ? 'Active VPN' : d.vpn ? 'VPN' : null,
      d.active_tor ? 'Active Tor' : d.tor ? 'Tor' : null,
      d.proxy ? 'Proxy' : null,
      d.bot_status ? 'Bot Activity' : null,
      d.recent_abuse ? 'Recent Abuse' : null,
      connectionType,
    ].filter((x): x is string => Boolean(x));

    ipqs = {
      id: 'ipqs',
      name: 'IPQualityScore',
      website: 'https://www.ipqualityscore.com/',
      lookupUrl: `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${encodedIp}`,
      status: 'live',
      verdict:
        ipqsFraudScore >= 85 || d.recent_abuse
          ? 'malicious'
          : ipqsFraudScore >= 55 || d.vpn || d.proxy || d.tor
          ? 'suspicious'
          : 'clean',
      score: `${ipqsFraudScore}/100 fraud`,
      summary: flags.length > 0 ? flags.join(' · ') : 'Low fraud risk; no proxy or bot indicators',
      highlights: flags,
    };
  } else {
    ipqs = {
      id: 'ipqs',
      name: 'IPQualityScore',
      website: 'https://www.ipqualityscore.com/',
      lookupUrl: `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${encodedIp}`,
      status: 'unavailable',
      verdict: 'unobserved',
      score: null,
      summary: 'IPQualityScore API returned an error or quota limit.',
      highlights: [],
    };
  }

  // Parse Pulsedive (LIVE without key!)
  let pulsediveRisk: string | null = null;
  let pulsediveReport: PulsediveReport = {
    available: false,
    risk: null,
    riskRecommended: null,
    lastSeen: null,
    threats: [],
    feeds: [],
    riskFactors: [],
    url: pulsediveUrl,
  };
  let pulsedive: ProviderEngineResult;

  if (pulsediveRes.ok && pulsediveRes.data && !pulsediveRes.data.error) {
    const pd = pulsediveRes.data;
    pulsediveRisk = pd.risk ?? pd.risk_recommended ?? 'none';
    const threats = Array.isArray(pd.threats)
      ? pd.threats
          .filter((t) => t && typeof t.name === 'string')
          .slice(0, 12)
          .map((t) => ({
            name: t.name ?? '',
            category: t.category ?? 'general',
            risk: t.risk ?? 'unknown',
          }))
      : [];
    const feeds = Array.isArray(pd.feeds)
      ? pd.feeds
          .filter((f) => f && typeof f.name === 'string')
          .slice(0, 12)
          .map((f) => ({
            name: f.name ?? '',
            organization: f.organization ?? 'Community',
            category: f.category ?? 'general',
          }))
      : [];
    const riskFactors = Array.isArray(pd.riskfactors)
      ? pd.riskfactors
          .filter((rf) => rf && typeof rf.description === 'string')
          .slice(0, 10)
          .map((rf) => ({
            description: rf.description ?? '',
            risk: rf.risk ?? 'none',
          }))
      : [];

    if (threats.some((t) => /tor/i.test(t.name))) isTor = true;
    if (threats.some((t) => /vpn/i.test(t.name))) isVpn = true;
    if (threats.some((t) => /proxy/i.test(t.name))) isProxy = true;

    pulsediveReport = {
      available: true,
      risk: pulsediveRisk,
      riskRecommended: pd.risk_recommended ?? null,
      lastSeen: pd.stamp_seen ?? null,
      threats,
      feeds,
      riskFactors,
      url: pulsediveUrl,
    };

    const highlights = [
      ...threats.slice(0, 3).map((t) => t.name),
      ...feeds.slice(0, 2).map((f) => `Feed: ${f.name}`),
    ];

    pulsedive = {
      id: 'pulsedive',
      name: 'Pulsedive',
      website: 'https://pulsedive.com/',
      lookupUrl: pulsediveUrl,
      status: 'live',
      verdict: normalizePulsediveVerdict(pulsediveRisk),
      score: `Risk: ${pulsediveRisk.toUpperCase()}`,
      summary:
        threats.length > 0 || feeds.length > 0
          ? `${threats.length} linked threat${threats.length === 1 ? '' : 's'} · ${feeds.length} threat feed${feeds.length === 1 ? '' : 's'}`
          : `Indexed in Pulsedive (risk: ${pulsediveRisk})`,
      highlights,
    };
  } else if (pulsediveRes.status === 404 || pulsediveRes.data?.error === 'Indicator not found.') {
    pulsediveReport = {
      ...pulsediveReport,
      available: true,
      risk: 'none',
    };
    pulsedive = {
      id: 'pulsedive',
      name: 'Pulsedive',
      website: 'https://pulsedive.com/',
      lookupUrl: pulsediveUrl,
      status: 'live',
      verdict: 'unobserved',
      score: 'Not indexed',
      summary: 'No malicious indicator record found in Pulsedive.',
      highlights: [],
    };
  } else {
    pulsedive = {
      id: 'pulsedive',
      name: 'Pulsedive',
      website: 'https://pulsedive.com/',
      lookupUrl: pulsediveUrl,
      status: 'unavailable',
      verdict: 'unobserved',
      score: null,
      summary: 'Pulsedive public API rate-limited; configure PULSEDIVE_API_KEY or open portal.',
      highlights: [],
      secretName: 'PULSEDIVE_API_KEY',
    };
  }

  // Parse Censys
  let censys: ProviderEngineResult;
  if (!censysId || !censysSecret) {
    censys = {
      id: 'censys',
      name: 'Censys',
      website: 'https://search.censys.io/',
      lookupUrl: `https://search.censys.io/hosts/${encodedIp}`,
      status: 'needs_key',
      verdict: 'unconfigured',
      score: null,
      summary: 'Configure CENSYS_API_ID & CENSYS_API_SECRET for live host service & TLS banners.',
      highlights: [],
      secretName: 'CENSYS_API_ID / CENSYS_API_SECRET',
    };
  } else if (censysRes?.ok && censysRes.data?.result) {
    const r = censysRes.data.result;
    const services = Array.isArray(r.services) ? r.services : [];
    for (const s of services) {
      if (typeof s.port === 'number') extraPorts.push(s.port);
    }
    const labels = Array.isArray(r.labels) ? r.labels : [];
    if (labels.some((l) => /tor/i.test(l))) isTor = true;
    if (labels.some((l) => /vpn/i.test(l))) isVpn = true;
    const highlights = [
      ...services.slice(0, 4).map((s) => `${s.port}/${s.service_name ?? 'TCP'}`),
      ...labels.slice(0, 3),
    ];
    censys = {
      id: 'censys',
      name: 'Censys',
      website: 'https://search.censys.io/',
      lookupUrl: `https://search.censys.io/hosts/${encodedIp}`,
      status: 'live',
      verdict: labels.some((l) => /c2|malware|compromised/i.test(l))
        ? 'malicious'
        : services.length > 0
        ? 'benign'
        : 'unobserved',
      score: `${services.length} services`,
      summary:
        services.length > 0
          ? `${services.length} observed network service${services.length === 1 ? '' : 's'}${r.operating_system?.product ? ` · OS: ${r.operating_system.product}` : ''}`
          : 'No exposed services indexed in Censys',
      highlights,
    };
  } else {
    censys = {
      id: 'censys',
      name: 'Censys',
      website: 'https://search.censys.io/',
      lookupUrl: `https://search.censys.io/hosts/${encodedIp}`,
      status: 'unavailable',
      verdict: 'unobserved',
      score: null,
      summary: 'Censys API returned an error or quota limit.',
      highlights: [],
    };
  }

  // Cisco Talos Intelligence (no public unauthenticated REST API; direct portal pivot)
  const talos: ProviderEngineResult = {
    id: 'talos',
    name: 'Cisco Talos Intelligence',
    website: 'https://www.talosintelligence.com/',
    lookupUrl: `https://www.talosintelligence.com/reputation_center/lookup?search=${encodedIp}`,
    status: 'portal_only',
    verdict: 'unobserved',
    score: 'Portal Lookup',
    summary: 'Cisco Talos does not offer a public REST API; open Talos Reputation Center directly.',
    highlights: ['Email & Web Reputation', 'Talos Volume History'],
  };

  return {
    outboundCalls,
    abuseConfidenceScore,
    abuseReports,
    vtMalicious,
    vtSuspicious,
    vtTotal,
    ipqsFraudScore,
    criminalInboundScore,
    pulsediveRisk,
    isVpn,
    isProxy,
    isTor,
    isHosting,
    isMobile,
    isBot,
    isScanner,
    isDarkweb,
    extraPorts,
    pulsedive: pulsediveReport,
    providers: {
      abuseipdb,
      virustotal,
      talos,
      criminalip,
      ipqs,
      pulsedive,
      censys,
    },
  };
}
