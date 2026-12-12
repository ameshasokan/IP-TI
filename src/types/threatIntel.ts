export type ThreatVerdictLevel =
  | 'clean'
  | 'benign_service'
  | 'elevated'
  | 'high_risk'
  | 'reserved';

export interface ThreatVerdict {
  level: ThreatVerdictLevel;
  label: string;
  summary: string;
  reasons: string[];
}

export interface GeolocationInfo {
  continent: string | null;
  continentCode: string | null;
  country: string | null;
  countryCode: string | null;
  region: string | null;
  regionCode: string | null;
  city: string | null;
  postal: string | null;
  latitude: number | null;
  longitude: number | null;
  isEu: boolean | null;
  callingCode: string | null;
  timezoneId: string | null;
  timezoneAbbr: string | null;
  timezoneUtcOffset: string | null;
}

export interface NetworkInfo {
  asn: string | null;
  org: string | null;
  isp: string | null;
  domain: string | null;
  announcedPrefix: string | null;
  abuseEmail: string | null;
  rir: string | null;
  rdapHandle: string | null;
  rdapName: string | null;
  rdapRange: string | null;
  rdapCidrs: string[];
  rdapStatus: string[];
  ptrRecords: string[];
  hostnames: string[];
  tags: string[];
}

export type PortExposure = 'standard' | 'elevated' | 'high';

export interface OpenPortEntry {
  port: number;
  protocol: string;
  service: string;
  category: string;
  exposure: PortExposure;
  note: string;
}

export interface ParsedCpe {
  raw: string;
  part: string;
  vendor: string;
  product: string;
  version: string | null;
}

export interface VulnerabilityEntry {
  cveId: string;
  year: number | null;
  nvdUrl: string;
}

export interface GreyNoiseReport {
  available: boolean;
  noise: boolean;
  riot: boolean;
  classification: 'benign' | 'malicious' | 'unknown';
  name: string | null;
  lastSeen: string | null;
  message: string;
  link: string | null;
}

export interface DnsblCheck {
  zone: string;
  provider: string;
  category: string;
  status: 'listed' | 'clean' | 'unavailable';
  responseCodes: string[];
}

export interface OtxPulseReport {
  id: string;
  name: string;
  description: string;
  author: string;
  tlp: string;
  created: string;
  modified: string;
  tags: string[];
  adversary: string | null;
  malwareFamilies: string[];
  attackIds: string[];
  targetedCountries: string[];
  industries: string[];
  indicatorCount: number;
  url: string;
}

export interface OtxValidation {
  source: string;
  name: string;
  message: string;
}

export interface ThreatIntelReports {
  greynoise: GreyNoiseReport;
  dnsbl: {
    checked: number;
    listedCount: number;
    checks: DnsblCheck[];
  };
  otx: {
    available: boolean;
    pulseCount: number;
    reputation: number | null;
    validations: OtxValidation[];
    pulses: OtxPulseReport[];
    otxUrl: string;
  };
}

export interface SourceStatus {
  name: string;
  ok: boolean;
  note: string;
}

export interface IpIntelligenceReport {
  ip: string;
  ipVersion: 4 | 6;
  queriedInput: string;
  resolvedFromHostname: string | null;
  isPrivateOrReserved: boolean;
  reservedRange: string | null;
  reservedReason: string | null;
  queriedAt: string;
  cached: boolean;
  verdict: ThreatVerdict;
  geolocation: GeolocationInfo;
  network: NetworkInfo;
  openPorts: OpenPortEntry[];
  cpes: ParsedCpe[];
  vulnerabilities: VulnerabilityEntry[];
  threatReports: ThreatIntelReports;
  sources: SourceStatus[];
}

export interface LookupHistoryItem {
  ip: string;
  queriedInput: string;
  countryCode: string | null;
  city: string | null;
  verdictLevel: ThreatVerdictLevel;
  verdictLabel: string;
  openPortCount: number;
  pulseCount: number;
  queriedAt: string;
}
