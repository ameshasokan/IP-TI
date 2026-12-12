import type { IpIntelligenceReport } from '../types/threatIntel';

export function formatCoordinates(lat: number | null, lon: number | null): string {
  if (lat === null || lon === null) return 'Unavailable';
  const latDir = lat >= 0 ? 'N' : 'S';
  const lonDir = lon >= 0 ? 'E' : 'W';
  return `${Math.abs(lat).toFixed(4)}° ${latDir}, ${Math.abs(lon).toFixed(4)}° ${lonDir}`;
}

export function formatDateShort(iso: string | null | undefined): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
  }).format(date);
}

export function formatDateTimeUtc(iso: string | null | undefined): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return (
    new Intl.DateTimeFormat('en-US', {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
      timeZone: 'UTC',
    }).format(date) + ' UTC'
  );
}

export function formatLocalTimeInZone(timezoneId: string | null): string {
  if (!timezoneId) return '—';
  try {
    return new Intl.DateTimeFormat('en-US', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
      timeZone: timezoneId,
      timeZoneName: 'short',
    }).format(new Date());
  } catch {
    return '—';
  }
}

export function isSafeExternalUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function buildMarkdownBrief(report: IpIntelligenceReport): string {
  const locationParts = [
    report.geolocation.city,
    report.geolocation.region,
    report.geolocation.country,
  ].filter(Boolean);

  const lines = [
    `# IP Threat Intelligence Report: ${report.ip}`,
    `- **Verdict**: ${report.verdict.label} — ${report.verdict.summary}`,
    `- **Queried At**: ${formatDateTimeUtc(report.queriedAt)}`,
    `- **Network**: ${report.network.asn ?? 'N/A'} · ${report.network.org ?? report.network.isp ?? 'Unknown Org'} (${report.network.announcedPrefix ?? 'No BGP prefix'})`,
    `- **Geolocation**: ${locationParts.length > 0 ? locationParts.join(', ') : 'Unavailable'} (${formatCoordinates(report.geolocation.latitude, report.geolocation.longitude)})`,
    `- **Open Ports (${report.openPorts.length})**: ${report.openPorts.length > 0 ? report.openPorts.map((p) => `${p.port}/${p.service}`).join(', ') : 'None indexed'}`,
    `- **Known CVEs**: ${report.vulnerabilities.length}`,
    `- **DNSBL Listings**: ${report.threatReports.dnsbl.listedCount} / ${report.threatReports.dnsbl.checked} checked`,
    `- **GreyNoise**: ${report.threatReports.greynoise.available ? `${report.threatReports.greynoise.classification} (noise=${report.threatReports.greynoise.noise}, riot=${report.threatReports.greynoise.riot})` : 'Unavailable'}`,
    `- **AlienVault OTX Pulses**: ${report.threatReports.otx.pulseCount}`,
  ];

  if (report.verdict.reasons.length > 0) {
    lines.push('', '## Key Findings');
    for (const reason of report.verdict.reasons) {
      lines.push(`- ${reason}`);
    }
  }

  return lines.join('\n');
}

export function downloadFile(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

function escapeCsvCell(value: string | number | null | undefined): string {
  const raw = value === null || value === undefined ? '' : String(value);
  const str = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildReportCsv(report: IpIntelligenceReport): string {
  const rows: Array<Array<string | number | null>> = [
    ['Section', 'Field', 'Value', 'Detail'],
    ['Summary', 'IP Address', report.ip, `IPv${report.ipVersion}`],
    ['Summary', 'Verdict', report.verdict.label, report.verdict.summary],
    ['Summary', 'Queried At', report.queriedAt, ''],
    ['Geolocation', 'Country', report.geolocation.country, report.geolocation.countryCode],
    ['Geolocation', 'Region', report.geolocation.region, report.geolocation.regionCode],
    ['Geolocation', 'City', report.geolocation.city, report.geolocation.postal],
    ['Geolocation', 'Coordinates', formatCoordinates(report.geolocation.latitude, report.geolocation.longitude), report.geolocation.timezoneId],
    ['Network', 'ASN', report.network.asn, report.network.org],
    ['Network', 'ISP', report.network.isp, report.network.domain],
    ['Network', 'BGP Prefix', report.network.announcedPrefix, report.network.rir],
    ['Network', 'Abuse Contact', report.network.abuseEmail, report.network.rdapHandle],
  ];

  for (const port of report.openPorts) {
    rows.push(['Open Port', `${port.port}/${port.protocol}`, port.service, `${port.exposure} — ${port.note}`]);
  }

  for (const cve of report.vulnerabilities.slice(0, 100)) {
    rows.push(['Vulnerability', cve.cveId, cve.year, cve.nvdUrl]);
  }

  for (const bl of report.threatReports.dnsbl.checks) {
    rows.push(['DNSBL', bl.provider, bl.status, bl.responseCodes.join(' ') || bl.zone]);
  }

  for (const pulse of report.threatReports.otx.pulses) {
    rows.push(['OTX Pulse', pulse.name, `TLP:${pulse.tlp}`, pulse.url]);
  }

  return rows.map((row) => row.map(escapeCsvCell).join(',')).join('\n');
}
