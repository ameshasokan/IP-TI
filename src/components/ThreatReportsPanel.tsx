import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  HelpCircle,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { ThreatIntelReports } from '../types/threatIntel';
import { formatDateShort, isSafeExternalUrl } from '../utils/formatters';

interface ThreatReportsPanelProps {
  threatReports: ThreatIntelReports;
  isPrivateOrReserved: boolean;
}

export function ThreatReportsPanel({
  threatReports,
  isPrivateOrReserved,
}: ThreatReportsPanelProps) {
  const [pulseQuery, setPulseQuery] = useState('');
  const [tlpFilter, setTlpFilter] = useState<string>('ALL');
  const [showAllPulses, setShowAllPulses] = useState(false);

  const { greynoise, dnsbl, otx } = threatReports;

  const tlpOptions = useMemo(() => {
    const set = new Set<string>();
    for (const p of otx.pulses) {
      if (p.tlp) set.add(p.tlp);
    }
    return ['ALL', ...Array.from(set).sort()];
  }, [otx.pulses]);

  const filteredPulses = useMemo(() => {
    const q = pulseQuery.trim().toLowerCase();
    return otx.pulses.filter((p) => {
      if (tlpFilter !== 'ALL' && p.tlp !== tlpFilter) return false;
      if (!q) return true;
      const hay = [
        p.name,
        p.description,
        p.author,
        p.adversary ?? '',
        ...p.tags,
        ...p.malwareFamilies,
        ...p.attackIds,
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [otx.pulses, pulseQuery, tlpFilter]);

  const visiblePulses = showAllPulses ? filteredPulses : filteredPulses.slice(0, 10);

  return (
    <section aria-labelledby="section-threat-reports" className="space-y-8">
      <div>
        <h2
          id="section-threat-reports"
          className="text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-100"
        >
          Threat Intelligence Reports & Reputation
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Live telemetry from GreyNoise Community, multi-zone DNSBL checks, and AlienVault OTX threat pulses
        </p>
      </div>

      {/* GreyNoise + DNSBL 2-Column Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* GreyNoise Community Telemetry */}
        <div className="lg:col-span-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 overflow-hidden">
          <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              GreyNoise Community
            </h3>
            {isSafeExternalUrl(greynoise.link) && (
              <a
                href={greynoise.link!}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
              >
                <span>Visualizer</span>
                <ExternalLink className="w-3 h-3" aria-hidden="true" />
              </a>
            )}
          </div>

          <dl className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
            <div className="flex items-center justify-between gap-4 px-4 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Classification</dt>
              <dd className="font-medium">
                {greynoise.classification === 'malicious' ? (
                  <span className="inline-flex items-center gap-1.5 text-red-700 dark:text-red-400">
                    <ShieldAlert className="w-4 h-4" aria-hidden="true" />
                    Malicious
                  </span>
                ) : greynoise.classification === 'benign' ? (
                  <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                    <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                    Benign
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-400">
                    <HelpCircle className="w-4 h-4" aria-hidden="true" />
                    {greynoise.available ? 'Unclassified / Not Observed' : 'Unavailable'}
                  </span>
                )}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 px-4 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Internet Scanner (Noise)</dt>
              <dd className="font-mono text-xs text-slate-900 dark:text-slate-100">
                {greynoise.available ? (greynoise.noise ? 'Yes — Active Scanner' : 'No') : '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 px-4 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">RIOT Benign Service</dt>
              <dd className="font-mono text-xs text-slate-900 dark:text-slate-100">
                {greynoise.available ? (greynoise.riot ? 'Yes — Verified Common Service' : 'No') : '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 px-4 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Actor / Service Name</dt>
              <dd className="text-slate-900 dark:text-slate-100 font-medium text-right truncate max-w-[200px]">
                {greynoise.name ?? '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 px-4 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Last Observed</dt>
              <dd className="font-mono text-xs text-slate-700 dark:text-slate-300">
                {greynoise.lastSeen ? formatDateShort(greynoise.lastSeen) : '—'}
              </dd>
            </div>
            <div className="px-4 py-3 text-xs text-slate-600 dark:text-slate-400 bg-slate-50/50 dark:bg-slate-950/30">
              {greynoise.message}
            </div>
          </dl>
        </div>

        {/* Live DNSBL Blocklist Checks */}
        <div className="lg:col-span-7 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 overflow-hidden">
          <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Live DNSBL Reputation Audit
            </h3>
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
              {dnsbl.listedCount} listed · {dnsbl.checked} zones verified
            </span>
          </div>

          {dnsbl.checks.length === 0 ? (
            <div className="px-4 py-8 text-center text-sm text-slate-500 dark:text-slate-400">
              {isPrivateOrReserved
                ? 'DNSBL lookups are skipped for private or reserved ranges.'
                : 'DNSBL checks were not executed for this address.'}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2 pl-4 pr-3">Blocklist Provider</th>
                    <th className="py-2 px-3">Category</th>
                    <th className="py-2 px-3">Status</th>
                    <th className="py-2 pl-3 pr-4 text-right">Return Code</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {dnsbl.checks.map((bl) => (
                    <tr
                      key={bl.zone}
                      className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-2.5 pl-4 pr-3">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {bl.provider}
                        </div>
                        <div className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                          {bl.zone}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400">
                        {bl.category}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        {bl.status === 'listed' ? (
                          <span className="inline-flex items-center gap-1.5 font-medium text-red-700 dark:text-red-400">
                            <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            Listed
                          </span>
                        ) : bl.status === 'clean' ? (
                          <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            Not Listed
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 font-medium text-slate-500 dark:text-slate-400">
                            <HelpCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            Unavailable
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 pl-3 pr-4 text-right font-mono text-slate-600 dark:text-slate-400">
                        {bl.responseCodes.length > 0 ? bl.responseCodes.join(', ') : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* AlienVault OTX Validations (Allowlist / Context) */}
      {otx.validations.length > 0 && (
        <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 px-4 py-3.5 space-y-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            OTX Context & Allowlist Validations
          </h3>
          <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            {otx.validations.map((val, idx) => (
              <li key={`${val.source}-${idx}`} className="py-2 first:pt-0 last:pb-0 flex flex-wrap gap-x-2 text-slate-600 dark:text-slate-400">
                <span className="font-medium text-slate-900 dark:text-slate-100">{val.name}</span>
                <span aria-hidden="true">·</span>
                <span>{val.message}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-slate-500">{val.source}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* AlienVault OTX Threat Pulses */}
      <div className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
          <div>
            <div className="flex items-center gap-3">
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                AlienVault OTX Threat Pulses
              </h3>
              {isSafeExternalUrl(otx.otxUrl) && !isPrivateOrReserved && (
                <a
                  href={otx.otxUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
                >
                  <span>Open in OTX</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </a>
              )}
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {otx.pulseCount > 0
                ? `${otx.pulseCount} community and researcher threat intelligence report${otx.pulseCount === 1 ? '' : 's'} referencing this IP`
                : 'No threat intelligence pulses currently reference this indicator in AlienVault OTX'}
            </p>
          </div>

          {otx.pulses.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              {tlpOptions.length > 2 && (
                <div
                  className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700"
                  role="tablist"
                  aria-label="Filter threat pulses by TLP"
                >
                  {tlpOptions.map((tlp) => (
                    <button
                      key={tlp}
                      type="button"
                      role="tab"
                      aria-selected={tlpFilter === tlp}
                      onClick={() => setTlpFilter(tlp)}
                      className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        tlpFilter === tlp
                          ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      }`}
                    >
                      {tlp === 'ALL' ? 'All TLP' : `TLP:${tlp}`}
                    </button>
                  ))}
                </div>
              )}

              <div className="relative">
                <Search
                  className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={pulseQuery}
                  onChange={(e) => setPulseQuery(e.target.value)}
                  placeholder="Search reports, malware..."
                  aria-label="Search threat pulses"
                  className="pl-8 pr-3 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500/40 w-48"
                />
              </div>
            </div>
          )}
        </div>

        <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 overflow-hidden">
          {otx.pulses.length === 0 ? (
            <div className="px-6 py-10 text-center">
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
                {isPrivateOrReserved
                  ? 'Threat pulse lookups are skipped for private or reserved addresses.'
                  : otx.available
                  ? 'Zero AlienVault OTX threat pulses found for this IP.'
                  : 'AlienVault OTX feed did not return data for this query.'}
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                No published indicator collections currently flag this IP in OTX.
              </p>
            </div>
          ) : filteredPulses.length === 0 ? (
            <div className="px-6 py-8 text-center text-sm text-slate-500 dark:text-slate-400">
              No threat intelligence pulses match your search filter.
            </div>
          ) : (
            <>
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {visiblePulses.map((pulse) => (
                  <article
                    key={pulse.id || pulse.name}
                    className="p-4 sm:px-5 sm:py-4 hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors space-y-2"
                  >
                    <div className="flex items-start justify-between gap-4">
                      <div className="min-w-0 space-y-1">
                        <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                          {isSafeExternalUrl(pulse.url) ? (
                            <a
                              href={pulse.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="hover:text-sky-700 dark:hover:text-sky-400 hover:underline inline-flex items-center gap-1.5"
                            >
                              <span>{pulse.name}</span>
                              <ExternalLink className="w-3.5 h-3.5 shrink-0 opacity-60" aria-hidden="true" />
                            </a>
                          ) : (
                            pulse.name
                          )}
                        </h4>

                        {/* Clean unboxed metadata row */}
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                          <span>By {pulse.author}</span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono">TLP:{pulse.tlp}</span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono">Updated {formatDateShort(pulse.modified || pulse.created)}</span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono">{pulse.indicatorCount.toLocaleString()} indicators</span>
                        </div>
                      </div>

                      {(pulse.adversary || pulse.malwareFamilies.length > 0) && (
                        <div className="shrink-0 flex items-center gap-1 text-xs font-medium text-amber-700 dark:text-amber-400">
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                          <span className="whitespace-nowrap">Attributed</span>
                        </div>
                      )}
                    </div>

                    {pulse.description && (
                      <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed line-clamp-3 max-w-4xl">
                        {pulse.description}
                      </p>
                    )}

                    {(pulse.adversary ||
                      pulse.malwareFamilies.length > 0 ||
                      pulse.attackIds.length > 0 ||
                      pulse.tags.length > 0) && (
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 pt-1 text-xs text-slate-500 dark:text-slate-400">
                        {pulse.adversary && (
                          <span>
                            <strong className="font-medium text-slate-700 dark:text-slate-300">Adversary:</strong>{' '}
                            {pulse.adversary}
                          </span>
                        )}
                        {pulse.malwareFamilies.length > 0 && (
                          <span>
                            <strong className="font-medium text-slate-700 dark:text-slate-300">Malware:</strong>{' '}
                            {pulse.malwareFamilies.join(', ')}
                          </span>
                        )}
                        {pulse.attackIds.length > 0 && (
                          <span className="font-mono">
                            <strong className="font-sans font-medium text-slate-700 dark:text-slate-300">ATT&amp;CK:</strong>{' '}
                            {pulse.attackIds.slice(0, 6).join(' · ')}
                          </span>
                        )}
                        {pulse.tags.length > 0 && (
                          <span className="truncate max-w-full">
                            <strong className="font-medium text-slate-700 dark:text-slate-300">Topics:</strong>{' '}
                            {pulse.tags.slice(0, 8).join(' · ')}
                          </span>
                        )}
                      </div>
                    )}
                  </article>
                ))}
              </div>

              {filteredPulses.length > 10 && (
                <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 flex items-center justify-between text-xs">
                  <span className="text-slate-500 dark:text-slate-400 font-mono">
                    Showing {visiblePulses.length} of {filteredPulses.length} loaded pulses
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowAllPulses((prev) => !prev)}
                    className="font-medium text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                  >
                    {showAllPulses ? 'Show fewer' : `Show all ${filteredPulses.length} pulses`}
                  </button>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </section>
  );
}
