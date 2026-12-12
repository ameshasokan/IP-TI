import { useState } from 'react';
import { Check, CheckCircle2, Copy } from 'lucide-react';
import type { NetworkInfo, SourceStatus } from '../types/threatIntel';

interface NetworkWhoisPanelProps {
  network: NetworkInfo;
  sources: SourceStatus[];
}

export function NetworkWhoisPanel({ network, sources }: NetworkWhoisPanelProps) {
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const handleCopy = async (field: string, value: string | null) => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const routingRows: Array<{ label: string; value: string; mono?: boolean; copyValue?: string | null }> = [
    { label: 'Autonomous System', value: network.asn ?? '—', mono: true, copyValue: network.asn },
    { label: 'AS Name', value: network.asName ?? '—', mono: true },
    { label: 'Organization', value: network.org ?? '—' },
    { label: 'ISP / Carrier', value: network.isp ?? '—' },
    { label: 'Network Domain', value: network.domain ?? '—', mono: true },
    { label: 'Announced BGP Prefix', value: network.announcedPrefix ?? '—', mono: true, copyValue: network.announcedPrefix },
    { label: 'Abuse Contact', value: network.abuseEmail ?? '—', mono: true, copyValue: network.abuseEmail },
  ];

  const registryRows: Array<{ label: string; value: string; mono?: boolean }> = [
    { label: 'Regional Registry (RIR)', value: network.rir ?? '—' },
    { label: 'RDAP Handle', value: network.rdapHandle ?? '—', mono: true },
    { label: 'Allocation Name', value: network.rdapName ?? '—' },
    { label: 'IP Range', value: network.rdapRange ?? '—', mono: true },
    {
      label: 'Registered CIDRs',
      value: network.rdapCidrs.length > 0 ? network.rdapCidrs.join(', ') : '—',
      mono: true,
    },
    {
      label: 'Registry Status',
      value: network.rdapStatus.length > 0 ? network.rdapStatus.join(' · ') : '—',
    },
  ];

  return (
    <section aria-labelledby="section-network" className="space-y-4">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
        <h2
          id="section-network"
          className="text-base font-semibold tracking-tight text-slate-900 dark:text-zinc-100"
        >
          Network Routing, RDAP Registry &amp; DNS
        </h2>
        <p className="text-xs text-slate-500 dark:text-zinc-400">
          Autonomous system ownership, BGP announcement, WHOIS/RDAP registration, and reverse DNS records
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* BGP & Ownership */}
        <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
          <div className="px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
              ASN &amp; Routing Ownership
            </h3>
          </div>
          <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
            {routingRows.map((row) => (
              <div
                key={row.label}
                className="flex items-center justify-between gap-4 px-4 py-2 hover:bg-slate-50/70 dark:hover:bg-zinc-900/70 transition-colors"
              >
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">{row.label}</dt>
                <dd className="flex items-center gap-2 min-w-0 text-right">
                  <span
                    className={`truncate text-slate-900 dark:text-zinc-100 ${
                      row.mono ? 'font-mono' : 'font-medium'
                    }`}
                  >
                    {row.value}
                  </span>
                  {row.copyValue && (
                    <button
                      type="button"
                      onClick={() => handleCopy(row.label, row.copyValue ?? null)}
                      aria-label={`Copy ${row.label}`}
                      className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 transition-colors shrink-0 cursor-pointer"
                      title={`Copy ${row.label}`}
                    >
                      {copiedField === row.label ? (
                        <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </div>

        {/* RDAP / WHOIS Registration */}
        <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
          <div className="px-4 py-2.5 border-b border-slate-200 dark:border-zinc-800/80 bg-slate-50 dark:bg-[#050506]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
              RDAP / WHOIS Allocation
            </h3>
          </div>
          <dl className="divide-y divide-slate-200 dark:divide-zinc-800/80 text-xs">
            {registryRows.map((row) => (
              <div
                key={row.label}
                className="flex items-center justify-between gap-4 px-4 py-2 hover:bg-slate-50/70 dark:hover:bg-zinc-900/70 transition-colors"
              >
                <dt className="text-slate-500 dark:text-zinc-400 shrink-0">{row.label}</dt>
                <dd
                  className={`truncate text-right text-slate-900 dark:text-zinc-100 ${
                    row.mono ? 'font-mono' : 'font-medium'
                  }`}
                >
                  {row.value}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      </div>

      {/* Hostnames, Reverse DNS & Infrastructure Tags */}
      <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] divide-y divide-slate-200 dark:divide-zinc-800/80 overflow-hidden">
        <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-slate-200 dark:divide-zinc-800/80">
          <div className="p-3.5 space-y-1">
            <h3 className="text-xs font-medium text-slate-500 dark:text-zinc-400">
              Reverse DNS (PTR)
            </h3>
            {network.ptrRecords.length > 0 ? (
              <ul className="space-y-1 font-mono text-xs text-slate-900 dark:text-zinc-100">
                {network.ptrRecords.map((ptr) => (
                  <li key={ptr} className="truncate">
                    {ptr}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-slate-500 dark:text-zinc-400">No PTR record published</p>
            )}
          </div>

          <div className="p-3.5 space-y-1">
            <h3 className="text-xs font-medium text-slate-500 dark:text-zinc-400">
              Observed Hostnames
            </h3>
            {network.hostnames.length > 0 ? (
              <p className="font-mono text-xs text-slate-900 dark:text-zinc-100 leading-relaxed break-all">
                {network.hostnames.join(' · ')}
              </p>
            ) : (
              <p className="text-xs text-slate-500 dark:text-zinc-400">No hostnames observed</p>
            )}
          </div>

          <div className="p-3.5 space-y-1">
            <h3 className="text-xs font-medium text-slate-500 dark:text-zinc-400">
              Infrastructure Classifications
            </h3>
            {network.tags.length > 0 ? (
              <p className="text-xs font-medium text-slate-900 dark:text-zinc-100 leading-relaxed">
                {network.tags.join(' · ')}
              </p>
            ) : (
              <p className="text-xs text-slate-500 dark:text-zinc-400">None flagged by Shodan</p>
            )}
          </div>
        </div>

        {/* Contributing Intelligence Feeds */}
        {sources.filter((src) => src.ok).length > 0 && (
          <div className="px-4 py-2.5 bg-slate-50/70 dark:bg-[#060608]">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs">
              <span className="font-medium text-slate-600 dark:text-zinc-400">Active Sources:</span>
              {sources
                .filter((src) => src.ok)
                .map((src) => (
                  <span
                    key={src.name}
                    className="inline-flex items-center gap-1.5 text-slate-700 dark:text-zinc-300"
                  >
                    <CheckCircle2
                      className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0"
                      aria-hidden="true"
                    />
                    <span className="font-medium">{src.name}</span>
                    <span className="text-slate-500 dark:text-zinc-400">({src.note})</span>
                  </span>
                ))}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
