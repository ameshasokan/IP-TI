import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { GeolocationInfo, ThreatVerdictLevel } from '../types/threatIntel';
import { formatCoordinates, formatLocalTimeInZone } from '../utils/formatters';
import { GeoWorldMap } from './GeoWorldMap';

interface GeolocationPanelProps {
  geolocation: GeolocationInfo;
  verdictLevel: ThreatVerdictLevel;
  isPrivateOrReserved: boolean;
}

export function GeolocationPanel({
  geolocation,
  verdictLevel,
  isPrivateOrReserved,
}: GeolocationPanelProps) {
  const [copiedCoords, setCopiedCoords] = useState(false);

  const coordString =
    geolocation.latitude !== null && geolocation.longitude !== null
      ? `${geolocation.latitude.toFixed(4)}, ${geolocation.longitude.toFixed(4)}`
      : null;

  const handleCopyCoords = async () => {
    if (!coordString) return;
    try {
      await navigator.clipboard.writeText(coordString);
      setCopiedCoords(true);
      setTimeout(() => setCopiedCoords(false), 1800);
    } catch {
      // Clipboard unavailable in restricted iframe contexts
    }
  };

  const rows: Array<{ label: string; value: string; mono?: boolean; action?: boolean }> = [
    {
      label: 'Country',
      value: geolocation.country
        ? `${geolocation.country}${geolocation.countryCode ? ` (${geolocation.countryCode})` : ''}`
        : '—',
    },
    {
      label: 'Region / State',
      value: geolocation.region
        ? `${geolocation.region}${geolocation.regionCode ? ` · ${geolocation.regionCode}` : ''}`
        : '—',
    },
    {
      label: 'City',
      value: geolocation.city ?? '—',
    },
    {
      label: 'Postal Code',
      value: geolocation.postal ?? '—',
      mono: true,
    },
    {
      label: 'Continent',
      value: geolocation.continent
        ? `${geolocation.continent}${geolocation.continentCode ? ` (${geolocation.continentCode})` : ''}`
        : '—',
    },
    {
      label: 'Coordinates',
      value: formatCoordinates(geolocation.latitude, geolocation.longitude),
      mono: true,
      action: Boolean(coordString),
    },
    {
      label: 'Timezone',
      value: geolocation.timezoneId
        ? `${geolocation.timezoneId}${geolocation.timezoneUtcOffset ? ` (UTC${geolocation.timezoneUtcOffset})` : ''}`
        : '—',
      mono: true,
    },
    {
      label: 'Local Time',
      value: formatLocalTimeInZone(geolocation.timezoneId),
      mono: true,
    },
    {
      label: 'EU Jurisdiction',
      value:
        geolocation.isEu === null ? '—' : geolocation.isEu ? 'European Union Member' : 'Non-EU',
    },
    {
      label: 'Dialing Code',
      value: geolocation.callingCode ? `+${geolocation.callingCode}` : '—',
      mono: true,
    },
  ];

  return (
    <section aria-labelledby="section-geolocation" className="space-y-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <h2
            id="section-geolocation"
            className="text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-100"
          >
            Geolocation
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Estimated physical origin, regional jurisdiction, and coordinate plot
          </p>
        </div>
        {!isPrivateOrReserved && geolocation.timezoneAbbr && (
          <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
            {geolocation.timezoneAbbr} · UTC{geolocation.timezoneUtcOffset ?? '+00:00'}
          </span>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-7 flex flex-col">
          <GeoWorldMap
            latitude={geolocation.latitude}
            longitude={geolocation.longitude}
            city={geolocation.city}
            country={geolocation.country}
            verdictLevel={verdictLevel}
          />
        </div>

        <div className="lg:col-span-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 overflow-hidden">
          <dl className="divide-y divide-slate-200 dark:divide-slate-800">
            {rows.map((row) => (
              <div
                key={row.label}
                className="flex items-center justify-between gap-4 px-4 py-2.5 text-sm hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
              >
                <dt className="text-slate-500 dark:text-slate-400 shrink-0">{row.label}</dt>
                <dd className="flex items-center gap-2 text-right min-w-0">
                  <span
                    className={`truncate text-slate-900 dark:text-slate-100 ${
                      row.mono ? 'font-mono text-xs' : 'font-medium'
                    }`}
                  >
                    {row.value}
                  </span>
                  {row.action && (
                    <button
                      type="button"
                      onClick={handleCopyCoords}
                      aria-label="Copy latitude and longitude"
                      className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors shrink-0 cursor-pointer"
                      title="Copy coordinates"
                    >
                      {copiedCoords ? (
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
      </div>
    </section>
  );
}
