import type { ComponentType, HTMLAttributes, SVGAttributes } from 'react';
import { Globe } from 'lucide-react';
import * as Flags from 'country-flag-icons/react/3x2';

type HTMLSVGElement = HTMLElement & SVGElement;
type FlagSvgComponent = ComponentType<
  HTMLAttributes<HTMLSVGElement> & SVGAttributes<HTMLSVGElement>
>;

const FLAG_MAP = Flags as unknown as Record<string, FlagSvgComponent | undefined>;

const CODE_ALIASES: Record<string, string> = {
  UK: 'GB',
  EL: 'GR',
};

function normalizeCountryCode(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const cleaned = raw.trim().toUpperCase().replace(/-/g, '_');
  if (!cleaned) return null;
  return CODE_ALIASES[cleaned] ?? cleaned;
}

interface CountryFlagProps {
  countryCode: string | null | undefined;
  countryName?: string | null;
  className?: string;
  showFallbackGlobe?: boolean;
}

export function CountryFlag({
  countryCode,
  countryName,
  className = '',
  showFallbackGlobe = false,
}: CountryFlagProps) {
  const code = normalizeCountryCode(countryCode);
  const FlagSvg = code ? FLAG_MAP[code] : undefined;
  const label = countryName
    ? `${countryName}${code ? ` (${code})` : ''}`
    : code ?? 'Country flag';

  if (!FlagSvg) {
    if (!showFallbackGlobe) return null;
    return (
      <Globe
        className={`w-3.5 h-3.5 text-slate-400 dark:text-zinc-500 shrink-0 ${className}`.trim()}
        aria-hidden="true"
      />
    );
  }

  return (
    <span
      title={label}
      aria-label={label}
      className={`inline-flex items-center justify-center w-4 h-[11px] rounded-[2px] overflow-hidden ring-1 ring-black/15 dark:ring-white/20 shrink-0 select-none ${className}`.trim()}
    >
      <FlagSvg className="w-full h-full object-cover block" aria-hidden="true" />
    </span>
  );
}
