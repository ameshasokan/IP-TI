import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  ClipboardCheck,
  Copy,
  Download,
  FileSpreadsheet,
  Info,
  LocateFixed,
  Menu,
  Moon,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Trash2,
  X,
} from 'lucide-react';
import type {
  IpIntelligenceReport,
  LookupHistoryItem,
  ThreatVerdictLevel,
} from './types/threatIntel';
import {
  buildMarkdownBrief,
  buildReportCsv,
  downloadFile,
  formatDateTimeUtc,
} from './utils/formatters';
import { GeolocationPanel } from './components/GeolocationPanel';
import { OpenPortsPanel } from './components/OpenPortsPanel';
import { ThreatReportsPanel } from './components/ThreatReportsPanel';
import { NetworkWhoisPanel } from './components/NetworkWhoisPanel';
import { InvestigationSkeleton } from './components/InvestigationSkeleton';
import {
  lookupIpIntelligenceClient,
  lookupMyIpClient,
} from './services/clientIpIntelligence';

type ActiveView = 'overview' | 'geolocation' | 'ports' | 'threats' | 'network';

const HISTORY_STORAGE_KEY = 'meridian_ti_history_v1';
const THEME_STORAGE_KEY = 'meridian_ti_theme_v1';
const DEFAULT_TARGET = '45.33.32.156';

const QUICK_TARGETS: Array<{ ip: string; label: string; context: string }> = [
  { ip: '45.33.32.156', label: 'Nmap Scanme', context: 'Open ports · CVEs · OTX' },
  { ip: '1.1.1.1', label: 'Cloudflare DNS', context: 'Anycast · Benign' },
  { ip: '8.8.8.8', label: 'Google Public DNS', context: 'DNS · Anycast' },
  { ip: '185.220.101.1', label: 'Tor Exit Relay', context: 'Anonymizer · Reports' },
  { ip: '192.168.1.1', label: 'RFC 1918 Private', context: 'Reserved range check' },
];

const NAV_ITEMS: Array<{ id: ActiveView; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'geolocation', label: 'Geolocation' },
  { id: 'ports', label: 'Open Ports' },
  { id: 'threats', label: 'Threat Reports' },
  { id: 'network', label: 'Network & DNS' },
];

function loadHistory(): LookupHistoryItem[] {
  try {
    const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, 15) : [];
  } catch {
    return [];
  }
}

function getVerdictVisual(level: ThreatVerdictLevel) {
  switch (level) {
    case 'high_risk':
      return {
        textClass: 'text-red-700 dark:text-red-400',
        Icon: ShieldAlert,
      };
    case 'elevated':
      return {
        textClass: 'text-amber-700 dark:text-amber-400',
        Icon: AlertTriangle,
      };
    case 'benign_service':
      return {
        textClass: 'text-emerald-700 dark:text-emerald-400',
        Icon: ShieldCheck,
      };
    case 'clean':
      return {
        textClass: 'text-emerald-700 dark:text-emerald-400',
        Icon: CheckCircle2,
      };
    case 'reserved':
    default:
      return {
        textClass: 'text-slate-600 dark:text-slate-400',
        Icon: Info,
      };
  }
}

export default function App() {
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === 'dark') return true;
      if (saved === 'light') return false;
      return window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false;
    } catch {
      return false;
    }
  });

  const [activeView, setActiveView] = useState<ActiveView>('overview');
  const [inputValue, setInputValue] = useState<string>(DEFAULT_TARGET);
  const [pendingTarget, setPendingTarget] = useState<string>(DEFAULT_TARGET);
  const [report, setReport] = useState<IpIntelligenceReport | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [detectingMyIp, setDetectingMyIp] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<LookupHistoryItem[]>(loadHistory);
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);
  const [copiedIp, setCopiedIp] = useState<boolean>(false);
  const [copiedBrief, setCopiedBrief] = useState<boolean>(false);

  // Sync Tailwind dark class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      localStorage.setItem(THEME_STORAGE_KEY, darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage failures
    }
  }, [darkMode]);

  const recordHistory = useCallback((data: IpIntelligenceReport) => {
    setHistory((prev) => {
      const entry: LookupHistoryItem = {
        ip: data.ip,
        queriedInput: data.queriedInput,
        countryCode: data.geolocation.countryCode,
        city: data.geolocation.city,
        verdictLevel: data.verdict.level,
        verdictLabel: data.verdict.label,
        openPortCount: data.openPorts.length,
        pulseCount: data.threatReports.otx.pulseCount,
        queriedAt: data.queriedAt,
      };
      const next = [entry, ...prev.filter((item) => item.ip !== data.ip)].slice(0, 15);
      try {
        localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage failures
      }
      return next;
    });
  }, []);

  const runLookup = useCallback(
    async (target: string, refresh = false) => {
      const cleaned = target.trim();
      if (!cleaned) {
        setError('Enter an IPv4 address, IPv6 address, or domain hostname to inspect.');
        return;
      }

      setLoading(true);
      setError(null);
      setPendingTarget(cleaned);
      setInputValue(cleaned);
      setMobileMenuOpen(false);

      try {
        const params = new URLSearchParams({ target: cleaned });
        if (refresh) params.set('refresh', '1');

        let data: IpIntelligenceReport | null = null;

        try {
          const res = await fetch(`/api/lookup?${params.toString()}`, {
            headers: { Accept: 'application/json' },
          });
          const contentType = res.headers.get('content-type') ?? '';
          if (contentType.includes('application/json')) {
            const payload = await res.json();
            if (!res.ok) {
              throw new Error(
                payload?.error || 'Lookup failed. Check the IP address and retry.'
              );
            }
            data = payload as IpIntelligenceReport;
          }
        } catch (apiErr) {
          // Re-throw genuine validation errors from our API; fall back only if transport/HTML
          if (
            apiErr instanceof Error &&
            /Invalid format|Could not resolve|Please provide|Lookup failed/i.test(apiErr.message)
          ) {
            throw apiErr;
          }
        }

        // Seamless fallback to direct CORS-enabled TI feeds if served as a static preview
        if (!data) {
          data = await lookupIpIntelligenceClient(cleaned);
        }

        setReport(data);
        recordHistory(data);
      } catch (err) {
        setError(
          err instanceof Error ? err.message : 'Unable to reach intelligence service.'
        );
      } finally {
        setLoading(false);
      }
    },
    [recordHistory]
  );

  // Initial load: inspect ?ip= query parameter or default reference IP
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const initialIp = params.get('ip')?.trim() || DEFAULT_TARGET;
    void runLookup(initialIp);
  }, [runLookup]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void runLookup(inputValue, false);
  };

  const handleCheckMyIp = async () => {
    setDetectingMyIp(true);
    setError(null);
    try {
      let detectedIp: string | null = null;
      try {
        const res = await fetch('/api/my-ip', {
          headers: { Accept: 'application/json' },
        });
        const contentType = res.headers.get('content-type') ?? '';
        if (res.ok && contentType.includes('application/json')) {
          const json = (await res.json()) as { ip?: string };
          if (json.ip) detectedIp = json.ip;
        }
      } catch {
        // Fallback below
      }

      if (!detectedIp) {
        detectedIp = await lookupMyIpClient();
      }
      await runLookup(detectedIp, false);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Could not determine your public IP address.'
      );
    } finally {
      setDetectingMyIp(false);
    }
  };

  const handleExportJson = () => {
    if (!report) return;
    downloadFile(
      JSON.stringify(report, null, 2),
      `meridian-ti-${report.ip.replace(/[:.]/g, '-')}.json`,
      'application/json'
    );
  };

  const handleExportCsv = () => {
    if (!report) return;
    downloadFile(
      buildReportCsv(report),
      `meridian-ti-${report.ip.replace(/[:.]/g, '-')}.csv`,
      'text/csv;charset=utf-8'
    );
  };

  const handleCopyIp = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(report.ip);
      setCopiedIp(true);
      setTimeout(() => setCopiedIp(false), 1800);
    } catch {
      // Ignore clipboard error
    }
  };

  const handleCopyBrief = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(buildMarkdownBrief(report));
      setCopiedBrief(true);
      setTimeout(() => setCopiedBrief(false), 2000);
    } catch {
      // Ignore clipboard error
    }
  };

  const handleClearHistory = () => {
    setHistory([]);
    try {
      localStorage.removeItem(HISTORY_STORAGE_KEY);
    } catch {
      // Ignore
    }
  };

  const verdictVisual = report ? getVerdictVisual(report.verdict.level) : null;

  const sidebarContent = (
    <div className="flex flex-col h-full divide-y divide-slate-200 dark:divide-slate-800">
      {/* Quick Reference Targets */}
      <div className="p-4 space-y-3">
        <h2 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
          Reference Targets
        </h2>
        <ul className="space-y-1">
          {QUICK_TARGETS.map((item) => {
            const isActive = report?.ip === item.ip;
            return (
              <li key={item.ip}>
                <button
                  type="button"
                  onClick={() => void runLookup(item.ip)}
                  className={`w-full text-left px-3 py-2 rounded-md transition-colors cursor-pointer ${
                    isActive
                      ? 'bg-sky-50 dark:bg-sky-950/50 text-sky-900 dark:text-sky-100'
                      : 'hover:bg-slate-100 dark:hover:bg-slate-800/70 text-slate-800 dark:text-slate-200'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-medium truncate">
                      {item.ip}
                    </span>
                    <span className="text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
                      {item.label}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                    {item.context}
                  </p>
                </button>
              </li>
            );
          })}
        </ul>
      </div>

      {/* Recent Lookups */}
      <div className="p-4 flex-1 overflow-y-auto space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
            Recent Lookups
          </h2>
          {history.length > 0 && (
            <button
              type="button"
              onClick={handleClearHistory}
              className="inline-flex items-center gap-1 text-[11px] text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 transition-colors cursor-pointer"
            >
              <Trash2 className="w-3 h-3" aria-hidden="true" />
              <span>Clear</span>
            </button>
          )}
        </div>

        {history.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Inspected IP addresses will appear here for quick re-entry.
          </p>
        ) : (
          <ul className="space-y-1">
            {history.map((item) => {
              const isActive = report?.ip === item.ip;
              const vis = getVerdictVisual(item.verdictLevel);
              return (
                <li key={item.ip}>
                  <button
                    type="button"
                    onClick={() => void runLookup(item.ip)}
                    className={`w-full text-left px-3 py-2 rounded-md transition-colors cursor-pointer ${
                      isActive
                        ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                        : 'hover:bg-slate-100/70 dark:hover:bg-slate-800/50 text-slate-700 dark:text-slate-300'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-medium truncate">
                        {item.ip}
                      </span>
                      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
                        {item.countryCode ?? '—'}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      <span className={`font-medium ${vis.textClass}`}>
                        {item.verdictLabel}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono">{item.openPortCount} ports</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono">{item.pulseCount} pulses</span>
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 h-14 bg-white/95 dark:bg-slate-900/95 backdrop-blur-xs border-b border-slate-200 dark:border-slate-800">
        <div className="h-full max-w-[1600px] mx-auto px-4 sm:px-6 flex items-center justify-between gap-8">
          {/* Zone 1: Single-line Brand Wordmark */}
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              setActiveView('overview');
            }}
            className="text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0"
          >
            Meridian TI
          </a>

          {/* Zone 2: 5 concise single-line navigation links */}
          <nav
            aria-label="Intelligence report sections"
            className="hidden md:flex items-center gap-6 text-sm font-medium"
          >
            {NAV_ITEMS.map((item) => {
              const active = activeView === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveView(item.id)}
                  className={`py-1 whitespace-nowrap shrink-0 transition-colors cursor-pointer border-b-2 ${
                    active
                      ? 'text-slate-900 dark:text-slate-100 border-sky-600 dark:border-sky-400'
                      : 'text-slate-600 dark:text-slate-400 border-transparent hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: 1 Primary Action */}
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={report ? handleExportJson : handleCheckMyIp}
              disabled={!report && detectingMyIp}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-slate-900 dark:bg-sky-600 text-white hover:bg-slate-800 dark:hover:bg-sky-500 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {report ? (
                <>
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Export JSON</span>
                </>
              ) : (
                <>
                  <LocateFixed className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Check My IP</span>
                </>
              )}
            </button>
          </div>
        </div>
      </header>

      {/* Workspace Body: Desktop Sidebar + Main Investigation Viewport */}
      <div className="flex-1 flex max-w-[1600px] w-full mx-auto">
        {/* Desktop Sidebar */}
        <aside className="hidden xl:block w-64 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <div className="sticky top-14 h-[calc(100vh-3.5rem)]">{sidebarContent}</div>
        </aside>

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-40 xl:hidden flex">
            <div
              className="fixed inset-0 bg-slate-950/50"
              onClick={() => setMobileMenuOpen(false)}
              aria-hidden="true"
            />
            <div className="relative z-50 w-72 max-w-[85vw] bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col h-full">
              <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800">
                <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Targets &amp; History
                </span>
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(false)}
                  aria-label="Close sidebar"
                  className="p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <div className="flex-1 overflow-y-auto">{sidebarContent}</div>
            </div>
          </div>
        )}

        {/* Main Viewport */}
        <main id="top" className="flex-1 min-w-0 px-4 sm:px-6 lg:px-8 py-6 space-y-6">
          {/* Primary IP Search Bar & Workspace Controls */}
          <div className="space-y-3">
            <form
              onSubmit={handleSubmit}
              className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5"
            >
              <div className="flex items-center gap-2 flex-1">
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(true)}
                  aria-label="Open targets and history"
                  className="xl:hidden p-2.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0 cursor-pointer"
                >
                  <Menu className="w-4 h-4" aria-hidden="true" />
                </button>

                <div className="relative flex-1">
                  <Search
                    className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                  <input
                    type="text"
                    value={inputValue}
                    onChange={(e) => setInputValue(e.target.value)}
                    placeholder="Enter IPv4, IPv6, or domain (e.g. 45.33.32.156, 1.1.1.1, scanme.nmap.org)"
                    aria-label="IP address or hostname"
                    spellCheck={false}
                    autoComplete="off"
                    className="w-full pl-10 pr-4 py-2.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:font-sans placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-sky-500/40 focus:border-sky-600 dark:focus:border-sky-400"
                  />
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="submit"
                  disabled={loading}
                  className="px-5 py-2.5 text-sm font-medium rounded-lg bg-sky-700 hover:bg-sky-800 dark:bg-sky-600 dark:hover:bg-sky-500 text-white disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {loading ? 'Inspecting...' : 'Inspect IP'}
                </button>

                <button
                  type="button"
                  onClick={handleCheckMyIp}
                  disabled={loading || detectingMyIp}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2.5 text-sm font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  title="Inspect your current public IP address"
                >
                  <LocateFixed className="w-4 h-4" aria-hidden="true" />
                  <span>{detectingMyIp ? 'Detecting...' : 'My IP'}</span>
                </button>

                <button
                  type="button"
                  onClick={() => setDarkMode((prev) => !prev)}
                  aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
                  title={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
                  className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0 cursor-pointer"
                >
                  {darkMode ? (
                    <Sun className="w-4 h-4" aria-hidden="true" />
                  ) : (
                    <Moon className="w-4 h-4" aria-hidden="true" />
                  )}
                </button>
              </div>
            </form>

            {/* Mobile Section Switcher + Utility Actions */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex md:hidden items-center gap-1 overflow-x-auto pb-0.5">
                {NAV_ITEMS.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setActiveView(item.id)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                      activeView === item.id
                        ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900'
                        : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              {report && !loading && (
                <div className="flex flex-wrap items-center gap-3 text-xs ml-auto">
                  <button
                    type="button"
                    onClick={() => void runLookup(report.ip, true)}
                    className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Refresh Live Data</span>
                  </button>
                  <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
                    ·
                  </span>
                  <button
                    type="button"
                    onClick={handleCopyBrief}
                    className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    {copiedBrief ? (
                      <ClipboardCheck
                        className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400"
                        aria-hidden="true"
                      />
                    ) : (
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span>{copiedBrief ? 'Copied Brief' : 'Copy Markdown Brief'}</span>
                  </button>
                  <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
                    ·
                  </span>
                  <button
                    type="button"
                    onClick={handleExportCsv}
                    className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <FileSpreadsheet className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Export CSV</span>
                  </button>
                </div>
              )}
            </div>
          </div>

          {/* Inline Error Alert */}
          {error && (
            <div
              role="alert"
              className="flex items-start gap-3 p-4 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-sm text-red-800 dark:text-red-300"
            >
              <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
              <div className="min-w-0">
                <p className="font-medium">Unable to inspect target</p>
                <p className="text-xs mt-0.5 opacity-90">{error}</p>
              </div>
            </div>
          )}

          {/* Loading State */}
          {loading && <InvestigationSkeleton targetLabel={pendingTarget} />}

          {/* Empty State (if no report and not loading) */}
          {!loading && !report && (
            <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 px-6 py-14 text-center space-y-4">
              <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
                Enter an IP address to run a threat intelligence lookup
              </h1>
              <p className="text-sm text-slate-500 dark:text-slate-400 max-w-lg mx-auto">
                Query live geolocation, open ports, CPE fingerprints, CVE mappings, DNSBL reputation,
                GreyNoise telemetry, and AlienVault OTX threat pulses from one workspace.
              </p>
              <div className="flex flex-wrap items-center justify-center gap-2 pt-2">
                {QUICK_TARGETS.slice(0, 3).map((t) => (
                  <button
                    key={t.ip}
                    type="button"
                    onClick={() => void runLookup(t.ip)}
                    className="px-3.5 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200 transition-colors cursor-pointer"
                  >
                    {t.ip} ({t.label})
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Populated Investigation Report */}
          {!loading && report && verdictVisual && (
            <div className="space-y-10 pb-10">
              {/* Investigation Summary Header & 4-Column Key Findings Strip */}
              <section
                aria-label="Investigation summary"
                className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 overflow-hidden"
              >
                <div className="p-5 sm:p-6 space-y-4">
                  <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
                    <div className="min-w-0 space-y-1.5">
                      <div className="flex items-center gap-2.5 flex-wrap">
                        <h1 className="text-2xl sm:text-3xl font-bold font-mono tracking-tight text-slate-900 dark:text-slate-100 break-all">
                          {report.ip}
                        </h1>
                        <button
                          type="button"
                          onClick={handleCopyIp}
                          aria-label="Copy IP address"
                          title="Copy IP address"
                          className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
                        >
                          {copiedIp ? (
                            <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                          ) : (
                            <Copy className="w-4 h-4" />
                          )}
                        </button>
                      </div>

                      {/* Clean unboxed metadata row */}
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                        <span className="font-mono">IPv{report.ipVersion}</span>
                        {report.resolvedFromHostname && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>
                              Resolved from{' '}
                              <span className="font-mono text-slate-700 dark:text-slate-300">
                                {report.resolvedFromHostname}
                              </span>
                            </span>
                          </>
                        )}
                        {report.network.ptrRecords[0] && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono text-slate-700 dark:text-slate-300">
                              {report.network.ptrRecords[0]}
                            </span>
                          </>
                        )}
                        {report.network.asn && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono">{report.network.asn}</span>
                          </>
                        )}
                        {(report.network.org || report.network.isp) && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>{report.network.org ?? report.network.isp}</span>
                          </>
                        )}
                        <span aria-hidden="true">·</span>
                        <span className="font-mono">
                          {formatDateTimeUtc(report.queriedAt)}
                          {report.cached ? ' (cached)' : ''}
                        </span>
                      </div>
                    </div>

                    {/* Semantic Verdict (explicit icon + text, never hue alone) */}
                    <div className="md:text-right shrink-0 space-y-1">
                      <div
                        className={`inline-flex items-center gap-2 text-sm font-semibold ${verdictVisual.textClass}`}
                      >
                        <verdictVisual.Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                        <span>{report.verdict.label}</span>
                      </div>
                      <p className="text-xs text-slate-500 dark:text-slate-400 max-w-sm">
                        {report.verdict.summary}
                      </p>
                    </div>
                  </div>

                  {/* Evidence Breakdown */}
                  {report.verdict.reasons.length > 0 && (
                    <div className="pt-3 border-t border-slate-100 dark:border-slate-800/80">
                      <ul className="flex flex-wrap gap-x-5 gap-y-1.5 text-xs text-slate-600 dark:text-slate-300">
                        {report.verdict.reasons.map((reason) => (
                          <li key={reason} className="flex items-center gap-1.5">
                            <span
                              className="text-slate-400 dark:text-slate-500 select-none"
                              aria-hidden="true"
                            >
                              —
                            </span>
                            <span>{reason}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>

                {/* 4-Column Full-Width Key Findings Strip */}
                <div className="grid grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                  <button
                    type="button"
                    onClick={() => setActiveView('threats')}
                    className="p-4 text-left hover:bg-slate-100/70 dark:hover:bg-slate-800/40 transition-colors cursor-pointer"
                  >
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Threat Pulses &amp; DNSBL
                    </p>
                    <p className="mt-1 text-xl font-semibold font-mono text-slate-900 dark:text-slate-100">
                      {report.threatReports.otx.pulseCount}{' '}
                      <span className="text-xs font-sans font-normal text-slate-500 dark:text-slate-400">
                        OTX
                      </span>
                    </p>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 truncate">
                      {report.threatReports.dnsbl.listedCount} of{' '}
                      {report.threatReports.dnsbl.checked} blocklists hit
                    </p>
                  </button>

                  <button
                    type="button"
                    onClick={() => setActiveView('ports')}
                    className="p-4 text-left hover:bg-slate-100/70 dark:hover:bg-slate-800/40 transition-colors cursor-pointer"
                  >
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Open Ports
                    </p>
                    <p className="mt-1 text-xl font-semibold font-mono text-slate-900 dark:text-slate-100">
                      {report.openPorts.length}
                    </p>
                    <p className="mt-0.5 text-xs font-mono text-slate-500 dark:text-slate-400 truncate">
                      {report.openPorts.length > 0
                        ? report.openPorts
                            .slice(0, 5)
                            .map((p) => p.port)
                            .join(', ') + (report.openPorts.length > 5 ? '…' : '')
                        : 'None indexed'}
                    </p>
                  </button>

                  <button
                    type="button"
                    onClick={() => setActiveView('ports')}
                    className="p-4 text-left hover:bg-slate-100/70 dark:hover:bg-slate-800/40 transition-colors cursor-pointer"
                  >
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Known Vulnerabilities
                    </p>
                    <p className="mt-1 text-xl font-semibold font-mono text-slate-900 dark:text-slate-100">
                      {report.vulnerabilities.length}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 truncate">
                      {report.cpes.length} software CPE{report.cpes.length === 1 ? '' : 's'} detected
                    </p>
                  </button>

                  <button
                    type="button"
                    onClick={() => setActiveView('geolocation')}
                    className="p-4 text-left hover:bg-slate-100/70 dark:hover:bg-slate-800/40 transition-colors cursor-pointer"
                  >
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Origin Location
                    </p>
                    <p className="mt-1 text-xl font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {report.geolocation.countryCode ?? (report.isPrivateOrReserved ? 'Local' : 'Unknown')}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 truncate">
                      {[report.geolocation.city, report.geolocation.region]
                        .filter(Boolean)
                        .join(', ') || report.reservedRange || 'Location unavailable'}
                    </p>
                  </button>
                </div>
              </section>

              {/* Section Views */}
              {(activeView === 'overview' || activeView === 'geolocation') && (
                <GeolocationPanel
                  geolocation={report.geolocation}
                  verdictLevel={report.verdict.level}
                  isPrivateOrReserved={report.isPrivateOrReserved}
                />
              )}

              {activeView === 'overview' && (
                <hr className="border-slate-200 dark:border-slate-800" />
              )}

              {(activeView === 'overview' || activeView === 'ports') && (
                <OpenPortsPanel
                  openPorts={report.openPorts}
                  cpes={report.cpes}
                  vulnerabilities={report.vulnerabilities}
                  isPrivateOrReserved={report.isPrivateOrReserved}
                />
              )}

              {activeView === 'overview' && (
                <hr className="border-slate-200 dark:border-slate-800" />
              )}

              {(activeView === 'overview' || activeView === 'threats') && (
                <ThreatReportsPanel
                  threatReports={report.threatReports}
                  isPrivateOrReserved={report.isPrivateOrReserved}
                />
              )}

              {activeView === 'overview' && (
                <hr className="border-slate-200 dark:border-slate-800" />
              )}

              {(activeView === 'overview' || activeView === 'network') && (
                <NetworkWhoisPanel network={report.network} sources={report.sources} />
              )}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
