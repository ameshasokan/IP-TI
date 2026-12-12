import { Building2, Landmark } from 'lucide-react';

interface CompanyIconProps {
  name: string | null | undefined;
  domain?: string | null;
  className?: string;
}

type BrandRenderer = (props: { className: string }) => React.JSX.Element;

const BRAND_MATCHERS: Array<{ pattern: RegExp; label: string; render: BrandRenderer }> = [
  {
    pattern: /cloudflare/i,
    label: 'Cloudflare',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path
          d="M17.4 17.5H6.2a3.2 3.2 0 0 1-.4-6.37A4.6 4.6 0 0 1 14.5 9.6a3.9 3.9 0 0 1 2.9 7.9Z"
          fill="#F38020"
        />
        <path
          d="M18.6 17.5h-2.1a2.2 2.2 0 0 0 .3-4.38 2.7 2.7 0 0 1 1.8 4.38Z"
          fill="#FBAE40"
        />
      </svg>
    ),
  },
  {
    pattern: /google|1e100\.net/i,
    label: 'Google',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path
          d="M21.6 12.23c0-.72-.06-1.4-.18-2.06H12v3.9h5.38a4.6 4.6 0 0 1-2 3.02v2.51h3.23c1.89-1.74 2.99-4.31 2.99-7.37Z"
          fill="#4285F4"
        />
        <path
          d="M12 22c2.7 0 4.96-.9 6.61-2.42l-3.23-2.51c-.9.6-2.04.96-3.38.96-2.6 0-4.8-1.75-5.59-4.12H3.08v2.59A10 10 0 0 0 12 22Z"
          fill="#34A853"
        />
        <path
          d="M6.41 13.91A6 6 0 0 1 6.1 12c0-.66.11-1.31.31-1.91V7.5H3.08A10 10 0 0 0 2 12c0 1.61.39 3.14 1.08 4.5l3.33-2.59Z"
          fill="#FBBC05"
        />
        <path
          d="M12 5.97c1.47 0 2.79.5 3.83 1.5l2.87-2.87C16.95 2.98 14.7 2 12 2a10 10 0 0 0-8.92 5.5l3.33 2.59C7.2 7.72 9.4 5.97 12 5.97Z"
          fill="#EA4335"
        />
      </svg>
    ),
  },
  {
    pattern: /amazon|\baws\b/i,
    label: 'Amazon Web Services',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path
          d="M6.2 13.8c-.3-.7-.2-1.6.4-2.2.7-.7 1.7-.9 2.6-.9h2.2v-.6c0-1.1-.6-1.6-1.7-1.6-.7 0-1.5.2-2.2.5l-.6-1.5c.9-.5 1.9-.7 3-.7 2.2 0 3.4 1.1 3.4 3.3v4.4h-1.8l-.1-.9c-.6.7-1.5 1.1-2.4 1.1-1.3 0-2.4-.5-2.8-1.3Zm5.2-.9v-.8H9.5c-.9 0-1.5.3-1.5 1 0 .6.4 1 1.2 1 1 0 2.2-.5 2.2-1.2Z"
          fill="currentColor"
        />
        <path
          d="M4.2 17.5c4.2 2.8 10.6 3.1 15.1.3.4-.3.8.2.5.6-1.4 1.8-4.7 3.1-8 3.1-3.3 0-6.5-1.1-8.2-3-.3-.4.1-1.2.6-1Z"
          fill="#FF9900"
        />
        <path
          d="M18.3 16.6c1-.2 2.2-.2 2.5.1.3.3-.2 1.7-.7 2.4-.2.3-.5.2-.4-.1.3-.7.6-1.7.4-1.9-.2-.2-1.2-.2-1.8-.1-.3.1-.3-.3 0-.4Z"
          fill="#FF9900"
        />
      </svg>
    ),
  },
  {
    pattern: /microsoft|azure/i,
    label: 'Microsoft',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <rect x="3" y="3" width="8.5" height="8.5" rx="1" fill="#F25022" />
        <rect x="12.5" y="3" width="8.5" height="8.5" rx="1" fill="#7FBA00" />
        <rect x="3" y="12.5" width="8.5" height="8.5" rx="1" fill="#00A4EF" />
        <rect x="12.5" y="12.5" width="8.5" height="8.5" rx="1" fill="#FFB900" />
      </svg>
    ),
  },
  {
    pattern: /akamai|linode/i,
    label: 'Akamai / Linode',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path
          d="M18.2 7.2A7.5 7.5 0 0 0 5.6 15.8c.2.5.9.3.8-.2a5.7 5.7 0 0 1 9.5-5.7c1.1.9 2.7-.2 2.3-2.7Z"
          fill="#009BDE"
        />
        <path
          d="M19.5 11.4a6.2 6.2 0 0 0-9.9 6.6c.2.5.8.4.8-.1a4.7 4.7 0 0 1 7.6-4.4c1 .7 2-.5 1.5-2.1Z"
          fill="#00B050"
        />
      </svg>
    ),
  },
  {
    pattern: /digitalocean/i,
    label: 'DigitalOcean',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path
          d="M12 3.5a8.5 8.5 0 1 0 0 17v-3.4a5.1 5.1 0 1 1 5.1-5.1h3.4A8.5 8.5 0 0 0 12 3.5Z"
          fill="#0080FF"
        />
        <rect x="8.6" y="13.7" width="3.4" height="3.4" fill="#0080FF" />
        <rect x="6" y="17.1" width="2.6" height="2.6" fill="#0080FF" />
      </svg>
    ),
  },
  {
    pattern: /hetzner/i,
    label: 'Hetzner',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <rect x="3" y="3" width="18" height="18" rx="3.5" fill="#D50C2D" />
        <path d="M7.5 6.8h2.6v4h3.8v-4h2.6v10.4h-2.6v-4.1h-3.8v4.1H7.5V6.8Z" fill="#FFFFFF" />
      </svg>
    ),
  },
  {
    pattern: /\bovh/i,
    label: 'OVHcloud',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path d="M5.5 6.5h4.2L12 13l2.3-6.5h4.2L14 18.2h-4L5.5 6.5Z" fill="#0050D7" />
        <path d="M4.5 14.2 8.2 6.5H6L3 12.6l1.5 1.6Z" fill="#00B5E2" />
      </svg>
    ),
  },
  {
    pattern: /mullvad/i,
    label: 'Mullvad VPN',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <circle cx="12" cy="12" r="9" fill="#192E45" />
        <path
          d="M7.5 14.5c0-2.6 2-4.8 4.5-4.8s4.5 2.2 4.5 4.8v1.3c-1.3.8-2.9 1.2-4.5 1.2s-3.2-.4-4.5-1.2v-1.3Z"
          fill="#FFD524"
        />
        <circle cx="10.2" cy="12.2" r="0.9" fill="#192E45" />
        <circle cx="13.8" cy="12.2" r="0.9" fill="#192E45" />
        <circle cx="12" cy="14" r="1.1" fill="#D97706" />
      </svg>
    ),
  },
  {
    pattern: /proton/i,
    label: 'Proton VPN',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path
          d="M4.2 5.8a1.4 1.4 0 0 1 1.9-1.3l13.2 5.4a1.4 1.4 0 0 1 .2 2.5L7.6 19.6a1.4 1.4 0 0 1-2.1-1l-1.3-12.8Z"
          fill="#6D4AFF"
        />
        <path d="M9.2 10.6 15 12.9l-5.1 3.3-.7-5.6Z" fill="#C4B5FD" />
      </svg>
    ),
  },
  {
    pattern: /nordvpn|\bnord\b/i,
    label: 'NordVPN',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <circle cx="12" cy="12" r="9" fill="#4687FF" />
        <path
          d="M7.3 15.8 10.4 9.5l1.9 3 1.8-3.8 2.6 7.1-2-.1-1-3-1.4 2.6-1.5-2.3-1.5 2.8h-2Z"
          fill="#FFFFFF"
        />
      </svg>
    ),
  },
  {
    pattern: /expressvpn/i,
    label: 'ExpressVPN',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <circle cx="12" cy="12" r="9" fill="#DA3940" />
        <path
          d="M7.5 14.5 12 7.5l4.5 7h-2.3L12 10.9l-2.2 3.6H7.5Z"
          fill="#FFFFFF"
        />
      </svg>
    ),
  },
  {
    pattern: /surfshark/i,
    label: 'Surfshark',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <circle cx="12" cy="12" r="9" fill="#178A9E" />
        <path
          d="M14.5 6.8c-3.8 2.2-5.4 6.2-5.6 9.8 2.5-.6 5-2 6.8-3.8-1-.3-1.5-1.2-1.2-6Z"
          fill="#FFFFFF"
        />
      </svg>
    ),
  },
  {
    pattern: /\btor\b|tor project|torservers|applied privacy|emerald onion/i,
    label: 'Tor Network',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <circle cx="12" cy="12" r="9" stroke="#7D4698" strokeWidth="2" />
        <path d="M12 5.5a6.5 6.5 0 0 1 0 13V5.5Z" fill="#7D4698" />
        <path d="M12 8.5a3.5 3.5 0 0 1 0 7v-7Z" fill="#C084FC" />
      </svg>
    ),
  },
  {
    pattern: /fastly/i,
    label: 'Fastly',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <circle cx="12" cy="12" r="8.5" stroke="#FF282D" strokeWidth="2.2" />
        <path d="M9.2 8.5h6.6v2.2h-4.2v1.6h3.4v2.1h-3.4V17H9.2V8.5Z" fill="#FF282D" />
      </svg>
    ),
  },
  {
    pattern: /oracle/i,
    label: 'Oracle',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <rect x="3" y="7.5" width="18" height="9" rx="4.5" stroke="#F80000" strokeWidth="2.6" />
      </svg>
    ),
  },
  {
    pattern: /vultr|choopa|constant company/i,
    label: 'Vultr',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path d="M4 6h4.2l3.8 8.2L15.8 6H20l-6.3 12.5h-3.4L4 6Z" fill="#007BFC" />
      </svg>
    ),
  },
  {
    pattern: /alibaba|aliyun/i,
    label: 'Alibaba Cloud',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path
          d="M8.5 7H4.8A1.8 1.8 0 0 0 3 8.8v6.4A1.8 1.8 0 0 0 4.8 17h3.7v-2.2H5.4V9.2h3.1V7Zm7 0h3.7A1.8 1.8 0 0 1 21 8.8v6.4a1.8 1.8 0 0 1-1.8 1.8h-3.7v-2.2h3.1V9.2h-3.1V7ZM9 11h6v2H9v-2Z"
          fill="#FF6A00"
        />
      </svg>
    ),
  },
  {
    pattern: /tencent/i,
    label: 'Tencent Cloud',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path
          d="M17.2 17H7.3a3.8 3.8 0 0 1-.5-7.56A5 5 0 0 1 16.4 8.7a4.1 4.1 0 0 1 .8 8.3Z"
          fill="#0052D9"
        />
      </svg>
    ),
  },
  {
    pattern: /godaddy/i,
    label: 'GoDaddy',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path
          d="M12 18.6c-4.4 0-8-2.8-8-6.4 0-2.6 1.9-4.7 4.4-4.7 1.5 0 2.8.8 3.6 2 .8-1.2 2.1-2 3.6-2 2.5 0 4.4 2.1 4.4 4.7 0 3.6-3.6 6.4-8 6.4Z"
          stroke="#1BDBDB"
          strokeWidth="2.2"
        />
      </svg>
    ),
  },
  {
    pattern: /namecheap/i,
    label: 'Namecheap',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path d="M5 17 9.6 7h3l-4.6 10H5Z" fill="#DE3723" />
        <path d="M11.4 17 16 7h3l-4.6 10h-3Z" fill="#FF8C44" />
      </svg>
    ),
  },
  {
    pattern: /m247/i,
    label: 'M247',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <rect x="3" y="4" width="18" height="16" rx="3.5" fill="#0066CC" />
        <path d="M6.5 15.5v-7h2.1l2.2 3.7L13 8.5h2.1v7h-1.8v-4l-1.9 3.1h-1.2L8.3 11.5v4H6.5Z" fill="#FFFFFF" />
      </svg>
    ),
  },
  {
    pattern: /leaseweb/i,
    label: 'Leaseweb',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <rect x="3" y="3" width="18" height="18" rx="3.5" fill="#0F2C59" />
        <path d="M8 7v10h8v-2.4h-5.4V7H8Z" fill="#FF6B00" />
      </svg>
    ),
  },
  {
    pattern: /comcast|xfinity/i,
    label: 'Comcast',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <rect x="3" y="3" width="18" height="18" rx="4" fill="#6138F5" />
        <path d="M8 8l8 8M16 8l-8 8" stroke="#FFFFFF" strokeWidth="2.4" strokeLinecap="round" />
      </svg>
    ),
  },
  {
    pattern: /verizon/i,
    label: 'Verizon',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <path
          d="M5.5 12.5 9.8 18 18.5 6"
          stroke="#CD040B"
          strokeWidth="2.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    ),
  },
  {
    pattern: /at&t|\batt\b/i,
    label: 'AT&T',
    render: ({ className }) => (
      <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
        <circle cx="12" cy="12" r="8.5" fill="#00A8E0" />
        <path
          d="M4.2 9.5h15.6M3.8 12.2h16.4M4.8 14.9h14.4"
          stroke="#FFFFFF"
          strokeWidth="1.5"
        />
      </svg>
    ),
  },
  {
    pattern: /\b(ripe|arin|apnic|lacnic|afrinic)\b/i,
    label: 'Regional Internet Registry',
    render: ({ className }) => (
      <Landmark className={`${className} text-sky-600 dark:text-sky-400`} aria-hidden="true" />
    ),
  },
];

export function CompanyIcon({ name, domain, className = 'w-4 h-4' }: CompanyIconProps) {
  const target = [name, domain].filter(Boolean).join(' ').trim();
  if (!target) return null;

  const matched = BRAND_MATCHERS.find((m) => m.pattern.test(target));
  if (matched) {
    return (
      <span
        className="inline-flex items-center justify-center shrink-0"
        title={name ?? matched.label}
      >
        {matched.render({ className: `${className} shrink-0` })}
      </span>
    );
  }

  return (
    <Building2
      className={`${className} text-slate-400 dark:text-zinc-500 shrink-0`}
      aria-hidden="true"
    />
  );
}
