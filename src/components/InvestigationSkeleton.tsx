export function InvestigationSkeleton({ targetLabel }: { targetLabel: string }) {
  return (
    <div className="space-y-5" aria-busy="true" aria-live="polite">
      <div className="border border-slate-200/90 dark:border-zinc-800/80 rounded-xl bg-white dark:bg-[#0A0A0C] shadow-[0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_0_rgba(255,255,255,0.035)] overflow-hidden">
        <div className="px-4 py-4 sm:px-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-500 dark:text-zinc-400">
                Querying live threat intelligence feeds for{' '}
                <span className="font-mono text-slate-800 dark:text-zinc-200">{targetLabel}</span>
              </div>
              <div className="h-7 w-52 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
            </div>
            <div className="h-6 w-36 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
          </div>
          <div className="h-3.5 w-96 max-w-full rounded bg-slate-100 dark:bg-zinc-900 animate-pulse" />
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-px border-t border-slate-200 dark:border-zinc-800/80 bg-slate-200 dark:bg-zinc-800/80">
          {[1, 2, 3, 4].map((idx) => (
            <div key={idx} className="px-4 py-3 space-y-2 bg-slate-50 dark:bg-[#060608]">
              <div className="h-3 w-20 rounded bg-slate-200/80 dark:bg-zinc-900 animate-pulse" />
              <div className="h-5 w-28 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
              <div className="h-3 w-32 rounded bg-slate-100 dark:bg-zinc-900 animate-pulse" />
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-6 h-52 rounded-xl border border-slate-200 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] p-4 space-y-3">
          <div className="h-3.5 w-32 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 pt-1">
            {[1, 2, 3, 4, 5, 6].map((idx) => (
              <div key={idx} className="h-9 rounded-lg bg-slate-100 dark:bg-zinc-900 animate-pulse" />
            ))}
          </div>
        </div>
        <div className="lg:col-span-6 h-52 rounded-xl border border-slate-200 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] p-4 space-y-3">
          <div className="h-6 w-24 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
          <div className="h-2 w-full rounded-full bg-slate-100 dark:bg-zinc-900 animate-pulse" />
          <div className="grid grid-cols-2 gap-2 pt-1">
            {[1, 2, 3, 4].map((idx) => (
              <div key={idx} className="h-9 rounded-lg bg-slate-100 dark:bg-zinc-900 animate-pulse" />
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {[1, 2].map((card) => (
          <div
            key={card}
            className="lg:col-span-6 h-56 rounded-xl border border-slate-200 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] p-4 space-y-3"
          >
            {[1, 2, 3, 4, 5].map((idx) => (
              <div key={idx} className="flex items-center justify-between gap-4 py-1">
                <div className="h-3.5 w-28 rounded bg-slate-100 dark:bg-zinc-900 animate-pulse" />
                <div className="h-3.5 w-36 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
              </div>
            ))}
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {[1, 2].map((card) => (
          <div
            key={`geo-whois-${card}`}
            className="lg:col-span-6 h-56 rounded-xl border border-slate-200 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] p-4 space-y-3"
          >
            {[1, 2, 3, 4, 5, 6].map((idx) => (
              <div key={idx} className="flex items-center justify-between gap-4 py-1">
                <div className="h-3.5 w-28 rounded bg-slate-100 dark:bg-zinc-900 animate-pulse" />
                <div className="h-3.5 w-36 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
              </div>
            ))}
          </div>
        ))}
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-zinc-800/80 bg-white dark:bg-[#0A0A0C] p-4 space-y-3">
        <div className="h-3.5 w-44 rounded bg-slate-200 dark:bg-zinc-900 animate-pulse" />
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          {[1, 2, 3, 4].map((idx) => (
            <div key={idx} className="h-8 rounded-md bg-slate-100 dark:bg-zinc-900 animate-pulse" />
          ))}
        </div>
      </div>
    </div>
  );
}
