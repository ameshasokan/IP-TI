export function InvestigationSkeleton({ targetLabel }: { targetLabel: string }) {
  return (
    <div className="space-y-8" aria-busy="true" aria-live="polite">
      <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 overflow-hidden">
        <div className="p-5 sm:p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Querying live threat intelligence feeds for{' '}
                <span className="font-mono text-slate-800 dark:text-slate-200">{targetLabel}</span>
              </div>
              <div className="h-8 w-56 rounded bg-slate-200 dark:bg-slate-800 animate-pulse" />
            </div>
            <div className="h-6 w-36 rounded bg-slate-200 dark:bg-slate-800 animate-pulse" />
          </div>
          <div className="h-4 w-96 max-w-full rounded bg-slate-100 dark:bg-slate-800/70 animate-pulse" />
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800">
          {[1, 2, 3, 4].map((idx) => (
            <div key={idx} className="p-4 space-y-2">
              <div className="h-3 w-20 rounded bg-slate-100 dark:bg-slate-800 animate-pulse" />
              <div className="h-6 w-28 rounded bg-slate-200 dark:bg-slate-800 animate-pulse" />
              <div className="h-3 w-36 rounded bg-slate-100 dark:bg-slate-800/70 animate-pulse" />
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 h-80 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-900 animate-pulse" />
        <div className="lg:col-span-5 h-80 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
          {[1, 2, 3, 4, 5, 6, 7].map((idx) => (
            <div key={idx} className="flex items-center justify-between gap-4 py-1">
              <div className="h-3.5 w-24 rounded bg-slate-100 dark:bg-slate-800 animate-pulse" />
              <div className="h-3.5 w-36 rounded bg-slate-200 dark:bg-slate-800 animate-pulse" />
            </div>
          ))}
        </div>
      </div>

      <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-slate-900 p-4 space-y-3">
        {[1, 2, 3, 4].map((idx) => (
          <div key={idx} className="h-9 w-full rounded bg-slate-100 dark:bg-slate-800/60 animate-pulse" />
        ))}
      </div>
    </div>
  );
}
