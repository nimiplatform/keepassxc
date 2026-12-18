import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Clock,
  Copy,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type { EntrySecurityReport, VaultHealthReport } from '@/core/types';

interface SecurityAuditViewProps {
  readonly report: VaultHealthReport;
  readonly onInspectEntry: (entryId: string) => void;
  readonly onOpenAdvisor: () => void;
}

type AuditFilter = 'all' | 'weak' | 'reused' | 'missing-totp' | 'stale';

export const SecurityAuditView: React.FC<SecurityAuditViewProps> = ({
  report,
  onInspectEntry,
  onOpenAdvisor,
}) => {
  const [filter, setFilter] = useState<AuditFilter>('all');

  const filteredReports = useMemo<readonly EntrySecurityReport[]>(() => {
    switch (filter) {
      case 'weak':
        return report.weakEntries;
      case 'reused':
        return report.entryReports.filter((r) => r.reuseCount >= 2);
      case 'missing-totp':
        return report.missingTotpEntries;
      case 'stale':
        return report.staleEntries;
      default:
        return [...report.entryReports].sort(
          (a, b) => b.issues.length - a.issues.length || a.entropyBits - b.entropyBits,
        );
    }
  }, [filter, report]);

  const scoreColor =
    report.score >= 85
      ? 'var(--kp-accent)'
      : report.score >= 60
        ? 'var(--kp-warn)'
        : 'var(--kp-danger)';

  const ringRadius = 40;
  const ringCirc = 2 * Math.PI * ringRadius;
  const ringDashOffset = ringCirc * (1 - report.score / 100);

  return (
    <div className="kp-scrollbar h-full overflow-y-auto p-6">
      <div className="mx-auto max-w-5xl space-y-5">
        {/* Hero Score Card */}
        <div className="kp-surface flex flex-wrap items-center justify-between gap-5 rounded-xl border p-5">
          <div className="flex items-center gap-5">
            <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
              <svg className="h-24 w-24 -rotate-90" viewBox="0 0 100 100" aria-hidden="true">
                <circle
                  cx="50"
                  cy="50"
                  r={ringRadius}
                  stroke="var(--kp-surface-elevated)"
                  strokeWidth="9"
                  fill="none"
                />
                <circle
                  cx="50"
                  cy="50"
                  r={ringRadius}
                  stroke={scoreColor}
                  strokeWidth="9"
                  strokeLinecap="round"
                  strokeDasharray={ringCirc}
                  strokeDashoffset={ringDashOffset}
                  fill="none"
                />
              </svg>
              <div className="absolute text-center">
                <div className="kp-mono text-2xl font-bold leading-none" style={{ color: scoreColor }}>
                  {report.score}
                </div>
                <div className="mt-0.5 text-[10px] font-semibold uppercase" style={{ color: 'var(--kp-text-subtle)' }}>
                  Grade {report.grade}
                </div>
              </div>
            </div>

            <div>
              <h1 className="text-lg font-semibold">Zero-Network Vault Security Health Audit</h1>
              <p className="mt-1 max-w-xl text-xs leading-relaxed" style={{ color: 'var(--kp-text-muted)' }}>
                Deterministic local scan across {report.auditedCredentialEntries} credential entries
                (average entropy <strong className="kp-mono">{report.averageEntropyBits} bits</strong>,{' '}
                <strong>{report.strongEntriesCount}</strong> strong unique secrets). Zero bytes leave
                your device.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onOpenAdvisor}
            className="inline-flex items-center gap-2 rounded-lg px-4 py-2.5 text-xs font-semibold text-white transition hover:opacity-95"
            style={{ backgroundColor: 'var(--kp-accent)' }}
          >
            <Sparkles className="h-4 w-4" />
            <span>Build On-Device Rotation Plan</span>
          </button>
        </div>

        {/* KPI Filter Cards */}
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          {(
            [
              {
                id: 'weak' as const,
                label: 'Weak Entropy (< 55 bits)',
                count: report.weakEntries.length,
                icon: ShieldAlert,
                tone: report.weakEntries.length > 0 ? 'var(--kp-danger)' : 'var(--kp-accent)',
              },
              {
                id: 'reused' as const,
                label: `Reused (${report.reusedGroups.length} group${report.reusedGroups.length === 1 ? '' : 's'})`,
                count: report.reusedEntryCount,
                icon: Copy,
                tone: report.reusedEntryCount > 0 ? 'var(--kp-danger)' : 'var(--kp-accent)',
              },
              {
                id: 'missing-totp' as const,
                label: 'Missing 2FA / TOTP',
                count: report.missingTotpEntries.length,
                icon: AlertTriangle,
                tone: report.missingTotpEntries.length > 0 ? 'var(--kp-warn)' : 'var(--kp-accent)',
              },
              {
                id: 'stale' as const,
                label: 'Stale (> 365 days)',
                count: report.staleEntries.length,
                icon: Clock,
                tone: report.staleEntries.length > 0 ? 'var(--kp-warn)' : 'var(--kp-accent)',
              },
            ]
          ).map((card) => {
            const Icon = card.icon;
            const active = filter === card.id;
            return (
              <button
                key={card.id}
                type="button"
                onClick={() => setFilter(active ? 'all' : card.id)}
                className="kp-surface rounded-xl border p-4 text-left transition"
                style={{
                  borderColor: active ? 'var(--kp-accent)' : 'var(--kp-border)',
                  boxShadow: active
                    ? '0 0 0 1px var(--kp-accent)'
                    : undefined,
                }}
              >
                <div className="flex items-center justify-between">
                  <Icon className="h-4 w-4" style={{ color: card.tone }} />
                  <span className="kp-mono text-2xl font-bold" style={{ color: card.tone }}>
                    {card.count}
                  </span>
                </div>
                <div className="mt-2 text-xs font-medium" style={{ color: 'var(--kp-text-muted)' }}>
                  {card.label}
                </div>
              </button>
            );
          })}
        </div>

        {/* Reused Clusters Alert */}
        {report.reusedGroups.length > 0 && (filter === 'all' || filter === 'reused') && (
          <div
            className="rounded-xl border p-4"
            style={{
              borderColor: 'var(--kp-danger)',
              backgroundColor: 'var(--kp-danger-soft)',
            }}
          >
            <div className="flex items-center gap-2 text-xs font-semibold" style={{ color: 'var(--kp-danger)' }}>
              <ShieldAlert className="h-4 w-4" />
              <span>Password Reuse Detected ({report.reusedGroups.length} cluster)</span>
            </div>
            <div className="mt-2 space-y-1.5 text-xs" style={{ color: 'var(--kp-text)' }}>
              {report.reusedGroups.map((cluster) => (
                <div key={cluster.clusterId} className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">
                    {cluster.count} entries share the same password:
                  </span>
                  {cluster.entryTitles.map((t, i) => (
                    <button
                      key={cluster.entryIds[i]}
                      type="button"
                      onClick={() => onInspectEntry(cluster.entryIds[i]!)}
                      className="rounded border px-2 py-0.5 text-[11px] font-medium underline-offset-2 hover:underline"
                      style={{
                        borderColor: 'var(--kp-border-strong)',
                        backgroundColor: 'var(--kp-surface)',
                      }}
                    >
                      {t}
                    </button>
                  ))}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Entry Audit Breakdown Table */}
        <div className="kp-surface overflow-hidden rounded-xl border">
          <div
            className="flex items-center justify-between border-b px-4 py-3"
            style={{ borderColor: 'var(--kp-border)', backgroundColor: 'var(--kp-surface-muted)' }}
          >
            <div className="text-xs font-semibold">
              Audited Credentials ({filteredReports.length})
            </div>
            {filter !== 'all' && (
              <button
                type="button"
                onClick={() => setFilter('all')}
                className="text-xs font-medium underline"
                style={{ color: 'var(--kp-accent)' }}
              >
                Show all entries
              </button>
            )}
          </div>

          <div className="divide-y" style={{ borderColor: 'var(--kp-border)' }}>
            {filteredReports.length === 0 ? (
              <div className="flex items-center justify-center gap-2 p-8 text-xs" style={{ color: 'var(--kp-text-muted)' }}>
                <ShieldCheck className="h-4 w-4" style={{ color: 'var(--kp-accent)' }} />
                <span>No entries flagged in this category.</span>
              </div>
            ) : (
              filteredReports.map((item) => (
                <div
                  key={item.entryId}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs transition hover:opacity-95"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold">{item.title}</span>
                      <span
                        className="rounded px-1.5 py-0.5 text-[10px]"
                        style={{
                          backgroundColor: 'var(--kp-surface-elevated)',
                          color: 'var(--kp-text-muted)',
                        }}
                      >
                        {item.groupName}
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-3 text-[11px]" style={{ color: 'var(--kp-text-subtle)' }}>
                      <span className="kp-mono">{item.entropyBits} bits ({item.strength})</span>
                      <span>Age: {item.ageDays}d</span>
                      <span>2FA: {item.hasTotp ? 'TOTP Active' : item.totpRecommended ? 'Missing' : 'N/A'}</span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    {item.issues.length === 0 ? (
                      <span
                        className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                        style={{
                          backgroundColor: 'var(--kp-accent-soft)',
                          color: 'var(--kp-accent)',
                        }}
                      >
                        <ShieldCheck className="h-3 w-3" />
                        Healthy
                      </span>
                    ) : (
                      item.issues.map((issue) => (
                        <span
                          key={issue}
                          className="rounded-full px-2 py-0.5 text-[10px] font-semibold"
                          style={
                            issue === 'weak-password' || issue === 'reused-password'
                              ? {
                                  backgroundColor: 'var(--kp-danger-soft)',
                                  color: 'var(--kp-danger)',
                                }
                              : {
                                  backgroundColor: 'var(--kp-warn-soft)',
                                  color: 'var(--kp-warn)',
                                }
                          }
                        >
                          {issue === 'weak-password'
                            ? 'Weak'
                            : issue === 'reused-password'
                              ? `Reused ×${item.reuseCount}`
                              : issue === 'missing-totp'
                                ? 'No 2FA'
                                : 'Stale'}
                        </span>
                      ))
                    )}

                    <button
                      type="button"
                      onClick={() => onInspectEntry(item.entryId)}
                      className="ml-2 inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-[11px] font-medium transition hover:opacity-85"
                      style={{
                        borderColor: 'var(--kp-border-strong)',
                        backgroundColor: 'var(--kp-surface)',
                      }}
                    >
                      <span>Inspect</span>
                      <ArrowRight className="h-3 w-3" />
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
