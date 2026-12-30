import { AlertTriangle, CheckCircle2, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { EndpointStatus, IncidentStatus, SeverityLevel } from '../types/security';

export function SeverityLabel({ severity }: { severity: SeverityLevel }) {
  const config = {
    Critical: { color: 'text-red-400', Icon: ShieldAlert },
    High: { color: 'text-amber-400', Icon: AlertTriangle },
    Medium: { color: 'text-sky-400', Icon: AlertTriangle },
    Low: { color: 'text-slate-400', Icon: ShieldCheck },
  }[severity];

  const Icon = config.Icon;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${config.color}`}>
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{severity}</span>
    </span>
  );
}

export function IncidentStatusLabel({ status }: { status: IncidentStatus }) {
  const config = {
    Active: { color: 'text-red-400', Icon: ShieldAlert },
    Investigating: { color: 'text-amber-400', Icon: AlertTriangle },
    Contained: { color: 'text-emerald-400', Icon: ShieldCheck },
    Resolved: { color: 'text-slate-400', Icon: CheckCircle2 },
  }[status];

  const Icon = config.Icon;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${config.color}`}>
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{status}</span>
    </span>
  );
}

export function EndpointStatusLabel({ status }: { status: EndpointStatus }) {
  const config = {
    Protected: { color: 'text-emerald-400', Icon: ShieldCheck },
    Monitoring: { color: 'text-amber-400', Icon: AlertTriangle },
    Isolated: { color: 'text-red-400', Icon: Lock },
  }[status];

  const Icon = config.Icon;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${config.color}`}>
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{status}</span>
    </span>
  );
}
