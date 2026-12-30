import { useState } from 'react';
import {
  Activity,
  Bot,
  Building2,
  Database,
  Download,
  FileCheck2,
  Menu,
  Server,
  Shield,
  ShieldAlert,
  Webhook,
  X,
  Zap,
} from 'lucide-react';
import type { Subsidiary, SubsidiaryId } from '../types/security';

export type NavSection =
  | 'overview'
  | 'threats'
  | 'dlp'
  | 'endpoints'
  | 'playbooks'
  | 'siem'
  | 'compliance';

interface AppShellProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  selectedSubsidiary: SubsidiaryId;
  onSelectSubsidiary: (id: SubsidiaryId) => void;
  subsidiaries: Subsidiary[];
  onOpenTailorModal: () => void;
  onDemonstrateDefence: () => void;
  onExportReport: () => void;
  children: React.ReactNode;
}

const NAV_ITEMS: { id: NavSection; label: string; Icon: typeof Shield }[] = [
  { id: 'overview', label: 'Command Overview', Icon: Activity },
  { id: 'threats', label: 'Threat Intelligence', Icon: ShieldAlert },
  { id: 'dlp', label: 'Data Loss & PII Guard', Icon: Database },
  { id: 'endpoints', label: 'Endpoint AI Fleet', Icon: Server },
  { id: 'playbooks', label: 'Automated Playbooks', Icon: Bot },
  { id: 'siem', label: 'SIEM Integrations', Icon: Webhook },
  { id: 'compliance', label: 'Compliance Reports', Icon: FileCheck2 },
];

export function AppShell({
  activeSection,
  onSelectSection,
  selectedSubsidiary,
  onSelectSubsidiary,
  subsidiaries,
  onOpenTailorModal,
  onDemonstrateDefence,
  onExportReport,
  children,
}: AppShellProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [avatarFailed, setAvatarFailed] = useState(false);

  const activeNavLabel = NAV_ITEMS.find((n) => n.id === activeSection)?.label ?? 'Command Overview';

  const sidebarContent = (
    <div className="flex flex-col h-full bg-[#0E1523] border-r border-slate-800">
      <div className="px-5 h-16 flex items-center justify-between border-b border-slate-800 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <Shield className="h-5 w-5 text-sky-400 shrink-0" aria-hidden="true" />
          <span className="font-display text-base font-bold tracking-tight text-white whitespace-nowrap">
            Aegis Sovereign
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden p-2 rounded-md text-slate-400 hover:text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-sky-400"
          aria-label="Close navigation menu"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="px-4 py-4 border-b border-slate-800 space-y-2.5">
        <div>
          <label htmlFor="subsidiary-scope" className="block text-xs font-medium text-slate-400 mb-1.5">
            Customer / Enterprise Scope
          </label>
          <select
            id="subsidiary-scope"
            value={selectedSubsidiary}
            onChange={(e) => onSelectSubsidiary(e.target.value as SubsidiaryId)}
            className="w-full bg-[#151E2E] border border-slate-700 rounded-md px-3 py-2 text-xs font-medium text-slate-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
          >
            <option value="all">All Australian Subsidiaries</option>
            {subsidiaries.map((sub) => (
              <option key={sub.id} value={sub.id}>
                {sub.name}
              </option>
            ))}
          </select>
        </div>
        <button
          type="button"
          onClick={() => {
            onOpenTailorModal();
            setMobileMenuOpen(false);
          }}
          className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-[#151E2E] hover:bg-slate-800 text-sky-300 border border-slate-700/80 transition-colors"
        >
          <Building2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Tailor to Customer</span>
        </button>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto" aria-label="Security console navigation">
        {NAV_ITEMS.map(({ id, label, Icon }) => {
          const isActive = activeSection === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => {
                onSelectSection(id);
                setMobileMenuOpen(false);
              }}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-sm font-medium transition-colors whitespace-nowrap text-left focus-visible:outline-2 focus-visible:outline-sky-400 ${
                isActive
                  ? 'bg-slate-800 text-white'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50'
              }`}
            >
              <Icon
                className={`h-4 w-4 shrink-0 ${isActive ? 'text-sky-400' : 'text-slate-500'}`}
                aria-hidden="true"
              />
              <span className="truncate">{label}</span>
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-slate-800 flex items-center gap-3">
        {!avatarFailed ? (
          <img
            src="/src/assets/images/avatar_soc_director_1797214286561.jpg"
            alt="Lachlan Reid, Director of Australian SOC"
            referrerPolicy="no-referrer"
            onError={() => setAvatarFailed(true)}
            className="h-9 w-9 rounded-full object-cover border border-slate-700 shrink-0"
          />
        ) : (
          <div
            className="h-9 w-9 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center text-xs font-semibold text-sky-400 shrink-0"
            aria-hidden="true"
          >
            LR
          </div>
        )}
        <div className="min-w-0">
          <p className="text-sm font-medium text-slate-100 truncate">Lachlan Reid</p>
          <p className="text-xs text-slate-400 truncate">Australian SOC Lead</p>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#0B111B] text-slate-100 flex">
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-screen">{sidebarContent}</aside>

      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-72 max-w-[85vw] h-full">{sidebarContent}</aside>
        </div>
      )}

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 bg-[#0E1523]/95 backdrop-blur border-b border-slate-800 px-4 sm:px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 rounded-md text-slate-300 hover:text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-sky-400"
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-400 hidden sm:inline whitespace-nowrap">Aegis Sovereign</span>
              <span className="text-slate-600 hidden sm:inline" aria-hidden="true">
                /
              </span>
              <h1 className="font-display font-semibold text-slate-100 truncate">{activeNavLabel}</h1>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={onDemonstrateDefence}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium bg-[#151E2E] hover:bg-slate-800 text-slate-100 border border-slate-700 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-sky-400"
            >
              <Zap className="h-3.5 w-3.5 text-amber-400 shrink-0" aria-hidden="true" />
              <span>Live Defence Demo</span>
            </button>
            <button
              type="button"
              onClick={onExportReport}
              className="hidden sm:inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-semibold bg-sky-500 hover:bg-sky-400 text-slate-950 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-white"
            >
              <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Export Audit</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
