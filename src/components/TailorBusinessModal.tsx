import { useState } from 'react';
import { Building2, X } from 'lucide-react';
import type { AustralianRegion } from '../types/security';
import type { TailoredBusinessInput } from '../utils/securityEngine';

interface TailorBusinessModalProps {
  isOpen: boolean;
  onClose: () => void;
  onApply: (input: TailoredBusinessInput) => void;
}

export function TailorBusinessModal({ isOpen, onClose, onApply }: TailorBusinessModalProps) {
  const [businessName, setBusinessName] = useState("Ben's Business");
  const [sector, setSector] = useState('Commercial & Financial Operations');
  const [cityLabel, setCityLabel] = useState('Barangaroo, Sydney NSW');
  const [region, setRegion] = useState<AustralianRegion>('SYD');
  const [endpointCount, setEndpointCount] = useState(1450);
  const [complianceTarget, setComplianceTarget] = useState('ASD Essential Eight ML3 · Privacy Act NDB');
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!businessName.trim()) {
      setError('Please enter the customer business name.');
      return;
    }
    setError(null);
    onApply({
      businessName,
      sector,
      cityLabel,
      region,
      endpointCount,
      complianceTarget,
    });
    onClose();
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-labelledby="tailor-modal-title">
      <div className="fixed inset-0 bg-black/75" onClick={onClose} aria-hidden="true" />
      <div className="relative z-10 w-full max-w-lg bg-[#0E1523] border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between gap-4">
          <h2 id="tailor-modal-title" className="text-base font-display font-semibold text-white flex items-center gap-2">
            <Building2 className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Tailor Suite to Customer Business</span>
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-slate-800"
            aria-label="Close customer tailoring dialog"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <p className="text-xs text-slate-400 leading-relaxed">
            Configure Aegis Sovereign to mirror a prospective customer&apos;s Australian footprint, endpoints, and regulatory profile for live demonstration.
          </p>

          <div>
            <label htmlFor="tailor-name" className="block text-xs font-medium text-slate-300 mb-1">
              Customer Business Name
            </label>
            <input
              id="tailor-name"
              type="text"
              value={businessName}
              onChange={(e) => setBusinessName(e.target.value)}
              placeholder="e.g., Ben's Business"
              className="w-full bg-[#0B111B] border border-slate-700 rounded-md px-3 py-2 text-sm text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="tailor-sector" className="block text-xs font-medium text-slate-300 mb-1">
                Industry Sector
              </label>
              <input
                id="tailor-sector"
                type="text"
                value={sector}
                onChange={(e) => setSector(e.target.value)}
                className="w-full bg-[#0B111B] border border-slate-700 rounded-md px-3 py-2 text-xs text-slate-100"
              />
            </div>

            <div>
              <label htmlFor="tailor-region" className="block text-xs font-medium text-slate-300 mb-1">
                Primary Australian Region
              </label>
              <select
                id="tailor-region"
                value={region}
                onChange={(e) => setRegion(e.target.value as AustralianRegion)}
                className="w-full bg-[#0B111B] border border-slate-700 rounded-md px-3 py-2 text-xs text-slate-100"
              >
                <option value="SYD">SYD — Sydney, NSW</option>
                <option value="MEL">MEL — Melbourne, VIC</option>
                <option value="BNE">BNE — Brisbane, QLD</option>
                <option value="PER">PER — Perth, WA</option>
                <option value="CBR">CBR — Canberra, ACT</option>
                <option value="ADL">ADL — Adelaide, SA</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="tailor-city" className="block text-xs font-medium text-slate-300 mb-1">
                Headquarters Location
              </label>
              <input
                id="tailor-city"
                type="text"
                value={cityLabel}
                onChange={(e) => setCityLabel(e.target.value)}
                className="w-full bg-[#0B111B] border border-slate-700 rounded-md px-3 py-2 text-xs text-slate-100"
              />
            </div>

            <div>
              <label htmlFor="tailor-endpoints" className="block text-xs font-medium text-slate-300 mb-1">
                Protected Endpoint Count
              </label>
              <input
                id="tailor-endpoints"
                type="number"
                min={10}
                max={250000}
                value={endpointCount}
                onChange={(e) => setEndpointCount(Number(e.target.value) || 100)}
                className="w-full bg-[#0B111B] border border-slate-700 rounded-md px-3 py-2 text-xs font-mono text-slate-100 tabular-nums"
              />
            </div>
          </div>

          <div>
            <label htmlFor="tailor-compliance" className="block text-xs font-medium text-slate-300 mb-1">
              Target Compliance Framework
            </label>
            <input
              id="tailor-compliance"
              type="text"
              value={complianceTarget}
              onChange={(e) => setComplianceTarget(e.target.value)}
              className="w-full bg-[#0B111B] border border-slate-700 rounded-md px-3 py-2 text-xs text-slate-100"
            />
          </div>

          {error && <p className="text-xs text-red-400">{error}</p>}

          <div className="pt-2 flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-md text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded-md text-xs font-semibold bg-sky-500 hover:bg-sky-400 text-slate-950"
            >
              Apply Customer Environment
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
