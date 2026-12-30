import { useState } from 'react';
import { Bot, CheckCircle2, Play, Plus } from 'lucide-react';
import type { PlaybookExecutionLog, PlaybookRule, ThreatIncident } from '../types/security';

interface PlaybooksViewProps {
  playbooks: PlaybookRule[];
  executionLogs: PlaybookExecutionLog[];
  activeIncidents: ThreatIncident[];
  onTogglePlaybook: (id: string) => void;
  onToggleMode: (id: string) => void;
  onExecutePlaybook: (playbookId: string, incidentId: string) => void;
  onAddPlaybook: (rule: PlaybookRule) => void;
}

export function PlaybooksView({
  playbooks,
  executionLogs,
  activeIncidents,
  onTogglePlaybook,
  onToggleMode,
  onExecutePlaybook,
  onAddPlaybook,
}: PlaybooksViewProps) {
  const [selectedIncidentId, setSelectedIncidentId] = useState(activeIncidents[0]?.id ?? '');
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newName, setNewName] = useState('');
  const [newCondition, setNewCondition] = useState('');
  const [newTactic, setNewTactic] = useState('Exfiltration (TA0010)');
  const [newAction, setNewAction] = useState('Isolate Endpoint & Revoke Session');
  const [formError, setFormError] = useState<string | null>(null);

  const targetIncidentId =
    activeIncidents.find((i) => i.id === selectedIncidentId)?.id ?? activeIncidents[0]?.id ?? '';

  function handleCreatePlaybook(e: React.FormEvent) {
    e.preventDefault();
    if (!newName.trim() || !newCondition.trim()) {
      setFormError('Playbook name and trigger condition are required.');
      return;
    }
    setFormError(null);
    onAddPlaybook({
      id: `pb-${Date.now().toString().slice(-4)}`,
      name: newName.trim(),
      triggerCondition: newCondition.trim(),
      targetTactic: newTactic.trim(),
      actions: newAction
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      mode: 'Autonomous',
      enabled: true,
      executions24h: 0,
      meanResponseSeconds: 1.3,
      lastTriggeredIso: new Date().toISOString(),
    });
    setNewName('');
    setNewCondition('');
    setShowCreateForm(false);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-white">Automated Incident Response (SOAR)</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Sub-2-second autonomous containment sequences stopping lateral movement and data theft
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {activeIncidents.length > 0 && (
            <div className="flex items-center gap-2">
              <label htmlFor="playbook-target-incident" className="text-xs text-slate-400 whitespace-nowrap">
                Target Incident:
              </label>
              <select
                id="playbook-target-incident"
                value={targetIncidentId}
                onChange={(e) => setSelectedIncidentId(e.target.value)}
                className="bg-[#111827] border border-slate-800 rounded-md px-3 py-2 text-xs font-mono text-slate-200 max-w-[200px]"
              >
                {activeIncidents.map((inc) => (
                  <option key={inc.id} value={inc.id}>
                    {inc.id} ({inc.severity})
                  </option>
                ))}
              </select>
            </div>
          )}

          <button
            type="button"
            onClick={() => setShowCreateForm((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-semibold bg-sky-500 hover:bg-sky-400 text-slate-950 transition-colors whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>New Playbook</span>
          </button>
        </div>
      </div>

      {showCreateForm && (
        <form
          onSubmit={handleCreatePlaybook}
          className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4"
        >
          <h3 className="text-sm font-semibold text-white">Create Automated Response Playbook</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="pb-name" className="block text-xs font-medium text-slate-300 mb-1">
                Playbook Name
              </label>
              <input
                id="pb-name"
                type="text"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="e.g., Block Shadow Copy Tampering"
                className="w-full bg-[#0B111B] border border-slate-800 rounded-md px-3 py-2 text-xs text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="pb-tactic" className="block text-xs font-medium text-slate-300 mb-1">
                MITRE ATT&CK Tactic
              </label>
              <input
                id="pb-tactic"
                type="text"
                value={newTactic}
                onChange={(e) => setNewTactic(e.target.value)}
                className="w-full bg-[#0B111B] border border-slate-800 rounded-md px-3 py-2 text-xs text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="pb-cond" className="block text-xs font-medium text-slate-300 mb-1">
                Trigger Condition
              </label>
              <input
                id="pb-cond"
                type="text"
                value={newCondition}
                onChange={(e) => setNewCondition(e.target.value)}
                placeholder="e.g., vssadmin delete shadows detected OR Score >= 90"
                className="w-full bg-[#0B111B] border border-slate-800 rounded-md px-3 py-2 text-xs text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="pb-actions" className="block text-xs font-medium text-slate-300 mb-1">
                Automated Steps (comma-separated)
              </label>
              <input
                id="pb-actions"
                type="text"
                value={newAction}
                onChange={(e) => setNewAction(e.target.value)}
                className="w-full bg-[#0B111B] border border-slate-800 rounded-md px-3 py-2 text-xs text-slate-100"
              />
            </div>
          </div>
          {formError && <p className="text-xs text-red-400">{formError}</p>}
          <div className="flex items-center gap-3">
            <button
              type="submit"
              className="px-4 py-2 rounded-md text-xs font-semibold bg-sky-500 hover:bg-sky-400 text-slate-950"
            >
              Save Playbook
            </button>
            <button
              type="button"
              onClick={() => setShowCreateForm(false)}
              className="px-4 py-2 rounded-md text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {playbooks.map((pb) => (
          <article
            key={pb.id}
            className="bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-col justify-between gap-4"
          >
            <div>
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <Bot className="h-4 w-4 text-sky-400 shrink-0" aria-hidden="true" />
                    <span>{pb.name}</span>
                  </h3>
                  <p className="text-xs text-slate-400 mt-1">
                    {pb.targetTactic} · {pb.executions24h} runs (24h) · {pb.meanResponseSeconds}s avg
                  </p>
                </div>

                <button
                  type="button"
                  role="switch"
                  aria-checked={pb.enabled}
                  aria-label={`Toggle ${pb.name}`}
                  onClick={() => onTogglePlaybook(pb.id)}
                  className={`px-2.5 py-1 rounded text-xs font-medium whitespace-nowrap ${
                    pb.enabled
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                      : 'bg-slate-800 text-slate-400 border border-slate-700'
                  }`}
                >
                  {pb.enabled ? 'Active' : 'Paused'}
                </button>
              </div>

              <p className="mt-3 text-xs text-slate-300 bg-[#0B111B] border border-slate-800 rounded px-3 py-2 font-mono">
                Trigger: {pb.triggerCondition}
              </p>

              <ul className="mt-3 space-y-1 text-xs text-slate-300 list-disc list-inside">
                {pb.actions.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
            </div>

            <div className="pt-3 border-t border-slate-800 flex items-center justify-between gap-3">
              <button
                type="button"
                onClick={() => onToggleMode(pb.id)}
                className="text-xs font-medium text-slate-300 hover:text-white underline underline-offset-4"
              >
                Mode: {pb.mode}
              </button>

              <button
                type="button"
                disabled={!targetIncidentId}
                onClick={() => onExecutePlaybook(pb.id, targetIncidentId)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-100 transition-colors"
              >
                <Play className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                <span>Execute on Incident</span>
              </button>
            </div>
          </article>
        ))}
      </div>

      {/* Playbook Execution Audit Trail */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h3 className="text-base font-semibold text-white">Recent Automated Execution Log</h3>
        </div>
        <div className="divide-y divide-slate-800">
          {executionLogs.map((log) => (
            <div key={log.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <div className="flex items-center gap-2 text-xs">
                  <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" aria-hidden="true" />
                  <span className="font-semibold text-slate-100">{log.playbookName}</span>
                  <span className="text-slate-500 font-mono">· {log.incidentId}</span>
                </div>
                <p className="text-xs text-slate-400 mt-1">{log.stepsCompleted.join(' -> ')}</p>
              </div>
              <div className="text-xs font-mono text-slate-400 tabular-nums shrink-0">
                {log.durationMs} ms · {log.outcome}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
