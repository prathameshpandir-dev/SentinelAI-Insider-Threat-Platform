import React, { useState, useEffect } from 'react';
import { 
  Key, 
  ShieldAlert, 
  ShieldCheck, 
  Clock, 
  AlertTriangle, 
  RefreshCw, 
  Plus, 
  CheckCircle2, 
  XCircle, 
  Lock, 
  UserCheck, 
  Zap,
  Activity,
  FileText,
  User,
  Power
} from 'lucide-react';

const API_BASE = 'http://localhost:5000/api';

const RESOURCES = [
  "Customer Database",
  "Payroll Records",
  "Financial Reports",
  "Core Banking APIs",
  "Admin Dashboard",
  "Transaction Logs"
];

const DURATIONS = [5, 10, 15, 30, 60];

export default function JitPamDashboard({ currentUser, employees = [] }) {
  // PAM State
  const [metrics, setMetrics] = useState(null);
  const [tokens, setTokens] = useState([]);
  const [loading, setLoading] = useState(true);

  // Request Modal State
  const [showRequestModal, setShowRequestModal] = useState(false);
  const [selectedEmpId, setSelectedEmpId] = useState(employees[0]?.employee_id || 'EMP032');
  const [selectedResource, setSelectedResource] = useState(RESOURCES[0]);
  const [purpose, setPurpose] = useState('');
  const [justification, setJustification] = useState('');
  const [duration, setDuration] = useState(15);
  const [submitting, setSubmitting] = useState(false);
  const [requestResult, setRequestResult] = useState(null);

  // Action Loading State
  const [actionLoadingId, setActionLoadingId] = useState(null);

  // Timer Tick State for Live Token Countdown
  const [nowTime, setNowTime] = useState(Date.now());

  useEffect(() => {
    fetchPamData();
    const interval = setInterval(() => {
      setNowTime(Date.now());
    }, 1000);
    return () => clearInterval(interval);
  }, []);

  const fetchPamData = async () => {
    setLoading(true);
    try {
      const [mRes, tRes] = await Promise.all([
        fetch(`${API_BASE}/pam/metrics`),
        fetch(`${API_BASE}/pam/tokens`)
      ]);
      const mData = await mRes.json();
      const tData = await tRes.json();
      setMetrics(mData);
      setTokens(tData);
    } catch (e) {
      console.error("Error fetching PAM data", e);
    } finally {
      setLoading(false);
    }
  };

  const handleCreateRequest = async (e) => {
    e.preventDefault();
    if (!justification.trim() || submitting) return;

    setSubmitting(true);
    setRequestResult(null);

    try {
      const res = await fetch(`${API_BASE}/pam/request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          employee_id: selectedEmpId,
          resource: selectedResource,
          purpose: purpose || 'System Access Request',
          justification: justification,
          duration_minutes: duration
        })
      });
      const data = await res.json();
      setRequestResult(data);
      await fetchPamData();
    } catch (e) {
      console.error("Error submitting JIT request", e);
    } finally {
      setSubmitting(false);
    }
  };

  const handleApproveReject = async (tokenId, action) => {
    setActionLoadingId(tokenId);
    try {
      await fetch(`${API_BASE}/pam/approve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token_id: tokenId,
          approver_id: currentUser?.email || 'ADMIN_USER',
          approver_role: currentUser?.role || 'admin',
          action: action
        })
      });
      await fetchPamData();
    } catch (e) {
      console.error("Error processing approval", e);
    } finally {
      setActionLoadingId(null);
    }
  };

  const handleRevokeToken = async (tokenId) => {
    if (!window.confirm(`Emergency Kill-Switch: Are you sure you want to instantly revoke token ${tokenId}?`)) return;
    setActionLoadingId(tokenId);
    try {
      await fetch(`${API_BASE}/pam/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token_id: tokenId,
          revoker_id: currentUser?.email || 'SECURITY_ADMIN',
          revoker_role: currentUser?.role || 'admin',
          reason: 'Emergency Administrative Kill-Switch Executed'
        })
      });
      await fetchPamData();
    } catch (e) {
      console.error("Error revoking token", e);
    } finally {
      setActionLoadingId(null);
    }
  };

  // Helper: Live Time Remaining Calculator
  const getTimeRemaining = (expiryStr) => {
    if (!expiryStr) return null;
    const expDate = new Date(expiryStr).getTime();
    const diff = expDate - nowTime;
    if (diff <= 0) return '00:00';
    const mins = Math.floor(diff / 60000);
    const secs = Math.floor((diff % 60000) / 1000);
    return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  };

  const activeTokens = tokens.filter(t => t.status === 'active');
  const pendingTokens = tokens.filter(t => t.status === 'pending');

  return (
    <div className="flex-1 flex flex-col overflow-y-auto p-6 space-y-6 bg-dark-bg text-gray-200">
      
      {/* Top Header Console Bar */}
      <div className="flex justify-between items-center">
        <div>
          <div className="flex items-center gap-2">
            <Key className="w-6 h-6 text-blue-500 animate-pulse" />
            <h1 className="text-xl font-bold text-white tracking-wide">
              Just-in-Time (JIT) Privileged Access Management
            </h1>
            <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider bg-blue-500/10 text-blue-400 border border-blue-500/20 font-mono">
              Zero-Standing-Privilege (ZSP) Active
            </span>
          </div>
          <p className="text-xs text-gray-400 mt-1">
            Time-boxed temporary access tokens dynamically granted via AI Risk & Behavior Trust Engine evaluations.
          </p>
        </div>

        <button
          onClick={() => {
            setShowRequestModal(true);
            setRequestResult(null);
            setJustification('');
            setPurpose('');
          }}
          className="flex items-center gap-2 py-2.5 px-4 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-bold tracking-wide transition-all shadow-lg shadow-blue-600/20 cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          Request Privileged Access
        </button>
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-5 gap-4">
        <div className="glass p-4 rounded-xl flex items-center justify-between border-l-4 border-l-emerald-500">
          <div>
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-wider block">Active Tokens</span>
            <span className="text-2xl font-extrabold text-white font-mono">{metrics?.active_tokens ?? 0}</span>
          </div>
          <Zap className="w-7 h-7 text-emerald-400 opacity-80" />
        </div>

        <div className="glass p-4 rounded-xl flex items-center justify-between border-l-4 border-l-amber-500">
          <div>
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-wider block">Pending Requests</span>
            <span className="text-2xl font-extrabold text-white font-mono">{metrics?.pending_requests ?? 0}</span>
          </div>
          <Clock className="w-7 h-7 text-amber-400 opacity-80" />
        </div>

        <div className="glass p-4 rounded-xl flex items-center justify-between border-l-4 border-l-gray-500">
          <div>
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-wider block">Expired Tokens</span>
            <span className="text-2xl font-extrabold text-white font-mono">{metrics?.expired_tokens ?? 0}</span>
          </div>
          <Lock className="w-7 h-7 text-gray-400 opacity-80" />
        </div>

        <div className="glass p-4 rounded-xl flex items-center justify-between border-l-4 border-l-rose-500">
          <div>
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-wider block">Revoked Tokens</span>
            <span className="text-2xl font-extrabold text-white font-mono">{metrics?.revoked_tokens ?? 0}</span>
          </div>
          <Power className="w-7 h-7 text-rose-400 opacity-80" />
        </div>

        <div className="glass p-4 rounded-xl flex items-center justify-between border-l-4 border-l-blue-500">
          <div>
            <span className="text-[10px] font-bold text-gray-400 uppercase tracking-wider block">Avg Approval Time</span>
            <span className="text-2xl font-extrabold text-white font-mono">{metrics?.avg_approval_seconds ?? 12}s</span>
          </div>
          <Activity className="w-7 h-7 text-blue-400 opacity-80" />
        </div>
      </div>

      {/* Main Grid: Active Tokens vs Admin Approval Panel */}
      <div className="grid grid-cols-12 gap-6">
        
        {/* Left 7 Columns: Active & Temporary JIT Tokens */}
        <div className="col-span-7 space-y-6">
          
          <div className="glass p-5 rounded-xl space-y-4">
            <div className="flex justify-between items-center border-b border-dark-border/60 pb-3">
              <span className="text-xs font-bold text-gray-300 uppercase tracking-wider flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                Active JIT Privileged Tokens ({activeTokens.length})
              </span>
              <button onClick={fetchPamData} className="text-gray-400 hover:text-white cursor-pointer">
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              </button>
            </div>

            {activeTokens.length === 0 ? (
              <div className="text-center p-8 text-gray-500 text-xs font-sans">
                No active JIT tokens provisioned. Use "Request Privileged Access" to obtain time-boxed credentials.
              </div>
            ) : (
              <div className="space-y-3">
                {activeTokens.map(token => {
                  const timer = getTimeRemaining(token.expiry_time);
                  return (
                    <div key={token.token_id} className="p-4 rounded-lg bg-dark-card border border-emerald-500/30 space-y-3">
                      <div className="flex justify-between items-start">
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-bold text-sm text-emerald-400">{token.token_id}</span>
                            <span className="text-xs font-semibold text-white">&middot; {token.resource}</span>
                          </div>
                          <p className="text-xs text-gray-400 mt-0.5">
                            Assigned to: <strong className="text-gray-200">{token.employee_name}</strong> ({token.employee_id})
                          </p>
                        </div>

                        {/* Live Countdown Timer Badge */}
                        <div className="flex flex-col items-end">
                          <div className="flex items-center gap-1.5 px-3 py-1 bg-emerald-500/10 border border-emerald-500/40 rounded-md text-emerald-400 font-mono font-bold text-xs">
                            <Clock className="w-3.5 h-3.5 animate-spin" />
                            <span>{timer || 'Expired'}</span>
                          </div>
                          <span className="text-[10px] text-gray-500 mt-1">Duration: {token.duration_minutes}m</span>
                        </div>
                      </div>

                      <div className="p-2.5 rounded bg-dark-bg/60 border border-dark-border text-xs text-gray-300 font-mono">
                        <div><strong>Purpose:</strong> {token.purpose}</div>
                        <div><strong>Justification:</strong> {token.justification}</div>
                      </div>

                      <div className="flex justify-between items-center text-[11px] pt-1">
                        <span className="text-gray-500 font-mono">Expires: {token.expiry_time}</span>
                        
                        {/* Emergency Kill-Switch Button */}
                        <button
                          onClick={() => handleRevokeToken(token.token_id)}
                          disabled={actionLoadingId === token.token_id}
                          className="flex items-center gap-1.5 px-2.5 py-1 bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 border border-rose-500/30 rounded text-xs font-semibold transition-all cursor-pointer disabled:opacity-50"
                        >
                          <Power className="w-3 h-3" />
                          Emergency Revoke
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* All Token Audit Feed */}
          <div className="glass p-5 rounded-xl space-y-4">
            <span className="text-xs font-bold text-gray-300 uppercase tracking-wider flex items-center gap-2">
              <FileText className="w-4 h-4 text-blue-400" />
              Token Lifecycle Registry ({tokens.length} total)
            </span>

            <div className="overflow-x-auto max-h-72">
              <table className="w-full text-left text-xs">
                <thead className="text-[10px] uppercase tracking-wider text-gray-400 bg-dark-bg/60 border-b border-dark-border">
                  <tr>
                    <th className="p-2.5">Token ID</th>
                    <th className="p-2.5">Employee</th>
                    <th className="p-2.5">Resource</th>
                    <th className="p-2.5">Risk Level</th>
                    <th className="p-2.5">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-border/40 font-sans">
                  {tokens.map(t => (
                    <tr key={t.token_id} className="hover:bg-dark-hover/30">
                      <td className="p-2.5 font-mono text-gray-300">{t.token_id}</td>
                      <td className="p-2.5 text-gray-200">{t.employee_name} ({t.employee_id})</td>
                      <td className="p-2.5 text-gray-300">{t.resource}</td>
                      <td className="p-2.5">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          t.risk_level === 'low' ? 'text-emerald-400 bg-emerald-500/10' :
                          t.risk_level === 'medium' ? 'text-amber-400 bg-amber-500/10' :
                          t.risk_level === 'high' ? 'text-rose-400 bg-rose-500/10' : 'text-fuchsia-400 bg-fuchsia-500/10'
                        }`}>
                          {t.risk_level}
                        </span>
                      </td>
                      <td className="p-2.5">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase font-mono ${
                          t.status === 'active' ? 'text-emerald-400 bg-emerald-500/10 border border-emerald-500/30' :
                          t.status === 'pending' ? 'text-amber-400 bg-amber-500/10 border border-amber-500/30' :
                          t.status === 'expired' ? 'text-gray-400 bg-gray-500/10 border border-gray-500/30' :
                          'text-rose-400 bg-rose-500/10 border border-rose-500/30'
                        }`}>
                          {t.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

        </div>

        {/* Right 5 Columns: Admin Approval Panel */}
        <div className="col-span-5 space-y-6">
          
          <div className="glass p-5 rounded-xl space-y-4">
            <div className="flex justify-between items-center border-b border-dark-border/60 pb-3">
              <span className="text-xs font-bold text-gray-300 uppercase tracking-wider flex items-center gap-2">
                <UserCheck className="w-4 h-4 text-amber-400" />
                Role-Gated Approval Queue ({pendingTokens.length})
              </span>
              <span className="text-[10px] font-mono text-gray-400 bg-dark-bg px-2 py-0.5 rounded border border-dark-border">
                Role: {currentUser?.role?.toUpperCase() || 'ADMIN'}
              </span>
            </div>

            {pendingTokens.length === 0 ? (
              <div className="text-center p-8 text-gray-500 text-xs">
                No pending requests requiring approval.
              </div>
            ) : (
              <div className="space-y-4">
                {pendingTokens.map(req => (
                  <div key={req.token_id} className="p-4 rounded-lg bg-dark-card border border-amber-500/30 space-y-3">
                    <div className="flex justify-between items-start">
                      <div>
                        <div className="font-semibold text-sm text-white">{req.employee_name}</div>
                        <div className="text-xs text-gray-400 font-mono">{req.employee_id} &middot; {req.department}</div>
                      </div>
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-amber-500/10 text-amber-400 border border-amber-500/30">
                        {req.required_approver?.toUpperCase()} APPROVAL REQ
                      </span>
                    </div>

                    <div className="p-2.5 rounded bg-dark-bg/60 border border-dark-border text-xs text-gray-300 font-mono space-y-1">
                      <div><strong>Resource:</strong> {req.resource}</div>
                      <div><strong>Duration:</strong> {req.duration_minutes} minutes</div>
                      <div><strong>Trust Score:</strong> <span className={req.trust_score >= 70 ? 'text-amber-400' : 'text-rose-400'}>{req.trust_score}/100</span></div>
                      <div><strong>Justification:</strong> {req.justification}</div>
                    </div>

                    {/* Action Buttons */}
                    <div className="flex gap-2 pt-1">
                      <button
                        onClick={() => handleApproveReject(req.token_id, 'approve')}
                        disabled={actionLoadingId === req.token_id}
                        className="flex-1 py-1.5 bg-emerald-600 hover:bg-emerald-700 text-white rounded text-xs font-bold transition-all flex items-center justify-center gap-1 cursor-pointer disabled:opacity-50"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Approve
                      </button>

                      <button
                        onClick={() => handleApproveReject(req.token_id, 'reject')}
                        disabled={actionLoadingId === req.token_id}
                        className="flex-1 py-1.5 bg-rose-600 hover:bg-rose-700 text-white rounded text-xs font-bold transition-all flex items-center justify-center gap-1 cursor-pointer disabled:opacity-50"
                      >
                        <XCircle className="w-3.5 h-3.5" />
                        Reject
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

        </div>

      </div>

      {/* Access Request Modal */}
      {showRequestModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="w-full max-w-lg glass rounded-xl border border-dark-border p-6 shadow-2xl space-y-5">
            
            <div className="flex justify-between items-center border-b border-dark-border pb-3">
              <div className="flex items-center gap-2">
                <Key className="w-5 h-5 text-blue-500" />
                <h3 className="text-base font-bold text-white">Request Privileged JIT Access Token</h3>
              </div>
              <button
                onClick={() => setShowRequestModal(false)}
                className="text-gray-400 hover:text-white cursor-pointer"
              >
                &times;
              </button>
            </div>

            {requestResult ? (
              /* AI Risk Analysis Breakdown Card */
              <div className="space-y-4">
                <div className={`p-4 rounded-lg border ${
                  requestResult.status === 'active' ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300' :
                  requestResult.status === 'pending' ? 'bg-amber-500/10 border-amber-500/30 text-amber-300' :
                  'bg-rose-500/10 border-rose-500/30 text-rose-300'
                }`}>
                  <div className="flex items-center gap-2 font-bold text-sm mb-1">
                    {requestResult.status === 'active' ? <CheckCircle2 className="w-5 h-5" /> :
                     requestResult.status === 'pending' ? <Clock className="w-5 h-5" /> :
                     <ShieldAlert className="w-5 h-5" />}
                    <span>AI Verdict: {requestResult.explanation}</span>
                  </div>
                  <div className="text-xs font-mono mt-2">
                    Risk Level: <strong className="uppercase">{requestResult.risk_level}</strong> &middot; Status: <strong className="uppercase">{requestResult.status}</strong>
                  </div>
                </div>

                <div className="p-4 rounded bg-dark-card border border-dark-border text-xs space-y-2">
                  <div className="font-bold text-gray-200">AI Risk Factors Evaluated:</div>
                  <ul className="list-disc pl-4 space-y-1 text-gray-400 font-mono">
                    {requestResult.risk_factors?.map((f, i) => (
                      <li key={i}>{f}</li>
                    ))}
                  </ul>
                </div>

                <button
                  type="button"
                  onClick={() => setShowRequestModal(false)}
                  className="w-full py-2 bg-blue-600 text-white rounded text-xs font-bold cursor-pointer"
                >
                  Close & View Dashboard
                </button>
              </div>
            ) : (
              /* Request Form */
              <form onSubmit={handleCreateRequest} className="space-y-4">
                
                {/* Employee Selector */}
                <div>
                  <label className="block text-xs font-semibold text-gray-300 uppercase tracking-wider mb-1">
                    Requester Identity Profile
                  </label>
                  <select
                    className="w-full py-2 px-3 text-xs bg-dark-bg border border-dark-border rounded text-gray-200"
                    value={selectedEmpId}
                    onChange={e => setSelectedEmpId(e.target.value)}
                  >
                    {employees.map(emp => (
                      <option key={emp.employee_id} value={emp.employee_id}>
                        {emp.full_name} ({emp.employee_id}) — Score: {emp.current_score}/100
                      </option>
                    ))}
                  </select>
                </div>

                {/* Target Resource */}
                <div>
                  <label className="block text-xs font-semibold text-gray-300 uppercase tracking-wider mb-1">
                    Target Sensitive Resource
                  </label>
                  <select
                    className="w-full py-2 px-3 text-xs bg-dark-bg border border-dark-border rounded text-gray-200"
                    value={selectedResource}
                    onChange={e => setSelectedResource(e.target.value)}
                  >
                    {RESOURCES.map(r => (
                      <option key={r} value={r}>{r}</option>
                    ))}
                  </select>
                </div>

                {/* Duration */}
                <div>
                  <label className="block text-xs font-semibold text-gray-300 uppercase tracking-wider mb-1">
                    Requested Duration
                  </label>
                  <select
                    className="w-full py-2 px-3 text-xs bg-dark-bg border border-dark-border rounded text-gray-200 font-mono"
                    value={duration}
                    onChange={e => setDuration(Number(e.target.value))}
                  >
                    {DURATIONS.map(d => (
                      <option key={d} value={d}>{d} minutes</option>
                    ))}
                  </select>
                </div>

                {/* Purpose */}
                <div>
                  <label className="block text-xs font-semibold text-gray-300 uppercase tracking-wider mb-1">
                    Short Purpose
                  </label>
                  <input
                    type="text"
                    placeholder="e.g. Database schema migration patch"
                    value={purpose}
                    onChange={e => setPurpose(e.target.value)}
                    className="w-full px-3 py-2 text-xs bg-dark-bg border border-dark-border rounded text-gray-200"
                  />
                </div>

                {/* Business Justification */}
                <div>
                  <label className="block text-xs font-semibold text-gray-300 uppercase tracking-wider mb-1">
                    Business Justification (Required)
                  </label>
                  <textarea
                    rows={3}
                    required
                    placeholder="Provide detailed ticket reference or operational business need..."
                    value={justification}
                    onChange={e => setJustification(e.target.value)}
                    className="w-full px-3 py-2 text-xs bg-dark-bg border border-dark-border rounded text-gray-200"
                  />
                </div>

                <div className="flex gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowRequestModal(false)}
                    className="flex-1 py-2 bg-dark-hover border border-dark-border text-gray-300 text-xs rounded font-medium cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={!justification.trim() || submitting}
                    className="flex-1 py-2 bg-blue-600 hover:bg-blue-700 text-white text-xs rounded font-bold cursor-pointer disabled:opacity-50 flex items-center justify-center gap-1.5"
                  >
                    {submitting ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : 'Evaluate & Issue Token'}
                  </button>
                </div>
              </form>
            )}

          </div>
        </div>
      )}

    </div>
  );
}
