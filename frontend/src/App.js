import React, { useState, useEffect, useCallback } from 'react';
import { 
  ShieldAlert, Clock, Activity, History, CheckCircle, Search, X, 
  FileText, User, Terminal, Send, AlertTriangle, Download, 
  Eye, Server, Zap, Loader2, ExternalLink 
} from 'lucide-react';

const App = () => {
  const [alerts, setAlerts] = useState([]);
  const [metrics, setMetrics] = useState({ total_alerts: 0, mttr_days: 0, sla_breach_rate_percent: 0 });
  const [health, setHealth] = useState({ status: "Connecting...", os: "...", uptime_hours: 0 });
  const [timeline, setTimeline] = useState([]);
  const [attackChains, setAttackChains] = useState([]);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [noteInput, setNoteInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [showAttackChains, setShowAttackChains] = useState(false);

  const fetchAllData = useCallback(async () => {
    try {
      const [aRes, mRes, hRes, tRes, acRes] = await Promise.all([
        fetch('http://127.0.0.1:5000/api/alerts').then(res => res.json()),
        fetch('http://127.0.0.1:5000/api/soc/metrics').then(res => res.json()),
        fetch('http://127.0.0.1:5000/api/system_health').then(res => res.json()),
        fetch('http://127.0.0.1:5000/api/timeline').then(res => res.json()),
        fetch('http://127.0.0.1:5000/api/attack-chains').then(res => res.json())
      ]);
      setAlerts(aRes);
      setMetrics(mRes);
      setHealth(hRes);
      setTimeline(tRes);
      setAttackChains(acRes.attack_chains || []);
    } catch (err) {
      console.error("SOC Backend Unreachable", err);
    }
  }, []);

  useEffect(() => {
    fetchAllData();
    const interval = setInterval(fetchAllData, 10000);
    return () => clearInterval(interval);
  }, [fetchAllData]);

  const handleStateChange = async (id, nextState) => {
    setLoading(true);
    try {
      await fetch(`http://127.0.0.1:5000/api/alerts/${id}/state`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ state: nextState })
      });
      await fetchAllData();
    } catch (err) {
      alert("Status Update Failed");
    } finally {
      setLoading(false);
    }
  };

  const submitNote = async () => {
    if (!noteInput.trim() || !selectedIncident) return;
    setLoading(true);
    try {
      await fetch(`http://127.0.0.1:5000/api/alerts/${selectedIncident.id}/state`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          state: selectedIncident.status, 
          analyst: "ANALYST_01", 
          note: `[INVESTIGATION] ${noteInput}`
        })
      });
      setNoteInput("");
      const res = await fetch('http://127.0.0.1:5000/api/timeline');
      const data = await res.json();
      setTimeline(data.filter(e => e.id === selectedIncident.id));
    } catch (err) {
      console.error("Failed to save note");
      alert("Failed to save note");
    } finally {
      setLoading(false);
    }
  };

  const openForensics = async (incident) => {
    setSelectedIncident(incident);
    try {
      const res = await fetch('http://127.0.0.1:5000/api/timeline');
      const data = await res.json();
      setTimeline(data.filter(e => e.id === incident.id));
    } catch (err) {
      setTimeline([]);
    }
  };

  const downloadReport = (id) => {
    window.open(`http://127.0.0.1:5000/api/alerts/${id}/report/download`, '_blank');
  };

  const getSeverityColor = (severity) => {
    switch(severity) {
      case 'CRITICAL': return 'bg-red-600 text-white';
      case 'HIGH': return 'bg-red-500/20 text-red-500 border border-red-500/30';
      case 'MEDIUM': return 'bg-yellow-500/20 text-yellow-500 border border-yellow-500/30';
      case 'LOW': return 'bg-emerald-500/20 text-emerald-500 border border-emerald-500/30';
      default: return 'bg-slate-500/20 text-slate-400';
    }
  };

  const getStatusColor = (status) => {
    switch(status) {
      case 'OPEN': return 'bg-red-500 animate-pulse';
      case 'IN_PROGRESS': return 'bg-cyan-500';
      case 'CLOSED': return 'bg-emerald-500';
      default: return 'bg-slate-500';
    }
  };

  const filteredAlerts = alerts.filter(alert => 
    alert.desc?.toLowerCase().includes(searchQuery.toLowerCase()) || 
    alert.id?.toLowerCase().includes(searchQuery.toLowerCase()) ||
    alert.source?.toLowerCase().includes(searchQuery.toLowerCase())
  );

  const stats = {
    critical: alerts.filter(a => a.severity === 'CRITICAL').length,
    high: alerts.filter(a => a.severity === 'HIGH').length,
    medium: alerts.filter(a => a.severity === 'MEDIUM').length,
    low: alerts.filter(a => a.severity === 'LOW').length,
    open: alerts.filter(a => a.status === 'OPEN').length,
    inProgress: alerts.filter(a => a.status === 'IN_PROGRESS').length,
    closed: alerts.filter(a => a.status === 'CLOSED').length
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-950 via-black to-slate-950 text-slate-100 p-6 font-mono selection:bg-cyan-500/30">
      {/* HEADER */}
      <header className="flex justify-between items-center mb-8 border-b border-slate-800 pb-6">
        <div>
          <h1 className="text-3xl font-black text-white flex items-center gap-3 tracking-tighter">
            <ShieldAlert className="text-red-600 animate-pulse" size={32} /> 
            CYBER-SOC <span className="text-red-600">v2.0</span>
            <span className="text-[8px] bg-cyan-500/20 text-cyan-400 px-2 py-1 rounded-full">REAL-TIME</span>
          </h1>
          <div className="flex gap-4 mt-2">
            <p className="text-[10px] text-slate-500 uppercase tracking-widest flex items-center gap-1">
              <Activity size={12} className="text-green-500"/> System: {health.os || 'Kali Linux'}
            </p>
            <p className="text-[10px] text-slate-500 uppercase tracking-widest flex items-center gap-1">
              <Clock size={12} className="text-cyan-500"/> Uptime: {health.uptime_hours || 24}h
            </p>
            <p className="text-[10px] text-slate-500 uppercase tracking-widest flex items-center gap-1">
              <Server size={12} className="text-purple-500"/> Status: {health.status || 'Healthy'}
            </p>
          </div>
        </div>
        
        <div className="flex gap-4">
          <button 
            onClick={() => setShowAttackChains(!showAttackChains)}
            className="bg-slate-900 border border-cyan-500/30 px-4 py-2 rounded-lg text-xs font-bold text-cyan-400 hover:bg-cyan-500/10 transition-all"
          >
            🔗 Attack Chains ({attackChains.length})
          </button>
          <StatusPill title="Total Incidents" value={metrics.total_alerts} color="text-cyan-400" />
          <StatusPill title="SLA Breach" value={`${metrics.sla_breach_rate_percent || 0}%`} color="text-red-500" />
          <div className="bg-slate-900 border border-slate-700 px-4 py-2 rounded-lg flex items-center gap-3">
            <div className="w-8 h-8 rounded-full bg-cyan-950 flex items-center justify-center border border-cyan-500/50">
              <User size={16} className="text-cyan-400" />
            </div>
            <div>
              <span className="text-xs font-bold text-slate-300">ANALYST_01</span>
              <p className="text-[8px] text-slate-500">SOC Lead</p>
            </div>
          </div>
        </div>
      </header>

      {/* STATS DASHBOARD */}
      <div className="grid grid-cols-7 gap-3 mb-6">
        <StatCard label="CRITICAL" value={stats.critical} color="red" />
        <StatCard label="HIGH" value={stats.high} color="orange" />
        <StatCard label="MEDIUM" value={stats.medium} color="yellow" />
        <StatCard label="LOW" value={stats.low} color="green" />
        <StatCard label="OPEN" value={stats.open} color="red" />
        <StatCard label="IN PROG" value={stats.inProgress} color="cyan" />
        <StatCard label="CLOSED" value={stats.closed} color="emerald" />
      </div>

      {/* THREAT SEVERITY BAR */}
      <div className="mb-6">
        <div className="flex justify-between text-[8px] text-slate-500 mb-1">
          <span>Critical</span>
          <span>High</span>
          <span>Medium</span>
          <span>Low</span>
        </div>
        <div className="grid grid-cols-4 gap-1 h-1.5 rounded-full overflow-hidden bg-slate-800">
          <div style={{width: `${(stats.critical / Math.max(1, alerts.length)) * 100}%`}} className="bg-red-600"></div>
          <div style={{width: `${(stats.high / Math.max(1, alerts.length)) * 100}%`}} className="bg-orange-500"></div>
          <div style={{width: `${(stats.medium / Math.max(1, alerts.length)) * 100}%`}} className="bg-yellow-500"></div>
          <div style={{width: `${(stats.low / Math.max(1, alerts.length)) * 100}%`}} className="bg-emerald-500"></div>
        </div>
      </div>

      {/* ATTACK CHAINS PANEL */}
      {showAttackChains && attackChains.length > 0 && (
        <div className="mb-6 bg-slate-900/80 border border-red-500/30 rounded-xl p-4">
          <div className="flex justify-between items-center mb-3">
            <h3 className="text-xs font-bold text-red-400 flex items-center gap-2">
              <AlertTriangle size={14} /> DETECTED ATTACK CHAINS
            </h3>
            <button onClick={() => setShowAttackChains(false)} className="text-slate-500 hover:text-white">
              <X size={14} />
            </button>
          </div>
          <div className="space-y-2">
            {attackChains.slice(0, 3).map((chain, idx) => (
              <div key={idx} className="bg-black/40 p-3 rounded-lg border border-red-500/20">
                <div className="flex justify-between items-start">
                  <div>
                    <p className="text-xs font-bold text-red-400">{chain.attack_chain || 'Attack Chain'}</p>
                    <p className="text-[10px] text-slate-400 mt-1">{chain.description}</p>
                  </div>
                  <span className={`text-[8px] px-2 py-1 rounded-full ${chain.severity === 'CRITICAL' ? 'bg-red-600' : 'bg-orange-600'}`}>
                    {chain.severity}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* LIVE INTRUSION FEED TABLE */}
      <div className="bg-slate-900/50 border border-slate-800 rounded-xl overflow-hidden backdrop-blur-md shadow-2xl">
        <div className="bg-slate-800/40 p-4 border-b border-slate-800 flex justify-between items-center">
          <h2 className="text-xs font-bold uppercase tracking-widest text-slate-400 flex items-center gap-2">
            <Terminal size={16} className="text-red-600"/> Live Intrusion Feed
            <span className="text-cyan-400 text-[10px]">({filteredAlerts.length} active)</span>
          </h2>
          <div className="flex items-center gap-2 bg-black/60 px-4 py-2 rounded-md border border-slate-700">
            <Search size={14} className="text-slate-500" />
            <input 
              className="bg-transparent border-none text-xs focus:outline-none text-white w-64" 
              placeholder="Search by ID, source, or description..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            {searchQuery && (
              <button onClick={() => setSearchQuery("")} className="text-slate-500 hover:text-white">
                <X size={12} />
              </button>
            )}
          </div>
        </div>
        
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-500 border-b border-slate-800 bg-black/40 uppercase font-bold">
              <tr>
                <th className="p-5">Incident ID</th>
                <th className="p-5">Source</th>
                <th className="p-5">Severity</th>
                <th className="p-5">SLA Remaining</th>
                <th className="p-5">Status</th>
                <th className="p-5">Description</th>
                <th className="p-5 text-center">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {filteredAlerts.length === 0 ? (
                <tr>
                  <td colSpan="7" className="p-10 text-center text-slate-500">
                    <Loader2 size={24} className="animate-spin mx-auto mb-2" />
                    No alerts found. Run correlate.py to generate alerts.
                  </td>
                </tr>
              ) : (
                filteredAlerts.map(alert => (
                  <tr key={alert.id} className="hover:bg-cyan-500/5 transition-all group">
                    <td className="p-5 font-bold text-cyan-400 group-hover:text-cyan-300">{alert.id}</td>
                    <td className="p-5 text-slate-400">{alert.source || 'LOG'}</td>
                    <td className="p-5">
                      <span className={`px-3 py-1 rounded text-[10px] font-black ${getSeverityColor(alert.severity)}`}>
                        {alert.severity}
                      </span>
                    </td>
                    <td className={`p-5 font-mono font-bold ${alert.sla_color === 'red' ? 'text-red-500 animate-pulse' : 'text-emerald-400'}`}>
                      {alert.sla_remaining || 'N/A'}
                    </td>
                    <td className="p-5">
                      <div className="flex items-center gap-2">
                        <div className={`w-1.5 h-1.5 rounded-full ${getStatusColor(alert.status)}`}></div>
                        <span className="text-slate-400 font-medium uppercase text-[10px]">{alert.status}</span>
                      </div>
                    </td>
                    <td className="p-5 text-slate-300 max-w-md truncate">{alert.desc}</td>
                    <td className="p-5 text-center">
                      <div className="flex gap-2 justify-center">
                        <button 
                          onClick={() => openForensics(alert)} 
                          className="bg-slate-800 hover:bg-slate-700 text-cyan-400 p-2 rounded-md transition-all border border-slate-700"
                          title="Investigate"
                        >
                          <Eye size={14} />
                        </button>
                        <button 
                          onClick={() => downloadReport(alert.id)} 
                          className="bg-slate-800 hover:bg-slate-700 text-emerald-400 p-2 rounded-md transition-all border border-slate-700"
                          title="Download Report"
                        >
                          <Download size={14} />
                        </button>
                        {alert.status === 'OPEN' && (
                          <button 
                            onClick={() => handleStateChange(alert.id, 'IN_PROGRESS')} 
                            className="bg-cyan-600 hover:bg-cyan-500 text-white px-4 py-1.5 rounded-md font-bold transition text-[10px]"
                            disabled={loading}
                          >
                            START
                          </button>
                        )}
                        {alert.status === 'IN_PROGRESS' && (
                          <button 
                            onClick={() => handleStateChange(alert.id, 'CLOSED')} 
                            className="bg-emerald-600 hover:bg-emerald-500 text-white px-4 py-1.5 rounded-md font-bold transition text-[10px]"
                            disabled={loading}
                          >
                            CLOSE
                          </button>
                        )}
                        {alert.status === 'CLOSED' && (
                          <div className="text-emerald-500/50 flex items-center gap-1 text-[9px]">
                            <CheckCircle size={12} /> RESOLVED
                          </div>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* FORENSIC PANEL */}
      {selectedIncident && (
        <div className="fixed inset-y-0 right-0 w-[500px] bg-slate-900 border-l border-slate-700 shadow-[-20px_0_50px_rgba(0,0,0,0.8)] p-6 z-50 animate-in slide-in-from-right overflow-y-auto">
          <div className="flex justify-between items-center mb-6 border-b border-slate-800 pb-4">
            <div>
              <h2 className="text-lg font-black text-white uppercase tracking-tighter flex items-center gap-2">
                <FileText className="text-cyan-400" size={20} /> Forensic Investigation
              </h2>
              <p className="text-[10px] text-cyan-500 font-bold tracking-widest">{selectedIncident.id}</p>
            </div>
            <button 
              onClick={() => setSelectedIncident(null)} 
              className="text-slate-500 hover:text-white transition-colors p-2 hover:bg-slate-800 rounded-full"
            >
              <X size={20}/>
            </button>
          </div>

          {/* Alert Details */}
          <div className="mb-6 bg-black/40 p-4 rounded-lg border border-slate-800">
            <div className="flex justify-between items-start mb-2">
              <span className={`px-2 py-0.5 rounded text-[9px] font-bold ${getSeverityColor(selectedIncident.severity)}`}>
                {selectedIncident.severity}
              </span>
              <span className="text-[9px] text-slate-500">{selectedIncident.time}</span>
            </div>
            <p className="text-xs text-slate-200 leading-relaxed">{selectedIncident.desc}</p>
            <div className="mt-3 pt-3 border-t border-slate-800 flex justify-between text-[9px]">
              <span className="text-slate-500">Source: <span className="text-cyan-400">{selectedIncident.source || 'LOG'}</span></span>
              <span className="text-slate-500">SLA: <span className={`${selectedIncident.sla_color === 'red' ? 'text-red-400' : 'text-emerald-400'}`}>{selectedIncident.sla_remaining}</span></span>
            </div>
          </div>

          {/* Investigation Notes */}
          <div className="mb-6">
            <h3 className="text-[10px] font-black text-slate-500 uppercase mb-3 flex items-center gap-2 tracking-[0.2em]">
              <Terminal size={14} className="text-cyan-500"/> Investigation Notes
            </h3>
            <div className="relative">
              <textarea 
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                placeholder="Add investigation findings, evidence, or remediation steps..."
                className="w-full bg-black/40 border border-slate-700 rounded-lg p-3 text-xs text-slate-200 focus:outline-none focus:border-cyan-500/50 transition-all min-h-[100px] resize-none"
              />
              <button 
                onClick={submitNote}
                className="absolute bottom-3 right-3 p-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-md transition-all disabled:opacity-50"
                disabled={!noteInput.trim() || loading}
              >
                <Send size={14} />
              </button>
            </div>
          </div>

          {/* Download Report */}
          <div className="mb-6">
            <button 
              onClick={() => downloadReport(selectedIncident.id)}
              className="w-full group flex items-center justify-between bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 p-4 rounded-xl transition-all duration-300"
            >
              <div className="flex items-center gap-3">
                <div className="p-2 bg-slate-950 rounded-lg border border-cyan-500/30 group-hover:bg-cyan-500 group-hover:text-black transition-all">
                  <FileText size={18} className="text-cyan-400 group-hover:text-black" />
                </div>
                <div className="text-left">
                  <div className="text-[10px] font-black text-cyan-400 uppercase tracking-widest">Generate Report</div>
                  <div className="text-[9px] text-slate-400">Download incident forensic report</div>
                </div>
              </div>
              <ExternalLink size={16} className="text-cyan-500 group-hover:translate-x-1 transition-transform" />
            </button>
          </div>

          {/* Timeline */}
          <h3 className="text-[10px] font-black text-slate-500 uppercase mb-4 flex items-center gap-2 tracking-[0.2em]">
            <History size={14} className="text-cyan-500"/> Forensic Timeline
          </h3>
          
          <div className="space-y-4 relative before:absolute before:left-[7px] before:top-0 before:bottom-0 before:w-0.5 before:bg-gradient-to-b before:from-cyan-500 before:to-slate-800">
            {timeline.length > 0 ? (
              timeline.map((event, i) => (
                <div key={i} className="relative pl-8 group">
                  <div className="absolute left-0 top-1 w-3.5 h-3.5 rounded-full bg-slate-900 border-2 border-cyan-500 group-hover:scale-125 transition-transform z-10 shadow-[0_0_10px_rgba(6,182,212,0.5)]"></div>
                  <div className="flex gap-2 items-baseline flex-wrap">
                    <span className="text-[9px] text-cyan-500 font-black">{event.timestamp}</span>
                    {event.id && event.id !== selectedIncident.id && (
                      <span className="text-[8px] text-slate-600">{event.id}</span>
                    )}
                  </div>
                  <p className="text-xs text-slate-300 font-medium leading-snug mt-1">{event.description}</p>
                </div>
              ))
            ) : (
              <div className="pl-8 text-[10px] text-slate-600 italic">No timeline events recorded yet. Investigation notes will appear here.</div>
            )}
          </div>

          {/* Status Update Buttons */}
          <div className="mt-8 pt-4 border-t border-slate-800 flex gap-3">
            {selectedIncident.status === 'OPEN' && (
              <button 
                onClick={() => handleStateChange(selectedIncident.id, 'IN_PROGRESS')}
                className="flex-1 bg-cyan-600 hover:bg-cyan-500 text-white py-2 rounded-lg font-bold text-xs"
                disabled={loading}
              >
                <Zap size={12} className="inline mr-1" /> START INVESTIGATION
              </button>
            )}
            {selectedIncident.status === 'IN_PROGRESS' && (
              <button 
                onClick={() => handleStateChange(selectedIncident.id, 'CLOSED')}
                className="flex-1 bg-emerald-600 hover:bg-emerald-500 text-white py-2 rounded-lg font-bold text-xs"
                disabled={loading}
              >
                <CheckCircle size={12} className="inline mr-1" /> RESOLVE INCIDENT
              </button>
            )}
            <button 
              onClick={() => downloadReport(selectedIncident.id)}
              className="flex-1 bg-slate-800 hover:bg-slate-700 text-slate-300 py-2 rounded-lg font-bold text-xs border border-slate-700"
            >
              <Download size={12} className="inline mr-1" /> EXPORT REPORT
            </button>
          </div>
        </div>
      )}
    </div>
  );
};

const StatusPill = ({ title, value, color }) => (
  <div className="bg-slate-900/50 border border-slate-800 px-5 py-2 rounded-xl shadow-lg flex flex-col items-center min-w-[100px]">
    <span className="text-[8px] text-slate-500 uppercase font-black tracking-widest mb-1">{title}</span>
    <span className={`text-xl font-black ${color}`}>{value}</span>
  </div>
);

const StatCard = ({ label, value, color }) => {
  const colors = {
    red: 'bg-red-500/10 border-red-500/30 text-red-400',
    orange: 'bg-orange-500/10 border-orange-500/30 text-orange-400',
    yellow: 'bg-yellow-500/10 border-yellow-500/30 text-yellow-400',
    green: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400',
    cyan: 'bg-cyan-500/10 border-cyan-500/30 text-cyan-400',
    emerald: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
  };
  return (
    <div className={`${colors[color]} border rounded-lg p-2 text-center transition-all hover:scale-105`}>
      <p className="text-[18px] font-black">{value}</p>
      <p className="text-[7px] uppercase tracking-wider font-bold">{label}</p>
    </div>
  );
};

export default App;
