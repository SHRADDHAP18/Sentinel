import React, { useState, useEffect, useRef, useMemo } from 'react';
import { createRoot } from 'react-dom/client';
import { 
  Shield, 
  Activity, 
  AlertTriangle, 
  Lock, 
  Search, 
  Server, 
  Settings, 
  Play, 
  Pause, 
  XCircle, 
  CheckCircle, 
  Terminal,
  Cpu,
  Database,
  Eye,
  Clock
} from 'lucide-react';

// --- Configuration & Types ---

const MOCK_API_KEY = process.env.API_KEY;
const BACKEND_URL = (import.meta as any)?.env?.VITE_BACKEND_URL || 'http://localhost:4000';

interface RequestLog {
  id: string;
  timestamp: number;
  method: string;
  path: string;
  ip: string;
  status: number;
  latency: number;
  action: 'ALLOW' | 'BLOCK' | 'CHALLENGE';
  riskScore: number; // 0-100
  threatType?: string; // 'SQLi' | 'XSS' | 'RateLimit' | 'BruteForce' | 'Anomaly'
  payload?: string;
  userAgent?: string;
}

interface Rule {
  id: string;
  name: string;
  pattern: RegExp;
  type: 'REGEX' | 'RATE_LIMIT';
  action: 'BLOCK' | 'CHALLENGE';
  active: boolean;
  limit?: number; // Max requests
  window?: number; // Time window in seconds
}

interface ApiEvent {
  id: string;
  timestamp: number;
  url: string;
  status: number;
  ok: boolean;
  mode: 'NORMAL' | 'SQLI' | 'XSS';
  note: string;
}

type Page = 'overview' | 'firewall' | 'threats' | 'analytics' | 'api' | 'login' | 'signup';

// --- Simulated Backend Logic (Proxy + ML) ---

const generateId = () => Math.random().toString(36).substring(2, 9);

const INITIAL_RULES: Rule[] = [
  { id: '1', name: 'Block SQL Injection', pattern: /(\b(SELECT|UNION|INSERT|UPDATE|DELETE|DROP)\b|'|--)/i, type: 'REGEX', action: 'BLOCK', active: true },
  { id: '2', name: 'Block Script Injection (XSS)', pattern: /(<script|javascript:|onload=|onerror=)/i, type: 'REGEX', action: 'BLOCK', active: true },
  { id: '3', name: 'Block Path Traversal', pattern: /(\.\.\/|\.\.\\)/, type: 'REGEX', action: 'BLOCK', active: true },
  { id: '4', name: 'High Velocity (DoS)', pattern: /.*/, type: 'RATE_LIMIT', action: 'CHALLENGE', active: true, limit: 20, window: 10 },
  { id: '5', name: 'Login Rate Limit', pattern: /\/login/, type: 'RATE_LIMIT', action: 'BLOCK', active: true, limit: 5, window: 30 },
];

const MOCK_IPS = ['192.168.1.5', '10.0.0.2', '172.16.0.50', '203.0.113.42', '198.51.100.12'];
const MOCK_PATHS = ['/api/v1/users', '/api/v1/login', '/api/v1/products', '/api/admin/config', '/graphql'];
const MOCK_UAS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)',
  'Python-requests/2.25.1', // Suspicious
  'curl/7.64.1', // Suspicious
  'Mozilla/5.0 (iPhone; CPU iPhone OS 14_0)'
];

// --- Components ---

const StatusBadge = ({ action }: { action: string }) => {
  const colors = {
    ALLOW: 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30',
    BLOCK: 'bg-red-500/20 text-red-400 border-red-500/30',
    CHALLENGE: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  };
  return (
    <span className={`px-2 py-0.5 rounded text-xs font-bold border ${colors[action as keyof typeof colors]}`}>
      {action}
    </span>
  );
};

const RiskMeter = ({ score }: { score: number }) => {
  let color = 'bg-emerald-500';
  if (score > 30) color = 'bg-yellow-500';
  if (score > 70) color = 'bg-red-500';
  
  return (
    <div className="flex items-center space-x-2">
      <div className="flex-1 h-1.5 bg-slate-700 rounded-full overflow-hidden w-16">
        <div className={`h-full ${color}`} style={{ width: `${score}%` }} />
      </div>
      <span className={`text-xs font-mono ${score > 70 ? 'text-red-400' : 'text-slate-400'}`}>
        {score}
      </span>
    </div>
  );
};

function App() {
  // State
  const [logs, setLogs] = useState<RequestLog[]>([]);
  const [isRunning, setIsRunning] = useState(true);
  const [rules, setRules] = useState<Rule[]>(INITIAL_RULES);
  const [selectedLog, setSelectedLog] = useState<RequestLog | null>(null);
  const [aiAnalysis, setAiAnalysis] = useState<string>('');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [simulationMode, setSimulationMode] = useState<'NORMAL' | 'ATTACK_SQLI' | 'ATTACK_BRUTE' | 'ATTACK_DOS'>('NORMAL');
  const [currentPage, setCurrentPage] = useState<Page>('overview');
  const [apiEvents, setApiEvents] = useState<ApiEvent[]>([]);
  const [isApiLoading, setIsApiLoading] = useState(false);
  const [authForm, setAuthForm] = useState({ email: '', password: '', name: '' });
  const [authMessage, setAuthMessage] = useState<string>('');
  const [authError, setAuthError] = useState<string>('');
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const persistLog = useRef<(log: RequestLog) => void>(() => {});
  const [ruleDraft, setRuleDraft] = useState({
    name: '',
    pattern: '',
    type: 'REGEX' as 'REGEX' | 'RATE_LIMIT',
    action: 'BLOCK' as 'BLOCK' | 'CHALLENGE',
    limit: '10',
    window: '30'
  });

  // Stats
  const stats = useMemo(() => {
    const total = logs.length;
    const blocked = logs.filter(l => l.action === 'BLOCK').length;
    const threats = logs.filter(l => l.riskScore > 50).length;
    const avgLatency = logs.length > 0 ? Math.round(logs.reduce((acc, cur) => acc + cur.latency, 0) / logs.length) : 0;
    return { total, blocked, threats, avgLatency };
  }, [logs]);

  const attackAgg = useMemo(() => {
    const counts: Record<string, number> = {};
    logs.forEach(l => {
      const key = l.threatType || 'Unknown';
      counts[key] = (counts[key] || 0) + 1;
    });
    const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    const maxEntry = entries[0] || null;
    const minEntry = entries.length ? entries[entries.length - 1] : null;
    const maxCount = maxEntry ? maxEntry[1] : 1;
    return { entries, maxEntry, minEntry, maxCount };
  }, [logs]);

  const navItems: { key: Page; label: string; icon: React.ReactNode }[] = [
    { key: 'overview', label: 'Overview', icon: <Activity className="w-4 h-4" /> },
    { key: 'firewall', label: 'Firewall', icon: <Lock className="w-4 h-4" /> },
    { key: 'threats', label: 'Threats', icon: <AlertTriangle className="w-4 h-4" /> },
    { key: 'analytics', label: 'Analytics', icon: <Cpu className="w-4 h-4" /> },
    { key: 'api', label: 'API Probe', icon: <Server className="w-4 h-4" /> },
    { key: 'login', label: 'Login', icon: <Shield className="w-4 h-4" /> },
    { key: 'signup', label: 'Sign Up', icon: <Shield className="w-4 h-4" /> },
  ];

  // Refs
  const logsRef = useRef(logs);
  logsRef.current = logs;
  
  const requestHistory = useRef<Record<string, number[]>>({});
  const persistLogRef = useRef(persistLog);
  persistLogRef.current = persistLog.current;

  // Push logs to backend (best effort)
  persistLog.current = async (log: RequestLog) => {
    try {
      await fetch(`${BACKEND_URL}/api/logs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: log.id,
          timestamp: log.timestamp,
          method: log.method,
          path: log.path,
          ip: log.ip,
          attackType: log.threatType || 'Unknown',
          riskScore: log.riskScore,
          action: log.action
        })
      });
    } catch (err) {
      console.warn('Persist log failed (non-blocking)', err);
    }
  };

  const addCustomRule = () => {
    if (!ruleDraft.name || !ruleDraft.pattern) return;
    try {
      const regex = new RegExp(ruleDraft.pattern, 'i');
      const newRule: Rule = {
        id: generateId(),
        name: ruleDraft.name,
        pattern: regex,
        type: ruleDraft.type,
        action: ruleDraft.action,
        active: true,
        limit: ruleDraft.type === 'RATE_LIMIT' ? Number(ruleDraft.limit || 0) : undefined,
        window: ruleDraft.type === 'RATE_LIMIT' ? Number(ruleDraft.window || 0) : undefined,
      };
      setRules(prev => [...prev, newRule]);
      setRuleDraft({
        name: '',
        pattern: '',
        type: 'REGEX',
        action: 'BLOCK',
        limit: '10',
        window: '30'
      });
    } catch (err) {
      console.error('Invalid regex', err);
    }
  };

  const hitPublicApi = async (mode: 'NORMAL' | 'SQLI' | 'XSS') => {
    setIsApiLoading(true);
    setAuthMessage('');
    let url = 'https://jsonplaceholder.typicode.com/comments?postId=1';
    if (mode === 'SQLI') {
      url = `https://jsonplaceholder.typicode.com/comments?q=${encodeURIComponent("1' OR '1'='1")}`;
    } else if (mode === 'XSS') {
      url = `https://jsonplaceholder.typicode.com/comments?q=${encodeURIComponent('<script>alert(1)</script>')}`;
    }

    try {
      const res = await fetch(url);
      const ok = res.ok;
      const status = res.status;
      const note = ok ? 'Response received' : 'Non-200 response';

      const event: ApiEvent = {
        id: generateId(),
        timestamp: Date.now(),
        url,
        status,
        ok,
        mode,
        note,
      };
      setApiEvents(prev => [event, ...prev].slice(0, 20));

      // Also log into the threat table for analytics
      const threatType = mode === 'NORMAL' ? 'External API (normal)' : `External API (${mode})`;
      const newLog: RequestLog = {
        id: generateId(),
        timestamp: Date.now(),
        method: 'GET',
        path: '/external/api',
        ip: '203.0.113.200',
        status,
        latency: Math.floor(Math.random() * 80) + 40,
        action: ok ? (mode === 'NORMAL' ? 'ALLOW' : 'CHALLENGE') : 'BLOCK',
        riskScore: mode === 'NORMAL' ? 15 : 75,
        threatType,
        payload: mode === 'NORMAL' ? undefined : `Probe payload (${mode})`,
        userAgent: 'SentinelGuard-Client/1.0'
      };
      setLogs(prev => [newLog, ...prev].slice(0, 50));
      persistLog.current(newLog);
    } catch (error) {
      console.error(error);
      const event: ApiEvent = {
        id: generateId(),
        timestamp: Date.now(),
        url,
        status: 0,
        ok: false,
        mode,
        note: 'Network error',
      };
      setApiEvents(prev => [event, ...prev].slice(0, 20));
      const newLog: RequestLog = {
        id: generateId(),
        timestamp: Date.now(),
        method: 'GET',
        path: '/external/api',
        ip: '203.0.113.200',
        status: 0,
        latency: Math.floor(Math.random() * 80) + 40,
        action: 'BLOCK',
        riskScore: 80,
        threatType: 'External API (error)',
        payload: undefined,
        userAgent: 'SentinelGuard-Client/1.0'
      };
      setLogs(prev => [newLog, ...prev].slice(0, 50));
      persistLog.current(newLog);
    } finally {
      setIsApiLoading(false);
    }
  };

  // --- AI Analysis ---
  const analyzeThreat = async (log: RequestLog) => {
    if (!MOCK_API_KEY) return;
    
    setIsAnalyzing(true);
    setAiAnalysis('');
    
    try {
      const ai = new GoogleGenAI({ apiKey: MOCK_API_KEY });

      const prompt = `
        Analyze this suspicious request:
        Method: ${log.method}
        Path: ${log.path}
        Payload: ${log.payload || 'None'}
        User-Agent: ${log.userAgent}
        Detected Risk Score: ${log.riskScore}
        Action Taken: ${log.action}
        Threat Type: ${log.threatType || 'Unknown'}
      `;

      const response = await ai.models.generateContent({
        model: 'gemini-2.5-flash',
        contents: prompt,
        config: {
          systemInstruction: "You are a Senior Security Analyst. Analyze the provided API request log. Identify the attack vector, explain the potential impact on the backend, and suggest a specific WAF rule (regex or logic) to mitigate it. Be concise and technical."
        }
      });

      setAiAnalysis(response.text || 'No analysis available.');
    } catch (error) {
      setAiAnalysis("Error generating analysis. Please check API Key.");
      console.error(error);
    } finally {
      setIsAnalyzing(false);
    }
  };

  // --- Traffic Simulation Engine ---
  useEffect(() => {
    if (!isRunning) return;

    const interval = setInterval(() => {
      // 1. Generate Random Request Data based on Simulation Mode
      let method = 'GET';
      let path = MOCK_PATHS[Math.floor(Math.random() * MOCK_PATHS.length)];
      let ip = MOCK_IPS[Math.floor(Math.random() * MOCK_IPS.length)];
      let payload = '';
      let userAgent = MOCK_UAS[Math.floor(Math.random() * MOCK_UAS.length)];
      let latency = Math.floor(Math.random() * 200) + 20;

      // Inject Attack Patterns
      if (simulationMode === 'ATTACK_SQLI' && Math.random() > 0.3) {
        method = 'POST';
        payload = JSON.stringify({ username: "admin' --", password: "123" });
        path = '/api/v1/login';
      } else if (simulationMode === 'ATTACK_BRUTE' && Math.random() > 0.2) {
        method = 'POST';
        path = '/api/v1/login';
        ip = '198.51.100.66'; // Attacker IP
        latency = 15; // Fast requests
      } else if (simulationMode === 'ATTACK_DOS') {
        latency = 500 + Math.random() * 1000; // Server struggling
      }

      // 2. Firewall Logic (The "Proxy")
      let action: 'ALLOW' | 'BLOCK' | 'CHALLENGE' = 'ALLOW';
      let riskScore = Math.floor(Math.random() * 10); // Baseline noise
      let threatType = undefined;

      const now = Date.now();

      // Update Request History for Rate Limiting
      const ipHistory = requestHistory.current[ip] || [];
      const validHistory = ipHistory.filter(t => t > now - 60000); // Keep last 60s
      validHistory.push(now);
      requestHistory.current[ip] = validHistory;

      // Check Rules
      for (const rule of rules) {
        if (!rule.active) continue;

        if (rule.type === 'REGEX' && rule.pattern.test(payload || path)) {
          action = rule.action;
          riskScore = 90 + Math.floor(Math.random() * 10);
          threatType = rule.name;
          break;
        } else if (rule.type === 'RATE_LIMIT' && rule.limit && rule.window) {
           // Check match (global or path specific)
           if (rule.pattern.test(path)) {
             const windowStart = now - (rule.window * 1000);
             const countInWindow = validHistory.filter(t => t > windowStart).length;
             
             if (countInWindow > rule.limit) {
               action = rule.action;
               riskScore = Math.max(riskScore, 75);
               threatType = rule.name; // e.g., "High Velocity"
               // We don't break immediately here usually, but for simplicity let's say RL is high prio
               break;
             }
           }
        }
      }

      // Heuristic / "ML" Checks (Secondary to Rules)
      if (action === 'ALLOW') {
        if (simulationMode === 'ATTACK_BRUTE' && ip === '198.51.100.66' && riskScore < 50) {
           // If rules didn't catch it (e.g. rate limit off), ML might
          riskScore += 40;
        }
        if (userAgent.includes('Python') || userAgent.includes('curl')) {
          riskScore += 30;
        }
        
        // Final ML Threshold
        if (riskScore > 80) action = 'BLOCK';
      }
      
      const status = action === 'BLOCK' ? 403 : (action === 'CHALLENGE' ? 429 : 200);

      // 3. Add Log
      const newLog: RequestLog = {
        id: generateId(),
        timestamp: Date.now(),
        method,
        path,
        ip,
        status,
        latency,
        action,
        riskScore,
        threatType,
        payload: payload || undefined,
        userAgent
      };

      setLogs(prev => [newLog, ...prev].slice(0, 50)); // Keep last 50
      persistLog.current(newLog);

    }, simulationMode === 'ATTACK_DOS' ? 100 : 1500); // Faster for DOS

    return () => clearInterval(interval);
  }, [isRunning, simulationMode, rules]);

  // --- Page Renderers ---

  const renderOverview = () => (
      <main className="container mx-auto px-4 py-8 grid grid-cols-1 lg:grid-cols-12 gap-6">
        
        {/* Left Column: Stats & Rules (4 cols) */}
        <div className="lg:col-span-4 space-y-6">
          
          {/* Stats Grid */}
          <div className="grid grid-cols-2 gap-4">
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl shadow-sm">
              <div className="flex items-center justify-between mb-2">
                <span className="text-slate-400 text-xs font-medium uppercase">Requests</span>
                <Activity className="w-4 h-4 text-blue-500" />
              </div>
              <div className="text-2xl font-bold text-white">{stats.total}</div>
              <div className="text-xs text-slate-500 mt-1">Last 50 events</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl shadow-sm">
              <div className="flex items-center justify-between mb-2">
                <span className="text-slate-400 text-xs font-medium uppercase">Blocked</span>
                <XCircle className="w-4 h-4 text-red-500" />
              </div>
              <div className="text-2xl font-bold text-white">{stats.blocked}</div>
              <div className="text-xs text-red-500/80 mt-1">{(stats.blocked / (stats.total || 1) * 100).toFixed(1)}% Rate</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl shadow-sm">
              <div className="flex items-center justify-between mb-2">
                <span className="text-slate-400 text-xs font-medium uppercase">Avg Latency</span>
                <Cpu className="w-4 h-4 text-emerald-500" />
              </div>
              <div className="text-2xl font-bold text-white">{stats.avgLatency}ms</div>
              <div className="text-xs text-slate-500 mt-1">Processing time</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl shadow-sm">
              <div className="flex items-center justify-between mb-2">
                <span className="text-slate-400 text-xs font-medium uppercase">Threats</span>
                <AlertTriangle className="w-4 h-4 text-yellow-500" />
              </div>
              <div className="text-2xl font-bold text-white">{stats.threats}</div>
              <div className="text-xs text-slate-500 mt-1">High risk events</div>
            </div>
          </div>

          {/* Simulation Controls */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 bg-slate-800/50 flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
                <Terminal className="w-4 h-4 text-blue-400" /> Traffic Simulator
              </h3>
              <button onClick={() => setIsRunning(!isRunning)} className="hover:text-white transition-colors">
                {isRunning ? <Pause className="w-4 h-4" /> : <Play className="w-4 h-4" />}
              </button>
            </div>
            <div className="p-4 space-y-3">
              <div className="grid grid-cols-2 gap-2">
                <button 
                  onClick={() => setSimulationMode('NORMAL')}
                  className={`px-3 py-2 text-xs font-medium rounded-lg border transition-all ${simulationMode === 'NORMAL' ? 'bg-blue-500/20 border-blue-500/50 text-blue-400' : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'}`}
                >
                  Normal Traffic
                </button>
                <button 
                  onClick={() => setSimulationMode('ATTACK_SQLI')}
                  className={`px-3 py-2 text-xs font-medium rounded-lg border transition-all ${simulationMode === 'ATTACK_SQLI' ? 'bg-red-500/20 border-red-500/50 text-red-400' : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'}`}
                >
                  SQL Injection
                </button>
                <button 
                  onClick={() => setSimulationMode('ATTACK_BRUTE')}
                  className={`px-3 py-2 text-xs font-medium rounded-lg border transition-all ${simulationMode === 'ATTACK_BRUTE' ? 'bg-orange-500/20 border-orange-500/50 text-orange-400' : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'}`}
                >
                  Brute Force
                </button>
                <button 
                  onClick={() => setSimulationMode('ATTACK_DOS')}
                  className={`px-3 py-2 text-xs font-medium rounded-lg border transition-all ${simulationMode === 'ATTACK_DOS' ? 'bg-purple-500/20 border-purple-500/50 text-purple-400' : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'}`}
                >
                  DDoS Flood
                </button>
              </div>
              <p className="text-[10px] text-slate-500 leading-relaxed">
                Simulates inbound traffic patterns. "Normal" generates randomized safe requests. Attack modes inject specific payloads to test firewall rules.
              </p>
            </div>
          </div>

          {/* Active Rules */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
             <div className="px-4 py-3 border-b border-slate-800 bg-slate-800/50 flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
                <Lock className="w-4 h-4 text-emerald-400" /> Active Rules
              </h3>
              <Settings className="w-4 h-4 text-slate-500 cursor-pointer hover:text-white" />
            </div>
            <div className="divide-y divide-slate-800">
              {rules.map(rule => (
                <div key={rule.id} className="p-3 flex items-center justify-between hover:bg-slate-800/50 transition-colors">
                  <div className="flex items-center space-x-3">
                    <div className={`w-1.5 h-1.5 rounded-full ${rule.active ? 'bg-emerald-500' : 'bg-slate-600'}`} />
                    <div className="flex flex-col">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-medium text-slate-300">{rule.name}</span>
                        {rule.type === 'RATE_LIMIT' && (
                          <div className="flex items-center gap-1 bg-slate-800 px-1.5 py-0.5 rounded border border-slate-700/50">
                            <Clock className="w-3 h-3 text-blue-400" />
                            <span className="text-[10px] text-blue-200">{rule.limit}/{rule.window}s</span>
                          </div>
                        )}
                      </div>
                      <span className="text-[10px] font-mono text-slate-500 mt-0.5">{rule.pattern.source.substring(0, 25)}...</span>
                    </div>
                  </div>
                  <button 
                    onClick={() => setRules(rules.map(r => r.id === rule.id ? {...r, active: !r.active} : r))}
                    className={`text-[10px] px-2 py-1 rounded border ${rule.active ? 'border-emerald-500/30 text-emerald-400 bg-emerald-500/10' : 'border-slate-700 text-slate-500'}`}
                  >
                    {rule.active ? 'ON' : 'OFF'}
                  </button>
                </div>
              ))}
            </div>
          </div>

        </div>

        {/* Right Column: Traffic Monitor & Details (8 cols) */}
        <div className="lg:col-span-8 space-y-6">
          
          {/* Live Traffic Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col h-[500px]">
            <div className="px-4 py-3 border-b border-slate-800 bg-slate-800/50 flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
                <Server className="w-4 h-4 text-blue-400" /> Live Traffic Log
              </h3>
              <span className="text-xs font-mono text-slate-500">Polling: {simulationMode === 'ATTACK_DOS' ? '100ms' : '1.5s'}</span>
            </div>
            
            <div className="flex-1 overflow-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950 sticky top-0 z-10 text-slate-400 font-medium">
                  <tr>
                    <th className="px-4 py-3">Time</th>
                    <th className="px-4 py-3">Method</th>
                    <th className="px-4 py-3">Path</th>
                    <th className="px-4 py-3">IP Source</th>
                    <th className="px-4 py-3">Risk</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 font-mono">
                  {logs.map((log) => (
                    <tr 
                      key={log.id} 
                      onClick={() => {
                        setSelectedLog(log);
                        setAiAnalysis('');
                      }}
                      className={`cursor-pointer transition-colors ${selectedLog?.id === log.id ? 'bg-blue-900/20' : 'hover:bg-slate-800/50'}`}
                    >
                      <td className="px-4 py-3 text-slate-500 whitespace-nowrap">
                        {new Date(log.timestamp).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                      </td>
                      <td className="px-4 py-3">
                        <span className={`font-bold ${log.method === 'GET' ? 'text-blue-400' : log.method === 'POST' ? 'text-emerald-400' : 'text-orange-400'}`}>
                          {log.method}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-slate-300 truncate max-w-[150px]">{log.path}</td>
                      <td className="px-4 py-3 text-slate-400">{log.ip}</td>
                      <td className="px-4 py-3">
                        <RiskMeter score={log.riskScore} />
                      </td>
                      <td className="px-4 py-3 text-right">
                        <StatusBadge action={log.action} />
                      </td>
                    </tr>
                  ))}
                  {logs.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-4 py-12 text-center text-slate-500">Waiting for traffic...</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Log Detail View */}
          {selectedLog && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden animate-in fade-in slide-in-from-bottom-4 duration-300">
              <div className="px-4 py-3 border-b border-slate-800 bg-slate-800/50 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Search className="w-4 h-4 text-slate-400" />
                  <span className="font-semibold text-sm text-slate-200">Request Details: <span className="font-mono text-slate-400">{selectedLog.id}</span></span>
                </div>
                <button onClick={() => setSelectedLog(null)} className="text-slate-500 hover:text-white">
                  <XCircle className="w-4 h-4" />
                </button>
              </div>
              
              <div className="p-6 grid grid-cols-1 md:grid-cols-2 gap-6">
                <div className="space-y-4">
                  <div>
                    <h4 className="text-xs font-bold text-slate-500 uppercase mb-2">Metadata</h4>
                    <div className="space-y-2 text-sm">
                      <div className="flex justify-between border-b border-slate-800 pb-1">
                        <span className="text-slate-400">Timestamp</span>
                        <span className="text-slate-200">{new Date(selectedLog.timestamp).toISOString()}</span>
                      </div>
                      <div className="flex justify-between border-b border-slate-800 pb-1">
                        <span className="text-slate-400">IP Address</span>
                        <span className="text-slate-200 font-mono">{selectedLog.ip}</span>
                      </div>
                      <div className="flex justify-between border-b border-slate-800 pb-1">
                        <span className="text-slate-400">User Agent</span>
                        <span className="text-slate-200 truncate w-48 text-right" title={selectedLog.userAgent}>{selectedLog.userAgent}</span>
                      </div>
                      <div className="flex justify-between border-b border-slate-800 pb-1">
                        <span className="text-slate-400">Latency</span>
                        <span className="text-slate-200">{selectedLog.latency}ms</span>
                      </div>
                    </div>
                  </div>

                  <div>
                    <h4 className="text-xs font-bold text-slate-500 uppercase mb-2">Security Assessment</h4>
                    <div className="bg-slate-950 rounded-lg p-3 border border-slate-800 space-y-2">
                      <div className="flex justify-between items-center">
                        <span className="text-slate-400 text-sm">Threat Type</span>
                        <span className="text-red-400 text-sm font-medium">{selectedLog.threatType || 'None Detected'}</span>
                      </div>
                      <div className="flex justify-between items-center">
                        <span className="text-slate-400 text-sm">Risk Score</span>
                        <div className="flex items-center gap-2">
                          <span className={`text-sm font-bold ${selectedLog.riskScore > 50 ? 'text-red-500' : 'text-emerald-500'}`}>{selectedLog.riskScore}/100</span>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>

                <div className="space-y-4">
                </div>
              </div>

            </div>
          )}

        </div>
      </main>
  );

  const renderFirewall = () => (
    <main className="container mx-auto px-4 py-8 grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div className="lg:col-span-8 space-y-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 bg-slate-800/50 flex items-center justify-between">
            <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
              <Lock className="w-4 h-4 text-emerald-400" /> Rulebook
            </h3>
            <span className="text-[11px] text-slate-500">Click a rule to toggle</span>
          </div>
          <div className="divide-y divide-slate-800">
            {rules.map(rule => (
              <div key={rule.id} className="p-3 flex items-center justify-between hover:bg-slate-800/60 transition-colors">
                <div className="flex items-center gap-3">
                  <div className={`w-2 h-2 rounded-full ${rule.active ? 'bg-emerald-500' : 'bg-slate-600'}`} />
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-sm text-slate-100 font-medium">{rule.name}</span>
                      <span className="text-[10px] uppercase tracking-wide px-2 py-0.5 rounded-full border border-slate-700 text-slate-400">{rule.type}</span>
                    </div>
                    <p className="text-[11px] text-slate-500 font-mono mt-1 break-all">{rule.pattern.source}</p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {rule.type === 'RATE_LIMIT' && (
                    <span className="text-[10px] text-blue-300 bg-slate-800 border border-slate-700 px-2 py-0.5 rounded">{rule.limit}/{rule.window}s</span>
                  )}
                  <button 
                    onClick={() => setRules(rules.map(r => r.id === rule.id ? {...r, active: !r.active} : r))}
                    className={`text-[10px] px-3 py-1 rounded border ${rule.active ? 'border-emerald-500/30 text-emerald-400 bg-emerald-500/10' : 'border-slate-700 text-slate-500'}`}
                  >
                    {rule.active ? 'Disable' : 'Enable'}
                  </button>
                </div>
              </div>
            ))}
            {rules.length === 0 && (
              <div className="p-6 text-center text-slate-500 text-sm">No rules yet.</div>
            )}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
          <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
            <Settings className="w-4 h-4 text-blue-400" /> Add Custom Rule
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">Name</label>
              <input 
                className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-sm focus:border-blue-500 outline-none"
                value={ruleDraft.name}
                onChange={(e) => setRuleDraft(prev => ({ ...prev, name: e.target.value }))}
                placeholder="Block JWT leakage"
              />
            </div>
            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">Type</label>
              <select 
                className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-sm focus:border-blue-500 outline-none"
                value={ruleDraft.type}
                onChange={(e) => setRuleDraft(prev => ({ ...prev, type: e.target.value as 'REGEX' | 'RATE_LIMIT' }))}
              >
                <option value="REGEX">Regex Match</option>
                <option value="RATE_LIMIT">Rate Limit</option>
              </select>
            </div>
            <div className="space-y-1 md:col-span-2">
              <label className="text-[11px] text-slate-500">Pattern / Path Regex</label>
              <input 
                className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-sm focus:border-blue-500 outline-none"
                value={ruleDraft.pattern}
                onChange={(e) => setRuleDraft(prev => ({ ...prev, pattern: e.target.value }))}
                placeholder="(/admin|token=)"
              />
            </div>
            {ruleDraft.type === 'RATE_LIMIT' && (
              <>
                <div className="space-y-1">
                  <label className="text-[11px] text-slate-500">Limit</label>
                  <input 
                    type="number"
                    className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-sm focus:border-blue-500 outline-none"
                    value={ruleDraft.limit}
                    onChange={(e) => setRuleDraft(prev => ({ ...prev, limit: e.target.value }))}
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] text-slate-500">Window (s)</label>
                  <input 
                    type="number"
                    className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-sm focus:border-blue-500 outline-none"
                    value={ruleDraft.window}
                    onChange={(e) => setRuleDraft(prev => ({ ...prev, window: e.target.value }))}
                  />
                </div>
              </>
            )}
            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">Action</label>
              <select 
                className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-sm focus:border-blue-500 outline-none"
                value={ruleDraft.action}
                onChange={(e) => setRuleDraft(prev => ({ ...prev, action: e.target.value as 'BLOCK' | 'CHALLENGE' }))}
              >
                <option value="BLOCK">Block</option>
                <option value="CHALLENGE">Challenge</option>
              </select>
            </div>
          </div>
          <div className="flex justify-end">
            <button 
              onClick={addCustomRule}
              className="px-4 py-2 bg-blue-600 hover:bg-blue-500 rounded-lg text-sm font-medium shadow-lg shadow-blue-900/20"
            >
              Save Rule
            </button>
          </div>
          <p className="text-[11px] text-slate-500">Rules are evaluated top-down; rate limits watch per-IP over the defined window.</p>
        </div>
      </div>

      <div className="lg:col-span-4 space-y-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 bg-slate-800/50 flex items-center justify-between">
            <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
              <Terminal className="w-4 h-4 text-blue-400" /> Traffic Simulator
            </h3>
            <button onClick={() => setIsRunning(!isRunning)} className="hover:text-white transition-colors">
              {isRunning ? <Pause className="w-4 h-4" /> : <Play className="w-4 h-4" />}
            </button>
          </div>
          <div className="p-4 space-y-3">
            <div className="grid grid-cols-2 gap-2">
              <button 
                onClick={() => setSimulationMode('NORMAL')}
                className={`px-3 py-2 text-xs font-medium rounded-lg border transition-all ${simulationMode === 'NORMAL' ? 'bg-blue-500/20 border-blue-500/50 text-blue-400' : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'}`}
              >
                Normal Traffic
              </button>
              <button 
                onClick={() => setSimulationMode('ATTACK_SQLI')}
                className={`px-3 py-2 text-xs font-medium rounded-lg border transition-all ${simulationMode === 'ATTACK_SQLI' ? 'bg-red-500/20 border-red-500/50 text-red-400' : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'}`}
              >
                SQL Injection
              </button>
              <button 
                onClick={() => setSimulationMode('ATTACK_BRUTE')}
                className={`px-3 py-2 text-xs font-medium rounded-lg border transition-all ${simulationMode === 'ATTACK_BRUTE' ? 'bg-orange-500/20 border-orange-500/50 text-orange-400' : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'}`}
              >
                Brute Force
              </button>
              <button 
                onClick={() => setSimulationMode('ATTACK_DOS')}
                className={`px-3 py-2 text-xs font-medium rounded-lg border transition-all ${simulationMode === 'ATTACK_DOS' ? 'bg-purple-500/20 border-purple-500/50 text-purple-400' : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'}`}
              >
                DDoS Flood
              </button>
            </div>
            <p className="text-[10px] text-slate-500 leading-relaxed">
              Pick a mode to stress test rules. Use "Brute Force" to validate login throttling.
            </p>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2 mb-3">
            <Shield className="w-4 h-4 text-emerald-400" /> Rule Coverage Snapshot
          </h3>
          <div className="space-y-2 text-[12px] text-slate-400">
            <div className="flex justify-between">
              <span>Regex rules</span>
              <span className="font-semibold text-slate-200">{rules.filter(r => r.type === 'REGEX').length}</span>
            </div>
            <div className="flex justify-between">
              <span>Rate limits</span>
              <span className="font-semibold text-slate-200">{rules.filter(r => r.type === 'RATE_LIMIT').length}</span>
            </div>
            <div className="flex justify-between">
              <span>Active</span>
              <span className="font-semibold text-emerald-400">{rules.filter(r => r.active).length}</span>
            </div>
            <div className="flex justify-between">
              <span>Disabled</span>
              <span className="font-semibold text-slate-500">{rules.filter(r => !r.active).length}</span>
            </div>
          </div>
        </div>
      </div>
    </main>
  );

  const renderThreats = () => {
    const critical = logs.filter(l => l.riskScore > 70 || l.action !== 'ALLOW');
    const recent = logs.slice(0, 15);
    return (
      <main className="container mx-auto px-4 py-8 space-y-6">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
            <div className="flex items-center justify-between">
              <span className="text-xs uppercase text-slate-400">Critical Hits</span>
              <AlertTriangle className="w-4 h-4 text-red-400" />
            </div>
            <div className="text-3xl font-bold text-white mt-2">{critical.length}</div>
            <p className="text-[11px] text-slate-500 mt-1">risk &gt; 70 or blocked/challenged</p>
          </div>
          <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
            <div className="flex items-center justify-between">
              <span className="text-xs uppercase text-slate-400">Blocked</span>
              <XCircle className="w-4 h-4 text-red-400" />
            </div>
            <div className="text-3xl font-bold text-white mt-2">{logs.filter(l => l.action === 'BLOCK').length}</div>
            <p className="text-[11px] text-slate-500 mt-1">lifetime in memory</p>
          </div>
          <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
            <div className="flex items-center justify-between">
              <span className="text-xs uppercase text-slate-400">Average risk</span>
              <Activity className="w-4 h-4 text-blue-400" />
            </div>
            <div className="text-3xl font-bold text-white mt-2">
              {logs.length ? Math.round(logs.reduce((a, c) => a + c.riskScore, 0) / logs.length) : 0}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">last {logs.length || 0} events</p>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 bg-slate-800/50 flex items-center justify-between">
              <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
                <Server className="w-4 h-4 text-blue-400" /> Recent Events
              </h3>
              <span className="text-[11px] text-slate-500">tap a row to inspect</span>
            </div>
            <div className="max-h-[520px] overflow-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950 sticky top-0 z-10 text-slate-400 font-medium">
                  <tr>
                    <th className="px-4 py-3">Time</th>
                    <th className="px-4 py-3">Path</th>
                    <th className="px-4 py-3">Risk</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 font-mono">
                  {recent.map(log => (
                    <tr 
                      key={log.id} 
                      onClick={() => setSelectedLog(log)}
                      className={`cursor-pointer transition-colors ${selectedLog?.id === log.id ? 'bg-blue-900/20' : 'hover:bg-slate-800/50'}`}
                    >
                      <td className="px-4 py-3 text-slate-500 whitespace-nowrap">
                        {new Date(log.timestamp).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                      </td>
                      <td className="px-4 py-3 text-slate-300 truncate max-w-[180px]">{log.path}</td>
                      <td className="px-4 py-3">
                        <RiskMeter score={log.riskScore} />
                      </td>
                      <td className="px-4 py-3 text-right">
                        <StatusBadge action={log.action} />
                      </td>
                    </tr>
                  ))}
                  {recent.length === 0 && (
                    <tr>
                      <td colSpan={4} className="px-4 py-12 text-center text-slate-500">No traffic yet.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
              <Search className="w-4 h-4 text-slate-400" /> Focused Event
            </h3>
            {selectedLog ? (
              <div className="space-y-2 text-sm">
                <div className="flex justify-between">
                  <span className="text-slate-500">Path</span>
                  <span className="text-slate-200 font-mono">{selectedLog.path}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">IP</span>
                  <span className="text-slate-200 font-mono">{selectedLog.ip}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Risk</span>
                  <span className="text-slate-200 font-bold">{selectedLog.riskScore}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Action</span>
                  <StatusBadge action={selectedLog.action} />
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded p-2 text-[11px] text-slate-400 min-h-[80px]">
                  {selectedLog.payload || 'No payload provided.'}
                </div>
              </div>
            ) : (
              <p className="text-sm text-slate-500">Select a log from the table.</p>
            )}
          </div>
        </div>
      </main>
    );
  };

  const renderAnalytics = () => (
    <main className="container mx-auto px-4 py-8 space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
          <div className="flex items-center justify-between">
            <span className="text-xs uppercase text-slate-400">Highest Frequency</span>
            <Activity className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-xl font-bold text-white mt-2">
            {attackAgg.maxEntry ? `${attackAgg.maxEntry[0]} (${attackAgg.maxEntry[1]})` : 'No data'}
          </div>
          <p className="text-[11px] text-slate-500 mt-1">Most observed attack pattern.</p>
        </div>
        <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
          <div className="flex items-center justify-between">
            <span className="text-xs uppercase text-slate-400">Lowest Frequency</span>
            <Activity className="w-4 h-4 text-yellow-400" />
          </div>
          <div className="text-xl font-bold text-white mt-2">
            {attackAgg.minEntry ? `${attackAgg.minEntry[0]} (${attackAgg.minEntry[1]})` : 'No data'}
          </div>
          <p className="text-[11px] text-slate-500 mt-1">Least observed but present.</p>
        </div>
        <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
          <div className="flex items-center justify-between">
            <span className="text-xs uppercase text-slate-400">Unique Attack Types</span>
            <Shield className="w-4 h-4 text-blue-400" />
          </div>
          <div className="text-3xl font-bold text-white mt-2">{attackAgg.entries.length}</div>
          <p className="text-[11px] text-slate-500 mt-1">Categories detected in memory.</p>
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
        <div className="flex items-center justify-between mb-4">
          <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
            <Server className="w-4 h-4 text-blue-400" /> Attack Type vs Frequency
          </h3>
          <span className="text-[11px] text-slate-500">Based on current session logs</span>
        </div>
        <div className="space-y-3">
          {attackAgg.entries.length === 0 && (
            <p className="text-sm text-slate-500">No traffic yet. Run the simulator or API probe.</p>
          )}
          {attackAgg.entries.map(([type, count]) => {
            const width = attackAgg.maxCount ? Math.max(8, (count / attackAgg.maxCount) * 100) : 8;
            return (
              <div key={type} className="space-y-1">
                <div className="flex justify-between text-xs text-slate-400">
                  <span>{type}</span>
                  <span className="font-mono text-slate-200">{count}</span>
                </div>
                <div className="w-full bg-slate-800 h-2 rounded-full overflow-hidden">
                  <div className="h-full bg-gradient-to-r from-blue-500 to-emerald-400 transition-all duration-500" style={{ width: `${width}%` }} />
                </div>
              </div>
            );
          })}
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
        <div className="flex items-center justify-between mb-4">
          <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
            <Activity className="w-4 h-4 text-emerald-400" /> Live Attack Frequency Graph
          </h3>
          <span className="text-[11px] text-slate-500">Updates as new logs arrive</span>
        </div>
        <div className="h-56 flex items-end gap-4 overflow-x-auto pb-2">
          {attackAgg.entries.length === 0 && logs.length === 0 && (
            <p className="text-sm text-slate-500">No traffic yet. Start the simulator to see live bars.</p>
          )}
          {(attackAgg.entries.length ? attackAgg.entries : (logs.length ? [['Unknown', logs.length]] : [])).map(([type, count]) => {
            const heightPx = attackAgg.maxCount ? Math.max(12, (count / attackAgg.maxCount) * 180) : 24;
            return (
              <div key={type} className="flex flex-col items-center min-w-[56px]">
                <div className="w-10 bg-gradient-to-t from-blue-500 to-emerald-400 rounded-t-md transition-all duration-500" style={{ height: `${heightPx}px` }} />
                <span className="mt-2 text-[11px] text-slate-300 text-center max-w-[72px] truncate" title={type}>{type}</span>
                <span className="text-[10px] text-slate-500 font-mono">{count}</span>
              </div>
            );
          })}
        </div>
        <div className="text-[11px] text-slate-500 mt-2">Bars are proportional to observed attack counts in this session.</div>
      </div>
    </main>
  );


  const renderApiProbe = () => (
    <main className="container mx-auto px-4 py-8 space-y-6">
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
            <Server className="w-4 h-4 text-blue-400" /> Public API Probe (jsonplaceholder)
          </h3>
          <span className="text-[11px] text-slate-500">Lightweight GET requests</span>
        </div>
        <p className="text-sm text-slate-400">
          Sends benign and attack-shaped queries to a public placeholder API to validate how the firewall reacts. No destructive traffic is issued; payloads are purely for simulation.
        </p>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <button
            onClick={() => hitPublicApi('NORMAL')}
            disabled={isApiLoading}
            className="px-4 py-3 rounded-lg border border-slate-800 bg-slate-950 hover:bg-slate-900 text-sm text-slate-200"
          >
            Legitimate fetch
          </button>
          <button
            onClick={() => hitPublicApi('SQLI')}
            disabled={isApiLoading}
            className="px-4 py-3 rounded-lg border border-red-500/40 bg-red-500/10 hover:bg-red-500/20 text-sm text-red-200"
          >
            Simulate SQLi payload
          </button>
          <button
            onClick={() => hitPublicApi('XSS')}
            disabled={isApiLoading}
            className="px-4 py-3 rounded-lg border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 text-sm text-amber-100"
          >
            Simulate XSS payload
          </button>
        </div>
        {isApiLoading && <p className="text-xs text-blue-400">Sending request...</p>}
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 bg-slate-800/50 flex items-center justify-between">
          <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
            <Activity className="w-4 h-4 text-blue-400" /> Recent API Events
          </h3>
          <span className="text-[11px] text-slate-500">Kept last 20</span>
        </div>
        <div className="max-h-[420px] overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 sticky top-0 z-10 text-slate-400 font-medium">
              <tr>
                <th className="px-4 py-3">Time</th>
                <th className="px-4 py-3">Mode</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Note</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 font-mono">
              {apiEvents.map(ev => (
                <tr key={ev.id} className="hover:bg-slate-800/50">
                  <td className="px-4 py-3 text-slate-500 whitespace-nowrap">
                    {new Date(ev.timestamp).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                  </td>
                  <td className="px-4 py-3 text-slate-300">{ev.mode}</td>
                  <td className={`px-4 py-3 ${ev.ok ? 'text-emerald-400' : 'text-red-400'}`}>{ev.status}</td>
                  <td className="px-4 py-3 text-slate-400 truncate max-w-[260px]">{ev.note}</td>
                </tr>
              ))}
              {apiEvents.length === 0 && (
                <tr>
                  <td colSpan={4} className="px-4 py-12 text-center text-slate-500">No API calls yet.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </main>
  );

  const renderAuth = (mode: 'login' | 'signup') => (
    <main className="container mx-auto px-4 py-10 max-w-xl space-y-6">
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="font-semibold text-sm text-slate-200 flex items-center gap-2">
            <Shield className="w-4 h-4 text-blue-400" /> {mode === 'login' ? 'Login' : 'Create Account'}
          </h3>
        </div>
        <div className="space-y-3">
          {mode === 'signup' && (
            <div className="space-y-1">
              <label className="text-[11px] text-slate-500">Name</label>
              <input
                className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-sm focus:border-blue-500 outline-none"
                value={authForm.name}
                onChange={(e) => {
                  setAuthForm(prev => ({ ...prev, name: e.target.value }));
                  setAuthError('');
                  setAuthMessage('');
                }}
                placeholder="Jane Doe"
              />
            </div>
          )}
          <div className="space-y-1">
            <label className="text-[11px] text-slate-500">Email</label>
            <input
              className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-sm focus:border-blue-500 outline-none"
              value={authForm.email}
              onChange={(e) => {
                setAuthForm(prev => ({ ...prev, email: e.target.value }));
                setAuthError('');
                setAuthMessage('');
              }}
              placeholder="you@example.com"
              type="email"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[11px] text-slate-500">Password</label>
            <input
              className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-sm focus:border-blue-500 outline-none"
              value={authForm.password}
              onChange={(e) => {
                setAuthForm(prev => ({ ...prev, password: e.target.value }));
                setAuthError('');
                setAuthMessage('');
              }}
              placeholder="••••••••"
              type="password"
            />
          </div>
          <button
            onClick={() => {
              setAuthError('');
              setAuthMessage('');
              const emailOk = /\S+@\S+\.\S+/.test(authForm.email);
              const passwordOk = authForm.password.length >= 6;
              const nameOk = mode === 'login' ? true : authForm.name.trim().length > 0;

              if (!emailOk) {
                setAuthError('Enter a valid email address.');
                return;
              }
              if (!passwordOk) {
                setAuthError('Password must be at least 6 characters.');
                return;
              }
              if (!nameOk) {
                setAuthError('Name is required for signup.');
                return;
              }

              setAuthMessage(mode === 'login' ? 'Logged in (mock) - session not persisted.' : 'Signup successful (mock). You can now log in.');
            }}
            className="w-full py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium"
          >
            {mode === 'login' ? 'Login' : 'Sign up'}
          </button>
          {authError && <p className="text-xs text-red-400">{authError}</p>}
          {authMessage && !authError && <p className="text-xs text-emerald-400">{authMessage}</p>}
          <p className="text-[11px] text-slate-500">
            UI-only demo. Hook into your backend auth service to persist users and sessions.
          </p>
        </div>
      </div>
    </main>
  );

  // --- Render ---

  return (
    <div className={`${theme === 'dark' ? 'bg-slate-950 text-slate-200' : 'bg-slate-50 text-slate-900 light-theme'} min-h-screen font-sans selection:bg-blue-500/30`}>
      <style>{`
        .light-theme .bg-slate-950 { background-color: #f1f5f9; }
        .light-theme .bg-slate-900 { background-color: #f8fafc; }
        .light-theme .bg-slate-800 { background-color: #e2e8f0; }
        .light-theme .bg-slate-700 { background-color: #cbd5e1; }
        .light-theme .text-slate-200 { color: #0f172a; }
        .light-theme .text-slate-300 { color: #1e293b; }
        .light-theme .text-slate-400 { color: #334155; }
        .light-theme .text-slate-500 { color: #475569; }
        .light-theme .text-slate-600 { color: #475569; }
        .light-theme .border-slate-800 { border-color: #cbd5e1; }
        .light-theme .border-slate-700 { border-color: #cbd5e1; }
        .light-theme .border-slate-900 { border-color: #cbd5e1; }
        .light-theme .bg-black\\/30 { background-color: #e2e8f0; }
        .light-theme .bg-slate-950\\/30 { background-color: #e2e8f0; }
      `}</style>
      {/* Navbar */}
      <header className="border-b border-slate-800 bg-slate-900/50 backdrop-blur-md sticky top-0 z-10">
        <div className="container mx-auto px-4 h-16 flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-blue-600 rounded-lg shadow-lg shadow-blue-900/20">
              <Shield className="w-6 h-6 text-white" />
            </div>
            <div>
              <h1 className="font-bold text-lg tracking-tight text-white">Sentinel<span className="text-blue-500">Guard</span></h1>
              <p className="text-xs text-slate-400">AI-Powered WAF & Anomaly Detection</p>
            </div>
          </div>
          <div className="flex items-center space-x-4">
             <div className="hidden md:flex items-center gap-2 bg-slate-900/70 px-2 py-1 rounded-lg border border-slate-800">
              {navItems.map(item => (
                <button
                  key={item.key}
                  onClick={() => setCurrentPage(item.key)}
                  className={`flex items-center gap-1 px-3 py-1 text-xs font-medium rounded ${
                    currentPage === item.key 
                      ? 'bg-blue-600 text-white shadow-md shadow-blue-900/30' 
                      : 'text-slate-400 hover:text-white hover:bg-slate-800'
                  }`}
                >
                  {item.icon}
                  {item.label}
                </button>
              ))}
             </div>
             <button
               onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
               className="hidden md:inline-flex items-center gap-2 px-3 py-1 text-xs font-medium rounded border border-slate-800 bg-slate-900/70 text-slate-300 hover:text-white hover:bg-slate-800"
             >
               {theme === 'dark' ? 'Light mode' : 'Dark mode'}
             </button>
          </div>
        </div>
      </header>

      <div className="md:hidden border-b border-slate-800 bg-slate-900/70 px-4 py-3 flex gap-2 overflow-x-auto">
        {navItems.map(item => (
          <button
            key={item.key}
            onClick={() => setCurrentPage(item.key)}
            className={`flex items-center gap-1 px-3 py-1 text-xs font-medium rounded border ${
              currentPage === item.key 
                ? 'bg-blue-600 text-white border-blue-500' 
                : 'text-slate-300 border-slate-800 bg-slate-950'
            }`}
          >
            {item.icon}
            {item.label}
          </button>
        ))}
        <button
          onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
          className="flex items-center gap-1 px-3 py-1 text-xs font-medium rounded border text-slate-300 border-slate-800 bg-slate-950"
        >
          {theme === 'dark' ? 'Light' : 'Dark'}
        </button>
      </div>

      {currentPage === 'overview' && renderOverview()}
      {currentPage === 'firewall' && renderFirewall()}
      {currentPage === 'threats' && renderThreats()}
      {currentPage === 'analytics' && renderAnalytics()}
      {currentPage === 'api' && renderApiProbe()}
      {currentPage === 'login' && renderAuth('login')}
      {currentPage === 'signup' && renderAuth('signup')}
    </div>
  );
}

const root = createRoot(document.getElementById('root')!);
root.render(<App />);