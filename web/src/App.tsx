import React, { useEffect, useMemo, useState } from 'react';
import {
  Shield,
  LayoutDashboard,
  Network,
  Flame,
  Users,
  Layers,
  Bug,
  ShieldAlert,
  Terminal,
  Settings,
  ScrollText,
  Route,
  BookOpen,
  Waypoints,
  Server,
  Globe,
  Radar,
  Gauge,
  LogOut,
  Check,
  RotateCcw,
  AlertTriangle,
} from 'lucide-react';
import { api } from './api';
import { t } from './i18n';
import { AuditReport, BannedIP, GatewayConfig, Lang, TelemetryPayload, TransactionState } from './types';
import { LoginView } from './components/LoginView';
import { DashboardTab } from './components/DashboardTab';
import { LogsTab } from './components/LogsTab';
import { InterfacesTab } from './components/InterfacesTab';
import { NetServicesTab } from './components/NetServicesTab';
import { RoutingTab } from './components/RoutingTab';
import { VPNTab } from './components/VPNTab';
import { FirewallTab } from './components/FirewallTab';
import { DefinitionsTab } from './components/DefinitionsTab';
import { UsersTab } from './components/UsersTab';
import { AppControlTab } from './components/AppControlTab';
import { ProxyTab } from './components/ProxyTab';
import { AntivirusTab } from './components/AntivirusTab';
import { IPSTab } from './components/IPSTab';
import { QoSAccountingTab } from './components/QoSAccountingTab';
import { SecurityTab } from './components/SecurityTab';
import { SettingsTab } from './components/SettingsTab';
import { SetupWizardModal } from './components/SetupWizardModal';

type Tab = 'dashboard' | 'logs' | 'interfaces' | 'netservices' | 'routing' | 'vpn' | 'firewall' | 'definitions' | 'users' | 'appcontrol' | 'proxy' | 'antivirus' | 'ips' | 'qos' | 'security' | 'nftables' | 'settings';

export default function App() {
  const [lang, setLang] = useState<Lang>('ru');
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [totpEnabled, setTotpEnabled] = useState(false);
  const [defaultPassword, setDefaultPassword] = useState(false);

  const [tab, setTab] = useState<Tab>('dashboard');
  const [savedCfg, setSavedCfg] = useState<GatewayConfig | null>(null);
  const [draftCfg, setDraftCfg] = useState<GatewayConfig | null>(null);
  const [tx, setTx] = useState<TransactionState>({ pending: false, secondsLeft: 0 });
  const [applyErr, setApplyErr] = useState('');

  const [telemetry, setTelemetry] = useState<TelemetryPayload | null>(null);
  const [history, setHistory] = useState<{ ts: string; rx: number; tx: number }[]>([]);
  const [audit, setAudit] = useState<AuditReport | null>(null);
  const [bans, setBans] = useState<BannedIP[]>([]);
  const [nftScript, setNftScript] = useState('');
  const [showSetupWizard, setShowSetupWizard] = useState(false);
  const [wizardAutoChecked, setWizardAutoChecked] = useState(false);

  const loadAll = async () => {
    try {
      const me = await api.me();
      setAuthed(true);
      setTotpEnabled(me.totpEnabled);
      setDefaultPassword(me.defaultPassword);
      const [cfgRes, auditRes, bansRes] = await Promise.all([api.getConfig(), api.getAudit(), api.listBans()]);
      setSavedCfg(cfgRes.config);
      setDraftCfg(cfgRes.config);
      setTx(cfgRes.transaction);
      setAudit(auditRes);
      setBans(bansRes.bans);
      if (!wizardAutoChecked) {
        setWizardAutoChecked(true);
        if (cfgRes.config.setupCompleted === false) {
          setShowSetupWizard(true);
        }
      }
    } catch {
      setAuthed(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  useEffect(() => {
    if (!authed) return;
    const es = new EventSource('/api/v1/telemetry/live', { withCredentials: true });
    es.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data) as TelemetryPayload;
        setTelemetry(data);
        setTx(data.transaction);
        const wan = data.interfaces.filter((i) => i.role === 'wan' && i.linkUp);
        const rx = wan.reduce((s, i) => s + i.rxMbps, 0);
        const txRate = wan.reduce((s, i) => s + i.txMbps, 0);
        setHistory((prev) => [...prev.slice(-29), { ts: data.timestamp, rx, tx: txRate }]);
      } catch {
        // ignore parse errors
      }
    };
    return () => es.close();
  }, [authed]);

  useEffect(() => {
    if (authed && tab === 'nftables') {
      api.getNftables().then((r) => setNftScript(r.script)).catch(() => {});
    }
  }, [authed, tab, savedCfg]);

  const isDirty = useMemo(() => {
    if (!savedCfg || !draftCfg) return false;
    return JSON.stringify(savedCfg) !== JSON.stringify(draftCfg);
  }, [savedCfg, draftCfg]);

  const applyChanges = async () => {
    if (!draftCfg) return;
    setApplyErr('');
    try {
      const res = await api.applyConfig(draftCfg);
      setSavedCfg(draftCfg);
      setTx(res.transaction);
      api.getAudit().then(setAudit).catch(() => {});
    } catch (err) {
      setApplyErr(err instanceof Error ? err.message : 'Apply error');
    }
  };

  const confirmChanges = async () => {
    const res = await api.confirmConfig();
    setTx(res.transaction);
    const cfgRes = await api.getConfig();
    setSavedCfg(cfgRes.config);
    setDraftCfg(cfgRes.config);
  };

  const rollbackChanges = async () => {
    const res = await api.rollbackConfig();
    setTx(res.transaction);
    setSavedCfg(res.config);
    setDraftCfg(res.config);
  };

  if (authed === null) {
    return <div className="min-h-screen bg-slate-950 flex items-center justify-center text-slate-400">GateControl...</div>;
  }

  if (!authed) {
    return <LoginView lang={lang} onLangChange={setLang} onSuccess={loadAll} />;
  }

  const navItem = (id: Tab, label: string, Icon: React.FC<{ className?: string }>) => (
    <button
      onClick={() => setTab(id)}
      className={`w-full flex items-center gap-2.5 px-3 py-2 rounded text-xs font-medium transition ${
        tab === id
          ? 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/30'
          : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60'
      }`}
    >
      <Icon className="w-4 h-4 shrink-0" />
      <span className="truncate">{label}</span>
    </button>
  );

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Bar */}
      <header className="h-12 bg-slate-900 border-b border-slate-800 px-4 flex items-center justify-between shrink-0">
        <div className="flex items-center gap-3">
          <Shield className="w-5 h-5 text-emerald-400" />
          <span className="font-bold text-sm tracking-tight text-white">GateControl</span>
          <span className="text-xs font-mono text-slate-400 bg-slate-800 px-2 py-0.5 rounded">
            {savedCfg?.system.hostname} :{savedCfg?.system.adminPort}
          </span>
        </div>

        {/* Safe-Apply 60s Transaction Bar */}
        <div className="flex items-center gap-2">
          {tx.pending && (
            <div className="flex items-center gap-2 bg-amber-500/15 border border-amber-500/40 text-amber-200 px-3 py-1 rounded text-xs">
              <span className="font-medium">
                {t(lang, 'pendingTitle')} <strong className="font-mono tabular-nums">{tx.secondsLeft}s</strong>)
              </span>
              <button
                onClick={confirmChanges}
                className="inline-flex items-center gap-1 bg-emerald-600 hover:bg-emerald-500 text-white px-2 py-0.5 rounded font-medium"
              >
                <Check className="w-3.5 h-3.5" /> {t(lang, 'confirmBtn')}
              </button>
              <button
                onClick={rollbackChanges}
                className="inline-flex items-center gap-1 bg-slate-800 hover:bg-slate-700 text-slate-200 px-2 py-0.5 rounded"
              >
                <RotateCcw className="w-3.5 h-3.5" /> {t(lang, 'rollbackBtn')}
              </button>
            </div>
          )}

          {!tx.pending && isDirty && (
            <div className="flex items-center gap-2 bg-sky-500/15 border border-sky-500/40 px-3 py-1 rounded text-xs">
              <span className="text-sky-200">{t(lang, 'unsavedChanges')}</span>
              <button
                onClick={applyChanges}
                className="bg-emerald-600 hover:bg-emerald-500 text-white px-2.5 py-0.5 rounded font-medium"
              >
                {t(lang, 'applyBtn')}
              </button>
              <button
                onClick={() => setDraftCfg(savedCfg)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 px-2 py-0.5 rounded"
              >
                {t(lang, 'discardBtn')}
              </button>
            </div>
          )}

          <button
            onClick={() => setLang(lang === 'ru' ? 'en' : 'ru')}
            className="px-2 py-1 text-xs rounded border border-slate-700 text-slate-300 hover:bg-slate-800"
          >
            {lang.toUpperCase()}
          </button>
            <button
              onClick={async () => {
                await api.logout();
                setAuthed(false);
                setShowSetupWizard(false);
                setWizardAutoChecked(false);
              }}
              className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-white px-2 py-1"
            >
            <LogOut className="w-3.5 h-3.5" /> {t(lang, 'logout')}
          </button>
        </div>
      </header>

      {defaultPassword && (
        <div className="bg-rose-950/70 border-b border-rose-800 px-4 py-1.5 text-xs text-rose-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{t(lang, 'defaultPassWarn')}</span>
        </div>
      )}

      {applyErr && (
        <div className="bg-rose-950/80 border-b border-rose-700 px-4 py-2 text-xs text-rose-200">
          Ошибка применения конфигурации: {applyErr}
        </div>
      )}

      <div className="flex-1 flex overflow-hidden">
        {/* Left Navigation Tree (Kerio style) */}
        <aside className="w-60 bg-slate-900/70 border-r border-slate-800 p-3 space-y-4 shrink-0 overflow-y-auto">
          <div>
            <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500 px-2 mb-1.5">
              {t(lang, 'navMonitoring')}
            </div>
            <div className="space-y-1">
              {navItem('dashboard', t(lang, 'tabDashboard'), LayoutDashboard)}
              {navItem('logs', t(lang, 'tabLogs'), ScrollText)}
            </div>
          </div>

          <div>
            <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500 px-2 mb-1.5">
              {t(lang, 'navConfig')}
            </div>
            <div className="space-y-1">
              {navItem('interfaces', t(lang, 'tabInterfaces'), Network)}
              {navItem('netservices', t(lang, 'tabNetServices'), Server)}
              {navItem('routing', t(lang, 'tabRouting'), Route)}
              {navItem('vpn', t(lang, 'tabVpn'), Waypoints)}
              {navItem('firewall', t(lang, 'tabFirewall'), Flame)}
              {navItem('definitions', t(lang, 'tabDefinitions'), BookOpen)}
              {navItem('users', t(lang, 'tabUsers'), Users)}
              {navItem('appcontrol', t(lang, 'tabAppControl'), Layers)}
              {navItem('proxy', t(lang, 'tabProxy'), Globe)}
              {navItem('antivirus', t(lang, 'tabAntivirus'), Bug)}
              {navItem('ips', t(lang, 'tabIps'), Radar)}
              {navItem('qos', t(lang, 'tabQos'), Gauge)}
              {navItem('security', t(lang, 'tabSecurity'), ShieldAlert)}
              {navItem('nftables', t(lang, 'tabNftables'), Terminal)}
            </div>
          </div>

          <div>
            <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500 px-2 mb-1.5">
              {t(lang, 'navSystem')}
            </div>
            <div className="space-y-1">{navItem('settings', t(lang, 'tabSettings'), Settings)}</div>
          </div>
        </aside>

        {/* Main Workspace */}
        <main className="flex-1 overflow-y-auto p-5">
          {tab === 'dashboard' && (
            <DashboardTab
              lang={lang}
              telemetry={telemetry}
              history={history}
              audit={audit}
              onOpenSecurity={() => setTab('security')}
            />
          )}
          {tab === 'logs' && <LogsTab lang={lang} />}
          {tab === 'interfaces' && draftCfg && (
            <InterfacesTab lang={lang} config={draftCfg} onChange={setDraftCfg} />
          )}
          {tab === 'netservices' && draftCfg && (
            <NetServicesTab lang={lang} config={draftCfg} onChange={setDraftCfg} />
          )}
          {tab === 'routing' && draftCfg && (
            <RoutingTab lang={lang} config={draftCfg} onChange={setDraftCfg} />
          )}
          {tab === 'vpn' && draftCfg && (
            <VPNTab
              lang={lang}
              config={draftCfg}
              onChange={setDraftCfg}
              onApplied={(nextCfg, nextTx) => {
                setSavedCfg(nextCfg);
                setDraftCfg(nextCfg);
                setTx(nextTx);
              }}
            />
          )}
          {tab === 'firewall' && draftCfg && (
            <FirewallTab
              lang={lang}
              config={draftCfg}
              onChange={setDraftCfg}
              onApplied={(nextCfg, nextTx) => {
                setSavedCfg(nextCfg);
                setDraftCfg(nextCfg);
                setTx(nextTx);
              }}
            />
          )}
          {tab === 'definitions' && draftCfg && (
            <DefinitionsTab lang={lang} config={draftCfg} onChange={setDraftCfg} />
          )}
          {tab === 'users' && draftCfg && (
            <UsersTab lang={lang} config={draftCfg} onChange={setDraftCfg} onUsersGroupsSaved={loadAll} />
          )}
          {tab === 'appcontrol' && draftCfg && (
            <AppControlTab lang={lang} config={draftCfg} onChange={setDraftCfg} />
          )}
          {tab === 'proxy' && draftCfg && (
            <ProxyTab lang={lang} config={draftCfg} onChange={setDraftCfg} />
          )}
          {tab === 'antivirus' && draftCfg && (
            <AntivirusTab lang={lang} config={draftCfg} onChange={setDraftCfg} />
          )}
          {tab === 'ips' && draftCfg && (
            <IPSTab lang={lang} config={draftCfg} onChange={setDraftCfg} />
          )}
          {tab === 'qos' && draftCfg && (
            <QoSAccountingTab lang={lang} config={draftCfg} onChange={setDraftCfg} />
          )}
          {tab === 'security' && draftCfg && (
            <SecurityTab
              lang={lang}
              config={draftCfg}
              onChange={setDraftCfg}
              audit={audit}
              onRefreshAudit={() => api.getAudit().then(setAudit)}
              bans={bans}
              onBansChange={setBans}
              totpEnabled={totpEnabled}
              onTotpStatusChange={loadAll}
            />
          )}
          {tab === 'nftables' && (
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
                Скомпилированный скрипт ядра (nftables)
              </h3>
              <pre className="bg-slate-950 border border-slate-800 rounded p-4 text-xs font-mono text-emerald-300 overflow-x-auto leading-relaxed">
                {nftScript || 'Загрузка...'}
              </pre>
            </div>
          )}
          {tab === 'settings' && draftCfg && (
            <SettingsTab
              lang={lang}
              config={draftCfg}
              onChange={setDraftCfg}
              onImported={(cfg) => {
                setSavedCfg(cfg);
                setDraftCfg(cfg);
                loadAll();
              }}
              onPasswordChanged={loadAll}
              onOpenSetupWizard={() => setShowSetupWizard(true)}
            />
          )}
        </main>
      </div>

      {showSetupWizard && draftCfg && (
        <SetupWizardModal
          lang={lang}
          config={draftCfg}
          defaultPassword={defaultPassword}
          totpEnabled={totpEnabled}
          tx={tx}
          onClose={() => setShowSetupWizard(false)}
          onApplied={(nextCfg, nextTx, nextAudit) => {
            setSavedCfg(nextCfg);
            setDraftCfg(nextCfg);
            setTx(nextTx);
            setAudit(nextAudit);
          }}
          onConfirmed={async () => {
            await confirmChanges();
            await loadAll();
          }}
          onRolledBack={async () => {
            await rollbackChanges();
            await loadAll();
          }}
          onAuthStateChanged={loadAll}
        />
      )}
    </div>
  );
}
