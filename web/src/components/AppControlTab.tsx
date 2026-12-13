import React, { useEffect, useState } from 'react';
import { Layers, Plus, Trash2, Play } from 'lucide-react';
import { api } from '../api';
import { AppControlDecision, AppControlProfile, AppSignature, GatewayConfig, Lang } from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
}

export const AppControlTab: React.FC<Props> = ({ lang, config, onChange }) => {
  const [catalog, setCatalog] = useState<AppSignature[]>([]);
  const [stats, setStats] = useState<{ inspectedTotal: number; blockedTotal: number; fastPathTotal: number }>({
    inspectedTotal: 0,
    blockedTotal: 0,
    fastPathTotal: 0,
  });

  // Simulator state
  const [simDomain, setSimDomain] = useState('relay-1.net.anydesk.com');
  const [simGroup, setSimGroup] = useState('grp_staff');
  const [simPort, setSimPort] = useState(443);
  const [simPkt, setSimPkt] = useState(1);
  const [simResult, setSimResult] = useState<AppControlDecision | null>(null);

  useEffect(() => {
    api.getAppControlCatalog().then((r) => {
      setCatalog(r.catalog || []);
      if (r.stats) setStats(r.stats);
    }).catch(() => {});
  }, []);

  const ac = config.appControl;
  const updateAC = (patch: Partial<typeof ac>) => {
    onChange({ ...config, appControl: { ...ac, ...patch } });
  };

  const toggleApp = (name: string) => {
    const list = ac.blockedApps || [];
    const exists = list.includes(name);
    updateAC({
      blockedApps: exists ? list.filter((a) => a !== name) : [...list, name],
    });
  };

  const addProfile = () => {
    const next: AppControlProfile = {
      id: `prof_${Date.now()}`,
      name: lang === 'ru' ? 'Новый L7 профиль' : 'New L7 Profile',
      enabled: true,
      groupIds: ['grp_staff'],
      blockTorrents: true,
      blockRemoteDesktop: true,
      blockedApps: ['BitTorrent', 'AnyDesk', 'TeamViewer', 'RustDesk', 'RuDesktop'],
      inspectFirstPacket: true,
      action: 'drop',
    };
    updateAC({ profiles: [...(ac.profiles || []), next] });
  };

  const removeProfile = (id: string) => {
    updateAC({ profiles: (ac.profiles || []).filter((p) => p.id !== id) });
  };

  const runSim = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await api.testAppControl({
      domain: simDomain.trim(),
      dstPort: simPort,
      protocol: 'tcp',
      packetNumber: simPkt,
      userGroups: simGroup ? [simGroup] : [],
    });
    setSimResult(res.decision);
    api.getAppControlCatalog().then((r) => r.stats && setStats(r.stats)).catch(() => {});
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Global L7 Policy */}
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Layers className="w-4 h-4 text-emerald-400" />
            {lang === 'ru' ? 'Комбинированный L7-движок (DNS/SNI + Relay Sets + First-Packet)' : 'Combined L7 Engine'}
          </h3>
          <div className="space-y-2 text-xs">
            <label className="flex items-center justify-between py-1 border-b border-slate-800/60">
              <span>{lang === 'ru' ? 'Блокировать торренты (BitTorrent / DHT / трекеры)' : 'Block Torrents (BitTorrent / DHT)'}</span>
              <input type="checkbox" checked={ac.blockTorrents} onChange={(e) => updateAC({ blockTorrents: e.target.checked })} className="accent-emerald-500" />
            </label>
            <label className="flex items-center justify-between py-1 border-b border-slate-800/60">
              <span>{lang === 'ru' ? 'Блокировать удалённый доступ (AnyDesk, TeamViewer, RustDesk, RuDesktop)' : 'Block Remote Desktop (AnyDesk, TeamViewer, RustDesk, RuDesktop)'}</span>
              <input type="checkbox" checked={ac.blockRemoteDesktop} onChange={(e) => updateAC({ blockRemoteDesktop: e.target.checked })} className="accent-emerald-500" />
            </label>
            <label className="flex items-center justify-between py-1 border-b border-slate-800/60">
              <span>{lang === 'ru' ? 'Инспекция первых пакетов потока (без деградации скорости)' : 'First-Packet Inspection (Fast-Path bypass)'}</span>
              <input type="checkbox" checked={ac.inspectFirstPackets} onChange={(e) => updateAC({ inspectFirstPackets: e.target.checked })} className="accent-emerald-500" />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Окно первых пакетов' : 'Max Inspect Packets'}</label>
              <input
                type="number"
                value={ac.maxInspectPackets || 8}
                onChange={(e) => updateAC({ maxInspectPackets: Number(e.target.value) })}
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Группы-исключения' : 'Exempt Groups'}</label>
              <input
                value={(ac.exemptGroups || []).join(', ')}
                onChange={(e) => updateAC({ exemptGroups: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })}
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
              />
            </div>
          </div>
          <div className="flex flex-wrap gap-1.5 pt-1">
            {catalog.map((sig) => {
              const active = (ac.blockedApps || []).includes(sig.name);
              return (
                <button
                  key={sig.name}
                  type="button"
                  onClick={() => toggleApp(sig.name)}
                  className={`px-2 py-1 rounded text-[11px] border ${
                    active ? 'bg-rose-500/20 border-rose-500/40 text-rose-200' : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}
                >
                  {sig.name}
                </button>
              );
            })}
          </div>
        </div>

        {/* L7 Simulator */}
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              {lang === 'ru' ? 'Проверка L7-движка (Симулятор)' : 'L7 Policy Simulator'}
            </h3>
            <span className="text-[11px] text-slate-400 font-mono">
              inspected={stats.inspectedTotal} · blocked={stats.blockedTotal} · fast={stats.fastPathTotal}
            </span>
          </div>
          <form onSubmit={runSim} className="grid grid-cols-2 gap-2 text-xs">
            <div className="col-span-2">
              <label className="block text-slate-400 mb-1">DNS / TLS SNI</label>
              <input value={simDomain} onChange={(e) => setSimDomain(e.target.value)} className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Группа' : 'Group'}</label>
              <select value={simGroup} onChange={(e) => setSimGroup(e.target.value)} className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5">
                {(config.groups || []).map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name} ({g.id})
                  </option>
                ))}
              </select>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-slate-400 mb-1">Port</label>
                <input type="number" value={simPort} onChange={(e) => setSimPort(Number(e.target.value))} className="w-full bg-slate-950 border border-slate-800 rounded px-2 py-1.5" />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Pkt #</label>
                <input type="number" value={simPkt} onChange={(e) => setSimPkt(Number(e.target.value))} className="w-full bg-slate-950 border border-slate-800 rounded px-2 py-1.5" />
              </div>
            </div>
            <button type="submit" className="col-span-2 bg-emerald-600 hover:bg-emerald-500 text-white rounded py-1.5 font-medium inline-flex items-center justify-center gap-1.5">
              <Play className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Проверить правило' : 'Test Rule'}
            </button>
          </form>
          {simResult && (
            <div className={`p-3 rounded border text-xs ${simResult.allowed ? 'bg-emerald-950/40 border-emerald-700 text-emerald-200' : 'bg-rose-950/40 border-rose-700 text-rose-200'}`}>
              <div className="font-semibold">
                {simResult.allowed ? 'ALLOW' : `BLOCK (${simResult.action.toUpperCase()})`} · stage={simResult.stage}
                {simResult.matchedApp ? ` · app=${simResult.matchedApp}` : ''}
              </div>
              <div className="text-[11px] opacity-80 mt-0.5">{simResult.reason}</div>
            </div>
          )}
        </div>
      </div>

      {/* Modular Profiles */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            {lang === 'ru' ? 'Модульные профили блокировки по группам' : 'Group L7 Profiles'}
          </h3>
          <button onClick={addProfile} className="bg-slate-800 hover:bg-slate-700 text-xs px-2.5 py-1 rounded inline-flex items-center gap-1">
            <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить профиль' : 'Add Profile'}
          </button>
        </div>
        <div className="divide-y divide-slate-800/70 text-xs">
          {(ac.profiles || []).map((p) => (
            <div key={p.id} className="py-2 flex items-center justify-between gap-3">
              <div>
                <div className="font-medium text-slate-200">{p.name}</div>
                <div className="text-[11px] text-slate-400">
                  Группы: {(p.groupIds || []).join(', ')} · Действие: <span className="font-mono">{p.action}</span> · Приложений: {(p.blockedApps || []).length}
                </div>
              </div>
              <button onClick={() => removeProfile(p.id)} className="text-rose-400 hover:text-rose-300">
                <Trash2 className="w-4 h-4" />
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
