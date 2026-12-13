import React from 'react';
import { GatewayConfig, InterfaceConfig, Lang } from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
}

export const InterfacesTab: React.FC<Props> = ({ lang, config, onChange }) => {
  const updateIface = (idx: number, patch: Partial<InterfaceConfig>) => {
    const copy = [...config.interfaces];
    copy[idx] = { ...copy[idx], ...patch };
    onChange({ ...config, interfaces: copy });
  };

  return (
    <div className="space-y-4">
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
          {lang === 'ru' ? 'Политика Multi-WAN' : 'Multi-WAN Policy'}
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div>
            <label className="block text-slate-400 mb-1">Режим балансировки</label>
            <select
              value={config.multiWan.mode}
              onChange={(e) =>
                onChange({
                  ...config,
                  multiWan: { ...config.multiWan, mode: e.target.value as 'failover' | 'load_balance' },
                })
              }
              className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
            >
              <option value="failover">Failover (Основной + Резерв)</option>
              <option value="load_balance">Load Balance (По весам)</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Интервал проверки (сек)</label>
            <input
              type="number"
              value={config.multiWan.probeIntervalSec}
              onChange={(e) =>
                onChange({
                  ...config,
                  multiWan: { ...config.multiWan, probeIntervalSec: Number(e.target.value) || 10 },
                })
              }
              className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Цели проверки (Ping/TCP)</label>
            <input
              value={config.multiWan.probeTargets.join(', ')}
              onChange={(e) =>
                onChange({
                  ...config,
                  multiWan: {
                    ...config.multiWan,
                    probeTargets: e.target.value.split(',').map((s) => s.trim()).filter(Boolean),
                  },
                })
              }
              className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
            />
          </div>
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-lg overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 px-3">Вкл</th>
              <th className="py-2 px-3">Порт ОС</th>
              <th className="py-2 px-3">Роль</th>
              <th className="py-2 px-3">Режим</th>
              <th className="py-2 px-3">IPv4 / CIDR</th>
              <th className="py-2 px-3">Шлюз</th>
              <th className="py-2 px-3">Вес WAN</th>
              <th className="py-2 px-3">Описание</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {config.interfaces.map((iface, idx) => (
              <tr key={iface.id} className="hover:bg-slate-800/40">
                <td className="py-2 px-3">
                  <input
                    type="checkbox"
                    checked={iface.enabled}
                    onChange={(e) => updateIface(idx, { enabled: e.target.checked })}
                    className="accent-emerald-500"
                  />
                </td>
                <td className="py-2 px-3 font-mono font-bold text-white">{iface.name}</td>
                <td className="py-2 px-3">
                  <select
                    value={iface.role}
                    onChange={(e) => updateIface(idx, { role: e.target.value as InterfaceConfig['role'] })}
                    className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white"
                  >
                    <option value="wan">WAN</option>
                    <option value="lan">LAN</option>
                    <option value="dmz">DMZ</option>
                    <option value="disabled">OFF</option>
                  </select>
                </td>
                <td className="py-2 px-3">
                  <select
                    value={iface.mode}
                    onChange={(e) => updateIface(idx, { mode: e.target.value as InterfaceConfig['mode'] })}
                    className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white"
                  >
                    <option value="dhcp">DHCP</option>
                    <option value="static">Static</option>
                    <option value="pppoe">PPPoE</option>
                  </select>
                </td>
                <td className="py-2 px-3">
                  <input
                    value={iface.address}
                    disabled={iface.mode === 'dhcp'}
                    onChange={(e) => updateIface(idx, { address: e.target.value })}
                    placeholder={iface.mode === 'dhcp' ? 'Авто (DHCP)' : '192.168.10.1/24'}
                    className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono w-36 disabled:opacity-40"
                  />
                </td>
                <td className="py-2 px-3">
                  <input
                    value={iface.gateway}
                    disabled={iface.mode === 'dhcp'}
                    onChange={(e) => updateIface(idx, { gateway: e.target.value })}
                    placeholder="—"
                    className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono w-28 disabled:opacity-40"
                  />
                </td>
                <td className="py-2 px-3">
                  <input
                    type="number"
                    value={iface.weight}
                    onChange={(e) => updateIface(idx, { weight: Number(e.target.value) || 0 })}
                    className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono w-16"
                  />
                </td>
                <td className="py-2 px-3 text-slate-400">{iface.comment}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
