import React, { useEffect, useState } from 'react';
import { Route, RefreshCw, Plus, Trash2, Wand2 } from 'lucide-react';
import { api } from '../api';
import { t } from '../i18n';
import { ActiveRoute, GatewayConfig, Lang, StaticRoute } from '../types';
import { RoutingWizardModal } from './RoutingWizardModal';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
}

export const RoutingTab: React.FC<Props> = ({ lang, config, onChange }) => {
  const [activeRoutes, setActiveRoutes] = useState<ActiveRoute[]>([]);
  const [name, setName] = useState('Новый маршрут');
  const [network, setNetwork] = useState('192.168.87.0/24');
  const [gateway, setGateway] = useState('192.168.10.240');
  const [iface, setIface] = useState('eth1');
  const [metric, setMetric] = useState(1);
  const [showWizard, setShowWizard] = useState(false);

  const staticRoutes = config.routing?.staticRoutes || [];

  const loadActive = () => {
    api.listActiveRoutes().then((r) => setActiveRoutes(r.routes || [])).catch(() => {});
  };

  useEffect(() => {
    loadActive();
  }, [config.routing]);

  const updateStatic = (next: StaticRoute[]) => {
    onChange({ ...config, routing: { staticRoutes: next } });
  };

  const addRoute = (e: React.FormEvent) => {
    e.preventDefault();
    if (!network.trim()) return;
    const item: StaticRoute = {
      id: `rt_${Date.now()}`,
      name: name.trim() || 'Статический маршрут',
      enabled: true,
      network: network.trim(),
      gateway: gateway.trim(),
      interface: iface.trim(),
      metric: metric || 1,
    };
    updateStatic([...staticRoutes, item]);
  };

  return (
    <div className="space-y-4">
      {/* Active Routing Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-800">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Route className="w-4 h-4 text-emerald-400" />
            {lang === 'ru' ? 'Активная таблица маршрутизации IPv4' : 'Active IPv4 Routing Table'}
          </h3>
          <button
            type="button"
            onClick={loadActive}
            className="inline-flex items-center gap-1 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1 rounded"
          >
            <RefreshCw className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Обновить' : 'Refresh'}
          </button>
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 px-3">Имя</th>
              <th className="py-2 px-3">Сеть</th>
              <th className="py-2 px-3">Маска</th>
              <th className="py-2 px-3">Шлюз</th>
              <th className="py-2 px-3">Интерфейс</th>
              <th className="py-2 px-3">Метрика</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {activeRoutes.map((r, idx) => (
              <tr key={`${r.destination}_${idx}`} className="hover:bg-slate-800/40">
                <td className="py-2 px-3 text-slate-200">{r.name}</td>
                <td className="py-2 px-3 font-mono text-sky-300">{r.destination}</td>
                <td className="py-2 px-3 font-mono text-slate-300">{r.mask}</td>
                <td className="py-2 px-3 font-mono text-amber-300">{r.gateway || '—'}</td>
                <td className="py-2 px-3 font-mono text-emerald-300">{r.interface}</td>
                <td className="py-2 px-3 font-mono text-slate-400">{r.metric}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Static Routes CRUD */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            {lang === 'ru' ? 'Статические маршруты' : 'Static Routes'}
          </h3>
          <button
            type="button"
            onClick={() => setShowWizard(true)}
            className="bg-sky-600 hover:bg-sky-500 text-white px-2.5 py-1 rounded text-xs inline-flex items-center gap-1"
          >
            <Wand2 className="w-3.5 h-3.5" /> {t(lang, 'routingWizardBtn')}
          </button>
        </div>
        <form onSubmit={addRoute} className="grid grid-cols-2 md:grid-cols-6 gap-2 text-xs">
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Название"
            className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
          />
          <input
            value={network}
            onChange={(e) => setNetwork(e.target.value)}
            placeholder="192.168.87.0/24"
            className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
            required
          />
          <input
            value={gateway}
            onChange={(e) => setGateway(e.target.value)}
            placeholder="Шлюз"
            className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
          />
          <select
            value={iface}
            onChange={(e) => setIface(e.target.value)}
            className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
          >
            {config.interfaces.map((i) => (
              <option key={i.id} value={i.name}>
                {i.name} ({i.role.toUpperCase()})
              </option>
            ))}
          </select>
          <input
            type="number"
            value={metric}
            onChange={(e) => setMetric(Number(e.target.value))}
            placeholder="Метрика"
            className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
          />
          <button type="submit" className="bg-emerald-600 hover:bg-emerald-500 text-white rounded px-3 py-1.5 inline-flex items-center justify-center gap-1 font-medium">
            <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить' : 'Add'}
          </button>
        </form>

        <table className="w-full text-left border-collapse text-xs">
          <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 px-3">Вкл</th>
              <th className="py-2 px-3">Имя</th>
              <th className="py-2 px-3">Сеть (CIDR)</th>
              <th className="py-2 px-3">Шлюз</th>
              <th className="py-2 px-3">Интерфейс</th>
              <th className="py-2 px-3">Метрика</th>
              <th className="py-2 px-3 text-right">Удалить</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {staticRoutes.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-4 text-center text-slate-500">
                  {lang === 'ru' ? 'Статических маршрутов пока нет.' : 'No static routes configured.'}
                </td>
              </tr>
            ) : (
              staticRoutes.map((r) => (
                <tr key={r.id}>
                  <td className="py-2 px-3">
                    <input
                      type="checkbox"
                      checked={r.enabled}
                      onChange={(e) =>
                        updateStatic(staticRoutes.map((x) => (x.id === r.id ? { ...x, enabled: e.target.checked } : x)))
                      }
                      className="accent-emerald-500"
                    />
                  </td>
                  <td className="py-2 px-3 text-white">{r.name}</td>
                  <td className="py-2 px-3 font-mono text-sky-300">{r.network}</td>
                  <td className="py-2 px-3 font-mono text-amber-300">{r.gateway || '—'}</td>
                  <td className="py-2 px-3 font-mono text-emerald-300">{r.interface}</td>
                  <td className="py-2 px-3 font-mono text-slate-400">{r.metric}</td>
                  <td className="py-2 px-3 text-right">
                    <button
                      type="button"
                      onClick={() => updateStatic(staticRoutes.filter((x) => x.id !== r.id))}
                      className="text-rose-400 hover:text-rose-300"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {showWizard && (
        <RoutingWizardModal
          lang={lang}
          config={config}
          initialMode="static_route"
          onClose={() => setShowWizard(false)}
          onApplySmartRule={(rule) => {
            if (!config.vpn) return;
            onChange({
              ...config,
              vpn: {
                ...config.vpn,
                smartRouting: {
                  ...config.vpn.smartRouting,
                  rules: [...(config.vpn.smartRouting.rules || []), rule],
                },
              },
            });
          }}
          onApplyStaticRoute={(route) => updateStatic([...staticRoutes, route])}
        />
      )}
    </div>
  );
};
