import React, { useEffect, useState } from 'react';
import { ArrowUp, ArrowDown, Plus, Trash2, Edit3, CheckCircle2, XCircle, Play, RotateCcw } from 'lucide-react';
import { api } from '../api';
import { FirewallRule, GatewayConfig, Lang, PacketTestResult, RuleCounter, TransactionState } from '../types';
import { t } from '../i18n';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
  onApplied?: (nextCfg: GatewayConfig, tx: TransactionState) => void;
}

const emptyRule = (order: number): FirewallRule => ({
  id: `rule_${Date.now()}`,
  name: 'Новое правило',
  enabled: true,
  order,
  source: 'LAN',
  destination: 'WAN',
  service: 'HTTP/HTTPS',
  action: 'allow',
  nat: 'masquerade',
  natTarget: '',
  log: false,
  comment: '',
});

export const FirewallTab: React.FC<Props> = ({ lang, config, onChange, onApplied }) => {
  const [editing, setEditing] = useState<FirewallRule | null>(null);
  const [isNew, setIsNew] = useState(false);
  const [counters, setCounters] = useState<Record<string, RuleCounter>>({});
  const [resetting, setResetting] = useState(false);
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false);
  const [testOpen, setTestOpen] = useState(false);
  const [testSrcIp, setTestSrcIp] = useState('192.168.10.25');
  const [testDstIp, setTestDstIp] = useState('1.1.1.1');
  const [testSrcZone, setTestSrcZone] = useState('LAN');
  const [testDstZone, setTestDstZone] = useState('WAN');
  const [testProto, setTestProto] = useState('tcp');
  const [testPort, setTestPort] = useState(443);
  const [testResult, setTestResult] = useState<PacketTestResult | null>(null);

  useEffect(() => {
    api.getFirewallCounters().then((r) => setCounters(r.counters || {})).catch(() => {});
  }, [config.firewall.rules]);

  const rules = [...config.firewall.rules].sort((a, b) => a.order - b.order);
  const timeIntervals = config.definitions?.timeIntervals || [];
  const ipGroups = config.definitions?.ipGroups || [];

  const commitRules = (nextRules: FirewallRule[]) => {
    const normalized = nextRules.map((r, i) => ({ ...r, order: i + 1 }));
    onChange({
      ...config,
      firewall: { ...config.firewall, rules: normalized },
    });
  };

  const toggleRule = (id: string) => {
    commitRules(rules.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r)));
  };

  const moveRule = (idx: number, dir: -1 | 1) => {
    const target = idx + dir;
    if (target < 0 || target >= rules.length) return;
    const copy = [...rules];
    [copy[idx], copy[target]] = [copy[target], copy[idx]];
    commitRules(copy);
  };

  const deleteRule = (id: string) => {
    commitRules(rules.filter((r) => r.id !== id));
  };

  const saveModal = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    if (isNew) {
      commitRules([...rules, editing]);
    } else {
      commitRules(rules.map((r) => (r.id === editing.id ? editing : r)));
    }
    setEditing(null);
  };

  const runPacketTest = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await api.testFirewallRule({
      srcIp: testSrcIp.trim(),
      dstIp: testDstIp.trim(),
      srcZone: testSrcZone,
      dstZone: testDstZone,
      protocol: testProto,
      dstPort: testPort,
    });
    setTestResult(res.result);
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold text-white">
            {lang === 'ru' ? 'Правила трафика и NAT (Traffic Rules)' : 'Traffic Rules & NAT'}
          </h2>
          <p className="text-xs text-slate-400">
            {lang === 'ru'
              ? 'Правила выполняются сверху вниз до первого совпадения (стиль Kerio Control).'
              : 'Rules are evaluated top-down until first match (Kerio Control style).'}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setResetConfirmOpen(true)}
            className="inline-flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-amber-300 text-xs font-medium px-3 py-1.5 rounded border border-slate-700"
          >
            <RotateCcw className="w-3.5 h-3.5" /> {t(lang, 'resetSafeFirewallBtn')}
          </button>
          <button
            type="button"
            onClick={() => {
              setTestResult(null);
              setTestOpen(true);
            }}
            className="inline-flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium px-3 py-1.5 rounded border border-slate-700"
          >
            <Play className="w-3.5 h-3.5 text-sky-400" /> {lang === 'ru' ? 'Проверить правила' : 'Test Rules'}
          </button>
          <button
            onClick={() => {
              setIsNew(true);
              setEditing(emptyRule(rules.length + 1));
            }}
            className="inline-flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium px-3 py-1.5 rounded"
          >
            <Plus className="w-3.5 h-3.5" /> {t(lang, 'addRule')}
          </button>
        </div>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-lg overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 px-2 w-8 text-center">#</th>
              <th className="py-2 px-2 w-10 text-center">Вкл</th>
              <th className="py-2 px-3">Название</th>
              <th className="py-2 px-3">Источник</th>
              <th className="py-2 px-3">Назначение</th>
              <th className="py-2 px-3">Служба</th>
              <th className="py-2 px-3">Действие</th>
              <th className="py-2 px-3">NAT</th>
              <th className="py-2 px-3">Использование</th>
              <th className="py-2 px-2 text-right">Операции</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {rules.map((r, idx) => (
              <tr key={r.id} className={`hover:bg-slate-800/40 ${!r.enabled ? 'opacity-50' : ''}`}>
                <td className="py-2 px-2 text-center font-mono text-slate-500">{idx + 1}</td>
                <td className="py-2 px-2 text-center">
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={() => toggleRule(r.id)}
                    className="accent-emerald-500 cursor-pointer"
                  />
                </td>
                <td className="py-2 px-3">
                  <div className="font-medium text-slate-100">{r.name}</div>
                  {r.comment && <div className="text-[11px] text-slate-500 truncate max-w-xs">{r.comment}</div>}
                </td>
                <td className="py-2 px-3 font-mono text-sky-300">{r.source}</td>
                <td className="py-2 px-3 font-mono text-amber-300">{r.destination}</td>
                <td className="py-2 px-3 font-mono text-slate-200">{r.service}</td>
                <td className="py-2 px-3">
                  {r.action === 'allow' ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-semibold">
                      <CheckCircle2 className="w-3 h-3" /> ALLOW
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-semibold">
                      <XCircle className="w-3 h-3" /> {r.action.toUpperCase()}
                    </span>
                  )}
                </td>
                <td className="py-2 px-3 font-mono text-[11px] text-slate-300">
                  {r.nat === 'dnat' ? `DNAT -> ${r.natTarget}` : r.nat.toUpperCase()}
                </td>
                <td className="py-2 px-3 text-[11px] text-slate-400 font-mono">
                  {counters[r.id] ? `${counters[r.id].packets} pkts · ${counters[r.id].lastUsed}` : '—'}
                </td>
                <td className="py-2 px-2 text-right whitespace-nowrap">
                  <button onClick={() => moveRule(idx, -1)} className="p-1 text-slate-400 hover:text-white" title="Вверх">
                    <ArrowUp className="w-3.5 h-3.5" />
                  </button>
                  <button onClick={() => moveRule(idx, 1)} className="p-1 text-slate-400 hover:text-white" title="Вниз">
                    <ArrowDown className="w-3.5 h-3.5" />
                  </button>
                  <button
                    onClick={() => {
                      setIsNew(false);
                      setEditing({ ...r });
                    }}
                    className="p-1 text-sky-400 hover:text-sky-300"
                    title="Редактировать"
                  >
                    <Edit3 className="w-3.5 h-3.5" />
                  </button>
                  <button onClick={() => deleteRule(r.id)} className="p-1 text-rose-400 hover:text-rose-300" title="Удалить">
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {editing && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
          <form onSubmit={saveModal} className="bg-slate-900 border border-slate-700 rounded-lg w-full max-w-lg p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              {isNew ? t(lang, 'addRule') : 'Редактирование правила'}
            </h3>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="col-span-2">
                <label className="block text-slate-400 mb-1">Название</label>
                <input
                  value={editing.name}
                  onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                  required
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Источник (LAN / WAN / @ipgroup: / CIDR)</label>
                <input
                  value={editing.source}
                  onChange={(e) => setEditing({ ...editing, source: e.target.value })}
                  list="gc-ipgroups-list"
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                />
                <datalist id="gc-ipgroups-list">
                  <option value="LAN" />
                  <option value="WAN" />
                  <option value="any" />
                  {ipGroups.map((g) => (
                    <option key={g.id} value={`@ipgroup:${g.id}`}>{g.name}</option>
                  ))}
                </datalist>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Назначение (WAN / LAN / FIREWALL / IP)</label>
                <input
                  value={editing.destination}
                  onChange={(e) => setEditing({ ...editing, destination: e.target.value })}
                  list="gc-dst-list"
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                />
                <datalist id="gc-dst-list">
                  <option value="WAN" />
                  <option value="LAN" />
                  <option value="FIREWALL" />
                  <option value="any" />
                </datalist>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Служба (HTTP/HTTPS, DNS, tcp:3389, any)</label>
                <input
                  value={editing.service}
                  onChange={(e) => setEditing({ ...editing, service: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Интервал времени</label>
                <select
                  value={editing.timeIntervalId || ''}
                  onChange={(e) => setEditing({ ...editing, timeIntervalId: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                >
                  <option value="">Всегда (24/7)</option>
                  {timeIntervals.map((ti) => (
                    <option key={ti.id} value={ti.id}>
                      {ti.name} ({ti.startTime}–{ti.endTime})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Действие</label>
                <select
                  value={editing.action}
                  onChange={(e) => setEditing({ ...editing, action: e.target.value as FirewallRule['action'] })}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                >
                  <option value="allow">ALLOW (Разрешить)</option>
                  <option value="drop">DROP (Тихо отбросить)</option>
                  <option value="reject">REJECT (Отклонить)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">NAT</label>
                <select
                  value={editing.nat}
                  onChange={(e) => setEditing({ ...editing, nat: e.target.value as FirewallRule['nat'] })}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                >
                  <option value="none">NONE</option>
                  <option value="masquerade">MASQUERADE (Выход в WAN)</option>
                  <option value="dnat">DNAT (Проброс порта)</option>
                </select>
              </div>
              {editing.nat === 'dnat' && (
                <div>
                  <label className="block text-slate-400 mb-1">DNAT Цель (IP:Port)</label>
                  <input
                    value={editing.natTarget}
                    onChange={(e) => setEditing({ ...editing, natTarget: e.target.value })}
                    placeholder="192.168.10.50:8080"
                    className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                  />
                </div>
              )}
              <div className="col-span-2">
                <label className="block text-slate-400 mb-1">Комментарий</label>
                <input
                  value={editing.comment}
                  onChange={(e) => setEditing({ ...editing, comment: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="px-3 py-1.5 rounded border border-slate-700 text-xs text-slate-300 hover:bg-slate-800"
              >
                {t(lang, 'cancel')}
              </button>
              <button
                type="submit"
                className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white"
              >
                {t(lang, 'saveRule')}
              </button>
            </div>
          </form>
        </div>
      )}
      {testOpen && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
          <form onSubmit={runPacketTest} className="bg-slate-900 border border-slate-700 rounded-lg w-full max-w-md p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-white">
              {lang === 'ru' ? 'Тестер правил трафика (Packet Simulator)' : 'Traffic Rule Tester'}
            </h3>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-slate-400 mb-1">Source IP</label>
                <input value={testSrcIp} onChange={(e) => setTestSrcIp(e.target.value)} className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono" />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Source Zone</label>
                <select value={testSrcZone} onChange={(e) => setTestSrcZone(e.target.value)} className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white">
                  <option value="LAN">LAN</option>
                  <option value="WAN">WAN</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Destination IP</label>
                <input value={testDstIp} onChange={(e) => setTestDstIp(e.target.value)} className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono" />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Destination Zone</label>
                <select value={testDstZone} onChange={(e) => setTestDstZone(e.target.value)} className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white">
                  <option value="WAN">WAN</option>
                  <option value="LAN">LAN</option>
                  <option value="FIREWALL">FIREWALL (Брандмауэр)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Protocol</label>
                <select value={testProto} onChange={(e) => setTestProto(e.target.value)} className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white">
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                  <option value="icmp">ICMP</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Dst Port</label>
                <input type="number" value={testPort} onChange={(e) => setTestPort(Number(e.target.value))} className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono" />
              </div>
            </div>
            {testResult && (
              <div className={`p-3 rounded border ${testResult.action === 'allow' ? 'bg-emerald-950/50 border-emerald-700 text-emerald-200' : 'bg-rose-950/50 border-rose-700 text-rose-200'}`}>
                <div className="font-semibold">
                  {testResult.action.toUpperCase()} {testResult.ruleName ? `(${testResult.ruleName})` : ''}
                </div>
                <div className="text-[11px] opacity-85 mt-0.5">{testResult.explanation}</div>
              </div>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setTestOpen(false)} className="px-3 py-1.5 rounded border border-slate-700 text-slate-300">
                {t(lang, 'cancel')}
              </button>
              <button type="submit" className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-medium">
                {lang === 'ru' ? 'Проверить' : 'Test'}
              </button>
            </div>
          </form>
        </div>
      )}

      {resetConfirmOpen && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-700 rounded-lg max-w-md w-full p-5 space-y-4 text-xs">
            <h3 className="text-sm font-semibold text-white">
              {t(lang, 'resetSafeFirewallBtn')}
            </h3>
            <p className="text-slate-300 leading-relaxed">
              {lang === 'ru'
                ? 'Текущие правила фаервола будут заменены на безопасный стартовый пресет (LAN → WAN разрешён, WAN → LAN и WAN → шлюз заблокированы, к шлюзу из LAN открыты только Web UI, Портал, DNS, DHCP, ICMP). Изменения применятся через Safe-Apply 60s.'
                : 'Current firewall rules will be replaced with the safe starter preset (LAN → WAN allowed, WAN → LAN and WAN → Gateway dropped, only Web UI, Portal, DNS, DHCP, ICMP open from LAN). Applied via Safe-Apply 60s.'}
            </p>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setResetConfirmOpen(false)}
                className="px-3 py-1.5 rounded border border-slate-700 text-slate-300"
              >
                {t(lang, 'cancel')}
              </button>
              <button
                type="button"
                disabled={resetting}
                onClick={async () => {
                  setResetting(true);
                  try {
                    const res = await api.resetFirewallDefaults();
                    if (onApplied) {
                      onApplied(res.config, res.transaction);
                    } else {
                      onChange(res.config);
                    }
                    setResetConfirmOpen(false);
                  } finally {
                    setResetting(false);
                  }
                }}
                className="px-3 py-1.5 rounded bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white font-medium"
              >
                {resetting ? '...' : lang === 'ru' ? 'Подтвердить сброс' : 'Confirm Reset'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
