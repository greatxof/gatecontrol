import React, { useCallback, useEffect, useState } from 'react';
import { Gauge, Activity, Plus, Trash2, RefreshCw, RotateCcw } from 'lucide-react';
import { api } from '../api';
import {
  AccountingConfig,
  AccountingUsageResponse,
  GatewayConfig,
  Lang,
  QoSConfig,
  QoSRule,
  QoSStatusResponse,
} from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
}

const formatBytes = (bytes: number): string => {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
};

export const QoSAccountingTab: React.FC<Props> = ({ lang, config, onChange }) => {
  const [subTab, setSubTab] = useState<'qos' | 'accounting'>('qos');
  const [qosStatus, setQosStatus] = useState<QoSStatusResponse | null>(null);
  const [usage, setUsage] = useState<AccountingUsageResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState('');

  // New QoS rule form
  const [ruleName, setRuleName] = useState('');
  const [ruleGroup, setRuleGroup] = useState('');
  const [ruleIpGroup, setRuleIpGroup] = useState('');
  const [ruleService, setRuleService] = useState('');
  const [ruleApp, setRuleApp] = useState('');
  const [rulePrio, setRulePrio] = useState(2);
  const [ruleGuar, setRuleGuar] = useState(2000);
  const [ruleCeil, setRuleCeil] = useState(20000);
  const [ruleMarkHex, setRuleMarkHex] = useState('');

  const qos: QoSConfig = config.qos || {
    enabled: false,
    uploadMbps: 100,
    downloadMbps: 100,
    wanLimits: [],
    rules: [],
  };

  const accounting: AccountingConfig = config.accounting || {
    enabled: false,
    resetDayOfMonth: 1,
    pollIntervalSec: 30,
    quotaAction: 'throttle',
    quotaThrottleKbps: 512,
  };

  const updateQoS = (patch: Partial<QoSConfig>) => {
    onChange({ ...config, qos: { ...qos, ...patch } });
  };

  const updateAccounting = (patch: Partial<AccountingConfig>) => {
    onChange({ ...config, accounting: { ...accounting, ...patch } });
  };

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setErr('');
    try {
      const [qRes, aRes] = await Promise.all([api.getQoSStatus(), api.getAccountingUsage()]);
      setQosStatus(qRes);
      setUsage(aRes);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load QoS/Accounting status');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const addRule = (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    if (!ruleName.trim()) return;
    let parsedMark: number | undefined;
    if (ruleMarkHex.trim()) {
      const val = Number.parseInt(ruleMarkHex.trim(), 16);
      if (Number.isNaN(val) || val < 0x10000 || val > 0x10ffe || val === 0x29a) {
        setErr(
          lang === 'ru'
            ? 'PacketMark должен быть в диапазоне 0x10000..0x10FFE (нельзя 0x29a)'
            : 'PacketMark must be in 0x10000..0x10FFE (cannot collide with 0x29a)'
        );
        return;
      }
      parsedMark = val;
    }
    const nextOrder = (qos.rules || []).reduce((m, r) => Math.max(m, r.order), 0) + 1;
    const newRule: QoSRule = {
      id: `qos_${Date.now()}`,
      order: nextOrder,
      name: ruleName.trim(),
      enabled: true,
      sourceGroups: ruleGroup ? [ruleGroup] : [],
      ipGroups: ruleIpGroup ? [ruleIpGroup] : [],
      services: ruleService ? [ruleService] : [],
      appIds: ruleApp ? [ruleApp] : [],
      priority: rulePrio,
      guaranteedKbps: ruleGuar,
      ceilingKbps: ruleCeil,
      packetMark: parsedMark,
    };
    updateQoS({ rules: [...(qos.rules || []), newRule] });
    setRuleName('');
    setRuleMarkHex('');
  };

  const toggleRule = (id: string) => {
    updateQoS({
      rules: (qos.rules || []).map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r)),
    });
  };

  const deleteRule = (id: string) => {
    updateQoS({
      rules: (qos.rules || []).filter((r) => r.id !== id),
    });
  };

  const handleResetUsage = async (scope: 'daily' | 'all') => {
    setErr('');
    try {
      const res = await api.resetAccounting(scope);
      setUsage(res);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Reset error');
    }
  };

  return (
    <div className="space-y-4">
      {err && (
        <div className="bg-rose-950/80 border border-rose-700 text-rose-200 text-xs px-3 py-2 rounded">{err}</div>
      )}

      {/* Sub-tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2">
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => setSubTab('qos')}
            className={`px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5 ${
              subTab === 'qos'
                ? 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/40'
                : 'text-slate-400 hover:text-white hover:bg-slate-800'
            }`}
          >
            <Gauge className="w-3.5 h-3.5" />
            {lang === 'ru' ? 'Управление полосой QoS' : 'Bandwidth Control (QoS)'}
          </button>
          <button
            type="button"
            onClick={() => setSubTab('accounting')}
            className={`px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5 ${
              subTab === 'accounting'
                ? 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/40'
                : 'text-slate-400 hover:text-white hover:bg-slate-800'
            }`}
          >
            <Activity className="w-3.5 h-3.5" />
            {lang === 'ru' ? 'Учёт трафика и квоты' : 'Traffic Accounting & Quotas'}
          </button>
        </div>

        <button
          type="button"
          onClick={loadStatus}
          className="inline-flex items-center gap-1.5 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1.5 rounded"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          {lang === 'ru' ? 'Обновить' : 'Refresh'}
        </button>
      </div>

      {subTab === 'qos' && (
        <div className="space-y-4">
          {/* Global QoS Settings */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  {lang === 'ru' ? 'Шейпинг трафика (tc HTB + fq_codel)' : 'Traffic Shaping (tc HTB + fq_codel)'}
                </h3>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  {lang === 'ru'
                    ? 'Использует диапазон марок 0x10000–0x10FFE (без пересечения с routing-mark 0x29a Mihomo).'
                    : 'Uses fwmark range 0x10000–0x10FFE (disjoint from Mihomo routing-mark 0x29a).'}
                </p>
              </div>
              <label className="flex items-center gap-2 text-xs">
                <span>{lang === 'ru' ? 'Включить QoS' : 'Enable QoS'}</span>
                <input
                  type="checkbox"
                  checked={qos.enabled}
                  onChange={(e) => updateQoS({ enabled: e.target.checked })}
                  className="accent-emerald-500"
                />
              </label>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'Исходящий канал WAN (Upload Mbps)' : 'Default WAN Upload (Mbps)'}
                </label>
                <input
                  type="number"
                  min={1}
                  value={qos.uploadMbps}
                  onChange={(e) => updateQoS({ uploadMbps: Number(e.target.value) })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'Входящий канал WAN (Download Mbps)' : 'Default WAN Download (Mbps)'}
                </label>
                <input
                  type="number"
                  min={1}
                  value={qos.downloadMbps}
                  onChange={(e) => updateQoS({ downloadMbps: Number(e.target.value) })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>
          </div>

          {/* QoS Rules */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              {lang === 'ru' ? 'Упорядоченные правила QoS' : 'Ordered QoS Rules'}
            </h3>

            <form onSubmit={addRule} className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2 text-xs">
              <input
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                placeholder={lang === 'ru' ? 'Название (VoIP)' : 'Name (VoIP)'}
                required
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5"
              />
              <select
                value={ruleGroup}
                onChange={(e) => setRuleGroup(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5"
              >
                <option value="">{lang === 'ru' ? 'Любая группа' : 'Any group'}</option>
                {(config.groups || []).map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
              <select
                value={ruleIpGroup}
                onChange={(e) => setRuleIpGroup(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5"
              >
                <option value="">{lang === 'ru' ? 'Любая IP-группа' : 'Any IP group'}</option>
                {(config.definitions?.ipGroups || []).map((ig) => (
                  <option key={ig.id} value={ig.id}>
                    {ig.name}
                  </option>
                ))}
              </select>
              <select
                value={ruleService}
                onChange={(e) => setRuleService(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5"
              >
                <option value="">{lang === 'ru' ? 'Любой сервис' : 'Any service'}</option>
                {(config.definitions?.services || []).map((s) => (
                  <option key={s.id} value={s.name}>
                    {s.name}
                  </option>
                ))}
              </select>
              <select
                value={ruleApp}
                onChange={(e) => setRuleApp(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5"
              >
                <option value="">{lang === 'ru' ? 'Любое L7 прил.' : 'Any L7 app'}</option>
                <option value="BitTorrent">BitTorrent</option>
                <option value="AnyDesk">AnyDesk</option>
                <option value="TeamViewer">TeamViewer</option>
                <option value="RustDesk">RustDesk</option>
              </select>
              <select
                value={rulePrio}
                onChange={(e) => setRulePrio(Number(e.target.value))}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5"
              >
                <option value={1}>Prio 1 (High)</option>
                <option value={2}>Prio 2 (Normal)</option>
                <option value={3}>Prio 3 (Low)</option>
                <option value={4}>Prio 4 (Bulk)</option>
              </select>
              <div className="flex gap-1">
                <input
                  type="number"
                  min={64}
                  value={ruleGuar}
                  onChange={(e) => setRuleGuar(Number(e.target.value))}
                  title="Guaranteed Kbps"
                  placeholder="Min Kbps"
                  className="w-1/2 bg-slate-950 border border-slate-800 rounded px-1.5 py-1.5 font-mono"
                />
                <input
                  type="number"
                  min={64}
                  value={ruleCeil}
                  onChange={(e) => setRuleCeil(Number(e.target.value))}
                  title="Ceiling Kbps"
                  placeholder="Max Kbps"
                  className="w-1/2 bg-slate-950 border border-slate-800 rounded px-1.5 py-1.5 font-mono"
                />
              </div>
              <button
                type="submit"
                className="bg-emerald-600 hover:bg-emerald-500 text-white rounded px-3 py-1.5 font-medium inline-flex items-center justify-center gap-1"
              >
                <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить' : 'Add'}
              </button>
            </form>

            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="text-left py-2">#</th>
                    <th className="text-left py-2">{lang === 'ru' ? 'Правило' : 'Rule'}</th>
                    <th className="text-left py-2">{lang === 'ru' ? 'Критерии' : 'Match'}</th>
                    <th className="text-left py-2">{lang === 'ru' ? 'Приоритет' : 'Prio'}</th>
                    <th className="text-left py-2">{lang === 'ru' ? 'Гарантия / Потолок' : 'Guar / Ceil'}</th>
                    <th className="text-left py-2">{lang === 'ru' ? 'Статус' : 'Status'}</th>
                    <th className="text-right py-2">{lang === 'ru' ? 'Действия' : 'Actions'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {(qos.rules || []).length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-4 text-center text-slate-500">
                        {lang === 'ru' ? 'Правила QoS не настроены' : 'No QoS rules configured'}
                      </td>
                    </tr>
                  ) : (
                    (qos.rules || []).map((r) => (
                      <tr key={r.id}>
                        <td className="py-2 font-mono text-slate-400">{r.order}</td>
                        <td className="py-2 font-medium text-white">{r.name}</td>
                        <td className="py-2 text-slate-400">
                          {[...(r.sourceGroups || []), ...(r.ipGroups || []), ...(r.services || []), ...(r.appIds || [])].join(
                            ', '
                          ) || 'any'}
                        </td>
                        <td className="py-2 font-mono">P{r.priority}</td>
                        <td className="py-2 font-mono text-emerald-300">
                          {r.guaranteedKbps} / {r.ceilingKbps} Kbps
                        </td>
                        <td className="py-2">
                          <button
                            type="button"
                            onClick={() => toggleRule(r.id)}
                            className={`px-2 py-0.5 rounded text-[11px] ${
                              r.enabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-400'
                            }`}
                          >
                            {r.enabled ? 'ON' : 'OFF'}
                          </button>
                        </td>
                        <td className="py-2 text-right">
                          <button
                            type="button"
                            onClick={() => deleteRule(r.id)}
                            className="text-rose-400 hover:text-rose-300"
                          >
                            <Trash2 className="w-3.5 h-3.5 inline" />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Live HTB Class Stats & tc Preview */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                {lang === 'ru' ? 'Классы HTB (Live)' : 'HTB Class Stats'}
              </h3>
              <div className="overflow-x-auto max-h-60">
                <table className="w-full text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="text-left py-1.5">Iface / Class</th>
                      <th className="text-left py-1.5">Rate / Ceil</th>
                      <th className="text-right py-1.5">Bytes</th>
                      <th className="text-right py-1.5">Drops</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {(qosStatus?.stats || []).length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-3 text-center text-slate-500">
                          {lang === 'ru' ? 'Нет активных классов tc' : 'No active tc classes'}
                        </td>
                      </tr>
                    ) : (
                      (qosStatus?.stats || []).map((st, idx) => (
                        <tr key={`${st.interface}-${st.classId}-${idx}`}>
                          <td className="py-1.5 font-mono text-emerald-300">
                            {st.interface} {st.classId}
                          </td>
                          <td className="py-1.5 font-mono text-slate-300">
                            {st.rate || '-'} / {st.ceil || '-'}
                          </td>
                          <td className="py-1.5 text-right font-mono">{formatBytes(st.bytes)}</td>
                          <td className="py-1.5 text-right font-mono text-amber-300">{st.drops}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                {lang === 'ru' ? 'Предпросмотр команд tc' : 'Compiled tc Commands Preview'}
              </h3>
              <pre className="bg-slate-950 border border-slate-800 rounded p-3 text-[11px] font-mono text-emerald-300 overflow-x-auto max-h-60">
                {qosStatus?.plan?.script || '# tc disabled'}
              </pre>
            </div>
          </div>
        </div>
      )}

      {subTab === 'accounting' && (
        <div className="space-y-4">
          {/* Accounting Settings */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                {lang === 'ru' ? 'Настройки учёта трафика и квот QuotaGB' : 'Traffic Accounting & QuotaGB Settings'}
              </h3>
              <div className="flex items-center gap-3">
                <label className="flex items-center gap-2 text-xs">
                  <span>{lang === 'ru' ? 'Включить учёт' : 'Enable Accounting'}</span>
                  <input
                    type="checkbox"
                    checked={accounting.enabled}
                    onChange={(e) => updateAccounting({ enabled: e.target.checked })}
                    className="accent-emerald-500"
                  />
                </label>
                <button
                  type="button"
                  onClick={() => handleResetUsage('all')}
                  className="inline-flex items-center gap-1 text-xs bg-rose-900/50 hover:bg-rose-800/60 border border-rose-700/60 text-rose-200 px-2.5 py-1 rounded"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  {lang === 'ru' ? 'Сбросить счётчики' : 'Reset Counters'}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'День сброса (1–28)' : 'Reset Day (1–28)'}
                </label>
                <input
                  type="number"
                  min={1}
                  max={28}
                  value={accounting.resetDayOfMonth}
                  onChange={(e) => updateAccounting({ resetDayOfMonth: Number(e.target.value) })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'Интервал опроса (сек)' : 'Poll Interval (sec)'}
                </label>
                <input
                  type="number"
                  min={5}
                  max={3600}
                  value={accounting.pollIntervalSec}
                  onChange={(e) => updateAccounting({ pollIntervalSec: Number(e.target.value) })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'Действие при квоте' : 'Quota Action'}
                </label>
                <select
                  value={accounting.quotaAction}
                  onChange={(e) => updateAccounting({ quotaAction: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
                >
                  <option value="throttle">{lang === 'ru' ? 'Ограничить (throttle)' : 'Throttle (tc 1:999)'}</option>
                  <option value="block">{lang === 'ru' ? 'Заблокировать (block)' : 'Block (nft drop)'}</option>
                  <option value="log_only">{lang === 'ru' ? 'Только журнал (log_only)' : 'Log Only'}</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'Скорость throttle (Kbps)' : 'Throttle Speed (Kbps)'}
                </label>
                <input
                  type="number"
                  min={64}
                  value={accounting.quotaThrottleKbps}
                  onChange={(e) => updateAccounting({ quotaThrottleKbps: Number(e.target.value) })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>
          </div>

          {/* KPI Summary */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400">{lang === 'ru' ? 'Всего за месяц' : 'Monthly Total'}</div>
              <div className="text-lg font-bold font-mono text-emerald-300 mt-0.5">
                {formatBytes(usage?.totalMonthlyBytes || 0)}
              </div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400">{lang === 'ru' ? 'Активных хостов' : 'Tracked Hosts'}</div>
              <div className="text-lg font-bold font-mono text-white mt-0.5">{usage?.hosts?.length || 0}</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400">{lang === 'ru' ? 'Превысили квоту' : 'Quota Exceeded'}</div>
              <div className="text-lg font-bold font-mono text-rose-400 mt-0.5">{usage?.exceededCount || 0}</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400">{lang === 'ru' ? 'Расчётный цикл' : 'Billing Cycle'}</div>
              <div className="text-sm font-mono text-slate-200 mt-1">{usage?.lastResetKey || '-'}</div>
            </div>
          </div>

          {/* Usage Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
              {lang === 'ru' ? 'Потребление трафика по пользователям и хостам' : 'Per-User & Host Traffic Usage'}
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="text-left py-2">IP</th>
                    <th className="text-left py-2">{lang === 'ru' ? 'Пользователь' : 'User'}</th>
                    <th className="text-right py-2">{lang === 'ru' ? 'За день' : 'Daily'}</th>
                    <th className="text-right py-2">{lang === 'ru' ? 'За месяц' : 'Monthly'}</th>
                    <th className="text-right py-2">{lang === 'ru' ? 'Квота' : 'Quota'}</th>
                    <th className="text-left py-2 pl-4">{lang === 'ru' ? 'Использование' : 'Usage %'}</th>
                    <th className="text-right py-2">{lang === 'ru' ? 'Статус' : 'Status'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {(usage?.hosts || []).length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-4 text-center text-slate-500">
                        {lang === 'ru' ? 'Данных по трафику пока нет' : 'No traffic recorded yet'}
                      </td>
                    </tr>
                  ) : (
                    (usage?.hosts || []).map((h) => (
                      <tr key={h.ip}>
                        <td className="py-2 font-mono text-emerald-300">{h.ip}</td>
                        <td className="py-2 text-white">{h.username || '-'}</td>
                        <td className="py-2 text-right font-mono text-slate-300">
                          {formatBytes(h.dailyRx + h.dailyTx)}
                        </td>
                        <td className="py-2 text-right font-mono text-white">{formatBytes(h.monthlyTotal)}</td>
                        <td className="py-2 text-right font-mono">{h.quotaGb > 0 ? `${h.quotaGb} GB` : '∞'}</td>
                        <td className="py-2 pl-4 w-40">
                          {h.quotaGb > 0 ? (
                            <div className="flex items-center gap-2">
                              <div className="flex-1 h-1.5 bg-slate-800 rounded overflow-hidden">
                                <div
                                  className={`h-full ${h.exceeded ? 'bg-rose-500' : 'bg-emerald-500'}`}
                                  style={{ width: `${Math.min(100, h.percentUsed)}%` }}
                                />
                              </div>
                              <span className="font-mono text-[11px] w-12 text-right">{h.percentUsed}%</span>
                            </div>
                          ) : (
                            <span className="text-slate-500">—</span>
                          )}
                        </td>
                        <td className="py-2 text-right">
                          {h.exceeded ? (
                            <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 text-[11px]">
                              {h.action || 'exceeded'}
                            </span>
                          ) : (
                            <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 text-[11px]">
                              OK
                            </span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
