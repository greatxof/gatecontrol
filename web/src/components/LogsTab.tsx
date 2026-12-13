import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Search, ScrollText } from 'lucide-react';
import { api } from '../api';
import { Lang, SecurityEvent } from '../types';

interface Props {
  lang: Lang;
}

const CATEGORIES = [
  { id: '', ru: 'Все', en: 'All' },
  { id: 'appcontrol', ru: 'L7 AppControl', en: 'L7 AppControl' },
  { id: 'content_filter', ru: 'Веб-фильтр', en: 'Web Filter' },
  { id: 'antivirus', ru: 'ClamAV', en: 'ClamAV' },
  { id: 'ips', ru: 'IPS / Угрозы', en: 'IPS / Threats' },
  { id: 'qos', ru: 'QoS', en: 'QoS' },
  { id: 'accounting', ru: 'Трафик / Квоты', en: 'Accounting / Quotas' },
  { id: 'portal', ru: 'Captive Portal', en: 'Captive Portal' },
  { id: 'config', ru: 'Safe-Apply', en: 'Safe-Apply' },
  { id: 'network', ru: 'Сеть / Multi-WAN', en: 'Network / Multi-WAN' },
  { id: 'backup', ru: 'Бэкапы', en: 'Backups' },
];

const WINDOWS = [
  { id: '15m', label: '15m' },
  { id: '1h', label: '1h' },
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
  { id: '', label: 'All' },
];

export const LogsTab: React.FC<Props> = ({ lang }) => {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [typeFilter, setTypeFilter] = useState('');
  const [timeWindow, setTimeWindow] = useState('24h');
  const [ipFilter, setIpFilter] = useState('');
  const [search, setSearch] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const fetchEvents = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.listEvents({
        type: typeFilter || undefined,
        ip: ipFilter.trim() || undefined,
        q: search.trim() || undefined,
        from: timeWindow || undefined,
        limit: 200,
      });
      setEvents(res.events || []);
      setCounts(res.counts || {});
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load events');
    } finally {
      setLoading(false);
    }
  }, [typeFilter, ipFilter, search, timeWindow]);

  useEffect(() => {
    fetchEvents();
  }, [fetchEvents]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = window.setInterval(fetchEvents, 3000);
    return () => window.clearInterval(id);
  }, [autoRefresh, fetchEvents]);

  const severityBadge = (sev: SecurityEvent['severity']) => {
    switch (sev) {
      case 'block':
        return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
      case 'error':
        return 'bg-red-500/20 text-red-300 border-red-500/40';
      case 'warn':
        return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
      default:
        return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <ScrollText className="w-4 h-4 text-emerald-400" />
            {lang === 'ru' ? 'Журнал событий безопасности и аудита' : 'Security & Audit Event Log'}
          </h3>
          <div className="flex items-center gap-3 text-xs">
            <label className="flex items-center gap-1.5 text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
                className="accent-emerald-500"
              />
              {lang === 'ru' ? 'Автообновление (3с)' : 'Auto-refresh (3s)'}
            </label>
            <button
              type="button"
              onClick={fetchEvents}
              className="inline-flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1 rounded"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              {lang === 'ru' ? 'Обновить' : 'Refresh'}
            </button>
          </div>
        </div>

        {/* Category pills */}
        <div className="flex flex-wrap gap-1.5 text-xs">
          {CATEGORIES.map((cat) => {
            const active = typeFilter === cat.id;
            const count = cat.id ? counts[cat.id] || 0 : Object.values(counts).reduce((a, b) => a + b, 0);
            return (
              <button
                key={cat.id || 'all'}
                type="button"
                onClick={() => setTypeFilter(cat.id)}
                className={`px-2.5 py-1 rounded border transition ${
                  active
                    ? 'bg-emerald-600/25 border-emerald-500/50 text-emerald-200'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {lang === 'ru' ? cat.ru : cat.en} <span className="font-mono text-[10px] opacity-75">({count})</span>
              </button>
            );
          })}
        </div>

        {/* Filter bar */}
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="relative flex-1 min-w-[180px]">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={lang === 'ru' ? 'Поиск по сообщению, цели, пользователю...' : 'Search message, target, user...'}
              className="w-full bg-slate-950 border border-slate-700 rounded pl-8 pr-2.5 py-1.5 text-white"
            />
          </div>
          <input
            value={ipFilter}
            onChange={(e) => setIpFilter(e.target.value)}
            placeholder={lang === 'ru' ? 'Фильтр по IP (напр. 192.168.10.50)' : 'Filter by IP'}
            className="w-48 bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
          />
          <select
            value={timeWindow}
            onChange={(e) => setTimeWindow(e.target.value)}
            className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
          >
            {WINDOWS.map((w) => (
              <option key={w.id || 'all'} value={w.id}>
                {w.id === '' ? (lang === 'ru' ? 'За всё время' : 'All time') : `${lang === 'ru' ? 'За' : 'Last'} ${w.label}`}
              </option>
            ))}
          </select>
        </div>

        {error && <div className="text-xs text-rose-300 bg-rose-950/60 border border-rose-800 rounded p-2">{error}</div>}
      </div>

      {/* Events table */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/70 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="px-3 py-2">{lang === 'ru' ? 'Время' : 'Time'}</th>
                <th className="px-3 py-2">{lang === 'ru' ? 'Тип' : 'Type'}</th>
                <th className="px-3 py-2">{lang === 'ru' ? 'Уровень' : 'Severity'}</th>
                <th className="px-3 py-2">IP</th>
                <th className="px-3 py-2">{lang === 'ru' ? 'Пользователь / Цель' : 'User / Target'}</th>
                <th className="px-3 py-2">{lang === 'ru' ? 'Событие' : 'Message'}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-3 py-8 text-center text-slate-500">
                    {lang === 'ru' ? 'Событий по выбранным фильтрам пока нет.' : 'No events matching the current filters.'}
                  </td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/40">
                    <td className="px-3 py-2 font-mono text-slate-400 whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleString()}
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-200">{ev.type}</td>
                    <td className="px-3 py-2">
                      <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold uppercase ${severityBadge(ev.severity)}`}>
                        {ev.severity}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-300">{ev.srcIp || ev.dstIp || '—'}</td>
                    <td className="px-3 py-2 font-mono text-slate-300">
                      {[ev.user, ev.target].filter(Boolean).join(' · ') || '—'}
                    </td>
                    <td className="px-3 py-2 text-slate-200">{ev.message}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
