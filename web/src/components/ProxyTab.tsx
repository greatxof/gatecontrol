import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  Filter,
  Globe,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { api } from '../api';
import {
  ContentFilterConfig,
  ContentFilterDecision,
  ContentFilterRule,
  ExplicitProxyConfig,
  GatewayConfig,
  Lang,
  ProxyStatusResponse,
  ReverseProxyConfig,
  ReverseProxyRule,
  SSLCertificateMeta,
} from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
}

type SubTab = 'content_filter' | 'reverse_proxy' | 'explicit_proxy';

const DEFAULT_CF: ContentFilterConfig = { enabled: false, rules: [] };
const DEFAULT_RP: ReverseProxyConfig = { enabled: false, httpPort: 80, httpsPort: 443, rules: [] };
const DEFAULT_EP: ExplicitProxyConfig = {
  enabled: false,
  listenPort: 3128,
  requireAuth: false,
  allowedInterfaces: ['eth1'],
};

const splitCSV = (raw: string): string[] =>
  raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

export const ProxyTab: React.FC<Props> = ({ lang, config, onChange }) => {
  const [subTab, setSubTab] = useState<SubTab>('content_filter');
  const [status, setStatus] = useState<ProxyStatusResponse | null>(null);
  const [certs, setCerts] = useState<SSLCertificateMeta[]>([]);
  const [err, setErr] = useState('');

  // Simulator state
  const [simURL, setSimURL] = useState('http://ads.example.com/banner.js');
  const [simUser, setSimUser] = useState('ivan');
  const [simMIME, setSimMIME] = useState('');
  const [simDay, setSimDay] = useState('mon');
  const [simTime, setSimTime] = useState('12:00');
  const [simResult, setSimResult] = useState<ContentFilterDecision | null>(null);
  const [simBusy, setSimBusy] = useState(false);

  const cf: ContentFilterConfig = {
    ...DEFAULT_CF,
    ...(config.contentFilter || {}),
    rules: config.contentFilter?.rules || [],
  };
  const rp: ReverseProxyConfig = {
    ...DEFAULT_RP,
    ...(config.reverseProxy || {}),
    rules: config.reverseProxy?.rules || [],
  };
  const ep: ExplicitProxyConfig = {
    ...DEFAULT_EP,
    ...(config.explicitProxy || {}),
    allowedInterfaces: config.explicitProxy?.allowedInterfaces || [],
  };

  const loadRuntime = useCallback(async () => {
    setErr('');
    try {
      const [st, certRes] = await Promise.all([api.getProxyStatus(), api.listCerts()]);
      setStatus(st);
      setCerts(certRes.certs || []);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load proxy status');
    }
  }, []);

  useEffect(() => {
    loadRuntime();
  }, [loadRuntime]);

  const setCF = (patch: Partial<ContentFilterConfig>) =>
    onChange({ ...config, contentFilter: { ...cf, ...patch } });

  const setRP = (patch: Partial<ReverseProxyConfig>) =>
    onChange({ ...config, reverseProxy: { ...rp, ...patch } });

  const setEP = (patch: Partial<ExplicitProxyConfig>) =>
    onChange({ ...config, explicitProxy: { ...ep, ...patch } });

  const sortedRules = [...cf.rules].sort((a, b) => a.order - b.order);

  const addCFRule = () => {
    const nextOrder = sortedRules.length > 0 ? sortedRules[sortedRules.length - 1].order + 1 : 1;
    const rule: ContentFilterRule = {
      id: `cf_${Date.now()}`,
      order: nextOrder,
      name: lang === 'ru' ? 'Новое правило веб-фильтра' : 'New Web Filter Rule',
      enabled: true,
      sourceGroups: [],
      users: [],
      urlGroupIds: [],
      urlPatterns: [],
      appIds: [],
      blockedMimes: [],
      blockedExtensions: [],
      action: 'deny',
    };
    setCF({ rules: [...cf.rules, rule] });
  };

  const updateCFRule = (id: string, patch: Partial<ContentFilterRule>) => {
    setCF({
      rules: cf.rules.map((r) => (r.id === id ? { ...r, ...patch } : r)),
    });
  };

  const deleteCFRule = (id: string) => {
    setCF({ rules: cf.rules.filter((r) => r.id !== id) });
  };

  const moveCFRule = (idx: number, dir: -1 | 1) => {
    const target = idx + dir;
    if (target < 0 || target >= sortedRules.length) return;
    const copy = sortedRules.map((r) => ({ ...r }));
    const tmp = copy[idx];
    copy[idx] = copy[target];
    copy[target] = tmp;
    const reordered = copy.map((r, i) => ({ ...r, order: i + 1 }));
    setCF({ rules: reordered });
  };

  const runSimulator = async () => {
    setSimBusy(true);
    setErr('');
    try {
      const res = await api.testContentFilter({
        url: simURL,
        user: simUser || undefined,
        mime: simMIME || undefined,
        day: simDay || undefined,
        time: simTime || undefined,
        contentFilter: cf,
      });
      setSimResult(res.decision);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Simulation failed');
    } finally {
      setSimBusy(false);
    }
  };

  const addRPRule = () => {
    const rule: ReverseProxyRule = {
      id: `rp_${Date.now()}`,
      name: lang === 'ru' ? 'Новый сайт' : 'New Site',
      enabled: true,
      host: 'app.example.com',
      upstreamUrl: 'http://192.168.10.20:8080',
      certId: certs[0]?.id || '',
      forceHttps: true,
      preserveHost: true,
      allowedIpGroups: [],
      websocket: true,
    };
    setRP({ rules: [...rp.rules, rule] });
  };

  const updateRPRule = (id: string, patch: Partial<ReverseProxyRule>) => {
    setRP({
      rules: rp.rules.map((r) => (r.id === id ? { ...r, ...patch } : r)),
    });
  };

  const deleteRPRule = (id: string) => {
    setRP({ rules: rp.rules.filter((r) => r.id !== id) });
  };

  const nonWanIfaces = (config.interfaces || []).filter((i) => i.role !== 'wan');

  const toggleAllowedIface = (name: string) => {
    const has = ep.allowedInterfaces.includes(name);
    setEP({
      allowedInterfaces: has
        ? ep.allowedInterfaces.filter((n) => n !== name)
        : [...ep.allowedInterfaces, name],
    });
  };

  const urlGroups = config.definitions?.urlGroups || [];
  const timeIntervals = config.definitions?.timeIntervals || [];
  const ipGroups = config.definitions?.ipGroups || [];

  return (
    <div className="space-y-4">
      {/* Status Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-4 text-xs">
          <div>
            <span className="text-slate-400">{lang === 'ru' ? 'Прозрачный прокси:' : 'Transparent Proxy:'}</span>{' '}
            <span className={status?.transparent.enabled ? 'text-emerald-400 font-semibold' : 'text-slate-400'}>
              {status?.transparent.enabled ? `:${status.transparent.httpPort}/:${status.transparent.httpsPort}` : 'OFF'}
            </span>
          </div>
          <div>
            <span className="text-slate-400">Reverse Proxy:</span>{' '}
            <span className={status?.reverseProxy.running ? 'text-emerald-400 font-semibold' : 'text-slate-400'}>
              {status?.reverseProxy.running
                ? `:${status.reverseProxy.httpPort}/:${status.reverseProxy.httpsPort} (${status.reverseProxy.activeRules})`
                : 'OFF'}
            </span>
          </div>
          <div>
            <span className="text-slate-400">Explicit Proxy:</span>{' '}
            <span className={status?.explicitProxy.running ? 'text-emerald-400 font-semibold' : 'text-slate-400'}>
              {status?.explicitProxy.running ? `:${status.explicitProxy.listenPort}` : 'OFF'}
            </span>
          </div>
        </div>
        <button
          type="button"
          onClick={loadRuntime}
          className="inline-flex items-center gap-1.5 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1 rounded"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          {lang === 'ru' ? 'Обновить статус' : 'Refresh Status'}
        </button>
      </div>

      {err && (
        <div className="bg-rose-950/70 border border-rose-700 text-rose-200 text-xs px-3 py-2 rounded">
          {err}
        </div>
      )}

      {/* Sub-tabs */}
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => setSubTab('content_filter')}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium border ${
            subTab === 'content_filter'
              ? 'bg-emerald-600/20 border-emerald-500/40 text-emerald-300'
              : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          <Filter className="w-3.5 h-3.5" />
          {lang === 'ru' ? 'Фильтрация содержимого' : 'Content Filter'}
        </button>
        <button
          type="button"
          onClick={() => setSubTab('reverse_proxy')}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium border ${
            subTab === 'reverse_proxy'
              ? 'bg-emerald-600/20 border-emerald-500/40 text-emerald-300'
              : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          <Globe className="w-3.5 h-3.5" />
          Reverse Proxy (SNI)
        </button>
        <button
          type="button"
          onClick={() => setSubTab('explicit_proxy')}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium border ${
            subTab === 'explicit_proxy'
              ? 'bg-emerald-600/20 border-emerald-500/40 text-emerald-300'
              : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          <Server className="w-3.5 h-3.5" />
          Explicit Proxy (:3128)
        </button>
      </div>

      {/* Subtab 1: Content Filter */}
      {subTab === 'content_filter' && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="flex items-center gap-2 text-xs font-medium text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={cf.enabled}
                  onChange={(e) => setCF({ enabled: e.target.checked })}
                  className="accent-emerald-500"
                />
                {lang === 'ru'
                  ? 'Включить фильтрацию содержимого (HTTP / HTTPS / Explicit Proxy)'
                  : 'Enable Content Filter (HTTP / HTTPS / Explicit Proxy)'}
              </label>
              <button
                type="button"
                onClick={addCFRule}
                className="inline-flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-xs px-3 py-1.5 rounded font-medium"
              >
                <Plus className="w-3.5 h-3.5" />
                {lang === 'ru' ? 'Добавить правило' : 'Add Rule'}
              </button>
            </div>

            {sortedRules.length === 0 ? (
              <div className="text-xs text-slate-500 py-4 text-center border border-dashed border-slate-800 rounded">
                {lang === 'ru' ? 'Правила фильтрации не заданы' : 'No content filter rules configured'}
              </div>
            ) : (
              <div className="space-y-3">
                {sortedRules.map((rule, idx) => (
                  <div key={rule.id} className="bg-slate-950/70 border border-slate-800 rounded-lg p-3 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="text-[11px] font-mono text-slate-500">#{rule.order}</span>
                        <input
                          type="checkbox"
                          checked={rule.enabled}
                          onChange={(e) => updateCFRule(rule.id, { enabled: e.target.checked })}
                          className="accent-emerald-500"
                        />
                        <input
                          type="text"
                          value={rule.name}
                          onChange={(e) => updateCFRule(rule.id, { name: e.target.value })}
                          className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100 w-56"
                        />
                      </div>
                      <div className="flex items-center gap-1.5">
                        <select
                          value={rule.action}
                          onChange={(e) =>
                            updateCFRule(rule.id, { action: e.target.value as ContentFilterRule['action'] })
                          }
                          className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
                        >
                          <option value="deny">deny</option>
                          <option value="allow">allow</option>
                          <option value="log_only">log_only</option>
                        </select>
                        <button
                          type="button"
                          onClick={() => moveCFRule(idx, -1)}
                          disabled={idx === 0}
                          className="p-1 text-slate-400 hover:text-white disabled:opacity-30"
                        >
                          <ArrowUp className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => moveCFRule(idx, 1)}
                          disabled={idx === sortedRules.length - 1}
                          className="p-1 text-slate-400 hover:text-white disabled:opacity-30"
                        >
                          <ArrowDown className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => deleteCFRule(rule.id)}
                          className="p-1 text-rose-400 hover:text-rose-300"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-xs">
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">
                          {lang === 'ru' ? 'URL-группы (ID через запятую)' : 'URL Groups (IDs CSV)'}
                        </label>
                        <input
                          type="text"
                          value={(rule.urlGroupIds || []).join(', ')}
                          onChange={(e) => updateCFRule(rule.id, { urlGroupIds: splitCSV(e.target.value) })}
                          placeholder={urlGroups.map((g) => g.id).slice(0, 2).join(', ') || 'urlgrp_ads'}
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">
                          {lang === 'ru' ? 'URL-маски (wildcards)' : 'URL Patterns (wildcards)'}
                        </label>
                        <input
                          type="text"
                          value={(rule.urlPatterns || []).join(', ')}
                          onChange={(e) => updateCFRule(rule.id, { urlPatterns: splitCSV(e.target.value) })}
                          placeholder="*.ads.example.com, */banner*"
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">
                          {lang === 'ru' ? 'Расширения файлов' : 'Blocked Extensions'}
                        </label>
                        <input
                          type="text"
                          value={(rule.blockedExtensions || []).join(', ')}
                          onChange={(e) => updateCFRule(rule.id, { blockedExtensions: splitCSV(e.target.value) })}
                          placeholder=".exe, .msi, .torrent"
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">MIME-типы</label>
                        <input
                          type="text"
                          value={(rule.blockedMimes || []).join(', ')}
                          onChange={(e) => updateCFRule(rule.id, { blockedMimes: splitCSV(e.target.value) })}
                          placeholder="application/x-dosexec, video/*"
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">
                          {lang === 'ru' ? 'Группы / Пользователи' : 'Groups / Users'}
                        </label>
                        <input
                          type="text"
                          value={(rule.sourceGroups || []).join(', ')}
                          onChange={(e) => updateCFRule(rule.id, { sourceGroups: splitCSV(e.target.value) })}
                          placeholder="grp_staff"
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-400 mb-1">
                          {lang === 'ru' ? 'Интервал времени' : 'Time Interval'}
                        </label>
                        <select
                          value={rule.timeIntervalId || ''}
                          onChange={(e) => updateCFRule(rule.id, { timeIntervalId: e.target.value })}
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100"
                        >
                          <option value="">{lang === 'ru' ? 'Всегда' : 'Always'}</option>
                          {timeIntervals.map((ti) => (
                            <option key={ti.id} value={ti.id}>
                              {ti.name} ({ti.startTime}-{ti.endTime})
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* URL Simulator */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Play className="w-3.5 h-3.5 text-emerald-400" />
              {lang === 'ru' ? 'Симулятор фильтрации содержимого' : 'Content Filter Simulator'}
            </h4>
            <div className="grid grid-cols-1 md:grid-cols-5 gap-2 text-xs">
              <input
                type="text"
                value={simURL}
                onChange={(e) => setSimURL(e.target.value)}
                placeholder="https://example.com/file.exe"
                className="md:col-span-2 bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-100"
              />
              <input
                type="text"
                value={simUser}
                onChange={(e) => setSimUser(e.target.value)}
                placeholder="user (e.g. ivan)"
                className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-100"
              />
              <input
                type="text"
                value={simMIME}
                onChange={(e) => setSimMIME(e.target.value)}
                placeholder="MIME (optional)"
                className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-100"
              />
              <div className="flex gap-1.5">
                <input
                  type="text"
                  value={simDay}
                  onChange={(e) => setSimDay(e.target.value)}
                  className="w-16 bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-slate-100"
                />
                <input
                  type="text"
                  value={simTime}
                  onChange={(e) => setSimTime(e.target.value)}
                  className="w-20 bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-slate-100"
                />
                <button
                  type="button"
                  onClick={runSimulator}
                  disabled={simBusy}
                  className="bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 rounded font-medium"
                >
                  {lang === 'ru' ? 'Тест' : 'Test'}
                </button>
              </div>
            </div>
            {simResult && (
              <div
                className={`p-3 rounded border text-xs ${
                  simResult.allowed
                    ? 'bg-emerald-950/40 border-emerald-700/60 text-emerald-200'
                    : 'bg-rose-950/40 border-rose-700/60 text-rose-200'
                }`}
              >
                <div className="font-semibold">
                  {simResult.action.toUpperCase()} — {simResult.ruleName || 'Default'}
                </div>
                <div className="text-slate-300 mt-0.5">{simResult.reason}</div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Subtab 2: SNI Reverse Proxy */}
      {subTab === 'reverse_proxy' && (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className="flex items-center gap-2 text-xs font-medium text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={rp.enabled}
                onChange={(e) => setRP({ enabled: e.target.checked })}
                className="accent-emerald-500"
              />
              {lang === 'ru'
                ? 'Включить SNI Reverse Proxy (публикация внутренних сервисов)'
                : 'Enable SNI Reverse Proxy'}
            </label>
            <button
              type="button"
              onClick={addRPRule}
              className="inline-flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-xs px-3 py-1.5 rounded font-medium"
            >
              <Plus className="w-3.5 h-3.5" />
              {lang === 'ru' ? 'Добавить маршрут' : 'Add Route'}
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">HTTP Port</label>
              <input
                type="number"
                value={rp.httpPort}
                onChange={(e) => setRP({ httpPort: Number(e.target.value) })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-100"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">HTTPS Port (TLS SNI)</label>
              <input
                type="number"
                value={rp.httpsPort}
                onChange={(e) => setRP({ httpsPort: Number(e.target.value) })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-100"
              />
            </div>
          </div>

          {rp.rules.length === 0 ? (
            <div className="text-xs text-slate-500 py-4 text-center border border-dashed border-slate-800 rounded">
              {lang === 'ru' ? 'Маршруты Reverse Proxy не настроены' : 'No reverse proxy rules configured'}
            </div>
          ) : (
            <div className="space-y-3">
              {rp.rules.map((rule) => (
                <div key={rule.id} className="bg-slate-950/70 border border-slate-800 rounded-lg p-3 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={rule.enabled}
                        onChange={(e) => updateRPRule(rule.id, { enabled: e.target.checked })}
                        className="accent-emerald-500"
                      />
                      <input
                        type="text"
                        value={rule.name}
                        onChange={(e) => updateRPRule(rule.id, { name: e.target.value })}
                        className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-100 w-52"
                      />
                    </div>
                    <button
                      type="button"
                      onClick={() => deleteRPRule(rule.id)}
                      className="p-1 text-rose-400 hover:text-rose-300"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-4 gap-2 text-xs">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Host / SNI</label>
                      <input
                        type="text"
                        value={rule.host}
                        onChange={(e) => updateRPRule(rule.id, { host: e.target.value })}
                        placeholder="app.company.ru"
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Upstream URL</label>
                      <input
                        type="text"
                        value={rule.upstreamUrl}
                        onChange={(e) => updateRPRule(rule.id, { upstreamUrl: e.target.value })}
                        placeholder="http://192.168.10.20:8080"
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">
                        {lang === 'ru' ? 'SSL-сертификат (Этап 7)' : 'SSL Certificate'}
                      </label>
                      <select
                        value={rule.certId || ''}
                        onChange={(e) => updateRPRule(rule.id, { certId: e.target.value })}
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-100"
                      >
                        <option value="">— HTTP only —</option>
                        {certs.map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.name} ({c.domains.join(', ')})
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">
                        {lang === 'ru' ? 'Allowed IP Groups' : 'Allowed IP Groups'}
                      </label>
                      <input
                        type="text"
                        value={(rule.allowedIpGroups || []).join(', ')}
                        onChange={(e) => updateRPRule(rule.id, { allowedIpGroups: splitCSV(e.target.value) })}
                        placeholder={ipGroups.map((g) => g.id).slice(0, 2).join(', ') || 'any'}
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-100"
                      />
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-4 text-xs text-slate-300">
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={rule.forceHttps}
                        onChange={(e) => updateRPRule(rule.id, { forceHttps: e.target.checked })}
                        className="accent-emerald-500"
                      />
                      Force HTTPS (301)
                    </label>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={rule.preserveHost}
                        onChange={(e) => updateRPRule(rule.id, { preserveHost: e.target.checked })}
                        className="accent-emerald-500"
                      />
                      Preserve Host
                    </label>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={rule.websocket}
                        onChange={(e) => updateRPRule(rule.id, { websocket: e.target.checked })}
                        className="accent-emerald-500"
                      />
                      WebSocket Upgrade
                    </label>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Subtab 3: Explicit Proxy */}
      {subTab === 'explicit_proxy' && (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-4">
          <div className="flex items-center justify-between">
            <label className="flex items-center gap-2 text-xs font-medium text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={ep.enabled}
                onChange={(e) => setEP({ enabled: e.target.checked })}
                className="accent-emerald-500"
              />
              {lang === 'ru'
                ? 'Включить Explicit HTTP/CONNECT Proxy (только LAN/DMZ)'
                : 'Enable Explicit HTTP/CONNECT Proxy (LAN/DMZ only)'}
            </label>
            <span className="inline-flex items-center gap-1 text-[11px] text-emerald-400">
              <ShieldCheck className="w-3.5 h-3.5" />
              {lang === 'ru' ? 'Публикация на WAN запрещена' : 'WAN exposure blocked'}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Listen Port</label>
              <input
                type="number"
                value={ep.listenPort}
                onChange={(e) => setEP({ listenPort: Number(e.target.value) })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-slate-100"
              />
            </div>
            <div className="flex items-end pb-1.5">
              <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ep.requireAuth}
                  onChange={(e) => setEP({ requireAuth: e.target.checked })}
                  className="accent-emerald-500"
                />
                <Lock className="w-3.5 h-3.5 text-amber-400" />
                {lang === 'ru'
                  ? 'Требовать Proxy-Authorization: Basic (пользователи GateControl)'
                  : 'Require Proxy-Authorization: Basic (GateControl Users)'}
              </label>
            </div>
          </div>

          <div>
            <div className="text-[11px] text-slate-400 mb-1.5">
              {lang === 'ru' ? 'Разрешённые интерфейсы (LAN/DMZ)' : 'Allowed Interfaces (LAN/DMZ)'}
            </div>
            <div className="flex flex-wrap gap-3 text-xs">
              {nonWanIfaces.map((iface) => (
                <label key={iface.id} className="flex items-center gap-1.5 text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={ep.allowedInterfaces.includes(iface.name)}
                    onChange={() => toggleAllowedIface(iface.name)}
                    className="accent-emerald-500"
                  />
                  {iface.name} ({iface.role})
                </label>
              ))}
            </div>
          </div>

          {status?.explicitProxy && (
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 pt-2 border-t border-slate-800 text-xs">
              <div className="bg-slate-950 p-2 rounded">
                <div className="text-slate-500">Requests</div>
                <div className="font-mono text-slate-100">{status.explicitProxy.requestsTotal}</div>
              </div>
              <div className="bg-slate-950 p-2 rounded">
                <div className="text-slate-500">CONNECT</div>
                <div className="font-mono text-slate-100">{status.explicitProxy.connectTotal}</div>
              </div>
              <div className="bg-slate-950 p-2 rounded">
                <div className="text-slate-500">Auth 407</div>
                <div className="font-mono text-amber-300">{status.explicitProxy.authDeniedTotal}</div>
              </div>
              <div className="bg-slate-950 p-2 rounded">
                <div className="text-slate-500">CF Blocked</div>
                <div className="font-mono text-rose-300">{status.explicitProxy.cfBlockedTotal}</div>
              </div>
              <div className="bg-slate-950 p-2 rounded">
                <div className="text-slate-500">AV Blocked</div>
                <div className="font-mono text-rose-300">{status.explicitProxy.avBlockedTotal}</div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
