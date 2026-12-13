import React, { useEffect, useState } from 'react';
import { Radar, RefreshCw, Search, Shield, Cpu, Globe2, Plus, Trash2 } from 'lucide-react';
import { api } from '../api';
import {
  ConnLimitsConfig,
  GatewayConfig,
  GeoIPConfig,
  IPSCheckResult,
  IPSConfig,
  IPSFeed,
  IPSStatusResponse,
  Lang,
  MACFilterConfig,
  MACFilterInterface,
} from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
}

type SubTab = 'feeds' | 'mac' | 'limits_geoip';

const DEFAULT_FEEDS: IPSFeed[] = [
  { id: 'feodo', name: 'Feodo Tracker', format: 'plain', url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt', enabled: true },
  { id: 'dshield', name: 'DShield Top Attackers', format: 'dshield', url: 'https://feeds.dshield.org/block.txt', enabled: true },
  { id: 'compromised', name: 'Emerging Threats Compromised', format: 'plain', url: 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt', enabled: true },
  { id: 'spamhaus_drop', name: 'Spamhaus DROP', format: 'spamhaus_drop', url: 'https://www.spamhaus.org/drop/drop.txt', enabled: true },
  { id: 'tor', name: 'Tor Exit Nodes', format: 'tor', url: 'https://check.torproject.org/torbulkexitlist', enabled: false },
];

const QUICK_COUNTRIES = ['CN', 'KP', 'RU', 'IR', 'US', 'DE', 'NL', 'UA', 'BR', 'IN'];

export const IPSTab: React.FC<Props> = ({ lang, config, onChange }) => {
  const [subTab, setSubTab] = useState<SubTab>('feeds');
  const [status, setStatus] = useState<IPSStatusResponse | null>(null);
  const [updating, setUpdating] = useState(false);
  const [checkIPInput, setCheckIPInput] = useState('198.51.100.10');
  const [checkRes, setCheckRes] = useState<IPSCheckResult | null>(null);
  const [checkErr, setCheckErr] = useState('');
  const [newWhitelist, setNewWhitelist] = useState('');
  const [newCountry, setNewCountry] = useState('');
  const [newMacByIface, setNewMacByIface] = useState<Record<string, string>>({});

  const ipsCfg: IPSConfig = {
    enabled: config.ips?.enabled ?? false,
    mode: config.ips?.mode ?? 'drop',
    updateIntervalHours: config.ips?.updateIntervalHours ?? 6,
    feeds: config.ips?.feeds?.length ? config.ips.feeds : DEFAULT_FEEDS,
    whitelistCidrs: config.ips?.whitelistCidrs ?? [],
    anomalyProfile: config.ips?.anomalyProfile ?? 'medium',
  };

  const macCfg: MACFilterConfig = {
    interfaces: config.macFilter?.interfaces ?? [],
  };

  const connCfg: ConnLimitsConfig = {
    enabled: config.connLimits?.enabled ?? false,
    maxConnPerHost: config.connLimits?.maxConnPerHost ?? 512,
    newConnRatePerSec: config.connLimits?.newConnRatePerSec ?? 100,
    burst: config.connLimits?.burst ?? 200,
    exemptIpGroups: config.connLimits?.exemptIpGroups ?? [],
  };

  const geoCfg: GeoIPConfig = {
    enabled: config.geoip?.enabled ?? false,
    mode: config.geoip?.mode ?? 'block',
    countries: config.geoip?.countries ?? [],
    direction: config.geoip?.direction ?? 'inbound',
  };

  const loadStatus = () => {
    api.getIPSStatus().then(setStatus).catch(() => {});
  };

  useEffect(() => {
    loadStatus();
  }, []);

  const updateIPS = (patch: Partial<IPSConfig>) => {
    onChange({ ...config, ips: { ...ipsCfg, ...patch } });
  };

  const updateFeed = (id: string, patch: Partial<IPSFeed>) => {
    const nextFeeds = ipsCfg.feeds.map((f) => (f.id === id ? { ...f, ...patch } : f));
    updateIPS({ feeds: nextFeeds });
  };

  const updateMACFilter = (interfaces: MACFilterInterface[]) => {
    onChange({ ...config, macFilter: { interfaces } });
  };

  const updateConnLimits = (patch: Partial<ConnLimitsConfig>) => {
    onChange({ ...config, connLimits: { ...connCfg, ...patch } });
  };

  const updateGeoIP = (patch: Partial<GeoIPConfig>) => {
    onChange({ ...config, geoip: { ...geoCfg, ...patch } });
  };

  const handleUpdateFeeds = async () => {
    setUpdating(true);
    try {
      const next = await api.updateIPSFeeds();
      setStatus(next);
    } finally {
      setUpdating(false);
    }
  };

  const handleCheckIP = async () => {
    setCheckErr('');
    try {
      const res = await api.checkIPS(checkIPInput.trim());
      setCheckRes(res);
      loadStatus();
    } catch (err) {
      setCheckErr(err instanceof Error ? err.message : 'Check error');
      setCheckRes(null);
    }
  };

  const addWhitelist = () => {
    const val = newWhitelist.trim();
    if (!val || ipsCfg.whitelistCidrs.includes(val)) return;
    updateIPS({ whitelistCidrs: [...ipsCfg.whitelistCidrs, val] });
    setNewWhitelist('');
  };

  const toggleCountry = (cc: string) => {
    const upper = cc.trim().toUpperCase();
    if (!upper) return;
    const exists = geoCfg.countries.includes(upper);
    updateGeoIP({
      countries: exists ? geoCfg.countries.filter((c) => c !== upper) : [...geoCfg.countries, upper],
    });
  };

  const nonWanIfaces = config.interfaces.filter((i) => i.role !== 'wan');
  const dhcpReservations = config.dhcp?.reservations ?? [];
  const ipGroups = config.definitions?.ipGroups ?? [];

  const getIfaceMAC = (ifName: string): MACFilterInterface =>
    macCfg.interfaces.find((m) => m.interface === ifName) ?? {
      interface: ifName,
      mode: 'disabled',
      macs: [],
      linkWithDhcp: false,
    };

  const setIfaceMAC = (ifName: string, patch: Partial<MACFilterInterface>) => {
    const existing = macCfg.interfaces.some((m) => m.interface === ifName);
    const updated = existing
      ? macCfg.interfaces.map((m) => (m.interface === ifName ? { ...m, ...patch } : m))
      : [...macCfg.interfaces, { interface: ifName, mode: 'disabled' as const, macs: [], linkWithDhcp: false, ...patch }];
    updateMACFilter(updated);
  };

  const statusMap = new Map((status?.feeds ?? []).map((f) => [f.id, f]));

  return (
    <div className="space-y-4">
      {/* Header & Sub-tabs */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Radar className="w-5 h-5 text-emerald-400" />
          <div>
            <h2 className="text-sm font-semibold text-white">
              {lang === 'ru' ? 'IPS, Фиды угроз и Защита сети' : 'IPS, Threat Feeds & Network Protection'}
            </h2>
            <p className="text-[11px] text-slate-400">
              {lang === 'ru'
                ? 'Автообновляемые фиды угроз, 3-уровневый профиль TCP-аномалий, MAC-фильтр, лимиты соединений и GeoIP'
                : 'Auto-updating threat feeds, 3-tier TCP anomaly profile, MAC filter, connection limits & GeoIP'}
            </p>
          </div>
        </div>

        <div className="flex gap-1.5 text-xs">
          <button
            type="button"
            onClick={() => setSubTab('feeds')}
            className={`px-3 py-1.5 rounded font-medium inline-flex items-center gap-1.5 ${
              subTab === 'feeds' ? 'bg-emerald-600 text-white' : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            <Shield className="w-3.5 h-3.5" />
            {lang === 'ru' ? 'Фиды угроз и Аномалии' : 'Threat Feeds & Anomalies'}
          </button>
          <button
            type="button"
            onClick={() => setSubTab('mac')}
            className={`px-3 py-1.5 rounded font-medium inline-flex items-center gap-1.5 ${
              subTab === 'mac' ? 'bg-emerald-600 text-white' : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            {lang === 'ru' ? 'MAC-фильтр' : 'MAC Filter'}
          </button>
          <button
            type="button"
            onClick={() => setSubTab('limits_geoip')}
            className={`px-3 py-1.5 rounded font-medium inline-flex items-center gap-1.5 ${
              subTab === 'limits_geoip' ? 'bg-emerald-600 text-white' : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            <Globe2 className="w-3.5 h-3.5" />
            {lang === 'ru' ? 'Лимиты соединений и GeoIP' : 'ConnLimits & GeoIP'}
          </button>
        </div>
      </div>

      {/* Sub-tab 1: Threat Feeds & Anomalies */}
      {subTab === 'feeds' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* IPS General Settings */}
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
              <div className="flex items-center justify-between">
                <h3 className="font-semibold uppercase tracking-wider text-slate-300">
                  {lang === 'ru' ? 'Параметры IPS' : 'IPS Settings'}
                </h3>
                <label className="flex items-center gap-2 cursor-pointer">
                  <span>{lang === 'ru' ? 'Включён' : 'Enabled'}</span>
                  <input
                    type="checkbox"
                    checked={ipsCfg.enabled}
                    onChange={(e) => updateIPS({ enabled: e.target.checked })}
                    className="accent-emerald-500"
                  />
                </label>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Режим реакции' : 'Action Mode'}</label>
                <select
                  value={ipsCfg.mode}
                  onChange={(e) => updateIPS({ mode: e.target.value as 'drop' | 'log_only' })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
                >
                  <option value="drop">drop (блокировать и логировать)</option>
                  <option value="log_only">log_only (только журнал)</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Профиль TCP/DPI-аномалий' : 'TCP/DPI Anomaly Profile'}</label>
                <select
                  value={ipsCfg.anomalyProfile}
                  onChange={(e) => updateIPS({ anomalyProfile: e.target.value as IPSConfig['anomalyProfile'] })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
                >
                  <option value="off">off (отключено)</option>
                  <option value="low">low (XMAS / NULL / SYN+FIN / SYN+RST)</option>
                  <option value="medium">medium (+ FIN-scan + SYN-flood 100/s)</option>
                  <option value="high">high (+ фрагменты IP + RST-flood + SYN 50/s)</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Интервал обновления фидов (ч)' : 'Update Interval (hours)'}</label>
                <input
                  type="number"
                  min={1}
                  max={168}
                  value={ipsCfg.updateIntervalHours}
                  onChange={(e) => updateIPS({ updateIntervalHours: Number(e.target.value) })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
                />
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded p-2.5 space-y-1 text-[11px] text-slate-400">
                <div className="flex justify-between">
                  <span>{lang === 'ru' ? 'Всего записей в @ips_threat_v4:' : 'Total @ips_threat_v4:'}</span>
                  <span className="font-mono text-emerald-300">{status?.totalThreatEntries ?? 0}</span>
                </div>
                <div className="flex justify-between">
                  <span>{lang === 'ru' ? 'Проверок / Совпадений:' : 'Checks / Matches:'}</span>
                  <span className="font-mono text-slate-200">
                    {status?.counters.checksTotal ?? 0} / {status?.counters.threatMatchesTotal ?? 0}
                  </span>
                </div>
              </div>
            </div>

            {/* Whitelist & IP Check */}
            <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-4 text-xs">
              <div>
                <h3 className="font-semibold uppercase tracking-wider text-slate-300 mb-2">
                  {lang === 'ru' ? 'Белый список (Whitelist CIDRs)' : 'IPS Whitelist CIDRs'}
                </h3>
                <div className="flex gap-2 mb-2">
                  <input
                    value={newWhitelist}
                    onChange={(e) => setNewWhitelist(e.target.value)}
                    placeholder="198.51.100.10 или 203.0.113.0/24"
                    className="flex-1 bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
                  />
                  <button
                    type="button"
                    onClick={addWhitelist}
                    className="bg-slate-800 hover:bg-slate-700 px-3 py-1.5 rounded inline-flex items-center gap-1"
                  >
                    <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить' : 'Add'}
                  </button>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {ipsCfg.whitelistCidrs.length === 0 && (
                    <span className="text-slate-500">{lang === 'ru' ? 'Список пуст' : 'No whitelist entries'}</span>
                  )}
                  {ipsCfg.whitelistCidrs.map((cidr) => (
                    <span key={cidr} className="inline-flex items-center gap-1.5 bg-slate-950 border border-slate-800 px-2 py-1 rounded font-mono">
                      {cidr}
                      <button
                        type="button"
                        onClick={() => updateIPS({ whitelistCidrs: ipsCfg.whitelistCidrs.filter((c) => c !== cidr) })}
                        className="text-slate-400 hover:text-rose-400"
                      >
                        <Trash2 className="w-3 h-3" />
                      </button>
                    </span>
                  ))}
                </div>
              </div>

              <div className="border-t border-slate-800 pt-3">
                <h3 className="font-semibold uppercase tracking-wider text-slate-300 mb-2 flex items-center gap-1.5">
                  <Search className="w-3.5 h-3.5 text-sky-400" />
                  {lang === 'ru' ? 'Проверка IP (Threat Feeds / GeoIP / Whitelist)' : 'IP Lookup (Threat Feeds / GeoIP / Whitelist)'}
                </h3>
                <div className="flex gap-2">
                  <input
                    value={checkIPInput}
                    onChange={(e) => setCheckIPInput(e.target.value)}
                    placeholder="198.51.100.10"
                    className="flex-1 bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
                  />
                  <button
                    type="button"
                    onClick={handleCheckIP}
                    className="bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 rounded font-medium"
                  >
                    {lang === 'ru' ? 'Проверить IP' : 'Check IP'}
                  </button>
                </div>
                {checkErr && <div className="text-rose-400 mt-2">{checkErr}</div>}
                {checkRes && (
                  <div
                    className={`mt-2 p-2.5 rounded border text-xs ${
                      checkRes.verdict === 'drop'
                        ? 'bg-rose-950/40 border-rose-700 text-rose-200'
                        : checkRes.verdict === 'log_only'
                        ? 'bg-amber-950/40 border-amber-700 text-amber-200'
                        : 'bg-emerald-950/40 border-emerald-700 text-emerald-200'
                    }`}
                  >
                    <div className="font-mono">
                      IP={checkRes.ip} · verdict={checkRes.verdict} · whitelisted={String(checkRes.whitelisted)}
                      {checkRes.matchedCountry ? ` · country=${checkRes.matchedCountry}` : ''}
                    </div>
                    <div className="text-[11px] mt-0.5">{checkRes.reason}</div>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* 5 Threat Feeds Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold uppercase tracking-wider text-slate-300">
                {lang === 'ru' ? 'Встроенные фиды угроз (5 источников)' : 'Built-in Threat Feeds (5 Sources)'}
              </h3>
              <button
                type="button"
                onClick={handleUpdateFeeds}
                disabled={updating}
                className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white px-3 py-1.5 rounded font-medium inline-flex items-center gap-1.5"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${updating ? 'animate-spin' : ''}`} />
                {lang === 'ru' ? 'Обновить фиды сейчас' : 'Update Feeds Now'}
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 text-[11px]">
                    <th className="py-2 pr-3">{lang === 'ru' ? 'Вкл' : 'On'}</th>
                    <th className="py-2 pr-3">{lang === 'ru' ? 'Фид' : 'Feed'}</th>
                    <th className="py-2 pr-3">{lang === 'ru' ? 'Формат' : 'Format'}</th>
                    <th className="py-2 pr-3">URL</th>
                    <th className="py-2 pr-3">{lang === 'ru' ? 'Записей' : 'Entries'}</th>
                    <th className="py-2">{lang === 'ru' ? 'Статус / Обновление' : 'Status / Updated'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {ipsCfg.feeds.map((feed) => {
                    const st = statusMap.get(feed.id);
                    return (
                      <tr key={feed.id}>
                        <td className="py-2 pr-3">
                          <input
                            type="checkbox"
                            checked={feed.enabled}
                            onChange={(e) => updateFeed(feed.id, { enabled: e.target.checked })}
                            className="accent-emerald-500"
                          />
                        </td>
                        <td className="py-2 pr-3 font-medium text-slate-200">{feed.name}</td>
                        <td className="py-2 pr-3 font-mono text-slate-400">{feed.format}</td>
                        <td className="py-2 pr-3">
                          <input
                            value={feed.url}
                            onChange={(e) => updateFeed(feed.id, { url: e.target.value })}
                            className="w-full min-w-[240px] bg-slate-950 border border-slate-800 rounded px-2 py-1 font-mono text-[11px]"
                          />
                        </td>
                        <td className="py-2 pr-3 font-mono text-emerald-300">{st?.entryCount ?? 0}</td>
                        <td className="py-2 text-[11px]">
                          {st?.lastError ? (
                            <span className="text-amber-300">
                              {st.fromCache ? 'Cache fallback: ' : 'Error: '}
                              {st.lastError}
                            </span>
                          ) : st?.lastUpdated ? (
                            <span className="text-slate-400">
                              {st.mockMode ? 'Mock · ' : ''}
                              {st.lastUpdated}
                            </span>
                          ) : (
                            <span className="text-slate-500">{lang === 'ru' ? 'Ожидание' : 'Pending'}</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Sub-tab 2: MAC Filter */}
      {subTab === 'mac' && (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-4 text-xs">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="font-semibold uppercase tracking-wider text-slate-300">
                {lang === 'ru' ? 'Пер-интерфейсный MAC-фильтр' : 'Per-Interface MAC Filter'}
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {lang === 'ru'
                  ? `Доступно DHCP-резерваций для синхронизации: ${dhcpReservations.length}`
                  : `DHCP reservations available for sync: ${dhcpReservations.length}`}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {nonWanIfaces.map((iface) => {
              const mf = getIfaceMAC(iface.name);
              const draftMac = newMacByIface[iface.name] ?? '';
              return (
                <div key={iface.id} className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white">
                      {iface.name} <span className="text-slate-400 font-normal">({iface.role.toUpperCase()})</span>
                    </span>
                    <select
                      value={mf.mode}
                      onChange={(e) => setIfaceMAC(iface.name, { mode: e.target.value as MACFilterInterface['mode'] })}
                      className="bg-slate-900 border border-slate-700 rounded px-2 py-1"
                    >
                      <option value="disabled">disabled</option>
                      <option value="allowlist">allowlist (только разрешённые)</option>
                      <option value="denylist">denylist (запретить список)</option>
                    </select>
                  </div>

                  <label className="flex items-center justify-between py-1 border-y border-slate-800/70 cursor-pointer">
                    <span className="text-slate-300">
                      {lang === 'ru' ? 'Синхронизировать с DHCP-резервациями (LinkWithDHCP)' : 'Sync with DHCP Reservations (LinkWithDHCP)'}
                    </span>
                    <input
                      type="checkbox"
                      checked={mf.linkWithDhcp}
                      onChange={(e) => setIfaceMAC(iface.name, { linkWithDhcp: e.target.checked })}
                      className="accent-emerald-500"
                    />
                  </label>

                  <div className="flex gap-2">
                    <input
                      value={draftMac}
                      onChange={(e) => setNewMacByIface({ ...newMacByIface, [iface.name]: e.target.value })}
                      placeholder="aa:bb:cc:dd:ee:ff"
                      className="flex-1 bg-slate-900 border border-slate-800 rounded px-2.5 py-1 font-mono"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        const mac = draftMac.trim().toLowerCase();
                        if (!mac || mf.macs.includes(mac)) return;
                        setIfaceMAC(iface.name, { macs: [...mf.macs, mac] });
                        setNewMacByIface({ ...newMacByIface, [iface.name]: '' });
                      }}
                      className="bg-slate-800 hover:bg-slate-700 px-2.5 py-1 rounded inline-flex items-center gap-1"
                    >
                      <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить' : 'Add'}
                    </button>
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    {mf.macs.map((mac) => (
                      <span key={mac} className="inline-flex items-center gap-1.5 bg-slate-900 border border-slate-800 px-2 py-0.5 rounded font-mono text-[11px]">
                        {mac}
                        <button
                          type="button"
                          onClick={() => setIfaceMAC(iface.name, { macs: mf.macs.filter((m) => m !== mac) })}
                          className="text-slate-400 hover:text-rose-400"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </span>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Sub-tab 3: ConnLimits & GeoIP */}
      {subTab === 'limits_geoip' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          {/* ConnLimits */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold uppercase tracking-wider text-slate-300">
                {lang === 'ru' ? 'Лимиты соединений на хост (ConnLimits)' : 'Per-Host Connection Limits'}
              </h3>
              <label className="flex items-center gap-2 cursor-pointer">
                <span>{lang === 'ru' ? 'Включено' : 'Enabled'}</span>
                <input
                  type="checkbox"
                  checked={connCfg.enabled}
                  onChange={(e) => updateConnLimits({ enabled: e.target.checked })}
                  className="accent-emerald-500"
                />
              </label>
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block text-slate-400 mb-1">MaxConnPerHost</label>
                <input
                  type="number"
                  min={0}
                  value={connCfg.maxConnPerHost}
                  onChange={(e) => updateConnLimits({ maxConnPerHost: Number(e.target.value) })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">NewConnRate (/s)</label>
                <input
                  type="number"
                  min={0}
                  value={connCfg.newConnRatePerSec}
                  onChange={(e) => updateConnLimits({ newConnRatePerSec: Number(e.target.value) })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Burst (packets)</label>
                <input
                  type="number"
                  min={0}
                  value={connCfg.burst}
                  onChange={(e) => updateConnLimits({ burst: Number(e.target.value) })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>

            <div>
              <label className="block text-slate-400 mb-1.5">
                {lang === 'ru' ? 'Исключённые IP-группы (ExemptIPGroups)' : 'Exempt IP Groups'}
              </label>
              <div className="flex flex-wrap gap-1.5">
                {ipGroups.length === 0 && <span className="text-slate-500">Нет IP-групп в Определениях</span>}
                {ipGroups.map((grp) => {
                  const active = connCfg.exemptIpGroups.includes(grp.id);
                  return (
                    <button
                      key={grp.id}
                      type="button"
                      onClick={() =>
                        updateConnLimits({
                          exemptIpGroups: active
                            ? connCfg.exemptIpGroups.filter((id) => id !== grp.id)
                            : [...connCfg.exemptIpGroups, grp.id],
                        })
                      }
                      className={`px-2.5 py-1 rounded border text-[11px] ${
                        active
                          ? 'bg-emerald-600/20 border-emerald-500 text-emerald-200'
                          : 'bg-slate-950 border-slate-800 text-slate-400'
                      }`}
                    >
                      {grp.name} ({grp.id})
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          {/* GeoIP */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold uppercase tracking-wider text-slate-300">
                {lang === 'ru' ? 'GeoIP-фильтр по странам' : 'GeoIP Country Filter'}
              </h3>
              <label className="flex items-center gap-2 cursor-pointer">
                <span>{lang === 'ru' ? 'Включён' : 'Enabled'}</span>
                <input
                  type="checkbox"
                  checked={geoCfg.enabled}
                  onChange={(e) => updateGeoIP({ enabled: e.target.checked })}
                  className="accent-emerald-500"
                />
              </label>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Режим' : 'Mode'}</label>
                <select
                  value={geoCfg.mode}
                  onChange={(e) => updateGeoIP({ mode: e.target.value as GeoIPConfig['mode'] })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
                >
                  <option value="block">block (блокировать выбранные)</option>
                  <option value="allow_only">allow_only (разрешить только выбранные)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Направление' : 'Direction'}</label>
                <select
                  value={geoCfg.direction}
                  onChange={(e) => updateGeoIP({ direction: e.target.value as GeoIPConfig['direction'] })}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
                >
                  <option value="inbound">inbound (входящий WAN)</option>
                  <option value="both">both (входящий и исходящий)</option>
                </select>
              </div>
            </div>

            <div>
              <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Страны (ISO 3166-1 alpha-2)' : 'Countries (ISO 3166-1 alpha-2)'}</label>
              <div className="flex gap-2 mb-2">
                <input
                  value={newCountry}
                  onChange={(e) => setNewCountry(e.target.value.toUpperCase())}
                  maxLength={2}
                  placeholder="CN"
                  className="w-24 bg-slate-950 border border-slate-800 rounded px-2.5 py-1 font-mono uppercase"
                />
                <button
                  type="button"
                  onClick={() => {
                    if (newCountry.trim().length === 2) {
                      if (!geoCfg.countries.includes(newCountry.trim())) {
                        toggleCountry(newCountry.trim());
                      }
                      setNewCountry('');
                    }
                  }}
                  className="bg-slate-800 hover:bg-slate-700 px-3 py-1 rounded inline-flex items-center gap-1"
                >
                  <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить' : 'Add'}
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {QUICK_COUNTRIES.map((cc) => {
                  const active = geoCfg.countries.includes(cc);
                  return (
                    <button
                      key={cc}
                      type="button"
                      onClick={() => toggleCountry(cc)}
                      className={`px-2 py-0.5 rounded border font-mono text-[11px] ${
                        active
                          ? 'bg-emerald-600/20 border-emerald-500 text-emerald-200'
                          : 'bg-slate-950 border-slate-800 text-slate-400'
                      }`}
                    >
                      {cc}
                    </button>
                  );
                })}
              </div>
              <div className="mt-2 text-[11px] text-slate-400">
                {lang === 'ru' ? 'Выбрано:' : 'Selected:'}{' '}
                <span className="font-mono text-slate-200">{geoCfg.countries.join(', ') || '—'}</span> ·{' '}
                {lang === 'ru' ? 'CIDR в наборе:' : 'CIDRs in set:'}{' '}
                <span className="font-mono text-emerald-300">{status?.geoip.totalCidrs ?? 0}</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
