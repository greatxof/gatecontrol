import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Globe,
  Network,
  Plus,
  RefreshCw,
  Server,
  Trash2,
  Zap,
} from 'lucide-react';
import { api } from '../api';
import {
  DHCPConfig,
  DHCPLeaseEntry,
  DHCPPool,
  DHCPReservation,
  DNSConfig,
  DNSConditionalForwarder,
  DNSHostEntry,
  DNSNFTSetMapping,
  DNSStatusResponse,
  GatewayConfig,
  Lang,
  MultiWANChannel,
  MultiWANStatus,
} from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
}

type SubTab = 'dhcp' | 'dns' | 'multiwan';

const DEFAULT_DHCP: DHCPConfig = {
  enabled: true,
  pools: [],
  reservations: [],
};

const DEFAULT_DNS: DNSConfig = {
  enabled: true,
  upstreamServers: ['1.1.1.1', '77.88.8.8'],
  cacheSize: 2048,
  localDomain: 'office.local',
  blockAdsMalware: true,
  hosts: [],
  conditionalForwarders: [],
  nftsetMappings: [],
};

export const NetServicesTab: React.FC<Props> = ({ lang, config, onChange }) => {
  const [subTab, setSubTab] = useState<SubTab>('dhcp');
  const [leases, setLeases] = useState<DHCPLeaseEntry[]>([]);
  const [dnsStatus, setDnsStatus] = useState<DNSStatusResponse | null>(null);
  const [mwStatus, setMwStatus] = useState<MultiWANStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  const dhcp: DHCPConfig = {
    ...DEFAULT_DHCP,
    ...(config.dhcp || {}),
    pools: config.dhcp?.pools || [],
    reservations: config.dhcp?.reservations || [],
  };

  const dns: DNSConfig = {
    ...DEFAULT_DNS,
    ...(config.dns || {}),
    upstreamServers: config.dns?.upstreamServers || [],
    hosts: config.dns?.hosts || [],
    conditionalForwarders: config.dns?.conditionalForwarders || [],
    nftsetMappings: config.dns?.nftsetMappings || [],
  };

  const mw = {
    enabled: config.multiWan?.enabled ?? true,
    mode: config.multiWan?.mode || 'failover',
    channels: config.multiWan?.channels || [],
    probeTargets: config.multiWan?.probeTargets || [],
    probeIntervalSec: config.multiWan?.probeIntervalSec ?? 10,
    failThreshold: config.multiWan?.failThreshold ?? 3,
    recoverThreshold: config.multiWan?.recoverThreshold ?? 2,
  };

  const loadRuntime = useCallback(async () => {
    setErr('');
    try {
      const [lRes, dRes, mRes] = await Promise.all([
        api.getDHCPLeases(),
        api.getDNSStatus(),
        api.getMultiWANStatus(),
      ]);
      setLeases(lRes.leases || []);
      setDnsStatus(dRes);
      setMwStatus(mRes);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load runtime status');
    }
  }, []);

  useEffect(() => {
    loadRuntime();
  }, [loadRuntime]);

  const setDHCP = (patch: Partial<DHCPConfig>) =>
    onChange({ ...config, dhcp: { ...dhcp, ...patch } });

  const setDNS = (patch: Partial<DNSConfig>) =>
    onChange({ ...config, dns: { ...dns, ...patch } });

  const setMW = (patch: Partial<typeof mw>) =>
    onChange({ ...config, multiWan: { ...mw, ...patch } });

  const handleFlushDNS = async () => {
    setBusy(true);
    setErr('');
    try {
      await api.flushDNSCache();
      await loadRuntime();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Flush failed');
    } finally {
      setBusy(false);
    }
  };

  const handleProbe = async (payload?: {
    simulateDown?: { channelId: string; down: boolean };
    forceChannelId?: string;
  }) => {
    setBusy(true);
    setErr('');
    try {
      const next = await api.probeMultiWAN(payload);
      setMwStatus(next);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Probe failed');
    } finally {
      setBusy(false);
    }
  };

  const stateBadge = (state: string) => {
    switch (state) {
      case 'up':
        return 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';
      case 'degraded':
        return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
      case 'down':
        return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
      default:
        return 'bg-slate-700/40 text-slate-400 border-slate-600/40';
    }
  };

  const lanIfaces = config.interfaces.filter((i) => i.role === 'lan' || i.role === 'dmz');

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-lg p-3">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setSubTab('dhcp')}
            className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1.5 ${
              subTab === 'dhcp'
                ? 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/40'
                : 'text-slate-400 hover:text-white hover:bg-slate-800'
            }`}
          >
            <Server className="w-3.5 h-3.5" />
            DHCP
          </button>
          <button
            type="button"
            onClick={() => setSubTab('dns')}
            className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1.5 ${
              subTab === 'dns'
                ? 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/40'
                : 'text-slate-400 hover:text-white hover:bg-slate-800'
            }`}
          >
            <Globe className="w-3.5 h-3.5" />
            DNS (dnsmasq)
          </button>
          <button
            type="button"
            onClick={() => setSubTab('multiwan')}
            className={`px-3 py-1.5 rounded text-xs font-medium flex items-center gap-1.5 ${
              subTab === 'multiwan'
                ? 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/40'
                : 'text-slate-400 hover:text-white hover:bg-slate-800'
            }`}
          >
            <Network className="w-3.5 h-3.5" />
            Active Multi-WAN
          </button>
        </div>

        <button
          type="button"
          onClick={loadRuntime}
          disabled={busy}
          className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
          {lang === 'ru' ? 'Обновить статус' : 'Refresh Status'}
        </button>
      </div>

      {err && (
        <div className="bg-rose-950/70 border border-rose-700 text-rose-200 text-xs rounded p-3">
          {err}
        </div>
      )}

      {/* SUBTAB 1: DHCP */}
      {subTab === 'dhcp' && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <label className="flex items-center gap-2 text-xs font-semibold text-white cursor-pointer">
                <input
                  type="checkbox"
                  checked={dhcp.enabled}
                  onChange={(e) => setDHCP({ enabled: e.target.checked })}
                  className="accent-emerald-500"
                />
                {lang === 'ru'
                  ? 'Включить DHCP-сервер (только LAN / DMZ)'
                  : 'Enable DHCP Server (LAN / DMZ only)'}
              </label>
              <button
                type="button"
                onClick={() => {
                  const defIf = lanIfaces[0]?.name || 'eth1';
                  const next: DHCPPool = {
                    interface: defIf,
                    rangeStart: '192.168.10.100',
                    rangeEnd: '192.168.10.200',
                    leaseTime: '24h',
                    gateway: '192.168.10.1',
                    dnsServers: ['192.168.10.1'],
                  };
                  setDHCP({ pools: [...dhcp.pools, next] });
                }}
                className="inline-flex items-center gap-1 text-xs bg-emerald-600 hover:bg-emerald-500 text-white px-2.5 py-1 rounded"
              >
                <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить пул' : 'Add Pool'}
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 px-2">{lang === 'ru' ? 'Интерфейс' : 'Interface'}</th>
                    <th className="py-2 px-2">{lang === 'ru' ? 'Начало' : 'Range Start'}</th>
                    <th className="py-2 px-2">{lang === 'ru' ? 'Конец' : 'Range End'}</th>
                    <th className="py-2 px-2">{lang === 'ru' ? 'Аренда' : 'Lease'}</th>
                    <th className="py-2 px-2">{lang === 'ru' ? 'Шлюз' : 'Gateway'}</th>
                    <th className="py-2 px-2">DNS</th>
                    <th className="py-2 px-2"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {dhcp.pools.map((pool, idx) => (
                    <tr key={idx}>
                      <td className="py-1.5 px-2">
                        <input
                          value={pool.interface}
                          onChange={(e) => {
                            const next = [...dhcp.pools];
                            next[idx] = { ...pool, interface: e.target.value };
                            setDHCP({ pools: next });
                          }}
                          className="w-24 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={pool.rangeStart}
                          onChange={(e) => {
                            const next = [...dhcp.pools];
                            next[idx] = { ...pool, rangeStart: e.target.value };
                            setDHCP({ pools: next });
                          }}
                          className="w-32 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={pool.rangeEnd}
                          onChange={(e) => {
                            const next = [...dhcp.pools];
                            next[idx] = { ...pool, rangeEnd: e.target.value };
                            setDHCP({ pools: next });
                          }}
                          className="w-32 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={pool.leaseTime}
                          onChange={(e) => {
                            const next = [...dhcp.pools];
                            next[idx] = { ...pool, leaseTime: e.target.value };
                            setDHCP({ pools: next });
                          }}
                          placeholder="24h"
                          className="w-16 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={pool.gateway || ''}
                          onChange={(e) => {
                            const next = [...dhcp.pools];
                            next[idx] = { ...pool, gateway: e.target.value };
                            setDHCP({ pools: next });
                          }}
                          className="w-28 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={(pool.dnsServers || []).join(', ')}
                          onChange={(e) => {
                            const next = [...dhcp.pools];
                            next[idx] = {
                              ...pool,
                              dnsServers: e.target.value
                                .split(',')
                                .map((s) => s.trim())
                                .filter(Boolean),
                            };
                            setDHCP({ pools: next });
                          }}
                          className="w-36 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2 text-right">
                        <button
                          type="button"
                          onClick={() =>
                            setDHCP({ pools: dhcp.pools.filter((_, i) => i !== idx) })
                          }
                          className="text-rose-400 hover:text-rose-300 p-1"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                  {dhcp.pools.length === 0 && (
                    <tr>
                      <td colSpan={7} className="py-3 text-center text-slate-500">
                        {lang === 'ru' ? 'Пулы DHCP не настроены' : 'No DHCP pools configured'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Static Reservations */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                {lang === 'ru'
                  ? 'Статические резервации (MAC → IP)'
                  : 'Static Reservations (MAC → IP)'}
              </h3>
              <button
                type="button"
                onClick={() => {
                  const next: DHCPReservation = {
                    mac: '00:11:22:33:44:66',
                    ip: '192.168.10.50',
                    hostname: 'server-01',
                    comment: '',
                  };
                  setDHCP({ reservations: [...dhcp.reservations, next] });
                }}
                className="inline-flex items-center gap-1 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1 rounded border border-slate-700"
              >
                <Plus className="w-3.5 h-3.5" />{' '}
                {lang === 'ru' ? 'Добавить резервацию' : 'Add Reservation'}
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 px-2">MAC</th>
                    <th className="py-2 px-2">IP</th>
                    <th className="py-2 px-2">Hostname</th>
                    <th className="py-2 px-2">{lang === 'ru' ? 'Комментарий' : 'Comment'}</th>
                    <th className="py-2 px-2"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {dhcp.reservations.map((res, idx) => (
                    <tr key={idx}>
                      <td className="py-1.5 px-2">
                        <input
                          value={res.mac}
                          onChange={(e) => {
                            const next = [...dhcp.reservations];
                            next[idx] = { ...res, mac: e.target.value };
                            setDHCP({ reservations: next });
                          }}
                          className="w-36 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={res.ip}
                          onChange={(e) => {
                            const next = [...dhcp.reservations];
                            next[idx] = { ...res, ip: e.target.value };
                            setDHCP({ reservations: next });
                          }}
                          className="w-32 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={res.hostname}
                          onChange={(e) => {
                            const next = [...dhcp.reservations];
                            next[idx] = { ...res, hostname: e.target.value };
                            setDHCP({ reservations: next });
                          }}
                          className="w-36 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={res.comment || ''}
                          onChange={(e) => {
                            const next = [...dhcp.reservations];
                            next[idx] = { ...res, comment: e.target.value };
                            setDHCP({ reservations: next });
                          }}
                          className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white"
                        />
                      </td>
                      <td className="py-1.5 px-2 text-right">
                        <button
                          type="button"
                          onClick={() =>
                            setDHCP({
                              reservations: dhcp.reservations.filter((_, i) => i !== idx),
                            })
                          }
                          className="text-rose-400 hover:text-rose-300 p-1"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                  {dhcp.reservations.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-3 text-center text-slate-500">
                        {lang === 'ru'
                          ? 'Статические резервации не заданы'
                          : 'No static reservations'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Active DHCP Leases */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                {lang === 'ru'
                  ? `Активные DHCP-аренды (${leases.length})`
                  : `Active DHCP Leases (${leases.length})`}
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 px-2">IP</th>
                    <th className="py-2 px-2">MAC</th>
                    <th className="py-2 px-2">Hostname</th>
                    <th className="py-2 px-2">{lang === 'ru' ? 'Тип' : 'Type'}</th>
                    <th className="py-2 px-2">{lang === 'ru' ? 'Истекает' : 'Expires'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {leases.map((l, idx) => (
                    <tr key={`${l.mac}-${idx}`} className="hover:bg-slate-800/40">
                      <td className="py-1.5 px-2 font-mono text-emerald-300">{l.ip}</td>
                      <td className="py-1.5 px-2 font-mono text-slate-300">{l.mac}</td>
                      <td className="py-1.5 px-2 font-mono text-white">{l.hostname || '—'}</td>
                      <td className="py-1.5 px-2">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] border ${
                            l.static
                              ? 'bg-sky-500/15 text-sky-300 border-sky-500/30'
                              : 'bg-slate-800 text-slate-300 border-slate-700'
                          }`}
                        >
                          {l.static
                            ? lang === 'ru'
                              ? 'Статическая'
                              : 'Static'
                            : lang === 'ru'
                            ? 'Динамическая'
                            : 'Dynamic'}
                        </span>
                      </td>
                      <td className="py-1.5 px-2 font-mono text-slate-400">{l.expires}</td>
                    </tr>
                  ))}
                  {leases.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-3 text-center text-slate-500">
                        {lang === 'ru' ? 'Нет активных аренд' : 'No active leases'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* SUBTAB 2: DNS (dnsmasq) */}
      {subTab === 'dns' && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <label className="flex items-center gap-2 text-xs font-semibold text-white cursor-pointer">
                  <input
                    type="checkbox"
                    checked={dns.enabled}
                    onChange={(e) => setDNS({ enabled: e.target.checked })}
                    className="accent-emerald-500"
                  />
                  {lang === 'ru' ? 'Включить DNS-сервер (dnsmasq)' : 'Enable DNS Server (dnsmasq)'}
                </label>
                {dnsStatus && (
                  <span
                    className={`px-2 py-0.5 rounded text-[11px] border ${
                      dnsStatus.status.healthy
                        ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                        : 'bg-slate-800 text-slate-400 border-slate-700'
                    }`}
                  >
                    {dnsStatus.status.running ? 'RUNNING' : 'STOPPED'} ({dnsStatus.status.mode}) •
                    Flushes: {dnsStatus.status.flushCount}
                  </span>
                )}
              </div>

              <button
                type="button"
                onClick={handleFlushDNS}
                disabled={busy || !dns.enabled}
                className="inline-flex items-center gap-1.5 text-xs bg-amber-600/20 hover:bg-amber-600/30 text-amber-200 border border-amber-500/40 px-3 py-1.5 rounded"
              >
                <Zap className="w-3.5 h-3.5" />
                {lang === 'ru' ? 'Сбросить DNS-кэш' : 'Flush DNS Cache'}
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'Upstream DNS серверы' : 'Upstream DNS Servers'}
                </label>
                <input
                  value={dns.upstreamServers.join(', ')}
                  onChange={(e) =>
                    setDNS({
                      upstreamServers: e.target.value
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean),
                    })
                  }
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'Локальный домен' : 'Local Domain'}
                </label>
                <input
                  value={dns.localDomain}
                  onChange={(e) => setDNS({ localDomain: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'Размер кэша (записей)' : 'Cache Size'}
                </label>
                <input
                  type="number"
                  value={dns.cacheSize}
                  onChange={(e) => setDNS({ cacheSize: Number(e.target.value) || 0 })}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                />
              </div>
            </div>
          </div>

          {/* Local Hosts */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                {lang === 'ru' ? 'Локальные записи (Hosts)' : 'Local Host Records'}
              </h3>
              <button
                type="button"
                onClick={() => {
                  const next: DNSHostEntry = { hostname: 'nas.office.local', ip: '192.168.10.20' };
                  setDNS({ hosts: [...dns.hosts, next] });
                }}
                className="inline-flex items-center gap-1 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1 rounded border border-slate-700"
              >
                <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить' : 'Add'}
              </button>
            </div>
            {dns.hosts.map((h, idx) => (
              <div key={idx} className="grid grid-cols-12 gap-2 text-xs items-center">
                <input
                  value={h.hostname}
                  onChange={(e) => {
                    const next = [...dns.hosts];
                    next[idx] = { ...h, hostname: e.target.value };
                    setDNS({ hosts: next });
                  }}
                  placeholder="host.office.local"
                  className="col-span-5 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                />
                <input
                  value={h.ip}
                  onChange={(e) => {
                    const next = [...dns.hosts];
                    next[idx] = { ...h, ip: e.target.value };
                    setDNS({ hosts: next });
                  }}
                  placeholder="192.168.10.20"
                  className="col-span-3 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                />
                <input
                  value={h.comment || ''}
                  onChange={(e) => {
                    const next = [...dns.hosts];
                    next[idx] = { ...h, comment: e.target.value };
                    setDNS({ hosts: next });
                  }}
                  placeholder={lang === 'ru' ? 'Комментарий' : 'Comment'}
                  className="col-span-3 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white"
                />
                <button
                  type="button"
                  onClick={() => setDNS({ hosts: dns.hosts.filter((_, i) => i !== idx) })}
                  className="col-span-1 text-rose-400 hover:text-rose-300 flex justify-end"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>

          {/* Conditional Forwarders & NFTSet Mappings */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  {lang === 'ru' ? 'Условный форвардинг' : 'Conditional Forwarders'}
                </h3>
                <button
                  type="button"
                  onClick={() => {
                    const next: DNSConditionalForwarder = {
                      domain: 'corp.local',
                      upstreamIp: '10.10.0.53',
                    };
                    setDNS({ conditionalForwarders: [...dns.conditionalForwarders, next] });
                  }}
                  className="inline-flex items-center gap-1 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 px-2 py-1 rounded border border-slate-700"
                >
                  <Plus className="w-3.5 h-3.5" />
                </button>
              </div>
              {dns.conditionalForwarders.map((cf, idx) => (
                <div key={idx} className="flex gap-2 text-xs items-center">
                  <input
                    value={cf.domain}
                    onChange={(e) => {
                      const next = [...dns.conditionalForwarders];
                      next[idx] = { ...cf, domain: e.target.value };
                      setDNS({ conditionalForwarders: next });
                    }}
                    placeholder="corp.local"
                    className="flex-1 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                  />
                  <input
                    value={cf.upstreamIp}
                    onChange={(e) => {
                      const next = [...dns.conditionalForwarders];
                      next[idx] = { ...cf, upstreamIp: e.target.value };
                      setDNS({ conditionalForwarders: next });
                    }}
                    placeholder="10.10.0.53"
                    className="w-32 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      setDNS({
                        conditionalForwarders: dns.conditionalForwarders.filter(
                          (_, i) => i !== idx
                        ),
                      })
                    }
                    className="text-rose-400 hover:text-rose-300"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  nftset (4#inet#gatecontrol#&lt;set&gt;)
                </h3>
                <button
                  type="button"
                  onClick={() => {
                    const next: DNSNFTSetMapping = {
                      domain: 'example.com',
                      setName: 'vpn_domains_v4',
                      enabled: true,
                    };
                    setDNS({ nftsetMappings: [...dns.nftsetMappings, next] });
                  }}
                  className="inline-flex items-center gap-1 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 px-2 py-1 rounded border border-slate-700"
                >
                  <Plus className="w-3.5 h-3.5" />
                </button>
              </div>
              {dns.nftsetMappings.map((m, idx) => (
                <div key={idx} className="flex gap-2 text-xs items-center">
                  <input
                    type="checkbox"
                    checked={m.enabled}
                    onChange={(e) => {
                      const next = [...dns.nftsetMappings];
                      next[idx] = { ...m, enabled: e.target.checked };
                      setDNS({ nftsetMappings: next });
                    }}
                    className="accent-emerald-500"
                  />
                  <input
                    value={m.domain}
                    onChange={(e) => {
                      const next = [...dns.nftsetMappings];
                      next[idx] = { ...m, domain: e.target.value };
                      setDNS({ nftsetMappings: next });
                    }}
                    placeholder="example.com"
                    className="flex-1 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                  />
                  <input
                    value={m.setName}
                    onChange={(e) => {
                      const next = [...dns.nftsetMappings];
                      next[idx] = { ...m, setName: e.target.value };
                      setDNS({ nftsetMappings: next });
                    }}
                    placeholder="set_name"
                    className="w-36 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      setDNS({
                        nftsetMappings: dns.nftsetMappings.filter((_, i) => i !== idx),
                      })
                    }
                    className="text-rose-400 hover:text-rose-300"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* dnsmasq.conf Preview */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
              {lang === 'ru' ? 'Предпросмотр dnsmasq.conf' : 'dnsmasq.conf Preview'}
            </h3>
            <pre className="bg-slate-950 border border-slate-800 rounded p-3 text-xs font-mono text-emerald-300 overflow-x-auto max-h-72">
              {dnsStatus?.config || 'Loading...'}
            </pre>
          </div>
        </div>
      )}

      {/* SUBTAB 3: Active Multi-WAN */}
      {subTab === 'multiwan' && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 text-xs font-semibold text-white cursor-pointer">
                <input
                  type="checkbox"
                  checked={mw.enabled}
                  onChange={(e) => setMW({ enabled: e.target.checked })}
                  className="accent-emerald-500"
                />
                {lang === 'ru'
                  ? 'Включить Active Multi-WAN Failover'
                  : 'Enable Active Multi-WAN Failover'}
              </label>

              <button
                type="button"
                onClick={() => handleProbe()}
                disabled={busy}
                className="inline-flex items-center gap-1.5 text-xs bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded font-medium"
              >
                <Activity className="w-3.5 h-3.5" />
                {lang === 'ru' ? 'Проверить сейчас' : 'Probe Now'}
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-5 gap-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'Режим' : 'Mode'}
                </label>
                <select
                  value={mw.mode}
                  onChange={(e) =>
                    setMW({ mode: e.target.value as 'failover' | 'load_balance' })
                  }
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-white"
                >
                  <option value="failover">Failover</option>
                  <option value="load_balance">Load Balance</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'Интервал (сек)' : 'Interval (sec)'}
                </label>
                <input
                  type="number"
                  value={mw.probeIntervalSec}
                  onChange={(e) => setMW({ probeIntervalSec: Number(e.target.value) || 10 })}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Fail Threshold</label>
                <input
                  type="number"
                  value={mw.failThreshold}
                  onChange={(e) => setMW({ failThreshold: Number(e.target.value) || 3 })}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Recover Threshold</label>
                <input
                  type="number"
                  value={mw.recoverThreshold}
                  onChange={(e) => setMW({ recoverThreshold: Number(e.target.value) || 2 })}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">
                  {lang === 'ru' ? 'Цели (IP)' : 'Probe Targets'}
                </label>
                <input
                  value={mw.probeTargets.join(', ')}
                  onChange={(e) =>
                    setMW({
                      probeTargets: e.target.value
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean),
                    })
                  }
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1.5 text-white font-mono"
                />
              </div>
            </div>
          </div>

          {/* Live Channel Cards */}
          {mwStatus && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {mwStatus.channels.map((ch) => (
                <div
                  key={ch.id}
                  className={`bg-slate-900 border rounded-lg p-4 space-y-2 ${
                    ch.active ? 'border-emerald-500/60' : 'border-slate-800'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-sm font-semibold text-white flex items-center gap-2">
                        {ch.name}
                        {ch.active && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">
                            ACTIVE GW
                          </span>
                        )}
                      </div>
                      <div className="text-xs font-mono text-slate-400">
                        {ch.interface} • gw {ch.gateway || 'dhcp'} • prio {ch.priority} • weight{' '}
                        {ch.weight}
                      </div>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded text-xs font-semibold uppercase border ${stateBadge(
                        ch.state
                      )}`}
                    >
                      {ch.state}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300 font-mono">
                    <span>RTT: {ch.latencyMs > 0 ? `${ch.latencyMs} ms` : '—'}</span>
                    <span>
                      OK/Fail: {ch.consecutiveOk}/{ch.consecutiveFail}
                    </span>
                    {ch.lastError && <span className="text-rose-400">{ch.lastError}</span>}
                  </div>

                  <div className="flex items-center gap-2 pt-1">
                    <button
                      type="button"
                      disabled={busy || !ch.enabled || ch.state === 'down' || ch.active}
                      onClick={() => handleProbe({ forceChannelId: ch.id })}
                      className="text-xs px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 border border-slate-700"
                    >
                      {lang === 'ru' ? 'Сделать активным' : 'Set Active'}
                    </button>
                    <button
                      type="button"
                      disabled={busy || !ch.enabled}
                      onClick={() =>
                        handleProbe({
                          simulateDown: { channelId: ch.id, down: !ch.simulatedDown },
                        })
                      }
                      className={`text-xs px-2.5 py-1 rounded border ${
                        ch.simulatedDown
                          ? 'bg-emerald-600/20 text-emerald-300 border-emerald-500/40'
                          : 'bg-rose-600/20 text-rose-300 border-rose-500/40'
                      }`}
                    >
                      {ch.simulatedDown
                        ? lang === 'ru'
                          ? 'Восстановить (Mock)'
                          : 'Restore (Mock)'
                        : lang === 'ru'
                        ? 'Имитировать падение (Mock)'
                        : 'Simulate Down (Mock)'}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Configured Channels Editor */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                {lang === 'ru' ? 'Настройка WAN-каналов' : 'WAN Channels Configuration'}
              </h3>
              <button
                type="button"
                onClick={() => {
                  const next: MultiWANChannel = {
                    id: `wan${mw.channels.length + 1}`,
                    interface: `eth${mw.channels.length}`,
                    name: `ISP-${mw.channels.length + 1}`,
                    gateway: '',
                    priority: mw.channels.length + 1,
                    weight: 50,
                    enabled: true,
                  };
                  setMW({ channels: [...mw.channels, next] });
                }}
                className="inline-flex items-center gap-1 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1 rounded border border-slate-700"
              >
                <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить канал' : 'Add Channel'}
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 px-2">Вкл</th>
                    <th className="py-2 px-2">ID</th>
                    <th className="py-2 px-2">Interface</th>
                    <th className="py-2 px-2">Name</th>
                    <th className="py-2 px-2">Gateway</th>
                    <th className="py-2 px-2">Priority</th>
                    <th className="py-2 px-2">Weight</th>
                    <th className="py-2 px-2"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {mw.channels.map((ch, idx) => (
                    <tr key={idx}>
                      <td className="py-1.5 px-2">
                        <input
                          type="checkbox"
                          checked={ch.enabled}
                          onChange={(e) => {
                            const next = [...mw.channels];
                            next[idx] = { ...ch, enabled: e.target.checked };
                            setMW({ channels: next });
                          }}
                          className="accent-emerald-500"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={ch.id}
                          onChange={(e) => {
                            const next = [...mw.channels];
                            next[idx] = { ...ch, id: e.target.value };
                            setMW({ channels: next });
                          }}
                          className="w-20 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={ch.interface}
                          onChange={(e) => {
                            const next = [...mw.channels];
                            next[idx] = { ...ch, interface: e.target.value };
                            setMW({ channels: next });
                          }}
                          className="w-20 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={ch.name}
                          onChange={(e) => {
                            const next = [...mw.channels];
                            next[idx] = { ...ch, name: e.target.value };
                            setMW({ channels: next });
                          }}
                          className="w-36 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          value={ch.gateway || ''}
                          onChange={(e) => {
                            const next = [...mw.channels];
                            next[idx] = { ...ch, gateway: e.target.value };
                            setMW({ channels: next });
                          }}
                          className="w-32 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          type="number"
                          value={ch.priority}
                          onChange={(e) => {
                            const next = [...mw.channels];
                            next[idx] = { ...ch, priority: Number(e.target.value) || 1 };
                            setMW({ channels: next });
                          }}
                          className="w-16 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2">
                        <input
                          type="number"
                          value={ch.weight}
                          onChange={(e) => {
                            const next = [...mw.channels];
                            next[idx] = { ...ch, weight: Number(e.target.value) || 0 };
                            setMW({ channels: next });
                          }}
                          className="w-16 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        />
                      </td>
                      <td className="py-1.5 px-2 text-right">
                        <button
                          type="button"
                          onClick={() =>
                            setMW({ channels: mw.channels.filter((_, i) => i !== idx) })
                          }
                          className="text-rose-400 hover:text-rose-300 p-1"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
