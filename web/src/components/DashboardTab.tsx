import React from 'react';
import { Activity, ShieldCheck, Cpu, Ban, ArrowDown, ArrowUp } from 'lucide-react';
import { AuditReport, Lang, TelemetryPayload } from '../types';
import { t } from '../i18n';

interface Props {
  lang: Lang;
  telemetry: TelemetryPayload | null;
  history: { ts: string; rx: number; tx: number }[];
  audit: AuditReport | null;
  onOpenSecurity: () => void;
}

function formatUptime(sec: number): string {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  return `${h}ч ${m}м ${s}с`;
}

export const DashboardTab: React.FC<Props> = ({ lang, telemetry, history, audit, onOpenSecurity }) => {
  const maxRate = Math.max(10, ...history.map((h) => Math.max(h.rx, h.tx)));

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span>{t(lang, 'securityScore')}</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold text-white tabular-nums">{audit ? `${audit.score}/100` : '—'}</span>
            {audit && (
              <span className={`text-xs font-semibold px-1.5 py-0.5 rounded ${
                audit.score >= 85 ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'
              }`}>
                {audit.grade}
              </span>
            )}
          </div>
          <button onClick={onOpenSecurity} className="mt-1.5 text-[11px] text-emerald-400 hover:underline">
            {lang === 'ru' ? 'Открыть аудит периметра →' : 'Open perimeter audit →'}
          </button>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span>{lang === 'ru' ? 'Авто-бан WAN' : 'WAN Auto-Bans'}</span>
            <Ban className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold text-white tabular-nums">{telemetry?.bannedCount ?? 0}</div>
          <div className="text-[11px] text-slate-500 mt-1">
            {lang === 'ru' ? 'Активных IP в @wan_autobanned' : 'Active IPs in @wan_autobanned'}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span>{lang === 'ru' ? 'Драйвер и Память' : 'Driver & RAM'}</span>
            <Cpu className="w-4 h-4 text-sky-400" />
          </div>
          <div className="text-2xl font-bold text-white tabular-nums">{telemetry ? `${telemetry.memoryMB} MB` : '—'}</div>
          <div className="text-[11px] text-slate-500 mt-1">
            {lang === 'ru' ? 'Режим ядра:' : 'Driver:'} <span className="text-sky-300 uppercase">{telemetry?.driverMode ?? '—'}</span>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span>{lang === 'ru' ? 'Аптайм демона' : 'Daemon Uptime'}</span>
            <Activity className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold text-white tabular-nums">{telemetry ? formatUptime(telemetry.uptimeSec) : '—'}</div>
          <div className="text-[11px] text-slate-500 mt-1">Goroutines: {telemetry?.goroutines ?? '—'}</div>
        </div>
      </div>

      {/* Live Throughput Chart */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            {lang === 'ru' ? 'Трафик WAN в реальном времени (Мбит/с)' : 'Live WAN Throughput (Mbps)'}
          </h3>
          <div className="flex items-center gap-4 text-xs">
            <span className="flex items-center gap-1 text-emerald-400"><ArrowDown className="w-3.5 h-3.5" /> RX (Вход)</span>
            <span className="flex items-center gap-1 text-sky-400"><ArrowUp className="w-3.5 h-3.5" /> TX (Исход)</span>
          </div>
        </div>
        <div className="h-36 flex items-end gap-1 border-b border-l border-slate-800 p-2 bg-slate-950/60 rounded">
          {history.map((pt, i) => (
            <div key={i} className="flex-1 flex items-end gap-0.5 h-full">
              <div
                className="flex-1 bg-emerald-500/80 rounded-t transition-all duration-300"
                style={{ height: `${Math.min(100, (pt.rx / maxRate) * 100)}%` }}
                title={`RX: ${pt.rx.toFixed(1)} Mbps`}
              />
              <div
                className="flex-1 bg-sky-500/80 rounded-t transition-all duration-300"
                style={{ height: `${Math.min(100, (pt.tx / maxRate) * 100)}%` }}
                title={`TX: ${pt.tx.toFixed(1)} Mbps`}
              />
            </div>
          ))}
        </div>
      </div>

      {/* Interfaces Status Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-4 py-2.5 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-300">
          {lang === 'ru' ? 'Состояние сетевых интерфейсов' : 'Network Interfaces Status'}
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 px-3">Интерфейс</th>
              <th className="py-2 px-3">Роль</th>
              <th className="py-2 px-3">Статус</th>
              <th className="py-2 px-3">IPv4</th>
              <th className="py-2 px-3 text-right">RX (Мбит/с)</th>
              <th className="py-2 px-3 text-right">TX (Мбит/с)</th>
              <th className="py-2 px-3 text-right">Пинг</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {(telemetry?.interfaces || []).map((iface) => (
              <tr key={iface.name} className="hover:bg-slate-800/40">
                <td className="py-2 px-3 font-mono font-semibold text-white">{iface.name}</td>
                <td className="py-2 px-3 uppercase">
                  <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                    iface.role === 'wan' ? 'bg-amber-500/20 text-amber-300' : 'bg-sky-500/20 text-sky-300'
                  }`}>{iface.role}</span>
                </td>
                <td className="py-2 px-3">
                  <span className={`inline-flex items-center gap-1.5 ${iface.linkUp ? 'text-emerald-400' : 'text-slate-500'}`}>
                    <span className={`w-2 h-2 rounded-full ${iface.linkUp ? 'bg-emerald-400' : 'bg-slate-600'}`} />
                    {iface.linkUp ? 'UP' : 'DOWN'}
                  </span>
                </td>
                <td className="py-2 px-3 font-mono text-slate-300">{iface.ipv4 || '—'}</td>
                <td className="py-2 px-3 text-right font-mono tabular-nums text-emerald-300">{iface.rxMbps.toFixed(2)}</td>
                <td className="py-2 px-3 text-right font-mono tabular-nums text-sky-300">{iface.txMbps.toFixed(2)}</td>
                <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-400">
                  {iface.latencyMs > 0 ? `${iface.latencyMs} ms` : '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
