import React, { useState } from 'react';
import { ShieldAlert, ShieldCheck, RefreshCw, Ban, Trash2, KeyRound, Plus } from 'lucide-react';
import { api } from '../api';
import { AuditReport, BannedIP, GatewayConfig, Lang } from '../types';
import { t } from '../i18n';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
  audit: AuditReport | null;
  onRefreshAudit: () => void;
  bans: BannedIP[];
  onBansChange: (b: BannedIP[]) => void;
  totpEnabled: boolean;
  onTotpStatusChange: () => void;
}

export const SecurityTab: React.FC<Props> = ({
  lang,
  config,
  onChange,
  audit,
  onRefreshAudit,
  bans,
  onBansChange,
  totpEnabled,
  onTotpStatusChange,
}) => {
  const [banIp, setBanIp] = useState('');
  const [banReason, setBanReason] = useState('manual_block');
  const [totpSetup, setTotpSetup] = useState<{ secret: string; uri: string; qrDataUri?: string } | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState('');
  const [totpMsg, setTotpMsg] = useState('');

  const sec = config.security;
  const updateSec = (patch: Partial<typeof sec>) => {
    onChange({ ...config, security: { ...sec, ...patch } });
  };

  const addBan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!banIp.trim()) return;
    try {
      const res = await api.addBan(banIp.trim(), banReason, 1440);
      onBansChange(res.bans);
      setBanIp('');
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Ban error');
    }
  };

  const removeBan = async (ip: string) => {
    const res = await api.removeBan(ip);
    onBansChange(res.bans);
  };

  const startTotp = async () => {
    setTotpMsg('');
    const data = await api.totpSetup();
    setTotpSetup(data);
  };

  const confirmTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.totpEnable(totpVerifyCode);
      setTotpSetup(null);
      setTotpVerifyCode('');
      setTotpMsg('2FA TOTP успешно активирован.');
      onTotpStatusChange();
      onRefreshAudit();
    } catch (err) {
      setTotpMsg(err instanceof Error ? err.message : 'Ошибка проверки кода');
    }
  };

  const disableTotp = async () => {
    await api.totpDisable();
    setTotpMsg('2FA TOTP отключён.');
    onTotpStatusChange();
    onRefreshAudit();
  };

  return (
    <div className="space-y-4">
      {/* Top Perimeter Protection Toggles */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            {lang === 'ru' ? 'Активная защита периметра WAN (Zero-Fingerprint)' : 'Active WAN Perimeter Defense'}
          </h3>
          <div className="space-y-2 text-xs">
            <label className="flex items-center justify-between py-1 border-b border-slate-800/60">
              <span>Stealth WAN (тихий DROP закрытых портов без TCP RST)</span>
              <input type="checkbox" checked={sec.stealthWan} onChange={(e) => updateSec({ stealthWan: e.target.checked })} className="accent-emerald-500" />
            </label>
            <label className="flex items-center justify-between py-1 border-b border-slate-800/60">
              <span>Блокировать ICMP Ping со стороны WAN</span>
              <input type="checkbox" checked={sec.blockWanPing} onChange={(e) => updateSec({ blockWanPing: e.target.checked })} className="accent-emerald-500" />
            </label>
            <label className="flex items-center justify-between py-1 border-b border-slate-800/60">
              <span>Ловушка сканеров портов (22, 23, 445, 3389, 4080, 4081, 8443 → авто-бан)</span>
              <input type="checkbox" checked={sec.portScanTrap} onChange={(e) => updateSec({ portScanTrap: e.target.checked })} className="accent-emerald-500" />
            </label>
            <label className="flex items-center justify-between py-1 border-b border-slate-800/60">
              <span>Bogon / Martian фильтр (отсечение спуфинга на WAN)</span>
              <input type="checkbox" checked={sec.bogonFilter} onChange={(e) => updateSec({ bogonFilter: e.target.checked })} className="accent-emerald-500" />
            </label>
            <label className="flex items-center justify-between py-1">
              <span>Threat Intelligence Feeds (Spamhaus DROP / FireHOL)</span>
              <input type="checkbox" checked={sec.threatFeedsEnabled} onChange={(e) => updateSec({ threatFeedsEnabled: e.target.checked })} className="accent-emerald-500" />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2 pt-1 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Попыток до бана (Brute-force)</label>
              <input
                type="number"
                value={sec.bruteforceMaxAttempts}
                onChange={(e) => updateSec({ bruteforceMaxAttempts: Number(e.target.value) || 5 })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Срок авто-бана (минут)</label>
              <input
                type="number"
                value={sec.autoBanDurationMin}
                onChange={(e) => updateSec({ autoBanDurationMin: Number(e.target.value) || 1440 })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1 text-white"
              />
            </div>
          </div>
        </div>

        {/* 2FA TOTP Card */}
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
              <KeyRound className="w-4 h-4 text-emerald-400" /> Двухфакторная защита админа (2FA TOTP)
            </h3>
            <span className={`text-[11px] font-semibold px-2 py-0.5 rounded ${
              totpEnabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'
            }`}>
              {totpEnabled ? 'ВКЛЮЧЕНО' : 'ОТКЛЮЧЕНО'}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Совместимо с Google Authenticator, Яндекс Ключ, 2FAS и Bitwarden (RFC 6238).
          </p>
          {totpMsg && <div className="text-xs text-emerald-300 bg-emerald-950/50 border border-emerald-800 rounded p-2">{totpMsg}</div>}

          {!totpEnabled && !totpSetup && (
            <button onClick={startTotp} className="bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium px-3 py-1.5 rounded">
              Настроить 2FA TOTP
            </button>
          )}

          {totpSetup && (
            <form onSubmit={confirmTotp} className="space-y-2 bg-slate-950 border border-slate-800 rounded p-3 text-xs">
              <div className="flex flex-col sm:flex-row items-start gap-3">
                {totpSetup.qrDataUri && (
                  <img
                    src={totpSetup.qrDataUri}
                    alt="TOTP 2FA QR Code"
                    className="w-28 h-28 rounded bg-white p-1 shrink-0"
                  />
                )}
                <div className="space-y-1.5 flex-1">
                  <div className="text-slate-400">Секретный ключ (Base32):</div>
                  <div className="font-mono text-emerald-300 select-all break-all">{totpSetup.secret}</div>
                  <div className="text-slate-500 break-all text-[11px]">URI: {totpSetup.uri}</div>
                </div>
              </div>
              <div className="flex gap-2 pt-1">
                <input
                  value={totpVerifyCode}
                  onChange={(e) => setTotpVerifyCode(e.target.value)}
                  placeholder="6-значный код"
                  maxLength={6}
                  className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1 text-white font-mono w-36"
                  required
                />
                <button type="submit" className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1 rounded">
                  Подтвердить
                </button>
              </div>
            </form>
          )}

          {totpEnabled && (
            <button onClick={disableTotp} className="border border-rose-700/60 text-rose-300 hover:bg-rose-950/40 text-xs px-3 py-1.5 rounded">
              Отключить 2FA
            </button>
          )}
        </div>
      </div>

      {/* Security Self-Audit */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              {lang === 'ru' ? 'Аудит безопасности периметра' : 'Perimeter Security Self-Audit'}
            </h3>
            {audit && (
              <span className={`px-2 py-0.5 rounded text-xs font-bold ${
                audit.score >= 85 ? 'bg-emerald-500/20 text-emerald-300' : 'bg-amber-500/20 text-amber-300'
              }`}>
                {audit.score}/100 ({audit.grade})
              </span>
            )}
          </div>
          <button
            onClick={onRefreshAudit}
            className="inline-flex items-center gap-1.5 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1 rounded"
          >
            <RefreshCw className="w-3.5 h-3.5" /> {t(lang, 'runAudit')}
          </button>
        </div>

        <div className="divide-y divide-slate-800/70">
          {(audit?.checks || []).map((c) => (
            <div key={c.id} className="py-2 flex items-start gap-2.5 text-xs">
              {c.passed ? (
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              ) : (
                <ShieldAlert className={`w-4 h-4 shrink-0 mt-0.5 ${c.severity === 'critical' ? 'text-rose-400' : 'text-amber-400'}`} />
              )}
              <div className="flex-1">
                <div className="font-medium text-slate-100">{lang === 'ru' ? c.titleRu : c.titleEn}</div>
                <div className="text-slate-400 text-[11px]">{lang === 'ru' ? c.detailRu : c.detailEn}</div>
                {!c.passed && (
                  <div className="text-amber-300/90 text-[11px] mt-0.5">
                    → {lang === 'ru' ? c.fixHintRu : c.fixHintEn}
                  </div>
                )}
              </div>
              <span className={`uppercase text-[10px] font-bold px-1.5 py-0.5 rounded ${
                c.passed
                  ? 'bg-emerald-500/15 text-emerald-300'
                  : c.severity === 'critical'
                  ? 'bg-rose-500/20 text-rose-300'
                  : 'bg-amber-500/20 text-amber-300'
              }`}>
                {c.severity}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Active Bans Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <Ban className="w-4 h-4 text-rose-400" /> Заблокированные IP (@wan_autobanned_v4)
          </h3>
          <form onSubmit={addBan} className="flex items-center gap-2 text-xs">
            <input
              value={banIp}
              onChange={(e) => setBanIp(e.target.value)}
              placeholder="IP для бана (напр. 45.10.20.30)"
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1 text-white font-mono w-48"
            />
            <input
              value={banReason}
              onChange={(e) => setBanReason(e.target.value)}
              placeholder="Причина"
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1 text-white w-32"
            />
            <button type="submit" className="inline-flex items-center gap-1 bg-rose-600 hover:bg-rose-500 text-white px-2.5 py-1 rounded">
              <Plus className="w-3.5 h-3.5" /> Забанить
            </button>
          </form>
        </div>

        <table className="w-full text-left border-collapse text-xs">
          <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-1.5 px-3">IP-адрес</th>
              <th className="py-1.5 px-3">Причина</th>
              <th className="py-1.5 px-3">Истекает</th>
              <th className="py-1.5 px-3 text-right">Действие</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {bans.length === 0 ? (
              <tr>
                <td colSpan={4} className="py-4 text-center text-slate-500">
                  Активных блокировок пока нет.
                </td>
              </tr>
            ) : (
              bans.map((b) => (
                <tr key={b.ip}>
                  <td className="py-1.5 px-3 font-mono text-rose-300">{b.ip}</td>
                  <td className="py-1.5 px-3 text-slate-300">{b.reason}</td>
                  <td className="py-1.5 px-3 text-slate-400 font-mono">{new Date(b.expiresAt).toLocaleString()}</td>
                  <td className="py-1.5 px-3 text-right">
                    <button onClick={() => removeBan(b.ip)} className="text-slate-400 hover:text-emerald-400 inline-flex items-center gap-1">
                      <Trash2 className="w-3.5 h-3.5" /> Снять бан
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
