import React, { useEffect, useState } from 'react';
import { ShieldCheck, Lock, Download, RefreshCw, Bug } from 'lucide-react';
import { api } from '../api';
import { CAInfo, ClamAVScanResult, ClamAVVersionInfo, GatewayConfig, Lang } from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
}

export const AntivirusTab: React.FC<Props> = ({ lang, config, onChange }) => {
  const [clamStatus, setClamStatus] = useState<{
    enabled: boolean;
    address: string;
    reachable: boolean;
    error?: string;
    versionInfo?: ClamAVVersionInfo;
  } | null>(null);
  const [caInfo, setCaInfo] = useState<CAInfo>({ exists: false });
  const [scanRes, setScanRes] = useState<ClamAVScanResult | null>(null);
  const [busyCA, setBusyCA] = useState(false);

  const av = config.antivirus;
  const updateAV = (patch: Partial<typeof av>) => {
    onChange({ ...config, antivirus: { ...av, ...patch } });
  };

  const refreshStatus = () => {
    api.getAntivirusStatus().then((r) => {
      setClamStatus(r.clamav);
      setCaInfo(r.ca);
    }).catch(() => {});
  };

  useEffect(() => {
    refreshStatus();
  }, []);

  const runEicarTest = async () => {
    const res = await api.scanTestAntivirus(true);
    setScanRes(res);
  };

  const generateCA = async () => {
    setBusyCA(true);
    try {
      const info = await api.generateSSLCA(av.sslRootCaCommonName);
      setCaInfo(info);
    } finally {
      setBusyCA(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Hybrid ClamAV */}
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Bug className="w-4 h-4 text-emerald-400" />
              {lang === 'ru' ? 'Гибридный антивирус (ClamAV INSTREAM)' : 'Hybrid Antivirus (ClamAV INSTREAM)'}
            </h3>
            {clamStatus && (
              <span
                className={`text-[11px] px-2 py-0.5 rounded ${
                  !clamStatus.enabled
                    ? 'bg-slate-800 text-slate-400'
                    : clamStatus.reachable
                    ? 'bg-emerald-500/20 text-emerald-300'
                    : 'bg-rose-500/20 text-rose-300'
                }`}
              >
                {!clamStatus.enabled ? 'Disabled' : clamStatus.reachable ? 'clamd Online' : 'clamd Offline'}
              </span>
            )}
          </div>

          <div className="space-y-2 text-xs">
            <label className="flex items-center justify-between py-1 border-b border-slate-800/60">
              <span>{lang === 'ru' ? 'Потоковое сканирование ClamAV (clamd INSTREAM)' : 'Enable ClamAV Stream Scanning'}</span>
              <input type="checkbox" checked={av.clamavEnabled} onChange={(e) => updateAV({ clamavEnabled: e.target.checked })} className="accent-emerald-500" />
            </label>
            <label className="flex items-center justify-between py-1 border-b border-slate-800/60">
              <span>{lang === 'ru' ? 'Фиды вредоносных доменов / IP (Malware Feeds)' : 'Malware Threat Feeds'}</span>
              <input type="checkbox" checked={av.malwareFeedsEnabled} onChange={(e) => updateAV({ malwareFeedsEnabled: e.target.checked })} className="accent-emerald-500" />
            </label>
          </div>

          <div className="grid grid-cols-2 gap-2 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Адрес clamd (TCP или unix://)' : 'clamd Address'}</label>
              <input
                value={av.clamavAddress || '127.0.0.1:3310'}
                onChange={(e) => updateAV({ clamavAddress: e.target.value })}
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Политика при отказе' : 'Fail Policy'}</label>
              <select
                value={av.clamavFailPolicy || 'fail_open'}
                onChange={(e) => updateAV({ clamavFailPolicy: e.target.value as 'fail_open' | 'fail_closed' })}
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
              >
                <option value="fail_open">fail_open (пропускать при сбое)</option>
                <option value="fail_closed">fail_closed (блокировать при сбое)</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Лимит файла (МБ)' : 'Max File Size (MB)'}</label>
              <input
                type="number"
                value={av.clamavMaxFileSizeMb || 25}
                onChange={(e) => updateAV({ clamavMaxFileSizeMb: Number(e.target.value) })}
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Таймаут (сек)' : 'Timeout (sec)'}</label>
              <input
                type="number"
                value={av.clamavTimeoutSec || 10}
                onChange={(e) => updateAV({ clamavTimeoutSec: Number(e.target.value) })}
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
              />
            </div>
          </div>

          <div className="flex gap-2 pt-1">
            <button onClick={refreshStatus} className="bg-slate-800 hover:bg-slate-700 text-xs px-3 py-1.5 rounded inline-flex items-center gap-1">
              <RefreshCw className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Проверить clamd' : 'Ping clamd'}
            </button>
            <button onClick={runEicarTest} className="bg-emerald-600 hover:bg-emerald-500 text-white text-xs px-3 py-1.5 rounded font-medium">
              {lang === 'ru' ? 'Тест EICAR' : 'Test EICAR Scan'}
            </button>
          </div>

          {clamStatus?.versionInfo && (
            <div className="bg-slate-950 border border-slate-800 rounded p-2.5 text-[11px] space-y-1">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">{lang === 'ru' ? 'Движок и базы (zVERSION):' : 'Engine & DB (zVERSION):'}</span>
                {clamStatus.versionInfo.mock && (
                  <span className="bg-amber-500/20 text-amber-300 px-1.5 py-0.5 rounded text-[10px]">Mock Dev DB</span>
                )}
              </div>
              <div className="font-mono text-slate-200">
                ClamAV {clamStatus.versionInfo.engineVersion} · DB #{clamStatus.versionInfo.dbVersion} · {clamStatus.versionInfo.dbDate}
              </div>
            </div>
          )}

          {scanRes && (
            <div className={`p-2.5 rounded border text-xs ${scanRes.infected ? 'bg-rose-950/50 border-rose-700 text-rose-200' : 'bg-slate-950 border-slate-800 text-slate-300'}`}>
              action={scanRes.action} · infected={String(scanRes.infected)} · {scanRes.durationMs}ms
              {scanRes.signature && <div className="font-mono text-rose-300">Signature: {scanRes.signature}</div>}
              {scanRes.error && <div className="text-amber-300">Note: {scanRes.error}</div>}
            </div>
          )}
        </div>

        {/* Optional SSL Inspection & Root CA */}
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Lock className="w-4 h-4 text-amber-400" />
              {lang === 'ru' ? 'SSL-инспекция (Опционально)' : 'Optional SSL Inspection'}
            </h3>
            <label className="flex items-center gap-2 text-xs">
              <span>{lang === 'ru' ? 'Включена' : 'Enabled'}</span>
              <input
                type="checkbox"
                checked={av.sslInspectionEnabled}
                onChange={(e) => updateAV({ sslInspectionEnabled: e.target.checked })}
                className="accent-amber-500"
              />
            </label>
          </div>

          <p className="text-[11px] text-slate-400 bg-slate-950 border border-slate-800 rounded p-2.5">
            {lang === 'ru'
              ? 'По умолчанию выключена. Для глубокой проверки HTTPS требуется установка локального Root CA на клиентские устройства и настройка bypass-списка банковских/государственных доменов.'
              : 'Disabled by default. Requires installing the local Root CA on client devices and maintaining a bypass list for banking/gov domains.'}
          </p>

          <div className="text-xs space-y-2">
            <div>
              <label className="block text-slate-400 mb-1">Root CA Common Name</label>
              <input
                value={av.sslRootCaCommonName || 'GateControl Local Inspection Root CA'}
                onChange={(e) => updateAV({ sslRootCaCommonName: e.target.value })}
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
              />
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded p-2.5 space-y-1">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">{lang === 'ru' ? 'Статус Root CA:' : 'Root CA Status:'}</span>
                <span className={caInfo.exists ? 'text-emerald-400 font-medium' : 'text-amber-400'}>
                  {caInfo.exists ? (lang === 'ru' ? 'Сгенерирован' : 'Generated') : (lang === 'ru' ? 'Не создан' : 'Not Generated')}
                </span>
              </div>
              {caInfo.exists && (
                <>
                  <div className="text-[11px] text-slate-300 truncate">CN: {caInfo.commonName}</div>
                  <div className="text-[11px] text-slate-500 font-mono truncate">SHA256: {caInfo.fingerprintSha256}</div>
                </>
              )}
            </div>

            <div className="flex gap-2">
              <button
                onClick={generateCA}
                disabled={busyCA}
                className="bg-amber-600 hover:bg-amber-500 text-white px-3 py-1.5 rounded font-medium inline-flex items-center gap-1"
              >
                <ShieldCheck className="w-3.5 h-3.5" /> {caInfo.exists ? 'Пересоздать Root CA' : 'Сгенерировать Root CA'}
              </button>
              {caInfo.exists && (
                <a
                  href="/api/v1/antivirus/ca/download"
                  className="bg-slate-800 hover:bg-slate-700 text-slate-100 px-3 py-1.5 rounded inline-flex items-center gap-1"
                >
                  <Download className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Скачать (.crt)' : 'Download (.crt)'}
                </a>
              )}
            </div>

            <div>
              <label className="block text-slate-400 mb-1">
                {lang === 'ru' ? 'Bypass-список доменов (через запятую, не расшифровываются)' : 'SSL Bypass Domains (comma-separated)'}
              </label>
              <textarea
                rows={3}
                value={(av.sslBypassDomains || []).join(', ')}
                onChange={(e) =>
                  updateAV({
                    sslBypassDomains: e.target.value
                      .split(',')
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
              />
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
