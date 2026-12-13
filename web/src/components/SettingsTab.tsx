import React, { useState } from 'react';
import { Download, Upload, Wand2, Key, Lock, ShieldCheck, Sparkles } from 'lucide-react';
import { api } from '../api';
import { GatewayConfig, Lang } from '../types';
import { t } from '../i18n';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
  onImported: (cfg: GatewayConfig) => void;
  onPasswordChanged: () => void;
  onOpenSetupWizard: () => void;
}

function setupCompletedBadgeLabel(completed: boolean | undefined, lang: Lang): string {
  if (completed) {
    return lang === 'ru' ? 'Пройден' : 'Completed';
  }
  return lang === 'ru' ? 'Не пройден' : 'Not Completed';
}

export const SettingsTab: React.FC<Props> = ({
  lang,
  config,
  onChange,
  onImported,
  onPasswordChanged,
  onOpenSetupWizard,
}) => {
  const [curPass, setCurPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [passMsg, setPassMsg] = useState('');
  const [portWarn, setPortWarn] = useState('');
  const [encPass, setEncPass] = useState('');
  const [restorePass, setRestorePass] = useState('');
  const [encMsg, setEncMsg] = useState('');
  const [encErr, setEncErr] = useState('');

  const sys = config.system;
  const updateSys = (patch: Partial<typeof sys>) => {
    onChange({ ...config, system: { ...sys, ...patch } });
  };

  const handlePortChange = (val: number) => {
    const s = String(val);
    if (s.includes('443') || [4080, 4081, 8080, 8006, 10000].includes(val)) {
      setPortWarn(`Порт ${val} запрещён политикой Zero-Fingerprint (нельзя использовать цифры 443 или известные порты Kerio).`);
    } else {
      setPortWarn('');
    }
    updateSys({ adminPort: val });
  };

  const suggestPort = async () => {
    const res = await api.suggestPort();
    setPortWarn('');
    updateSys({ adminPort: res.port });
  };

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPassMsg('');
    try {
      await api.changePassword(curPass, newPass);
      setCurPass('');
      setNewPass('');
      setPassMsg('Пароль администратора успешно обновлён.');
      onPasswordChanged();
    } catch (err) {
      setPassMsg(err instanceof Error ? err.message : 'Ошибка смены пароля');
    }
  };

  const handleImport = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    try {
      const res = await api.importYaml(text);
      onImported(res.config);
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Import failed');
    }
  };

  const handleEncryptedExport = async () => {
    setEncMsg('');
    setEncErr('');
    try {
      const blob = await api.exportEncryptedBackup(encPass);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `gatecontrol-backup-${sys.hostname || 'gw'}.gcbak`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setEncMsg(lang === 'ru' ? 'Зашифрованный бэкап (.gcbak) успешно создан.' : 'Encrypted backup (.gcbak) exported.');
    } catch (err) {
      setEncErr(err instanceof Error ? err.message : 'Export failed');
    }
  };

  const handleEncryptedRestore = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setEncMsg('');
    setEncErr('');
    try {
      const text = await file.text();
      const res = await api.restoreEncryptedBackup(restorePass, text);
      onImported(res.config);
      setEncMsg(
        lang === 'ru'
          ? `Бэкап (${res.backupHostname}) применён через Safe-Apply 60s. Root CA восстановлен: ${res.restoredCa ? 'да' : 'нет'}.`
          : `Backup (${res.backupHostname}) applied via Safe-Apply 60s. Root CA restored: ${res.restoredCa ? 'yes' : 'no'}.`
      );
    } catch (err) {
      setEncErr(err instanceof Error ? err.message : 'Restore failed');
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-slate-900 border border-emerald-500/30 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="space-y-1">
          <div className="font-semibold text-white flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-emerald-400" />
            <span>{t(lang, 'setupWizardBtn')}</span>
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                config.setupCompleted
                  ? 'bg-emerald-500/20 text-emerald-300'
                  : 'bg-amber-500/20 text-amber-300'
              }`}
            >
              {setupCompletedBadgeLabel(config.setupCompleted, lang)}
            </span>
          </div>
          <p className="text-slate-400">{t(lang, 'setupWizardReopenDesc')}</p>
        </div>
        <button
          type="button"
          onClick={onOpenSetupWizard}
          className="inline-flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 text-white px-3.5 py-2 rounded font-semibold shrink-0"
        >
          <Wand2 className="w-4 h-4" /> {t(lang, 'setupWizardBtn')}
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Параметры шлюза и портов управления
          </h3>
          <div>
            <label className="block text-slate-400 mb-1">Имя узла (Hostname)</label>
            <input
              value={sys.hostname}
              onChange={(e) => updateSys({ hostname: e.target.value })}
              className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Порт веб-админки HTTPS (без цифр 443)</label>
            <div className="flex gap-2">
              <input
                type="number"
                value={sys.adminPort}
                onChange={(e) => handlePortChange(Number(e.target.value))}
                className="w-36 bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
              />
              <button
                type="button"
                onClick={suggestPort}
                className="inline-flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1.5 rounded"
              >
                <Wand2 className="w-3.5 h-3.5 text-emerald-400" /> {t(lang, 'suggestPort')}
              </button>
            </div>
            {portWarn && <div className="text-rose-400 text-[11px] mt-1">{portWarn}</div>}
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Порт Captive Portal (строго на LAN)</label>
            <input
              type="number"
              value={sys.portalPort}
              onChange={(e) => updateSys({ portalPort: Number(e.target.value) })}
              className="w-36 bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
            />
          </div>
          <label className="flex items-center gap-2 pt-1">
            <input
              type="checkbox"
              checked={sys.allowAdminOnWan}
              onChange={(e) => updateSys({ allowAdminOnWan: e.target.checked })}
              className="accent-emerald-500"
            />
            <span>Разрешить доступ к админке с WAN (не рекомендуется)</span>
          </label>
          {sys.allowAdminOnWan && (
            <div>
              <label className="block text-slate-400 mb-1">Белый список IP/CIDR для WAN (через запятую)</label>
              <input
                value={sys.adminWanWhitelist.join(', ')}
                onChange={(e) =>
                  updateSys({
                    adminWanWhitelist: e.target.value.split(',').map((s) => s.trim()).filter(Boolean),
                  })
                }
                placeholder="203.0.113.5/32"
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
              />
            </div>
          )}
        </div>

        {/* Password Change & Backup */}
        <div className="space-y-4">
          <form onSubmit={changePassword} className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
              <Key className="w-4 h-4 text-amber-400" /> Смена пароля администратора
            </h3>
            {passMsg && <div className="p-2 rounded bg-slate-800 text-emerald-300">{passMsg}</div>}
            <div>
              <label className="block text-slate-400 mb-1">Текущий пароль</label>
              <input
                type="password"
                value={curPass}
                onChange={(e) => setCurPass(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                required
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Новый пароль (мин. 8 символов)</label>
              <input
                type="password"
                value={newPass}
                onChange={(e) => setNewPass(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                required
              />
            </div>
            <button type="submit" className="bg-amber-600 hover:bg-amber-500 text-white px-3 py-1.5 rounded font-medium">
              Обновить пароль
            </button>
          </form>

          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Резервное копирование (config.yaml)
            </h3>
            <div className="flex flex-wrap gap-2">
              <a
                href="/api/v1/config/export"
                className="inline-flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-white px-3 py-1.5 rounded"
              >
                <Download className="w-3.5 h-3.5 text-emerald-400" /> {t(lang, 'exportBackup')}
              </a>
              <label className="inline-flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-white px-3 py-1.5 rounded cursor-pointer">
                <Upload className="w-3.5 h-3.5 text-sky-400" /> {t(lang, 'importBackup')}
                <input type="file" accept=".yaml,.yml" onChange={handleImport} className="hidden" />
              </label>
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
              <Lock className="w-4 h-4 text-emerald-400" /> {t(lang, 'encBackupTitle')}
            </h3>
            <p className="text-slate-400">{t(lang, 'encBackupDesc')}</p>
            {encMsg && <div className="p-2 rounded bg-emerald-950/70 border border-emerald-800 text-emerald-200">{encMsg}</div>}
            {encErr && <div className="p-2 rounded bg-rose-950/70 border border-rose-800 text-rose-200">{encErr}</div>}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <div className="space-y-2 bg-slate-950/70 border border-slate-800 rounded p-3">
                <label className="block text-slate-400">{t(lang, 'encBackupPass')}</label>
                <input
                  type="password"
                  value={encPass}
                  onChange={(e) => setEncPass(e.target.value)}
                  placeholder="••••••••"
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                />
                <button
                  type="button"
                  onClick={handleEncryptedExport}
                  disabled={encPass.length < 8}
                  className="inline-flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white px-3 py-1.5 rounded font-medium"
                >
                  <Download className="w-3.5 h-3.5" /> {t(lang, 'encBackupExportBtn')}
                </button>
              </div>

              <div className="space-y-2 bg-slate-950/70 border border-slate-800 rounded p-3">
                <label className="block text-slate-400">{t(lang, 'encBackupPass')}</label>
                <input
                  type="password"
                  value={restorePass}
                  onChange={(e) => setRestorePass(e.target.value)}
                  placeholder="••••••••"
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                />
                <label
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded font-medium ${
                    restorePass.length > 0
                      ? 'bg-sky-600 hover:bg-sky-500 text-white cursor-pointer'
                      : 'bg-slate-800 text-slate-500 cursor-not-allowed'
                  }`}
                >
                  <ShieldCheck className="w-3.5 h-3.5" /> {t(lang, 'encBackupRestoreBtn')}
                  <input
                    type="file"
                    accept=".gcbak,.json"
                    disabled={restorePass.length === 0}
                    onChange={handleEncryptedRestore}
                    className="hidden"
                  />
                </label>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
