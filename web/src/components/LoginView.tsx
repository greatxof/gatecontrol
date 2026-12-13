import React, { useState } from 'react';
import { Shield, Lock, KeyRound, AlertTriangle } from 'lucide-react';
import { api } from '../api';
import { Lang } from '../types';
import { t } from '../i18n';

interface Props {
  lang: Lang;
  onLangChange: (l: Lang) => void;
  onSuccess: () => void;
}

export const LoginView: React.FC<Props> = ({ lang, onLangChange, onSuccess }) => {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [needsTotp, setNeedsTotp] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await api.login(username, password, needsTotp ? totpCode : undefined);
      if (res.totpRequired) {
        setNeedsTotp(true);
        setLoading(false);
        return;
      }
      onSuccess();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-xl shadow-2xl p-6">
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-emerald-600/20 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
              <Shield className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-lg font-bold text-white tracking-tight">GateControl</h1>
              <p className="text-xs text-slate-400">{t(lang, 'brandSub')}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onLangChange(lang === 'ru' ? 'en' : 'ru')}
            className="px-2 py-1 text-xs rounded border border-slate-700 text-slate-300 hover:bg-slate-800"
          >
            {lang.toUpperCase()}
          </button>
        </div>

        <h2 className="text-sm font-semibold text-slate-200 mb-4">{t(lang, 'loginTitle')}</h2>

        {error && (
          <div className="mb-4 p-2.5 rounded bg-red-950/60 border border-red-700/60 text-red-200 text-xs flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 text-red-400" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={submit} className="space-y-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">{t(lang, 'username')}</label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-2 text-sm text-white focus:outline-none focus:border-emerald-500"
              required
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">{t(lang, 'password')}</label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="GateControl!2026"
                className="w-full bg-slate-950 border border-slate-700 rounded pl-9 pr-3 py-2 text-sm text-white focus:outline-none focus:border-emerald-500"
                required
              />
            </div>
          </div>

          {needsTotp && (
            <div>
              <label className="block text-xs text-emerald-400 mb-1">{t(lang, 'totpCode')}</label>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-emerald-500 absolute left-3 top-2.5" />
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder="123456"
                  autoFocus
                  className="w-full bg-slate-950 border border-emerald-600 rounded pl-9 pr-3 py-2 text-sm text-white tracking-widest focus:outline-none"
                  required
                />
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-medium py-2 rounded text-sm transition"
          >
            {loading ? '...' : t(lang, 'signIn')}
          </button>
        </form>
      </div>
    </div>
  );
};
