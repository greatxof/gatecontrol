import React, { useEffect, useState } from 'react';
import { Users, ShieldCheck, Plus, Trash2, LogOut, Wifi } from 'lucide-react';
import { api } from '../api';
import { ActiveSession, GatewayConfig, Group, Lang, User } from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
  onUsersGroupsSaved: () => void;
}

export const UsersTab: React.FC<Props> = ({ lang, config, onChange, onUsersGroupsSaved }) => {
  const [sessions, setSessions] = useState<ActiveSession[]>([]);
  const [err, setErr] = useState('');

  // New user form
  const [uname, setUname] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [userGroup, setUserGroup] = useState(config.groups[0]?.id || 'grp_staff');
  const [quotaGb, setQuotaGb] = useState(50);

  // New group form
  const [gName, setGName] = useState('');
  const [gComment, setGComment] = useState('');
  const [gQuotaGb, setGQuotaGb] = useState(100);

  // Manual session form
  const [sessIp, setSessIp] = useState('');
  const [sessUser, setSessUser] = useState('ivan');

  const refreshSessions = () => {
    api.listSessions().then((r) => setSessions(r.sessions || [])).catch(() => {});
  };

  useEffect(() => {
    refreshSessions();
  }, []);

  const cp = config.captivePortal || {
    enabled: false,
    sessionTimeoutMin: 480,
    redirectUrl: '',
    allowedHosts: [],
    brandTitle: 'GateControl Corporate Access',
  };

  const updateCP = (patch: Partial<typeof cp>) => {
    onChange({ ...config, captivePortal: { ...cp, ...patch } });
  };

  const createUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    try {
      await api.createUser({
        username: uname.trim(),
        fullName: fullName.trim(),
        password,
        groups: userGroup ? [userGroup] : [],
        enabled: true,
        quotaGb,
      });
      setUname('');
      setFullName('');
      setPassword('');
      onUsersGroupsSaved();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'User error');
    }
  };

  const toggleUser = async (u: User) => {
    await api.updateUser(u.id, { ...u, enabled: !u.enabled });
    onUsersGroupsSaved();
  };

  const removeUser = async (id: string) => {
    await api.deleteUser(id);
    onUsersGroupsSaved();
  };

  const createGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    try {
      await api.createGroup({ name: gName.trim(), comment: gComment.trim(), quotaGb: gQuotaGb });
      setGName('');
      setGComment('');
      setGQuotaGb(100);
      onUsersGroupsSaved();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Group error');
    }
  };

  const removeGroup = async (id: string) => {
    await api.deleteGroup(id);
    onUsersGroupsSaved();
  };

  const authorizeManual = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sessIp.trim()) return;
    try {
      const res = await api.createSession(sessIp.trim(), sessUser.trim() || 'manual', ['grp_staff'], cp.sessionTimeoutMin || 480);
      setSessions(res.sessions || []);
      setSessIp('');
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Session error');
    }
  };

  const revokeSession = async (ip: string) => {
    const res = await api.deleteSession(ip);
    setSessions(res.sessions || []);
  };

  return (
    <div className="space-y-4">
      {err && <div className="bg-rose-950/80 border border-rose-700 text-rose-200 text-xs px-3 py-2 rounded">{err}</div>}

      {/* Captive Portal Settings + Active Sessions */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Wifi className="w-4 h-4 text-emerald-400" />
              {lang === 'ru' ? 'Captive Portal (Авторизация в сети)' : 'Captive Portal Settings'}
            </h3>
            <label className="flex items-center gap-2 text-xs">
              <span>{lang === 'ru' ? 'Включён' : 'Enabled'}</span>
              <input type="checkbox" checked={cp.enabled} onChange={(e) => updateCP({ enabled: e.target.checked })} className="accent-emerald-500" />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Заголовок портала' : 'Portal Title'}</label>
              <input
                value={cp.brandTitle}
                onChange={(e) => updateCP({ brandTitle: e.target.value })}
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Таймаут сессии (мин)' : 'Session Timeout (min)'}</label>
              <input
                type="number"
                value={cp.sessionTimeoutMin}
                onChange={(e) => updateCP({ sessionTimeoutMin: Number(e.target.value) })}
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
              />
            </div>
            <div className="col-span-2">
              <label className="block text-slate-400 mb-1">
                {lang === 'ru' ? 'Walled Garden (разрешённые IP/CIDR без входа, через запятую)' : 'Walled Garden (comma-separated IP/CIDR)'}
              </label>
              <input
                value={(cp.allowedHosts || []).join(', ')}
                onChange={(e) =>
                  updateCP({
                    allowedHosts: e.target.value
                      .split(',')
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
                placeholder="192.168.10.20, 10.0.0.0/24"
                className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
              />
            </div>
          </div>
          <p className="text-[11px] text-slate-500">
            {lang === 'ru'
              ? `Порт Captive Portal: :${config.system.portalPort}. Поддерживаются OS-пробы Apple, Android/ChromeOS, Windows NCSI и Firefox.`
              : `Captive Portal Port: :${config.system.portalPort}. Supports Apple, Android, Windows NCSI, and Firefox probes.`}
          </p>
        </div>

        {/* Active Sessions */}
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-sky-400" />
              {lang === 'ru' ? `Активные сессии (${sessions.length})` : `Active Sessions (${sessions.length})`}
            </h3>
            <button onClick={refreshSessions} className="text-xs text-slate-400 hover:text-white">
              {lang === 'ru' ? 'Обновить' : 'Refresh'}
            </button>
          </div>
          <form onSubmit={authorizeManual} className="flex gap-2 text-xs">
            <input
              value={sessIp}
              onChange={(e) => setSessIp(e.target.value)}
              placeholder="192.168.10.55"
              className="flex-1 bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono"
            />
            <input
              value={sessUser}
              onChange={(e) => setSessUser(e.target.value)}
              placeholder="username"
              className="w-28 bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5"
            />
            <button type="submit" className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded font-medium">
              {lang === 'ru' ? 'Авторизовать' : 'Authorize'}
            </button>
          </form>
          <div className="max-h-40 overflow-y-auto divide-y divide-slate-800/70 text-xs">
            {sessions.length === 0 ? (
              <div className="text-slate-500 py-3 text-center">{lang === 'ru' ? 'Нет активных сессий' : 'No active sessions'}</div>
            ) : (
              sessions.map((s) => (
                <div key={s.ip} className="py-1.5 flex items-center justify-between">
                  <div>
                    <span className="font-mono text-emerald-300">{s.ip}</span>{' '}
                    <span className="text-slate-200 font-medium">{s.username}</span>{' '}
                    <span className="text-slate-500">({s.source})</span>
                  </div>
                  <button onClick={() => revokeSession(s.ip)} className="text-rose-400 hover:text-rose-300 inline-flex items-center gap-1">
                    <LogOut className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Отключить' : 'Revoke'}
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Users & Groups CRUD */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Users className="w-4 h-4 text-emerald-400" />
            {lang === 'ru' ? 'Пользователи' : 'Users'}
          </h3>
          <form onSubmit={createUser} className="grid grid-cols-2 sm:grid-cols-6 gap-2 text-xs">
            <input value={uname} onChange={(e) => setUname(e.target.value)} placeholder="Логин" required className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5" />
            <input value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="ФИО" className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5" />
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Пароль (≥6)" required className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5" />
            <select value={userGroup} onChange={(e) => setUserGroup(e.target.value)} className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5">
              {(config.groups || []).map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
            <input
              type="number"
              min={0}
              value={quotaGb}
              onChange={(e) => setQuotaGb(Number(e.target.value))}
              title={lang === 'ru' ? 'Квота (GB, 0 = безлимит)' : 'Quota (GB, 0 = unlimited)'}
              placeholder="Quota GB"
              className="bg-slate-950 border border-slate-800 rounded px-2 py-1.5 font-mono"
            />
            <button type="submit" className="bg-emerald-600 hover:bg-emerald-500 text-white rounded px-3 py-1.5 font-medium inline-flex items-center justify-center gap-1">
              <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить' : 'Add'}
            </button>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="text-left py-2">Логин</th>
                  <th className="text-left py-2">ФИО</th>
                  <th className="text-left py-2">Группы</th>
                  <th className="text-left py-2">Квота (GB)</th>
                  <th className="text-left py-2">Статус</th>
                  <th className="text-right py-2">Действия</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {(config.users || []).map((u) => (
                  <tr key={u.id}>
                    <td className="py-2 font-mono text-white">{u.username}</td>
                    <td className="py-2 text-slate-300">{u.fullName}</td>
                    <td className="py-2 text-slate-400">{(u.groups || []).join(', ')}</td>
                    <td className="py-2">{u.quotaGb || '∞'}</td>
                    <td className="py-2">
                      <button
                        onClick={() => toggleUser(u)}
                        className={`px-2 py-0.5 rounded text-[11px] ${u.enabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-400'}`}
                      >
                        {u.enabled ? 'Активен' : 'Отключён'}
                      </button>
                    </td>
                    <td className="py-2 text-right">
                      <button onClick={() => removeUser(u.id)} className="text-rose-400 hover:text-rose-300">
                        <Trash2 className="w-3.5 h-3.5 inline" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Groups */}
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">{lang === 'ru' ? 'Группы' : 'Groups'}</h3>
          <form onSubmit={createGroup} className="space-y-2 text-xs">
            <input value={gName} onChange={(e) => setGName(e.target.value)} placeholder="Название группы" required className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5" />
            <div className="flex gap-2">
              <input value={gComment} onChange={(e) => setGComment(e.target.value)} placeholder="Комментарий" className="flex-1 bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5" />
              <input
                type="number"
                min={0}
                value={gQuotaGb}
                onChange={(e) => setGQuotaGb(Number(e.target.value))}
                placeholder="GB"
                title={lang === 'ru' ? 'Квота группы (GB)' : 'Group Quota (GB)'}
                className="w-20 bg-slate-950 border border-slate-800 rounded px-2 py-1.5 font-mono"
              />
            </div>
            <button type="submit" className="w-full bg-slate-800 hover:bg-slate-700 text-slate-100 rounded py-1.5 font-medium">
              + {lang === 'ru' ? 'Создать группу' : 'Create Group'}
            </button>
          </form>
          <div className="divide-y divide-slate-800/70 text-xs">
            {(config.groups || []).map((g: Group) => (
              <div key={g.id} className="py-2 flex items-center justify-between gap-2">
                <div>
                  <div className="font-medium text-slate-200">
                    {g.name}{' '}
                    <span className="text-[11px] font-mono text-emerald-400">
                      ({g.quotaGb ? `${g.quotaGb} GB` : '∞'})
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-500 font-mono">{g.id}</div>
                </div>
                <button onClick={() => removeGroup(g.id)} className="text-rose-400 hover:text-rose-300">
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
