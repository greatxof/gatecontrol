import React, { useEffect, useState } from 'react';
import { Globe, Clock, Server, FileKey2, Network, Plus, Trash2, ChevronRight, ChevronDown, Upload, KeyRound } from 'lucide-react';
import { api } from '../api';
import { DefinitionsConfig, GatewayConfig, IPGroup, Lang, ServiceDef, SSLCertificateMeta, TimeInterval, URLGroup } from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
}

type DefSubTab = 'ipgroups' | 'urlgroups' | 'time' | 'services' | 'certs';

const emptyDefs: DefinitionsConfig = {
  ipGroups: [],
  services: [],
  urlGroups: [],
  timeIntervals: [],
  sslCertificates: [],
};

const ALL_DAYS = [
  { id: 'mon', ru: 'Пн', en: 'Mon' },
  { id: 'tue', ru: 'Вт', en: 'Tue' },
  { id: 'wed', ru: 'Ср', en: 'Wed' },
  { id: 'thu', ru: 'Чт', en: 'Thu' },
  { id: 'fri', ru: 'Пт', en: 'Fri' },
  { id: 'sat', ru: 'Сб', en: 'Sat' },
  { id: 'sun', ru: 'Вс', en: 'Sun' },
];

export const DefinitionsTab: React.FC<Props> = ({ lang, config, onChange }) => {
  const [sub, setSub] = useState<DefSubTab>('ipgroups');
  const defs = config.definitions || emptyDefs;

  const updateDefs = (patch: Partial<DefinitionsConfig>) => {
    onChange({ ...config, definitions: { ...defs, ...patch } });
  };

  // IP Groups state
  const [newIpName, setNewIpName] = useState('');
  const [newIpCidrs, setNewIpCidrs] = useState('');

  // URL Groups state
  const [expandedUG, setExpandedUG] = useState<Record<string, boolean>>({});
  const [newUgName, setNewUgName] = useState('');
  const [newUgPatterns, setNewUgPatterns] = useState('');

  // Time Intervals state
  const [newTiName, setNewTiName] = useState('');
  const [newTiStart, setNewTiStart] = useState('09:00');
  const [newTiEnd, setNewTiEnd] = useState('18:00');
  const [newTiDays, setNewTiDays] = useState<string[]>(['mon', 'tue', 'wed', 'thu', 'fri']);

  // Services state
  const [newSvcName, setNewSvcName] = useState('');
  const [newSvcProto, setNewSvcProto] = useState<ServiceDef['protocol']>('tcp');
  const [newSvcPorts, setNewSvcPorts] = useState('8080');

  // SSL Certificates state
  const [certs, setCerts] = useState<SSLCertificateMeta[]>([]);
  const [certName, setCertName] = useState('');
  const [certDomains, setCertDomains] = useState('mail.office.local');
  const [certPem, setCertPem] = useState('');
  const [keyPem, setKeyPem] = useState('');
  const [certMsg, setCertMsg] = useState('');

  const refreshCerts = () => {
    api.listCerts().then((r) => setCerts(r.certs || [])).catch(() => {});
  };

  useEffect(() => {
    if (sub === 'certs') refreshCerts();
  }, [sub]);

  const addIpGroup = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newIpName.trim() || !newIpCidrs.trim()) return;
    const item: IPGroup = {
      id: `ipgrp_${Date.now()}`,
      name: newIpName.trim(),
      cidrs: newIpCidrs.split(',').map((s) => s.trim()).filter(Boolean),
    };
    updateDefs({ ipGroups: [...defs.ipGroups, item] });
    setNewIpName('');
    setNewIpCidrs('');
  };

  const addUrlGroup = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newUgName.trim()) return;
    const item: URLGroup = {
      id: `urlgrp_${Date.now()}`,
      name: newUgName.trim(),
      entries: newUgPatterns
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((pattern) => ({ pattern, enabled: true })),
    };
    updateDefs({ urlGroups: [...defs.urlGroups, item] });
    setNewUgName('');
    setNewUgPatterns('');
  };

  const toggleDay = (d: string) => {
    setNewTiDays((prev) => (prev.includes(d) ? prev.filter((x) => x !== d) : [...prev, d]));
  };

  const addTimeInterval = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTiName.trim()) return;
    const item: TimeInterval = {
      id: `ti_${Date.now()}`,
      name: newTiName.trim(),
      days: newTiDays,
      startTime: newTiStart,
      endTime: newTiEnd,
    };
    updateDefs({ timeIntervals: [...defs.timeIntervals, item] });
    setNewTiName('');
  };

  const addService = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newSvcName.trim()) return;
    const item: ServiceDef = {
      id: `svc_${Date.now()}`,
      name: newSvcName.trim(),
      protocol: newSvcProto,
      ports: newSvcPorts.trim(),
    };
    updateDefs({ services: [...defs.services, item] });
    setNewSvcName('');
  };

  const handleGenerateCert = async (e: React.FormEvent) => {
    e.preventDefault();
    setCertMsg('');
    try {
      const id = `cert_${Date.now()}`;
      const domains = certDomains.split(',').map((s) => s.trim()).filter(Boolean);
      await api.generateCert(id, certName.trim() || domains[0] || id, domains);
      setCertName('');
      setCertMsg(lang === 'ru' ? 'Самоподписанный сертификат создан.' : 'Self-signed certificate generated.');
      refreshCerts();
    } catch (err) {
      setCertMsg(err instanceof Error ? err.message : 'Error');
    }
  };

  const handleUploadCert = async (e: React.FormEvent) => {
    e.preventDefault();
    setCertMsg('');
    try {
      const id = `cert_${Date.now()}`;
      await api.uploadCert(id, certName.trim() || id, certPem, keyPem);
      setCertName('');
      setCertPem('');
      setKeyPem('');
      setCertMsg(lang === 'ru' ? 'PEM-сертификат загружен.' : 'PEM certificate uploaded.');
      refreshCerts();
    } catch (err) {
      setCertMsg(err instanceof Error ? err.message : 'Error');
    }
  };

  const subBtn = (id: DefSubTab, label: string, Icon: React.FC<{ className?: string }>) => (
    <button
      type="button"
      onClick={() => setSub(id)}
      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium border ${
        sub === id
          ? 'bg-emerald-600/20 border-emerald-500/40 text-emerald-300'
          : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
      }`}
    >
      <Icon className="w-3.5 h-3.5" /> {label}
    </button>
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2">
        {subBtn('ipgroups', lang === 'ru' ? 'Группы IP-адресов' : 'IP Address Groups', Network)}
        {subBtn('urlgroups', lang === 'ru' ? 'Группы URL' : 'URL Groups', Globe)}
        {subBtn('time', lang === 'ru' ? 'Интервалы времени' : 'Time Intervals', Clock)}
        {subBtn('services', lang === 'ru' ? 'Службы' : 'Services', Server)}
        {subBtn('certs', lang === 'ru' ? 'Сертификаты SSL' : 'SSL Certificates', FileKey2)}
      </div>

      {sub === 'ipgroups' && (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <form onSubmit={addIpGroup} className="grid grid-cols-1 md:grid-cols-4 gap-2 text-xs">
            <input
              value={newIpName}
              onChange={(e) => setNewIpName(e.target.value)}
              placeholder={lang === 'ru' ? 'Название группы (напр. ip-buhgalteria)' : 'Group name'}
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
              required
            />
            <input
              value={newIpCidrs}
              onChange={(e) => setNewIpCidrs(e.target.value)}
              placeholder="192.168.10.10-192.168.10.50, 10.0.0.0/24"
              className="md:col-span-2 bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
              required
            />
            <button type="submit" className="bg-emerald-600 hover:bg-emerald-500 text-white rounded px-3 py-1.5 inline-flex items-center justify-center gap-1 font-medium">
              <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить IP-группу' : 'Add IP Group'}
            </button>
          </form>

          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 px-3">ID (для правил @ipgroup:)</th>
                <th className="py-2 px-3">Название</th>
                <th className="py-2 px-3">Адреса / CIDR / Диапазоны</th>
                <th className="py-2 px-3 text-right">Удалить</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {defs.ipGroups.map((g) => (
                <tr key={g.id}>
                  <td className="py-2 px-3 font-mono text-sky-300">@ipgroup:{g.id}</td>
                  <td className="py-2 px-3 font-medium text-white">{g.name}</td>
                  <td className="py-2 px-3 font-mono text-slate-300">{g.cidrs.join(', ')}</td>
                  <td className="py-2 px-3 text-right">
                    <button
                      type="button"
                      onClick={() => updateDefs({ ipGroups: defs.ipGroups.filter((x) => x.id !== g.id) })}
                      className="text-rose-400 hover:text-rose-300"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {sub === 'urlgroups' && (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <form onSubmit={addUrlGroup} className="grid grid-cols-1 md:grid-cols-4 gap-2 text-xs">
            <input
              value={newUgName}
              onChange={(e) => setNewUgName(e.target.value)}
              placeholder={lang === 'ru' ? 'Название группы URL (напр. Adobe Updates)' : 'URL Group name'}
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
              required
            />
            <input
              value={newUgPatterns}
              onChange={(e) => setNewUgPatterns(e.target.value)}
              placeholder="*download*.adobe.com, */ads, *.banner.ru"
              className="md:col-span-2 bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
            />
            <button type="submit" className="bg-emerald-600 hover:bg-emerald-500 text-white rounded px-3 py-1.5 inline-flex items-center justify-center gap-1 font-medium">
              <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить URL-группу' : 'Add URL Group'}
            </button>
          </form>

          <div className="divide-y divide-slate-800/70 text-xs">
            {defs.urlGroups.map((ug) => {
              const isOpen = expandedUG[ug.id] ?? true;
              return (
                <div key={ug.id} className="py-2">
                  <div className="flex items-center justify-between">
                    <button
                      type="button"
                      onClick={() => setExpandedUG((prev) => ({ ...prev, [ug.id]: !isOpen }))}
                      className="flex items-center gap-1.5 font-semibold text-white hover:text-emerald-300"
                    >
                      {isOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                      <Globe className="w-3.5 h-3.5 text-sky-400" />
                      {ug.name}
                      <span className="text-[11px] font-normal text-slate-400">
                        ({ug.entries.length} шаблонов{(ug.childGroupIds || []).length > 0 ? ` · +${ug.childGroupIds?.length} подгрупп` : ''})
                      </span>
                    </button>
                    <button
                      type="button"
                      onClick={() => updateDefs({ urlGroups: defs.urlGroups.filter((x) => x.id !== ug.id) })}
                      className="text-rose-400 hover:text-rose-300"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  {isOpen && (
                    <div className="mt-1.5 pl-6 space-y-1">
                      {ug.entries.map((ent, idx) => (
                        <div key={`${ug.id}_${idx}`} className="flex items-center justify-between text-[11px] bg-slate-950/70 px-2.5 py-1 rounded">
                          <span className="font-mono text-emerald-300">{ent.pattern}</span>
                          <span className="text-slate-500">{ent.description || 'Локальный'}</span>
                        </div>
                      ))}
                      {(ug.childGroupIds || []).map((cid) => {
                        const child = defs.urlGroups.find((x) => x.id === cid);
                        return (
                          <div key={cid} className="text-[11px] bg-slate-950/50 px-2.5 py-1 rounded text-sky-300">
                            ↳ {child ? child.name : cid}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {sub === 'time' && (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <form onSubmit={addTimeInterval} className="space-y-2 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
              <input
                value={newTiName}
                onChange={(e) => setNewTiName(e.target.value)}
                placeholder={lang === 'ru' ? 'Название интервала' : 'Interval name'}
                className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                required
              />
              <input
                value={newTiStart}
                onChange={(e) => setNewTiStart(e.target.value)}
                placeholder="09:00"
                className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
              />
              <input
                value={newTiEnd}
                onChange={(e) => setNewTiEnd(e.target.value)}
                placeholder="18:00"
                className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
              />
              <button type="submit" className="bg-emerald-600 hover:bg-emerald-500 text-white rounded px-3 py-1.5 inline-flex items-center justify-center gap-1 font-medium">
                <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить интервал' : 'Add Interval'}
              </button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {ALL_DAYS.map((d) => (
                <button
                  key={d.id}
                  type="button"
                  onClick={() => toggleDay(d.id)}
                  className={`px-2 py-0.5 rounded text-[11px] border ${
                    newTiDays.includes(d.id)
                      ? 'bg-emerald-600/25 border-emerald-500/40 text-emerald-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}
                >
                  {lang === 'ru' ? d.ru : d.en}
                </button>
              ))}
            </div>
          </form>

          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 px-3">Название</th>
                <th className="py-2 px-3">Дни</th>
                <th className="py-2 px-3">Время</th>
                <th className="py-2 px-3 text-right">Удалить</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {defs.timeIntervals.map((ti) => (
                <tr key={ti.id}>
                  <td className="py-2 px-3 font-medium text-white">{ti.name}</td>
                  <td className="py-2 px-3 font-mono text-slate-300">{ti.days.join(', ')}</td>
                  <td className="py-2 px-3 font-mono text-emerald-300">{ti.startTime} – {ti.endTime}</td>
                  <td className="py-2 px-3 text-right">
                    <button
                      type="button"
                      onClick={() => updateDefs({ timeIntervals: defs.timeIntervals.filter((x) => x.id !== ti.id) })}
                      className="text-rose-400 hover:text-rose-300"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {sub === 'services' && (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
          <form onSubmit={addService} className="grid grid-cols-1 md:grid-cols-4 gap-2 text-xs">
            <input
              value={newSvcName}
              onChange={(e) => setNewSvcName(e.target.value)}
              placeholder={lang === 'ru' ? 'Название службы (напр. SIP VoIP)' : 'Service name'}
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
              required
            />
            <select
              value={newSvcProto}
              onChange={(e) => setNewSvcProto(e.target.value as ServiceDef['protocol'])}
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
            >
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="tcp_udp">TCP + UDP</option>
              <option value="icmp">ICMP</option>
            </select>
            <input
              value={newSvcPorts}
              onChange={(e) => setNewSvcPorts(e.target.value)}
              placeholder="80,443 или 10000-20000"
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
            />
            <button type="submit" className="bg-emerald-600 hover:bg-emerald-500 text-white rounded px-3 py-1.5 inline-flex items-center justify-center gap-1 font-medium">
              <Plus className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Добавить службу' : 'Add Service'}
            </button>
          </form>

          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 px-3">Название</th>
                <th className="py-2 px-3">Протокол</th>
                <th className="py-2 px-3">Порты</th>
                <th className="py-2 px-3 text-right">Удалить</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {defs.services.map((s) => (
                <tr key={s.id}>
                  <td className="py-2 px-3 font-medium text-white">{s.name}</td>
                  <td className="py-2 px-3 font-mono uppercase text-sky-300">{s.protocol}</td>
                  <td className="py-2 px-3 font-mono text-slate-300">{s.ports || '—'}</td>
                  <td className="py-2 px-3 text-right">
                    <button
                      type="button"
                      onClick={() => updateDefs({ services: defs.services.filter((x) => x.id !== s.id) })}
                      className="text-rose-400 hover:text-rose-300"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {sub === 'certs' && (
        <div className="space-y-4">
          {certMsg && (
            <div className="bg-emerald-950/50 border border-emerald-700 text-emerald-200 rounded px-3 py-2 text-xs">
              {certMsg}
            </div>
          )}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <form onSubmit={handleGenerateCert} className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-2.5 text-xs">
              <h3 className="font-semibold text-white flex items-center gap-1.5">
                <KeyRound className="w-4 h-4 text-emerald-400" />
                {lang === 'ru' ? 'Создать самоподписанный SSL-сертификат' : 'Generate Self-Signed Certificate'}
              </h3>
              <input
                value={certName}
                onChange={(e) => setCertName(e.target.value)}
                placeholder={lang === 'ru' ? 'Имя (напр. iRedMail)' : 'Certificate name'}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
              />
              <input
                value={certDomains}
                onChange={(e) => setCertDomains(e.target.value)}
                placeholder="mail.office.local, 192.168.0.105"
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
              />
              <button type="submit" className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded font-medium">
                {lang === 'ru' ? 'Сгенерировать' : 'Generate'}
              </button>
            </form>

            <form onSubmit={handleUploadCert} className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-2.5 text-xs">
              <h3 className="font-semibold text-white flex items-center gap-1.5">
                <Upload className="w-4 h-4 text-sky-400" />
                {lang === 'ru' ? 'Импортировать PEM сертификат + ключ' : 'Upload PEM Certificate & Key'}
              </h3>
              <textarea
                value={certPem}
                onChange={(e) => setCertPem(e.target.value)}
                placeholder="-----BEGIN CERTIFICATE-----"
                rows={2}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono text-[11px]"
                required
              />
              <textarea
                value={keyPem}
                onChange={(e) => setKeyPem(e.target.value)}
                placeholder="PEM private key (PKCS#8 / EC / RSA)"
                rows={2}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono text-[11px]"
                required
              />
              <button type="submit" className="bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 rounded font-medium">
                {lang === 'ru' ? 'Загрузить PEM' : 'Upload PEM'}
              </button>
            </form>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-lg overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 px-3">Название</th>
                  <th className="py-2 px-3">Источник</th>
                  <th className="py-2 px-3">Домены / SAN</th>
                  <th className="py-2 px-3">Истекает</th>
                  <th className="py-2 px-3 text-right">Удалить</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {certs.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-4 text-center text-slate-500">
                      {lang === 'ru' ? 'Пользовательские сертификаты ещё не добавлены.' : 'No custom certificates yet.'}
                    </td>
                  </tr>
                ) : (
                  certs.map((c) => (
                    <tr key={c.id}>
                      <td className="py-2 px-3 font-medium text-white">{c.name}</td>
                      <td className="py-2 px-3 font-mono text-sky-300">{c.source}</td>
                      <td className="py-2 px-3 font-mono text-slate-300">{(c.domains || []).join(', ')}</td>
                      <td className="py-2 px-3 font-mono text-slate-400">{c.notAfter ? new Date(c.notAfter).toLocaleDateString() : '—'}</td>
                      <td className="py-2 px-3 text-right">
                        <button
                          type="button"
                          onClick={async () => {
                            await api.deleteCert(c.id);
                            refreshCerts();
                          }}
                          className="text-rose-400 hover:text-rose-300"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
