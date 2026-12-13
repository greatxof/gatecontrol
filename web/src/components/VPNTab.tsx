import React, { useEffect, useState } from 'react';
import {
  KeyRound,
  Plus,
  Trash2,
  Download,
  Copy,
  RefreshCw,
  Globe,
  ShieldCheck,
  Waypoints,
  FileCode2,
  Check,
  X,
  Wand2,
  QrCode,
} from 'lucide-react';
import { api } from '../api';
import { t } from '../i18n';
import { RoutingWizardModal } from './RoutingWizardModal';
import {
  GatewayConfig,
  Lang,
  MihomoStatus,
  SmartRoutingConfig,
  SmartRoutingRule,
  TransactionState,
  VLESSClientShare,
  VLESSInboundConfig,
  VLESSProfile,
  VPNConfig,
  WireGuardInterface,
  WireGuardStatus,
} from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  onChange: (next: GatewayConfig) => void;
  onApplied: (nextCfg: GatewayConfig, tx: TransactionState) => void;
}

type SubTab = 'wireguard' | 'vless' | 'smart_routing';

function defaultVPN(cfg: GatewayConfig): VPNConfig {
  const cur = cfg.vpn;
  return {
    wireguardEnabled: cur?.wireguardEnabled ?? true,
    wireguardPort: cur?.wireguardPort ?? 51820,
    ipsecEnabled: cur?.ipsecEnabled ?? false,
    openvpnEnabled: cur?.openvpnEnabled ?? false,
    openvpnPort: cur?.openvpnPort ?? 1194,
    wireguard: {
      interfaces: cur?.wireguard?.interfaces ?? [],
    },
    vlessOutbounds: cur?.vlessOutbounds ?? [],
    vlessInbound: cur?.vlessInbound ?? {
      enabled: false,
      listenPort: 443,
      serverHost: '',
      dest: 'www.microsoft.com:443',
      serverNames: ['www.microsoft.com'],
      hasPrivateKey: false,
      publicKey: '',
      shortIds: [],
      clients: [],
    },
    smartRouting: cur?.smartRouting ?? {
      enabled: false,
      mode: 'tproxy',
      tproxyPort: 17893,
      mixedPort: 17890,
      routingMark: 666,
      defaultOutbound: 'DIRECT',
      dnsMode: 'fake-ip',
      fakeIpRange: '198.18.0.1/16',
      dnsListenPort: 1053,
      dnsUpstreams: ['1.1.1.1', '8.8.8.8'],
      snifferEnabled: true,
      controllerAddr: '127.0.0.1:19090',
      rules: [],
    },
  };
}

export const VPNTab: React.FC<Props> = ({ lang, config, onChange, onApplied }) => {
  const ru = lang === 'ru';
  const [subTab, setSubTab] = useState<SubTab>('wireguard');
  const [err, setErr] = useState('');
  const [copiedKey, setCopiedKey] = useState('');

  // WireGuard state
  const [wgStatus, setWgStatus] = useState<WireGuardStatus[]>([]);
  const [newWgName, setNewWgName] = useState('wg0');
  const [newWgPort, setNewWgPort] = useState(51820);
  const [newWgAddr, setNewWgAddr] = useState('10.8.0.1/24');
  const [newWgEndpoint, setNewWgEndpoint] = useState('');
  const [peerIfaceId, setPeerIfaceId] = useState('');
  const [peerName, setPeerName] = useState('');
  const [peerAllowedIp, setPeerAllowedIp] = useState('10.8.0.2/32');
  const [peerUsePsk, setPeerUsePsk] = useState(true);
  const [peerConfModal, setPeerConfModal] = useState<{ filename: string; content: string; qrDataUri?: string } | null>(null);

  // VLESS Inbound (Server) state
  const initInb: VLESSInboundConfig = config.vpn?.vlessInbound || {
    enabled: false,
    listenPort: 443,
    serverHost: '',
    dest: 'www.microsoft.com:443',
    serverNames: ['www.microsoft.com'],
    shortIds: [],
    clients: [],
  };
  const [inbEnabled, setInbEnabled] = useState(initInb.enabled);
  const [inbPort, setInbPort] = useState(initInb.listenPort || 443);
  const [inbHost, setInbHost] = useState(initInb.serverHost || '');
  const [inbDest, setInbDest] = useState(initInb.dest || 'www.microsoft.com:443');
  const [inbSni, setInbSni] = useState((initInb.serverNames || ['www.microsoft.com']).join(', '));
  const [inbShortIds, setInbShortIds] = useState((initInb.shortIds || []).join(', '));
  const [inbClientName, setInbClientName] = useState('');
  const [inbClientUserId, setInbClientUserId] = useState('');
  const [inbClientFlow, setInbClientFlow] = useState('xtls-rprx-vision');
  const [vlessQrModal, setVlessQrModal] = useState<VLESSClientShare | null>(null);

  // VLESS state
  const [vlessUri, setVlessUri] = useState('');
  const [keygenResult, setKeygenResult] = useState<{
    privateKey: string;
    publicKey: string;
    shortId: string;
    uuid: string;
  } | null>(null);
  const [newVless, setNewVless] = useState<Partial<VLESSProfile>>({
    name: '',
    enabled: true,
    server: '',
    port: 443,
    uuid: '',
    flow: 'xtls-rprx-vision',
    sni: 'www.microsoft.com',
    publicKey: '',
    shortId: '',
    fingerprint: 'chrome',
    network: 'tcp',
  });

  // Mihomo state
  const [mihomoStatus, setMihomoStatus] = useState<MihomoStatus | null>(null);
  const [mihomoYaml, setMihomoYaml] = useState('');
  const [showYamlModal, setShowYamlModal] = useState(false);
  const [showWizard, setShowWizard] = useState(false);

  const vpn = defaultVPN(config);

  const refreshStatus = async () => {
    try {
      const [wgRes, mhRes] = await Promise.all([api.getWGStatus(), api.getMihomoStatus()]);
      setWgStatus(wgRes.interfaces || []);
      setMihomoStatus(mhRes);
    } catch {
      // ignore transient errors
    }
  };

  useEffect(() => {
    refreshStatus();
    const curInb = config.vpn?.vlessInbound;
    if (curInb) {
      setInbEnabled(curInb.enabled);
      setInbPort(curInb.listenPort || 443);
      setInbHost(curInb.serverHost || '');
      setInbDest(curInb.dest || 'www.microsoft.com:443');
      setInbSni((curInb.serverNames || []).join(', '));
      setInbShortIds((curInb.shortIds || []).join(', '));
    }
  }, [config.vpn]);

  const copyText = (id: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(id);
    setTimeout(() => setCopiedKey(''), 1500);
  };

  const handleAddWGInterface = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    try {
      const res = await api.saveWGInterface({
        name: newWgName,
        enabled: true,
        listenPort: Number(newWgPort),
        address: newWgAddr,
        endpointHost: newWgEndpoint,
        dns: ['1.1.1.1'],
      });
      onApplied(res.config, res.transaction);
      setPeerIfaceId(res.interface.id);
      refreshStatus();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'WireGuard error');
    }
  };

  const handleToggleWGInterface = async (w: WireGuardInterface) => {
    setErr('');
    try {
      const res = await api.saveWGInterface({ ...w, enabled: !w.enabled });
      onApplied(res.config, res.transaction);
      refreshStatus();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'WireGuard error');
    }
  };

  const handleDeleteWGInterface = async (id: string) => {
    setErr('');
    try {
      const res = await api.deleteWGInterface(id);
      onApplied(res.config, res.transaction);
      refreshStatus();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Delete error');
    }
  };

  const handleAddWGPeer = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetIface = peerIfaceId || vpn.wireguard.interfaces[0]?.id;
    if (!targetIface) {
      setErr(ru ? 'Сначала создайте WireGuard интерфейс' : 'Create a WireGuard interface first');
      return;
    }
    setErr('');
    try {
      const res = await api.saveWGPeer(targetIface, {
        name: peerName || 'client',
        enabled: true,
        allowedIps: peerAllowedIp
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        usePresharedKey: peerUsePsk,
        persistentKeepalive: 25,
      });
      onApplied(res.config, res.transaction);
      setPeerName('');
      if (res.clientConfig) {
        setPeerConfModal({ filename: `${res.peer.name || 'peer'}.conf`, content: res.clientConfig });
      }
      refreshStatus();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Add peer error');
    }
  };

  const handleViewPeerConf = async (ifaceId: string, peerId: string) => {
    setErr('');
    try {
      const res = await api.getWGPeerConfig(ifaceId, peerId);
      setPeerConfModal({ filename: res.filename, content: res.config, qrDataUri: res.qrDataUri });
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Config load error');
    }
  };

  const handleDeleteWGPeer = async (ifaceId: string, peerId: string) => {
    setErr('');
    try {
      const res = await api.deleteWGPeer(ifaceId, peerId);
      onApplied(res.config, res.transaction);
      refreshStatus();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Delete peer error');
    }
  };

  const handleDownloadConf = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleImportVLESS = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vlessUri.trim()) return;
    setErr('');
    try {
      const res = await api.importVLESS(vlessUri.trim());
      onApplied(res.config, res.transaction);
      setVlessUri('');
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'VLESS import error');
    }
  };

  const handleAddVLESSManual = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    try {
      const res = await api.saveVLESSOutbound(newVless);
      onApplied(res.config, res.transaction);
      setNewVless({ ...newVless, name: '', server: '', uuid: '', publicKey: '', shortId: '' });
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'VLESS save error');
    }
  };

  const handleDeleteVLESS = async (id: string) => {
    setErr('');
    try {
      const res = await api.deleteVLESSOutbound(id);
      onApplied(res.config, res.transaction);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Delete error');
    }
  };

  const handleKeygenVLESSInbound = async () => {
    setErr('');
    try {
      const res = await api.keygenVLESSInbound();
      if (res.config && res.transaction) {
        onApplied(res.config, res.transaction);
      }
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Keygen error');
    }
  };

  const handleSaveVLESSInbound = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    try {
      const res = await api.updateVLESSInbound({
        enabled: inbEnabled,
        listenPort: Number(inbPort),
        serverHost: inbHost.trim(),
        dest: inbDest.trim(),
        serverNames: inbSni.split(',').map((s) => s.trim()).filter(Boolean),
        shortIds: inbShortIds.split(',').map((s) => s.trim()).filter(Boolean),
      });
      onApplied(res.config, res.transaction);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Save VLESS Inbound error');
    }
  };

  const handleAddVLESSClient = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inbClientName.trim()) return;
    setErr('');
    try {
      const res = await api.saveVLESSInboundClient({
        name: inbClientName.trim(),
        userId: inbClientUserId || undefined,
        flow: inbClientFlow || 'xtls-rprx-vision',
        enabled: true,
      });
      onApplied(res.config, res.transaction);
      setInbClientName('');
      setInbClientUserId('');
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Add client error');
    }
  };

  const handleDeleteVLESSClient = async (id: string) => {
    setErr('');
    try {
      const res = await api.deleteVLESSInboundClient(id);
      onApplied(res.config, res.transaction);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Delete client error');
    }
  };

  const handleCopyVLESSClientURI = async (id: string) => {
    setErr('');
    try {
      const share = await api.getVLESSInboundClientShare(id);
      copyText(`vless-inb-${id}`, share.uri);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Share error');
    }
  };

  const handleShowVLESSClientQR = async (id: string) => {
    setErr('');
    try {
      const share = await api.getVLESSInboundClientShare(id);
      setVlessQrModal(share);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'QR error');
    }
  };

  const updateSmartRoutingDraft = (patch: Partial<SmartRoutingConfig>) => {
    onChange({
      ...config,
      vpn: {
        ...vpn,
        smartRouting: {
          ...vpn.smartRouting,
          ...patch,
        },
      },
    });
  };

  const addSmartRule = () => {
    const nextOrder = (vpn.smartRouting.rules?.length || 0) + 1;
    const rule: SmartRoutingRule = {
      id: `sr_${Date.now()}`,
      name: ru ? `Правило ${nextOrder}` : `Rule ${nextOrder}`,
      enabled: true,
      order: nextOrder,
      matchType: 'domain_suffix',
      matchValue: '',
      target: 'PROXY',
    };
    updateSmartRoutingDraft({ rules: [...(vpn.smartRouting.rules || []), rule] });
  };

  const updateSmartRule = (idx: number, patch: Partial<SmartRoutingRule>) => {
    const next = [...(vpn.smartRouting.rules || [])];
    next[idx] = { ...next[idx], ...patch };
    updateSmartRoutingDraft({ rules: next });
  };

  const deleteSmartRule = (idx: number) => {
    updateSmartRoutingDraft({ rules: (vpn.smartRouting.rules || []).filter((_, i) => i !== idx) });
  };

  const handlePreviewMihomo = async () => {
    setErr('');
    try {
      const res = await api.getMihomoConfig();
      setMihomoYaml(res.yaml);
      setShowYamlModal(true);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Preview error');
    }
  };

  const handleRestartMihomo = async () => {
    setErr('');
    try {
      const st = await api.restartMihomo();
      setMihomoStatus(st);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Restart error');
    }
  };

  const statusColor = !mihomoStatus?.enabled
    ? 'bg-slate-500'
    : mihomoStatus.healthy
      ? 'bg-emerald-400'
      : 'bg-amber-400';

  const urlGroups = config.definitions?.urlGroups || [];
  const ipGroups = config.definitions?.ipGroups || [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">
            {ru ? 'VPN и Smart Routing (Mihomo / VLESS-Reality / WireGuard)' : 'VPN & Smart Routing (Mihomo / VLESS-Reality / WireGuard)'}
          </h2>
          <p className="text-xs text-slate-400">
            {ru
              ? 'Все сетевые изменения применяются транзакционно через Safe-Apply 60s с защитой от петель (routing-mark 0x29a).'
              : 'All network changes use Safe-Apply 60s with automatic loop prevention (routing-mark 0x29a).'}
          </p>
        </div>
        <div className="flex items-center gap-2 bg-slate-900 border border-slate-800 rounded-lg p-1 text-xs">
          <button
            onClick={() => setSubTab('wireguard')}
            className={`px-3 py-1.5 rounded flex items-center gap-1.5 ${
              subTab === 'wireguard' ? 'bg-emerald-600 text-white' : 'text-slate-300 hover:bg-slate-800'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5" /> WireGuard
          </button>
          <button
            onClick={() => setSubTab('vless')}
            className={`px-3 py-1.5 rounded flex items-center gap-1.5 ${
              subTab === 'vless' ? 'bg-emerald-600 text-white' : 'text-slate-300 hover:bg-slate-800'
            }`}
          >
            <Globe className="w-3.5 h-3.5" /> VLESS-Reality
          </button>
          <button
            onClick={() => setSubTab('smart_routing')}
            className={`px-3 py-1.5 rounded flex items-center gap-1.5 ${
              subTab === 'smart_routing' ? 'bg-emerald-600 text-white' : 'text-slate-300 hover:bg-slate-800'
            }`}
          >
            <span className={`w-2 h-2 rounded-full ${statusColor}`} />
            <Waypoints className="w-3.5 h-3.5" /> Smart Routing / Mihomo
          </button>
        </div>
      </div>

      {err && (
        <div className="bg-rose-950/60 border border-rose-700 text-rose-200 px-3 py-2 rounded text-xs">{err}</div>
      )}

      {/* SUBTAB 1: WIREGUARD */}
      {subTab === 'wireguard' && (
        <div className="space-y-4">
          <form onSubmit={handleAddWGInterface} className="bg-slate-900 border border-slate-800 rounded-lg p-4 grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">{ru ? 'Интерфейс' : 'Interface'}</label>
              <input
                value={newWgName}
                onChange={(e) => setNewWgName(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-white"
                placeholder="wg0"
                required
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">{ru ? 'Порт UDP' : 'UDP Port'}</label>
              <input
                type="number"
                value={newWgPort}
                onChange={(e) => setNewWgPort(Number(e.target.value))}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-white"
                required
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">{ru ? 'Подсеть (CIDR)' : 'Subnet (CIDR)'}</label>
              <input
                value={newWgAddr}
                onChange={(e) => setNewWgAddr(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-white"
                placeholder="10.8.0.1/24"
                required
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">{ru ? 'Внешний Endpoint (IP/DNS)' : 'Public Endpoint Host'}</label>
              <input
                value={newWgEndpoint}
                onChange={(e) => setNewWgEndpoint(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-white"
                placeholder="vpn.company.ru"
              />
            </div>
            <button
              type="submit"
              className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded text-xs font-medium inline-flex items-center justify-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" /> {ru ? 'Создать WG + Ключи' : 'Add WG + Keys'}
            </button>
          </form>

          {vpn.wireguard.interfaces.map((w) => {
            const st = wgStatus.find((s) => s.interface === w.name);
            return (
              <div key={w.id} className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className={`w-2.5 h-2.5 rounded-full ${st?.linkUp ? 'bg-emerald-400' : 'bg-slate-500'}`} />
                    <span className="font-mono font-semibold text-sm text-white">{w.name}</span>
                    <span className="text-xs font-mono text-slate-300 bg-slate-800 px-2 py-0.5 rounded">{w.address}</span>
                    <span className="text-xs text-slate-400">UDP :{w.listenPort}</span>
                    {w.publicKey && (
                      <button
                        onClick={() => copyText(w.id, w.publicKey || '')}
                        className="text-[11px] font-mono text-sky-300 hover:text-sky-200 inline-flex items-center gap-1"
                        title={w.publicKey}
                      >
                        <Copy className="w-3 h-3" /> {copiedKey === w.id ? 'Copied' : `${w.publicKey.slice(0, 12)}...`}
                      </button>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleToggleWGInterface(w)}
                      className={`px-2.5 py-1 rounded text-xs ${
                        w.enabled ? 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/40' : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {w.enabled ? (ru ? 'Включён' : 'Enabled') : ru ? 'Отключён' : 'Disabled'}
                    </button>
                    <button
                      onClick={() => handleDeleteWGInterface(w.id)}
                      className="p-1.5 text-rose-400 hover:bg-rose-950/60 rounded"
                      title="Delete interface"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>

                {/* Peers Table */}
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="py-1.5 pr-3">{ru ? 'Пир' : 'Peer'}</th>
                        <th className="py-1.5 pr-3">AllowedIPs</th>
                        <th className="py-1.5 pr-3">{ru ? 'Публичный ключ' : 'Public Key'}</th>
                        <th className="py-1.5 pr-3">PSK</th>
                        <th className="py-1.5 pr-3">{ru ? 'Статус' : 'Handshake'}</th>
                        <th className="py-1.5 text-right">{ru ? 'Действия' : 'Actions'}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {w.peers.map((p) => {
                        const pst = st?.peers?.find((sp) => sp.id === p.id || sp.publicKey === p.publicKey);
                        return (
                          <tr key={p.id} className="text-slate-200">
                            <td className="py-2 pr-3 font-medium">{p.name}</td>
                            <td className="py-2 pr-3 font-mono text-slate-300">{p.allowedIps.join(', ')}</td>
                            <td className="py-2 pr-3 font-mono text-slate-400">{p.publicKey.slice(0, 14)}...</td>
                            <td className="py-2 pr-3">{p.hasPresharedKey ? '✓' : '—'}</td>
                            <td className="py-2 pr-3 text-slate-400">
                              {pst?.connected ? (
                                <span className="text-emerald-400">{pst.latestHandshake || 'online'}</span>
                              ) : (
                                <span>{ru ? 'офлайн' : 'offline'}</span>
                              )}
                            </td>
                            <td className="py-2 text-right space-x-2">
                              <button
                                onClick={() => handleViewPeerConf(w.id, p.id)}
                                className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
                              >
                                <Download className="w-3.5 h-3.5" /> .conf
                              </button>
                              <button
                                onClick={() => handleDeleteWGPeer(w.id, p.id)}
                                className="text-rose-400 hover:text-rose-300"
                              >
                                <Trash2 className="w-3.5 h-3.5 inline" />
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                      {w.peers.length === 0 && (
                        <tr>
                          <td colSpan={6} className="py-3 text-center text-slate-500">
                            {ru ? 'Пиры ещё не добавлены' : 'No peers configured yet'}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>

                {/* Add Peer Form */}
                <form onSubmit={handleAddWGPeer} className="pt-2 border-t border-slate-800 flex flex-wrap items-end gap-2">
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">{ru ? 'Имя клиента' : 'Peer Name'}</label>
                    <input
                      value={peerName}
                      onChange={(e) => {
                        setPeerIfaceId(w.id);
                        setPeerName(e.target.value);
                      }}
                      className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1 text-xs text-white"
                      placeholder="laptop-ivan"
                      required
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">AllowedIPs</label>
                    <input
                      value={peerAllowedIp}
                      onChange={(e) => {
                        setPeerIfaceId(w.id);
                        setPeerAllowedIp(e.target.value);
                      }}
                      className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1 text-xs text-white font-mono"
                      placeholder="10.8.0.2/32"
                      required
                    />
                  </div>
                  <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 py-1.5 px-2">
                    <input
                      type="checkbox"
                      checked={peerUsePsk}
                      onChange={(e) => setPeerUsePsk(e.target.checked)}
                    />
                    PresharedKey
                  </label>
                  <button
                    type="submit"
                    onClick={() => setPeerIfaceId(w.id)}
                    className="bg-sky-600 hover:bg-sky-500 text-white px-3 py-1 rounded text-xs font-medium inline-flex items-center gap-1"
                  >
                    <Plus className="w-3.5 h-3.5" /> {ru ? 'Добавить пира (.conf)' : 'Add Peer (.conf)'}
                  </button>
                </form>
              </div>
            );
          })}
        </div>
      )}

      {/* SUBTAB 2: VLESS-REALITY */}
      {subTab === 'vless' && (
        <div className="space-y-4">
          {/* VLESS-Reality Server (Inbound) */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-white">{t(lang, 'vlessServerTitle')}</h3>
                <p className="text-[11px] text-slate-400">
                  {vpn.vlessInbound?.hasPrivateKey ? (
                    <span className="text-emerald-400">
                      {ru ? 'Приватный ключ X25519 сохранён на шлюзе' : 'X25519 PrivateKey stored on gateway'}
                    </span>
                  ) : (
                    <span className="text-amber-300">
                      {ru ? 'Сгенерируйте X25519 ключи перед включением сервера' : 'Generate X25519 keys before enabling server'}
                    </span>
                  )}
                </p>
              </div>
              <button
                type="button"
                onClick={handleKeygenVLESSInbound}
                className="bg-amber-600/20 hover:bg-amber-600/30 border border-amber-500/40 text-amber-200 px-3 py-1.5 rounded text-xs inline-flex items-center gap-1.5"
              >
                <KeyRound className="w-3.5 h-3.5" /> {t(lang, 'vlessServerGenKeys')}
              </button>
            </div>

            <form onSubmit={handleSaveVLESSInbound} className="grid grid-cols-1 md:grid-cols-6 gap-3 text-xs items-end">
              <label className="md:col-span-6 flex items-center gap-2 text-slate-200 font-medium">
                <input
                  type="checkbox"
                  checked={inbEnabled}
                  onChange={(e) => setInbEnabled(e.target.checked)}
                />
                {t(lang, 'vlessServerEnabled')}
              </label>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">{t(lang, 'vlessServerPort')}</label>
                <input
                  type="number"
                  value={inbPort}
                  onChange={(e) => setInbPort(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                  required
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">{t(lang, 'vlessServerHost')}</label>
                <input
                  value={inbHost}
                  onChange={(e) => setInbHost(e.target.value)}
                  placeholder="vpn.example.com"
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">{t(lang, 'vlessServerDest')}</label>
                <input
                  value={inbDest}
                  onChange={(e) => setInbDest(e.target.value)}
                  placeholder="www.microsoft.com:443"
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                  required
                />
              </div>
              <div className="md:col-span-2">
                <label className="block text-[11px] text-slate-400 mb-1">{t(lang, 'vlessServerSni')}</label>
                <input
                  value={inbSni}
                  onChange={(e) => setInbSni(e.target.value)}
                  placeholder="www.microsoft.com"
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                  required
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">{t(lang, 'vlessServerShortIds')}</label>
                <input
                  value={inbShortIds}
                  onChange={(e) => setInbShortIds(e.target.value)}
                  placeholder="1a2b3c4d"
                  className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                />
              </div>
              <div className="md:col-span-5 text-[11px] font-mono text-slate-400 truncate">
                PublicKey (pbk):{' '}
                <span className="text-emerald-300">{vpn.vlessInbound?.publicKey || '—'}</span>
              </div>
              <button
                type="submit"
                className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded font-medium"
              >
                {t(lang, 'vlessServerSave')}
              </button>
            </form>

            {/* Inbound Clients */}
            <div className="border-t border-slate-800 pt-3 space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                {t(lang, 'vlessClientsTitle')}
              </h4>
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-1.5 pr-3">{ru ? 'Имя' : 'Name'}</th>
                      <th className="py-1.5 pr-3">UUID</th>
                      <th className="py-1.5 pr-3">Flow</th>
                      <th className="py-1.5 pr-3">{ru ? 'Пользователь' : 'User'}</th>
                      <th className="py-1.5 text-right">{ru ? 'Действия' : 'Actions'}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {(vpn.vlessInbound?.clients || []).map((cl) => {
                      const linkedUser = (config.users || []).find((u) => u.id === cl.userId);
                      return (
                        <tr key={cl.id} className="text-slate-200">
                          <td className="py-2 pr-3 font-medium">{cl.name}</td>
                          <td className="py-2 pr-3 font-mono text-slate-400">{cl.uuid}</td>
                          <td className="py-2 pr-3 font-mono text-slate-300">{cl.flow || 'xtls-rprx-vision'}</td>
                          <td className="py-2 pr-3 text-slate-400">{linkedUser?.username || '—'}</td>
                          <td className="py-2 text-right space-x-2">
                            <button
                              type="button"
                              onClick={() => handleCopyVLESSClientURI(cl.id)}
                              className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
                            >
                              {copiedKey === `vless-inb-${cl.id}` ? (
                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                              {t(lang, 'vlessCopyLink')}
                            </button>
                            <button
                              type="button"
                              onClick={() => handleShowVLESSClientQR(cl.id)}
                              className="inline-flex items-center gap-1 text-emerald-400 hover:text-emerald-300"
                            >
                              <QrCode className="w-3.5 h-3.5" /> {t(lang, 'vlessShowQr')}
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDeleteVLESSClient(cl.id)}
                              className="text-rose-400 hover:text-rose-300"
                            >
                              <Trash2 className="w-3.5 h-3.5 inline" />
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                    {(vpn.vlessInbound?.clients || []).length === 0 && (
                      <tr>
                        <td colSpan={5} className="py-3 text-center text-slate-500">
                          {ru ? 'Клиенты VLESS-Reality ещё не добавлены' : 'No VLESS-Reality clients configured'}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              <form onSubmit={handleAddVLESSClient} className="flex flex-wrap items-end gap-2 text-xs">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">{ru ? 'Имя клиента' : 'Client Name'}</label>
                  <input
                    value={inbClientName}
                    onChange={(e) => setInbClientName(e.target.value)}
                    placeholder="iphone-ivan"
                    className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                    required
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">{ru ? 'Привязка к пользователю' : 'System User'}</label>
                  <select
                    value={inbClientUserId}
                    onChange={(e) => setInbClientUserId(e.target.value)}
                    className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                  >
                    <option value="">{ru ? '— Без привязки —' : '— Unlinked —'}</option>
                    {(config.users || []).map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.username}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Flow</label>
                  <input
                    value={inbClientFlow}
                    onChange={(e) => setInbClientFlow(e.target.value)}
                    className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                  />
                </div>
                <button
                  type="submit"
                  className="bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 rounded font-medium inline-flex items-center gap-1"
                >
                  <Plus className="w-3.5 h-3.5" /> {t(lang, 'vlessClientAdd')}
                </button>
              </form>
            </div>
          </div>

          <form onSubmit={handleImportVLESS} className="bg-slate-900 border border-slate-800 rounded-lg p-4 flex flex-wrap gap-2 items-center">
            <input
              value={vlessUri}
              onChange={(e) => setVlessUri(e.target.value)}
              className="flex-1 min-w-[260px] bg-slate-950 border border-slate-700 rounded px-3 py-1.5 text-xs font-mono text-white"
              placeholder="vless://uuid@server:443?security=reality&sni=...&pbk=...&sid=...&fp=chrome#MyNode"
            />
            <button
              type="submit"
              className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" /> {ru ? 'Импортировать vless://' : 'Import vless://'}
            </button>
            <button
              type="button"
              onClick={() => api.keygenVLESS().then(setKeygenResult).catch((e2) => setErr(e2.message))}
              className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-1.5 rounded text-xs inline-flex items-center gap-1.5"
            >
              <KeyRound className="w-3.5 h-3.5 text-amber-400" /> {ru ? 'Генератор X25519' : 'X25519 Keygen'}
            </button>
          </form>

          {keygenResult && (
            <div className="bg-slate-900 border border-amber-500/30 rounded-lg p-4 grid grid-cols-1 md:grid-cols-2 gap-2 text-xs font-mono">
              <div className="text-slate-300">
                <span className="text-slate-500">PrivateKey:</span> {keygenResult.privateKey}
              </div>
              <div className="text-emerald-300">
                <span className="text-slate-500">PublicKey (pbk):</span> {keygenResult.publicKey}
              </div>
              <div className="text-sky-300">
                <span className="text-slate-500">UUID:</span> {keygenResult.uuid}
              </div>
              <div className="text-amber-300">
                <span className="text-slate-500">ShortID (sid):</span> {keygenResult.shortId}
              </div>
            </div>
          )}

          {/* VLESS Profiles Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">{ru ? 'Имя' : 'Name'}</th>
                  <th className="py-2 pr-3">{ru ? 'Сервер' : 'Server'}</th>
                  <th className="py-2 pr-3">SNI</th>
                  <th className="py-2 pr-3">Flow / FP</th>
                  <th className="py-2 pr-3">PublicKey</th>
                  <th className="py-2 text-right">{ru ? 'Действия' : 'Actions'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {vpn.vlessOutbounds.map((v) => (
                  <tr key={v.id} className="text-slate-200">
                    <td className="py-2 pr-3 font-medium">{v.name}</td>
                    <td className="py-2 pr-3 font-mono">{v.server}:{v.port}</td>
                    <td className="py-2 pr-3 font-mono text-slate-300">{v.sni}</td>
                    <td className="py-2 pr-3 text-slate-400">{v.flow || '—'} / {v.fingerprint || 'chrome'}</td>
                    <td className="py-2 pr-3 font-mono text-slate-400">{v.publicKey.slice(0, 14)}...</td>
                    <td className="py-2 text-right">
                      <button onClick={() => handleDeleteVLESS(v.id)} className="text-rose-400 hover:text-rose-300">
                        <Trash2 className="w-3.5 h-3.5 inline" />
                      </button>
                    </td>
                  </tr>
                ))}
                {vpn.vlessOutbounds.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-4 text-center text-slate-500">
                      {ru ? 'Профили VLESS-Reality не добавлены' : 'No VLESS-Reality outbounds configured'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* Manual VLESS Add */}
          <form onSubmit={handleAddVLESSManual} className="bg-slate-900 border border-slate-800 rounded-lg p-4 grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            <input
              value={newVless.name || ''}
              onChange={(e) => setNewVless({ ...newVless, name: e.target.value })}
              placeholder={ru ? 'Название узла' : 'Node Name'}
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
              required
            />
            <input
              value={newVless.server || ''}
              onChange={(e) => setNewVless({ ...newVless, server: e.target.value })}
              placeholder="Server IP / Host"
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
              required
            />
            <input
              type="number"
              value={newVless.port || 443}
              onChange={(e) => setNewVless({ ...newVless, port: Number(e.target.value) })}
              placeholder="Port"
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
              required
            />
            <input
              value={newVless.uuid || ''}
              onChange={(e) => setNewVless({ ...newVless, uuid: e.target.value })}
              placeholder="UUID"
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
              required
            />
            <input
              value={newVless.sni || ''}
              onChange={(e) => setNewVless({ ...newVless, sni: e.target.value })}
              placeholder="Reality SNI"
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
              required
            />
            <input
              value={newVless.publicKey || ''}
              onChange={(e) => setNewVless({ ...newVless, publicKey: e.target.value })}
              placeholder="Reality PublicKey (pbk)"
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
              required
            />
            <input
              value={newVless.shortId || ''}
              onChange={(e) => setNewVless({ ...newVless, shortId: e.target.value })}
              placeholder="ShortID (sid)"
              className="bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
            />
            <button
              type="submit"
              className="bg-sky-600 hover:bg-sky-500 text-white rounded px-3 py-1.5 font-medium inline-flex items-center justify-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" /> {ru ? 'Добавить узел' : 'Add Outbound'}
            </button>
          </form>
        </div>
      )}

      {/* SUBTAB 3: SMART ROUTING / MIHOMO */}
      {subTab === 'smart_routing' && (
        <div className="space-y-4">
          {/* Status Banner */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-3">
              <span className={`w-2.5 h-2.5 rounded-full ${statusColor}`} />
              <span className="font-semibold text-white">
                Mihomo: {mihomoStatus?.running ? (ru ? 'Запущен' : 'Running') : ru ? 'Остановлен' : 'Stopped'}
              </span>
              <span className="text-slate-400">
                Mode: <strong className="text-slate-200">{mihomoStatus?.proxyMode || vpn.smartRouting.mode}</strong>
              </span>
              <span className="text-slate-400 font-mono">
                Mark: 0x{(mihomoStatus?.routingMark || vpn.smartRouting.routingMark || 666).toString(16)}
              </span>
              {mihomoStatus?.lastError && <span className="text-amber-300">{mihomoStatus.lastError}</span>}
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={handlePreviewMihomo}
                className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-1.5 rounded inline-flex items-center gap-1.5"
              >
                <FileCode2 className="w-3.5 h-3.5" /> mihomo.yaml
              </button>
              <button
                onClick={handleRestartMihomo}
                className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded inline-flex items-center gap-1.5"
              >
                <RefreshCw className="w-3.5 h-3.5" /> {ru ? 'Перезапустить' : 'Restart'}
              </button>
            </div>
          </div>

          {/* Engine Settings */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
            <label className="flex items-center gap-2 text-slate-200 font-medium md:col-span-4">
              <input
                type="checkbox"
                checked={vpn.smartRouting.enabled}
                onChange={(e) => updateSmartRoutingDraft({ enabled: e.target.checked })}
              />
              {ru ? 'Включить Smart Routing (Mihomo TProxy / TUN)' : 'Enable Smart Routing (Mihomo TProxy / TUN)'}
            </label>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">{ru ? 'Режим перехвата' : 'Intercept Mode'}</label>
              <select
                value={vpn.smartRouting.mode}
                onChange={(e) => updateSmartRoutingDraft({ mode: e.target.value as 'tproxy' | 'tun' })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
              >
                <option value="tproxy">TPROXY (nftables :17893)</option>
                <option value="tun">TUN (mihomo0)</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">DNS Mode</label>
              <select
                value={vpn.smartRouting.dnsMode}
                onChange={(e) => updateSmartRoutingDraft({ dnsMode: e.target.value as 'fake-ip' | 'redir-host' })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
              >
                <option value="fake-ip">Fake-IP (198.18.0.1/16)</option>
                <option value="redir-host">Redir-Host</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">{ru ? 'Политика по умолчанию' : 'Default Outbound'}</label>
              <select
                value={vpn.smartRouting.defaultOutbound}
                onChange={(e) => updateSmartRoutingDraft({ defaultOutbound: e.target.value })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white"
              >
                <option value="DIRECT">DIRECT</option>
                <option value="PROXY">PROXY</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Routing Mark</label>
              <input
                type="number"
                value={vpn.smartRouting.routingMark}
                onChange={(e) => updateSmartRoutingDraft({ routingMark: Number(e.target.value) })}
                className="w-full bg-slate-950 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
              />
            </div>
          </div>

          {/* Smart Routing Rules */}
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                {ru ? 'Правила маршрутизации (URLGroups / IPGroups / GeoIP)' : 'Routing Rules (URLGroups / IPGroups / GeoIP)'}
              </h3>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setShowWizard(true)}
                  className="bg-sky-600 hover:bg-sky-500 text-white px-2.5 py-1 rounded text-xs inline-flex items-center gap-1"
                >
                  <Wand2 className="w-3.5 h-3.5" /> {t(lang, 'routingWizardBtn')}
                </button>
                <button
                  onClick={addSmartRule}
                  className="bg-emerald-600 hover:bg-emerald-500 text-white px-2.5 py-1 rounded text-xs inline-flex items-center gap-1"
                >
                  <Plus className="w-3.5 h-3.5" /> {ru ? 'Добавить правило' : 'Add Rule'}
                </button>
              </div>
            </div>

            <div className="space-y-2">
              {(vpn.smartRouting.rules || []).map((r, idx) => (
                <div key={r.id} className="grid grid-cols-1 md:grid-cols-12 gap-2 items-center bg-slate-950/70 border border-slate-800 rounded p-2 text-xs">
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={(e) => updateSmartRule(idx, { enabled: e.target.checked })}
                    className="md:col-span-1 justify-self-center"
                  />
                  <input
                    value={r.name}
                    onChange={(e) => updateSmartRule(idx, { name: e.target.value })}
                    className="md:col-span-2 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-white"
                    placeholder="Name"
                  />
                  <select
                    value={r.matchType}
                    onChange={(e) => updateSmartRule(idx, { matchType: e.target.value as SmartRoutingRule['matchType'], matchValue: '' })}
                    className="md:col-span-2 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-white"
                  >
                    <option value="url_group">URL Group</option>
                    <option value="ip_group">IP Group</option>
                    <option value="domain_suffix">Domain Suffix</option>
                    <option value="domain_keyword">Domain Keyword</option>
                    <option value="ip_cidr">IP CIDR</option>
                    <option value="geoip">GeoIP</option>
                  </select>
                  <div className="md:col-span-4">
                    {r.matchType === 'url_group' ? (
                      <select
                        value={r.matchValue}
                        onChange={(e) => updateSmartRule(idx, { matchValue: e.target.value })}
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-white"
                      >
                        <option value="">{ru ? '-- Выберите URLGroup --' : '-- Select URLGroup --'}</option>
                        {urlGroups.map((ug) => (
                          <option key={ug.id} value={ug.id}>{ug.name}</option>
                        ))}
                      </select>
                    ) : r.matchType === 'ip_group' ? (
                      <select
                        value={r.matchValue}
                        onChange={(e) => updateSmartRule(idx, { matchValue: e.target.value })}
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-white"
                      >
                        <option value="">{ru ? '-- Выберите IPGroup --' : '-- Select IPGroup --'}</option>
                        {ipGroups.map((ig) => (
                          <option key={ig.id} value={ig.id}>{ig.name}</option>
                        ))}
                      </select>
                    ) : (
                      <input
                        value={r.matchValue}
                        onChange={(e) => updateSmartRule(idx, { matchValue: e.target.value })}
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                        placeholder={r.matchType === 'geoip' ? 'RU' : 'example.com'}
                      />
                    )}
                  </div>
                  <select
                    value={r.target}
                    onChange={(e) => updateSmartRule(idx, { target: e.target.value })}
                    className="md:col-span-2 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-white"
                  >
                    <option value="PROXY">PROXY</option>
                    <option value="DIRECT">DIRECT</option>
                    <option value="REJECT">REJECT</option>
                    {vpn.vlessOutbounds.map((v) => (
                      <option key={v.id} value={v.id}>{v.name}</option>
                    ))}
                  </select>
                  <button
                    onClick={() => deleteSmartRule(idx)}
                    className="md:col-span-1 justify-self-end text-rose-400 hover:text-rose-300"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Peer .conf Modal */}
      {peerConfModal && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-700 rounded-lg max-w-lg w-full p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h4 className="text-sm font-semibold text-white font-mono">{peerConfModal.filename}</h4>
              <button onClick={() => setPeerConfModal(null)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <pre className="bg-slate-950 border border-slate-800 rounded p-3 text-xs font-mono text-emerald-300 overflow-x-auto">
              {peerConfModal.content}
            </pre>
            {peerConfModal.qrDataUri && (
              <div className="flex justify-center bg-white p-3 rounded w-fit mx-auto">
                <img src={peerConfModal.qrDataUri} alt="WireGuard QR" className="w-44 h-44" />
              </div>
            )}
            <div className="flex justify-end gap-2 text-xs">
              <button
                onClick={() => copyText('modal-conf', peerConfModal.content)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-1.5 rounded inline-flex items-center gap-1"
              >
                {copiedKey === 'modal-conf' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {ru ? 'Копировать' : 'Copy'}
              </button>
              <button
                onClick={() => handleDownloadConf(peerConfModal.filename, peerConfModal.content)}
                className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded inline-flex items-center gap-1"
              >
                <Download className="w-3.5 h-3.5" /> {ru ? 'Скачать .conf' : 'Download .conf'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* VLESS Inbound Client QR Modal */}
      {vlessQrModal && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-700 rounded-lg max-w-md w-full p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h4 className="text-sm font-semibold text-white">
                VLESS-Reality QR — {vlessQrModal.name}
              </h4>
              <button onClick={() => setVlessQrModal(null)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex justify-center bg-white p-4 rounded w-fit mx-auto">
              <img src={vlessQrModal.qrDataUri} alt={`QR ${vlessQrModal.name}`} className="w-56 h-56" />
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded p-2.5 text-[11px] font-mono text-sky-300 break-all">
              {vlessQrModal.uri}
            </div>
            <div className="flex justify-end gap-2 text-xs">
              <button
                type="button"
                onClick={() => copyText('modal-vless-uri', vlessQrModal.uri)}
                className="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded inline-flex items-center gap-1"
              >
                {copiedKey === 'modal-vless-uri' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {t(lang, 'vlessCopyLink')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Mihomo YAML Preview Modal */}
      {showYamlModal && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-700 rounded-lg max-w-2xl w-full p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h4 className="text-sm font-semibold text-white font-mono">mihomo.yaml</h4>
              <button onClick={() => setShowYamlModal(false)} className="text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <pre className="bg-slate-950 border border-slate-800 rounded p-3 text-xs font-mono text-sky-300 max-h-[65vh] overflow-auto">
              {mihomoYaml}
            </pre>
          </div>
        </div>
      )}

      {showWizard && (
        <RoutingWizardModal
          lang={lang}
          config={config}
          initialMode="smart_routing"
          onClose={() => setShowWizard(false)}
          onApplySmartRule={(rule) =>
            updateSmartRoutingDraft({ rules: [...(vpn.smartRouting.rules || []), rule] })
          }
          onApplyStaticRoute={(route) =>
            onChange({
              ...config,
              routing: { staticRoutes: [...(config.routing?.staticRoutes || []), route] },
            })
          }
        />
      )}
    </div>
  );
};
