import {
  ActiveRoute,
  ActiveSession,
  AppControlDecision,
  AppSignature,
  AuditReport,
  BackupRestoreResponse,
  BannedIP,
  CAInfo,
  ClamAVScanResult,
  ContentFilterConfig,
  ContentFilterDecision,
  DHCPLeaseEntry,
  DNSStatusResponse,
  DnsmasqStatus,
  EventsResponse,
  GatewayConfig,
  Group,
  LintResult,
  MihomoStatus,
  MultiWANStatus,
  PacketTestResult,
  ProxyStatusResponse,
  RouteSimResult,
  RuleCounter,
  SmartRoutingConfig,
  SmartRoutingRule,
  SSLCertificateMeta,
  StaticRoute,
  TransactionState,
  User,
  VLESSProfile,
  WireGuardInterface,
  WireGuardPeer,
  WireGuardStatus,
} from './types';

async function request<T>(url: string, opts?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(opts?.headers || {}),
    },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  me: () =>
    request<{
      username: string;
      driverMode: string;
      hostname: string;
      adminPort: number;
      language: string;
      totpEnabled: boolean;
      defaultPassword: boolean;
      setupCompleted?: boolean;
    }>('/api/v1/auth/me'),

  login: (username: string, password: string, totpCode?: string) =>
    request<{ status: string; totpRequired?: boolean; defaultPassword?: boolean; setupCompleted?: boolean }>(
      '/api/v1/auth/login',
      {
        method: 'POST',
        body: JSON.stringify({ username, password, totpCode }),
      }
    ),

  logout: () => request<{ status: string }>('/api/v1/auth/logout', { method: 'POST' }),

  changePassword: (currentPassword: string, newPassword: string) =>
    request<{ status: string }>('/api/v1/auth/password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword }),
    }),

  totpSetup: () =>
    request<{ secret: string; uri: string; qrDataUri?: string }>('/api/v1/auth/totp/setup', { method: 'POST' }),
  totpEnable: (code: string) =>
    request<{ status: string }>('/api/v1/auth/totp/enable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),
  totpDisable: () => request<{ status: string }>('/api/v1/auth/totp/disable', { method: 'POST' }),

  getConfig: () => request<{ config: GatewayConfig; transaction: TransactionState }>('/api/v1/config'),

  applyConfig: (cfg: GatewayConfig) =>
    request<{ status: string; transaction: TransactionState }>('/api/v1/config/apply', {
      method: 'POST',
      body: JSON.stringify(cfg),
    }),

  confirmConfig: () =>
    request<{ status: string; transaction: TransactionState }>('/api/v1/config/confirm', { method: 'POST' }),

  rollbackConfig: () =>
    request<{ status: string; config: GatewayConfig; transaction: TransactionState }>('/api/v1/config/rollback', {
      method: 'POST',
    }),

  importYaml: async (yamlText: string) => {
    const res = await fetch('/api/v1/config/import', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/x-yaml' },
      body: yamlText,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data as { config: GatewayConfig; transaction: TransactionState };
  },

  getNftables: () => request<{ script: string }>('/api/v1/firewall/nftables'),
  getAudit: () => request<AuditReport>('/api/v1/security/audit'),
  listBans: () => request<{ bans: BannedIP[] }>('/api/v1/security/bans'),
  addBan: (ip: string, reason: string, durationMin: number) =>
    request<{ bans: BannedIP[] }>('/api/v1/security/bans', {
      method: 'POST',
      body: JSON.stringify({ ip, reason, durationMin }),
    }),
  removeBan: (ip: string) =>
    request<{ bans: BannedIP[] }>(`/api/v1/security/bans/${encodeURIComponent(ip)}`, { method: 'DELETE' }),
  suggestPort: () => request<{ port: number }>('/api/v1/security/suggest-port'),

  // Stage 3: Users, Groups, Sessions
  listUsers: () => request<{ users: User[] }>('/api/v1/users'),
  createUser: (u: Partial<User> & { password: string }) =>
    request<{ users: User[] }>('/api/v1/users', { method: 'POST', body: JSON.stringify(u) }),
  updateUser: (id: string, u: Partial<User> & { password?: string }) =>
    request<{ users: User[] }>(`/api/v1/users/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(u) }),
  deleteUser: (id: string) =>
    request<{ users: User[] }>(`/api/v1/users/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  listGroups: () => request<{ groups: Group[] }>('/api/v1/groups'),
  createGroup: (g: Partial<Group>) =>
    request<{ groups: Group[] }>('/api/v1/groups', { method: 'POST', body: JSON.stringify(g) }),
  updateGroup: (id: string, g: Partial<Group>) =>
    request<{ groups: Group[] }>(`/api/v1/groups/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(g) }),
  deleteGroup: (id: string) =>
    request<{ groups: Group[] }>(`/api/v1/groups/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  listSessions: () => request<{ sessions: ActiveSession[] }>('/api/v1/sessions'),
  createSession: (ip: string, username: string, groups: string[], timeoutMin: number) =>
    request<{ sessions: ActiveSession[] }>('/api/v1/sessions', {
      method: 'POST',
      body: JSON.stringify({ ip, username, groups, timeoutMin }),
    }),
  deleteSession: (ip: string) =>
    request<{ sessions: ActiveSession[] }>(`/api/v1/sessions/${encodeURIComponent(ip)}`, { method: 'DELETE' }),

  // Stage 3: L7 AppControl
  getAppControlCatalog: () =>
    request<{ catalog: AppSignature[]; stats: { inspectedTotal: number; blockedTotal: number; fastPathTotal: number } }>(
      '/api/v1/appcontrol/catalog'
    ),
  testAppControl: (payload: {
    srcIp?: string;
    dstIp?: string;
    dstPort?: number;
    protocol?: string;
    domain?: string;
    sni?: string;
    packetNumber?: number;
    userGroups?: string[];
  }) =>
    request<{ decision: AppControlDecision }>('/api/v1/appcontrol/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Stage 3: Antivirus & SSL CA
  getAntivirusStatus: () =>
    request<{
      clamav: {
        enabled: boolean;
        address: string;
        reachable: boolean;
        error?: string;
        versionInfo?: import('./types').ClamAVVersionInfo;
      };
      ca: CAInfo;
    }>('/api/v1/antivirus/status'),
  scanTestAntivirus: (eicar = true) =>
    request<ClamAVScanResult>('/api/v1/antivirus/scan-test', {
      method: 'POST',
      body: JSON.stringify({ eicar }),
    }),
  generateSSLCA: (commonName?: string) =>
    request<CAInfo>('/api/v1/antivirus/ca/generate', {
      method: 'POST',
      body: JSON.stringify({ commonName }),
    }),

  // Stage 5: Events & Encrypted Backup
  listEvents: (params: {
    type?: string;
    severity?: string;
    ip?: string;
    q?: string;
    from?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params.type) qs.set('type', params.type);
    if (params.severity) qs.set('severity', params.severity);
    if (params.ip) qs.set('ip', params.ip);
    if (params.q) qs.set('q', params.q);
    if (params.from) qs.set('from', params.from);
    if (params.limit) qs.set('limit', String(params.limit));
    const query = qs.toString();
    return request<EventsResponse>(`/api/v1/events${query ? `?${query}` : ''}`);
  },

  exportEncryptedBackup: async (password: string): Promise<Blob> => {
    const res = await fetch('/api/v1/backup/export', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return res.blob();
  },

  restoreEncryptedBackup: (password: string, backup: string) =>
    request<BackupRestoreResponse>('/api/v1/backup/restore', {
      method: 'POST',
      body: JSON.stringify({ password, backup }),
    }),

  // Stage 7: Routing, Firewall Simulator/Counters & Custom SSL Certificates
  listActiveRoutes: () => request<{ routes: ActiveRoute[] }>('/api/v1/routing/active'),
  getFirewallCounters: () => request<{ counters: Record<string, RuleCounter> }>('/api/v1/firewall/counters'),
  resetFirewallDefaults: () =>
    request<{ status: string; config: GatewayConfig; transaction: TransactionState }>('/api/v1/firewall/reset-defaults', {
      method: 'POST',
    }),
  testFirewallRule: (payload: {
    srcIp: string;
    dstIp: string;
    srcZone: string;
    dstZone: string;
    protocol: string;
    dstPort: number;
    day?: string;
    time?: string;
  }) =>
    request<{ result: PacketTestResult }>('/api/v1/firewall/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listCerts: () => request<{ certs: SSLCertificateMeta[] }>('/api/v1/certs'),
  generateCert: (id: string, name: string, domains: string[]) =>
    request<{ cert: SSLCertificateMeta }>('/api/v1/certs/generate', {
      method: 'POST',
      body: JSON.stringify({ id, name, domains }),
    }),
  uploadCert: (id: string, name: string, certPem: string, keyPem: string) =>
    request<{ cert: SSLCertificateMeta }>('/api/v1/certs/upload', {
      method: 'POST',
      body: JSON.stringify({ id, name, certPem, keyPem }),
    }),
  deleteCert: (id: string) =>
    request<{ status: string }>(`/api/v1/certs/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Stage 8: WireGuard, VLESS-Reality & Mihomo Smart Routing
  getWGStatus: () => request<{ interfaces: WireGuardStatus[] }>('/api/v1/vpn/wireguard/status'),
  keygenWG: () =>
    request<{ privateKey: string; publicKey: string; presharedKey: string }>('/api/v1/vpn/wireguard/keygen', {
      method: 'POST',
    }),
  saveWGInterface: (iface: Partial<WireGuardInterface> & { privateKey?: string }) =>
    request<{ interface: WireGuardInterface; config: GatewayConfig; transaction: TransactionState }>(
      '/api/v1/vpn/wireguard/interfaces',
      { method: 'POST', body: JSON.stringify(iface) }
    ),
  deleteWGInterface: (id: string) =>
    request<{ config: GatewayConfig; transaction: TransactionState }>(
      `/api/v1/vpn/wireguard/interfaces/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  saveWGPeer: (
    ifaceId: string,
    peer: Partial<WireGuardPeer> & { privateKey?: string; usePresharedKey?: boolean }
  ) =>
    request<{
      peer: WireGuardPeer;
      clientConfig: string;
      config: GatewayConfig;
      transaction: TransactionState;
    }>(`/api/v1/vpn/wireguard/interfaces/${encodeURIComponent(ifaceId)}/peers`, {
      method: 'POST',
      body: JSON.stringify(peer),
    }),
  deleteWGPeer: (ifaceId: string, peerId: string) =>
    request<{ config: GatewayConfig; transaction: TransactionState }>(
      `/api/v1/vpn/wireguard/interfaces/${encodeURIComponent(ifaceId)}/peers/${encodeURIComponent(peerId)}`,
      { method: 'DELETE' }
    ),
  getWGPeerConfig: (ifaceId: string, peerId: string) =>
    request<{ filename: string; config: string; qrDataUri?: string }>(
      `/api/v1/vpn/wireguard/interfaces/${encodeURIComponent(ifaceId)}/peers/${encodeURIComponent(peerId)}/config`
    ),
  keygenVLESS: () =>
    request<{ privateKey: string; publicKey: string; shortId: string; uuid: string }>('/api/v1/vpn/vless/keygen', {
      method: 'POST',
    }),
  parseVLESS: (uri: string) =>
    request<{ profile: VLESSProfile }>('/api/v1/vpn/vless/parse', {
      method: 'POST',
      body: JSON.stringify({ uri }),
    }),
  importVLESS: (uri: string) =>
    request<{ profile: VLESSProfile; config: GatewayConfig; transaction: TransactionState }>('/api/v1/vpn/vless/import', {
      method: 'POST',
      body: JSON.stringify({ uri }),
    }),
  saveVLESSOutbound: (profile: Partial<VLESSProfile>) =>
    request<{ profile: VLESSProfile; config: GatewayConfig; transaction: TransactionState }>(
      '/api/v1/vpn/vless/outbounds',
      { method: 'POST', body: JSON.stringify(profile) }
    ),
  deleteVLESSOutbound: (id: string) =>
    request<{ config: GatewayConfig; transaction: TransactionState }>(
      `/api/v1/vpn/vless/outbounds/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  updateVLESSInbound: (inbound: Partial<import('./types').VLESSInboundConfig> & { privateKey?: string }) =>
    request<{
      inbound: import('./types').VLESSInboundConfig;
      config: GatewayConfig;
      transaction: TransactionState;
    }>('/api/v1/vpn/vless-inbound', {
      method: 'PUT',
      body: JSON.stringify(inbound),
    }),
  keygenVLESSInbound: () =>
    request<{
      privateKey: string;
      publicKey: string;
      shortId: string;
      shortIds: string[];
      hasPrivateKey: boolean;
      config?: GatewayConfig;
      transaction?: TransactionState;
    }>('/api/v1/vpn/vless-inbound/keygen', {
      method: 'POST',
      body: JSON.stringify({ save: true }),
    }),
  saveVLESSInboundClient: (client: Partial<import('./types').VLESSInboundClient>) =>
    request<{
      client: import('./types').VLESSInboundClient;
      config: GatewayConfig;
      transaction: TransactionState;
    }>('/api/v1/vpn/vless-inbound/clients', {
      method: 'POST',
      body: JSON.stringify(client),
    }),
  deleteVLESSInboundClient: (id: string) =>
    request<{ config: GatewayConfig; transaction: TransactionState }>(
      `/api/v1/vpn/vless-inbound/clients/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  getVLESSInboundClientShare: (id: string) =>
    request<import('./types').VLESSClientShare>(
      `/api/v1/vpn/vless-inbound/clients/${encodeURIComponent(id)}/share`
    ),
  getMihomoStatus: () => request<MihomoStatus>('/api/v1/vpn/mihomo/status'),
  getMihomoConfig: () => request<{ yaml: string }>('/api/v1/vpn/mihomo/config'),
  restartMihomo: () => request<MihomoStatus>('/api/v1/vpn/mihomo/restart', { method: 'POST' }),
  updateSmartRouting: (sr: SmartRoutingConfig) =>
    request<{ config: GatewayConfig; transaction: TransactionState }>('/api/v1/vpn/smart-routing', {
      method: 'PUT',
      body: JSON.stringify(sr),
    }),

  validateRoutingWizard: (payload: {
    rule?: SmartRoutingRule;
    staticRoute?: StaticRoute;
    smartRules?: SmartRoutingRule[];
    staticRoutes?: StaticRoute[];
  }) =>
    request<LintResult>('/api/v1/routing/wizard/validate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  simulateRoutingWizard: (payload: {
    target: string;
    rule?: SmartRoutingRule;
    staticRoute?: StaticRoute;
    smartRules?: SmartRoutingRule[];
    staticRoutes?: StaticRoute[];
  }) =>
    request<RouteSimResult>('/api/v1/routing/wizard/simulate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Stage 9: NetServices (DHCP / DNS dnsmasq / Active Multi-WAN)
  getDHCPLeases: () => request<{ leases: DHCPLeaseEntry[]; total: number }>('/api/v1/netservices/dhcp/leases'),
  getDNSStatus: () => request<DNSStatusResponse>('/api/v1/netservices/dns/status'),
  flushDNSCache: () => request<{ flushed: boolean; status: DnsmasqStatus }>('/api/v1/netservices/dns/flush', { method: 'POST' }),
  getMultiWANStatus: () => request<MultiWANStatus>('/api/v1/netservices/multiwan/status'),
  probeMultiWAN: (payload?: { simulateDown?: { channelId: string; down: boolean }; forceChannelId?: string }) =>
    request<MultiWANStatus>('/api/v1/netservices/multiwan/probe', {
      method: 'POST',
      body: JSON.stringify(payload || {}),
    }),

  // Stage 10: Content Filter, Reverse Proxy & Explicit Proxy
  getProxyStatus: () => request<ProxyStatusResponse>('/api/v1/proxy/status'),
  testContentFilter: (payload: {
    url: string;
    host?: string;
    user?: string;
    groups?: string[];
    mime?: string;
    day?: string;
    time?: string;
    contentFilter?: ContentFilterConfig;
  }) =>
    request<{ decision: ContentFilterDecision }>('/api/v1/proxy/content-filter/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Stage 11: IPS Threat Feeds, GeoIP & IP Check
  getIPSStatus: () => request<import('./types').IPSStatusResponse>('/api/v1/ips/status'),
  updateIPSFeeds: () =>
    request<import('./types').IPSStatusResponse>('/api/v1/ips/feeds/update', {
      method: 'POST',
    }),
  checkIPS: (ip: string) =>
    request<import('./types').IPSCheckResult>('/api/v1/ips/check', {
      method: 'POST',
      body: JSON.stringify({ ip }),
    }),

  // Stage 12: QoS & Traffic Accounting
  getQoSStatus: () => request<import('./types').QoSStatusResponse>('/api/v1/qos/status'),
  getAccountingUsage: () => request<import('./types').AccountingUsageResponse>('/api/v1/accounting/usage'),
  resetAccounting: (scope: 'daily' | 'all' = 'all') =>
    request<import('./types').AccountingUsageResponse>('/api/v1/accounting/reset', {
      method: 'POST',
      body: JSON.stringify({ scope }),
    }),

  // Stage 14: Initial Setup Wizard
  getSetupStatus: () => request<import('./types').SetupStatusResponse>('/api/v1/setup/status'),
  completeSetup: (payload: import('./types').SetupCompleteRequest) =>
    request<import('./types').SetupCompleteResponse>('/api/v1/setup/complete', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  skipSetup: (acknowledgeDefaultPassword = false) =>
    request<import('./types').SetupSkipResponse>('/api/v1/setup/skip', {
      method: 'POST',
      body: JSON.stringify({ acknowledgeDefaultPassword }),
    }),
};
