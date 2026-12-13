export type Lang = 'ru' | 'en';

export interface SystemConfig {
  hostname: string;
  adminPort: number;
  portalPort: number;
  allowAdminOnWan: boolean;
  adminWanWhitelist: string[];
  sshEnabled: boolean;
  language: string;
  adminTotpEnabled: boolean;
  defaultPassword: boolean;
}

export interface InterfaceConfig {
  id: string;
  name: string;
  role: 'wan' | 'lan' | 'dmz' | 'disabled';
  mode: 'dhcp' | 'static' | 'pppoe';
  address: string;
  gateway: string;
  mtu: number;
  vlanId: number;
  weight: number;
  enabled: boolean;
  comment: string;
}

export interface MultiWANChannel {
  id: string;
  interface: string;
  name: string;
  gateway?: string;
  priority: number;
  weight: number;
  enabled: boolean;
}

export interface MultiWANConfig {
  enabled: boolean;
  mode: 'failover' | 'load_balance';
  channels: MultiWANChannel[];
  probeTargets: string[];
  probeIntervalSec: number;
  failThreshold: number;
  recoverThreshold: number;
}

export interface DHCPPool {
  interface: string;
  rangeStart: string;
  rangeEnd: string;
  leaseTime: string;
  gateway?: string;
  dnsServers: string[];
}

export interface DHCPReservation {
  mac: string;
  ip: string;
  hostname: string;
  userId?: string;
  comment?: string;
}

export interface DHCPConfig {
  enabled: boolean;
  pools: DHCPPool[];
  reservations: DHCPReservation[];
}

export interface DNSHostEntry {
  hostname: string;
  ip: string;
  comment?: string;
}

export interface DNSConditionalForwarder {
  domain: string;
  upstreamIp: string;
  comment?: string;
}

export interface DNSNFTSetMapping {
  domain: string;
  setName: string;
  enabled: boolean;
}

export interface DNSConfig {
  enabled: boolean;
  upstreamServers: string[];
  cacheSize: number;
  localDomain: string;
  blockAdsMalware: boolean;
  hosts: DNSHostEntry[];
  conditionalForwarders: DNSConditionalForwarder[];
  nftsetMappings: DNSNFTSetMapping[];
}

export interface DHCPLeaseEntry {
  expiresAt: number;
  expires: string;
  mac: string;
  ip: string;
  hostname: string;
  clientId?: string;
  static: boolean;
}

export interface DnsmasqStatus {
  enabled: boolean;
  dhcpEnabled: boolean;
  dnsEnabled: boolean;
  running: boolean;
  healthy: boolean;
  mode: string;
  binaryPath: string;
  binaryFound: boolean;
  pid: number;
  configPath: string;
  leasesPath: string;
  cacheSize: number;
  flushCount: number;
  lastFlush?: string;
  lastRestart?: string;
  lastError?: string;
  uptimeSec: number;
}

export interface DNSStatusResponse {
  status: DnsmasqStatus;
  config: string;
}

export interface WANChannelStatus {
  id: string;
  interface: string;
  name: string;
  gateway: string;
  priority: number;
  weight: number;
  enabled: boolean;
  state: 'up' | 'degraded' | 'down' | 'disabled';
  active: boolean;
  simulatedDown?: boolean;
  latencyMs: number;
  consecutiveOk: number;
  consecutiveFail: number;
  lastProbe?: string;
  lastError?: string;
}

export interface MultiWANStatus {
  enabled: boolean;
  mode: string;
  activeChannelId: string;
  activeInterface: string;
  activeGateway: string;
  failThreshold: number;
  recoverThreshold: number;
  intervalSec: number;
  probeTargets: string[];
  lastProbe?: string;
  channels: WANChannelStatus[];
}

export interface FirewallRule {
  id: string;
  name: string;
  enabled: boolean;
  order: number;
  source: string;
  sources?: string[];
  destination: string;
  destinations?: string[];
  service: string;
  services?: string[];
  timeIntervalId?: string;
  action: 'allow' | 'drop' | 'reject';
  nat: 'none' | 'masquerade' | 'snat' | 'dnat';
  natTarget: string;
  log: boolean;
  comment: string;
}

export interface IPGroup {
  id: string;
  name: string;
  cidrs: string[];
}

export interface ServiceDef {
  id: string;
  name: string;
  protocol: 'tcp' | 'udp' | 'tcp_udp' | 'icmp';
  ports: string;
}

export interface URLGroupEntry {
  pattern: string;
  enabled: boolean;
  description?: string;
}

export interface URLGroup {
  id: string;
  name: string;
  entries: URLGroupEntry[];
  childGroupIds?: string[];
  comment?: string;
}

export interface TimeInterval {
  id: string;
  name: string;
  days: string[];
  startTime: string;
  endTime: string;
  comment?: string;
}

export interface SSLCertificateMeta {
  id: string;
  name: string;
  source: 'uploaded' | 'self_signed' | 'acme';
  domains: string[];
  fingerprint?: string;
  notBefore?: string;
  notAfter?: string;
}

export interface DefinitionsConfig {
  ipGroups: IPGroup[];
  services: ServiceDef[];
  urlGroups: URLGroup[];
  timeIntervals: TimeInterval[];
  sslCertificates: SSLCertificateMeta[];
}

export interface StaticRoute {
  id: string;
  name: string;
  enabled: boolean;
  network: string;
  gateway: string;
  interface: string;
  metric: number;
  comment?: string;
}

export interface ActiveRoute {
  name: string;
  destination: string;
  mask: string;
  gateway: string;
  interface: string;
  metric: number;
  source: string;
}

export interface RuleCounter {
  ruleId: string;
  packets: number;
  bytes: number;
  lastUsed: string;
}

export interface PacketTestResult {
  matched: boolean;
  ruleId?: string;
  ruleName?: string;
  ruleOrder?: number;
  action: string;
  nat?: string;
  explanation: string;
}

export interface SecurityConfig {
  stealthWan: boolean;
  blockWanPing: boolean;
  portScanTrap: boolean;
  trapPorts: number[];
  autoBanDurationMin: number;
  bruteforceMaxAttempts: number;
  bruteforceWindowSec: number;
  bogonFilter: boolean;
  threatFeedsEnabled: boolean;
  threatFeedUrls: string[];
}

export interface User {
  id: string;
  username: string;
  fullName: string;
  hasPassword?: boolean;
  groups: string[];
  enabled: boolean;
  quotaGb: number;
}

export interface Group {
  id: string;
  name: string;
  comment: string;
  quotaGb?: number;
}

export interface CaptivePortalConfig {
  enabled: boolean;
  sessionTimeoutMin: number;
  redirectUrl: string;
  allowedHosts: string[];
  brandTitle: string;
}

export interface ActiveSession {
  ip: string;
  username: string;
  userId: string;
  groups: string[];
  startedAt: string;
  expiresAt: string;
  source: string;
}

export interface AppControlProfile {
  id: string;
  name: string;
  enabled: boolean;
  groupIds: string[];
  blockTorrents: boolean;
  blockRemoteDesktop: boolean;
  blockedApps: string[];
  inspectFirstPacket: boolean;
  action: 'drop' | 'reject' | 'log_only';
}

export interface AppControlConfig {
  blockTorrents: boolean;
  blockRemoteDesktop: boolean;
  blockedApps: string[];
  exemptGroups: string[];
  inspectFirstPackets: boolean;
  maxInspectPackets: number;
  profiles: AppControlProfile[];
}

export interface AntivirusConfig {
  malwareFeedsEnabled: boolean;
  clamavEnabled: boolean;
  clamavAddress: string;
  clamavMaxFileSizeMb: number;
  clamavTimeoutSec: number;
  clamavFailPolicy: 'fail_open' | 'fail_closed';
  sslInspectionEnabled: boolean;
  sslBypassDomains: string[];
  sslRootCaCommonName: string;
  proxyHttpPort?: number;
  proxyHttpsPort?: number;
  exemptGroups?: string[];
}

export interface AppSignature {
  name: string;
  category: 'torrent' | 'remote_desktop';
  domains: string[];
  tcpPorts: string[];
  udpPorts: string[];
  relayCidrs: string[];
  description: string;
}

export interface AppControlDecision {
  allowed: boolean;
  matchedApp?: string;
  profileId?: string;
  reason: string;
  action: string;
  stage: string;
}

export interface CAInfo {
  exists: boolean;
  commonName?: string;
  fingerprintSha256?: string;
  serial?: string;
  notBefore?: string;
  notAfter?: string;
}

export interface ClamAVScanResult {
  clean: boolean;
  infected: boolean;
  signature?: string;
  skipped?: boolean;
  skipReason?: string;
  action: string;
  error?: string;
  durationMs: number;
}

export interface WireGuardPeer {
  id: string;
  name: string;
  enabled: boolean;
  publicKey: string;
  hasPrivateKey?: boolean;
  hasPresharedKey?: boolean;
  allowedIps: string[];
  endpoint?: string;
  persistentKeepalive?: number;
  comment?: string;
}

export interface WireGuardInterface {
  id: string;
  name: string;
  enabled: boolean;
  listenPort: number;
  address: string;
  mtu?: number;
  hasPrivateKey?: boolean;
  publicKey?: string;
  endpointHost?: string;
  dns?: string[];
  peers: WireGuardPeer[];
  comment?: string;
}

export interface WireGuardConfig {
  interfaces: WireGuardInterface[];
}

export interface WireGuardPeerStatus {
  id: string;
  name: string;
  publicKey: string;
  endpoint?: string;
  allowedIps: string[];
  latestHandshake?: string;
  rxBytes: number;
  txBytes: number;
  connected: boolean;
}

export interface WireGuardStatus {
  id: string;
  interface: string;
  enabled: boolean;
  linkUp: boolean;
  listenPort: number;
  address: string;
  publicKey: string;
  peers: WireGuardPeerStatus[];
}

export interface VLESSProfile {
  id: string;
  name: string;
  enabled: boolean;
  server: string;
  port: number;
  uuid: string;
  flow?: string;
  sni: string;
  publicKey: string;
  shortId?: string;
  fingerprint?: string;
  network?: string;
  comment?: string;
}

export interface SmartRoutingRule {
  id: string;
  name: string;
  enabled: boolean;
  order: number;
  matchType: 'url_group' | 'ip_group' | 'domain_suffix' | 'domain_keyword' | 'ip_cidr' | 'geoip';
  matchValue: string;
  target: string;
  comment?: string;
}

export interface SmartRoutingConfig {
  enabled: boolean;
  mode: 'tproxy' | 'tun';
  tproxyPort: number;
  mixedPort: number;
  routingMark: number;
  defaultOutbound: string;
  dnsMode: 'fake-ip' | 'redir-host';
  fakeIpRange: string;
  dnsListenPort: number;
  dnsUpstreams: string[];
  snifferEnabled: boolean;
  controllerAddr: string;
  binaryPath?: string;
  rules: SmartRoutingRule[];
}

export interface MihomoStatus {
  enabled: boolean;
  running: boolean;
  healthy: boolean;
  mode: string;
  proxyMode: string;
  binaryPath: string;
  binaryFound: boolean;
  pid: number;
  configPath: string;
  routingMark: number;
  tproxyPort: number;
  lastRestart?: string;
  lastError?: string;
  uptimeSec: number;
}

export interface VLESSInboundClient {
  id: string;
  name: string;
  userId?: string;
  uuid: string;
  flow?: string;
  enabled: boolean;
}

export interface VLESSInboundConfig {
  enabled: boolean;
  listenPort: number;
  serverHost?: string;
  dest: string;
  serverNames: string[];
  hasPrivateKey?: boolean;
  publicKey?: string;
  shortIds: string[];
  clients: VLESSInboundClient[];
}

export interface VLESSClientShare {
  clientId: string;
  name: string;
  uri: string;
  qrSvg: string;
  qrDataUri: string;
}

export interface VPNConfig {
  wireguardEnabled: boolean;
  wireguardPort: number;
  ipsecEnabled: boolean;
  openvpnEnabled: boolean;
  openvpnPort: number;
  wireguard: WireGuardConfig;
  vlessOutbounds: VLESSProfile[];
  vlessInbound?: VLESSInboundConfig;
  smartRouting: SmartRoutingConfig;
}

export interface LintIssue {
  severity: 'error' | 'warning';
  code: string;
  ruleId?: string;
  ruleName?: string;
  field?: string;
  message: string;
}

export interface LintResult {
  valid: boolean;
  errors: LintIssue[];
  warnings: LintIssue[];
}

export interface RouteSimStep {
  stage: 'smart_routing' | 'static_route' | 'default';
  ruleId?: string;
  ruleName?: string;
  matched: boolean;
  detail: string;
}

export interface RouteSimResult {
  target: string;
  targetType: 'ip' | 'domain';
  matched: boolean;
  matchedSource: string;
  matchedRuleId?: string;
  matchedRuleName?: string;
  action: string;
  chain: RouteSimStep[];
}

export interface GatewayConfig {
  version: number;
  setupCompleted?: boolean;
  system: SystemConfig;
  interfaces: InterfaceConfig[];
  multiWan: MultiWANConfig;
  dhcp?: DHCPConfig;
  dns?: DNSConfig;
  users: User[];
  groups: Group[];
  captivePortal: CaptivePortalConfig;
  definitions?: DefinitionsConfig;
  routing?: {
    staticRoutes: StaticRoute[];
  };
  firewall: {
    defaultPolicy: string;
    rules: FirewallRule[];
  };
  appControl: AppControlConfig;
  antivirus: AntivirusConfig;
  security: SecurityConfig;
  vpn?: VPNConfig;
  contentFilter?: ContentFilterConfig;
  reverseProxy?: ReverseProxyConfig;
  explicitProxy?: ExplicitProxyConfig;
  ips?: IPSConfig;
  macFilter?: MACFilterConfig;
  connLimits?: ConnLimitsConfig;
  geoip?: GeoIPConfig;
  qos?: QoSConfig;
  accounting?: AccountingConfig;
  [key: string]: unknown;
}

export interface IPSFeed {
  id: string;
  name: string;
  format: 'plain' | 'spamhaus_drop' | 'dshield' | 'tor' | string;
  url: string;
  enabled: boolean;
  description?: string;
}

export interface IPSConfig {
  enabled: boolean;
  mode: 'log_only' | 'drop';
  updateIntervalHours: number;
  feeds: IPSFeed[];
  whitelistCidrs: string[];
  anomalyProfile: 'off' | 'low' | 'medium' | 'high';
}

export interface MACFilterInterface {
  interface: string;
  mode: 'disabled' | 'allowlist' | 'denylist';
  macs: string[];
  linkWithDhcp: boolean;
}

export interface MACFilterConfig {
  interfaces: MACFilterInterface[];
}

export interface ConnLimitsConfig {
  enabled: boolean;
  maxConnPerHost: number;
  newConnRatePerSec: number;
  burst: number;
  exemptIpGroups: string[];
}

export interface GeoIPConfig {
  enabled: boolean;
  mode: 'block' | 'allow_only';
  countries: string[];
  direction: 'inbound' | 'both';
}

export interface IPSFeedStatus {
  id: string;
  name: string;
  format: string;
  url: string;
  enabled: boolean;
  entryCount: number;
  lastUpdated?: string;
  lastError?: string;
  fromCache: boolean;
  mockMode: boolean;
}

export interface GeoIPStatus {
  enabled: boolean;
  mode: 'block' | 'allow_only';
  direction: 'inbound' | 'both';
  countries: string[];
  totalCidrs: number;
  countryCounts: Record<string, number>;
  lastUpdated?: string;
  lastError?: string;
  mockMode: boolean;
}

export interface IPSStatusResponse {
  enabled: boolean;
  mode: 'log_only' | 'drop';
  anomalyProfile: string;
  updateIntervalHours: number;
  totalThreatEntries: number;
  feeds: IPSFeedStatus[];
  geoip: GeoIPStatus;
  counters: {
    checksTotal: number;
    threatMatchesTotal: number;
    geoipMatchesTotal: number;
    updatesTotal: number;
  };
  mockMode: boolean;
}

export interface IPSCheckResult {
  ip: string;
  whitelisted: boolean;
  matchedThreat: boolean;
  matchedFeeds: string[];
  matchedGeoip: boolean;
  matchedCountry?: string;
  verdict: 'allow' | 'log_only' | 'drop';
  reason: string;
}

export interface ClamAVVersionInfo {
  raw: string;
  engineVersion: string;
  dbVersion: string;
  dbDate: string;
  mock?: boolean;
}

export interface ContentFilterRule {
  id: string;
  order: number;
  name: string;
  enabled: boolean;
  sourceGroups: string[];
  users: string[];
  urlGroupIds: string[];
  urlPatterns: string[];
  appIds: string[];
  blockedMimes: string[];
  blockedExtensions: string[];
  timeIntervalId?: string;
  action: 'allow' | 'deny' | 'log_only';
  redirectUrl?: string;
  blockMessage?: string;
}

export interface ContentFilterConfig {
  enabled: boolean;
  rules: ContentFilterRule[];
}

export interface ReverseProxyRule {
  id: string;
  name: string;
  enabled: boolean;
  host: string;
  upstreamUrl: string;
  certId?: string;
  forceHttps: boolean;
  preserveHost: boolean;
  allowedIpGroups?: string[];
  websocket: boolean;
  comment?: string;
}

export interface ReverseProxyConfig {
  enabled: boolean;
  httpPort: number;
  httpsPort: number;
  rules: ReverseProxyRule[];
}

export interface ExplicitProxyConfig {
  enabled: boolean;
  listenPort: number;
  requireAuth: boolean;
  allowedInterfaces: string[];
}

export interface ContentFilterDecision {
  allowed: boolean;
  matched: boolean;
  ruleId?: string;
  ruleName?: string;
  action: 'allow' | 'deny' | 'log_only';
  reason: string;
  redirectUrl?: string;
  blockMessage?: string;
}

export interface ProxyStatusResponse {
  transparent: {
    enabled: boolean;
    httpPort: number;
    httpsPort: number;
    sslMitm: boolean;
    contentFilter: boolean;
    stats: {
      requestsTotal: number;
      scannedTotal: number;
      blockedTotal: number;
      cfBlockedTotal: number;
      bypassedTotal: number;
      errorsTotal: number;
    };
  };
  reverseProxy: {
    enabled: boolean;
    running: boolean;
    httpPort: number;
    httpsPort: number;
    httpAddr?: string;
    httpsAddr?: string;
    activeRules: number;
    requestsTotal: number;
    blockedTotal: number;
    errorsTotal: number;
    lastError?: string;
  };
  explicitProxy: {
    enabled: boolean;
    running: boolean;
    listenPort: number;
    listenAddr?: string;
    requireAuth: boolean;
    allowedInterfaces: string[];
    requestsTotal: number;
    connectTotal: number;
    authDeniedTotal: number;
    cfBlockedTotal: number;
    avBlockedTotal: number;
    errorsTotal: number;
    lastError?: string;
  };
}

export interface TransactionState {
  pending: boolean;
  expiresAt?: string;
  secondsLeft: number;
}

export interface InterfaceStat {
  name: string;
  role: string;
  linkUp: boolean;
  ipv4: string;
  rxBytes: number;
  txBytes: number;
  rxMbps: number;
  txMbps: number;
  latencyMs: number;
}

export interface TelemetryPayload {
  timestamp: string;
  uptimeSec: number;
  driverMode: string;
  interfaces: InterfaceStat[];
  bannedCount: number;
  activeSessionsCount?: number;
  transaction: TransactionState;
  memoryMB: number;
  goroutines: number;
}

export interface BannedIP {
  ip: string;
  reason: string;
  bannedAt: string;
  expiresAt: string;
}

export interface AuditCheck {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'pass';
  passed: boolean;
  titleRu: string;
  titleEn: string;
  detailRu: string;
  detailEn: string;
  fixHintRu: string;
  fixHintEn: string;
}

export interface AuditReport {
  score: number;
  grade: string;
  timestamp: string;
  activeBannedCount: number;
  checks: AuditCheck[];
}

export interface SecurityEvent {
  id: number;
  timestamp: string;
  type: 'appcontrol' | 'antivirus' | 'portal' | 'config' | 'security' | 'backup' | 'network' | 'content_filter' | 'ips' | 'qos' | 'accounting';
  severity: 'info' | 'warn' | 'error' | 'block';
  action: string;
  srcIp?: string;
  dstIp?: string;
  user?: string;
  target?: string;
  message: string;
  details?: Record<string, string>;
}

export interface EventsResponse {
  events: SecurityEvent[];
  total: number;
  counts: Record<string, number>;
}

export interface BackupRestoreResponse {
  status: string;
  config: GatewayConfig;
  transaction: TransactionState;
  restoredCa: boolean;
  backupCreatedAt: string;
  backupHostname: string;
}

export interface QoSWANLimit {
  interface: string;
  uploadMbps: number;
  downloadMbps: number;
}

export interface QoSRule {
  id: string;
  order: number;
  name: string;
  enabled: boolean;
  sourceGroups: string[];
  ipGroups: string[];
  services: string[];
  appIds: string[];
  priority: number;
  guaranteedKbps: number;
  ceilingKbps: number;
  packetMark?: number;
  comment?: string;
}

export interface QoSConfig {
  enabled: boolean;
  uploadMbps: number;
  downloadMbps: number;
  wanLimits: QoSWANLimit[];
  rules: QoSRule[];
}

export interface AccountingConfig {
  enabled: boolean;
  resetDayOfMonth: number;
  pollIntervalSec: number;
  quotaAction: 'throttle' | 'block' | 'log_only' | string;
  quotaThrottleKbps: number;
}

export interface TCClassMeta {
  classId: string;
  ruleId?: string;
  name: string;
  priority: number;
  guaranteedKbps: number;
  ceilingKbps: number;
  markHex?: string;
}

export interface TCInterfacePlan {
  interface: string;
  uploadMbps: number;
  downloadMbps: number;
  classes: TCClassMeta[];
  commands: string[];
}

export interface TCPlan {
  enabled: boolean;
  interfaces: TCInterfacePlan[];
  commands: string[];
  script: string;
}

export interface QoSClassStat {
  interface: string;
  classId: string;
  parent: string;
  rate?: string;
  ceil?: string;
  bytes: number;
  packets: number;
  drops: number;
  overlimits: number;
  backlog: number;
}

export interface QoSStatusResponse {
  enabled: boolean;
  uploadMbps: number;
  downloadMbps: number;
  wanLimits: QoSWANLimit[];
  plan: TCPlan;
  stats: QoSClassStat[];
}

export interface HostUsage {
  ip: string;
  username?: string;
  groups?: string[];
  dailyRx: number;
  dailyTx: number;
  monthlyRx: number;
  monthlyTx: number;
  monthlyTotal: number;
  quotaGb: number;
  percentUsed: number;
  exceeded: boolean;
  action?: string;
  lastSeen?: string;
}

export interface AccountingUsageResponse {
  enabled: boolean;
  resetDayOfMonth: number;
  quotaAction: string;
  quotaThrottleKbps: number;
  currentDay: string;
  lastResetKey: string;
  totalMonthlyBytes: number;
  exceededCount: number;
  hosts: HostUsage[];
  updatedAt: string;
}

export interface SetupStatusResponse {
  setupCompleted: boolean;
  defaultPassword: boolean;
  passwordChanged: boolean;
  totpEnabled: boolean;
  hostname: string;
  adminPort: number;
  portalPort: number;
  wanInterfaces: InterfaceConfig[];
  lanInterfaces: InterfaceConfig[];
  interfaces: InterfaceConfig[];
  audit: AuditReport;
  transaction: TransactionState;
}

export interface SetupCompleteRequest {
  config?: GatewayConfig;
  hostname?: string;
  currentPassword?: string;
  newPassword?: string;
  adminPort?: number;
  portalPort?: number;
  interfaces?: InterfaceConfig[];
  multiWan?: MultiWANConfig;
  dhcp?: DHCPConfig;
  dns?: DNSConfig;
  firewallPreset?: 'safe_default' | 'keep';
  captivePortal?: CaptivePortalConfig;
  ips?: IPSConfig;
  appControl?: AppControlConfig;
  smartRouting?: SmartRoutingConfig;
}

export interface SetupCompleteResponse {
  status: string;
  setupCompleted: boolean;
  config: GatewayConfig;
  transaction: TransactionState;
  audit: AuditReport;
}

export interface SetupSkipResponse {
  status: string;
  setupCompleted: boolean;
  defaultPassword: boolean;
  warning?: string;
}
