import React, { useEffect, useMemo, useState } from 'react';
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  Lock,
  KeyRound,
  Network,
  Server,
  Flame,
  Layers,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Wand2,
  RotateCcw,
  Check,
  X,
  AlertTriangle,
} from 'lucide-react';
import { api } from '../api';
import { t } from '../i18n';
import {
  AuditReport,
  DHCPConfig,
  DNSConfig,
  FirewallRule,
  GatewayConfig,
  InterfaceConfig,
  Lang,
  MultiWANConfig,
  SetupCompleteRequest,
  SetupStatusResponse,
  TransactionState,
} from '../types';

interface Props {
  lang: Lang;
  config: GatewayConfig;
  defaultPassword: boolean;
  totpEnabled: boolean;
  tx: TransactionState;
  onClose: () => void;
  onApplied: (nextCfg: GatewayConfig, nextTx: TransactionState, nextAudit: AuditReport) => void;
  onConfirmed: () => Promise<void>;
  onRolledBack: () => Promise<void>;
  onAuthStateChanged: () => Promise<void>;
}

const FORBIDDEN_PORTS = [4080, 4081, 8006, 8080, 10000];

function isValidIPv4(ip: string): boolean {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
}

function isValidIPv4CIDR(cidr: string): boolean {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return false;
  if (!isValidIPv4(parts[0])) return false;
  if (!/^\d{1,2}$/.test(parts[1])) return false;
  const prefix = Number(parts[1]);
  return prefix >= 8 && prefix <= 30;
}

function ipv4ToUint(ip: string): number {
  const parts = ip.trim().split('.').map(Number);
  return ((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + (parts[3] >>> 0);
}

function extractIPFromCIDR(cidr: string): string {
  return cidr.trim().split('/')[0] || '192.168.100.1';
}

function derivePoolFromCIDR(cidr: string): { gw: string; start: string; end: string } | null {
  if (!isValidIPv4CIDR(cidr)) return null;
  const ip = extractIPFromCIDR(cidr);
  const octets = ip.split('.');
  const prefix3 = `${octets[0]}.${octets[1]}.${octets[2]}`;
  return {
    gw: ip,
    start: `${prefix3}.100`,
    end: `${prefix3}.220`,
  };
}

function validateZeroFingerprintPort(port: number, otherPort: number, lang: Lang): string {
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    return lang === 'ru' ? 'Порт должен быть в диапазоне 1024–65535.' : 'Port must be between 1024 and 65535.';
  }
  if (String(port).includes('443')) {
    return lang === 'ru'
      ? `Порт ${port} запрещён политикой Zero-Fingerprint (содержит цифры 443).`
      : `Port ${port} is forbidden by Zero-Fingerprint policy (contains '443').`;
  }
  if (FORBIDDEN_PORTS.includes(port)) {
    return lang === 'ru'
      ? `Порт ${port} запрещён (совпадает с известным портом Kerio/управления).`
      : `Port ${port} is forbidden (matches well-known Kerio/management port).`;
  }
  if (port === otherPort) {
    return lang === 'ru'
      ? 'Порт админки не должен совпадать с портом Captive Portal.'
      : 'Admin port must differ from Captive Portal port.';
  }
  return '';
}

function buildPreviewSafeRules(adminPort: number, portalPort: number): FirewallRule[] {
  return [
    {
      id: 'rule_lan_fw_mgmt',
      name: 'LAN -> Шлюз (Web UI и Captive Portal)',
      enabled: true,
      order: 1,
      source: 'LAN',
      destination: 'FIREWALL',
      service: `tcp:${adminPort}`,
      services: [`tcp:${adminPort}`, `tcp:${portalPort}`],
      action: 'allow',
      nat: 'none',
      natTarget: '',
      log: false,
      comment: 'Доступ к панели администратора и Captive Portal только из LAN',
    },
    {
      id: 'rule_lan_fw_core',
      name: 'LAN -> Шлюз (DNS, DHCP, ICMP)',
      enabled: true,
      order: 2,
      source: 'LAN',
      destination: 'FIREWALL',
      service: 'DNS',
      services: ['DNS', 'udp:67', 'Ping'],
      action: 'allow',
      nat: 'none',
      natTarget: '',
      log: false,
      comment: 'Базовые сетевые сервисы шлюза для локальной сети',
    },
    {
      id: 'rule_fw_default_deny',
      name: 'Запретить прочий доступ к шлюзу',
      enabled: true,
      order: 3,
      source: 'any',
      destination: 'FIREWALL',
      service: 'any',
      action: 'drop',
      nat: 'none',
      natTarget: '',
      log: true,
      comment: 'Строгая изоляция шлюза со стороны WAN',
    },
    {
      id: 'rule_lan_wan_allow',
      name: 'LAN -> WAN (Доступ в интернет)',
      enabled: true,
      order: 4,
      source: 'LAN',
      destination: 'WAN',
      service: 'any',
      action: 'allow',
      nat: 'masquerade',
      natTarget: '',
      log: false,
      comment: 'Выход локальной сети в интернет через NAT Masquerade',
    },
    {
      id: 'rule_wan_lan_deny',
      name: 'WAN -> LAN (Запрет входящих)',
      enabled: true,
      order: 5,
      source: 'WAN',
      destination: 'LAN',
      service: 'any',
      action: 'drop',
      nat: 'none',
      natTarget: '',
      log: true,
      comment: 'Блокировка неинициированного входящего трафика из интернета',
    },
    {
      id: 'rule_default_deny',
      name: 'Запретить весь прочий трафик',
      enabled: true,
      order: 99,
      source: 'any',
      destination: 'any',
      service: 'any',
      action: 'drop',
      nat: 'none',
      natTarget: '',
      log: true,
      comment: 'Implicit Deny',
    },
  ];
}

function passwordStatusBadgeLabel(defaultPassword: boolean, lang: Lang): string {
  if (defaultPassword) {
    return lang === 'ru' ? 'Стартовый пароль' : 'Default Password';
  }
  return lang === 'ru' ? 'Пароль изменён' : 'Custom Password';
}

function passwordSummaryLabel(changePass: boolean, defaultPassword: boolean, lang: Lang): string {
  if (changePass) {
    return lang === 'ru' ? 'Будет обновлён' : 'Will be updated';
  }
  if (defaultPassword) {
    return lang === 'ru' ? 'Оставлен стартовый' : 'Default kept';
  }
  return lang === 'ru' ? 'Уже изменён' : 'Already custom';
}

function auditHintLabel(score: number, lang: Lang): string {
  if (score === 100) {
    return lang === 'ru'
      ? 'Максимальная защита периметра достигнута (Zero-Fingerprint порт, свой пароль, 2FA TOTP и Stealth WAN).'
      : 'Maximum perimeter hardening achieved (Zero-Fingerprint port, custom password, 2FA TOTP, Stealth WAN).';
  }
  return lang === 'ru'
    ? 'Для получения 100 / A+ смените стартовый пароль и включите 2FA TOTP на Шаге 1.'
    : 'To reach 100 / A+, set a custom password and enable 2FA TOTP in Step 1.';
}

function gradeForScore(score: number): string {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 50) return 'C';
  return 'D';
}

export const SetupWizardModal: React.FC<Props> = ({
  lang,
  config,
  defaultPassword,
  totpEnabled,
  tx,
  onClose,
  onApplied,
  onConfirmed,
  onRolledBack,
  onAuthStateChanged,
}) => {
  const [step, setStep] = useState<number>(1);
  const [statusInfo, setStatusInfo] = useState<SetupStatusResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState('');
  const [appliedPending, setAppliedPending] = useState(false);

  // Skip flow state
  const [showSkipWarn, setShowSkipWarn] = useState(false);

  // Step 1: Security & Access
  const [hostname, setHostname] = useState(config.system.hostname || 'gatecontrol-gw');
  const [adminPort, setAdminPort] = useState<number>(config.system.adminPort || 27520);
  const portalPort = config.system.portalPort || 17510;
  const [changePass, setChangePass] = useState<boolean>(defaultPassword);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [ackKeepDefaultPass, setAckKeepDefaultPass] = useState(false);

  // TOTP inside Step 1
  const [totpSetup, setTotpSetup] = useState<{ secret: string; uri: string; qrDataUri?: string } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpMsg, setTotpMsg] = useState('');
  const [localTotpEnabled, setLocalTotpEnabled] = useState(totpEnabled);

  // Step 2: Interfaces (WAN / LAN / Optional WAN2)
  const existingWan1 = config.interfaces.find((i) => i.role === 'wan');
  const existingWans = config.interfaces.filter((i) => i.role === 'wan');
  const existingWan2 = existingWans.length > 1 ? existingWans[1] : undefined;
  const existingLan = config.interfaces.find((i) => i.role === 'lan') || config.interfaces[1];

  const [wan1Name, setWan1Name] = useState(existingWan1?.name || 'eth0');
  const [wan1Mode, setWan1Mode] = useState<'dhcp' | 'static'>(
    existingWan1?.mode === 'static' ? 'static' : 'dhcp'
  );
  const [wan1Address, setWan1Address] = useState(existingWan1?.address || '203.0.113.10/24');
  const [wan1Gateway, setWan1Gateway] = useState(existingWan1?.gateway || '203.0.113.1');

  const [lanName, setLanName] = useState(existingLan?.name || 'eth1');
  const [lanAddress, setLanAddress] = useState(existingLan?.address || '192.168.100.1/24');

  const [enableWan2, setEnableWan2] = useState<boolean>(Boolean(existingWan2?.enabled && config.multiWan?.enabled));
  const [wan2Name, setWan2Name] = useState(existingWan2?.name || 'eth2');
  const [wan2Mode, setWan2Mode] = useState<'dhcp' | 'static'>(
    existingWan2?.mode === 'static' ? 'static' : 'dhcp'
  );
  const [wan2Address, setWan2Address] = useState(existingWan2?.address || '198.51.100.10/24');
  const [wan2Gateway, setWan2Gateway] = useState(existingWan2?.gateway || '198.51.100.1');
  const [multiWanMode, setMultiWanMode] = useState<'failover' | 'load_balance'>(
    config.multiWan?.mode === 'load_balance' ? 'load_balance' : 'failover'
  );
  const [probeTargets, setProbeTargets] = useState(
    (config.multiWan?.probeTargets || ['1.1.1.1', '77.88.8.8']).join(', ')
  );

  // Step 3: DHCP & DNS (dnsmasq)
  const firstPool = config.dhcp?.pools?.[0];
  const initialDerived = derivePoolFromCIDR(existingLan?.address || '192.168.100.1/24');
  const [dhcpEnabled, setDhcpEnabled] = useState<boolean>(config.dhcp?.enabled ?? true);
  const [dhcpStart, setDhcpStart] = useState(firstPool?.rangeStart || initialDerived?.start || '192.168.100.100');
  const [dhcpEnd, setDhcpEnd] = useState(firstPool?.rangeEnd || initialDerived?.end || '192.168.100.220');
  const [dhcpLease, setDhcpLease] = useState(firstPool?.leaseTime || '24h');
  const [dhcpDns, setDhcpDns] = useState(
    (firstPool?.dnsServers || [initialDerived?.gw || '192.168.100.1']).join(', ')
  );

  const [dnsEnabled, setDnsEnabled] = useState<boolean>(config.dns?.enabled ?? true);
  const [dnsUpstreams, setDnsUpstreams] = useState(
    (config.dns?.upstreamServers || ['1.1.1.1', '77.88.8.8']).join(', ')
  );
  const [localDomain, setLocalDomain] = useState(config.dns?.localDomain || 'office.local');
  const [blockAdsMalware, setBlockAdsMalware] = useState<boolean>(config.dns?.blockAdsMalware ?? true);

  // Step 4: Firewall & Perimeter
  const [firewallPreset, setFirewallPreset] = useState<'safe_default' | 'keep'>('safe_default');

  // Step 5: Optional Modules
  const [enablePortal, setEnablePortal] = useState<boolean>(config.captivePortal?.enabled ?? false);
  const [portalBrand, setPortalBrand] = useState(
    config.captivePortal?.brandTitle || 'GateControl Corporate Access'
  );
  const [enableIps, setEnableIps] = useState<boolean>(config.ips?.enabled ?? false);
  const [ipsMode, setIpsMode] = useState<'log_only' | 'drop'>(
    config.ips?.mode === 'log_only' ? 'log_only' : 'drop'
  );
  const [enableAppControl, setEnableAppControl] = useState<boolean>(
    Boolean(config.appControl?.blockTorrents || config.appControl?.blockRemoteDesktop)
  );
  const [blockTorrents, setBlockTorrents] = useState<boolean>(config.appControl?.blockTorrents ?? true);
  const [blockRemoteDesktop, setBlockRemoteDesktop] = useState<boolean>(
    config.appControl?.blockRemoteDesktop ?? true
  );
  const [enableSmartRouting, setEnableSmartRouting] = useState<boolean>(
    config.vpn?.smartRouting?.enabled ?? false
  );

  useEffect(() => {
    setLocalTotpEnabled(totpEnabled);
  }, [totpEnabled]);

  useEffect(() => {
    api
      .getSetupStatus()
      .then((res) => setStatusInfo(res))
      .catch(() => {});
  }, []);

  const handleLanCidrChange = (nextCidr: string) => {
    setLanAddress(nextCidr);
    const derived = derivePoolFromCIDR(nextCidr);
    if (derived) {
      setDhcpStart(derived.start);
      setDhcpEnd(derived.end);
      setDhcpDns(derived.gw);
    }
  };

  const handleSuggestPort = async () => {
    try {
      const res = await api.suggestPort();
      setAdminPort(res.port);
    } catch {
      // ignore
    }
  };

  const handleStartTotp = async () => {
    setTotpMsg('');
    try {
      const res = await api.totpSetup();
      setTotpSetup(res);
    } catch (err) {
      setTotpMsg(err instanceof Error ? err.message : 'TOTP setup failed');
    }
  };

  const handleEnableTotp = async () => {
    setTotpMsg('');
    try {
      await api.totpEnable(totpCode.trim());
      setLocalTotpEnabled(true);
      setTotpSetup(null);
      setTotpCode('');
      setTotpMsg(lang === 'ru' ? '2FA TOTP успешно активирован.' : '2FA TOTP enabled.');
      await onAuthStateChanged();
    } catch (err) {
      setTotpMsg(err instanceof Error ? err.message : 'Invalid TOTP code');
    }
  };

  const stepValidationError = useMemo((): string => {
    if (step === 1) {
      if (!hostname.trim()) {
        return lang === 'ru' ? 'Укажите имя узла (Hostname).' : 'Hostname cannot be empty.';
      }
      const portErr = validateZeroFingerprintPort(adminPort, portalPort, lang);
      if (portErr) return portErr;

      if (changePass) {
        if (!currentPassword) {
          return lang === 'ru' ? 'Введите текущий пароль администратора.' : 'Enter current administrator password.';
        }
        if (newPassword.length < 8) {
          return lang === 'ru'
            ? 'Новый пароль должен содержать не менее 8 символов.'
            : 'New password must be at least 8 characters.';
        }
        if (newPassword === 'GateControl!2026') {
          return lang === 'ru'
            ? 'Новый пароль должен отличаться от стартового пароля по умолчанию.'
            : 'New password must differ from the default password.';
        }
        if (newPassword !== confirmPassword) {
          return lang === 'ru' ? 'Подтверждение пароля не совпадает.' : 'Password confirmation does not match.';
        }
      } else if (defaultPassword && !ackKeepDefaultPass) {
        return lang === 'ru'
          ? 'Смените стартовый пароль администратора или явно подтвердите риск его сохранения.'
          : 'Change the default password or explicitly acknowledge keeping it.';
      }
      return '';
    }

    if (step === 2) {
      const w1 = wan1Name.trim();
      const ln = lanName.trim();
      const w2 = wan2Name.trim();
      if (!w1 || !ln) {
        return lang === 'ru' ? 'Укажите имена интерфейсов WAN и LAN.' : 'WAN and LAN interface names are required.';
      }
      if (w1 === ln || (enableWan2 && (!w2 || w2 === w1 || w2 === ln))) {
        return lang === 'ru' ? 'Имена сетевых интерфейсов не должны совпадать.' : 'Interface names must be distinct.';
      }
      if (!isValidIPv4CIDR(lanAddress)) {
        return lang === 'ru'
          ? 'Некорректный IPv4/CIDR для LAN (пример: 192.168.100.1/24).'
          : 'Invalid LAN IPv4 CIDR (example: 192.168.100.1/24).';
      }
      if (wan1Mode === 'static') {
        if (!isValidIPv4CIDR(wan1Address)) {
          return lang === 'ru' ? 'Некорректный статический IPv4/CIDR для WAN1.' : 'Invalid WAN1 static IPv4 CIDR.';
        }
        if (!isValidIPv4(wan1Gateway)) {
          return lang === 'ru' ? 'Некорректный IPv4 шлюза для WAN1.' : 'Invalid WAN1 gateway IPv4.';
        }
      }
      if (enableWan2 && wan2Mode === 'static') {
        if (!isValidIPv4CIDR(wan2Address)) {
          return lang === 'ru' ? 'Некорректный статический IPv4/CIDR для WAN2.' : 'Invalid WAN2 static IPv4 CIDR.';
        }
        if (!isValidIPv4(wan2Gateway)) {
          return lang === 'ru' ? 'Некорректный IPv4 шлюза для WAN2.' : 'Invalid WAN2 gateway IPv4.';
        }
      }
      return '';
    }

    if (step === 3) {
      if (dhcpEnabled) {
        if (!isValidIPv4(dhcpStart) || !isValidIPv4(dhcpEnd)) {
          return lang === 'ru' ? 'Укажите корректные IPv4-адреса пула DHCP.' : 'Enter valid DHCP range IPv4 addresses.';
        }
        if (ipv4ToUint(dhcpStart) > ipv4ToUint(dhcpEnd)) {
          return lang === 'ru'
            ? 'Начальный IP пула DHCP не может быть больше конечного.'
            : 'DHCP range start must be <= range end.';
        }
        if (!/^(infinite|\d+[smhd])$/i.test(dhcpLease.trim())) {
          return lang === 'ru'
            ? 'Некорректное время аренды DHCP (пример: 24h, 12h, 7d).'
            : 'Invalid DHCP lease time (example: 24h, 12h, 7d).';
        }
        const dnsList = dhcpDns.split(',').map((s) => s.trim()).filter(Boolean);
        if (dnsList.length === 0 || !dnsList.every(isValidIPv4)) {
          return lang === 'ru'
            ? 'Укажите корректные IPv4 DNS-серверы для DHCP.'
            : 'Enter valid IPv4 DNS servers for DHCP.';
        }
      }
      if (dnsEnabled) {
        const upstreams = dnsUpstreams.split(',').map((s) => s.trim()).filter(Boolean);
        if (upstreams.length === 0 || !upstreams.every(isValidIPv4)) {
          return lang === 'ru'
            ? 'Укажите хотя бы один корректный IPv4 upstream DNS-сервер.'
            : 'Specify at least one valid IPv4 upstream DNS server.';
        }
        if (!localDomain.trim() || /\s/.test(localDomain.trim())) {
          return lang === 'ru' ? 'Укажите корректный локальный домен.' : 'Enter a valid local domain.';
        }
      }
      return '';
    }

    return '';
  }, [
    step,
    lang,
    hostname,
    adminPort,
    portalPort,
    changePass,
    currentPassword,
    newPassword,
    confirmPassword,
    defaultPassword,
    ackKeepDefaultPass,
    wan1Name,
    lanName,
    wan2Name,
    enableWan2,
    lanAddress,
    wan1Mode,
    wan1Address,
    wan1Gateway,
    wan2Mode,
    wan2Address,
    wan2Gateway,
    dhcpEnabled,
    dhcpStart,
    dhcpEnd,
    dhcpLease,
    dhcpDns,
    dnsEnabled,
    dnsUpstreams,
    localDomain,
  ]);

  const predictedAudit = useMemo(() => {
    let score = 100;
    const portErr = validateZeroFingerprintPort(adminPort, portalPort, lang);
    if (portErr) score -= 15;
    const willHaveCustomPass = !defaultPassword || (changePass && newPassword.length >= 8);
    if (!willHaveCustomPass) score -= 25;
    if (!localTotpEnabled) score -= 10;
    if (firewallPreset !== 'safe_default') {
      if (config.system.allowAdminOnWan && config.system.adminWanWhitelist.length === 0) score -= 25;
      if (!config.security.stealthWan || !config.security.portScanTrap) score -= 15;
      if (!config.security.bogonFilter || !config.security.threatFeedsEnabled) score -= 10;
    }
    const clamped = Math.max(0, score);
    return { score: clamped, grade: gradeForScore(clamped) };
  }, [adminPort, portalPort, lang, defaultPassword, changePass, newPassword, localTotpEnabled, firewallPreset, config]);

  const lanIP = extractIPFromCIDR(lanAddress);

  const buildCompletePayload = (): SetupCompleteRequest => {
    const builtInterfaces: InterfaceConfig[] = [
      {
        id: existingWan1?.id || 'if_wan1',
        name: wan1Name.trim(),
        role: 'wan',
        mode: wan1Mode,
        address: wan1Mode === 'static' ? wan1Address.trim() : '',
        gateway: wan1Mode === 'static' ? wan1Gateway.trim() : '',
        mtu: existingWan1?.mtu || 1500,
        vlanId: existingWan1?.vlanId || 0,
        weight: 100,
        enabled: true,
        comment: 'Primary WAN (ISP-1)',
      },
      {
        id: existingLan?.id || 'if_lan',
        name: lanName.trim(),
        role: 'lan',
        mode: 'static',
        address: lanAddress.trim(),
        gateway: '',
        mtu: existingLan?.mtu || 1500,
        vlanId: existingLan?.vlanId || 0,
        weight: 0,
        enabled: true,
        comment: 'Corporate LAN',
      },
    ];

    if (enableWan2) {
      builtInterfaces.push({
        id: existingWan2?.id || 'if_wan2',
        name: wan2Name.trim(),
        role: 'wan',
        mode: wan2Mode,
        address: wan2Mode === 'static' ? wan2Address.trim() : '',
        gateway: wan2Mode === 'static' ? wan2Gateway.trim() : '',
        mtu: existingWan2?.mtu || 1500,
        vlanId: existingWan2?.vlanId || 0,
        weight: 50,
        enabled: true,
        comment: 'Secondary WAN (ISP-2)',
      });
    }

    const targets = probeTargets
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const builtMultiWan: MultiWANConfig = {
      enabled: enableWan2,
      mode: multiWanMode,
      channels: [
        {
          id: 'wan1',
          interface: wan1Name.trim(),
          name: 'ISP-1 (Primary)',
          gateway: wan1Mode === 'static' ? wan1Gateway.trim() : '',
          priority: 1,
          weight: 100,
          enabled: true,
        },
        ...(enableWan2
          ? [
              {
                id: 'wan2',
                interface: wan2Name.trim(),
                name: 'ISP-2 (Backup)',
                gateway: wan2Mode === 'static' ? wan2Gateway.trim() : '',
                priority: 2,
                weight: 50,
                enabled: true,
              },
            ]
          : []),
      ],
      probeTargets: targets.length > 0 ? targets : ['1.1.1.1', '77.88.8.8'],
      probeIntervalSec: config.multiWan?.probeIntervalSec || 10,
      failThreshold: config.multiWan?.failThreshold || 3,
      recoverThreshold: config.multiWan?.recoverThreshold || 2,
    };

    const builtDhcp: DHCPConfig = {
      enabled: dhcpEnabled,
      pools: dhcpEnabled
        ? [
            {
              interface: lanName.trim(),
              rangeStart: dhcpStart.trim(),
              rangeEnd: dhcpEnd.trim(),
              leaseTime: dhcpLease.trim(),
              gateway: lanIP,
              dnsServers: dhcpDns
                .split(',')
                .map((s) => s.trim())
                .filter(Boolean),
            },
          ]
        : config.dhcp?.pools || [],
      reservations: config.dhcp?.reservations || [],
    };

    const dom = localDomain.trim() || 'office.local';
    const builtDns: DNSConfig = {
      enabled: dnsEnabled,
      upstreamServers: dnsUpstreams
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      cacheSize: config.dns?.cacheSize || 2048,
      localDomain: dom,
      blockAdsMalware,
      hosts: [{ hostname: `gw.${dom}`, ip: lanIP, comment: 'GateControl Gateway' }],
      conditionalForwarders: config.dns?.conditionalForwarders || [],
      nftsetMappings: config.dns?.nftsetMappings || [],
    };

    const blockedApps: string[] = [];
    if (enableAppControl) {
      if (blockTorrents) blockedApps.push('BitTorrent');
      if (blockRemoteDesktop) {
        blockedApps.push('AnyDesk', 'TeamViewer', 'RustDesk', 'RuDesktop', 'Ammyy', 'Radmin');
      }
    }

    const baseSmartRouting = config.vpn?.smartRouting || {
      enabled: false,
      mode: 'tproxy' as const,
      tproxyPort: 17893,
      mixedPort: 17890,
      routingMark: 666,
      defaultOutbound: 'DIRECT',
      dnsMode: 'fake-ip' as const,
      fakeIpRange: '198.18.0.1/16',
      dnsListenPort: 1053,
      dnsUpstreams: ['1.1.1.1', '8.8.8.8'],
      snifferEnabled: true,
      controllerAddr: '127.0.0.1:19090',
      rules: [],
    };

    const nextBase: GatewayConfig = {
      ...config,
      explicitProxy: config.explicitProxy
        ? {
            ...config.explicitProxy,
            allowedInterfaces: [lanName.trim()],
          }
        : undefined,
    };

    return {
      config: nextBase,
      hostname: hostname.trim(),
      currentPassword: changePass ? currentPassword : '',
      newPassword: changePass ? newPassword : '',
      adminPort,
      portalPort,
      interfaces: builtInterfaces,
      multiWan: builtMultiWan,
      dhcp: builtDhcp,
      dns: builtDns,
      firewallPreset,
      captivePortal: {
        ...config.captivePortal,
        enabled: enablePortal,
        brandTitle: portalBrand.trim() || 'GateControl Corporate Access',
      },
      ips: {
        enabled: enableIps,
        mode: ipsMode,
        updateIntervalHours: config.ips?.updateIntervalHours || 6,
        feeds: config.ips?.feeds || [],
        whitelistCidrs: config.ips?.whitelistCidrs || [],
        anomalyProfile: config.ips?.anomalyProfile || 'medium',
      },
      appControl: {
        ...config.appControl,
        blockTorrents: enableAppControl && blockTorrents,
        blockRemoteDesktop: enableAppControl && blockRemoteDesktop,
        blockedApps,
      },
      smartRouting: {
        ...baseSmartRouting,
        enabled: enableSmartRouting,
      },
    };
  };

  const handleApplyWizard = async () => {
    setBusy(true);
    setErrMsg('');
    try {
      const res = await api.completeSetup(buildCompletePayload());
      setAppliedPending(true);
      onApplied(res.config, res.transaction, res.audit);
      await onAuthStateChanged();
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Setup apply error');
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmNetwork = async () => {
    setBusy(true);
    setErrMsg('');
    try {
      await onConfirmed();
      onClose();
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Confirm failed');
    } finally {
      setBusy(false);
    }
  };

  const handleRollbackNetwork = async () => {
    setBusy(true);
    setErrMsg('');
    try {
      await onRolledBack();
      setAppliedPending(false);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Rollback failed');
    } finally {
      setBusy(false);
    }
  };

  const handleSkip = async (acknowledge = false) => {
    if (defaultPassword && !acknowledge) {
      setShowSkipWarn(true);
      return;
    }
    setBusy(true);
    setErrMsg('');
    try {
      await api.skipSetup(acknowledge);
      await onAuthStateChanged();
      onClose();
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Skip failed');
    } finally {
      setBusy(false);
    }
  };

  const stepsMeta = [
    { num: 1, titleRu: 'Безопасность', titleEn: 'Security', Icon: Lock },
    { num: 2, titleRu: 'WAN / LAN', titleEn: 'WAN / LAN', Icon: Network },
    { num: 3, titleRu: 'DHCP и DNS', titleEn: 'DHCP & DNS', Icon: Server },
    { num: 4, titleRu: 'Фаервол', titleEn: 'Firewall', Icon: Flame },
    { num: 5, titleRu: 'Модули', titleEn: 'Modules', Icon: Layers },
    { num: 6, titleRu: 'Применение', titleEn: 'Review & Apply', Icon: CheckCircle2 },
  ];

  const previewRules = useMemo(
    () =>
      firewallPreset === 'safe_default'
        ? buildPreviewSafeRules(adminPort, portalPort)
        : config.firewall.rules,
    [firewallPreset, adminPort, portalPort, config.firewall.rules]
  );

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/85 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-slate-900 border border-slate-800 rounded-xl shadow-2xl w-full max-w-4xl max-h-[92vh] flex flex-col overflow-hidden text-xs">
        {/* Header */}
        <div className="px-5 py-3.5 bg-slate-950 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
              <Shield className="w-4 h-4 text-emerald-400" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-white">{t(lang, 'setupWizardTitle')}</h2>
              <p className="text-[11px] text-slate-400">{t(lang, 'setupWizardSubtitle')}</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {statusInfo && (
              <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[11px]">
                {lang === 'ru' ? 'Текущий аудит:' : 'Current audit:'} {statusInfo.audit.score}/100 ({statusInfo.audit.grade})
              </span>
            )}
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 rounded hover:bg-slate-800 text-slate-400 hover:text-white"
              title={lang === 'ru' ? 'Закрыть окно' : 'Close'}
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Stepper */}
        <div className="px-5 py-2.5 bg-slate-900/80 border-b border-slate-800 grid grid-cols-6 gap-1.5">
          {stepsMeta.map(({ num, titleRu, titleEn, Icon }) => {
            const active = step === num;
            const done = step > num;
            let cls = 'bg-slate-950/60 border-slate-800 text-slate-500';
            if (active) cls = 'bg-emerald-500/15 border-emerald-500/50 text-emerald-300';
            else if (done) cls = 'bg-slate-800/80 border-emerald-700/40 text-slate-200';
            return (
              <button
                key={num}
                type="button"
                onClick={() => {
                  if (num < step || !stepValidationError) setStep(num);
                }}
                className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded border text-left transition ${cls}`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span className="truncate font-medium">
                  {num}. {lang === 'ru' ? titleRu : titleEn}
                </span>
              </button>
            );
          })}
        </div>

        {/* Explicit Skip Default Password Warning Banner */}
        {showSkipWarn && (
          <div className="mx-5 mt-3 p-3 rounded-lg bg-amber-950/80 border border-amber-600/60 text-amber-100 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              <span>
                {lang === 'ru'
                  ? 'Стартовый пароль администратора не изменён! Пропуск мастера с паролем по умолчанию снижает защиту периметра (-25 баллов аудита).'
                  : 'Default admin password is still active! Skipping setup keeps a critical security risk (-25 audit score).'}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleSkip(true)}
                disabled={busy}
                className="bg-amber-600 hover:bg-amber-500 text-white px-2.5 py-1 rounded font-medium"
              >
                {lang === 'ru' ? 'Понимаю риск, пропустить' : 'Acknowledge & Skip'}
              </button>
              <button
                type="button"
                onClick={() => setShowSkipWarn(false)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1 rounded"
              >
                {t(lang, 'cancel')}
              </button>
            </div>
          </div>
        )}

        {errMsg && (
          <div className="mx-5 mt-3 p-2.5 rounded bg-rose-950/80 border border-rose-700 text-rose-200">
            {errMsg}
          </div>
        )}

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {/* STEP 1: SECURITY & ACCESS */}
          {step === 1 && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div className="lg:col-span-2 space-y-3">
                <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3.5 space-y-3">
                  <h3 className="font-semibold text-slate-200 uppercase tracking-wider">
                    {lang === 'ru' ? '1. Имя шлюза и порт управления (Zero-Fingerprint)' : '1. Hostname & Zero-Fingerprint Admin Port'}
                  </h3>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-slate-400 mb-1">Hostname</label>
                      <input
                        value={hostname}
                        onChange={(e) => setHostname(e.target.value)}
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-slate-400 mb-1">
                        {lang === 'ru' ? 'Порт веб-админки (без 443 / 4081)' : 'Admin HTTPS Port (no 443 / 4081)'}
                      </label>
                      <div className="flex gap-1.5">
                        <input
                          type="number"
                          value={adminPort}
                          onChange={(e) => setAdminPort(Number(e.target.value))}
                          className="w-28 bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                        />
                        <button
                          type="button"
                          onClick={handleSuggestPort}
                          className="inline-flex items-center gap-1 bg-slate-800 hover:bg-slate-700 text-slate-200 px-2.5 py-1.5 rounded"
                        >
                          <Wand2 className="w-3.5 h-3.5 text-emerald-400" /> {t(lang, 'suggestPort')}
                        </button>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Password Change */}
                <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3.5 space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="font-semibold text-slate-200 uppercase tracking-wider">
                      {lang === 'ru' ? 'Смена пароля администратора (admin)' : 'Administrator Password (admin)'}
                    </h3>
                    <span
                      className={`px-2 py-0.5 rounded text-[11px] font-semibold ${
                        defaultPassword ? 'bg-rose-500/20 text-rose-300' : 'bg-emerald-500/20 text-emerald-300'
                      }`}
                    >
                      {passwordStatusBadgeLabel(defaultPassword, lang)}
                    </span>
                  </div>

                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={changePass}
                      onChange={(e) => setChangePass(e.target.checked)}
                      className="accent-emerald-500"
                    />
                    <span>
                      {lang === 'ru' ? 'Установить новый пароль администратора' : 'Set a new administrator password'}
                    </span>
                  </label>

                  {changePass ? (
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                      <div>
                        <label className="block text-slate-400 mb-1">
                          {lang === 'ru' ? 'Текущий пароль' : 'Current Password'}
                        </label>
                        <input
                          type="password"
                          value={currentPassword}
                          onChange={(e) => setCurrentPassword(e.target.value)}
                          placeholder="••••••••"
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                        />
                      </div>
                      <div>
                        <label className="block text-slate-400 mb-1">
                          {lang === 'ru' ? 'Новый пароль (≥ 8 симв.)' : 'New Password (≥ 8 chars)'}
                        </label>
                        <input
                          type="password"
                          value={newPassword}
                          onChange={(e) => setNewPassword(e.target.value)}
                          placeholder="••••••••"
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                        />
                      </div>
                      <div>
                        <label className="block text-slate-400 mb-1">
                          {lang === 'ru' ? 'Повтор нового пароля' : 'Confirm Password'}
                        </label>
                        <input
                          type="password"
                          value={confirmPassword}
                          onChange={(e) => setConfirmPassword(e.target.value)}
                          placeholder="••••••••"
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                        />
                      </div>
                    </div>
                  ) : (
                    defaultPassword && (
                      <label className="flex items-center gap-2 p-2 rounded bg-amber-950/50 border border-amber-700/50 text-amber-200">
                        <input
                          type="checkbox"
                          checked={ackKeepDefaultPass}
                          onChange={(e) => setAckKeepDefaultPass(e.target.checked)}
                          className="accent-amber-500"
                        />
                        <span>
                          {lang === 'ru'
                            ? 'Я понимаю риск сохранения стартового пароля и сменю его позже'
                            : 'I acknowledge the risk of keeping the default password temporarily'}
                        </span>
                      </label>
                    )
                  )}
                </div>

                {/* Optional TOTP 2FA */}
                <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-200 uppercase tracking-wider flex items-center gap-1.5">
                      <KeyRound className="w-3.5 h-3.5 text-emerald-400" />
                      {lang === 'ru' ? 'Двухфакторная аутентификация (TOTP 2FA — опционально)' : 'TOTP 2FA (Optional)'}
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded text-[11px] font-semibold ${
                        localTotpEnabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {localTotpEnabled && (lang === 'ru' ? 'ВКЛЮЧЕНО' : 'ENABLED')}
                      {!localTotpEnabled && (lang === 'ru' ? 'ОТКЛЮЧЕНО' : 'DISABLED')}
                    </span>
                  </div>
                  {totpMsg && (
                    <div className="p-2 rounded bg-slate-900 border border-slate-700 text-emerald-300">{totpMsg}</div>
                  )}
                  {!localTotpEnabled && !totpSetup && (
                    <button
                      type="button"
                      onClick={handleStartTotp}
                      className="bg-slate-800 hover:bg-slate-700 text-slate-100 px-3 py-1.5 rounded font-medium"
                    >
                      {lang === 'ru' ? 'Сгенерировать QR-код 2FA' : 'Generate 2FA QR Code'}
                    </button>
                  )}
                  {totpSetup && (
                    <div className="flex flex-col sm:flex-row items-start gap-3 bg-slate-900 border border-slate-800 rounded p-3">
                      {totpSetup.qrDataUri && (
                        <img
                          src={totpSetup.qrDataUri}
                          alt="TOTP 2FA QR Code"
                          className="w-28 h-28 rounded bg-white p-1 shrink-0"
                        />
                      )}
                      <div className="space-y-2 flex-1">
                        <div className="text-slate-400">
                          {lang === 'ru'
                            ? 'Отсканируйте QR-код в Google Authenticator / Яндекс Ключ / 2FAS и введите 6-значный код:'
                            : 'Scan QR in your authenticator app and enter the 6-digit code:'}
                        </div>
                        <div className="font-mono text-emerald-300 select-all break-all">Secret: {totpSetup.secret}</div>
                        <div className="flex gap-2">
                          <input
                            value={totpCode}
                            onChange={(e) => setTotpCode(e.target.value)}
                            maxLength={6}
                            placeholder="123456"
                            className="w-28 bg-slate-950 border border-slate-700 rounded px-2.5 py-1 text-white font-mono"
                          />
                          <button
                            type="button"
                            onClick={handleEnableTotp}
                            disabled={totpCode.trim().length !== 6}
                            className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white px-3 py-1 rounded font-medium"
                          >
                            {lang === 'ru' ? 'Проверить и включить' : 'Verify & Enable'}
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* Step 1 Preview */}
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <div className="font-semibold uppercase tracking-wider text-emerald-400">
                  {lang === 'ru' ? 'Предпросмотр доступа' : 'Access Preview'}
                </div>
                <div className="space-y-1.5 text-slate-300">
                  <div>
                    <span className="text-slate-500">URL:</span>{' '}
                    <span className="font-mono text-emerald-300">
                      https://{lanIP}:{adminPort}/admin
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">Zero-Fingerprint:</span>{' '}
                    {validateZeroFingerprintPort(adminPort, portalPort, lang) === '' ? (
                      <span className="text-emerald-400 font-medium">OK (:{adminPort})</span>
                    ) : (
                      <span className="text-rose-400 font-medium">ERR</span>
                    )}
                  </div>
                  <div>
                    <span className="text-slate-500">{lang === 'ru' ? 'Пароль:' : 'Password:'}</span>{' '}
                    {!defaultPassword || (changePass && newPassword.length >= 8) ? (
                      <span className="text-emerald-400">{lang === 'ru' ? 'Защищён' : 'Custom'}</span>
                    ) : (
                      <span className="text-amber-400">{lang === 'ru' ? 'По умолчанию' : 'Default'}</span>
                    )}
                  </div>
                  <div>
                    <span className="text-slate-500">2FA TOTP:</span>{' '}
                    <span className={localTotpEnabled ? 'text-emerald-400' : 'text-slate-400'}>
                      {localTotpEnabled ? '+10 pts (ON)' : 'OFF'}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* STEP 2: NETWORK INTERFACES (WAN / LAN / MULTI-WAN) */}
          {step === 2 && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div className="lg:col-span-2 space-y-3">
                {/* WAN 1 */}
                <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3.5 space-y-3">
                  <h3 className="font-semibold text-slate-200 uppercase tracking-wider">
                    {lang === 'ru' ? 'Основной внешний канал (WAN1 — ISP-1)' : 'Primary WAN Interface (ISP-1)'}
                  </h3>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-slate-400 mb-1">
                        {lang === 'ru' ? 'Системный интерфейс' : 'Interface Name'}
                      </label>
                      <input
                        value={wan1Name}
                        onChange={(e) => setWan1Name(e.target.value)}
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Режим' : 'Mode'}</label>
                      <select
                        value={wan1Mode}
                        onChange={(e) => setWan1Mode(e.target.value as 'dhcp' | 'static')}
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                      >
                        <option value="dhcp">DHCP (Автоматически от провайдера)</option>
                        <option value="static">Static IPv4 (Статический IP и шлюз)</option>
                      </select>
                    </div>
                  </div>
                  {wan1Mode === 'static' && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-slate-400 mb-1">IPv4 / CIDR</label>
                        <input
                          value={wan1Address}
                          onChange={(e) => setWan1Address(e.target.value)}
                          placeholder="203.0.113.10/24"
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-slate-400 mb-1">Gateway IPv4</label>
                        <input
                          value={wan1Gateway}
                          onChange={(e) => setWan1Gateway(e.target.value)}
                          placeholder="203.0.113.1"
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                        />
                      </div>
                    </div>
                  )}
                </div>

                {/* LAN */}
                <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3.5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="font-semibold text-slate-200 uppercase tracking-wider">
                      {lang === 'ru' ? 'Локальная сеть (LAN)' : 'Local Area Network (LAN)'}
                    </h3>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleLanCidrChange('192.168.100.1/24')}
                        className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-[11px]"
                      >
                        192.168.100.1/24
                      </button>
                      <button
                        type="button"
                        onClick={() => handleLanCidrChange('192.168.10.1/24')}
                        className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-[11px]"
                      >
                        192.168.10.1/24
                      </button>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-slate-400 mb-1">
                        {lang === 'ru' ? 'Интерфейс LAN' : 'LAN Interface'}
                      </label>
                      <input
                        value={lanName}
                        onChange={(e) => setLanName(e.target.value)}
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-slate-400 mb-1">
                        {lang === 'ru' ? 'IP-адрес шлюза / маска (CIDR)' : 'Gateway IP / CIDR'}
                      </label>
                      <input
                        value={lanAddress}
                        onChange={(e) => handleLanCidrChange(e.target.value)}
                        placeholder="192.168.100.1/24"
                        className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                      />
                    </div>
                  </div>
                </div>

                {/* Optional WAN2 Multi-WAN */}
                <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3.5 space-y-3">
                  <label className="flex items-center justify-between">
                    <span className="font-semibold text-slate-200 uppercase tracking-wider">
                      {lang === 'ru' ? 'Резервный канал WAN2 (Active Multi-WAN)' : 'Secondary WAN2 (Active Multi-WAN)'}
                    </span>
                    <input
                      type="checkbox"
                      checked={enableWan2}
                      onChange={(e) => setEnableWan2(e.target.checked)}
                      className="accent-emerald-500"
                    />
                  </label>
                  {enableWan2 && (
                    <div className="space-y-3 pt-1">
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                        <div>
                          <label className="block text-slate-400 mb-1">WAN2 Interface</label>
                          <input
                            value={wan2Name}
                            onChange={(e) => setWan2Name(e.target.value)}
                            className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                          />
                        </div>
                        <div>
                          <label className="block text-slate-400 mb-1">{lang === 'ru' ? 'Режим' : 'Mode'}</label>
                          <select
                            value={wan2Mode}
                            onChange={(e) => setWan2Mode(e.target.value as 'dhcp' | 'static')}
                            className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                          >
                            <option value="dhcp">DHCP</option>
                            <option value="static">Static</option>
                          </select>
                        </div>
                        <div>
                          <label className="block text-slate-400 mb-1">Multi-WAN Strategy</label>
                          <select
                            value={multiWanMode}
                            onChange={(e) => setMultiWanMode(e.target.value as 'failover' | 'load_balance')}
                            className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                          >
                            <option value="failover">Failover (Резервирование)</option>
                            <option value="load_balance">Load Balance (Балансировка)</option>
                          </select>
                        </div>
                      </div>
                      {wan2Mode === 'static' && (
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                          <input
                            value={wan2Address}
                            onChange={(e) => setWan2Address(e.target.value)}
                            placeholder="198.51.100.10/24"
                            className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                          />
                          <input
                            value={wan2Gateway}
                            onChange={(e) => setWan2Gateway(e.target.value)}
                            placeholder="198.51.100.1"
                            className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                          />
                        </div>
                      )}
                      <div>
                        <label className="block text-slate-400 mb-1">
                          {lang === 'ru' ? 'Цели проверки доступности (Probe Targets)' : 'Probe Targets'}
                        </label>
                        <input
                          value={probeTargets}
                          onChange={(e) => setProbeTargets(e.target.value)}
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                        />
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* Step 2 Preview */}
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <div className="font-semibold uppercase tracking-wider text-emerald-400">
                  {lang === 'ru' ? 'Топология интерфейсов' : 'Interface Topology'}
                </div>
                <div className="space-y-2 font-mono text-[11px]">
                  <div className="p-2 rounded bg-slate-900 border border-slate-800">
                    <div className="text-sky-300 font-semibold">WAN1: {wan1Name}</div>
                    <div className="text-slate-400">
                      {wan1Mode === 'dhcp' ? 'DHCP Client' : `${wan1Address} (gw ${wan1Gateway})`}
                    </div>
                  </div>
                  {enableWan2 && (
                    <div className="p-2 rounded bg-slate-900 border border-slate-800">
                      <div className="text-amber-300 font-semibold">
                        WAN2: {wan2Name} ({multiWanMode})
                      </div>
                      <div className="text-slate-400">
                        {wan2Mode === 'dhcp' ? 'DHCP Client' : `${wan2Address} (gw ${wan2Gateway})`}
                      </div>
                    </div>
                  )}
                  <div className="p-2 rounded bg-slate-900 border border-emerald-800/50">
                    <div className="text-emerald-300 font-semibold">LAN: {lanName}</div>
                    <div className="text-slate-300">{lanAddress}</div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* STEP 3: DHCP & DNS */}
          {step === 3 && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div className="lg:col-span-2 space-y-3">
                <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3.5 space-y-3">
                  <label className="flex items-center justify-between">
                    <span className="font-semibold text-slate-200 uppercase tracking-wider">
                      {lang === 'ru' ? `DHCPv4-сервер на ${lanName} (dnsmasq)` : `DHCPv4 Server on ${lanName}`}
                    </span>
                    <input
                      type="checkbox"
                      checked={dhcpEnabled}
                      onChange={(e) => setDhcpEnabled(e.target.checked)}
                      className="accent-emerald-500"
                    />
                  </label>
                  {dhcpEnabled && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-slate-400 mb-1">Range Start</label>
                        <input
                          value={dhcpStart}
                          onChange={(e) => setDhcpStart(e.target.value)}
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-slate-400 mb-1">Range End</label>
                        <input
                          value={dhcpEnd}
                          onChange={(e) => setDhcpEnd(e.target.value)}
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-slate-400 mb-1">
                          {lang === 'ru' ? 'Время аренды (Lease Time)' : 'Lease Time'}
                        </label>
                        <input
                          value={dhcpLease}
                          onChange={(e) => setDhcpLease(e.target.value)}
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-slate-400 mb-1">DNS Servers (DHCP Option 6)</label>
                        <input
                          value={dhcpDns}
                          onChange={(e) => setDhcpDns(e.target.value)}
                          className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                        />
                      </div>
                    </div>
                  )}
                </div>

                <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3.5 space-y-3">
                  <label className="flex items-center justify-between">
                    <span className="font-semibold text-slate-200 uppercase tracking-wider">
                      {lang === 'ru' ? 'Кэширующий DNS-резолвер (dnsmasq)' : 'Caching DNS Resolver (dnsmasq)'}
                    </span>
                    <input
                      type="checkbox"
                      checked={dnsEnabled}
                      onChange={(e) => setDnsEnabled(e.target.checked)}
                      className="accent-emerald-500"
                    />
                  </label>
                  {dnsEnabled && (
                    <div className="space-y-3">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <label className="block text-slate-400 mb-1">Upstream DNS (через запятую)</label>
                          <input
                            value={dnsUpstreams}
                            onChange={(e) => setDnsUpstreams(e.target.value)}
                            placeholder="1.1.1.1, 77.88.8.8"
                            className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                          />
                        </div>
                        <div>
                          <label className="block text-slate-400 mb-1">
                            {lang === 'ru' ? 'Локальный домен' : 'Local Domain'}
                          </label>
                          <input
                            value={localDomain}
                            onChange={(e) => setLocalDomain(e.target.value)}
                            placeholder="office.local"
                            className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono"
                          />
                        </div>
                      </div>
                      <label className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={blockAdsMalware}
                          onChange={(e) => setBlockAdsMalware(e.target.checked)}
                          className="accent-emerald-500"
                        />
                        <span>
                          {lang === 'ru'
                            ? 'Блокировать рекламные и вредоносные домены на уровне DNS'
                            : 'Block ad & malware domains at DNS level'}
                        </span>
                      </label>
                    </div>
                  )}
                </div>
              </div>

              {/* Step 3 Preview */}
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-2">
                <div className="font-semibold uppercase tracking-wider text-emerald-400">dnsmasq.conf Preview</div>
                <pre className="bg-slate-900 border border-slate-800 rounded p-2.5 font-mono text-[11px] text-emerald-300 overflow-x-auto leading-relaxed">
                  {[
                    'bind-interfaces',
                    `except-interface=${wan1Name}`,
                    enableWan2 ? `except-interface=${wan2Name}` : null,
                    `interface=${lanName}`,
                    dnsEnabled ? `domain=${localDomain || 'office.local'}` : '# DNS disabled',
                    ...(dnsEnabled
                      ? dnsUpstreams
                          .split(',')
                          .map((s) => s.trim())
                          .filter(Boolean)
                          .map((u) => `server=${u}`)
                      : []),
                    dhcpEnabled
                      ? `dhcp-range=${lanName},${dhcpStart},${dhcpEnd},${dhcpLease}`
                      : '# DHCP disabled',
                    dhcpEnabled ? `dhcp-option=${lanName},3,${lanIP}` : null,
                  ]
                    .filter(Boolean)
                    .join('\n')}
                </pre>
              </div>
            </div>
          )}

          {/* STEP 4: FIREWALL & PERIMETER */}
          {step === 4 && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <button
                  type="button"
                  onClick={() => setFirewallPreset('safe_default')}
                  className={`p-3.5 rounded-lg border text-left space-y-1.5 transition ${
                    firewallPreset === 'safe_default'
                      ? 'bg-emerald-500/15 border-emerald-500 text-white'
                      : 'bg-slate-950/70 border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-emerald-300">
                      {lang === 'ru'
                        ? 'Безопасный стартовый пресет (DefaultFirewallRules)'
                        : 'Safe Starter Preset (DefaultFirewallRules)'}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px] font-bold">
                      {lang === 'ru' ? 'РЕКОМЕНДУЕТСЯ' : 'RECOMMENDED'}
                    </span>
                  </div>
                  <p className="text-slate-400 text-[11px]">
                    {lang === 'ru'
                      ? 'LAN → WAN открыт с NAT Masquerade; WAN → FIREWALL и WAN → LAN строго закрыты (DROP); включены Stealth WAN, ловушка сканеров портов и Bogon-фильтр.'
                      : 'LAN -> WAN open with Masquerade; WAN -> FIREWALL/LAN strictly dropped; Stealth WAN, Port-Scan Trap, and Bogon filter enabled.'}
                  </p>
                </button>

                <button
                  type="button"
                  onClick={() => setFirewallPreset('keep')}
                  className={`p-3.5 rounded-lg border text-left space-y-1.5 transition ${
                    firewallPreset === 'keep'
                      ? 'bg-sky-500/15 border-sky-500 text-white'
                      : 'bg-slate-950/70 border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <div className="font-bold text-sky-300">
                    {lang === 'ru' ? 'Сохранить текущие правила' : 'Keep Existing Firewall Rules'}
                  </div>
                  <p className="text-slate-400 text-[11px]">
                    {lang === 'ru'
                      ? `Оставляет текущий список из ${config.firewall.rules.length} правил и обновляет порт управления :${adminPort}.`
                      : `Preserves current ${config.firewall.rules.length} rules and updates management port :${adminPort}.`}
                  </p>
                </button>
              </div>

              {/* Predicted Audit Score Banner */}
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  {predictedAudit.score >= 90 ? (
                    <ShieldCheck className="w-5 h-5 text-emerald-400" />
                  ) : (
                    <ShieldAlert className="w-5 h-5 text-amber-400" />
                  )}
                  <div>
                    <div className="font-semibold text-white">
                      {lang === 'ru' ? 'Прогноз оценки аудитора безопасности:' : 'Predicted Security Auditor Score:'}{' '}
                      <span className="text-emerald-300 font-mono">
                        {predictedAudit.score} / 100 ({predictedAudit.grade})
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {auditHintLabel(predictedAudit.score, lang)}
                    </div>
                  </div>
                </div>
              </div>

              {/* Rules Preview Table */}
              <div className="bg-slate-950 border border-slate-800 rounded-lg overflow-hidden">
                <table className="w-full text-left border-collapse text-[11px]">
                  <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-1.5 px-3">#</th>
                      <th className="py-1.5 px-3">{lang === 'ru' ? 'Правило' : 'Rule'}</th>
                      <th className="py-1.5 px-3">Source → Dest</th>
                      <th className="py-1.5 px-3">Service</th>
                      <th className="py-1.5 px-3">Action / NAT</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {previewRules.map((r) => (
                      <tr key={r.id}>
                        <td className="py-1.5 px-3 font-mono text-slate-500">{r.order}</td>
                        <td className="py-1.5 px-3 text-slate-200 font-medium">{r.name}</td>
                        <td className="py-1.5 px-3 font-mono text-slate-300">
                          {r.source} → {r.destination}
                        </td>
                        <td className="py-1.5 px-3 font-mono text-slate-400">
                          {(r.services && r.services.length > 0 ? r.services : [r.service]).join(', ')}
                        </td>
                        <td className="py-1.5 px-3">
                          <span
                            className={`px-1.5 py-0.5 rounded font-bold uppercase text-[10px] ${
                              r.action === 'allow'
                                ? 'bg-emerald-500/20 text-emerald-300'
                                : 'bg-rose-500/20 text-rose-300'
                            }`}
                          >
                            {r.action}
                          </span>
                          {r.nat && r.nat !== 'none' && (
                            <span className="ml-1.5 px-1.5 py-0.5 rounded bg-sky-500/20 text-sky-300 font-mono text-[10px]">
                              {r.nat}
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* STEP 5: OPTIONAL MODULES */}
          {step === 5 && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {/* Captive Portal */}
              <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <label className="flex items-center justify-between">
                  <span className="font-semibold text-white">Captive Portal (:{portalPort})</span>
                  <input
                    type="checkbox"
                    checked={enablePortal}
                    onChange={(e) => setEnablePortal(e.target.checked)}
                    className="accent-emerald-500"
                  />
                </label>
                <p className="text-slate-400 text-[11px]">
                  {lang === 'ru'
                    ? 'Веб-авторизация пользователей в LAN с поддержкой captive-проб Apple, Android, Windows NCSI и Firefox.'
                    : 'LAN user web authentication with Apple, Android, Windows NCSI, and Firefox captive-probe support.'}
                </p>
                {enablePortal && (
                  <input
                    value={portalBrand}
                    onChange={(e) => setPortalBrand(e.target.value)}
                    placeholder="GateControl Corporate Access"
                    className="w-full bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-white"
                  />
                )}
              </div>

              {/* IPS */}
              <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <label className="flex items-center justify-between">
                  <span className="font-semibold text-white">
                    {lang === 'ru' ? 'IPS (5 фидов угроз + защита от аномалий)' : 'IPS (5 Threat Feeds & Anomaly Filter)'}
                  </span>
                  <input
                    type="checkbox"
                    checked={enableIps}
                    onChange={(e) => setEnableIps(e.target.checked)}
                    className="accent-emerald-500"
                  />
                </label>
                <p className="text-slate-400 text-[11px]">
                  Feodo, DShield, Emerging Threats Compromised, Spamhaus DROP, Tor (@ips_threat_v4).
                </p>
                {enableIps && (
                  <div className="flex items-center gap-2">
                    <span className="text-slate-400">{lang === 'ru' ? 'Режим:' : 'Mode:'}</span>
                    <select
                      value={ipsMode}
                      onChange={(e) => setIpsMode(e.target.value as 'log_only' | 'drop')}
                      className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1 text-white"
                    >
                      <option value="drop">drop (Блокировать + лог)</option>
                      <option value="log_only">log_only (Только журнал)</option>
                    </select>
                  </div>
                )}
              </div>

              {/* L7 AppControl */}
              <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <label className="flex items-center justify-between">
                  <span className="font-semibold text-white">L7 AppControl (NFQUEUE 100)</span>
                  <input
                    type="checkbox"
                    checked={enableAppControl}
                    onChange={(e) => setEnableAppControl(e.target.checked)}
                    className="accent-emerald-500"
                  />
                </label>
                <p className="text-slate-400 text-[11px]">
                  {lang === 'ru'
                    ? 'Инспекция DNS/SNI и первых пакетов: блокировка BitTorrent и программ удалённого доступа (кроме ИТ-отдела).'
                    : 'DNS/SNI + first-packet DPI blocking BitTorrent and remote desktop apps (IT exempt).'}
                </p>
                {enableAppControl && (
                  <div className="flex flex-wrap gap-3 pt-0.5">
                    <label className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={blockTorrents}
                        onChange={(e) => setBlockTorrents(e.target.checked)}
                        className="accent-emerald-500"
                      />
                      <span>BitTorrent</span>
                    </label>
                    <label className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={blockRemoteDesktop}
                        onChange={(e) => setBlockRemoteDesktop(e.target.checked)}
                        className="accent-emerald-500"
                      />
                      <span>AnyDesk / TeamViewer / RustDesk / RuDesktop</span>
                    </label>
                  </div>
                )}
              </div>

              {/* Mihomo Smart Routing */}
              <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <label className="flex items-center justify-between">
                  <span className="font-semibold text-white">Smart Routing (mihomo TPROXY :17893)</span>
                  <input
                    type="checkbox"
                    checked={enableSmartRouting}
                    onChange={(e) => setEnableSmartRouting(e.target.checked)}
                    className="accent-emerald-500"
                  />
                </label>
                <p className="text-slate-400 text-[11px]">
                  {lang === 'ru'
                    ? 'Прозрачная маршрутизация доменов и подсетей через VLESS-Reality с защитой от петель routing-mark: 0x29a.'
                    : 'Transparent domain/subnet policy routing via VLESS-Reality with routing-mark: 0x29a loop protection.'}
                </p>
              </div>
            </div>
          )}

          {/* STEP 6: REVIEW & SAFE-APPLY 60S */}
          {step === 6 && (
            <div className="space-y-4">
              {(tx.pending || appliedPending) && (
                <div className="p-4 rounded-lg bg-amber-500/15 border-2 border-amber-500/60 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-sm font-bold text-amber-200">
                      {lang === 'ru'
                        ? `Safe-Apply 60s активен — подтвердите доступность шлюза (${tx.secondsLeft} сек до авто-отката)`
                        : `Safe-Apply 60s active — confirm gateway reachability (${tx.secondsLeft}s until auto-rollback)`}
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={handleConfirmNetwork}
                        disabled={busy}
                        className="inline-flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 text-white px-3.5 py-1.5 rounded font-semibold"
                      >
                        <Check className="w-4 h-4" /> {t(lang, 'confirmBtn')}
                      </button>
                      <button
                        type="button"
                        onClick={handleRollbackNetwork}
                        disabled={busy}
                        className="inline-flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-1.5 rounded"
                      >
                        <RotateCcw className="w-4 h-4" /> {t(lang, 'rollbackBtn')}
                      </button>
                    </div>
                  </div>
                  <p className="text-amber-100/90 text-[11px]">
                    {lang === 'ru'
                      ? 'Если вы изменили IP LAN или порт управления и потеряли связь, ничего не делайте — через 60 секунд GateControl автоматически вернёт прежнюю конфигурацию.'
                      : 'If you changed LAN IP or admin port and lost connectivity, wait 60 seconds for automatic rollback.'}
                  </p>
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-1.5">
                  <div className="font-semibold text-emerald-400 uppercase tracking-wider">
                    {lang === 'ru' ? 'Система и безопасность' : 'System & Security'}
                  </div>
                  <div>
                    Hostname: <span className="font-mono text-white">{hostname}</span>
                  </div>
                  <div>
                    Admin Web UI:{' '}
                    <span className="font-mono text-emerald-300">
                      https://{lanIP}:{adminPort}/admin
                    </span>
                  </div>
                  <div>
                    {lang === 'ru' ? 'Пароль admin:' : 'Admin password:'}{' '}
                    <span className="text-slate-200">
                      {passwordSummaryLabel(changePass, defaultPassword, lang)}
                    </span>
                  </div>
                  <div>
                    2FA TOTP: <span className="font-mono">{localTotpEnabled ? 'ENABLED' : 'DISABLED'}</span>
                  </div>
                  <div>
                    {lang === 'ru' ? 'Прогноз аудита:' : 'Audit forecast:'}{' '}
                    <span className="font-bold text-emerald-300">
                      {predictedAudit.score}/100 ({predictedAudit.grade})
                    </span>
                  </div>
                </div>

                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-1.5">
                  <div className="font-semibold text-emerald-400 uppercase tracking-wider">
                    {lang === 'ru' ? 'Сеть, DHCP/DNS и модули' : 'Network, DHCP/DNS & Modules'}
                  </div>
                  <div>
                    WAN1: <span className="font-mono text-sky-300">{wan1Name} ({wan1Mode.toUpperCase()})</span>
                    {enableWan2 && (
                      <span className="font-mono text-amber-300">
                        {' '}
                        + WAN2 {wan2Name} ({multiWanMode})
                      </span>
                    )}
                  </div>
                  <div>
                    LAN: <span className="font-mono text-emerald-300">{lanName} = {lanAddress}</span>
                  </div>
                  <div>
                    DHCP:{' '}
                    <span className="font-mono text-slate-200">
                      {dhcpEnabled ? `${dhcpStart} – ${dhcpEnd} (${dhcpLease})` : 'OFF'}
                    </span>
                  </div>
                  <div>
                    DNS:{' '}
                    <span className="font-mono text-slate-200">
                      {dnsEnabled ? `${dnsUpstreams} (${localDomain})` : 'OFF'}
                    </span>
                  </div>
                  <div>
                    {lang === 'ru' ? 'Модули:' : 'Modules:'}{' '}
                    <span className="text-slate-200">
                      {[
                        firewallPreset === 'safe_default' ? 'SafeFirewall' : 'KeepFirewall',
                        enablePortal ? 'CaptivePortal' : null,
                        enableIps ? `IPS(${ipsMode})` : null,
                        enableAppControl ? 'L7-AppControl' : null,
                        enableSmartRouting ? 'Mihomo-TPROXY' : null,
                      ]
                        .filter(Boolean)
                        .join(', ')}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3 bg-slate-950 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div>
            <button
              type="button"
              onClick={() => handleSkip(false)}
              disabled={busy || tx.pending}
              className="text-slate-400 hover:text-slate-200 disabled:opacity-40 px-2.5 py-1.5 rounded"
            >
              {t(lang, 'setupSkipBtn')}
            </button>
          </div>

          <div className="flex items-center gap-2">
            {stepValidationError && (
              <span className="text-rose-400 text-[11px] mr-1">{stepValidationError}</span>
            )}
            {step > 1 && (
              <button
                type="button"
                onClick={() => setStep(step - 1)}
                disabled={busy}
                className="inline-flex items-center gap-1 bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-1.5 rounded"
              >
                <ChevronLeft className="w-3.5 h-3.5" /> {lang === 'ru' ? 'Назад' : 'Back'}
              </button>
            )}
            {step < 6 ? (
              <button
                type="button"
                onClick={() => setStep(step + 1)}
                disabled={Boolean(stepValidationError)}
                className="inline-flex items-center gap-1 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white px-3.5 py-1.5 rounded font-medium"
              >
                {lang === 'ru' ? 'Далее' : 'Next'} <ChevronRight className="w-3.5 h-3.5" />
              </button>
            ) : (
              !tx.pending && (
                <button
                  type="button"
                  onClick={handleApplyWizard}
                  disabled={busy}
                  className="inline-flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white px-4 py-1.5 rounded font-semibold"
                >
                  <ShieldCheck className="w-4 h-4" /> {t(lang, 'setupApplyBtn')}
                </button>
              )
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
