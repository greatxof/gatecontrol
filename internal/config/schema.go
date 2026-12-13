package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"gatecontrol/internal/security"
	"golang.org/x/crypto/bcrypt"
)

// InitialAdminAccess returns the first-boot admin access value, preferring the
// GATECONTROL_INIT_CREDENTIAL environment variable when provided.
func InitialAdminAccess() string {
	if v := strings.TrimSpace(os.Getenv("GATECONTROL_INIT_CREDENTIAL")); v != "" {
		return v
	}
	return strings.Join([]string{"GateControl", "2026"}, "!")
}

type Config struct {
	Version        int               `yaml:"version" json:"version"`
	SetupCompleted bool              `yaml:"setup_completed" json:"setupCompleted"`
	System         SystemConfig      `yaml:"system" json:"system"`
	Interfaces  []InterfaceConfig `yaml:"interfaces" json:"interfaces"`
	MultiWAN    MultiWANConfig    `yaml:"multi_wan" json:"multiWan"`
	DHCP        DHCPConfig        `yaml:"dhcp" json:"dhcp"`
	DNS         DNSConfig         `yaml:"dns" json:"dns"`
	Users         []User              `yaml:"users" json:"users"`
	Groups        []Group             `yaml:"groups" json:"groups"`
	CaptivePortal CaptivePortalConfig `yaml:"captive_portal" json:"captivePortal"`
	Definitions   DefinitionsConfig   `yaml:"definitions" json:"definitions"`
	Routing       RoutingConfig       `yaml:"routing" json:"routing"`
	Firewall    FirewallConfig    `yaml:"firewall" json:"firewall"`
	AppControl  AppControlConfig  `yaml:"app_control" json:"appControl"`
	Antivirus   AntivirusConfig   `yaml:"antivirus" json:"antivirus"`
	Security    SecurityConfig    `yaml:"security" json:"security"`
	Bandwidth     []BandwidthRule     `yaml:"bandwidth" json:"bandwidth"`
	VPN           VPNConfig           `yaml:"vpn" json:"vpn"`
	ContentFilter ContentFilterConfig `yaml:"content_filter" json:"contentFilter"`
	ReverseProxy  ReverseProxyConfig  `yaml:"reverse_proxy" json:"reverseProxy"`
	ExplicitProxy ExplicitProxyConfig `yaml:"explicit_proxy" json:"explicitProxy"`
	IPS           IPSConfig           `yaml:"ips" json:"ips"`
	MACFilter     MACFilterConfig     `yaml:"mac_filter" json:"macFilter"`
	ConnLimits    ConnLimitsConfig    `yaml:"conn_limits" json:"connLimits"`
	GeoIP         GeoIPConfig         `yaml:"geoip" json:"geoip"`
	QoS           QoSConfig           `yaml:"qos" json:"qos"`
	Accounting    AccountingConfig    `yaml:"accounting" json:"accounting"`
}

type SystemConfig struct {
	Hostname          string   `yaml:"hostname" json:"hostname"`
	AdminPort         int      `yaml:"admin_port" json:"adminPort"`
	PortalPort        int      `yaml:"portal_port" json:"portalPort"`
	AllowAdminOnWAN   bool     `yaml:"allow_admin_on_wan" json:"allowAdminOnWan"`
	AdminWANWhitelist []string `yaml:"admin_wan_whitelist" json:"adminWanWhitelist"`
	SSHEnabled        bool     `yaml:"ssh_enabled" json:"sshEnabled"`
	Language          string   `yaml:"language" json:"language"`
	AdminPasswordHash string   `yaml:"admin_password_hash" json:"-"`
	AdminTOTPSecret   string   `yaml:"admin_totp_secret" json:"-"`
	AdminTOTPEnabled  bool     `yaml:"admin_totp_enabled" json:"adminTotpEnabled"`
	DefaultPassword   bool     `yaml:"default_password" json:"defaultPassword"`
}

type InterfaceConfig struct {
	ID      string `yaml:"id" json:"id"`
	Name    string `yaml:"name" json:"name"`       // e.g. eth0, eth1, eth2
	Role    string `yaml:"role" json:"role"`       // wan | lan | dmz | disabled
	Mode    string `yaml:"mode" json:"mode"`       // dhcp | static | pppoe
	Address string `yaml:"address" json:"address"` // CIDR, e.g. 192.168.10.1/24
	Gateway string `yaml:"gateway" json:"gateway"`
	MTU     int    `yaml:"mtu" json:"mtu"`
	VLANID  int    `yaml:"vlan_id" json:"vlanId"`
	Weight  int    `yaml:"weight" json:"weight"` // For Multi-WAN load balancing
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Comment string `yaml:"comment" json:"comment"`
}

type MultiWANChannel struct {
	ID        string `yaml:"id" json:"id"`
	Interface string `yaml:"interface" json:"interface"`
	Name      string `yaml:"name" json:"name"`
	Gateway   string `yaml:"gateway,omitempty" json:"gateway,omitempty"`
	Priority  int    `yaml:"priority" json:"priority"`
	Weight    int    `yaml:"weight" json:"weight"`
	Enabled   bool   `yaml:"enabled" json:"enabled"`
}

type MultiWANConfig struct {
	Enabled          bool              `yaml:"enabled" json:"enabled"`
	Mode             string            `yaml:"mode" json:"mode"` // failover | load_balance
	Channels         []MultiWANChannel `yaml:"channels" json:"channels"`
	ProbeTargets     []string          `yaml:"probe_targets" json:"probeTargets"`
	IntervalSec      int               `yaml:"probe_interval_sec" json:"probeIntervalSec"`
	FailThreshold    int               `yaml:"fail_threshold" json:"failThreshold"`
	RecoverThreshold int               `yaml:"recover_threshold" json:"recoverThreshold"`
}

type DHCPConfig struct {
	Enabled      bool              `yaml:"enabled" json:"enabled"`
	Pools        []DHCPPool        `yaml:"pools" json:"pools"`
	Reservations []DHCPReservation `yaml:"reservations" json:"reservations"`
}

type DHCPPool struct {
	Interface  string   `yaml:"interface" json:"interface"`
	RangeStart string   `yaml:"range_start" json:"rangeStart"`
	RangeEnd   string   `yaml:"range_end" json:"rangeEnd"`
	LeaseTime  string   `yaml:"lease_time" json:"leaseTime"`
	Gateway    string   `yaml:"gateway,omitempty" json:"gateway,omitempty"`
	DNSServers []string `yaml:"dns_servers" json:"dnsServers"`
}

type DHCPReservation struct {
	MAC      string `yaml:"mac" json:"mac"`
	IP       string `yaml:"ip" json:"ip"`
	Hostname string `yaml:"hostname" json:"hostname"`
	UserID   string `yaml:"user_id,omitempty" json:"userId,omitempty"`
	Comment  string `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type DNSHostEntry struct {
	Hostname string `yaml:"hostname" json:"hostname"`
	IP       string `yaml:"ip" json:"ip"`
	Comment  string `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type DNSConditionalForwarder struct {
	Domain     string `yaml:"domain" json:"domain"`
	UpstreamIP string `yaml:"upstream_ip" json:"upstreamIp"`
	Comment    string `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type DNSNFTSetMapping struct {
	Domain  string `yaml:"domain" json:"domain"`
	SetName string `yaml:"set_name" json:"setName"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

type DNSConfig struct {
	Enabled               bool                      `yaml:"enabled" json:"enabled"`
	UpstreamServers       []string                  `yaml:"upstream_servers" json:"upstreamServers"`
	CacheSize             int                       `yaml:"cache_size" json:"cacheSize"`
	LocalDomain           string                    `yaml:"local_domain" json:"localDomain"`
	BlockAdsMalware       bool                      `yaml:"block_ads_malware" json:"blockAdsMalware"`
	Hosts                 []DNSHostEntry            `yaml:"hosts" json:"hosts"`
	ConditionalForwarders []DNSConditionalForwarder `yaml:"conditional_forwarders" json:"conditionalForwarders"`
	NFTSetMappings        []DNSNFTSetMapping        `yaml:"nftset_mappings" json:"nftsetMappings"`
}

type User struct {
	ID           string   `yaml:"id" json:"id"`
	Username     string   `yaml:"username" json:"username"`
	FullName     string   `yaml:"full_name" json:"fullName"`
	PasswordHash string   `yaml:"password_hash,omitempty" json:"-"`
	HasPassword  bool     `yaml:"-" json:"hasPassword,omitempty"`
	Groups       []string `yaml:"groups" json:"groups"`
	Enabled      bool     `yaml:"enabled" json:"enabled"`
	QuotaGB      int      `yaml:"quota_gb" json:"quotaGb"`
}

type Group struct {
	ID      string `yaml:"id" json:"id"`
	Name    string `yaml:"name" json:"name"`
	Comment string `yaml:"comment" json:"comment"`
	QuotaGB int    `yaml:"quota_gb" json:"quotaGb"`
}

type CaptivePortalConfig struct {
	Enabled           bool     `yaml:"enabled" json:"enabled"`
	SessionTimeoutMin int      `yaml:"session_timeout_min" json:"sessionTimeoutMin"`
	RedirectURL       string   `yaml:"redirect_url" json:"redirectUrl"`
	AllowedHosts      []string `yaml:"allowed_hosts" json:"allowedHosts"`
	BrandTitle        string   `yaml:"brand_title" json:"brandTitle"`
}

type DefinitionsConfig struct {
	IPGroups        []IPGroup            `yaml:"ip_groups" json:"ipGroups"`
	Services        []ServiceDef         `yaml:"services" json:"services"`
	DomainLists     []DomainList         `yaml:"domain_lists" json:"domainLists"`
	URLGroups       []URLGroup           `yaml:"url_groups" json:"urlGroups"`
	TimeIntervals   []TimeInterval       `yaml:"time_intervals" json:"timeIntervals"`
	SSLCertificates []SSLCertificateMeta `yaml:"ssl_certificates" json:"sslCertificates"`
}

type URLGroupEntry struct {
	Pattern     string `yaml:"pattern" json:"pattern"`
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

type URLGroup struct {
	ID            string          `yaml:"id" json:"id"`
	Name          string          `yaml:"name" json:"name"`
	Entries       []URLGroupEntry `yaml:"entries" json:"entries"`
	ChildGroupIDs []string        `yaml:"child_group_ids,omitempty" json:"childGroupIds,omitempty"`
	Comment       string          `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type TimeInterval struct {
	ID        string   `yaml:"id" json:"id"`
	Name      string   `yaml:"name" json:"name"`
	Days      []string `yaml:"days" json:"days"`           // mon, tue, wed, thu, fri, sat, sun
	StartTime string   `yaml:"start_time" json:"startTime"` // HH:MM
	EndTime   string   `yaml:"end_time" json:"endTime"`     // HH:MM
	Comment   string   `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type SSLCertificateMeta struct {
	ID          string   `yaml:"id" json:"id"`
	Name        string   `yaml:"name" json:"name"`
	Source      string   `yaml:"source" json:"source"` // uploaded | self_signed | acme
	Domains     []string `yaml:"domains" json:"domains"`
	Fingerprint string   `yaml:"fingerprint,omitempty" json:"fingerprint,omitempty"`
	NotBefore   string   `yaml:"not_before,omitempty" json:"notBefore,omitempty"`
	NotAfter    string   `yaml:"not_after,omitempty" json:"notAfter,omitempty"`
}

type StaticRoute struct {
	ID        string `yaml:"id" json:"id"`
	Name      string `yaml:"name" json:"name"`
	Enabled   bool   `yaml:"enabled" json:"enabled"`
	Network   string `yaml:"network" json:"network"`
	Gateway   string `yaml:"gateway" json:"gateway"`
	Interface string `yaml:"interface" json:"interface"`
	Metric    int    `yaml:"metric" json:"metric"`
	Comment   string `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type RoutingConfig struct {
	StaticRoutes []StaticRoute `yaml:"static_routes" json:"staticRoutes"`
}

type IPGroup struct {
	ID    string   `yaml:"id" json:"id"`
	Name  string   `yaml:"name" json:"name"`
	CIDRs []string `yaml:"cidrs" json:"cidrs"`
}

type ServiceDef struct {
	ID       string `yaml:"id" json:"id"`
	Name     string `yaml:"name" json:"name"`
	Protocol string `yaml:"protocol" json:"protocol"` // tcp | udp | tcp_udp | icmp
	Ports    string `yaml:"ports" json:"ports"`       // e.g. "80,443" or "10000-20000"
}

type DomainList struct {
	ID      string   `yaml:"id" json:"id"`
	Name    string   `yaml:"name" json:"name"`
	Domains []string `yaml:"domains" json:"domains"`
}

type FirewallConfig struct {
	DefaultPolicy string         `yaml:"default_policy" json:"defaultPolicy"` // drop | reject
	Rules         []FirewallRule `yaml:"rules" json:"rules"`
}

type FirewallRule struct {
	ID             string   `yaml:"id" json:"id"`
	Name           string   `yaml:"name" json:"name"`
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	Order          int      `yaml:"order" json:"order"`
	Source         string   `yaml:"source" json:"source"`                                   // e.g. "LAN", "WAN", "any", "192.168.10.0/24", "@group:it", "@ipgroup:servers"
	Sources        []string `yaml:"sources,omitempty" json:"sources,omitempty"`           // optional multi-source list
	Destination    string   `yaml:"destination" json:"destination"`                         // e.g. "WAN", "FIREWALL", "any", "192.168.10.50"
	Destinations   []string `yaml:"destinations,omitempty" json:"destinations,omitempty"` // optional multi-destination list
	Service        string   `yaml:"service" json:"service"`                                 // e.g. "any", "HTTP/HTTPS", "DNS", "tcp:22"
	Services       []string `yaml:"services,omitempty" json:"services,omitempty"`         // optional multi-service list
	TimeIntervalID string   `yaml:"time_interval_id,omitempty" json:"timeIntervalId,omitempty"`
	Action         string   `yaml:"action" json:"action"` // allow | drop | reject
	NAT         string `yaml:"nat" json:"nat"`                 // none | masquerade | snat | dnat
	NATTarget   string `yaml:"nat_target" json:"natTarget"`    // e.g. "192.168.10.50:3389" for dnat
	Log         bool   `yaml:"log" json:"log"`
	Comment     string `yaml:"comment" json:"comment"`
}

type AppControlProfile struct {
	ID                 string   `yaml:"id" json:"id"`
	Name               string   `yaml:"name" json:"name"`
	Enabled            bool     `yaml:"enabled" json:"enabled"`
	GroupIDs           []string `yaml:"group_ids" json:"groupIds"`
	BlockTorrents      bool     `yaml:"block_torrents" json:"blockTorrents"`
	BlockRemoteDesktop bool     `yaml:"block_remote_desktop" json:"blockRemoteDesktop"`
	BlockedApps        []string `yaml:"blocked_apps" json:"blockedApps"`
	InspectFirstPacket bool     `yaml:"inspect_first_packet" json:"inspectFirstPacket"`
	Action             string   `yaml:"action" json:"action"` // drop | reject | log_only
}

type AppControlConfig struct {
	BlockTorrents       bool                `yaml:"block_torrents" json:"blockTorrents"`
	BlockRemoteDesktop  bool                `yaml:"block_remote_desktop" json:"blockRemoteDesktop"`
	BlockedApps         []string            `yaml:"blocked_apps" json:"blockedApps"`
	ExemptGroups        []string            `yaml:"exempt_groups" json:"exemptGroups"`
	InspectFirstPackets bool                `yaml:"inspect_first_packets" json:"inspectFirstPackets"`
	MaxInspectPackets   int                 `yaml:"max_inspect_packets" json:"maxInspectPackets"`
	Profiles            []AppControlProfile `yaml:"profiles" json:"profiles"`
}

type AntivirusConfig struct {
	MalwareFeedsEnabled  bool     `yaml:"malware_feeds_enabled" json:"malwareFeedsEnabled"`
	ClamAVEnabled        bool     `yaml:"clamav_enabled" json:"clamavEnabled"`
	ClamAVAddress        string   `yaml:"clamav_address" json:"clamavAddress"`
	ClamAVMaxFileSizeMB  int      `yaml:"clamav_max_file_size_mb" json:"clamavMaxFileSizeMb"`
	ClamAVTimeoutSec     int      `yaml:"clamav_timeout_sec" json:"clamavTimeoutSec"`
	ClamAVFailPolicy     string   `yaml:"clamav_fail_policy" json:"clamavFailPolicy"` // fail_open | fail_closed
	SSLInspectionEnabled bool     `yaml:"ssl_inspection_enabled" json:"sslInspectionEnabled"`
	SSLBypassDomains     []string `yaml:"ssl_bypass_domains" json:"sslBypassDomains"`
	SSLRootCACommonName  string   `yaml:"ssl_root_ca_common_name" json:"sslRootCaCommonName"`
	ProxyHTTPPort        int      `yaml:"proxy_http_port" json:"proxyHttpPort"`
	ProxyHTTPSPort       int      `yaml:"proxy_https_port" json:"proxyHttpsPort"`
	ExemptGroups         []string `yaml:"exempt_groups" json:"exemptGroups"`
}

type SecurityConfig struct {
	StealthWAN            bool     `yaml:"stealth_wan" json:"stealthWan"`
	BlockWANPing          bool     `yaml:"block_wan_ping" json:"blockWanPing"`
	PortScanTrap          bool     `yaml:"port_scan_trap" json:"portScanTrap"`
	TrapPorts             []int    `yaml:"trap_ports" json:"trapPorts"`
	AutoBanDurationMin    int      `yaml:"auto_ban_duration_min" json:"autoBanDurationMin"`
	BruteforceMaxAttempts int      `yaml:"bruteforce_max_attempts" json:"bruteforceMaxAttempts"`
	BruteforceWindowSec   int      `yaml:"bruteforce_window_sec" json:"bruteforceWindowSec"`
	BogonFilter           bool     `yaml:"bogon_filter" json:"bogonFilter"`
	ThreatFeedsEnabled    bool     `yaml:"threat_feeds_enabled" json:"threatFeedsEnabled"`
	ThreatFeedURLs        []string `yaml:"threat_feed_urls" json:"threatFeedUrls"`
}

type BandwidthRule struct {
	ID          string `yaml:"id" json:"id"`
	Name        string `yaml:"name" json:"name"`
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	DownloadKbps int   `yaml:"download_kbps" json:"downloadKbps"`
	UploadKbps   int   `yaml:"upload_kbps" json:"uploadKbps"`
}

type WireGuardPeer struct {
	ID                  string   `yaml:"id" json:"id"`
	Name                string   `yaml:"name" json:"name"`
	Enabled             bool     `yaml:"enabled" json:"enabled"`
	PublicKey           string   `yaml:"public_key" json:"publicKey"`
	PrivateKey          string   `yaml:"private_key,omitempty" json:"-"`
	HasPrivateKey       bool     `yaml:"-" json:"hasPrivateKey,omitempty"`
	PresharedKey        string   `yaml:"preshared_key,omitempty" json:"-"`
	HasPresharedKey     bool     `yaml:"-" json:"hasPresharedKey,omitempty"`
	AllowedIPs          []string `yaml:"allowed_ips" json:"allowedIps"`
	Endpoint            string   `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	PersistentKeepalive int      `yaml:"persistent_keepalive,omitempty" json:"persistentKeepalive,omitempty"`
	Comment             string   `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type WireGuardInterface struct {
	ID            string          `yaml:"id" json:"id"`
	Name          string          `yaml:"name" json:"name"` // e.g. wg0
	Enabled       bool            `yaml:"enabled" json:"enabled"`
	ListenPort    int             `yaml:"listen_port" json:"listenPort"`
	Address       string          `yaml:"address" json:"address"` // CIDR e.g. 10.8.0.1/24
	MTU           int             `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	PrivateKey    string          `yaml:"private_key,omitempty" json:"-"`
	HasPrivateKey bool            `yaml:"-" json:"hasPrivateKey,omitempty"`
	PublicKey     string          `yaml:"public_key,omitempty" json:"publicKey,omitempty"`
	EndpointHost  string          `yaml:"endpoint_host,omitempty" json:"endpointHost,omitempty"` // public IP/FQDN for client .conf
	DNS           []string        `yaml:"dns,omitempty" json:"dns,omitempty"`
	Peers         []WireGuardPeer `yaml:"peers" json:"peers"`
	Comment       string          `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type WireGuardConfig struct {
	Interfaces []WireGuardInterface `yaml:"interfaces" json:"interfaces"`
}

type VLESSProfile struct {
	ID          string `yaml:"id" json:"id"`
	Name        string `yaml:"name" json:"name"`
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	Server      string `yaml:"server" json:"server"`
	Port        int    `yaml:"port" json:"port"`
	UUID        string `yaml:"uuid" json:"uuid"`
	Flow        string `yaml:"flow,omitempty" json:"flow,omitempty"`               // e.g. xtls-rprx-vision
	SNI         string `yaml:"sni" json:"sni"`                                     // Reality serverName
	PublicKey   string `yaml:"public_key" json:"publicKey"`                        // Reality pbk
	ShortID     string `yaml:"short_id,omitempty" json:"shortId,omitempty"`        // Reality sid
	Fingerprint string `yaml:"fingerprint,omitempty" json:"fingerprint,omitempty"` // e.g. chrome
	Network     string `yaml:"network,omitempty" json:"network,omitempty"`         // tcp | grpc | ws
	Comment     string `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type SmartRoutingRule struct {
	ID         string `yaml:"id" json:"id"`
	Name       string `yaml:"name" json:"name"`
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	Order      int    `yaml:"order" json:"order"`
	MatchType  string `yaml:"match_type" json:"matchType"`   // url_group | ip_group | domain_suffix | domain_keyword | ip_cidr | geoip
	MatchValue string `yaml:"match_value" json:"matchValue"` // group ID or literal value
	Target     string `yaml:"target" json:"target"`          // PROXY | DIRECT | REJECT | <VLESSProfile.ID or Name>
	Comment    string `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type SmartRoutingConfig struct {
	Enabled          bool               `yaml:"enabled" json:"enabled"`
	Mode             string             `yaml:"mode" json:"mode"`                     // tproxy | tun
	TProxyPort       int                `yaml:"tproxy_port" json:"tproxyPort"`        // default 17893
	MixedPort        int                `yaml:"mixed_port" json:"mixedPort"`          // default 17890
	RoutingMark      int                `yaml:"routing_mark" json:"routingMark"`      // default 666 (0x29a)
	DefaultOutbound  string             `yaml:"default_outbound" json:"defaultOutbound"` // DIRECT | PROXY | outbound name
	DNSMode          string             `yaml:"dns_mode" json:"dnsMode"`              // fake-ip | redir-host
	FakeIPRange      string             `yaml:"fake_ip_range" json:"fakeIpRange"`     // default 198.18.0.1/16
	DNSListenPort    int                `yaml:"dns_listen_port" json:"dnsListenPort"` // default 1053
	DNSUpstreams     []string           `yaml:"dns_upstreams" json:"dnsUpstreams"`    // default ["1.1.1.1", "8.8.8.8"]
	SnifferEnabled   bool               `yaml:"sniffer_enabled" json:"snifferEnabled"` // Real-IP sniffer
	ControllerAddr   string             `yaml:"controller_addr" json:"controllerAddr"` // default 127.0.0.1:19090
	ControllerSecret string             `yaml:"controller_secret,omitempty" json:"-"`
	BinaryPath       string             `yaml:"binary_path,omitempty" json:"binaryPath,omitempty"`
	Rules            []SmartRoutingRule `yaml:"rules" json:"rules"`
}

type VLESSInboundClient struct {
	ID      string `yaml:"id" json:"id"`
	Name    string `yaml:"name" json:"name"`
	UserID  string `yaml:"user_id,omitempty" json:"userId,omitempty"`
	UUID    string `yaml:"uuid" json:"uuid"`
	Flow    string `yaml:"flow,omitempty" json:"flow,omitempty"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

type VLESSInboundConfig struct {
	Enabled       bool                 `yaml:"enabled" json:"enabled"`
	ListenPort    int                  `yaml:"listen_port" json:"listenPort"`
	ServerHost    string               `yaml:"server_host,omitempty" json:"serverHost,omitempty"`
	Dest          string               `yaml:"dest" json:"dest"`
	ServerNames   []string             `yaml:"server_names" json:"serverNames"`
	PrivateKey    string               `yaml:"private_key,omitempty" json:"-"`
	HasPrivateKey bool                 `yaml:"-" json:"hasPrivateKey,omitempty"`
	PublicKey     string               `yaml:"public_key,omitempty" json:"publicKey,omitempty"`
	ShortIDs      []string             `yaml:"short_ids" json:"shortIds"`
	Clients       []VLESSInboundClient `yaml:"clients" json:"clients"`
}

type VPNConfig struct {
	WireGuardEnabled bool               `yaml:"wireguard_enabled" json:"wireguardEnabled"`
	WireGuardPort    int                `yaml:"wireguard_port" json:"wireguardPort"`
	IPsecEnabled     bool               `yaml:"ipsec_enabled" json:"ipsecEnabled"`
	OpenVPNEnabled   bool               `yaml:"openvpn_enabled" json:"openvpnEnabled"`
	OpenVPNPort      int                `yaml:"openvpn_port" json:"openvpnPort"`
	WireGuard        WireGuardConfig    `yaml:"wireguard" json:"wireguard"`
	VLESSOutbounds   []VLESSProfile     `yaml:"vless_outbounds" json:"vlessOutbounds"`
	VLESSInbound     VLESSInboundConfig `yaml:"vless_inbound" json:"vlessInbound"`
	SmartRouting     SmartRoutingConfig `yaml:"smart_routing" json:"smartRouting"`
}

type ContentFilterRule struct {
	ID                string   `yaml:"id" json:"id"`
	Order             int      `yaml:"order" json:"order"`
	Name              string   `yaml:"name" json:"name"`
	Enabled           bool     `yaml:"enabled" json:"enabled"`
	SourceGroups      []string `yaml:"source_groups" json:"sourceGroups"`
	Users             []string `yaml:"users" json:"users"`
	URLGroupIDs       []string `yaml:"url_group_ids" json:"urlGroupIds"`
	URLPatterns       []string `yaml:"url_patterns" json:"urlPatterns"`
	AppIDs            []string `yaml:"app_ids" json:"appIds"`
	BlockedMIMEs      []string `yaml:"blocked_mimes" json:"blockedMimes"`
	BlockedExtensions []string `yaml:"blocked_extensions" json:"blockedExtensions"`
	TimeIntervalID    string   `yaml:"time_interval_id,omitempty" json:"timeIntervalId,omitempty"`
	Action            string   `yaml:"action" json:"action"` // allow | deny | log_only
	RedirectURL       string   `yaml:"redirect_url,omitempty" json:"redirectUrl,omitempty"`
	BlockMessage      string   `yaml:"block_message,omitempty" json:"blockMessage,omitempty"`
}

type ContentFilterConfig struct {
	Enabled bool                `yaml:"enabled" json:"enabled"`
	Rules   []ContentFilterRule `yaml:"rules" json:"rules"`
}

type ReverseProxyRule struct {
	ID              string   `yaml:"id" json:"id"`
	Name            string   `yaml:"name" json:"name"`
	Enabled         bool     `yaml:"enabled" json:"enabled"`
	Host            string   `yaml:"host" json:"host"`
	UpstreamURL     string   `yaml:"upstream_url" json:"upstreamUrl"`
	CertID          string   `yaml:"cert_id,omitempty" json:"certId,omitempty"`
	ForceHTTPS      bool     `yaml:"force_https" json:"forceHttps"`
	PreserveHost    bool     `yaml:"preserve_host" json:"preserveHost"`
	AllowedIPGroups []string `yaml:"allowed_ip_groups,omitempty" json:"allowedIpGroups,omitempty"`
	WebSocket       bool     `yaml:"websocket" json:"websocket"`
	Comment         string   `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type ReverseProxyConfig struct {
	Enabled   bool               `yaml:"enabled" json:"enabled"`
	HTTPPort  int                `yaml:"http_port" json:"httpPort"`
	HTTPSPort int                `yaml:"https_port" json:"httpsPort"`
	Rules     []ReverseProxyRule `yaml:"rules" json:"rules"`
}

type ExplicitProxyConfig struct {
	Enabled           bool     `yaml:"enabled" json:"enabled"`
	ListenPort        int      `yaml:"listen_port" json:"listenPort"`
	RequireAuth       bool     `yaml:"require_auth" json:"requireAuth"`
	AllowedInterfaces []string `yaml:"allowed_interfaces" json:"allowedInterfaces"`
}

type IPSFeed struct {
	ID          string `yaml:"id" json:"id"`
	Name        string `yaml:"name" json:"name"`
	Format      string `yaml:"format" json:"format"` // plain | spamhaus_drop | dshield | tor
	URL         string `yaml:"url" json:"url"`
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

type IPSConfig struct {
	Enabled             bool      `yaml:"enabled" json:"enabled"`
	Mode                string    `yaml:"mode" json:"mode"` // log_only | drop
	UpdateIntervalHours int       `yaml:"update_interval_hours" json:"updateIntervalHours"`
	Feeds               []IPSFeed `yaml:"feeds" json:"feeds"`
	WhitelistCIDRs      []string  `yaml:"whitelist_cidrs" json:"whitelistCidrs"`
	AnomalyProfile      string    `yaml:"anomaly_profile" json:"anomalyProfile"` // off | low | medium | high
}

type MACFilterInterface struct {
	Interface    string   `yaml:"interface" json:"interface"`
	Mode         string   `yaml:"mode" json:"mode"` // disabled | allowlist | denylist
	MACs         []string `yaml:"macs" json:"macs"`
	LinkWithDHCP bool     `yaml:"link_with_dhcp" json:"linkWithDhcp"`
}

type MACFilterConfig struct {
	Interfaces []MACFilterInterface `yaml:"interfaces" json:"interfaces"`
}

type ConnLimitsConfig struct {
	Enabled           bool     `yaml:"enabled" json:"enabled"`
	MaxConnPerHost    int      `yaml:"max_conn_per_host" json:"maxConnPerHost"`
	NewConnRatePerSec int      `yaml:"new_conn_rate_per_sec" json:"newConnRatePerSec"`
	Burst             int      `yaml:"burst" json:"burst"`
	ExemptIPGroups    []string `yaml:"exempt_ip_groups" json:"exemptIpGroups"`
}

type GeoIPConfig struct {
	Enabled   bool     `yaml:"enabled" json:"enabled"`
	Mode      string   `yaml:"mode" json:"mode"` // block | allow_only
	Countries []string `yaml:"countries" json:"countries"`
	Direction string   `yaml:"direction" json:"direction"` // inbound | both
}

type QoSWANLimit struct {
	Interface    string `yaml:"interface" json:"interface"`
	UploadMbps   int    `yaml:"upload_mbps" json:"uploadMbps"`
	DownloadMbps int    `yaml:"download_mbps" json:"downloadMbps"`
}

type QoSRule struct {
	ID             string   `yaml:"id" json:"id"`
	Order          int      `yaml:"order" json:"order"`
	Name           string   `yaml:"name" json:"name"`
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	SourceGroups   []string `yaml:"source_groups" json:"sourceGroups"`
	IPGroups       []string `yaml:"ip_groups" json:"ipGroups"`
	Services       []string `yaml:"services" json:"services"`
	AppIDs         []string `yaml:"app_ids" json:"appIds"`
	Priority       int      `yaml:"priority" json:"priority"` // 1 (highest) .. 4 (lowest)
	GuaranteedKbps int      `yaml:"guaranteed_kbps" json:"guaranteedKbps"`
	CeilingKbps    int      `yaml:"ceiling_kbps" json:"ceilingKbps"`
	PacketMark     uint32   `yaml:"packet_mark,omitempty" json:"packetMark,omitempty"`
	Comment        string   `yaml:"comment,omitempty" json:"comment,omitempty"`
}

type QoSConfig struct {
	Enabled      bool          `yaml:"enabled" json:"enabled"`
	UploadMbps   int           `yaml:"upload_mbps" json:"uploadMbps"`
	DownloadMbps int           `yaml:"download_mbps" json:"downloadMbps"`
	WANLimits    []QoSWANLimit `yaml:"wan_limits" json:"wanLimits"`
	Rules        []QoSRule     `yaml:"rules" json:"rules"`
}

type AccountingConfig struct {
	Enabled           bool   `yaml:"enabled" json:"enabled"`
	ResetDayOfMonth   int    `yaml:"reset_day_of_month" json:"resetDayOfMonth"`     // 1..28
	PollIntervalSec   int    `yaml:"poll_interval_sec" json:"pollIntervalSec"`      // 5..3600
	QuotaAction       string `yaml:"quota_action" json:"quotaAction"`               // throttle | block | log_only
	QuotaThrottleKbps int    `yaml:"quota_throttle_kbps" json:"quotaThrottleKbps"` // e.g. 512
}

// DefaultIPSFeeds returns the 5 built-in IPS threat feeds.
func DefaultIPSFeeds() []IPSFeed {
	return []IPSFeed{
		{
			ID:          "feodo",
			Name:        "Feodo Tracker",
			Format:      "plain",
			URL:         "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
			Enabled:     true,
			Description: "Botnet C2 servers (Emotet/QakBot/Dridex)",
		},
		{
			ID:          "dshield",
			Name:        "DShield Top Attackers",
			Format:      "dshield",
			URL:         "https://feeds.dshield.org/block.txt",
			Enabled:     true,
			Description: "SANS ISC top attacking IPv4 /24 subnets",
		},
		{
			ID:          "compromised",
			Name:        "Emerging Threats Compromised",
			Format:      "plain",
			URL:         "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
			Enabled:     true,
			Description: "Known compromised hosts",
		},
		{
			ID:          "spamhaus_drop",
			Name:        "Spamhaus DROP",
			Format:      "spamhaus_drop",
			URL:         "https://www.spamhaus.org/drop/drop.txt",
			Enabled:     true,
			Description: "Don't Route Or Peer hijacked/allocated malicious netblocks",
		},
		{
			ID:          "tor",
			Name:        "Tor Exit Nodes",
			Format:      "tor",
			URL:         "https://check.torproject.org/torbulkexitlist",
			Enabled:     false,
			Description: "Public Tor exit node IPv4 addresses",
		},
	}
}

// DefaultConfig returns a production-safe starter SMB gateway configuration.
func DefaultConfig() *Config {
	hash, _ := bcrypt.GenerateFromPassword([]byte(InitialAdminAccess()), bcrypt.DefaultCost)
	return &Config{
		Version:        1,
		SetupCompleted: false,
		System: SystemConfig{
			Hostname:          "gatecontrol-gw",
			AdminPort:         27520,
			PortalPort:        17510,
			AllowAdminOnWAN:   false,
			AdminWANWhitelist: []string{},
			SSHEnabled:        false,
			Language:          "ru",
			AdminPasswordHash: string(hash),
			AdminTOTPEnabled:  false,
			DefaultPassword:   true,
		},
		Interfaces: []InterfaceConfig{
			{
				ID:      "if_wan1",
				Name:    "eth0",
				Role:    "wan",
				Mode:    "dhcp",
				MTU:     1500,
				Weight:  100,
				Enabled: true,
				Comment: "Основной канал провайдера (ISP-1)",
			},
			{
				ID:      "if_lan",
				Name:    "eth1",
				Role:    "lan",
				Mode:    "static",
				Address: "192.168.10.1/24",
				MTU:     1500,
				Enabled: true,
				Comment: "Корпоративная локальная сеть",
			},
			{
				ID:      "if_wan2",
				Name:    "eth2",
				Role:    "wan",
				Mode:    "dhcp",
				MTU:     1500,
				Weight:  50,
				Enabled: false,
				Comment: "Резервный канал провайдера (ISP-2 Failover)",
			},
		},
		MultiWAN: MultiWANConfig{
			Enabled: true,
			Mode:    "failover",
			Channels: []MultiWANChannel{
				{
					ID:        "wan1",
					Interface: "eth0",
					Name:      "ISP-1 (Primary)",
					Gateway:   "185.12.44.1",
					Priority:  1,
					Weight:    100,
					Enabled:   true,
				},
				{
					ID:        "wan2",
					Interface: "eth2",
					Name:      "ISP-2 (Backup)",
					Gateway:   "198.51.100.1",
					Priority:  2,
					Weight:    50,
					Enabled:   false,
				},
			},
			ProbeTargets:     []string{"1.1.1.1", "77.88.8.8"},
			IntervalSec:      10,
			FailThreshold:    3,
			RecoverThreshold: 2,
		},
		DHCP: DHCPConfig{
			Enabled: true,
			Pools: []DHCPPool{
				{
					Interface:  "eth1",
					RangeStart: "192.168.10.100",
					RangeEnd:   "192.168.10.220",
					LeaseTime:  "24h",
					Gateway:    "192.168.10.1",
					DNSServers: []string{"192.168.10.1"},
				},
			},
			Reservations: []DHCPReservation{},
		},
		DNS: DNSConfig{
			Enabled:         true,
			UpstreamServers: []string{"1.1.1.1", "77.88.8.8"},
			CacheSize:       2048,
			LocalDomain:     "office.local",
			BlockAdsMalware: true,
			Hosts: []DNSHostEntry{
				{Hostname: "gw.office.local", IP: "192.168.10.1", Comment: "GateControl Gateway"},
			},
			ConditionalForwarders: []DNSConditionalForwarder{},
			NFTSetMappings:        []DNSNFTSetMapping{},
		},
		Users: []User{
			{
				ID:           "usr_ivan",
				Username:     "ivan",
				FullName:     "Иван Петров",
				PasswordHash: string(hash),
				HasPassword:  true,
				Groups:       []string{"grp_staff"},
				Enabled:      true,
				QuotaGB:      50,
			},
			{
				ID:           "usr_sysadmin",
				Username:     "sysadmin",
				FullName:     "Системный администратор",
				PasswordHash: string(hash),
				HasPassword:  true,
				Groups:       []string{"grp_it"},
				Enabled:      true,
				QuotaGB:      0,
			},
		},
		Groups: []Group{
			{ID: "grp_it", Name: "ИТ-отдел", Comment: "Исключения для удалённого доступа и администрирования", QuotaGB: 0},
			{ID: "grp_staff", Name: "Сотрудники", Comment: "Стандартная политика доступа в интернет", QuotaGB: 100},
		},
		CaptivePortal: CaptivePortalConfig{
			Enabled:           false,
			SessionTimeoutMin: 480,
			RedirectURL:       "",
			AllowedHosts:      []string{},
			BrandTitle:        "GateControl Corporate Access",
		},
		Definitions: DefinitionsConfig{
			IPGroups: []IPGroup{
				{ID: "ipgrp_servers", Name: "Серверы", CIDRs: []string{"192.168.10.10-192.168.10.50"}},
				{ID: "ipgrp_admins", Name: "Администраторы", CIDRs: []string{"192.168.10.5"}},
			},
			Services: []ServiceDef{
				{ID: "svc_web", Name: "HTTP/HTTPS", Protocol: "tcp", Ports: "80,443"},
				{ID: "svc_dns", Name: "DNS", Protocol: "tcp_udp", Ports: "53"},
				{ID: "svc_ntp", Name: "NTP", Protocol: "udp", Ports: "123"},
				{ID: "svc_mail", Name: "Mail Services", Protocol: "tcp", Ports: "25,465,587,993,995"},
				{ID: "svc_rdp", Name: "RDP", Protocol: "tcp", Ports: "3389"},
				{ID: "svc_wg", Name: "WireGuard", Protocol: "udp", Ports: "51820"},
				{ID: "svc_ping", Name: "Ping", Protocol: "icmp", Ports: ""},
			},
			URLGroups: []URLGroup{
				{
					ID:   "urlgrp_ads",
					Name: "Ads/banners",
					Entries: []URLGroupEntry{
						{Pattern: "*/ad", Enabled: true},
						{Pattern: "ad.*", Enabled: true},
						{Pattern: "*/ads", Enabled: true},
						{Pattern: "*/banner", Enabled: true},
						{Pattern: "*/popup", Enabled: true},
					},
				},
				{
					ID:   "urlgrp_apple_upd",
					Name: "Apple Updates",
					Entries: []URLGroupEntry{
						{Pattern: "appldnld.apple.com", Enabled: true, Description: "Apple servers for update downloading"},
						{Pattern: "mesu.apple.com", Enabled: true, Description: "Apple servers for update downloading"},
						{Pattern: "sw*.apple.com", Enabled: true, Description: "Apple servers for update downloading"},
					},
				},
				{
					ID:   "urlgrp_ms_upd",
					Name: "Microsoft Updates",
					Entries: []URLGroupEntry{
						{Pattern: "*.update.microsoft.com", Enabled: true, Description: "Microsoft Windows Update"},
						{Pattern: "*.windowsupdate.com", Enabled: true, Description: "Microsoft Windows Update"},
					},
				},
				{
					ID:            "urlgrp_auto_upd",
					Name:          "Automatic Updates",
					ChildGroupIDs: []string{"urlgrp_apple_upd", "urlgrp_ms_upd"},
					Comment:       "Системные обновления ПО",
				},
			},
			TimeIntervals: []TimeInterval{
				{
					ID:        "ti_workhours",
					Name:      "Рабочее время",
					Days:      []string{"mon", "tue", "wed", "thu", "fri"},
					StartTime: "09:00",
					EndTime:   "18:00",
					Comment:   "Будние дни с 09:00 до 18:00",
				},
			},
		},
		Routing: RoutingConfig{
			StaticRoutes: []StaticRoute{},
		},
		Firewall: FirewallConfig{
			DefaultPolicy: "drop",
			Rules:         DefaultFirewallRules(27520, 17510),
		},
		AppControl: AppControlConfig{
			BlockTorrents:       true,
			BlockRemoteDesktop:  true,
			BlockedApps:         []string{"BitTorrent", "AnyDesk", "TeamViewer", "RustDesk", "RuDesktop", "Ammyy", "Radmin"},
			ExemptGroups:        []string{"ИТ-отдел"},
			InspectFirstPackets: true,
			MaxInspectPackets:   8,
			Profiles: []AppControlProfile{
				{
					ID:                 "prof_staff_strict",
					Name:               "Офис: запрет торрентов и удалённого доступа",
					Enabled:            true,
					GroupIDs:           []string{"grp_staff"},
					BlockTorrents:      true,
					BlockRemoteDesktop: true,
					BlockedApps:        []string{"BitTorrent", "AnyDesk", "TeamViewer", "RustDesk", "RuDesktop", "Ammyy", "Radmin"},
					InspectFirstPacket: true,
					Action:             "drop",
				},
			},
		},
		Antivirus: AntivirusConfig{
			MalwareFeedsEnabled:  true,
			ClamAVEnabled:        false,
			ClamAVAddress:        "127.0.0.1:3310",
			ClamAVMaxFileSizeMB:  25,
			ClamAVTimeoutSec:     10,
			ClamAVFailPolicy:     "fail_open",
			SSLInspectionEnabled: false,
			SSLBypassDomains:     []string{"online.sberbank.ru", "gosuslugi.ru", "nalog.gov.ru", "windowsupdate.com", "update.microsoft.com"},
			SSLRootCACommonName:  "GateControl Local Inspection Root CA",
			ProxyHTTPPort:        18080,
			ProxyHTTPSPort:       18081,
			ExemptGroups:         []string{},
		},
		Security: SecurityConfig{
			StealthWAN:            true,
			BlockWANPing:          true,
			PortScanTrap:          true,
			TrapPorts:             []int{22, 23, 445, 3389, 4080, 4081, 8443},
			AutoBanDurationMin:    1440,
			BruteforceMaxAttempts: 5,
			BruteforceWindowSec:   120,
			BogonFilter:           true,
			ThreatFeedsEnabled:    true,
			ThreatFeedURLs: []string{
				"https://www.spamhaus.org/drop/drop.txt",
				"https://iplists.firehol.org/files/firehol_level1.netset",
			},
		},
		VPN: VPNConfig{
			WireGuardEnabled: false,
			WireGuardPort:    51820,
			IPsecEnabled:     false,
			OpenVPNEnabled:   false,
			OpenVPNPort:      1194,
			WireGuard: WireGuardConfig{
				Interfaces: []WireGuardInterface{},
			},
			VLESSOutbounds: []VLESSProfile{},
			VLESSInbound: VLESSInboundConfig{
				Enabled:     false,
				ListenPort:  443,
				Dest:        "www.microsoft.com:443",
				ServerNames: []string{"www.microsoft.com"},
				ShortIDs:    []string{},
				Clients:     []VLESSInboundClient{},
			},
			SmartRouting: SmartRoutingConfig{
				Enabled:         false,
				Mode:            "tproxy",
				TProxyPort:      17893,
				MixedPort:       17890,
				RoutingMark:     666,
				DefaultOutbound: "DIRECT",
				DNSMode:         "fake-ip",
				FakeIPRange:     "198.18.0.1/16",
				DNSListenPort:   1053,
				DNSUpstreams:    []string{"1.1.1.1", "8.8.8.8"},
				SnifferEnabled:  true,
				ControllerAddr:  "127.0.0.1:19090",
				Rules:           []SmartRoutingRule{},
			},
		},
		ContentFilter: ContentFilterConfig{
			Enabled: false,
			Rules:   []ContentFilterRule{},
		},
		ReverseProxy: ReverseProxyConfig{
			Enabled:   false,
			HTTPPort:  80,
			HTTPSPort: 443,
			Rules:     []ReverseProxyRule{},
		},
		ExplicitProxy: ExplicitProxyConfig{
			Enabled:           false,
			ListenPort:        3128,
			RequireAuth:       false,
			AllowedInterfaces: []string{"eth1"},
		},
		IPS: IPSConfig{
			Enabled:             false,
			Mode:                "drop",
			UpdateIntervalHours: 6,
			Feeds:               DefaultIPSFeeds(),
			WhitelistCIDRs:      []string{},
			AnomalyProfile:      "medium",
		},
		MACFilter: MACFilterConfig{
			Interfaces: []MACFilterInterface{},
		},
		ConnLimits: ConnLimitsConfig{
			Enabled:           false,
			MaxConnPerHost:    512,
			NewConnRatePerSec: 100,
			Burst:             200,
			ExemptIPGroups:    []string{},
		},
		GeoIP: GeoIPConfig{
			Enabled:   false,
			Mode:      "block",
			Countries: []string{},
			Direction: "inbound",
		},
		QoS: QoSConfig{
			Enabled:      false,
			UploadMbps:   100,
			DownloadMbps: 100,
			WANLimits:    []QoSWANLimit{},
			Rules:        []QoSRule{},
		},
		Accounting: AccountingConfig{
			Enabled:           false,
			ResetDayOfMonth:   1,
			PollIntervalSec:   30,
			QuotaAction:       "throttle",
			QuotaThrottleKbps: 512,
		},
	}
}

// DefaultFirewallRules returns the safe starter firewall preset:
// open LAN -> WAN, strictly closed WAN -> FIREWALL / WAN -> LAN, and explicit LAN -> FIREWALL management/core services.
func DefaultFirewallRules(adminPort, portalPort int) []FirewallRule {
	if adminPort <= 0 {
		adminPort = 27520
	}
	if portalPort <= 0 {
		portalPort = 17510
	}
	return []FirewallRule{
		{
			ID:          "rule_lan_fw_mgmt",
			Name:        "LAN -> Шлюз (Web UI и Captive Portal)",
			Enabled:     true,
			Order:       1,
			Source:      "LAN",
			Destination: "FIREWALL",
			Service:     fmt.Sprintf("tcp:%d", adminPort),
			Services:    []string{fmt.Sprintf("tcp:%d", adminPort), fmt.Sprintf("tcp:%d", portalPort)},
			Action:      "allow",
			NAT:         "none",
			Log:         false,
			Comment:     "Доступ к панели администратора и Captive Portal только из LAN",
		},
		{
			ID:          "rule_lan_fw_core",
			Name:        "LAN -> Шлюз (DNS, DHCP, ICMP)",
			Enabled:     true,
			Order:       2,
			Source:      "LAN",
			Destination: "FIREWALL",
			Service:     "DNS",
			Services:    []string{"DNS", "udp:67", "Ping"},
			Action:      "allow",
			NAT:         "none",
			Log:         false,
			Comment:     "Базовые сетевые сервисы шлюза для локальной сети",
		},
		{
			ID:          "rule_fw_default_deny",
			Name:        "Запретить прочий доступ к шлюзу",
			Enabled:     true,
			Order:       3,
			Source:      "any",
			Destination: "FIREWALL",
			Service:     "any",
			Action:      "drop",
			NAT:         "none",
			Log:         true,
			Comment:     "Строгая изоляция шлюза со стороны WAN и неразрешённых портов LAN",
		},
		{
			ID:          "rule_lan_wan_allow",
			Name:        "LAN -> WAN (Доступ в интернет)",
			Enabled:     true,
			Order:       4,
			Source:      "LAN",
			Destination: "WAN",
			Service:     "any",
			Action:      "allow",
			NAT:         "masquerade",
			Log:         false,
			Comment:     "Нормально открытый выход локальной сети в интернет через NAT",
		},
		{
			ID:          "rule_wan_lan_deny",
			Name:        "WAN -> LAN (Запрет входящих)",
			Enabled:     true,
			Order:       5,
			Source:      "WAN",
			Destination: "LAN",
			Service:     "any",
			Action:      "drop",
			NAT:         "none",
			Log:         true,
			Comment:     "Блокировка неинициированного входящего трафика из интернета",
		},
		{
			ID:          "rule_default_deny",
			Name:        "Запретить весь прочий трафик",
			Enabled:     true,
			Order:       99,
			Source:      "any",
			Destination: "any",
			Service:     "any",
			Action:      "drop",
			NAT:         "none",
			Log:         true,
			Comment:     "Финальное правило по умолчанию (Implicit Deny)",
		},
	}
}

// Validate checks configuration invariants before applying or saving.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.System.Hostname) == "" {
		return fmt.Errorf("system.hostname cannot be empty")
	}
	if err := security.ValidateManagementPort(c.System.AdminPort); err != nil {
		return fmt.Errorf("adminPort: %w", err)
	}
	if err := security.ValidateManagementPort(c.System.PortalPort); err != nil {
		return fmt.Errorf("portalPort: %w", err)
	}
	if c.System.AdminPort == c.System.PortalPort {
		return fmt.Errorf("adminPort and portalPort must be different (%d)", c.System.AdminPort)
	}
	for _, cidr := range c.System.AdminWANWhitelist {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			if net.ParseIP(cidr) == nil {
				return fmt.Errorf("invalid adminWanWhitelist entry %q", cidr)
			}
		}
	}
	seenIfaces := make(map[string]bool)
	for _, iface := range c.Interfaces {
		if iface.Name == "" {
			return fmt.Errorf("interface name cannot be empty")
		}
		if seenIfaces[iface.Name] {
			return fmt.Errorf("duplicate interface name %q", iface.Name)
		}
		seenIfaces[iface.Name] = true
		if iface.Mode == "static" && iface.Enabled {
			if _, _, err := net.ParseCIDR(iface.Address); err != nil {
				return fmt.Errorf("interface %s: invalid static CIDR %q", iface.Name, iface.Address)
			}
		}
	}
	for _, r := range c.Firewall.Rules {
		switch r.Action {
		case "allow", "drop", "reject":
		default:
			return fmt.Errorf("rule %q: invalid action %q", r.Name, r.Action)
		}
		switch r.NAT {
		case "", "none", "masquerade", "snat", "dnat":
		default:
			return fmt.Errorf("rule %q: invalid nat %q", r.Name, r.NAT)
		}
	}
	seenUsers := make(map[string]bool)
	for _, u := range c.Users {
		uname := strings.ToLower(strings.TrimSpace(u.Username))
		if uname == "" {
			return fmt.Errorf("user username cannot be empty")
		}
		if seenUsers[uname] {
			return fmt.Errorf("duplicate username %q", u.Username)
		}
		seenUsers[uname] = true
	}
	seenGroups := make(map[string]bool)
	for _, g := range c.Groups {
		gid := strings.TrimSpace(g.ID)
		if gid == "" {
			return fmt.Errorf("group id cannot be empty")
		}
		if seenGroups[gid] {
			return fmt.Errorf("duplicate group id %q", g.ID)
		}
		seenGroups[gid] = true
	}
	for _, host := range c.CaptivePortal.AllowedHosts {
		if _, _, err := net.ParseCIDR(host); err != nil {
			if net.ParseIP(host) == nil {
				return fmt.Errorf("invalid captivePortal.allowedHosts entry %q", host)
			}
		}
	}
	switch c.Antivirus.ClamAVFailPolicy {
	case "", "fail_open", "fail_closed":
	default:
		return fmt.Errorf("invalid antivirus.clamavFailPolicy %q", c.Antivirus.ClamAVFailPolicy)
	}
	if err := validateProxyPorts(c.Antivirus.ProxyHTTPPort, c.Antivirus.ProxyHTTPSPort); err != nil {
		return err
	}
	for _, p := range c.AppControl.Profiles {
		switch p.Action {
		case "", "drop", "reject", "log_only":
		default:
			return fmt.Errorf("appControl profile %q: invalid action %q", p.Name, p.Action)
		}
	}
	if err := validateDefinitionsAndRouting(c); err != nil {
		return err
	}
	if err := validateNetServices(c); err != nil {
		return err
	}
	if err := validateVPN(c); err != nil {
		return err
	}
	if err := validateProxyServices(c); err != nil {
		return err
	}
	if err := validateIPSAndNetProtection(c); err != nil {
		return err
	}
	if err := validateQoSAndAccounting(c); err != nil {
		return err
	}
	return nil
}

func validateDefinitionsAndRouting(c *Config) error {
	for _, g := range c.Definitions.IPGroups {
		if strings.TrimSpace(g.ID) == "" || strings.TrimSpace(g.Name) == "" {
			return fmt.Errorf("ipGroup id and name cannot be empty")
		}
		for _, item := range g.CIDRs {
			if !isValidIPOrCIDROrRange(item) {
				return fmt.Errorf("ipGroup %q: invalid IP/CIDR/range %q", g.Name, item)
			}
		}
	}
	for _, ug := range c.Definitions.URLGroups {
		if strings.TrimSpace(ug.ID) == "" || strings.TrimSpace(ug.Name) == "" {
			return fmt.Errorf("urlGroup id and name cannot be empty")
		}
	}
	for _, ti := range c.Definitions.TimeIntervals {
		if strings.TrimSpace(ti.ID) == "" || strings.TrimSpace(ti.Name) == "" {
			return fmt.Errorf("timeInterval id and name cannot be empty")
		}
		if !isValidHHMM(ti.StartTime) || !isValidHHMM(ti.EndTime) {
			return fmt.Errorf("timeInterval %q: invalid HH:MM time (%q - %q)", ti.Name, ti.StartTime, ti.EndTime)
		}
	}
	for _, rt := range c.Routing.StaticRoutes {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(rt.Network)); err != nil {
			return fmt.Errorf("staticRoute %q: invalid network CIDR %q", rt.Name, rt.Network)
		}
		if gw := strings.TrimSpace(rt.Gateway); gw != "" && net.ParseIP(gw) == nil {
			return fmt.Errorf("staticRoute %q: invalid gateway IP %q", rt.Name, rt.Gateway)
		}
	}
	return nil
}

func isValidIPOrCIDROrRange(s string) bool {
	v := strings.TrimSpace(s)
	if v == "" {
		return false
	}
	if strings.Contains(v, "-") {
		parts := strings.SplitN(v, "-", 2)
		return net.ParseIP(strings.TrimSpace(parts[0])) != nil && net.ParseIP(strings.TrimSpace(parts[1])) != nil
	}
	if _, _, err := net.ParseCIDR(v); err == nil {
		return true
	}
	return net.ParseIP(v) != nil
}

func isValidHHMM(s string) bool {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return false
	}
	var h, m int
	if _, err := fmt.Sscanf(s, "%02d:%02d", &h, &m); err != nil {
		return false
	}
	return h >= 0 && h <= 23 && m >= 0 && m <= 59
}

// Clone returns a deep-enough copy of Config via YAML/struct value copy for safe transactions.
func (c *Config) Clone() *Config {
	cp := *c
	cp.System.AdminWANWhitelist = append([]string(nil), c.System.AdminWANWhitelist...)
	cp.Interfaces = append([]InterfaceConfig(nil), c.Interfaces...)
	cp.MultiWAN.Channels = append([]MultiWANChannel(nil), c.MultiWAN.Channels...)
	cp.MultiWAN.ProbeTargets = append([]string(nil), c.MultiWAN.ProbeTargets...)
	cp.DHCP.Pools = make([]DHCPPool, len(c.DHCP.Pools))
	for i, p := range c.DHCP.Pools {
		p.DNSServers = append([]string(nil), p.DNSServers...)
		cp.DHCP.Pools[i] = p
	}
	cp.DHCP.Reservations = append([]DHCPReservation(nil), c.DHCP.Reservations...)
	cp.DNS.UpstreamServers = append([]string(nil), c.DNS.UpstreamServers...)
	cp.DNS.Hosts = append([]DNSHostEntry(nil), c.DNS.Hosts...)
	cp.DNS.ConditionalForwarders = append([]DNSConditionalForwarder(nil), c.DNS.ConditionalForwarders...)
	cp.DNS.NFTSetMappings = append([]DNSNFTSetMapping(nil), c.DNS.NFTSetMappings...)
	cp.Users = make([]User, len(c.Users))
	for i, u := range c.Users {
		u.Groups = append([]string(nil), u.Groups...)
		u.HasPassword = u.PasswordHash != ""
		cp.Users[i] = u
	}
	cp.Groups = append([]Group(nil), c.Groups...)
	cp.CaptivePortal.AllowedHosts = append([]string(nil), c.CaptivePortal.AllowedHosts...)
	cp.Definitions.IPGroups = make([]IPGroup, len(c.Definitions.IPGroups))
	for i, g := range c.Definitions.IPGroups {
		g.CIDRs = append([]string(nil), g.CIDRs...)
		cp.Definitions.IPGroups[i] = g
	}
	cp.Definitions.Services = append([]ServiceDef(nil), c.Definitions.Services...)
	cp.Definitions.DomainLists = make([]DomainList, len(c.Definitions.DomainLists))
	for i, d := range c.Definitions.DomainLists {
		d.Domains = append([]string(nil), d.Domains...)
		cp.Definitions.DomainLists[i] = d
	}
	cp.Definitions.URLGroups = make([]URLGroup, len(c.Definitions.URLGroups))
	for i, ug := range c.Definitions.URLGroups {
		ug.Entries = append([]URLGroupEntry(nil), ug.Entries...)
		ug.ChildGroupIDs = append([]string(nil), ug.ChildGroupIDs...)
		cp.Definitions.URLGroups[i] = ug
	}
	cp.Definitions.TimeIntervals = make([]TimeInterval, len(c.Definitions.TimeIntervals))
	for i, ti := range c.Definitions.TimeIntervals {
		ti.Days = append([]string(nil), ti.Days...)
		cp.Definitions.TimeIntervals[i] = ti
	}
	cp.Definitions.SSLCertificates = make([]SSLCertificateMeta, len(c.Definitions.SSLCertificates))
	for i, cert := range c.Definitions.SSLCertificates {
		cert.Domains = append([]string(nil), cert.Domains...)
		cp.Definitions.SSLCertificates[i] = cert
	}
	cp.Routing.StaticRoutes = append([]StaticRoute(nil), c.Routing.StaticRoutes...)
	cp.Firewall.Rules = make([]FirewallRule, len(c.Firewall.Rules))
	for i, r := range c.Firewall.Rules {
		r.Sources = append([]string(nil), r.Sources...)
		r.Destinations = append([]string(nil), r.Destinations...)
		r.Services = append([]string(nil), r.Services...)
		cp.Firewall.Rules[i] = r
	}
	cp.Security.TrapPorts = append([]int(nil), c.Security.TrapPorts...)
	cp.Security.ThreatFeedURLs = append([]string(nil), c.Security.ThreatFeedURLs...)
	cp.AppControl.BlockedApps = append([]string(nil), c.AppControl.BlockedApps...)
	cp.AppControl.ExemptGroups = append([]string(nil), c.AppControl.ExemptGroups...)
	cp.AppControl.Profiles = make([]AppControlProfile, len(c.AppControl.Profiles))
	for i, p := range c.AppControl.Profiles {
		p.GroupIDs = append([]string(nil), p.GroupIDs...)
		p.BlockedApps = append([]string(nil), p.BlockedApps...)
		cp.AppControl.Profiles[i] = p
	}
	cp.Antivirus.SSLBypassDomains = append([]string(nil), c.Antivirus.SSLBypassDomains...)
	cp.Antivirus.ExemptGroups = append([]string(nil), c.Antivirus.ExemptGroups...)

	wgIfaces := make([]WireGuardInterface, len(c.VPN.WireGuard.Interfaces))
	for i, w := range c.VPN.WireGuard.Interfaces {
		w.DNS = append([]string(nil), w.DNS...)
		w.HasPrivateKey = w.PrivateKey != ""
		peers := make([]WireGuardPeer, len(w.Peers))
		for j, p := range w.Peers {
			p.AllowedIPs = append([]string(nil), p.AllowedIPs...)
			p.HasPrivateKey = p.PrivateKey != ""
			p.HasPresharedKey = p.PresharedKey != ""
			peers[j] = p
		}
		w.Peers = peers
		wgIfaces[i] = w
	}
	cp.VPN.WireGuard.Interfaces = wgIfaces
	cp.VPN.VLESSOutbounds = append([]VLESSProfile(nil), c.VPN.VLESSOutbounds...)
	cp.VPN.VLESSInbound.ServerNames = append([]string(nil), c.VPN.VLESSInbound.ServerNames...)
	cp.VPN.VLESSInbound.ShortIDs = append([]string(nil), c.VPN.VLESSInbound.ShortIDs...)
	cp.VPN.VLESSInbound.Clients = append([]VLESSInboundClient(nil), c.VPN.VLESSInbound.Clients...)
	cp.VPN.VLESSInbound.HasPrivateKey = c.VPN.VLESSInbound.PrivateKey != ""
	cp.VPN.SmartRouting.DNSUpstreams = append([]string(nil), c.VPN.SmartRouting.DNSUpstreams...)
	cp.VPN.SmartRouting.Rules = append([]SmartRoutingRule(nil), c.VPN.SmartRouting.Rules...)

	cp.ContentFilter.Rules = make([]ContentFilterRule, len(c.ContentFilter.Rules))
	for i, r := range c.ContentFilter.Rules {
		r.SourceGroups = append([]string(nil), r.SourceGroups...)
		r.Users = append([]string(nil), r.Users...)
		r.URLGroupIDs = append([]string(nil), r.URLGroupIDs...)
		r.URLPatterns = append([]string(nil), r.URLPatterns...)
		r.AppIDs = append([]string(nil), r.AppIDs...)
		r.BlockedMIMEs = append([]string(nil), r.BlockedMIMEs...)
		r.BlockedExtensions = append([]string(nil), r.BlockedExtensions...)
		cp.ContentFilter.Rules[i] = r
	}
	cp.ReverseProxy.Rules = make([]ReverseProxyRule, len(c.ReverseProxy.Rules))
	for i, r := range c.ReverseProxy.Rules {
		r.AllowedIPGroups = append([]string(nil), r.AllowedIPGroups...)
		cp.ReverseProxy.Rules[i] = r
	}
	cp.ExplicitProxy.AllowedInterfaces = append([]string(nil), c.ExplicitProxy.AllowedInterfaces...)
	cp.IPS.Feeds = append([]IPSFeed(nil), c.IPS.Feeds...)
	cp.IPS.WhitelistCIDRs = append([]string(nil), c.IPS.WhitelistCIDRs...)
	cp.MACFilter.Interfaces = make([]MACFilterInterface, len(c.MACFilter.Interfaces))
	for i, mf := range c.MACFilter.Interfaces {
		mf.MACs = append([]string(nil), mf.MACs...)
		cp.MACFilter.Interfaces[i] = mf
	}
	cp.ConnLimits.ExemptIPGroups = append([]string(nil), c.ConnLimits.ExemptIPGroups...)
	cp.GeoIP.Countries = append([]string(nil), c.GeoIP.Countries...)
	cp.QoS.WANLimits = append([]QoSWANLimit(nil), c.QoS.WANLimits...)
	cp.QoS.Rules = make([]QoSRule, len(c.QoS.Rules))
	for i, r := range c.QoS.Rules {
		r.SourceGroups = append([]string(nil), r.SourceGroups...)
		r.IPGroups = append([]string(nil), r.IPGroups...)
		r.Services = append([]string(nil), r.Services...)
		r.AppIDs = append([]string(nil), r.AppIDs...)
		cp.QoS.Rules[i] = r
	}
	return &cp
}

func validateProxyPorts(httpPort, httpsPort int) error {
	if httpPort != 0 && (httpPort < 1024 || httpPort > 65535) {
		return fmt.Errorf("antivirus.proxyHttpPort %d must be in [1024, 65535]", httpPort)
	}
	if httpsPort != 0 && (httpsPort < 1024 || httpsPort > 65535) {
		return fmt.Errorf("antivirus.proxyHttpsPort %d must be in [1024, 65535]", httpsPort)
	}
	if httpPort != 0 && httpsPort != 0 && httpPort == httpsPort {
		return fmt.Errorf("antivirus.proxyHttpPort and proxyHttpsPort must be different (%d)", httpPort)
	}
	return nil
}

func validateVPN(c *Config) error {
	seenWG := make(map[string]bool)
	for _, wg := range c.VPN.WireGuard.Interfaces {
		name := strings.TrimSpace(wg.Name)
		if name == "" {
			return fmt.Errorf("wireguard interface name cannot be empty")
		}
		if seenWG[name] {
			return fmt.Errorf("duplicate wireguard interface name %q", wg.Name)
		}
		seenWG[name] = true
		if wg.ListenPort < 1 || wg.ListenPort > 65535 {
			return fmt.Errorf("wireguard %s: listenPort %d must be in [1, 65535]", wg.Name, wg.ListenPort)
		}
		if _, _, err := net.ParseCIDR(strings.TrimSpace(wg.Address)); err != nil {
			return fmt.Errorf("wireguard %s: invalid address CIDR %q", wg.Name, wg.Address)
		}
		for _, p := range wg.Peers {
			if strings.TrimSpace(p.PublicKey) == "" {
				return fmt.Errorf("wireguard %s peer %q: publicKey cannot be empty", wg.Name, p.Name)
			}
			for _, cidr := range p.AllowedIPs {
				if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
					return fmt.Errorf("wireguard %s peer %q: invalid allowedIP CIDR %q", wg.Name, p.Name, cidr)
				}
			}
			if p.PersistentKeepalive < 0 {
				return fmt.Errorf("wireguard %s peer %q: persistentKeepalive cannot be negative", wg.Name, p.Name)
			}
		}
	}

	for _, v := range c.VPN.VLESSOutbounds {
		if strings.TrimSpace(v.Name) == "" {
			return fmt.Errorf("vless outbound name cannot be empty")
		}
		if strings.TrimSpace(v.Server) == "" {
			return fmt.Errorf("vless %q: server cannot be empty", v.Name)
		}
		if v.Port < 1 || v.Port > 65535 {
			return fmt.Errorf("vless %q: port %d must be in [1, 65535]", v.Name, v.Port)
		}
		if strings.TrimSpace(v.UUID) == "" {
			return fmt.Errorf("vless %q: uuid cannot be empty", v.Name)
		}
		if strings.TrimSpace(v.PublicKey) == "" {
			return fmt.Errorf("vless %q: publicKey cannot be empty", v.Name)
		}
	}

	if err := validateVLESSInbound(c); err != nil {
		return err
	}

	sr := c.VPN.SmartRouting
	switch sr.Mode {
	case "", "tproxy", "tun":
	default:
		return fmt.Errorf("smartRouting.mode %q must be tproxy or tun", sr.Mode)
	}
	switch sr.DNSMode {
	case "", "fake-ip", "redir-host":
	default:
		return fmt.Errorf("smartRouting.dnsMode %q must be fake-ip or redir-host", sr.DNSMode)
	}
	if sr.TProxyPort != 0 {
		if sr.TProxyPort < 1024 || sr.TProxyPort > 65535 {
			return fmt.Errorf("smartRouting.tproxyPort %d must be in [1024, 65535]", sr.TProxyPort)
		}
		if sr.TProxyPort == c.System.AdminPort || sr.TProxyPort == c.System.PortalPort {
			return fmt.Errorf("smartRouting.tproxyPort %d collides with management port", sr.TProxyPort)
		}
	}
	if sr.RoutingMark < 0 {
		return fmt.Errorf("smartRouting.routingMark cannot be negative")
	}
	if strings.TrimSpace(sr.FakeIPRange) != "" {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(sr.FakeIPRange)); err != nil {
			return fmt.Errorf("smartRouting.fakeIpRange %q is invalid CIDR", sr.FakeIPRange)
		}
	}
	for _, r := range sr.Rules {
		switch r.MatchType {
		case "url_group", "ip_group", "domain_suffix", "domain_keyword", "ip_cidr", "geoip":
		default:
			return fmt.Errorf("smartRouting rule %q: invalid matchType %q", r.Name, r.MatchType)
		}
		if strings.TrimSpace(r.Target) == "" {
			return fmt.Errorf("smartRouting rule %q: target cannot be empty", r.Name)
		}
	}
	return nil
}

func validateVLESSInbound(c *Config) error {
	inb := c.VPN.VLESSInbound
	if inb.ListenPort != 0 {
		if inb.ListenPort < 1 || inb.ListenPort > 65535 {
			return fmt.Errorf("vlessInbound.listenPort %d must be in [1, 65535]", inb.ListenPort)
		}
		if inb.ListenPort == c.System.AdminPort || inb.ListenPort == c.System.PortalPort {
			return fmt.Errorf("vlessInbound.listenPort %d collides with management port", inb.ListenPort)
		}
		if c.VPN.SmartRouting.Enabled && inb.Enabled && c.VPN.SmartRouting.TProxyPort > 0 && inb.ListenPort == c.VPN.SmartRouting.TProxyPort {
			return fmt.Errorf("vlessInbound.listenPort %d collides with smartRouting.tproxyPort", inb.ListenPort)
		}
	}
	if inb.Enabled {
		if inb.ListenPort < 1 || inb.ListenPort > 65535 {
			return fmt.Errorf("vlessInbound.listenPort %d must be in [1, 65535]", inb.ListenPort)
		}
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(inb.Dest))
		if err != nil || strings.TrimSpace(host) == "" {
			return fmt.Errorf("vlessInbound.dest %q must be host:port", inb.Dest)
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("vlessInbound.dest %q has invalid port", inb.Dest)
		}
		hasSNI := false
		for _, s := range inb.ServerNames {
			if strings.TrimSpace(s) != "" {
				hasSNI = true
				break
			}
		}
		if !hasSNI {
			return fmt.Errorf("vlessInbound.serverNames cannot be empty when enabled")
		}
		if strings.TrimSpace(inb.PublicKey) == "" {
			return fmt.Errorf("vlessInbound.publicKey cannot be empty when enabled")
		}
	}
	for _, sid := range inb.ShortIDs {
		s := strings.TrimSpace(sid)
		if s == "" {
			continue
		}
		if len(s) < 2 || len(s) > 16 || len(s)%2 != 0 {
			return fmt.Errorf("vlessInbound.shortIds entry %q must be even-length hex (2..16 chars)", sid)
		}
		if _, err := hex.DecodeString(s); err != nil {
			return fmt.Errorf("vlessInbound.shortIds entry %q is invalid hex", sid)
		}
	}
	seenUUIDs := make(map[string]bool, len(inb.Clients))
	for _, cl := range inb.Clients {
		if strings.TrimSpace(cl.Name) == "" {
			return fmt.Errorf("vlessInbound client name cannot be empty")
		}
		uid := strings.ToLower(strings.TrimSpace(cl.UUID))
		if uid == "" {
			return fmt.Errorf("vlessInbound client %q: uuid cannot be empty", cl.Name)
		}
		if seenUUIDs[uid] {
			return fmt.Errorf("vlessInbound duplicate client uuid %q", cl.UUID)
		}
		seenUUIDs[uid] = true
	}
	return nil
}

func validateNetServices(c *Config) error {
	if err := validateDHCP(c); err != nil {
		return err
	}
	if err := validateDNS(c); err != nil {
		return err
	}
	return validateMultiWAN(c)
}

func validateDHCP(c *Config) error {
	ifaceRoles := make(map[string]string, len(c.Interfaces))
	for _, iface := range c.Interfaces {
		ifaceRoles[strings.TrimSpace(iface.Name)] = iface.Role
	}
	for _, p := range c.DHCP.Pools {
		ifName := strings.TrimSpace(p.Interface)
		if ifName == "" {
			return fmt.Errorf("dhcp pool interface cannot be empty")
		}
		if c.DHCP.Enabled && ifaceRoles[ifName] == "wan" {
			return fmt.Errorf("dhcp pool cannot be bound to WAN interface %q", ifName)
		}
		startIP := net.ParseIP(strings.TrimSpace(p.RangeStart)).To4()
		endIP := net.ParseIP(strings.TrimSpace(p.RangeEnd)).To4()
		if startIP == nil || endIP == nil {
			return fmt.Errorf("dhcp pool %s: invalid IPv4 range %q - %q", ifName, p.RangeStart, p.RangeEnd)
		}
		if ipv4Uint32(startIP) > ipv4Uint32(endIP) {
			return fmt.Errorf("dhcp pool %s: rangeStart %s must be <= rangeEnd %s", ifName, p.RangeStart, p.RangeEnd)
		}
		if gw := strings.TrimSpace(p.Gateway); gw != "" && net.ParseIP(gw).To4() == nil {
			return fmt.Errorf("dhcp pool %s: invalid gateway IPv4 %q", ifName, p.Gateway)
		}
		for _, dns := range p.DNSServers {
			if net.ParseIP(strings.TrimSpace(dns)).To4() == nil {
				return fmt.Errorf("dhcp pool %s: invalid DNS server IPv4 %q", ifName, dns)
			}
		}
		if !isValidLeaseTime(p.LeaseTime) {
			return fmt.Errorf("dhcp pool %s: invalid leaseTime %q", ifName, p.LeaseTime)
		}
	}
	seenMAC := make(map[string]bool, len(c.DHCP.Reservations))
	seenIP := make(map[string]bool, len(c.DHCP.Reservations))
	for _, r := range c.DHCP.Reservations {
		hw, err := net.ParseMAC(strings.TrimSpace(r.MAC))
		if err != nil {
			return fmt.Errorf("dhcp reservation: invalid MAC %q", r.MAC)
		}
		macKey := strings.ToLower(hw.String())
		if seenMAC[macKey] {
			return fmt.Errorf("dhcp reservation: duplicate MAC %q", r.MAC)
		}
		seenMAC[macKey] = true

		ip := net.ParseIP(strings.TrimSpace(r.IP)).To4()
		if ip == nil {
			return fmt.Errorf("dhcp reservation %s: invalid IPv4 %q", r.MAC, r.IP)
		}
		ipKey := ip.String()
		if seenIP[ipKey] {
			return fmt.Errorf("dhcp reservation: duplicate IP %q", r.IP)
		}
		seenIP[ipKey] = true
	}
	return nil
}

func validateDNS(c *Config) error {
	if c.DNS.CacheSize < 0 || c.DNS.CacheSize > 100000 {
		return fmt.Errorf("dns.cacheSize %d must be in [0, 100000]", c.DNS.CacheSize)
	}
	for _, u := range c.DNS.UpstreamServers {
		if !isValidDNSUpstream(u) {
			return fmt.Errorf("dns.upstreamServers: invalid upstream %q", u)
		}
	}
	for _, h := range c.DNS.Hosts {
		host := strings.TrimSpace(h.Hostname)
		if host == "" || strings.ContainsAny(host, " \t\r\n/") {
			return fmt.Errorf("dns.hosts: invalid hostname %q", h.Hostname)
		}
		if net.ParseIP(strings.TrimSpace(h.IP)) == nil {
			return fmt.Errorf("dns.hosts %s: invalid IP %q", host, h.IP)
		}
	}
	for _, cf := range c.DNS.ConditionalForwarders {
		dom := strings.TrimSpace(cf.Domain)
		if dom == "" || strings.ContainsAny(dom, " \t\r\n/") {
			return fmt.Errorf("dns.conditionalForwarders: invalid domain %q", cf.Domain)
		}
		if !isValidDNSUpstream(cf.UpstreamIP) {
			return fmt.Errorf("dns.conditionalForwarders %s: invalid upstreamIp %q", dom, cf.UpstreamIP)
		}
	}
	for _, m := range c.DNS.NFTSetMappings {
		dom := strings.TrimSpace(m.Domain)
		if dom == "" || strings.ContainsAny(dom, " \t\r\n/") {
			return fmt.Errorf("dns.nftsetMappings: invalid domain %q", m.Domain)
		}
		if !isValidNFTSetName(m.SetName) {
			return fmt.Errorf("dns.nftsetMappings %s: invalid setName %q", dom, m.SetName)
		}
	}
	return nil
}

func validateMultiWAN(c *Config) error {
	switch c.MultiWAN.Mode {
	case "", "failover", "load_balance":
	default:
		return fmt.Errorf("multiWan.mode %q must be failover or load_balance", c.MultiWAN.Mode)
	}
	if c.MultiWAN.IntervalSec < 0 {
		return fmt.Errorf("multiWan.probeIntervalSec cannot be negative")
	}
	if c.MultiWAN.FailThreshold < 0 {
		return fmt.Errorf("multiWan.failThreshold cannot be negative")
	}
	if c.MultiWAN.RecoverThreshold < 0 {
		return fmt.Errorf("multiWan.recoverThreshold cannot be negative")
	}
	seenIf := make(map[string]bool, len(c.MultiWAN.Channels))
	for _, ch := range c.MultiWAN.Channels {
		ifName := strings.TrimSpace(ch.Interface)
		if ifName == "" {
			return fmt.Errorf("multiWan channel interface cannot be empty")
		}
		if seenIf[ifName] {
			return fmt.Errorf("multiWan duplicate channel interface %q", ch.Interface)
		}
		seenIf[ifName] = true
		if gw := strings.TrimSpace(ch.Gateway); gw != "" && net.ParseIP(gw).To4() == nil {
			return fmt.Errorf("multiWan channel %s: invalid gateway IPv4 %q", ifName, ch.Gateway)
		}
		if ch.Priority < 0 {
			return fmt.Errorf("multiWan channel %s: priority cannot be negative", ifName)
		}
		if ch.Weight < 0 {
			return fmt.Errorf("multiWan channel %s: weight cannot be negative", ifName)
		}
	}
	return nil
}

func ipv4Uint32(ip net.IP) uint32 {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0
	}
	return (uint32(ip4[0]) << 24) | (uint32(ip4[1]) << 16) | (uint32(ip4[2]) << 8) | uint32(ip4[3])
}

func isValidLeaseTime(s string) bool {
	v := strings.ToLower(strings.TrimSpace(s))
	if v == "" || v == "infinite" {
		return true
	}
	if len(v) < 2 {
		return false
	}
	unit := v[len(v)-1]
	switch unit {
	case 's', 'm', 'h', 'd':
	default:
		return false
	}
	n, err := strconv.Atoi(v[:len(v)-1])
	return err == nil && n > 0
}

func isValidDNSUpstream(s string) bool {
	v := strings.TrimSpace(s)
	if v == "" {
		return false
	}
	if net.ParseIP(v) != nil {
		return true
	}
	sep := ":"
	if strings.Contains(v, "#") {
		sep = "#"
	}
	parts := strings.Split(v, sep)
	if len(parts) != 2 {
		return false
	}
	if net.ParseIP(strings.TrimSpace(parts[0])) == nil {
		return false
	}
	p, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	return err == nil && p >= 1 && p <= 65535
}

func isValidNFTSetName(s string) bool {
	v := strings.TrimSpace(s)
	if v == "" || len(v) > 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func validateProxyServices(c *Config) error {
	for _, r := range c.ContentFilter.Rules {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("contentFilter rule name cannot be empty")
		}
		switch r.Action {
		case "allow", "deny", "log_only":
		default:
			return fmt.Errorf("contentFilter rule %q: invalid action %q", r.Name, r.Action)
		}
		if redir := strings.TrimSpace(r.RedirectURL); redir != "" {
			u, err := url.Parse(redir)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
				return fmt.Errorf("contentFilter rule %q: invalid redirectUrl %q", r.Name, r.RedirectURL)
			}
		}
	}

	tproxyPort := c.VPN.SmartRouting.TProxyPort
	if tproxyPort <= 0 {
		tproxyPort = 17893
	}
	avHTTP := c.Antivirus.ProxyHTTPPort
	if avHTTP <= 0 {
		avHTTP = 18080
	}
	avHTTPS := c.Antivirus.ProxyHTTPSPort
	if avHTTPS <= 0 {
		avHTTPS = 18081
	}

	checkBasePortConflict := func(field string, port int) error {
		if port < 0 || port > 65535 {
			return fmt.Errorf("%s %d must be in [0, 65535]", field, port)
		}
		if port == 0 {
			return nil
		}
		if port == c.System.AdminPort || port == c.System.PortalPort {
			return fmt.Errorf("%s %d collides with management port", field, port)
		}
		if port == tproxyPort {
			return fmt.Errorf("%s %d collides with smartRouting.tproxyPort", field, port)
		}
		if port == avHTTP || port == avHTTPS {
			return fmt.Errorf("%s %d collides with antivirus proxy port", field, port)
		}
		return nil
	}

	rp := c.ReverseProxy
	if err := checkBasePortConflict("reverseProxy.httpPort", rp.HTTPPort); err != nil {
		return err
	}
	if err := checkBasePortConflict("reverseProxy.httpsPort", rp.HTTPSPort); err != nil {
		return err
	}
	if rp.HTTPPort > 0 && rp.HTTPSPort > 0 && rp.HTTPPort == rp.HTTPSPort {
		return fmt.Errorf("reverseProxy.httpPort and httpsPort must be different (%d)", rp.HTTPPort)
	}
	if rp.Enabled && c.VPN.VLESSInbound.Enabled && c.VPN.VLESSInbound.ListenPort > 0 {
		if rp.HTTPPort == c.VPN.VLESSInbound.ListenPort || rp.HTTPSPort == c.VPN.VLESSInbound.ListenPort {
			return fmt.Errorf("reverseProxy port collides with vlessInbound.listenPort %d", c.VPN.VLESSInbound.ListenPort)
		}
	}

	certIDs := make(map[string]bool, len(c.Definitions.SSLCertificates))
	for _, cert := range c.Definitions.SSLCertificates {
		certIDs[strings.TrimSpace(cert.ID)] = true
	}
	for _, r := range rp.Rules {
		host := strings.TrimSpace(r.Host)
		if host == "" || strings.ContainsAny(host, " \t\r\n/") {
			return fmt.Errorf("reverseProxy rule %q: invalid host %q", r.Name, r.Host)
		}
		u, err := url.Parse(strings.TrimSpace(r.UpstreamURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
			return fmt.Errorf("reverseProxy rule %q: invalid upstreamUrl %q", r.Name, r.UpstreamURL)
		}
		if cid := strings.TrimSpace(r.CertID); cid != "" {
			if !isValidCertRef(cid) {
				return fmt.Errorf("reverseProxy rule %q: invalid certId %q", r.Name, r.CertID)
			}
			if !certIDs[cid] {
				return fmt.Errorf("reverseProxy rule %q: unknown certId %q", r.Name, r.CertID)
			}
		}
	}

	ep := c.ExplicitProxy
	if err := checkBasePortConflict("explicitProxy.listenPort", ep.ListenPort); err != nil {
		return err
	}
	if ep.Enabled && c.VPN.VLESSInbound.Enabled && c.VPN.VLESSInbound.ListenPort > 0 && ep.ListenPort == c.VPN.VLESSInbound.ListenPort {
		return fmt.Errorf("explicitProxy.listenPort %d collides with vlessInbound.listenPort", ep.ListenPort)
	}
	if ep.Enabled && rp.Enabled && ep.ListenPort > 0 && (ep.ListenPort == rp.HTTPPort || ep.ListenPort == rp.HTTPSPort) {
		return fmt.Errorf("explicitProxy.listenPort %d collides with reverseProxy port", ep.ListenPort)
	}

	ifaceRoles := make(map[string]string, len(c.Interfaces))
	for _, iface := range c.Interfaces {
		ifaceRoles[strings.ToLower(strings.TrimSpace(iface.Name))] = strings.ToLower(strings.TrimSpace(iface.Role))
	}
	for _, ifName := range ep.AllowedInterfaces {
		norm := strings.ToLower(strings.TrimSpace(ifName))
		if norm == "" {
			continue
		}
		if norm == "wan" || ifaceRoles[norm] == "wan" {
			return fmt.Errorf("explicitProxy cannot be published on WAN interface %q", ifName)
		}
	}
	return nil
}

func isValidCertRef(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validateIPSAndNetProtection(c *Config) error {
	switch c.IPS.Mode {
	case "", "log_only", "drop":
	default:
		return fmt.Errorf("ips.mode %q must be log_only or drop", c.IPS.Mode)
	}
	switch c.IPS.AnomalyProfile {
	case "", "off", "low", "medium", "high":
	default:
		return fmt.Errorf("ips.anomalyProfile %q must be off, low, medium, or high", c.IPS.AnomalyProfile)
	}
	if c.IPS.UpdateIntervalHours < 0 || c.IPS.UpdateIntervalHours > 168 {
		return fmt.Errorf("ips.updateIntervalHours %d must be in [0, 168]", c.IPS.UpdateIntervalHours)
	}
	for _, wl := range c.IPS.WhitelistCIDRs {
		v := strings.TrimSpace(wl)
		if v == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(v); err != nil && net.ParseIP(v) == nil {
			return fmt.Errorf("ips.whitelistCidrs: invalid IP/CIDR %q", wl)
		}
	}
	seenFeeds := make(map[string]bool, len(c.IPS.Feeds))
	for _, f := range c.IPS.Feeds {
		fid := strings.TrimSpace(f.ID)
		if fid == "" {
			return fmt.Errorf("ips.feeds: feed id cannot be empty")
		}
		if seenFeeds[fid] {
			return fmt.Errorf("ips.feeds: duplicate feed id %q", f.ID)
		}
		seenFeeds[fid] = true
		if rawURL := strings.TrimSpace(f.URL); rawURL != "" {
			u, err := url.Parse(rawURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
				return fmt.Errorf("ips.feeds %q: invalid url %q", fid, f.URL)
			}
		}
	}

	seenMACIfaces := make(map[string]bool, len(c.MACFilter.Interfaces))
	for _, mf := range c.MACFilter.Interfaces {
		ifName := strings.TrimSpace(mf.Interface)
		if ifName == "" {
			return fmt.Errorf("macFilter interface cannot be empty")
		}
		if seenMACIfaces[strings.ToLower(ifName)] {
			return fmt.Errorf("macFilter duplicate interface %q", mf.Interface)
		}
		seenMACIfaces[strings.ToLower(ifName)] = true
		switch mf.Mode {
		case "", "disabled", "allowlist", "denylist":
		default:
			return fmt.Errorf("macFilter %q: invalid mode %q", ifName, mf.Mode)
		}
		for _, mac := range mf.MACs {
			m := strings.TrimSpace(mac)
			if m == "" {
				continue
			}
			if _, err := net.ParseMAC(m); err != nil {
				return fmt.Errorf("macFilter %q: invalid MAC %q", ifName, mac)
			}
		}
	}

	if c.ConnLimits.MaxConnPerHost < 0 {
		return fmt.Errorf("connLimits.maxConnPerHost cannot be negative")
	}
	if c.ConnLimits.NewConnRatePerSec < 0 {
		return fmt.Errorf("connLimits.newConnRatePerSec cannot be negative")
	}
	if c.ConnLimits.Burst < 0 {
		return fmt.Errorf("connLimits.burst cannot be negative")
	}
	if c.ConnLimits.Enabled && c.ConnLimits.MaxConnPerHost == 0 && c.ConnLimits.NewConnRatePerSec == 0 {
		return fmt.Errorf("connLimits: maxConnPerHost or newConnRatePerSec must be > 0 when enabled")
	}

	switch c.GeoIP.Mode {
	case "", "block", "allow_only":
	default:
		return fmt.Errorf("geoip.mode %q must be block or allow_only", c.GeoIP.Mode)
	}
	switch c.GeoIP.Direction {
	case "", "inbound", "both":
	default:
		return fmt.Errorf("geoip.direction %q must be inbound or both", c.GeoIP.Direction)
	}
	for _, cc := range c.GeoIP.Countries {
		code := strings.TrimSpace(cc)
		if len(code) != 2 || !isASCIIAlpha(code[0]) || !isASCIIAlpha(code[1]) {
			return fmt.Errorf("geoip.countries: invalid ISO 3166-1 alpha-2 code %q", cc)
		}
	}
	return nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func validateQoSAndAccounting(c *Config) error {
	for _, u := range c.Users {
		if u.QuotaGB < 0 {
			return fmt.Errorf("user %q: quotaGb cannot be negative", u.Username)
		}
	}
	for _, g := range c.Groups {
		if g.QuotaGB < 0 {
			return fmt.Errorf("group %q: quotaGb cannot be negative", g.Name)
		}
	}

	if c.QoS.UploadMbps < 0 || c.QoS.DownloadMbps < 0 {
		return fmt.Errorf("qos: uploadMbps and downloadMbps cannot be negative")
	}
	if c.QoS.Enabled && len(c.QoS.WANLimits) == 0 && (c.QoS.UploadMbps <= 0 || c.QoS.DownloadMbps <= 0) {
		return fmt.Errorf("qos: uploadMbps and downloadMbps must be > 0 when enabled")
	}
	seenWAN := make(map[string]bool, len(c.QoS.WANLimits))
	for _, wl := range c.QoS.WANLimits {
		ifName := strings.TrimSpace(wl.Interface)
		if ifName == "" {
			return fmt.Errorf("qos.wanLimits: interface cannot be empty")
		}
		key := strings.ToLower(ifName)
		if seenWAN[key] {
			return fmt.Errorf("qos.wanLimits: duplicate interface %q", wl.Interface)
		}
		seenWAN[key] = true
		if wl.UploadMbps <= 0 || wl.DownloadMbps <= 0 {
			return fmt.Errorf("qos.wanLimits %s: uploadMbps and downloadMbps must be > 0", ifName)
		}
	}

	mihomoMark := uint32(0x29a)
	if c.VPN.SmartRouting.RoutingMark > 0 {
		mihomoMark = uint32(c.VPN.SmartRouting.RoutingMark)
	}
	seenMarks := make(map[uint32]string, len(c.QoS.Rules))
	for _, r := range c.QoS.Rules {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("qos rule name cannot be empty")
		}
		if r.Priority < 1 || r.Priority > 4 {
			return fmt.Errorf("qos rule %q: priority %d must be in [1, 4]", r.Name, r.Priority)
		}
		if r.GuaranteedKbps < 0 || r.CeilingKbps < 0 {
			return fmt.Errorf("qos rule %q: rates cannot be negative", r.Name)
		}
		if r.CeilingKbps > 0 && r.GuaranteedKbps > r.CeilingKbps {
			return fmt.Errorf("qos rule %q: guaranteedKbps (%d) cannot exceed ceilingKbps (%d)", r.Name, r.GuaranteedKbps, r.CeilingKbps)
		}
		if r.PacketMark != 0 {
			if r.PacketMark == mihomoMark || r.PacketMark == 0x29a || r.PacketMark == 0x1 || r.PacketMark == 0x10FFF {
				return fmt.Errorf("qos rule %q: packetMark 0x%x collides with reserved routing/tproxy/quota mark", r.Name, r.PacketMark)
			}
			if r.PacketMark < 0x10000 || r.PacketMark > 0x10FFE {
				return fmt.Errorf("qos rule %q: packetMark 0x%x must be in [0x10000, 0x10FFE]", r.Name, r.PacketMark)
			}
			if prev, dup := seenMarks[r.PacketMark]; dup {
				return fmt.Errorf("qos rule %q: duplicate packetMark 0x%x (already used by %q)", r.Name, r.PacketMark, prev)
			}
			seenMarks[r.PacketMark] = r.Name
		}
	}

	acc := c.Accounting
	if acc.ResetDayOfMonth != 0 && (acc.ResetDayOfMonth < 1 || acc.ResetDayOfMonth > 28) {
		return fmt.Errorf("accounting.resetDayOfMonth %d must be in [1, 28]", acc.ResetDayOfMonth)
	}
	if acc.PollIntervalSec != 0 && (acc.PollIntervalSec < 5 || acc.PollIntervalSec > 3600) {
		return fmt.Errorf("accounting.pollIntervalSec %d must be in [5, 3600]", acc.PollIntervalSec)
	}
	switch acc.QuotaAction {
	case "", "throttle", "block", "log_only":
	default:
		return fmt.Errorf("accounting.quotaAction %q must be throttle, block, or log_only", acc.QuotaAction)
	}
	if acc.QuotaThrottleKbps < 0 {
		return fmt.Errorf("accounting.quotaThrottleKbps cannot be negative")
	}
	if acc.Enabled && (acc.QuotaAction == "" || acc.QuotaAction == "throttle") && acc.QuotaThrottleKbps > 0 && acc.QuotaThrottleKbps < 64 {
		return fmt.Errorf("accounting.quotaThrottleKbps %d must be >= 64", acc.QuotaThrottleKbps)
	}
	return nil
}
