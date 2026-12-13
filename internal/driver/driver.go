package driver

import (
	"time"

	"gatecontrol/internal/config"
)

type BannedIP struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	BannedAt  time.Time `json:"bannedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type InterfaceStat struct {
	Name      string  `json:"name"`
	Role      string  `json:"role"`
	LinkUp    bool    `json:"linkUp"`
	IPv4      string  `json:"ipv4"`
	RxBytes   uint64  `json:"rxBytes"`
	TxBytes   uint64  `json:"txBytes"`
	RxMbps    float64 `json:"rxMbps"`
	TxMbps    float64 `json:"txMbps"`
	LatencyMs int     `json:"latencyMs"`
}

type ActiveSession struct {
	IP        string    `json:"ip"`
	Username  string    `json:"username"`
	UserID    string    `json:"userId"`
	Groups    []string  `json:"groups"`
	StartedAt time.Time `json:"startedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Source    string    `json:"source"` // captive_portal | manual_admin | vpn
}

type ActiveRoute struct {
	Name        string `json:"name"`
	Destination string `json:"destination"`
	Mask        string `json:"mask"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"interface"`
	Metric      int    `json:"metric"`
	Source      string `json:"source"` // system | static | vpn
}

type RuleCounter struct {
	RuleID   string `json:"ruleId"`
	Packets  uint64 `json:"packets"`
	Bytes    uint64 `json:"bytes"`
	LastUsed string `json:"lastUsed"`
}

type WireGuardPeerStatus struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	PublicKey       string   `json:"publicKey"`
	Endpoint        string   `json:"endpoint,omitempty"`
	AllowedIPs      []string `json:"allowedIps"`
	LatestHandshake string   `json:"latestHandshake,omitempty"`
	RxBytes         uint64   `json:"rxBytes"`
	TxBytes         uint64   `json:"txBytes"`
	Connected       bool     `json:"connected"`
}

type WireGuardStatus struct {
	ID         string                `json:"id"`
	Interface  string                `json:"interface"`
	Enabled    bool                  `json:"enabled"`
	LinkUp     bool                  `json:"linkUp"`
	ListenPort int                   `json:"listenPort"`
	Address    string                `json:"address"`
	PublicKey  string                `json:"publicKey"`
	Peers      []WireGuardPeerStatus `json:"peers"`
}

type QoSClassStat struct {
	Interface  string `json:"interface"`
	ClassID    string `json:"classId"`
	Parent     string `json:"parent"`
	Rate       string `json:"rate,omitempty"`
	Ceil       string `json:"ceil,omitempty"`
	Bytes      uint64 `json:"bytes"`
	Packets    uint64 `json:"packets"`
	Drops      uint64 `json:"drops"`
	Overlimits uint64 `json:"overlimits"`
	Backlog    uint64 `json:"backlog"`
}

type SystemDriver interface {
	Mode() string
	ApplyNFTables(script string) error
	ApplyInterfaces(ifaces []config.InterfaceConfig) error
	ApplyRoutes(routes []config.StaticRoute) error
	ApplyWireGuard(ifaces []config.WireGuardInterface) error
	ListWireGuardStatus() []WireGuardStatus
	ApplyQoS(commands []string) error
	GetQoSStats(ifaces []string) []QoSClassStat
	ListActiveRoutes() []ActiveRoute
	GetRuleCounters() map[string]RuleCounter
	BanIP(ip string, ttl time.Duration, reason string) error
	UnbanIP(ip string) error
	ListBannedIPs() []BannedIP
	AuthorizeSession(sess ActiveSession) error
	RevokeSession(ip string) error
	ListActiveSessions() []ActiveSession
	SyncSetElements(setName string, elements []string) error
	GetInterfaceStats(ifaces []config.InterfaceConfig) []InterfaceStat
	GetLastNFTables() string
}
