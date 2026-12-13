package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"gatecontrol/internal/accounting"
	"gatecontrol/internal/antivirus"
	"gatecontrol/internal/api"
	"gatecontrol/internal/appcontrol"
	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
	"gatecontrol/internal/events"
	"gatecontrol/internal/firewall"
	"gatecontrol/internal/ips"
	"gatecontrol/internal/netservices"
	"gatecontrol/internal/portal"
	"gatecontrol/internal/proxy"
	"gatecontrol/internal/qos"
	"gatecontrol/internal/security"
	"gatecontrol/internal/vpn"
)

var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	driverMode := flag.String("driver", defaultDriverMode(), "system driver mode: mock | linux")
	dataDir := flag.String("data", defaultDataDir(), "configuration and state directory")
	sandboxDir := flag.String("sandbox", "./dev-sandbox", "mock driver output directory")
	httpDev := flag.Bool("http-dev", false, "serve HTTP instead of HTTPS for local development")
	listenHost := flag.String("host", "0.0.0.0", "bind host address (default 0.0.0.0; isolated from WAN by nftables)")
	showVersion := flag.Bool("version", false, "print version information and exit")
	initAppliance := flag.Bool("init-appliance", false, "initialize default 2-interface virtual appliance config and exit")
	resetAdmin := flag.Bool("reset-admin", false, "reset administrator password to default and disable 2FA, then exit")
	setLanIP := flag.String("set-lan-ip", "", "set primary LAN interface static IPv4 CIDR (e.g. 192.168.100.1/24) and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("gatecontrold %s (commit=%s, built=%s, %s/%s)\n", version, commit, buildDate, runtime.GOOS, runtime.GOARCH)
		return
	}
	if *initAppliance {
		if err := config.InitApplianceConfig(*dataDir); err != nil {
			log.Fatalf("init appliance config: %v", err)
		}
		fmt.Printf("Appliance config initialized at %s/config.yaml (eth0=WAN DHCP, eth1=LAN 192.168.100.1/24)\n", *dataDir)
		return
	}
	if *resetAdmin {
		mgr, err := config.NewManager(*dataDir, nil)
		if err != nil {
			log.Fatalf("open config manager: %v", err)
		}
		if err := mgr.ResetAdminAuth(); err != nil {
			log.Fatalf("reset admin auth: %v", err)
		}
		fmt.Println("Administrator password reset to default and 2FA disabled.")
		return
	}
	if *setLanIP != "" {
		mgr, err := config.NewManager(*dataDir, nil)
		if err != nil {
			log.Fatalf("open config manager: %v", err)
		}
		if err := mgr.SetLANAddress(*setLanIP); err != nil {
			log.Fatalf("set LAN IP: %v", err)
		}
		fmt.Printf("LAN interface address updated to %s\n", *setLanIP)
		return
	}

	log.Printf("Starting GateControl %s (commit=%s)", version, commit)

	var drv driver.SystemDriver
	var err error
	if *driverMode == "linux" {
		drv = driver.NewLinuxDriver()
	} else {
		drv, err = driver.NewMockDriver(*sandboxDir)
		if err != nil {
			log.Fatalf("init mock driver: %v", err)
		}
	}

	mihomoDir := filepath.Join(*dataDir, "mihomo")
	if drv.Mode() != "linux" {
		mihomoDir = filepath.Join(*sandboxDir, "mihomo")
	}
	mihomoSup := vpn.NewMihomoSupervisor(drv.Mode(), mihomoDir)

	dnsmasqDir := filepath.Join(*dataDir, "dnsmasq")
	if drv.Mode() != "linux" {
		dnsmasqDir = filepath.Join(*sandboxDir, "dnsmasq")
	}
	dnsmasqSup := netservices.NewDnsmasqSupervisor(drv.Mode(), dnsmasqDir)
	var multiwanMgr *netservices.MultiWANManager
	var reverseProxySrv *proxy.ReverseProxy
	var explicitProxySrv *proxy.ExplicitProxy
	var ipsMgr *ips.Manager
	var accountingMgr *accounting.Manager
	var eventStore *events.Store

	applyFn := func(cfg *config.Config) error {
		script, err := firewall.Compile(cfg)
		if err != nil {
			return err
		}
		if err := drv.ApplyInterfaces(cfg.Interfaces); err != nil {
			return err
		}
		if err := drv.ApplyRoutes(cfg.Routing.StaticRoutes); err != nil {
			return err
		}
		if err := drv.ApplyWireGuard(cfg.VPN.WireGuard.Interfaces); err != nil {
			return err
		}
		if err := drv.ApplyNFTables(script); err != nil {
			return err
		}
		if err := mihomoSup.Apply(cfg); err != nil {
			log.Printf("warning: mihomo apply: %v", err)
		}
		if err := dnsmasqSup.Apply(cfg); err != nil {
			log.Printf("warning: dnsmasq apply: %v", err)
		}
		if multiwanMgr != nil {
			multiwanMgr.SyncConfig(cfg)
		}
		if reverseProxySrv != nil {
			if err := reverseProxySrv.Apply(cfg); err != nil {
				log.Printf("warning: reverse proxy apply: %v", err)
			}
		}
		if explicitProxySrv != nil {
			if err := explicitProxySrv.Apply(cfg); err != nil {
				log.Printf("warning: explicit proxy apply: %v", err)
			}
		}
		if ipsMgr != nil {
			ipsMgr.SyncConfig(cfg)
		}
		tcPlan := qos.CompileTC(cfg)
		if err := drv.ApplyQoS(tcPlan.Commands); err != nil {
			log.Printf("warning: qos apply: %v", err)
		} else if cfg.QoS.Enabled && eventStore != nil {
			eventStore.Record(events.Event{
				Type:     events.CategoryQoS,
				Severity: events.SeverityInfo,
				Action:   "apply",
				Message:  fmt.Sprintf("QoS tc HTB + fq_codel applied (%d WAN interfaces, %d rules)", len(tcPlan.Interfaces), len(cfg.QoS.Rules)),
			})
		}
		if accountingMgr != nil {
			accountingMgr.SyncConfig(cfg)
		}
		relays := appcontrol.BuildRelaySets(cfg.AppControl)
		_ = drv.SyncSetElements("l7_torrents_v4", relays.TorrentCIDRs)
		_ = drv.SyncSetElements("l7_remote_desktop_v4", relays.RemoteDesktopCIDRs)
		_ = drv.SyncSetElements("captive_walled_garden_v4", cfg.CaptivePortal.AllowedHosts)
		return nil
	}

	mgr, err := config.NewManager(*dataDir, applyFn)
	if err != nil {
		log.Fatalf("init config manager: %v", err)
	}

	initialCfg := mgr.Get()
	if err := applyFn(initialCfg); err != nil {
		log.Printf("warning: initial policy apply returned error: %v", err)
	}

	engine := appcontrol.NewEngine()
	caMgr := antivirus.NewCAManager(filepath.Join(*dataDir, "certs"))
	certStore := security.NewCertStore(filepath.Join(*dataDir, "certs", "custom"))
	srv := api.NewServer(mgr, drv, engine, caMgr)
	srv.SetCertStore(certStore)
	srv.SetMihomoSupervisor(mihomoSup)
	srv.SetDnsmasqSupervisor(dnsmasqSup)
	multiwanMgr = netservices.NewMultiWANManager(drv, mgr.Get)
	srv.SetMultiWANManager(multiwanMgr)
	ipsDir := filepath.Join(*dataDir, "ips")
	if drv.Mode() != "linux" {
		ipsDir = filepath.Join(*sandboxDir, "ips")
	}
	ipsMgr = ips.NewManager(drv, mgr.Get, ipsDir)
	srv.SetIPSManager(ipsMgr)
	accountingDir := filepath.Join(*dataDir, "accounting")
	if drv.Mode() != "linux" {
		accountingDir = filepath.Join(*sandboxDir, "accounting")
	}
	accountingMgr = accounting.NewManager(drv, mgr.Get, accountingDir)
	srv.SetAccountingManager(accountingMgr)
	portalSrv := portal.NewServer(mgr, drv, srv.Warden())

	eventStore, err = events.NewStore(events.StoreOptions{
		Capacity:         1000,
		FilePath:         filepath.Join(*dataDir, "events.jsonl"),
		MaxFileSizeBytes: 5 << 20,
		MaxBackups:       3,
	})
	if err != nil {
		log.Printf("warning: persistent event store init failed, using in-memory store: %v", err)
		eventStore, _ = events.NewStore(events.StoreOptions{Capacity: 1000})
	} else {
		defer eventStore.Close()
	}
	srv.SetEventStore(eventStore)

	mgr.SetEventSink(func(action, severity, message string) {
		eventStore.Record(events.Event{
			Type:     events.CategoryConfig,
			Severity: events.Severity(severity),
			Action:   action,
			User:     "admin",
			Message:  message,
		})
	})
	engine.SetEventSink(func(ev appcontrol.BlockEvent, reason string) {
		sev := events.SeverityBlock
		if ev.Action == "log_only" {
			sev = events.SeverityWarn
		}
		eventStore.Record(events.Event{
			Type:     events.CategoryAppControl,
			Severity: sev,
			Action:   ev.Action,
			SrcIP:    ev.SrcIP,
			Target:   ev.Target,
			Message:  fmt.Sprintf("[%s] %s (%s)", ev.App, reason, ev.Stage),
		})
	})
	portalSrv.SetEventSink(func(action, severity, srcIP, username, message string) {
		eventStore.Record(events.Event{
			Type:     events.CategoryPortal,
			Severity: events.Severity(severity),
			Action:   action,
			SrcIP:    srcIP,
			User:     username,
			Message:  message,
		})
	})
	multiwanMgr.SetEventSink(func(action, severity, target, message string) {
		eventStore.Record(events.Event{
			Type:     events.CategoryNetwork,
			Severity: events.Severity(severity),
			Action:   action,
			Target:   target,
			Message:  message,
		})
	})
	ipsMgr.SetEventSink(func(action, severity, srcIP, target, message string) {
		eventStore.Record(events.Event{
			Type:     events.CategoryIPS,
			Severity: events.Severity(severity),
			Action:   action,
			SrcIP:    srcIP,
			Target:   target,
			Message:  message,
		})
	})
	accountingMgr.SetEventSink(func(action, severity, srcIP, user, message string) {
		eventStore.Record(events.Event{
			Type:     events.CategoryAccounting,
			Severity: events.Severity(severity),
			Action:   action,
			SrcIP:    srcIP,
			User:     user,
			Message:  message,
		})
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go multiwanMgr.Start(ctx)
	go ipsMgr.Start(ctx)
	go accountingMgr.Start(ctx)

	lookupGroups := func(srcIP string) []string {
		for _, s := range drv.ListActiveSessions() {
			if s.IP == srcIP {
				return s.Groups
			}
		}
		return nil
	}

	if drv.Mode() == "linux" {
		nfqWorker := appcontrol.NewNFQueueWorker(100, appcontrol.NewPacketProcessor(engine, mgr.Get, lookupGroups))
		go func() {
			log.Println("GateControl L7 NFQUEUE worker starting on queue 100")
			if err := nfqWorker.Start(ctx); err != nil {
				log.Printf("warning: NFQUEUE worker exited: %v", err)
			}
		}()
	}

	proxyHost := *listenHost
	if drv.Mode() != "linux" && proxyHost == "0.0.0.0" {
		proxyHost = "127.0.0.1"
	}
	httpProxyPort := initialCfg.Antivirus.ProxyHTTPPort
	if httpProxyPort <= 0 {
		httpProxyPort = 18080
	}
	httpsProxyPort := initialCfg.Antivirus.ProxyHTTPSPort
	if httpsProxyPort <= 0 {
		httpsProxyPort = 18081
	}
	proxySrv := proxy.New(mgr.Get, caMgr, lookupGroups)
	proxySrv.SetSessionLookup(func(srcIP string) (string, []string) {
		for _, s := range drv.ListActiveSessions() {
			if s.IP == srcIP {
				return s.Username, s.Groups
			}
		}
		return "", nil
	})
	avBlockSink := func(srcIP, host, signature, errMsg string) {
		msg := "ClamAV blocked signature: " + signature
		if signature == "" {
			msg = "ClamAV fail-closed block: " + errMsg
		}
		eventStore.Record(events.Event{
			Type:     events.CategoryAntivirus,
			Severity: events.SeverityBlock,
			Action:   "clamav_block",
			SrcIP:    srcIP,
			Target:   host,
			Message:  msg,
		})
	}
	cfEventSink := func(srcIP, user, target, action, ruleName, reason string) {
		sev := events.SeverityBlock
		if action == "log_only" {
			sev = events.SeverityWarn
		}
		eventStore.Record(events.Event{
			Type:     events.CategoryContentFilter,
			Severity: sev,
			Action:   action,
			SrcIP:    srcIP,
			User:     user,
			Target:   target,
			Message:  fmt.Sprintf("[%s] %s", ruleName, reason),
		})
	}
	proxySrv.OnBlock = avBlockSink
	proxySrv.OnContentFilter = cfEventSink

	reverseProxySrv = proxy.NewReverseProxy(mgr.Get, certStore, proxyHost)
	if err := reverseProxySrv.Apply(initialCfg); err != nil {
		log.Printf("warning: reverse proxy init: %v", err)
	}
	explicitProxySrv = proxy.NewExplicitProxy(mgr.Get, proxyHost)
	explicitProxySrv.OnBlock = avBlockSink
	explicitProxySrv.OnContentFilter = cfEventSink
	if err := explicitProxySrv.Apply(initialCfg); err != nil {
		log.Printf("warning: explicit proxy init: %v", err)
	}
	srv.SetProxies(proxySrv, reverseProxySrv, explicitProxySrv)
	if httpLn, err := net.Listen("tcp", fmt.Sprintf("%s:%d", proxyHost, httpProxyPort)); err != nil {
		log.Printf("warning: transparent HTTP proxy listen failed: %v", err)
	} else {
		go func() {
			log.Printf("GateControl Transparent HTTP AV Proxy listening on %s", httpLn.Addr().String())
			if err := proxySrv.ServeHTTP(ctx, httpLn); err != nil {
				log.Printf("warning: transparent HTTP proxy: %v", err)
			}
		}()
	}
	if httpsLn, err := net.Listen("tcp", fmt.Sprintf("%s:%d", proxyHost, httpsProxyPort)); err != nil {
		log.Printf("warning: transparent HTTPS proxy listen failed: %v", err)
	} else {
		go func() {
			log.Printf("GateControl Transparent HTTPS AV Proxy listening on %s", httpsLn.Addr().String())
			if err := proxySrv.ServeHTTPS(ctx, httpsLn); err != nil {
				log.Printf("warning: transparent HTTPS proxy: %v", err)
			}
		}()
	}

	addr := fmt.Sprintf("%s:%d", *listenHost, initialCfg.System.AdminPort)
	portalAddr := fmt.Sprintf("%s:%d", *listenHost, initialCfg.System.PortalPort)

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	portalHTTP := &http.Server{
		Addr:              portalAddr,
		Handler:           portalSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("GateControl Captive Portal listening on http://%s/portal/login", portalAddr)
		if err := portalHTTP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("warning: captive portal server: %v", err)
		}
	}()

	go func() {
		if *httpDev {
			log.Printf("GateControl (%s mode) listening on http://127.0.0.1:%d/admin", drv.Mode(), initialCfg.System.AdminPort)
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("http server: %v", err)
			}
			return
		}

		certFile, keyFile, err := ensureSelfSignedCert(filepath.Join(*dataDir, "certs"), initialCfg.System.Hostname)
		if err != nil {
			log.Fatalf("tls cert init: %v", err)
		}
		httpSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
		log.Printf("GateControl (%s mode) listening on https://%s/admin", drv.Mode(), addr)
		if err := httpSrv.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
			log.Fatalf("https server: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("Shutting down GateControl...")
	cancel()
	_ = mihomoSup.Stop()
	_ = dnsmasqSup.Stop()
	_ = reverseProxySrv.Stop()
	_ = explicitProxySrv.Stop()
	_ = httpSrv.Close()
	_ = portalHTTP.Close()
}

func defaultDriverMode() string {
	if runtime.GOOS == "linux" {
		return "linux"
	}
	return "mock"
}

func defaultDataDir() string {
	if runtime.GOOS == "linux" {
		return "/etc/gatecontrol"
	}
	return "./dev-sandbox/data"
}

func ensureSelfSignedCert(certDir, hostname string) (string, string, error) {
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		return "", "", err
	}
	certPath := filepath.Join(certDir, "admin.crt")
	keyPath := filepath.Join(certDir, "admin.key")
	if _, err := os.Stat(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			return certPath, keyPath, nil
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   hostname,
			Organization: []string{"GateControl Appliance"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{hostname, "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.168.10.1"), net.ParseIP("192.168.100.1")},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	certOut, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return "", "", err
	}
	defer certOut.Close()
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		return "", "", err
	}

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", "", err
	}
	defer keyOut.Close()
	if err := pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}
