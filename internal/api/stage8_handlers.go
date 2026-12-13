package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/vpn"
)

func (s *Server) getMihomoSupervisor() *vpn.MihomoSupervisor {
	if s.mihomo != nil {
		return s.mihomo
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mihomo == nil {
		s.mihomo = vpn.NewMihomoSupervisor(s.drv.Mode(), filepath.Join(os.TempDir(), "gatecontrol-mihomo"))
	}
	return s.mihomo
}

func (s *Server) applyVPNChange(cfg *config.Config) error {
	return s.mgr.ApplyPending(cfg, 60*time.Second)
}

func (s *Server) handleWGStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"interfaces": s.drv.ListWireGuardStatus()})
}

func (s *Server) handleWGKeygen(w http.ResponseWriter, r *http.Request) {
	kp, err := vpn.GenerateWireGuardKeyPair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	psk, err := vpn.GeneratePresharedKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"privateKey":   kp.PrivateKey,
		"publicKey":    kp.PublicKey,
		"presharedKey": psk,
	})
}

func (s *Server) handleSaveWGInterface(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID           string   `json:"id"`
		Name         string   `json:"name"`
		Enabled      bool     `json:"enabled"`
		ListenPort   int      `json:"listenPort"`
		Address      string   `json:"address"`
		MTU          int      `json:"mtu"`
		PrivateKey   string   `json:"privateKey"`
		PublicKey    string   `json:"publicKey"`
		EndpointHost string   `json:"endpointHost"`
		DNS          []string `json:"dns"`
		Comment      string   `json:"comment"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	cfg := s.mgr.Get()
	idx := -1
	for i, wIf := range cfg.VPN.WireGuard.Interfaces {
		if (req.ID != "" && wIf.ID == req.ID) || (req.Name != "" && wIf.Name == req.Name) {
			idx = i
			break
		}
	}

	iface := config.WireGuardInterface{
		ID:           req.ID,
		Name:         strings.TrimSpace(req.Name),
		Enabled:      req.Enabled,
		ListenPort:   req.ListenPort,
		Address:      strings.TrimSpace(req.Address),
		MTU:          req.MTU,
		PrivateKey:   strings.TrimSpace(req.PrivateKey),
		PublicKey:    strings.TrimSpace(req.PublicKey),
		EndpointHost: strings.TrimSpace(req.EndpointHost),
		DNS:          req.DNS,
		Comment:      req.Comment,
	}
	if idx >= 0 {
		existing := cfg.VPN.WireGuard.Interfaces[idx]
		if iface.ID == "" {
			iface.ID = existing.ID
		}
		if iface.PrivateKey == "" {
			iface.PrivateKey = existing.PrivateKey
			if iface.PublicKey == "" {
				iface.PublicKey = existing.PublicKey
			}
		}
		iface.Peers = existing.Peers
	}
	if iface.ID == "" {
		suffix, _ := vpn.GenerateShortID(4)
		iface.ID = "wg_" + suffix
	}
	if iface.PrivateKey == "" {
		kp, err := vpn.GenerateWireGuardKeyPair()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		iface.PrivateKey = kp.PrivateKey
		iface.PublicKey = kp.PublicKey
	} else if iface.PublicKey == "" {
		pub, err := vpn.DeriveWireGuardPublicKey(iface.PrivateKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		iface.PublicKey = pub
	}
	iface.HasPrivateKey = iface.PrivateKey != ""

	if idx >= 0 {
		cfg.VPN.WireGuard.Interfaces[idx] = iface
	} else {
		cfg.VPN.WireGuard.Interfaces = append(cfg.VPN.WireGuard.Interfaces, iface)
	}

	if err := s.applyVPNChange(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"interface":   iface,
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleDeleteWGInterface(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := s.mgr.Get()
	filtered := make([]config.WireGuardInterface, 0, len(cfg.VPN.WireGuard.Interfaces))
	found := false
	for _, wIf := range cfg.VPN.WireGuard.Interfaces {
		if wIf.ID == id || wIf.Name == id {
			found = true
			continue
		}
		filtered = append(filtered, wIf)
	}
	if !found {
		writeError(w, http.StatusNotFound, "wireguard interface not found")
		return
	}
	cfg.VPN.WireGuard.Interfaces = filtered
	if err := s.applyVPNChange(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleSaveWGPeer(w http.ResponseWriter, r *http.Request) {
	ifaceID := r.PathValue("id")
	var req struct {
		ID                  string   `json:"id"`
		Name                string   `json:"name"`
		Enabled             bool     `json:"enabled"`
		PublicKey           string   `json:"publicKey"`
		PrivateKey          string   `json:"privateKey"`
		UsePresharedKey     bool     `json:"usePresharedKey"`
		AllowedIPs          []string `json:"allowedIps"`
		Endpoint            string   `json:"endpoint"`
		PersistentKeepalive int      `json:"persistentKeepalive"`
		Comment             string   `json:"comment"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	cfg := s.mgr.Get()
	ifaceIdx := -1
	for i, wIf := range cfg.VPN.WireGuard.Interfaces {
		if wIf.ID == ifaceID || wIf.Name == ifaceID {
			ifaceIdx = i
			break
		}
	}
	if ifaceIdx < 0 {
		writeError(w, http.StatusNotFound, "wireguard interface not found")
		return
	}

	wIf := &cfg.VPN.WireGuard.Interfaces[ifaceIdx]
	peerIdx := -1
	for i, p := range wIf.Peers {
		if req.ID != "" && p.ID == req.ID {
			peerIdx = i
			break
		}
	}

	peer := config.WireGuardPeer{
		ID:                  req.ID,
		Name:                strings.TrimSpace(req.Name),
		Enabled:             req.Enabled,
		PublicKey:           strings.TrimSpace(req.PublicKey),
		PrivateKey:          strings.TrimSpace(req.PrivateKey),
		AllowedIPs:          req.AllowedIPs,
		Endpoint:            strings.TrimSpace(req.Endpoint),
		PersistentKeepalive: req.PersistentKeepalive,
		Comment:             req.Comment,
	}
	if peer.ID == "" {
		suffix, _ := vpn.GenerateShortID(4)
		peer.ID = "peer_" + suffix
	}
	if peerIdx >= 0 {
		existing := wIf.Peers[peerIdx]
		if peer.PrivateKey == "" {
			peer.PrivateKey = existing.PrivateKey
		}
		if peer.PublicKey == "" {
			peer.PublicKey = existing.PublicKey
		}
		if req.UsePresharedKey && existing.PresharedKey != "" {
			peer.PresharedKey = existing.PresharedKey
		}
	}
	if peer.PublicKey == "" {
		if peer.PrivateKey == "" {
			kp, err := vpn.GenerateWireGuardKeyPair()
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			peer.PrivateKey = kp.PrivateKey
			peer.PublicKey = kp.PublicKey
		} else {
			pub, err := vpn.DeriveWireGuardPublicKey(peer.PrivateKey)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			peer.PublicKey = pub
		}
	}
	if req.UsePresharedKey && peer.PresharedKey == "" {
		psk, err := vpn.GeneratePresharedKey()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		peer.PresharedKey = psk
	}
	peer.HasPrivateKey = peer.PrivateKey != ""
	peer.HasPresharedKey = peer.PresharedKey != ""

	if peerIdx >= 0 {
		wIf.Peers[peerIdx] = peer
	} else {
		wIf.Peers = append(wIf.Peers, peer)
	}

	if err := s.applyVPNChange(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	clientConf, _ := vpn.BuildWireGuardClientConfig(*wIf, peer, peer.PrivateKey)
	writeJSON(w, http.StatusOK, map[string]any{
		"peer":         peer,
		"clientConfig": clientConf,
		"config":       s.mgr.Get(),
		"transaction":  s.mgr.TransactionState(),
	})
}

func (s *Server) handleDeleteWGPeer(w http.ResponseWriter, r *http.Request) {
	ifaceID := r.PathValue("id")
	peerID := r.PathValue("peerId")
	cfg := s.mgr.Get()

	for i := range cfg.VPN.WireGuard.Interfaces {
		wIf := &cfg.VPN.WireGuard.Interfaces[i]
		if wIf.ID != ifaceID && wIf.Name != ifaceID {
			continue
		}
		filtered := make([]config.WireGuardPeer, 0, len(wIf.Peers))
		found := false
		for _, p := range wIf.Peers {
			if p.ID == peerID {
				found = true
				continue
			}
			filtered = append(filtered, p)
		}
		if !found {
			writeError(w, http.StatusNotFound, "wireguard peer not found")
			return
		}
		wIf.Peers = filtered
		if err := s.applyVPNChange(cfg); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"config":      s.mgr.Get(),
			"transaction": s.mgr.TransactionState(),
		})
		return
	}
	writeError(w, http.StatusNotFound, "wireguard interface not found")
}

func (s *Server) handleGetWGPeerConfig(w http.ResponseWriter, r *http.Request) {
	ifaceID := r.PathValue("id")
	peerID := r.PathValue("peerId")
	cfg := s.mgr.Get()

	for _, wIf := range cfg.VPN.WireGuard.Interfaces {
		if wIf.ID != ifaceID && wIf.Name != ifaceID {
			continue
		}
		for _, p := range wIf.Peers {
			if p.ID != peerID {
				continue
			}
			confText, err := vpn.BuildWireGuardClientConfig(wIf, p, "")
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			filename := fmt.Sprintf("%s-%s.conf", wIf.Name, sanitizeFilename(p.Name))
			if r.URL.Query().Get("download") == "1" {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
				_, _ = w.Write([]byte(confText))
				return
			}
			qrDataUri, _ := vpn.GenerateQRSVGDataURI(confText)
			writeJSON(w, http.StatusOK, map[string]any{
				"filename":  filename,
				"config":    confText,
				"qrDataUri": qrDataUri,
			})
			return
		}
	}
	writeError(w, http.StatusNotFound, "wireguard peer not found")
}

func (s *Server) handleVLESSKeygen(w http.ResponseWriter, r *http.Request) {
	kp, err := vpn.GenerateX25519KeyPair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sid, err := vpn.GenerateShortID(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	uid, err := vpn.GenerateUUIDv4()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"privateKey": kp.PrivateKey,
		"publicKey":  kp.PublicKey,
		"shortId":    sid,
		"uuid":       uid,
	})
}

func (s *Server) handleVLESSParse(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URI string `json:"uri"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	profile, err := vpn.ParseVLESSURI(req.URI)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profile": profile})
}

func (s *Server) handleVLESSImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URI string `json:"uri"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	profile, err := vpn.ParseVLESSURI(req.URI)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg := s.mgr.Get()
	cfg.VPN.VLESSOutbounds = append(cfg.VPN.VLESSOutbounds, profile)
	if err := s.applyVPNChange(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profile":     profile,
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleSaveVLESSOutbound(w http.ResponseWriter, r *http.Request) {
	var p config.VLESSProfile
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if p.ID == "" {
		sid, _ := vpn.GenerateShortID(4)
		p.ID = "vless_" + sid
	}
	cfg := s.mgr.Get()
	idx := -1
	for i, existing := range cfg.VPN.VLESSOutbounds {
		if existing.ID == p.ID {
			idx = i
			break
		}
	}
	if idx >= 0 {
		cfg.VPN.VLESSOutbounds[idx] = p
	} else {
		cfg.VPN.VLESSOutbounds = append(cfg.VPN.VLESSOutbounds, p)
	}
	if err := s.applyVPNChange(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profile":     p,
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleDeleteVLESSOutbound(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := s.mgr.Get()
	filtered := make([]config.VLESSProfile, 0, len(cfg.VPN.VLESSOutbounds))
	found := false
	for _, p := range cfg.VPN.VLESSOutbounds {
		if p.ID == id {
			found = true
			continue
		}
		filtered = append(filtered, p)
	}
	if !found {
		writeError(w, http.StatusNotFound, "vless outbound not found")
		return
	}
	cfg.VPN.VLESSOutbounds = filtered
	if err := s.applyVPNChange(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleVLESSInboundKeygen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Save *bool `json:"save"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	kp, err := vpn.GenerateX25519KeyPair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sid, err := vpn.GenerateShortID(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	save := req.Save == nil || *req.Save
	if !save {
		writeJSON(w, http.StatusOK, map[string]any{
			"privateKey":    kp.PrivateKey,
			"publicKey":     kp.PublicKey,
			"shortId":       sid,
			"shortIds":      []string{sid},
			"hasPrivateKey": true,
		})
		return
	}

	cfg := s.mgr.Get()
	cfg.VPN.VLESSInbound.PrivateKey = kp.PrivateKey
	cfg.VPN.VLESSInbound.PublicKey = kp.PublicKey
	cfg.VPN.VLESSInbound.HasPrivateKey = true
	cfg.VPN.VLESSInbound.ShortIDs = []string{sid}
	if err := s.applyVPNChange(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"privateKey":    kp.PrivateKey,
		"publicKey":     kp.PublicKey,
		"shortId":       sid,
		"shortIds":      []string{sid},
		"hasPrivateKey": true,
		"config":        s.mgr.Get(),
		"transaction":   s.mgr.TransactionState(),
	})
}

func (s *Server) handleUpdateVLESSInbound(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled     bool     `json:"enabled"`
		ListenPort  int      `json:"listenPort"`
		ServerHost  string   `json:"serverHost"`
		Dest        string   `json:"dest"`
		ServerNames []string `json:"serverNames"`
		PrivateKey  string   `json:"privateKey"`
		PublicKey   string   `json:"publicKey"`
		ShortIDs    []string `json:"shortIds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfg := s.mgr.Get()
	inb := cfg.VPN.VLESSInbound
	inb.Enabled = req.Enabled
	if req.ListenPort > 0 {
		inb.ListenPort = req.ListenPort
	}
	inb.ServerHost = strings.TrimSpace(req.ServerHost)
	if strings.TrimSpace(req.Dest) != "" {
		inb.Dest = strings.TrimSpace(req.Dest)
	}
	if req.ServerNames != nil {
		inb.ServerNames = req.ServerNames
	}
	if strings.TrimSpace(req.PrivateKey) != "" {
		inb.PrivateKey = strings.TrimSpace(req.PrivateKey)
	}
	if strings.TrimSpace(req.PublicKey) != "" {
		inb.PublicKey = strings.TrimSpace(req.PublicKey)
	}
	if req.ShortIDs != nil {
		inb.ShortIDs = req.ShortIDs
	}
	inb.HasPrivateKey = inb.PrivateKey != ""
	cfg.VPN.VLESSInbound = inb

	if err := s.applyVPNChange(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated := s.mgr.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"inbound":     updated.VPN.VLESSInbound,
		"config":      updated,
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleSaveVLESSInboundClient(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		UserID  string `json:"userId"`
		UUID    string `json:"uuid"`
		Flow    string `json:"flow"`
		Enabled *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	client := config.VLESSInboundClient{
		ID:      strings.TrimSpace(req.ID),
		Name:    strings.TrimSpace(req.Name),
		UserID:  strings.TrimSpace(req.UserID),
		UUID:    strings.TrimSpace(req.UUID),
		Flow:    strings.TrimSpace(req.Flow),
		Enabled: enabled,
	}
	if client.ID == "" {
		suffix, _ := vpn.GenerateShortID(4)
		client.ID = "vcli_" + suffix
	}
	if client.UUID == "" {
		uid, err := vpn.GenerateUUIDv4()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		client.UUID = uid
	}
	if client.Flow == "" {
		client.Flow = "xtls-rprx-vision"
	}

	cfg := s.mgr.Get()
	idx := -1
	for i, existing := range cfg.VPN.VLESSInbound.Clients {
		if existing.ID == client.ID {
			idx = i
			break
		}
	}
	if idx >= 0 {
		cfg.VPN.VLESSInbound.Clients[idx] = client
	} else {
		cfg.VPN.VLESSInbound.Clients = append(cfg.VPN.VLESSInbound.Clients, client)
	}

	if err := s.applyVPNChange(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"client":      client,
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleDeleteVLESSInboundClient(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := s.mgr.Get()
	filtered := make([]config.VLESSInboundClient, 0, len(cfg.VPN.VLESSInbound.Clients))
	found := false
	for _, cl := range cfg.VPN.VLESSInbound.Clients {
		if cl.ID == id {
			found = true
			continue
		}
		filtered = append(filtered, cl)
	}
	if !found {
		writeError(w, http.StatusNotFound, "vless inbound client not found")
		return
	}
	cfg.VPN.VLESSInbound.Clients = filtered
	if err := s.applyVPNChange(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleVLESSInboundClientShare(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := s.mgr.Get()
	inb := cfg.VPN.VLESSInbound
	for _, cl := range inb.Clients {
		if cl.ID != id {
			continue
		}
		uri, err := vpn.BuildInboundClientURI(inb, cl)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		if format == "png" {
			pngBytes, err := vpn.GenerateQRPNG(uri, 256)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(pngBytes)
			return
		}
		svg, err := vpn.GenerateQRSVG(uri)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if format == "svg" {
			w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
			_, _ = w.Write([]byte(svg))
			return
		}
		dataURI, _ := vpn.GenerateQRSVGDataURI(uri)
		writeJSON(w, http.StatusOK, map[string]any{
			"clientId":  cl.ID,
			"name":      cl.Name,
			"uri":       uri,
			"qrSvg":     svg,
			"qrDataUri": dataURI,
		})
		return
	}
	writeError(w, http.StatusNotFound, "vless inbound client not found")
}

func (s *Server) handleMihomoStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.getMihomoSupervisor().Status())
}

func (s *Server) handleMihomoConfigPreview(w http.ResponseWriter, r *http.Request) {
	yamlStr, err := vpn.CompileMihomoConfig(s.mgr.Get())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"yaml": yamlStr})
}

func (s *Server) handleMihomoRestart(w http.ResponseWriter, r *http.Request) {
	sup := s.getMihomoSupervisor()
	if err := sup.Apply(s.mgr.Get()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := sup.Restart(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sup.Status())
}

func (s *Server) handleUpdateSmartRouting(w http.ResponseWriter, r *http.Request) {
	var sr config.SmartRoutingConfig
	if err := json.NewDecoder(r.Body).Decode(&sr); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfg := s.mgr.Get()
	sr.ControllerSecret = cfg.VPN.SmartRouting.ControllerSecret
	cfg.VPN.SmartRouting = sr
	if err := s.applyVPNChange(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func sanitizeFilename(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return "peer"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}

type routingWizardRequest struct {
	Target       string                    `json:"target"`
	Rule         *config.SmartRoutingRule  `json:"rule"`
	StaticRoute  *config.StaticRoute       `json:"staticRoute"`
	SmartRules   []config.SmartRoutingRule `json:"smartRules"`
	StaticRoutes []config.StaticRoute      `json:"staticRoutes"`
}

func mergeWizardDraft(cfg *config.Config, req routingWizardRequest) ([]config.SmartRoutingRule, []config.StaticRoute) {
	smart := req.SmartRules
	if smart == nil {
		smart = append([]config.SmartRoutingRule(nil), cfg.VPN.SmartRouting.Rules...)
	}
	if req.Rule != nil {
		replaced := false
		for i := range smart {
			if req.Rule.ID != "" && smart[i].ID == req.Rule.ID {
				smart[i] = *req.Rule
				replaced = true
				break
			}
		}
		if !replaced {
			smart = append(smart, *req.Rule)
		}
	}

	routes := req.StaticRoutes
	if routes == nil {
		routes = append([]config.StaticRoute(nil), cfg.Routing.StaticRoutes...)
	}
	if req.StaticRoute != nil {
		replaced := false
		for i := range routes {
			if req.StaticRoute.ID != "" && routes[i].ID == req.StaticRoute.ID {
				routes[i] = *req.StaticRoute
				replaced = true
				break
			}
		}
		if !replaced {
			routes = append(routes, *req.StaticRoute)
		}
	}
	return smart, routes
}

func (s *Server) handleRoutingWizardValidate(w http.ResponseWriter, r *http.Request) {
	var req routingWizardRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfg := s.mgr.Get()
	smart, routes := mergeWizardDraft(cfg, req)
	res := vpn.LintRoutingRules(cfg, smart, routes)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRoutingWizardSimulate(w http.ResponseWriter, r *http.Request) {
	var req routingWizardRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if strings.TrimSpace(req.Target) == "" {
		writeError(w, http.StatusBadRequest, "target is required")
		return
	}
	cfg := s.mgr.Get()
	smart, routes := mergeWizardDraft(cfg, req)
	res := vpn.SimulateRoute(cfg, req.Target, smart, routes)
	writeJSON(w, http.StatusOK, res)
}
