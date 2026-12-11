package proto

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// ServerConfig defines the WhyNet server configuration JSON schema.
type ServerConfig struct {
	Listen     string `json:"listen"`                // e.g. ":8443" (TCP TLS + UDP QUIC on same port)
	Token      string `json:"token"`                 // Pre-shared authentication token
	Cert       string `json:"cert"`                  // PEM certificate path
	Key        string `json:"key"`                   // PEM private key path
	SNI        string `json:"sni,omitempty"`         // Advertised SNI for share URI
	Mode       Mode   `json:"mode,omitempty"`        // Default mode hint: hybrid|race|udp|tls
	UpMbps     uint32 `json:"up_mbps,omitempty"`     // Server outbound bandwidth hint (Mbps)
	DownMbps   uint32 `json:"down_mbps,omitempty"`   // Server inbound bandwidth hint (Mbps)
	Masquerade string `json:"masquerade,omitempty"`  // Optional upstream URL for active-probing fallback
	EnableTLS  *bool  `json:"enable_tls,omitempty"`  // Default true
	EnableUDP  *bool  `json:"enable_udp,omitempty"`  // Default true
	LogLevel   string `json:"log_level,omitempty"`   // info|debug|warn
}

func (c *ServerConfig) TLSEnabled() bool {
	return c.EnableTLS == nil || *c.EnableTLS
}

func (c *ServerConfig) UDPEnabled() bool {
	return c.EnableUDP == nil || *c.EnableUDP
}

// ClientConfig defines the WhyNet client configuration JSON schema.
type ClientConfig struct {
	Server     string `json:"server"`                // host:port
	Token      string `json:"token"`                 // Pre-shared authentication token
	SNI        string `json:"sni,omitempty"`         // TLS/QUIC SNI
	Mode       Mode   `json:"mode,omitempty"`        // hybrid|race|udp|tls
	Insecure   bool   `json:"insecure,omitempty"`    // Allow self-signed certificates
	PinSHA256  string `json:"pin_sha256,omitempty"`  // Optional hex SHA256 cert pin
	UpMbps     uint32 `json:"up_mbps,omitempty"`     // Client uplink bandwidth hint (Mbps)
	DownMbps   uint32 `json:"down_mbps,omitempty"`   // Client downlink bandwidth hint (Mbps)
	Socks5Addr string `json:"socks5,omitempty"`      // Local SOCKS5 listen addr, e.g. "127.0.0.1:1080"
	HTTPAddr   string `json:"http,omitempty"`        // Local HTTP proxy listen addr, e.g. "127.0.0.1:1081"
	LogLevel   string `json:"log_level,omitempty"`
}

func LoadServerConfig(path string) (*ServerConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg ServerConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8443"
	}
	if cfg.Token == "" {
		return nil, errors.New("server config missing token")
	}
	m, err := ParseMode(string(cfg.Mode))
	if err != nil {
		return nil, err
	}
	cfg.Mode = m
	return &cfg, nil
}

func LoadClientConfig(path string) (*ClientConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg ClientConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	if cfg.Server == "" {
		return nil, errors.New("client config missing server")
	}
	if cfg.Token == "" {
		return nil, errors.New("client config missing token")
	}
	m, err := ParseMode(string(cfg.Mode))
	if err != nil {
		return nil, err
	}
	cfg.Mode = m
	return &cfg, nil
}

// BuildShareURI creates a standardized whynet:// URI.
func BuildShareURI(cfg ClientConfig, remark string) string {
	u := &url.URL{
		Scheme: "whynet",
		User:   url.User(cfg.Token),
		Host:   cfg.Server,
	}
	q := url.Values{}
	mode := cfg.Mode
	if mode == "" {
		mode = ModeHybrid
	}
	q.Set("mode", string(mode))
	if cfg.SNI != "" {
		q.Set("sni", cfg.SNI)
	}
	if cfg.Insecure {
		q.Set("insecure", "1")
	}
	if cfg.PinSHA256 != "" {
		q.Set("pinSHA256", strings.ToLower(strings.ReplaceAll(cfg.PinSHA256, ":", "")))
	}
	if cfg.UpMbps > 0 {
		q.Set("up", strconv.FormatUint(uint64(cfg.UpMbps), 10))
	}
	if cfg.DownMbps > 0 {
		q.Set("down", strconv.FormatUint(uint64(cfg.DownMbps), 10))
	}
	u.RawQuery = q.Encode()
	if remark != "" {
		u.Fragment = remark
	}
	return u.String()
}

// ParseShareURI parses a whynet:// URI into ClientConfig.
func ParseShareURI(raw string) (*ClientConfig, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if u.Scheme != "whynet" {
		return nil, fmt.Errorf("expected whynet:// scheme, got %q", u.Scheme)
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("whynet URI missing auth token")
	}
	if u.Host == "" {
		return nil, errors.New("whynet URI missing server host:port")
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return nil, fmt.Errorf("whynet URI invalid host:port %q: %w", u.Host, err)
	}
	q := u.Query()
	m, err := ParseMode(q.Get("mode"))
	if err != nil {
		return nil, err
	}
	cfg := &ClientConfig{
		Server:    u.Host,
		Token:     u.User.Username(),
		SNI:       q.Get("sni"),
		Mode:      m,
		Insecure:  q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") || q.Get("allowInsecure") == "1",
		PinSHA256: strings.ToLower(strings.ReplaceAll(q.Get("pinSHA256"), ":", "")),
	}
	if cfg.SNI == "" {
		host, _, _ := net.SplitHostPort(u.Host)
		cfg.SNI = host
	}
	if v := q.Get("up"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 32); err == nil {
			cfg.UpMbps = uint32(n)
		}
	}
	if v := q.Get("down"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 32); err == nil {
			cfg.DownMbps = uint32(n)
		}
	}
	return cfg, nil
}
