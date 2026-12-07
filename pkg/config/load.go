package config

import (
	"fmt"

	"github.com/BurntSushi/toml"
)

// DefaultMTU is the tunnel MTU used when Config.MTU is unset.
const DefaultMTU = 1420

// Load parses a tunnelplan.toml document and applies defaults.
// Unknown keys are rejected so that typos in a hand-written file are caught
// by check instead of being silently ignored.
func Load(data []byte) (*Config, error) {
	var cfg Config
	md, err := toml.Decode(string(data), &cfg)
	if err != nil {
		return nil, err
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return nil, fmt.Errorf("unknown key %q", undecoded[0].String())
	}
	cfg.applyDefaults()
	return &cfg, nil
}

func (cfg *Config) applyDefaults() {
	if cfg.MTU == 0 {
		cfg.MTU = DefaultMTU
	}
	for _, tun := range cfg.IntTunnels {
		if tun.Type == "" {
			tun.Type = "ip6gre"
		}
		if tun.MTU == 0 {
			tun.MTU = cfg.MTU
		}
	}
	for _, node := range cfg.Nodes {
		for _, tun := range node.ExtTunnels {
			if tun.MTU == 0 {
				tun.MTU = cfg.MTU
			}
		}
	}
}

// EffectiveMTU returns the MTU of an internal tunnel after defaults.
func (tun *IntTunnel) EffectiveMTU(cfg *Config) int {
	if tun.MTU != 0 {
		return tun.MTU
	}
	if cfg.MTU != 0 {
		return cfg.MTU
	}
	return DefaultMTU
}

// EffectiveMTU returns the MTU of an external tunnel after defaults.
func (tun *ExtTunnel) EffectiveMTU(cfg *Config) int {
	if tun.MTU != 0 {
		return tun.MTU
	}
	if cfg.MTU != 0 {
		return cfg.MTU
	}
	return DefaultMTU
}
