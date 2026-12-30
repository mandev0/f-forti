package main

import (
	"bufio"
	"context"
	"log"
	"net/netip"
	"time"

	"f-forti/internal/cliauth"
	"f-forti/internal/ike"
)

type ipsecOptions struct {
	server, localID, user string
	phase1, phase2        string
	wait                  time.Duration
	link                  ike.LinkConfig
}

// ipsecUp signs in to an IKEv2 gateway and starts the tunnel.
func ipsecUp(ctx context.Context, in *bufio.Reader, o ipsecOptions) (*ike.Link, *ike.Result, error) {
	cfg, err := ike.ParseServer(o.server)
	if err != nil {
		return nil, nil, err
	}
	cfg.LocalID = o.localID
	if cfg.Phase1, err = ike.ParsePhase(o.phase1); err != nil {
		return nil, nil, err
	}
	if cfg.Phase2, err = ike.ParsePhase(o.phase2); err != nil {
		return nil, nil, err
	}
	if o.link.IKELife == 0 {
		o.link.IKELife, o.link.ChildLife = cfg.Phase1.Lifetime(), cfg.Phase2.Lifetime()
	}
	cr := ike.Credentials{User: o.user}
	if cr.PSK, err = cliauth.ReadSecret(in, "Pre-shared key: "); err != nil {
		return nil, nil, err
	}
	if cr.User == "" {
		cr.User = cliauth.Prompt(in, "Username: ")
	}
	if cr.Password, err = cliauth.ReadSecret(in, "Password: "); err != nil {
		return nil, nil, err
	}
	actx, cancel := context.WithTimeout(ctx, o.wait)
	defer cancel()
	return ike.Connect(actx, cfg, cr, o.link, func(m string) { log.Print(m) })
}

func routed(nets []netip.Prefix, a netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}
