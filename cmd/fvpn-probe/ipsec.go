package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"

	"f-forti/internal/ike"
)

type ipsecOptions struct {
	server, user, localID, outFile string
	phase1, phase2                 string
	initOnly, redact               bool
	wait                           time.Duration
}

// probeIPsec tests an IKEv2 dial-up gateway. With initOnly it stops before
// anything secret or personal is sent.
func probeIPsec(ctx context.Context, o ipsecOptions) error {
	cfg, err := ike.ParseServer(o.server)
	if err != nil {
		return err
	}
	cfg.LocalID = o.localID
	if cfg.Phase1, err = ike.ParsePhase(o.phase1); err != nil {
		return err
	}
	if cfg.Phase2, err = ike.ParsePhase(o.phase2); err != nil {
		return err
	}
	out := &strings.Builder{}
	var domains []string
	finish := func() error {
		text := out.String()
		if o.redact {
			text = redactText(text, cfg.Host, domains)
		}
		fmt.Println(text)
		if o.outFile != "" {
			return os.WriteFile(o.outFile, []byte(text), 0o600)
		}
		return nil
	}

	ictx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	s, err := ike.Dial(ictx, cfg)
	if err != nil {
		if errors.Is(err, ike.ErrNoAnswer) {
			return fmt.Errorf("%w (UDP blocked on the way, wrong port, or the gateway ignores this proposal)", err)
		}
		return err
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Close(cctx); err != nil {
			fmt.Fprintf(os.Stderr, "disconnect error: %v\n", err)
		}
	}()

	i := s.Info
	fmt.Fprintf(out, "\n== IKE_SA_INIT ==\n")
	fmt.Fprintf(out, "Gateway       : %s (%s), answered in %d ms\n", cfg.Host, i.Remote, i.RTT.Milliseconds())
	fmt.Fprintf(out, "Phase 1       : %s\n", i.Algorithms)
	fmt.Fprintf(out, "NAT traversal : %v (NAT on this side: %v, on the gateway side: %v)\n", i.NATTraversal, i.NATLocal, i.NATRemote)
	fmt.Fprintf(out, "Fragmentation : %v\n", i.Fragmentation)
	for _, n := range i.Notifies {
		fmt.Fprintf(out, "Notify        : %s\n", n)
	}
	for _, v := range i.VendorIDs {
		fmt.Fprintf(out, "Vendor ID     : %s\n", printable(v))
	}
	if o.initOnly {
		return finish()
	}

	in := bufio.NewReader(os.Stdin)
	cr := ike.Credentials{PSK: readSecret(in, "Pre-shared key: "), User: o.user}
	if cr.User == "" {
		cr.User = prompt(in, "Username: ")
	}
	cr.Password = readSecret(in, "Password: ")

	fmt.Fprintf(out, "\n== Sign-in ==\n")
	actx, cancel := context.WithTimeout(ctx, o.wait)
	defer cancel()
	r, err := s.Auth(actx, cr, func(l string) {
		fmt.Fprintln(os.Stderr, l)
		fmt.Fprintln(out, l)
	})
	if r != nil {
		domains = r.Domains
		summarizeIPsec(out, r)
	}
	if err != nil {
		fmt.Fprintf(out, "FAILED        : %v\n", err)
	}
	return errors.Join(err, finish())
}

func summarizeIPsec(out *strings.Builder, r *ike.Result) {
	fmt.Fprintf(out, "\n== Tunnel configuration ==\n")
	fmt.Fprintf(out, "Phase 2       : %s\n", r.Algorithms)
	fmt.Fprintf(out, "Gateway ID    : %s\n", orNone(r.GatewayID))
	fmt.Fprintf(out, "Version       : %s\n", orNone(r.Version))
	addr := ""
	if r.Address.IsValid() {
		addr = r.Address.String()
	}
	fmt.Fprintf(out, "Assigned IP   : %s mask %s\n", orNone(addr), orNone(r.Netmask))
	for _, d := range r.DNS {
		fmt.Fprintf(out, "DNS           : %s\n", d)
	}
	fmt.Fprintf(out, "Split DNS     : %s\n", orNone(strings.Join(r.Domains, ", ")))
	fmt.Fprintf(out, "Selectors     : local %s, remote %s\n", orNone(strings.Join(r.TSi, ", ")), orNone(strings.Join(r.TSr, ", ")))
	fmt.Fprintf(out, "Split tunnel  : %d networks\n", len(r.Subnets))
	for _, p := range r.Subnets {
		fmt.Fprintf(out, "                %s\n", p)
	}
	for _, a := range r.Other {
		fmt.Fprintf(out, "Attribute     : %d = %s\n", a.Type, printable(a.Value))
	}
	for _, n := range r.Notifies {
		fmt.Fprintf(out, "Notify        : %s %x\n", n, n.Data)
	}
}

// printable shows bytes as text if they are text, else as hex.
func printable(b []byte) string {
	for _, r := range string(b) {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return fmt.Sprintf("%x", b)
		}
	}
	return string(b)
}
