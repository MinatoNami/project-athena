package helper

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
)

const (
	nftTable      = "athena_helper"
	minIPv4Prefix = 8
	minIPv6Prefix = 16
)

type Resolver func(host string) ([]net.IP, error)

type Firewall struct {
	Run       Runner
	Protected func() ([]string, error)
	Resolve   Resolver
}

type firewallParams struct {
	CIDR      string `json:"cidr"`
	Direction string `json:"direction"`
}

type indicatorParams struct {
	Indicator string `json:"indicator"`
	Direction string `json:"direction"`
}

type hookSpec struct {
	chain string
	match string
}

var (
	inboundHook  = hookSpec{chain: "input", match: "saddr"}
	outboundHook = hookSpec{chain: "output", match: "daddr"}
)

type firewallOp struct {
	fw      *Firewall
	grantID string
	network *net.IPNet
	hooks   []hookSpec
}

type IndicatorBlock struct {
	Firewall *Firewall
}

func (i *IndicatorBlock) Prepare(grantID string, raw json.RawMessage) (Operation, error) {
	var p indicatorParams
	if err := decodeParams(raw, &p, "indicator", "direction"); err != nil {
		return nil, err
	}
	return i.Firewall.prepare(grantID, p.Indicator, p.Direction)
}

func (f *Firewall) Prepare(grantID string, raw json.RawMessage) (Operation, error) {
	var p firewallParams
	if err := decodeParams(raw, &p, "cidr", "direction"); err != nil {
		return nil, err
	}
	return f.prepare(grantID, p.CIDR, p.Direction)
}

func (f *Firewall) prepare(grantID, address, direction string) (Operation, error) {
	network, err := ParseBlockAddress(address)
	if err != nil {
		return nil, err
	}
	op := &firewallOp{fw: f, grantID: grantID, network: network}
	switch direction {
	case "inbound":
		op.hooks = []hookSpec{inboundHook}
	case "outbound":
		op.hooks = []hookSpec{outboundHook}
	case "both":
		op.hooks = []hookSpec{inboundHook, outboundHook}
	default:
		return nil, refuse("direction must be inbound, outbound or both")
	}
	return op, nil
}

func ParseBlockAddress(value string) (*net.IPNet, error) {
	var network *net.IPNet
	if ip := net.ParseIP(value); ip != nil {
		bits := 128
		if ip.To4() != nil {
			ip, bits = ip.To4(), 32
		}
		network = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
	} else {
		_, parsed, err := net.ParseCIDR(value)
		if err != nil {
			return nil, refuse("address must be an IP address or CIDR network")
		}
		network = parsed
	}
	ones, bits := network.Mask.Size()
	if bits == 32 && ones < minIPv4Prefix || bits == 128 && ones < minIPv6Prefix {
		return nil, refuse("refusing to block a network wider than /%d (IPv4) or /%d (IPv6)",
			minIPv4Prefix, minIPv6Prefix)
	}
	for _, special := range []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback, net.IPv4zero, net.IPv6unspecified} {
		if network.Contains(special) {
			return nil, refuse("refusing to block loopback or unspecified addresses")
		}
	}
	return network, nil
}

func (o *firewallOp) family() string {
	if _, bits := o.network.Mask.Size(); bits == 32 {
		return "ip"
	}
	return "ip6"
}

func (o *firewallOp) comment() string { return "athena-" + o.grantID }

func (o *firewallOp) Preflight() error {
	if o.fw.Protected == nil || o.fw.Resolve == nil {
		return refuse("the helper does not know Athena's management path; refusing firewall changes")
	}
	hosts, err := o.fw.Protected()
	if err != nil || len(hosts) == 0 {
		return refuse("the helper does not know Athena's management path; refusing firewall changes")
	}
	for _, host := range hosts {
		ips := []net.IP{net.ParseIP(host)}
		if ips[0] == nil {
			resolved, err := o.fw.Resolve(host)
			if err != nil || len(resolved) == 0 {
				return refuse("cannot resolve protected host %s; refusing firewall changes", host)
			}
			ips = resolved
		}
		for _, ip := range ips {
			if o.network.Contains(ip) {
				return refuse("refusing to block %s: it covers Athena's management path (%s)", o.network, host)
			}
		}
	}
	return nil
}

func (o *firewallOp) listing(args ...string) (nftListing, error) {
	var listing nftListing
	out, err := o.fw.Run.Run("nft", args...)
	if err != nil {
		return listing, err
	}
	if err := json.Unmarshal([]byte(out), &listing); err != nil {
		return listing, fmt.Errorf("nft listing is not JSON: %w", err)
	}
	return listing, nil
}

// nft exits with the same status for a missing table and for any other listing
// failure, so absence is read from a list of tables that nft did return.
func (o *firewallOp) tablePresent() (bool, error) {
	listing, err := o.listing("-j", "list", "tables")
	if err != nil {
		return false, fmt.Errorf("cannot list the nftables tables: %w", err)
	}
	for _, item := range listing.Nftables {
		if item.Table != nil && item.Table.Family == "inet" && item.Table.Name == nftTable {
			return true, nil
		}
	}
	return false, nil
}

func (o *firewallOp) Snapshot() (json.RawMessage, error) {
	present, err := o.tablePresent()
	if err != nil {
		return nil, err
	}
	if !present {
		return mustJSON(map[string]any{"table_present": false}), nil
	}
	out, err := o.fw.Run.Run("nft", "-j", "list", "table", "inet", nftTable)
	if err != nil {
		return nil, err
	}
	if !json.Valid([]byte(out)) {
		return nil, fmt.Errorf("nft returned a ruleset that is not JSON")
	}
	return mustJSON(map[string]any{"table_present": true, "ruleset": json.RawMessage(out)}), nil
}

func (o *firewallOp) Apply() error {
	if _, err := o.fw.Run.Run("nft", "add", "table", "inet", nftTable); err != nil {
		return err
	}
	for _, h := range o.hooks {
		if _, err := o.fw.Run.Run("nft", "add", "chain", "inet", nftTable, h.chain,
			"{", "type", "filter", "hook", h.chain, "priority", "0", ";", "policy", "accept", ";", "}"); err != nil {
			return err
		}
		if _, err := o.fw.Run.Run("nft", "add", "rule", "inet", nftTable, h.chain,
			o.family(), h.match, o.network.String(), "drop", "comment", strconv.Quote(o.comment())); err != nil {
			return err
		}
	}
	return nil
}

type nftListing struct {
	Nftables []struct {
		Table *struct {
			Family string `json:"family"`
			Name   string `json:"name"`
		} `json:"table"`
		Chain *struct {
			Name string `json:"name"`
		} `json:"chain"`
		Rule *struct {
			Chain   string `json:"chain"`
			Handle  int64  `json:"handle"`
			Comment string `json:"comment"`
		} `json:"rule"`
	} `json:"nftables"`
}

func (l nftListing) hasChain(name string) bool {
	for _, item := range l.Nftables {
		if item.Chain != nil && item.Chain.Name == name {
			return true
		}
	}
	return false
}

func (o *firewallOp) handles(chain string) ([]int64, error) {
	listing, err := o.listing("-j", "-a", "list", "chain", "inet", nftTable, chain)
	if err != nil {
		return nil, err
	}
	var found []int64
	for _, item := range listing.Nftables {
		if item.Rule != nil && item.Rule.Chain == chain && item.Rule.Comment == o.comment() {
			found = append(found, item.Rule.Handle)
		}
	}
	return found, nil
}

func (o *firewallOp) Verify(json.RawMessage) (bool, error) {
	for _, h := range o.hooks {
		found, err := o.handles(h.chain)
		if err != nil {
			return false, err
		}
		if len(found) != 1 {
			return false, nil
		}
	}
	return true, nil
}

func (o *firewallOp) Rollback(json.RawMessage) error {
	present, err := o.tablePresent()
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	table, err := o.listing("-j", "list", "table", "inet", nftTable)
	if err != nil {
		return fmt.Errorf("cannot list the %s table: %w", nftTable, err)
	}
	for _, h := range o.hooks {
		if !table.hasChain(h.chain) {
			continue
		}
		found, err := o.handles(h.chain)
		if err != nil {
			return err
		}
		for _, handle := range found {
			if _, err := o.fw.Run.Run("nft", "delete", "rule", "inet", nftTable, h.chain,
				"handle", strconv.FormatInt(handle, 10)); err != nil {
				return err
			}
		}
		remaining, err := o.handles(h.chain)
		if err != nil {
			return err
		}
		if len(remaining) != 0 {
			return fmt.Errorf("the block rule is still present in %s after removal", h.chain)
		}
	}
	return nil
}
