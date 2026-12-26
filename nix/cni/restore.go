// Verify shared CNI rules and append a container's rules in one restore.
// Never use chain declarations. Even with --noflush a declaration can
// flush an existing chain. -N must fail on an existing name.
package utils

import (
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

var (
	nucleusID = regexp.MustCompile("^nucleus-[a-f0-9]{64}$")
	ruleToken = regexp.MustCompile("^[-a-zA-Z0-9_./:,!]+$")
	ruleLabel = regexp.MustCompile("^[-a-zA-Z0-9_.: \"\\/()|]+$")
)

type RuleCheck struct {
	Chain string
	Args  []string
}

func writeRule(b *strings.Builder, op, chain string, args []string) bool {
	if !ruleToken.MatchString(chain) || len(args) == 0 {
		return false
	}
	b.WriteString(op + " " + chain)
	for i, arg := range args {
		if i > 0 && args[i-1] == "--comment" {
			if !ruleLabel.MatchString(arg) {
				return false
			}
			arg = strconv.Quote(arg)
		} else if !ruleToken.MatchString(arg) {
			return false
		}
		b.WriteString(" " + arg)
	}
	b.WriteByte('\n')
	return true
}

func transaction(id, table, chain, parent string, rules, entries [][]string, checks []RuleCheck) string {
	if !nucleusID.MatchString(id) || len(rules) == 0 {
		return ""
	}
	switch table {
	case "nat":
		if !strings.HasPrefix(chain, "CNI-") || !ruleToken.MatchString(chain) ||
			(parent != "POSTROUTING" && parent != "CNI-HOSTPORT-DNAT") || len(entries) == 0 {
			return ""
		}
	case "filter":
		if chain != "CNI-FORWARD" || len(checks) == 0 || len(entries) != 0 {
			return ""
		}
	default:
		return ""
	}

	var b strings.Builder
	b.WriteString("*" + table + "\n")
	for _, check := range checks {
		if !writeRule(&b, "-C", check.Chain, check.Args) {
			return ""
		}
	}
	if table == "nat" {
		b.WriteString("-N " + chain + "\n")
	}
	for _, rule := range rules {
		if !writeRule(&b, "-A", chain, rule) {
			return ""
		}
	}
	for _, entry := range entries {
		if !writeRule(&b, "-A", parent, entry) {
			return ""
		}
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

func restore(input string) bool {
	if input == "" {
		return false
	}
	cmd := exec.Command("iptables-restore", "--wait", "--noflush")
	cmd.Stdin = strings.NewReader(input)
	return cmd.Run() == nil
}

func InstallNAT(id, chain, parent string, rules, entries [][]string, checks ...RuleCheck) bool {
	return restore(transaction(id, "nat", chain, parent, rules, entries, checks))
}

// The engine serializes ADD and DEL under the CNI lock. Unlike a private
// NAT chain, CNI-FORWARD can contain stale or partially installed rules.
// Leave any possible repeat to the plugin's ordinary AppendUnique path.
func InstallForward(id string, ip net.IP, rules [][]string, checks []RuleCheck) bool {
	if !nucleusID.MatchString(id) || ip.To4() == nil {
		return false
	}
	existing, err := exec.Command("iptables", "--wait", "-t", "filter", "-S", "CNI-FORWARD").Output()
	if err != nil || strings.Contains(string(existing), ip.String()) {
		return false
	}
	return restore(transaction(id, "filter", "CNI-FORWARD", "", rules, nil, checks))
}
