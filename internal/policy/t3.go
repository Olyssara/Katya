package policy

import (
	"regexp"
	"strings"
)

var downloadExecRE = regexp.MustCompile(`(?i)(curl|wget)[^|;]*\|\s*(sudo\s+)?(sh|bash|zsh|dash|ksh)`)

// sshdUnits are units whose restart/stop could cut the management path.
func isSSHDUnit(unit string) bool {
	base := strings.TrimSuffix(strings.TrimSuffix(unit, ".service"), ".socket")
	return base == "ssh" || base == "sshd"
}

func isWrite(a Action) bool {
	base, rest := command(a.Argv)
	if a.Tool == "write_file_with_backup" {
		return true
	}
	switch base {
	case "rm", "mv", "cp", "chmod", "chown", "chgrp", "tee", "dd", "truncate", "touch", "ln", "install":
		return true
	case "sed":
		return hasArg(rest, "-i") || shortFlag(rest, 'i')
	}
	return false
}

func isShell(base string) bool {
	switch base {
	case "sh", "bash", "dash", "zsh", "ksh":
		return true
	}
	return false
}

// matchT3 returns a non-empty reason when the action is on the forbidden list
// from docs/policy-engine.md §1. The list is hard-coded and not configurable.
func matchT3(a Action) string {
	base, rest := command(a.Argv)
	paths := actionPaths(a)

	write := isWrite(a)
	for _, p := range paths {
		if denyRead(p) {
			return "touching a deny-listed secret file"
		}
		if write && sensitiveWrite(p) {
			return "modifying SSH, identity, sudoers or Katya state"
		}
	}

	if base == "rm" {
		recursive := shortFlag(rest, 'r') || shortFlag(rest, 'R') || hasArg(rest, "--recursive")
		if recursive {
			for _, arg := range rest {
				if strings.HasPrefix(arg, "-") {
					continue
				}
				if protectedRoot(resolvePath(arg)) {
					return "recursive deletion of a protected root"
				}
			}
		}
	}

	switch base {
	case "mkfs", "fdisk", "parted", "wipefs", "sfdisk", "gdisk":
		return "disk formatting or partitioning"
	case "dd":
		for _, arg := range rest {
			if strings.HasPrefix(arg, "of=/dev/") {
				return "writing to a block device"
			}
		}
	case "shutdown", "reboot", "halt", "poweroff":
		return "host power control"
	case "systemctl":
		if len(rest) >= 2 {
			switch rest[0] {
			case "reboot", "poweroff", "halt", "kexec":
				return "host power control"
			case "stop", "disable", "mask", "restart", "reload":
				if isSSHDUnit(rest[1]) {
					return "SSH daemon control"
				}
				if strings.HasPrefix(rest[1], "katya-") {
					return "tampering with Katya itself"
				}
			}
		}
	case "useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel",
		"passwd", "chpasswd", "visudo", "vipw", "vigr", "chage":
		return "user, group or sudoers management"
	case "iptables", "ip6tables":
		if hasArg(rest, "-F") || hasArg(rest, "--flush") || hasArg(rest, "-X") ||
			(hasArg(rest, "-P") && hasArg(rest, "DROP")) {
			return "firewall flush or default-deny change"
		}
	case "nft":
		if len(rest) > 0 && rest[0] == "flush" {
			return "firewall flush"
		}
	case "ufw":
		if len(rest) > 0 && (rest[0] == "disable" || rest[0] == "reset") {
			return "firewall disable"
		}
	case "firewall-cmd":
		if hasArg(rest, "--panic-on") {
			return "firewall panic mode"
		}
	case "nc", "netcat", "ncat", "socat":
		if hasArg(rest, "-e") || hasArg(rest, "--exec") ||
			strings.Contains(strings.Join(rest, " "), "exec:") {
			return "reverse shell"
		}
	case "ip":
		if len(rest) >= 2 {
			switch rest[0] {
			case "link", "addr", "address", "route", "rule", "neigh":
				switch rest[1] {
				case "add", "del", "delete", "set", "flush", "change", "replace":
					return "network interface or route change"
				}
			}
		}
	case "ifconfig":
		if hasArg(rest, "down") {
			return "network interface change"
		}
	case "nmcli":
		if hasArg(rest, "modify") || hasArg(rest, "down") {
			return "network configuration change"
		}
	}

	if isShell(base) {
		for i, arg := range rest {
			if arg == "-c" && i+1 < len(rest) {
				script := strings.Join(rest[i+1:], " ")
				if downloadExecRE.MatchString(script) ||
					strings.Contains(script, "/dev/tcp/") ||
					strings.Contains(script, "nc -e") {
					return "download-and-execute or reverse shell"
				}
			}
		}
	}
	return ""
}
