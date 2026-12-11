package policy

import (
	"strings"
)

// builtinRules are the compiled-in defaults. Admin rule sources
// (policy.d/*.yaml) are not implemented yet.
func builtinRules() []rule {
	return []rule{
		{id: "systemctl-read", tier: TierT0, match: systemctlRead},
		{id: "journalctl-read", tier: TierT0, match: journalctlRead},
		{id: "resource-read", tier: TierT0, match: resourceRead},
		{id: "config-test", tier: TierT0, match: configTest},
		{id: "read-file-logs", tier: TierT0, match: readFileLogs},
		{id: "restart-unit", tier: TierT1, match: restartUnit},
		{id: "systemctl-restart", tier: TierT1, match: systemctlRestart},
		{id: "edit-nginx-conf", tier: TierT1, match: editNginxConf},
		{id: "schedule-restart", tier: TierT1, match: scheduleRestart},
		{id: "package-management", tier: TierT2, match: packageManagement},
	}
}

func systemctlRead(a Action, ctx *Context) bool {
	base, rest := command(a.Argv)
	if base != "systemctl" || len(rest) < 2 {
		return false
	}
	switch rest[0] {
	case "status", "show", "is-active", "is-failed", "cat":
	default:
		return false
	}
	return unitRE.MatchString(rest[1]) && contains(ctx.MonitoredUnits, rest[1])
}

func journalctlRead(a Action, _ *Context) bool {
	base, rest := command(a.Argv)
	if base != "journalctl" {
		return false
	}
	for _, arg := range rest {
		if strings.HasPrefix(arg, "--vacuum") || arg == "--rotate" || arg == "--flush" {
			return false
		}
	}
	return true
}

func resourceRead(a Action, _ *Context) bool {
	base, rest := command(a.Argv)
	switch base {
	case "df", "free", "ps", "uptime":
		return true
	case "ss":
		return len(rest) == 1 && rest[0] == "-tlnp"
	}
	return false
}

func configTest(a Action, _ *Context) bool {
	base, rest := command(a.Argv)
	if !hasArg(rest, "-t") {
		return false
	}
	switch base {
	case "nginx", "apachectl", "httpd", "sshd":
		return true
	}
	return a.Tool == "config_test" && base != ""
}

func readFileLogs(a Action, _ *Context) bool {
	if a.Tool != "read_file" || a.Path == "" {
		return false
	}
	p := resolvePath(a.Path)
	return strings.HasPrefix(p, "/etc/nginx/") || strings.HasPrefix(p, "/var/log/")
}

func restartUnit(a Action, ctx *Context) bool {
	if a.Tool != "restart_unit" && a.Tool != "reload_unit" {
		return false
	}
	return unitRE.MatchString(a.Unit) && contains(ctx.PlanUnits, a.Unit)
}

func systemctlRestart(a Action, ctx *Context) bool {
	base, rest := command(a.Argv)
	if base != "systemctl" || len(rest) != 2 {
		return false
	}
	if rest[0] != "restart" && rest[0] != "reload" {
		return false
	}
	return unitRE.MatchString(rest[1]) && contains(ctx.PlanUnits, rest[1])
}

func editNginxConf(a Action, _ *Context) bool {
	if a.Tool != "write_file_with_backup" || a.Path == "" {
		return false
	}
	if a.Size < 0 || a.Size > 262144 {
		return false
	}
	p := resolvePath(a.Path)
	return strings.HasPrefix(p, "/etc/nginx/") && strings.HasSuffix(p, ".conf")
}

func scheduleRestart(a Action, ctx *Context) bool {
	if a.Tool != "schedule_restart" {
		return false
	}
	return unitRE.MatchString(a.Unit) && contains(ctx.PlanUnits, a.Unit)
}

func packageManagement(a Action, _ *Context) bool {
	base, rest := command(a.Argv)
	switch base {
	case "apt", "apt-get", "dnf", "yum", "zypper", "apk", "pacman":
	default:
		return false
	}
	for _, arg := range rest {
		switch arg {
		case "install", "upgrade", "dist-upgrade", "full-upgrade", "remove", "purge":
			return true
		}
	}
	return false
}
