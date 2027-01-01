package node

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	dnsMethodSocks5 = "socks5"
	dnsMethodSSH    = "ssh"
	dnsMethodCustom = "custom"
	dnsMethodXray   = "xray"
)

var dnsLoginName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

type dnsLogin struct {
	User, Password string
}

func dnsMethod(settings map[string]any, cotten bool) string {
	switch method := strings.ToLower(asString(settings["method"])); method {
	case dnsMethodSocks5, dnsMethodSSH, dnsMethodCustom, dnsMethodXray:
		return method
	}
	if asString(settings["upstream_mode"]) == "custom" {
		return dnsMethodCustom
	}
	return dnsMethodSocks5
}

func parseDNSLogins(settings map[string]any) ([]dnsLogin, error) {
	var logins []dnsLogin
	if items, ok := settings["users"].([]any); ok {
		for _, item := range items {
			entry, _ := item.(map[string]any)
			logins = append(logins, dnsLogin{strings.TrimSpace(asString(entry["username"])), asString(entry["password"])})
		}
	} else if user := asString(settings["username"]); user != "" {
		logins = append(logins, dnsLogin{user, asString(settings["password"])})
	}
	seen := map[string]bool{}
	for _, login := range logins {
		if !dnsLoginName.MatchString(login.User) {
			return nil, fmt.Errorf("username %q must be 1 to 32 lowercase letters, digits, underscores or hyphens, starting with a letter or underscore", login.User)
		}
		if login.Password == "" || len(login.Password) > 255 || strings.ContainsAny(login.Password, "\r\n\x00") {
			return nil, fmt.Errorf("user %q needs a password of 1 to 255 characters on one line", login.User)
		}
		if seen[login.User] {
			return nil, fmt.Errorf("user %q is listed twice", login.User)
		}
		seen[login.User] = true
	}
	return logins, nil
}

func requireDNSLogins(method string, settings map[string]any) ([]dnsLogin, error) {
	if method != dnsMethodSocks5 && method != dnsMethodSSH {
		return nil, nil
	}
	logins, err := parseDNSLogins(settings)
	if err != nil {
		return nil, err
	}
	if len(logins) == 0 {
		return nil, errors.New("at least one user with a password is required")
	}
	return logins, nil
}
