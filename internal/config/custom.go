package config

import (
	"errors"
	"fmt"
	"strings"
)

// Keep the reserved IDs independent of platform-specific process matchers.
// The preset test checks every built-in against this list.
func IsPresetID(id string) bool {
	switch id {
	case "claude", "chatgpt", "codex", "cursor", "windsurf", "t3code",
		"antigravity", "antigravity-ide", "copilot", "gemini", "perplexity",
		"telegram", "discord", "slack", "zoom":
		return true
	}
	return false
}

// ValidateCustomApps checks the shared policy namespace even when a built-in
// is currently disabled. Rules for disabled applications are retained.
func (c *Config) ValidateCustomApps() error {
	seen := make(map[string]bool, len(c.CustomApps))
	for _, a := range c.CustomApps {
		id := strings.ToLower(strings.TrimSpace(a.Name))
		if id == "" || len(a.Match) == 0 {
			return errors.New("custom_apps: name and match are required")
		}
		if IsPresetID(id) || seen[id] {
			return fmt.Errorf("custom_apps: duplicate or reserved app %q", id)
		}
		seen[id] = true
		for _, raw := range a.Match {
			pattern := strings.TrimSpace(raw)
			if pattern == "" || pattern == "args:" {
				return fmt.Errorf("custom_apps: empty match pattern for %q", id)
			}
		}
	}
	return nil
}
