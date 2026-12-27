package ui

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/avazar/zaslon/internal/guard"
	"github.com/avazar/zaslon/internal/procs"
)

func permissionTitle(edit guard.PermissionEdit) string {
	scope := edit.App
	if scope == "" {
		scope = T("edit.shared")
	} else if p, ok := procs.PresetByID(scope); ok {
		scope = p.Name
	}
	return guard.DiagnosticText(strings.Join([]string{scope, strings.TrimSpace(T("edit."+edit.Op) + " " + edit.Value), T("edit." + edit.Result)}, " · "))
}

// The receipt describes what was saved. Its explanation follows the actual
// guard verdict, including parent policies and prior negative evidence.
func permissionNotice(s guard.Snapshot, a guard.Activity) any {
	e := a.LastEdit
	if e.ID == 0 {
		return nil
	}
	edit := e.Edit
	var lines []string
	switch {
	case e.Error != "":
		lines = append(lines, e.Error)
	case s.Paused() || len(s.Errors) > 0:
		lines = append(lines, StatusLine(s))
	case a.Pending:
		lines = append(lines, T("edit.verify"))
	default:
		if edit.Current {
			ip, cc := s.IP, s.Country
			if edit.IPv6 {
				ip, cc = s.IP6, s.Country6
			}
			if edit.Op == "add_ip" && ip != "" && ip != edit.Value {
				lines = append(lines, T("edit.changed")+" · "+IPWithCountry(ip, cc))
			}
			if edit.Op == "add_country" && cc != "" && cc != edit.Value {
				lines = append(lines, T("edit.other_country")+" · "+Country(cc))
			}
		}
		for _, gr := range s.Groups {
			own, individual := s.Config.AppRules[gr.Key]
			if !individual {
				own = s.Config.Allow
			}
			for _, name := range gr.Apps {
				if edit.App != "" && appID(name) != edit.App {
					continue
				}
				frozen := s.FrozenApps[appID(name)]
				if !slices.Contains(gr.Running, name) && frozen == 0 {
					continue
				}
				if frozen == 0 {
					if len(gr.Warnings) > 0 {
						lines = append(lines, T("edit.running", name)+" · "+reasonText(gr.Warnings[0]))
					} else {
						lines = append(lines, T("edit.running", name))
					}
					continue
				}
				parts := []string{T("edit.held", name)}
				if individual && edit.App == "" {
					parts = append(parts, T("edit.own"))
				}
				why := reasonText(gr.Reason)
				if len(gr.Issues) > 0 {
					why = domainIssueList(gr.Issues)
				} else if gr.Reason == guard.IPNotAllowed || gr.Reason == guard.IPv6Leak {
					family, ip, cc := "IPv4", s.IP, s.Country
					if gr.Reason == guard.IPv6Leak {
						family, ip, cc = "IPv6", s.IP6, s.Country6
					}
					if ip != "" && !own.Matches(ip, cc) {
						why = T("edit.exit", family+" "+IPWithCountry(ip, cc))
					}
					if len(own.Countries) > 0 {
						why += " · " + T("edit.allowed") + " " + strings.Join(own.Countries, ", ")
					}
				}
				lines = append(lines, strings.Join(append(parts, why), " · "))
			}
		}
		if len(lines) == 0 && edit.App != "" {
			lines = append(lines, T("edit.idle"))
		} else if len(lines) == 0 && len(s.Config.Apps) == 0 && len(s.Config.CustomApps) == 0 {
			lines = append(lines, T("edit.empty"))
		}
	}
	return map[string]any{"id": e.ID, "title": permissionTitle(edit), "lines": lines, "error": e.Error != ""}
}

func exitWarnings(a guard.Activity) []map[string]any {
	var warnings []map[string]any
	for i, stats := range []guard.ExitStats{a.IPv4, a.IPv6} {
		if stats.Unstable() {
			warnings = append(warnings, map[string]any{"family": []string{"IPv4", "IPv6"}[i], "count": stats.CountryChanges, "countries": stats.Countries})
		}
	}
	return warnings
}

func serviceChecks(a guard.Activity) []map[string]any {
	var rows []map[string]any
	for i := len(a.Checks) - 1; i >= 0; i-- {
		c := a.Checks[i]
		var details []string
		title := []string{fmt.Sprintf("#%d", c.ID)}
		kind := "info"
		family := func(label string, services, answers []string, votes int, conflict bool, ip, cc string) {
			if len(answers) == 0 {
				return
			}
			summary := T("poll.votes", votes, len(answers))
			if conflict {
				summary, kind = T("poll.split"), "warn"
			}
			title = append(title, label+" "+summary)
			for j, v := range answers {
				host := fmt.Sprintf("#%d", j+1)
				if j < len(services) {
					if u, err := url.Parse(services[j]); err == nil && u.Hostname() != "" {
						host = u.Hostname()
					}
				}
				if _, err := netip.ParseAddr(v); err != nil {
					switch v {
					case "family", "invalid":
						v = T("poll." + v)
					case "timeout":
						v = T("hist.timeout")
					default:
						v = T("hist.error")
					}
				} else if v == ip {
					v = IPWithCountry(ip, cc)
				}
				details = append(details, label+" · "+host+" · "+v)
			}
		}
		family("IPv4", c.Services, c.Answers, c.Votes, c.Conflict, c.IP, c.Country)
		family("IPv6", c.Services6, c.Answers6, c.Votes6, c.Conflict6, c.IP6, c.Country6)
		if len(details) == 0 {
			continue
		}
		rows = append(rows, map[string]any{"id": fmt.Sprintf("poll-%d", c.ID), "date": c.At.Local().Format("02.01"), "time": c.At.Local().Format("15:04:05"), "text": strings.Join(title, " · "), "kind": kind, "details": details})
	}
	return rows
}
