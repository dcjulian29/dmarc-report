/*
Copyright © 2026 Julian Easterling

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package verdict

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/dcjulian29/dmarc-report/internal/report"
)

type (
	// Summary is everything the reports say about one domain.
	Summary struct {
		Begin     time.Time
		End       time.Time
		Domain    string
		Policy    string
		Receivers []string
		Findings  []Finding
		Messages  int
	}

	// Finding is a group of messages from the same source with the same
	// explanation.
	Finding struct {
		Source    string
		Message   string
		Action    string
		Addresses []string
		Level     Level
		Count     int
	}
)

// Summarize combines reports into one summary per domain, ordered by
// name. A report that was saved twice is counted once.
func Summarize(reports []report.Feedback, config Config, hosts map[string]string) []Summary {
	summaries := map[string]*Summary{}
	seen := map[[3]string]bool{}

	// Oldest first, so the policy left standing is the newest one.
	reports = slices.SortedFunc(slices.Values(reports), func(a, b report.Feedback) int {
		return cmp.Compare(a.End, b.End)
	})

	for _, feedback := range reports {
		domain := strings.ToLower(feedback.Policy.Domain)

		key := [3]string{feedback.Organization, feedback.ID, domain}
		if seen[key] {
			continue
		}

		seen[key] = true

		summary := summaries[domain]
		if summary == nil {
			summary = &Summary{Domain: domain, Begin: time.Unix(feedback.Begin, 0).UTC()}
			summaries[domain] = summary
		}

		summary.add(feedback, config, hosts)
	}

	result := []Summary{}

	for _, domain := range slices.Sorted(maps.Keys(summaries)) {
		summary := summaries[domain]

		slices.SortStableFunc(summary.Findings, func(a, b Finding) int {
			return cmp.Or(cmp.Compare(a.Level, b.Level), cmp.Compare(b.Count, a.Count))
		})

		result = append(result, *summary)
	}

	return result
}

func (s *Summary) add(feedback report.Feedback, config Config, hosts map[string]string) {
	s.Policy = strings.ToLower(feedback.Policy.Action)
	s.End = time.Unix(feedback.End, 0).UTC()

	if begin := time.Unix(feedback.Begin, 0).UTC(); begin.Before(s.Begin) {
		s.Begin = begin
	}

	if !slices.Contains(s.Receivers, feedback.Organization) {
		s.Receivers = append(s.Receivers, feedback.Organization)
	}

	for _, record := range feedback.Records {
		host := hosts[record.SourceIP]
		sender := config.find(record, host)
		verdict := judge(record, s.Policy, sender, len(config.Senders) > 0)

		source := cmp.Or(host, record.SourceIP)
		if sender != nil {
			source = sender.Name
		}

		if !strings.EqualFold(record.HeaderFrom, s.Domain) && record.HeaderFrom != "" {
			source += " as " + record.HeaderFrom
		}

		s.Messages += record.Count
		s.merge(Finding{
			Source:    source,
			Message:   verdict.message,
			Action:    verdict.action,
			Level:     verdict.level,
			Count:     record.Count,
			Addresses: []string{record.SourceIP},
		})
	}
}

func (s *Summary) merge(finding Finding) {
	for i := range s.Findings {
		existing := &s.Findings[i]

		sameText := existing.Message == finding.Message && existing.Action == finding.Action

		if existing.Source != finding.Source || !sameText {
			continue
		}

		existing.Count += finding.Count

		if !slices.Contains(existing.Addresses, finding.Addresses[0]) {
			existing.Addresses = append(existing.Addresses, finding.Addresses[0])
		}

		return
	}

	s.Findings = append(s.Findings, finding)
}
