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
	"reflect"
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
		index     map[[3]string]int
		Domain    string
		Policy    string
		Receivers []string
		Findings  []Finding
		Messages  int
	}

	// Finding is a group of messages from the same source with the same
	// explanation.
	Finding struct {
		seen      map[string]bool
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
	seen := map[string][]report.Feedback{}

	// Oldest first, so the policy left standing is the newest one.
	reports = slices.SortedFunc(slices.Values(reports), func(a, b report.Feedback) int {
		return cmp.Compare(a.End, b.End)
	})

	for _, feedback := range reports {
		domain := strings.ToLower(feedback.Policy.Domain)

		// The whole content has to match, not just the ID. Anyone can mail
		// in a report, and a fake one reusing an ID would hide the real one.
		same := func(other report.Feedback) bool { return reflect.DeepEqual(feedback, other) }
		if slices.ContainsFunc(seen[feedback.ID], same) {
			continue
		}

		seen[feedback.ID] = append(seen[feedback.ID], feedback)

		summary := summaries[domain]
		if summary == nil {
			summary = &Summary{
				Domain: domain,
				Begin:  time.Unix(feedback.Begin, 0).UTC(),
				index:  map[[3]string]int{},
			}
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
		policy := s.Policy

		source := cmp.Or(host, record.SourceIP)
		if sender != nil {
			source = sender.Name
		}

		if !strings.EqualFold(record.HeaderFrom, s.Domain) && record.HeaderFrom != "" {
			source += " as " + record.HeaderFrom
			policy = cmp.Or(feedback.Policy.Subdomains, policy)
		}

		verdict := judge(record, policy, sender, len(config.Senders) > 0)
		count := int(record.Count)

		s.Messages += count
		s.merge(Finding{
			Source:  source,
			Message: verdict.message,
			Action:  verdict.action,
			Level:   verdict.level,
		}, count, record.SourceIP)
	}
}

// merge uses maps rather than searching the findings, because a spoofing
// run, or a crafted report, can have a very large number of sources.
func (s *Summary) merge(finding Finding, count int, address string) {
	key := [3]string{finding.Source, finding.Message, finding.Action}

	index, found := s.index[key]
	if !found {
		index = len(s.Findings)
		s.index[key] = index
		finding.seen = map[string]bool{}
		s.Findings = append(s.Findings, finding)
	}

	existing := &s.Findings[index]
	existing.Count += count

	if !existing.seen[address] {
		existing.seen[address] = true
		existing.Addresses = append(existing.Addresses, address)
	}
}
