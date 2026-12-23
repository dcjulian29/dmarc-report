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
	"fmt"
	"io"
	"strings"

	"github.com/dcjulian29/go-toolbox/textformat"
)

// These keep a spoofing run from hundreds of addresses readable.
const (
	maxAddresses = 5
	maxFindings  = 50
)

// Write prints the summary in plain English.
func (s Summary) Write(out io.Writer, color bool) error {
	var text strings.Builder

	fmt.Fprintf(&text, "%s, %s\n", s.Domain, s.period())
	fmt.Fprintf(&text, "%s claimed to be from you, reported by %s.\n%s\n\n",
		plural(s.Messages, "message"), strings.Join(s.Receivers, ", "), s.policyText())

	checks := 0

	for i, finding := range s.Findings {
		if finding.Level == Check {
			checks++
		}

		if i >= maxFindings {
			continue
		}

		fmt.Fprintf(&text, "  %s  %d from %s: %s\n",
			label(finding.Level, color), finding.Count, finding.Source, finding.Message)

		if finding.Level != OK {
			fmt.Fprintf(&text, "         %s\n", addressText(finding.Addresses))
		}

		if finding.Action != "" {
			fmt.Fprintf(&text, "         > %s\n", finding.Action)
		}
	}

	if hidden := len(s.Findings) - maxFindings; hidden > 0 {
		fmt.Fprintf(&text, "\n  Not shown: %s.\n", plural(hidden, "more source"))
	}

	if checks == 0 {
		fmt.Fprint(&text, "\nNothing to do.\n")
	} else {
		fmt.Fprintf(&text, "\n%s to check.\n", plural(checks, "thing"))
	}

	_, err := io.WriteString(out, text.String())

	return err
}

func (s Summary) period() string {
	const layout = "Jan 2, 2006"

	begin, end := s.Begin.Format(layout), s.End.Format(layout)
	if begin == end {
		return begin + " (UTC)"
	}

	return begin + " to " + end + " (UTC)"
}

func (s Summary) policyText() string {
	switch s.Policy {
	case "reject":
		return "Your policy asks receivers to reject mail that fails."
	case "quarantine":
		return "Your policy asks receivers to send mail that fails to spam."
	}

	return "Your policy only monitors; it does not ask receivers to stop mail that fails."
}

func label(level Level, color bool) string {
	var text string
	var paint func(string) string

	switch level {
	case Check:
		text, paint = "CHECK", textformat.Yellow
	case Note:
		text, paint = "NOTE ", textformat.Teal
	default:
		text, paint = "OK   ", textformat.Green
	}

	if !color {
		return text
	}

	return paint(text)
}

func addressText(addresses []string) string {
	if len(addresses) <= maxAddresses {
		return strings.Join(addresses, ", ")
	}

	return fmt.Sprintf("%s and %d more", strings.Join(addresses[:maxAddresses], ", "),
		len(addresses)-maxAddresses)
}

func plural(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}

	return fmt.Sprintf("%d %ss", count, noun)
}
