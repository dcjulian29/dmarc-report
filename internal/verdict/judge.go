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
	"slices"
	"strings"

	"github.com/dcjulian29/dmarc-report/internal/report"
)

type (
	// Level says how much attention a finding needs.
	Level int

	// judgment is what one record means. Action is empty when there is
	// nothing to do.
	judgment struct {
		message string
		action  string
		level   Level
	}
)

// Levels are ordered so that sorting puts what needs attention first.
const (
	Check Level = iota
	Note
	OK
)

// judge explains a record. The sender is nil when the source is not
// recognized; configured says whether any senders were listed at all,
// since without a list "not recognized" means nothing.
func judge(record report.Record, policy string, sender *Sender, configured bool) judgment {
	if passed(record.DKIM) || passed(record.SPF) {
		return judgePass(record, sender, configured)
	}

	return judgeFailure(record, policy, sender)
}

func judgePass(record report.Record, sender *Sender, configured bool) judgment {
	message := "fully authenticated (SPF and DKIM)"

	// Only one of the two is needed, but naming the other shows what
	// would break if the working one did.
	if !passed(record.SPF) {
		message = "authenticated by DKIM only; " + spfProblem(record)
	} else if !passed(record.DKIM) {
		message = "authenticated by SPF only; " + dkimProblem(record)
	}

	if sender == nil && configured {
		return judgment{
			level:   Check,
			message: message + "; not one of your known senders",
			action: "If you use this service, add it to the configuration. " +
				"If not, find out why your SPF record or DKIM key covers it.",
		}
	}

	if sender != nil && sender.Retired {
		return judgment{
			level:   Check,
			message: message + "; marked as retired",
			action: fmt.Sprintf("Find what still sends through %s, then remove its SPF and DKIM entries from DNS.",
				sender.Name),
		}
	}

	return judgment{level: OK, message: message}
}

func judgeFailure(record report.Record, policy string, sender *Sender) judgment {
	problems := spfProblem(record) + "; " + dkimProblem(record)
	result := outcome(record.Disposition)

	if forwarded(record) {
		return judgment{
			level:   Note,
			message: "failed, but the receiver recognized it as forwarded mail; " + result,
		}
	}

	if sender != nil {
		action := fmt.Sprintf("If this was your mail, fix SPF or DKIM for %s. It can also be another "+
			"%s customer, or mail it forwarded for someone else.", sender.Name, sender.Name)
		if sender.Retired {
			action = sender.Name + " is retired. Check that nothing of yours still sends through it."
		}

		return judgment{level: Check, message: fmt.Sprintf("failed: %s; %s", problems, result), action: action}
	}

	message := fmt.Sprintf("failed, probably someone faking your address: %s; %s", problems, result)

	if stopped(record.Disposition) {
		return judgment{level: Note, message: message}
	}

	action := "Your policy asks for this to be stopped, but it was not. " +
		"If you recognize the source, fix its SPF or DKIM."
	if strings.EqualFold(policy, "none") {
		action = "Your policy for this address is \"none\", which lets fakes through. Once all of your own " +
			"mail passes, change it to quarantine or reject."
	}

	return judgment{level: Check, message: message, action: action}
}

func stopped(disposition string) bool {
	return strings.EqualFold(disposition, "quarantine") || strings.EqualFold(disposition, "reject")
}

// outcome avoids saying "delivered": a report only covers what DMARC
// did, and a spam filter may still have caught the message.
func outcome(disposition string) string {
	switch strings.ToLower(disposition) {
	case "reject":
		return "rejected"
	case "quarantine":
		return "sent to spam"
	}

	return "not stopped by DMARC"
}

func forwarded(record report.Record) bool {
	return slices.ContainsFunc(record.Reasons, func(reason report.Reason) bool {
		switch strings.ToLower(reason.Type) {
		case "forwarded", "trusted_forwarder", "mailing_list":
			return true
		}

		return false
	})
}

func spfProblem(record report.Record) string {
	for _, check := range record.SPFChecks {
		switch strings.ToLower(check.Result) {
		case "pass":
			return fmt.Sprintf("SPF passed for %s, not %s", check.Domain, record.HeaderFrom)
		case "fail", "softfail", "neutral":
			return fmt.Sprintf("the SPF record for %s does not list this server", check.Domain)
		case "temperror", "permerror":
			return fmt.Sprintf("the SPF record for %s could not be checked", check.Domain)
		}
	}

	return "no SPF record was found"
}

func dkimProblem(record report.Record) string {
	problem := "no DKIM signature"

	for _, check := range record.DKIMChecks {
		switch strings.ToLower(check.Result) {
		case "pass":
			return fmt.Sprintf("DKIM signed by %s, not %s", check.Domain, record.HeaderFrom)
		case "none", "":
		default:
			problem = fmt.Sprintf("the DKIM signature for %s did not verify", check.Domain)
		}
	}

	return problem
}
