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
	"strings"
	"testing"

	"github.com/dcjulian29/dmarc-report/internal/report"
)

var config = Config{Senders: []Sender{ //nolint:gochecknoglobals // read-only test fixture
	{Name: "Mailer", Selectors: []string{"s1"}, Hosts: []string{"mailer.example"}},
	{Name: "OldRelay", Networks: []string{"198.51.100.0/24"}, Retired: true},
}}

func record(ip, dkim, spf, disposition string) report.Record {
	return report.Record{
		SourceIP: ip, Count: 1, DKIM: dkim, SPF: spf, Disposition: disposition, HeaderFrom: "example.com",
		DKIMChecks: []report.AuthCheck{{Domain: "example.com", Selector: "s1", Result: dkim}},
		SPFChecks:  []report.AuthCheck{{Domain: "example.com", Result: spf}},
	}
}

func summarizeRecords(policy string, config Config, hosts map[string]string, records ...report.Record) Summary {
	return Summarize([]report.Feedback{{
		Organization: "Receiver", ID: "1", Records: records,
		Policy: report.Policy{Domain: "example.com", Action: policy},
	}}, config, hosts)[0]
}

func TestVerdicts(t *testing.T) {
	stranger := record("203.0.113.9", "fail", "pass", "none")

	relayed := record("203.0.113.9", "fail", "fail", "none")
	relayed.Reasons = []report.Reason{{Type: "forwarded"}}

	tests := map[string]struct { //nolint:govet // ordered for reading, not for size
		record  report.Record
		policy  string
		source  string
		message string
		config  Config
		level   Level
	}{
		"known sender": {record("192.0.2.1", "pass", "pass", "none"), "reject",
			"Mailer", "fully authenticated", config, OK},
		"known sender, one check": {record("192.0.2.1", "pass", "neutral", "none"), "reject",
			"Mailer", "DKIM only; the SPF record for example.com does not list", config, OK},
		"retired sender": {record("198.51.100.7", "fail", "pass", "none"), "reject",
			"OldRelay", "retired", config, Check},
		"stranger that passes":        {stranger, "reject", "203.0.113.9", "not one of your known", config, Check},
		"stranger, no senders listed": {stranger, "reject", "203.0.113.9", "SPF only", Config{}, OK},
		"spoof that was stopped": {record("203.0.113.9", "fail", "fail", "reject"), "reject",
			"203.0.113.9", "faking your address", config, Note},
		"spoof that got through": {record("203.0.113.9", "fail", "fail", "none"), "none",
			"203.0.113.9", "not stopped by DMARC", config, Check},
		"forwarded": {relayed, "reject", "203.0.113.9", "forwarded", config, Note},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			got := summarizeRecords(test.policy, test.config, nil, test.record).Findings[0]

			if got.Level != test.level || got.Source != test.source || !strings.Contains(got.Message, test.message) {
				t.Errorf("got %+v", got)
			}
		})
	}
}

// A spoofed message can carry a trusted selector, but not a valid
// signature, so it must not be credited to the sender.
func TestFailedSignatureDoesNotIdentifySender(t *testing.T) {
	got := summarizeRecords("reject", config, nil, record("203.0.113.9", "fail", "fail", "reject"))

	if got.Findings[0].Source == "Mailer" {
		t.Error("recognized a sender from a signature that failed")
	}
}

func TestHostMatchesWholeLabels(t *testing.T) {
	for host, want := range map[string]string{
		"out.mailer.example": "Mailer", "notmailer.example": "notmailer.example",
	} {
		got := summarizeRecords("reject", config, map[string]string{"203.0.113.9": host},
			record("203.0.113.9", "fail", "fail", "reject"))

		if got.Findings[0].Source != want {
			t.Errorf("%s: got %q", host, got.Findings[0].Source)
		}
	}
}

func TestSummarizeCombinesReportsAndIgnoresDuplicates(t *testing.T) {
	first := report.Feedback{
		Organization: "A", ID: "1", Policy: report.Policy{Domain: "example.com", Action: "none"},
		End: 100, Records: []report.Record{record("192.0.2.1", "pass", "pass", "none")},
	}
	second := first
	second.Organization, second.End, second.Policy.Action = "B", 200, "reject"
	second.Records = []report.Record{record("192.0.2.2", "pass", "pass", "none")}

	got := Summarize([]report.Feedback{second, first, first}, config, nil)

	if len(got) != 1 || len(got[0].Findings) != 1 {
		t.Fatalf("got %+v", got)
	}

	if got[0].Messages != 2 || got[0].Policy != "reject" || len(got[0].Findings[0].Addresses) != 2 {
		t.Errorf("got %+v", got[0])
	}
}

// Anyone can mail in a report, so one that copies the ID of a real report
// must not make the real one disappear.
func TestForgedReportDoesNotHideRealOne(t *testing.T) {
	genuine := report.Feedback{
		Organization: "A", ID: "1", Policy: report.Policy{Domain: "example.com", Action: "reject"},
		End: 100, Records: []report.Record{record("203.0.113.9", "fail", "fail", "none")},
	}
	forged := genuine
	forged.End, forged.Records = 99, nil

	if got := Summarize([]report.Feedback{forged, genuine}, config, nil); got[0].Messages != 1 {
		t.Errorf("got %+v", got)
	}
}

func TestSubdomainPolicy(t *testing.T) {
	spoof := record("203.0.113.9", "fail", "fail", "none")
	spoof.HeaderFrom = "news.example.com"

	got := Summarize([]report.Feedback{{
		Policy:  report.Policy{Domain: "example.com", Action: "reject", Subdomains: "none"},
		Records: []report.Record{spoof},
	}}, config, nil)[0].Findings[0]

	if !strings.Contains(got.Action, `"none"`) {
		t.Errorf("got %+v", got)
	}
}

func TestManySourcesAreCutShort(t *testing.T) {
	records := []report.Record{}
	for i := range 20_000 {
		records = append(records, record(fmt.Sprintf("10.0.%d.%d", i/256, i%256), "fail", "fail", "none"))
	}

	var out strings.Builder
	if err := summarizeRecords("reject", config, nil, records...).Write(&out, false); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), "19950 more sources") || !strings.Contains(out.String(), "20000 things to check") {
		t.Error("the output does not say what was left out")
	}

	if out.Len() > 50_000 {
		t.Errorf("wrote %d bytes", out.Len())
	}
}

func TestValidate(t *testing.T) {
	if err := config.Validate(); err != nil {
		t.Error(err)
	}

	bad := Config{Senders: []Sender{{Name: "Bad", Networks: []string{"192.0.2"}}}}
	if bad.Validate() == nil {
		t.Error("expected an error for a mistyped network")
	}
}
