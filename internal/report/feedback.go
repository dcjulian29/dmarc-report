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

package report

type (
	// Feedback is one aggregate report: what a single receiver saw from
	// every server that sent mail as the domain during the period.
	Feedback struct {
		Organization string   `xml:"report_metadata>org_name"`
		ID           string   `xml:"report_metadata>report_id"`
		Policy       Policy   `xml:"policy_published"`
		Records      []Record `xml:"record"`
		Begin        int64    `xml:"report_metadata>date_range>begin"`
		End          int64    `xml:"report_metadata>date_range>end"`
	}

	// Policy is the DMARC record the receiver found in DNS. Subdomains is
	// the action for subdomains; when empty, Action covers them too.
	Policy struct {
		Domain     string `xml:"domain"`
		Action     string `xml:"p"`
		Subdomains string `xml:"sp"`
	}

	// Record is a group of messages from one address with the same results.
	//
	// DKIM and SPF hold the DMARC results, which also require the
	// authenticated domain to match the From address. The raw checks are in
	// DKIMChecks and SPFChecks, where a "pass" may be for another domain.
	Record struct {
		SourceIP    string      `xml:"row>source_ip"`
		Disposition string      `xml:"row>policy_evaluated>disposition"`
		DKIM        string      `xml:"row>policy_evaluated>dkim"`
		SPF         string      `xml:"row>policy_evaluated>spf"`
		HeaderFrom  string      `xml:"identifiers>header_from"`
		Reasons     []Reason    `xml:"row>policy_evaluated>reason"`
		DKIMChecks  []AuthCheck `xml:"auth_results>dkim"`
		SPFChecks   []AuthCheck `xml:"auth_results>spf"`
		Count       uint32      `xml:"row>count"`
	}

	// Reason explains why a receiver did not apply the published policy.
	Reason struct {
		Type    string `xml:"type"`
		Comment string `xml:"comment"`
	}

	// AuthCheck is one raw DKIM or SPF check. Selector is set only for DKIM.
	AuthCheck struct {
		Domain   string `xml:"domain"`
		Selector string `xml:"selector"`
		Result   string `xml:"result"`
	}
)
