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
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/dcjulian29/dmarc-report/internal/report"
)

type (
	// Config is the content of ~/.config/dmarc-report.yml.
	Config struct {
		Senders []Sender `yaml:"senders"`
	}

	// Sender is a service that is, or was, allowed to send as the domain.
	// Any one of Networks, Selectors or Hosts is enough to recognize it.
	Sender struct {
		Name      string   `yaml:"name"`
		Networks  []string `yaml:"networks"`
		Selectors []string `yaml:"selectors"`
		Hosts     []string `yaml:"hosts"`
		Retired   bool     `yaml:"retired"`
	}
)

// Validate reports the first mistake in the configuration. A mistyped
// network would otherwise just never match, and look like a stranger.
func (c Config) Validate() error {
	for _, sender := range c.Senders {
		if sender.Name == "" {
			return errors.New("a sender in the configuration has no name")
		}

		for _, network := range sender.Networks {
			if _, err := parseNetwork(network); err != nil {
				return fmt.Errorf("sender '%s': '%s' is not an address or network", sender.Name, network)
			}
		}
	}

	return nil
}

// find returns the sender that a record came from, or nil. The host is
// the verified reverse DNS name of the source, or empty.
func (c Config) find(record report.Record, host string) *Sender {
	for i := range c.Senders {
		if c.Senders[i].matches(record, host) {
			return &c.Senders[i]
		}
	}

	return nil
}

func (s Sender) matches(record report.Record, host string) bool {
	if address, err := netip.ParseAddr(record.SourceIP); err == nil {
		for _, network := range s.Networks {
			if prefix, err := parseNetwork(network); err == nil && prefix.Contains(address.Unmap()) {
				return true
			}
		}
	}

	// A selector counts only when DMARC accepted the signature. Anyone
	// can write a selector into a message they cannot sign for.
	if passed(record.DKIM) {
		for _, check := range record.DKIMChecks {
			signed := passed(check.Result) && sameOrganization(check.Domain, record.HeaderFrom)

			if signed && slices.Contains(s.Selectors, check.Selector) {
				return true
			}
		}
	}

	return slices.ContainsFunc(s.Hosts, func(suffix string) bool {
		return within(host, suffix)
	})
}

func parseNetwork(text string) (netip.Prefix, error) {
	if address, err := netip.ParseAddr(text); err == nil {
		return netip.PrefixFrom(address, address.BitLen()), nil
	}

	return netip.ParsePrefix(text)
}

func passed(result string) bool {
	return strings.EqualFold(strings.TrimSpace(result), "pass")
}

// sameOrganization is true when one domain contains the other. That is
// narrower than DMARC's relaxed alignment, which needs the public suffix
// list to see that two sibling subdomains belong together.
func sameOrganization(a, b string) bool {
	return within(a, b) || within(b, a)
}

// within is true when name is domain or a subdomain of it.
func within(name, domain string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	domain = strings.ToLower(strings.Trim(domain, "."))

	return domain != "" && (name == domain || strings.HasSuffix(name, "."+domain))
}
