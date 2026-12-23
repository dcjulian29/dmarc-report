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
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/dcjulian29/dmarc-report/internal/report"
)

const (
	lookupTimeout = 3 * time.Second
	totalTimeout  = 15 * time.Second
	lookupWorkers = 16
)

// LookupHosts returns the verified host name of every source address in
// the reports. Addresses without one are left out, so a failed lookup
// makes the output less specific but never wrong.
func LookupHosts(reports []report.Feedback) map[string]string {
	hosts := map[string]string{}
	seen := map[string]bool{}
	slots := make(chan struct{}, lookupWorkers)

	var mutex sync.Mutex
	var group sync.WaitGroup

	ctx, cancel := context.WithTimeout(context.Background(), totalTimeout)
	defer cancel()

	for _, feedback := range reports {
		for _, record := range feedback.Records {
			ip := record.SourceIP
			if seen[ip] {
				continue
			}

			seen[ip] = true

			group.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()

				if host := lookupHost(ctx, ip); host != "" {
					mutex.Lock()
					hosts[ip] = host
					mutex.Unlock()
				}
			})
		}
	}

	group.Wait()

	return hosts
}

// lookupHost returns a reverse DNS name only if it resolves back to the
// same address. The owner of an address can point its reverse record at
// any name, including one belonging to a sender you trust.
func lookupHost(ctx context.Context, ip string) string {
	source, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}

	// Windows does not stop a lookup that has started, so do not start one
	// when the time is up.
	if ctx.Err() != nil {
		return ""
	}

	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil {
		return ""
	}

	for _, name := range names {
		addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		if err != nil {
			continue
		}

		for _, address := range addresses {
			if address.Unmap() == source.Unmap() {
				return strings.TrimSuffix(name, ".")
			}
		}
	}

	return ""
}
