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

import (
	"encoding/xml"
	"errors"
)

// cleaner makes every value in a report safe to print, and stops at
// maxElements.
type cleaner struct {
	source   xml.TokenReader
	elements int
}

// maxElements allows roughly 25,000 sending addresses in one report.
// Without it, a file of nothing but empty records takes up many times its
// own size in memory.
const maxElements = 500_000

// Token implements [xml.TokenReader].
func (c *cleaner) Token() (xml.Token, error) {
	token, err := c.source.Token()

	switch value := token.(type) {
	case xml.StartElement:
		c.elements++

		if c.elements > maxElements {
			return nil, errors.New("too many elements")
		}
	case xml.CharData:
		token = xml.CharData(Printable(string(value)))
	default:
	}

	return token, err
}
