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
	"bytes"
	"encoding/xml"
	"unicode"
)

// cleaner trims every value and replaces control characters in it. The
// values end up in a terminal, where a crafted report could otherwise
// send escape sequences or fake extra lines of output.
type cleaner struct {
	source xml.TokenReader
}

// Token implements [xml.TokenReader].
func (c cleaner) Token() (xml.Token, error) {
	token, err := c.source.Token()

	if text, ok := token.(xml.CharData); ok {
		token = xml.CharData(bytes.TrimSpace(bytes.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}

			return r
		}, text)))
	}

	return token, err
}
