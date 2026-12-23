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
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `<?xml version="1.0" encoding="windows-1252"?>
<feedback>
  <report_metadata>
    <org_name>Receiver</org_name><report_id>1</report_id>
    <date_range><begin>1797552000</begin><end>1797638399</end></date_range>
  </report_metadata>
  <policy_published><domain>example.com</domain><p>reject</p></policy_published>
  <record>
    <row>
      <source_ip>192.0.2.1</source_ip><count>3</count>
      <policy_evaluated>
        <disposition>none</disposition><dkim> pass </dkim><spf>fail</spf>
      </policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results>
      <dkim><domain>example.com</domain><selector>s1</selector><result>pass</result></dkim>
      <dkim><domain>example.net</domain><selector>s2</selector><result>pass</result></dkim>
      <spf><domain>example.net</domain><result>pass</result></spf>
    </auth_results>
  </record>
</feedback>`

func write(t *testing.T, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestRead(t *testing.T) {
	var zipped, gzipped bytes.Buffer

	archive := zip.NewWriter(&zipped)
	entry, _ := archive.Create("report.xml")
	_, _ = entry.Write([]byte(sample))
	_ = archive.Close()

	compressor := gzip.NewWriter(&gzipped)
	_, _ = compressor.Write([]byte(sample))
	_ = compressor.Close()

	// The gzip data is named .zip on purpose: content decides, not name.
	for name, data := range map[string][]byte{
		"plain.xml": []byte(sample), "archive.zip": zipped.Bytes(), "misnamed.zip": gzipped.Bytes(),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Read(write(t, name, data))
			if err != nil {
				t.Fatal(err)
			}

			if got.Policy.Domain != "example.com" || len(got.Records) != 1 {
				t.Fatalf("unexpected report: %+v", got)
			}

			record := got.Records[0]
			if record.Count != 3 || record.DKIM != "pass" {
				t.Errorf("unexpected record: %+v", record)
			}

			if len(record.DKIMChecks) != 2 || len(record.SPFChecks) != 1 {
				t.Errorf("unexpected checks: %+v", record)
			}
		})
	}
}

func TestReadRejectsOtherFiles(t *testing.T) {
	for name, content := range map[string]string{
		"text": "hello", "other xml": "<html></html>", "empty report": "<feedback></feedback>",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Read(write(t, "file.xml", []byte(content))); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func TestReadRejectsHostileReports(t *testing.T) {
	var bomb bytes.Buffer

	compressor := gzip.NewWriter(&bomb)
	_, _ = compressor.Write([]byte(strings.Replace(sample, "<record>", strings.Repeat(" ", maxSize)+"<record>", 1)))
	_ = compressor.Close()

	for name, content := range map[string]string{
		"gzip bomb":       bomb.String(),
		"empty records":   strings.Replace(sample, "<record>", strings.Repeat("<record/>", maxElements)+"<record>", 1),
		"negative count":  strings.Replace(sample, ">3<", ">-3<", 1),
		"overflow count":  strings.Replace(sample, ">3<", ">9223372036854775807<", 1),
		"invalid address": strings.Replace(sample, "192.0.2.1", "somewhere", 1),
		"external entity": `<!DOCTYPE f [<!ENTITY x SYSTEM "file:///etc/passwd">]>` +
			strings.Replace(sample[strings.Index(sample, "\n"):], "Receiver", "&x;", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Read(write(t, "file.xml", []byte(content))); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func TestPrintable(t *testing.T) {
	// A color code, a line break, and a right-to-left override.
	if got := Printable("a\x1b[31mb\nc\u202ed"); got != "a [31mb c d" {
		t.Errorf("got %q", got)
	}
}

func TestReadRemovesControlCharacters(t *testing.T) {
	data := bytes.Replace([]byte(sample), []byte("Receiver"), []byte("A&#x9b;31m&#10;B"), 1)

	got, err := Read(write(t, "file.xml", data))
	if err != nil {
		t.Fatal(err)
	}

	if got.Organization != "A 31m B" {
		t.Errorf("got %q", got.Organization)
	}
}

func TestFindSkipsUnrelatedFilesInFolders(t *testing.T) {
	folder := t.TempDir()
	want := filepath.Join(folder, "example.net!example.com!1!2.xml.gz")

	for _, path := range []string{want, filepath.Join(folder, "photos.zip"), filepath.Join(folder, "a!b!c!d.txt")} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	got, err := Find([]string{folder})
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 1 || got[0] != want {
		t.Errorf("got %v", got)
	}
}
