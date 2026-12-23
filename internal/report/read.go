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
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// maxSize caps both the file and its decompressed XML. Reports are
// unsolicited attachments, so a small file that expands without limit
// must not be able to exhaust memory.
const maxSize = 16 << 20

// Read parses the report in the named file. The format is detected from
// the content, because some providers send a gzip file named .xml or .zip.
func Read(path string) (Feedback, error) {
	file, err := os.Open(path)
	if err != nil {
		return Feedback{}, err
	}
	defer func() { _ = file.Close() }()

	data, err := readLimited(file)
	if err != nil {
		return Feedback{}, err
	}

	switch {
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b}):
		data, err = gunzip(data)
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		data, err = unzip(data)
	default:
		// Plain XML needs no unpacking.
	}

	if err != nil {
		return Feedback{}, err
	}

	return parse(data)
}

func parse(data []byte) (Feedback, error) {
	var parsed struct {
		XMLName xml.Name `xml:"feedback"`
		Feedback
	}

	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.CharsetReader = charsetReader

	if err := xml.NewTokenDecoder(&cleaner{source: decoder}).Decode(&parsed); err != nil {
		return Feedback{}, fmt.Errorf("not a DMARC aggregate report: %w", err)
	}

	if parsed.Policy.Domain == "" {
		return Feedback{}, errors.New("not a DMARC aggregate report: no domain in it")
	}

	for _, record := range parsed.Records {
		if _, err := netip.ParseAddr(record.SourceIP); err != nil {
			return Feedback{}, fmt.Errorf("damaged report: %q is not an IP address", record.SourceIP)
		}
	}

	return parsed.Feedback, nil
}

func gunzip(data []byte) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()

	return readLimited(reader)
}

// unzip returns the first XML file in the archive. A report archive
// holds exactly one.
func unzip(data []byte) ([]byte, error) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}

	index := slices.IndexFunc(archive.File, func(entry *zip.File) bool {
		return strings.EqualFold(filepath.Ext(entry.Name), ".xml")
	})
	if index < 0 {
		return nil, errors.New("no XML file in the archive")
	}

	reader, err := archive.File[index].Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()

	return readLimited(reader)
}

func readLimited(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxSize+1))
	if err != nil {
		return nil, err
	}

	if len(data) > maxSize {
		return nil, fmt.Errorf("larger than the %d MB limit", maxSize>>20)
	}

	return data, nil
}

// charsetReader handles the single-byte encodings that encoding/xml
// refuses. Treating them all as Latin-1 can only garble punctuation in
// free text; domains, addresses and results are plain ASCII.
func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(charset) {
	case "us-ascii", "ascii", "iso-8859-1", "windows-1252":
	default:
		return nil, fmt.Errorf("unsupported encoding %q", charset)
	}

	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}

	runes := make([]rune, len(data))
	for i, b := range data {
		runes[i] = rune(b)
	}

	return strings.NewReader(string(runes)), nil
}
