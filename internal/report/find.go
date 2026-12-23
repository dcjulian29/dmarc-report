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
	"os"
	"path/filepath"
	"strings"

	"github.com/dcjulian29/go-toolbox/filesystem"
)

// Find expands paths into report files. A file is always included. A
// folder contributes only files named the way RFC 7489 asks for
// (receiver!domain!begin!end), so a downloads folder can be passed
// without opening every unrelated archive in it. Subfolders are ignored.
func Find(paths []string) ([]string, error) {
	files := []string{}

	for _, path := range paths {
		path = filesystem.ExpandHome(path)

		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}

		if !info.IsDir() {
			files = append(files, path)

			continue
		}

		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, err
		}

		for _, entry := range entries {
			if entry.Type().IsRegular() && isReportName(entry.Name()) {
				files = append(files, filepath.Join(path, entry.Name()))
			}
		}
	}

	return files, nil
}

func isReportName(name string) bool {
	if strings.Count(name, "!") < 3 {
		return false
	}

	switch strings.ToLower(filepath.Ext(name)) {
	case ".xml", ".gz", ".zip":
		return true
	}

	return false
}
