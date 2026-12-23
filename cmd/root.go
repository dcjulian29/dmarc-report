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

// Package cmd is the command package for the dmarc-report CLI. The root
// command does the work; "version" is the only subcommand.
package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dcjulian29/dmarc-report/internal/report"
	"github.com/dcjulian29/dmarc-report/internal/verdict"
	"github.com/dcjulian29/go-toolbox/configuration"
	"github.com/dcjulian29/go-toolbox/textformat"
	"github.com/spf13/cobra"
	"go.szostok.io/version/extension"
)

var rootCmd = &cobra.Command{
	Use:   "dmarc-report <file or folder>...",
	Short: "Explain DMARC aggregate reports in plain English",
	Long: `Explain DMARC aggregate reports in plain English.

Give it the .xml, .xml.gz or .zip attachments from DMARC report emails, or a
folder of them. Several reports are combined into one summary per domain.

List the services that send your mail in ~/.config/dmarc-report.yml, so that
anything else stands out. See the README for the format.`,
	Args:          cobra.MinimumNArgs(1),
	SilenceErrors: true,
	SilenceUsage:  true,
	RunE: func(cmd *cobra.Command, args []string) error {
		offline, _ := cmd.Flags().GetBool("offline")

		return run(args, offline)
	},
}

func init() {
	rootCmd.Flags().Bool("offline", false, "do not look up the host names of sending addresses")
}

// Execute is the entry-point called by main. On failure it returns the error
// so that the caller can report it and set the process exit code.
func Execute() error {
	rootCmd.AddCommand(
		extension.NewVersionCobraCmd(
			extension.WithUpgradeNotice("dcjulian29", "dmarc-report"),
		),
	)

	return rootCmd.Execute()
}

func run(paths []string, offline bool) error {
	config, err := loadConfig()
	if err != nil {
		return err
	}

	reports, err := readReports(paths)
	if err != nil {
		return err
	}

	hosts := map[string]string{}
	if !offline {
		hosts = verdict.LookupHosts(reports)
	}

	for i, summary := range verdict.Summarize(reports, config, hosts) {
		if i > 0 {
			fmt.Println()
		}

		if err := summary.Write(os.Stdout, isTerminal(os.Stdout)); err != nil {
			return err
		}
	}

	if len(config.Senders) == 0 {
		fmt.Println("\nNo known senders are configured, so strangers that pass are not flagged.")
	}

	return nil
}

func loadConfig() (verdict.Config, error) {
	config, err := configuration.New[verdict.Config]("dmarc-report.yml").Load()
	if err != nil {
		return config, err
	}

	return config, config.Validate()
}

// readReports skips files it cannot read with a warning, because one
// damaged attachment should not hide what the others say.
func readReports(paths []string) ([]report.Feedback, error) {
	files, err := report.Find(paths)
	if err != nil {
		return nil, err
	}

	reports := []report.Feedback{}

	for _, file := range files {
		feedback, err := report.Read(file)
		if err != nil {
			// The sender chose the file name, and the error can repeat it.
			warning := fmt.Sprintf("skipped %s: %v", filepath.Base(file), err)
			fmt.Fprintln(os.Stderr, textformat.Warn(report.Printable(warning)))

			continue
		}

		reports = append(reports, feedback)
	}

	if len(reports) == 0 {
		return nil, errors.New("no DMARC reports found")
	}

	return reports, nil
}

// isTerminal keeps color codes out of redirected output.
func isTerminal(file *os.File) bool {
	info, err := file.Stat()

	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
