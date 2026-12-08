package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

var version = "dev"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil)) }

func run(args []string, stdout, stderr io.Writer, customClient *http.Client) int {
	fs := flag.NewFlagSet("headerscan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	minGrade := fs.String("min-grade", "", "Minimum passing grade (A+, A, B, C, D, F)")
	timeout := fs.Duration("timeout", 10*time.Second, "HTTP request timeout")
	jsonOut := fs.Bool("json", false, "Output results as JSON")
	noColor := fs.Bool("no-color", false, "Disable ANSI color output")
	showVer := fs.Bool("version", false, "Print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: headerscan <url> [url...] [flags]\n\nAudit HTTP security headers, redirect chains, cookie flags, and info leaks.\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"min-grade": true, "timeout": true})); err != nil {
		return 2
	}
	if *showVer {
		fmt.Fprintf(stdout, "headerscan %s\n", version)
		return 0
	}
	urls := fs.Args()
	if len(urls) == 0 {
		fs.Usage()
		return 2
	}

	var normMin string
	if *minGrade != "" {
		var ok bool
		if normMin, ok = NormalizeGrade(*minGrade); !ok {
			fmt.Fprintf(stderr, "error: invalid --min-grade %q (expected A+, A, B, C, D, or F)\n", *minGrade)
			return 2
		}
	}

	client := customClient
	if client == nil {
		client = &http.Client{Timeout: *timeout}
	}

	reports := make([]Report, 0, len(urls))
	exitCode := 0
	for _, rawURL := range urls {
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		rep := AuditURL(ctx, rawURL, client)
		cancel()
		reports = append(reports, rep)
		if rep.Error != "" || (normMin != "" && !MeetsMinGrade(rep.Grade, normMin)) {
			exitCode = 1
		}
	}

	if *jsonOut {
		if err := writeJSONReports(stdout, reports); err != nil {
			fmt.Fprintf(stderr, "error encoding json: %v\n", err)
			return 1
		}
		return exitCode
	}
	useColor := !*noColor && os.Getenv("NO_COLOR") == "" && isTerminal(stdout)
	writeTextReports(stdout, reports, useColor)
	return exitCode
}

func reorderFlagsFirst(args []string, takesValue map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && takesValue[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			positional = append(positional, a)
		}
	}
	return append(flags, positional...)
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
