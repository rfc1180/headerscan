package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

var version = "0.2.0"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil)) }

func run(args []string, stdout, stderr io.Writer, customClient *http.Client) int {
	return runWithStdin(args, os.Stdin, stdout, stderr, customClient)
}

func runWithStdin(args []string, stdin io.Reader, stdout, stderr io.Writer, customClient *http.Client) int {
	fs := flag.NewFlagSet("headerscan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	minGrade := fs.String("min-grade", "", "Minimum passing grade (A+, A, B, C, D, F)")
	timeout := fs.Duration("timeout", 10*time.Second, "HTTP request timeout")
	filePath := fs.String("file", "", "Read target URLs from file (one per line; - for stdin)")
	quiet := fs.Bool("quiet", false, "Print compact one-line summary per URL")
	jsonOut := fs.Bool("json", false, "Output results as JSON")
	noColor := fs.Bool("no-color", false, "Disable ANSI color output (also respects NO_COLOR)")
	showVer := fs.Bool("version", false, "Print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: headerscan <url> [url...] [flags]\n       headerscan --file <path|-> [flags]\n\nAudit HTTP security headers, redirect chains, cookie flags, and info leaks.\n\nFlags:\n")
		fs.PrintDefaults()
	}

	takesValue := map[string]bool{"min-grade": true, "timeout": true, "file": true}
	if err := fs.Parse(reorderFlagsFirst(args, takesValue)); err != nil {
		return 2
	}
	if *showVer {
		fmt.Fprintf(stdout, "headerscan %s\n", version)
		return 0
	}

	urls, err := collectURLs(fs.Args(), *filePath, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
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
	useColor := shouldUseColor(*noColor, isTerminal(stdout))
	if *quiet {
		writeQuietReports(stdout, reports, useColor)
		return exitCode
	}
	writeTextReports(stdout, reports, useColor)
	return exitCode
}

func collectURLs(posArgs []string, filePath string, stdin io.Reader) ([]string, error) {
	var urls []string
	stdinRead := false

	readStdin := func() error {
		if stdinRead {
			return nil
		}
		stdinRead = true
		if stdin == nil {
			return fmt.Errorf("stdin is not available")
		}
		list, err := readURLs(stdin)
		if err != nil {
			return fmt.Errorf("reading stdin: %w", err)
		}
		urls = append(urls, list...)
		return nil
	}

	if filePath != "" {
		if filePath == "-" {
			if err := readStdin(); err != nil {
				return nil, err
			}
		} else {
			f, err := os.Open(filePath)
			if err != nil {
				return nil, fmt.Errorf("opening %s: %w", filePath, err)
			}
			defer f.Close()
			list, err := readURLs(f)
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", filePath, err)
			}
			urls = append(urls, list...)
		}
	}

	for _, arg := range posArgs {
		if arg == "-" {
			if err := readStdin(); err != nil {
				return nil, err
			}
			continue
		}
		urls = append(urls, arg)
	}
	return urls, nil
}

func readURLs(r io.Reader) ([]string, error) {
	var urls []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		urls = append(urls, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return urls, nil
}

func shouldUseColor(noColorFlag, isTTY bool) bool {
	if noColorFlag || !isTTY {
		return false
	}
	return os.Getenv("NO_COLOR") == ""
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
