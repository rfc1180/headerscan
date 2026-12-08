package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

func paint(code, text string, useColor bool) string {
	if !useColor {
		return text
	}
	return "\033[" + code + "m" + text + "\033[0m"
}

func gradeColor(grade string) string {
	switch grade {
	case "A+", "A":
		return "1;32"
	case "B", "C":
		return "1;33"
	default:
		return "1;31"
	}
}

func statusIcon(s Status, useColor bool) string {
	switch s {
	case StatusPass:
		return paint("32", "✓", useColor)
	case StatusWarn:
		return paint("33", "!", useColor)
	case StatusFail:
		return paint("31", "✗", useColor)
	default:
		return paint("36", "·", useColor)
	}
}

func writeTextReports(w io.Writer, reports []Report, useColor bool) {
	for i, rep := range reports {
		if i > 0 {
			fmt.Fprintln(w)
		}
		header := paint("1", rep.URL, useColor)
		if rep.Error != "" {
			fmt.Fprintf(w, "%s  %s\n", header, paint("31", "ERROR: "+rep.Error, useColor))
			continue
		}

		badge := paint(gradeColor(rep.Grade), fmt.Sprintf("[%s %d/100]", rep.Grade, rep.Score), useColor)
		fmt.Fprintf(w, "%s  %s  %s\n", header, badge, paint("2", fmt.Sprintf("HTTP %d", rep.StatusCode), useColor))

		if len(rep.Redirects) > 0 {
			parts := make([]string, 0, len(rep.Redirects)+1)
			for _, hop := range rep.Redirects {
				parts = append(parts, fmt.Sprintf("%s (%d)", hop.URL, hop.StatusCode))
			}
			parts = append(parts, rep.FinalURL)
			fmt.Fprintf(w, "  %s %s\n", paint("2", "Redirects:", useColor), strings.Join(parts, " -> "))
		}

		for _, c := range rep.Checks {
			pts := paint("2", fmt.Sprintf("%2d/%-2d", c.Points, c.MaxPts), useColor)
			line := fmt.Sprintf("  %s %-26s %s  %s", statusIcon(c.Status, useColor), c.Name, pts, c.Detail)
			if c.Value != "" && c.Status == StatusPass {
				val := c.Value
				if len(val) > 52 {
					val = val[:49] + "..."
				}
				line += paint("2", " ("+val+")", useColor)
			}
			fmt.Fprintln(w, line)
			if c.Hint != "" {
				fmt.Fprintf(w, "      %s %s\n", paint("2", "Fix:", useColor), c.Hint)
			}
		}
	}
}

func writeQuietReports(w io.Writer, reports []Report, useColor bool) {
	for _, rep := range reports {
		if rep.Error != "" {
			fmt.Fprintf(w, "%s %s\n", rep.URL, paint("31", "ERROR: "+rep.Error, useColor))
			continue
		}
		grade := paint(gradeColor(rep.Grade), rep.Grade, useColor)
		fmt.Fprintf(w, "%s %s %d/100\n", rep.URL, grade, rep.Score)
	}
}

func writeJSONReports(w io.Writer, reports []Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if len(reports) == 1 {
		return enc.Encode(reports[0])
	}
	return enc.Encode(reports)
}
