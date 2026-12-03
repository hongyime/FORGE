// Command forge replay regenerates a report from a task archive without
// re-executing tools. This is the audit playback path for deterministic
// verification.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"

	"forge/config"
	pgdb "forge/db"
	"forge/report"
)

func init() {
	// Register the replay subcommand under the main binary.
	// Usage: forge replay <task-id> [--out report.md]
}

// runReplay implements the replay subcommand. It exits 0 on success,
// 1 on usage errors, 2 on missing archive, 3 on corruption/read errors.
func runReplay(args []string) int {
	fs := flag.NewFlagSet("replay", flag.ExitOnError)
	outFile := fs.String("out", "", "output file (default: stdout)")
	format := fs.String("format", "markdown", "output format: markdown or html")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: forge replay <task-id> [--out file] [--format markdown|html]\n\n")
		fmt.Fprintf(fs.Output(), "Regenerates a report from a task archive without re-executing tools.\n")
		fmt.Fprintf(fs.Output(), "This is the audit playback path for deterministic verification.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() < 1 {
		fs.Usage()
		return 1
	}

	taskIDStr := fs.Arg(0)
	taskID, err := strconv.ParseInt(taskIDStr, 10, 64)
	if err != nil {
		log.Printf("invalid task id %q: %v", taskIDStr, err)
		return 1
	}

	// Load config for database connection.
	for _, candidate := range []string{".env", filepath.Join(config.BaseDir(), ".env")} {
		_, _ = config.LoadDotEnv(candidate)
	}
	dsn, _, err := config.PostgresDSN()
	if err != nil {
		log.Printf("database config: %v", err)
		return 1
	}

	db, err := pgdb.Open(dsn)
	if err != nil {
		log.Printf("open database: %v", err)
		return 3
	}
	defer db.Close()

	// Read the task archive.
	archive, err := db.GetTaskArchiveByTask(taskID)
	if err != nil {
		log.Printf("task archive %d: %v", taskID, err)
		return 2
	}

	// Verify format version.
	if !pgdb.IsTaskArchiveFormatSupported(archive.FormatVersion) {
		log.Printf("unsupported archive format version %d", archive.FormatVersion)
		return 3
	}

	// Read the stored report artifact from the archive path.
	dataDir := config.BaseDir()
	archiveDir := filepath.Join(dataDir, "tasks", taskIDStr)

	mdPath := filepath.Join(archiveDir, "report.md")
	htmlPath := filepath.Join(archiveDir, "report.html")

	var output []byte
	var contentType string

	switch *format {
	case "html":
		data, err := os.ReadFile(htmlPath)
		if err != nil {
			// Fall back to markdown if HTML not stored.
			data, err = os.ReadFile(mdPath)
			if err != nil {
				log.Printf("read report artifact: %v", err)
				return 3
			}
			// Render HTML from markdown.
			md := report.MaskSecrets(string(data))
			output = []byte(legacyReportHTMLFromMD(archive.TaskName, md))
			contentType = "text/html; charset=utf-8"
		} else {
			output = []byte(report.MaskSecrets(string(data)))
			contentType = "text/html; charset=utf-8"
		}
	default:
		data, err := os.ReadFile(mdPath)
		if err != nil {
			log.Printf("read report artifact: %v", err)
			return 3
		}
		output = []byte(report.MaskSecrets(string(data)))
		contentType = "text/markdown; charset=utf-8"
	}

	// Write output.
	if *outFile != "" {
		if err := os.WriteFile(*outFile, output, 0600); err != nil {
			log.Printf("write output: %v", err)
			return 3
		}
		log.Printf("wrote %s (%d bytes, %s)", *outFile, len(output), contentType)
	} else {
		fmt.Print(string(output))
	}

	return 0
}

// legacyReportHTMLFromMD wraps markdown in a minimal HTML document.
func legacyReportHTMLFromMD(title, markdown string) string {
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>%s</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 800px; margin: 2rem auto; padding: 0 1rem; }
pre { background: #f5f5f5; padding: 1rem; overflow-x: auto; }
code { background: #f5f5f5; padding: 0.2rem 0.4rem; }
h1, h2, h3 { color: #333; }
table { border-collapse: collapse; width: 100%%; }
th, td { border: 1px solid #ddd; padding: 0.5rem; text-align: left; }
</style>
</head>
<body>
<pre>%s</pre>
</body>
</html>
`, jsonEscape(title), jsonEscape(markdown))
}

func jsonEscape(s string) string {
	buf, _ := json.Marshal(s)
	// Remove surrounding quotes.
	if len(buf) >= 2 {
		return string(buf[1 : len(buf)-1])
	}
	return string(buf)
}
