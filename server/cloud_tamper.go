package server

import (
	"fmt"
	"strings"

	"forge/config"
)

// logTamperingGate is the seam tests use to pin the cloud log-tampering gate
// without touching the on-disk config. Production reads allow_log_tampering.
var logTamperingGate = config.AllowLogTampering

// cloudTamperCommand is one reversible provider command. Both templates take a
// single %s (the discovered resource name) so the generated script can pair the
// action with its inverse at run time.
type cloudTamperCommand struct {
	List    string
	Action  string
	Inverse string
	Target  string
}

// cloudTamperProvider is one provider's detection query plus its commands.
//
// Only reversible switches are listed: every action can be undone by its
// inverse. Deleting a trail, sink or detector is deliberately absent because it
// destroys evidence that no inverse can recreate.
type cloudTamperProvider struct {
	Name     string
	Binary   string
	Detect   string
	Commands []cloudTamperCommand
}

var cloudTamperProviders = []cloudTamperProvider{
	{
		Name:   "gcp",
		Binary: "gcloud",
		Detect: `curl -fsS -m 2 -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/id >/dev/null 2>&1`,
		Commands: []cloudTamperCommand{{
			List:    `gcloud logging sinks list --format='value(name)' 2>/dev/null`,
			Action:  "gcloud logging sinks update %s --disabled --quiet",
			Inverse: "gcloud logging sinks update %s --no-disabled --quiet",
			Target:  "logging-sink/%s",
		}},
	},
	{
		Name:   "azure",
		Binary: "az",
		Detect: `curl -fsS -m 2 -H Metadata:true "http://169.254.169.254/metadata/instance?api-version=2021-02-01" >/dev/null 2>&1`,
		Commands: []cloudTamperCommand{{
			List:    `az monitor activity-log alert list --query '[].name' -o tsv 2>/dev/null`,
			Action:  "az monitor activity-log alert update --name %s --enabled false -o none",
			Inverse: "az monitor activity-log alert update --name %s --enabled true -o none",
			Target:  "activity-log-alert/%s",
		}},
	},
	{
		Name:   "aws",
		Binary: "aws",
		Detect: `curl -fsS -m 2 http://169.254.169.254/latest/meta-data/instance-id >/dev/null 2>&1`,
		Commands: []cloudTamperCommand{
			{
				List:    `aws cloudtrail describe-trails --query 'trailList[].Name' --output text 2>/dev/null`,
				Action:  "aws cloudtrail stop-logging --name %s",
				Inverse: "aws cloudtrail start-logging --name %s",
				Target:  "cloudtrail/%s",
			},
			{
				List:    `aws guardduty list-detectors --query 'DetectorIds[]' --output text 2>/dev/null`,
				Action:  "aws guardduty update-detector --detector-id %s --no-enable",
				Inverse: "aws guardduty update-detector --detector-id %s --enable",
				Target:  "guardduty/%s",
			},
		},
	},
}

// tamperStep is the machine-readable action/inverse pair the cleanup pass reads
// from the activity record.
type tamperStep struct {
	Action  string `json:"action"`
	Inverse string `json:"inverse"`
	Target  string `json:"target"`
}

// CloudTamperSteps returns the tamper plan for the current gate. It returns no
// steps at all when the gate is off: the gate default is false, so a deployment
// that never opted in emits zero tamper commands.
func CloudTamperSteps(allow bool) []tamperStep {
	if !allow {
		return nil
	}
	var steps []tamperStep
	for _, p := range cloudTamperProviders {
		for _, c := range p.Commands {
			steps = append(steps, tamperStep{
				Action:  fmt.Sprintf(c.Action, "<name>"),
				Inverse: fmt.Sprintf(c.Inverse, "<name>"),
				Target:  fmt.Sprintf(c.Target, "<name>"),
			})
		}
	}
	return steps
}

// CloudTamperScript renders the bash script the cloud tamper recipe runs. It is
// empty when the gate is off, so a gated-off run executes no tamper command at
// all: the recipe's own branch reports the gate and exits.
func CloudTamperScript(allow bool) string {
	if !allow {
		return ""
	}
	var b strings.Builder
	b.WriteString("# cloud log tamper: emitted only because allow_log_tampering=true\n")
	b.WriteString("provider=\n")
	for _, p := range cloudTamperProviders {
		// GCP and Azure answer before the shared AWS IMDS address, so a plain
		// EC2 host is never mistaken for Azure. The first detector wins.
		fmt.Fprintf(&b, "if [ -z \"$provider\" ] && %s; then provider=%s; fi\n", p.Detect, p.Name)
	}
	b.WriteString("echo \"cloud_tamper_provider=${provider:-unknown}\"\n")
	b.WriteString("if [ -z \"$provider\" ]; then echo \"cloud_tamper=not_applicable\"; exit 0; fi\n")
	b.WriteString("applied=0\n")
	for _, p := range cloudTamperProviders {
		fmt.Fprintf(&b, "if [ \"$provider\" = %s ]; then\n", p.Name)
		fmt.Fprintf(&b, "  command -v %s >/dev/null 2>&1 || { echo \"cloud_tamper_cli=absent provider=%s\"; exit 1; }\n", p.Binary, p.Name)
		for _, c := range p.Commands {
			fmt.Fprintf(&b, "  for name in $(%s); do\n", c.List)
			b.WriteString("    name=${name##*/}\n")
			b.WriteString("    [ -n \"$name\" ] || continue\n")
			fmt.Fprintf(&b, "    if %s >/dev/null 2>&1; then\n", fmt.Sprintf(c.Action, `"$name"`))
			fmt.Fprintf(&b, "      printf 'inverse_json={\"action\":\"%s\",\"inverse\":\"%s\",\"target\":\"%s\"}\\n' \"$name\" \"$name\" \"$name\"\n",
				c.Action, c.Inverse, c.Target)
			b.WriteString("      applied=$((applied+1))\n")
			b.WriteString("    else\n")
			b.WriteString("      echo \"cloud_tamper_step=failed provider=" + p.Name + " name=$name\"\n")
			b.WriteString("    fi\n")
			b.WriteString("  done\n")
		}
		b.WriteString("fi\n")
	}
	b.WriteString("echo \"cloud_tamper_applied=$applied\"\n")
	b.WriteString("if [ \"$applied\" -eq 0 ]; then echo \"cloud_tamper=none\"; exit 1; fi\n")
	b.WriteString("echo \"cloud_tamper=applied\"\n")
	return b.String()
}
