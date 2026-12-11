#!/usr/bin/env python3
"""Merge all 15 server slice results into a single forge/server result."""
import json, os, sys, glob

SLICE_DIR = "/var/tmp/forge-mut-fix/server_slices"
RESULTS_DIR = "/var/tmp/forge-mut-fix/results"

os.makedirs(RESULTS_DIR, exist_ok=True)

n_slices = 15
meta_files = [f"{SLICE_DIR}/slice_{i:02d}.meta.json" for i in range(n_slices)]
json_files = [f"{SLICE_DIR}/slice_{i:02d}.json" for i in range(n_slices)]

# Check all meta files exist
missing = [f for f in meta_files if not os.path.exists(f)]
if missing:
    print(f"ERROR: Missing meta files: {missing}")
    sys.exit(1)

# Load all metas
metas = []
for i, mf in enumerate(meta_files):
    with open(mf) as f:
        m = json.load(f)
    metas.append(m)
    print(f"slice_{i:02d}: exit={m.get('exit_code','?')} killed={m.get('killed',0)} lived={m.get('lived',0)} not_cov={m.get('not_covered',0)} not_viable={m.get('not_viable',0)} timed_out={m.get('timed_out',0)} wall={m.get('wall_seconds','?'):.1f}s")

# Verify all exit 0
bad_exit = [(i, m) for i, m in enumerate(metas) if m.get('exit_code', 1) != 0]
if bad_exit:
    print(f"ERROR: Slices with non-zero exit: {[(i, m['exit_code']) for i,m in bad_exit]}")
    sys.exit(1)

# Sum totals
totals = {
    'killed': sum(m.get('killed', 0) for m in metas),
    'lived': sum(m.get('lived', 0) for m in metas),
    'not_covered': sum(m.get('not_covered', 0) for m in metas),
    'not_viable': sum(m.get('not_viable', 0) for m in metas),
    'timed_out': sum(m.get('timed_out', 0) for m in metas),
    'wall_total': sum(m.get('wall_seconds', 0) for m in metas),
}

discovered = totals['killed'] + totals['lived'] + totals['not_covered'] + totals['not_viable'] + totals['timed_out']
covered = totals['killed'] + totals['lived']
efficacy = totals['killed'] / covered * 100 if covered > 0 else 0
mcover = covered / discovered * 100 if discovered > 0 else 0

print()
print(f"=== forge/server TOTALS ===")
print(f"Killed:      {totals['killed']}")
print(f"Lived:       {totals['lived']}")
print(f"Not covered: {totals['not_covered']}")
print(f"Not viable:  {totals['not_viable']}")
print(f"Timed out:   {totals['timed_out']}")
print(f"Discovered:  {discovered}")
print(f"Efficacy:    {efficacy:.2f}%")
print(f"Mcover:      {mcover:.2f}%")
print(f"Wall total:  {totals['wall_total']:.0f}s")

# Collect all LIVED mutants across all JSON outputs
all_lived = []
for i, jf in enumerate(json_files):
    if not os.path.exists(jf):
        print(f"WARNING: slice_{i:02d}.json missing (skipping lived extraction)")
        continue
    with open(jf) as f:
        data = json.load(f)
    # Gremlins JSON format: {"files": [...], ...} or top-level list
    files_list = data.get('files', []) if isinstance(data, dict) else []
    for file_entry in files_list:
        fname = file_entry.get('file_name', '') if isinstance(file_entry, dict) else ''
        mutants = file_entry.get('mutants', []) if isinstance(file_entry, dict) else []
        for mut in mutants:
            if mut.get('status') == 'LIVED':
                all_lived.append({
                    'slice': i,
                    'file': fname,
                    'line': mut.get('position', {}).get('line', '?'),
                    'column': mut.get('position', {}).get('column', '?'),
                    'type': mut.get("type"', '?'),
                    'original': 
                    'replacement': 
                })

print(f"\n=== LIVED mutants ({len(all_lived)} total) ===")
for l in all_lived:
    print(f"  slice_{l['slice']:02d}: {l['file']}:{l['line']}:{l['column']} {l['type']} original={l['original']!r} replacement={l['replacement']!r}")

# Save merged result
merged = {
    'package': 'forge/server',
    'commit': '68488c4b',
    'slices': 15,
    'totals': totals,
    'discovered': discovered,
    'covered': covered,
    'efficacy_pct': round(efficacy, 4),
    'mcover_pct': round(mcover, 4),
    'lived_mutants': all_lived,
}
out_path = f"{RESULTS_DIR}/forge_server_68488c4b_merged.json"
with open(out_path, 'w') as f:
    json.dump(merged, f, indent=2)
print(f"\nSaved merged result to {out_path}")
