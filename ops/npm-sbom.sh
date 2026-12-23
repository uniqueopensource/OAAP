#!/usr/bin/env bash
# Generate local CycloneDX lockfile dependency inventories. Not a complete artifact SBOM.
set -euo pipefail
if (($# != 1)); then echo "Usage: $0 /absolute/new/output-directory" >&2; exit 2; fi
case "$1" in /*) ;; *) echo "Output must be absolute" >&2; exit 2;; esac
output="$1"
if [ -e "$output" ] || [ -L "$output" ]; then
  echo "Refuse overwriting an existing directory" >&2
  exit 1
fi
mkdir -m 700 -- "$output"
cd "$(dirname "$0")/.."
for component in gateway sdk/ts registry; do
  test -f "$component/package-lock.json"
  name="${component//\//-}"
  # npm sbom uses the checked-in lock metadata; no remote upload.
  (cd "$component"; npm sbom --sbom-format cyclonedx --package-lock-only) > "$output/$name.cdx.json"
done
python - "$output" <<'PY'
import hashlib,json,pathlib,sys
path=pathlib.Path(sys.argv[1]); files=sorted(path.glob('*.cdx.json')); assert len(files)==3
records=[]
for f in files:
    raw=f.read_bytes(); b=json.loads(raw)
    if b.get('bomFormat')!='CycloneDX' or not isinstance(b.get('components'),list):
        raise SystemExit("Malformed CycloneDX inventory "+f.name)
    records.append({'file':f.name,'sha256':hashlib.sha256(raw).hexdigest(),'component_count':len(b['components'])})
(path/'inventory-index.json').write_text(json.dumps({'scope':'lockfile dependency inventory; not actual artifact SBOM or a vulnerability scan','records':records},indent=2)+'\n')
print(json.dumps(records,indent=2))
PY
