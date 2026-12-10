#!/usr/bin/env bash
# End-to-end demo on Linux. Usage: bash scripts/demo.sh [--rebuild]
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ "${1:-}" == "--rebuild" ]]; then
  echo "== Rebuilding the evidence volume (needs ntfs-3g and root) =="
  sudo python3 -m lab.build_evidence --out evidence
  sudo chown -R "$(id -u):$(id -g)" evidence
fi

[[ -f evidence/EVIDENCE_USB.img ]] || gunzip -k evidence/EVIDENCE_USB.img.gz

echo "== 1. Verify the evidence hash =="
cat evidence/EVIDENCE_USB.img.hashes.txt
sha256sum evidence/EVIDENCE_USB.img

echo; echo "== 2. Volume information =="
python3 detect_timestomp.py info --image evidence/EVIDENCE_USB.img

echo; echo "== 3. Detection with the USN journal, evaluated against the ground truth =="
python3 detect_timestomp.py analyze --image evidence/EVIDENCE_USB.img \
  --usn evidence/extracted/UsnJrnl_J.bin --ground-truth evidence/ground_truth.csv \
  --variant "Combined (journal partly rolled over)=evidence/extracted/UsnJrnl_J_partial.bin" \
  --variant "MFT-only C1,C2,C5 (no journal)=" \
  --tz +05:00 --out reports

echo; echo "== 4. Close look at the key exhibit =="
python3 detect_timestomp.py inspect --image evidence/EVIDENCE_USB.img --no-hash \
  --usn evidence/extracted/UsnJrnl_J.bin --path 'Finance\Q4_Salary_Sheet.xlsx' --tz +05:00

echo; echo "Open reports/report.html in a browser for the full report."
