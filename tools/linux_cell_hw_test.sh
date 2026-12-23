#!/usr/bin/env bash
# tools/linux_cell_hw_test.sh — R17-2 Owner Bare-Metal VT-x Linux VM Cell Check
# Run on a real x86_64 host with Intel VT-x/EPT (or AMD-V) to collect raw evidence.
set -euo pipefail

OUT="${1:-linux_cell_hw_report.txt}"
echo "=== KashOS R17-2 Linux VM Cell Hardware Check ===" | tee "$OUT"
date -u | tee -a "$OUT"
uname -a | tee -a "$OUT"
echo "--- CPU Virtualization Flags ---" | tee -a "$OUT"
egrep -o 'vmx|svm|ept|vpid|npt|aes|rdrand|rdseed|smap|smep|umip' /proc/cpuinfo | sort -u | tr '\n' ' ' | tee -a "$OUT"
echo "" | tee -a "$OUT"
echo "--- /dev/kvm ---" | tee -a "$OUT"
ls -la /dev/kvm 2>&1 | tee -a "$OUT" || true
echo "--- DMAR / IOMMU ---" | tee -a "$OUT"
ls -la /sys/firmware/acpi/tables/DMAR 2>&1 | tee -a "$OUT" || echo "DMAR absent" | tee -a "$OUT"
echo "--- RAM ---" | tee -a "$OUT"
free -h | tee -a "$OUT"
echo "Done. Send $OUT back with your HWREPORT.TXT."
