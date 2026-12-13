#!/usr/bin/env bash
set -euo pipefail

OVF_FILE=""
MF_FILE=""
OVA_FILE=""

usage() {
  cat <<EOF
GateControl OVF/OVA Validator
Usage:
  $0 --ovf <path.ovf> [--mf <path.mf>]
  $0 --ova <path.ova>
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ovf)
      OVF_FILE="${2:?Missing path for --ovf}"
      shift 2
      ;;
    --mf)
      MF_FILE="${2:?Missing path for --mf}"
      shift 2
      ;;
    --ova)
      OVA_FILE="${2:?Missing path for --ova}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

validate_ovf_xml() {
  local ovf="$1"
  if [[ ! -f "$ovf" ]]; then
    echo "ERROR: OVF file not found: $ovf" >&2
    exit 1
  fi

  if grep -qE '\{\{[A-Z0-9_]+\}\}' "$ovf"; then
    echo "ERROR: Unexpanded template placeholders found in $ovf" >&2
    exit 1
  fi

  if command -v xmllint >/dev/null 2>&1; then
    xmllint --noout "$ovf"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys, xml.etree.ElementTree as ET; ET.parse(sys.argv[1])' "$ovf"
  else
    echo "ERROR: neither xmllint nor python3 found for XML validation" >&2
    exit 1
  fi

  grep -qE '<vssd:VirtualSystemType>vmx-(1[5-9]|[2-9][0-9])</vssd:VirtualSystemType>' "$ovf" || {
    echo "ERROR: VirtualSystemType must be vmx-15 or newer in $ovf" >&2
    exit 1
  }
  grep -qE '<rasd:ResourceSubType>(lsilogic|VirtualSCSI)</rasd:ResourceSubType>' "$ovf" || {
    echo "ERROR: SCSI controller (lsilogic/VirtualSCSI) missing in $ovf" >&2
    exit 1
  }

  local nic_count
  nic_count="$(grep -c '<rasd:ResourceSubType>VmxNet3</rasd:ResourceSubType>' "$ovf" || true)"
  if [[ "$nic_count" -ne 2 ]]; then
    echo "ERROR: Expected 2 VmxNet3 adapters in $ovf, found $nic_count" >&2
    exit 1
  fi

  grep -q '<rasd:Connection>WAN</rasd:Connection>' "$ovf" || {
    echo "ERROR: WAN network connection missing in $ovf" >&2
    exit 1
  }
  grep -q '<rasd:Connection>LAN</rasd:Connection>' "$ovf" || {
    echo "ERROR: LAN network connection missing in $ovf" >&2
    exit 1
  }
  grep -qE 'ovf:capacity="[0-9]+"' "$ovf" || {
    echo "ERROR: Numeric ovf:capacity attribute missing in $ovf" >&2
    exit 1
  }
  grep -qE 'ovf:size="[0-9]+"' "$ovf" || {
    echo "ERROR: Numeric ovf:size attribute missing in $ovf" >&2
    exit 1
  }
}

validate_mf() {
  local ovf="$1"
  local mf="$2"
  local base_dir
  base_dir="$(dirname "$ovf")"
  local ovf_base
  ovf_base="$(basename "$ovf")"

  if [[ ! -f "$mf" ]]; then
    echo "ERROR: Manifest file not found: $mf" >&2
    exit 1
  fi

  grep -qE "^SHA256\(${ovf_base}\)= [a-f0-9]{64}$" "$mf" || {
    echo "ERROR: Manifest $mf missing SHA256 entry for $ovf_base" >&2
    exit 1
  }

  local href
  while IFS= read -r href; do
    [[ -n "$href" ]] || continue
    grep -qE "^SHA256\(${href}\)= [a-f0-9]{64}$" "$mf" || {
      echo "ERROR: Manifest $mf missing SHA256 entry for referenced file $href" >&2
      exit 1
    }
    if [[ -f "${base_dir}/${href}" ]]; then
      local expected actual
      expected="$(awk -v f="$href" '$0 ~ "^SHA256\\("f"\\)=" {print $2}' "$mf")"
      actual="$(sha256sum "${base_dir}/${href}" | awk '{print $1}')"
      if [[ "$expected" != "$actual" ]]; then
        echo "ERROR: SHA256 mismatch for $href (expected $expected, got $actual)" >&2
        exit 1
      fi
    fi
  done < <(sed -n 's/.*ovf:href="\([^"]*\)".*/\1/p' "$ovf")

  local expected_ovf actual_ovf
  expected_ovf="$(awk -v f="$ovf_base" '$0 ~ "^SHA256\\("f"\\)=" {print $2}' "$mf")"
  actual_ovf="$(sha256sum "$ovf" | awk '{print $1}')"
  if [[ "$expected_ovf" != "$actual_ovf" ]]; then
    echo "ERROR: SHA256 mismatch for $ovf_base (expected $expected_ovf, got $actual_ovf)" >&2
    exit 1
  fi
}

if [[ -n "$OVA_FILE" ]]; then
  if [[ ! -f "$OVA_FILE" ]]; then
    echo "ERROR: OVA file not found: $OVA_FILE" >&2
    exit 1
  fi
  first_entry="$(tar -tf "$OVA_FILE" | head -n 1)"
  if [[ "$first_entry" != *.ovf ]]; then
    echo "ERROR: First entry in OVA must be .ovf, got '$first_entry'" >&2
    exit 1
  fi

  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT
  tar -xf "$OVA_FILE" -C "$tmp_dir"

  ovf_in_ova="${tmp_dir}/${first_entry}"
  mf_in_ova="${ovf_in_ova%.ovf}.mf"
  validate_ovf_xml "$ovf_in_ova"
  validate_mf "$ovf_in_ova" "$mf_in_ova"
  echo "[OK] OVA validated: $OVA_FILE (first entry: $first_entry)"
  exit 0
fi

if [[ -n "$OVF_FILE" ]]; then
  validate_ovf_xml "$OVF_FILE"
  if [[ -n "$MF_FILE" ]]; then
    validate_mf "$OVF_FILE" "$MF_FILE"
  fi
  echo "[OK] OVF validated: $OVF_FILE"
  exit 0
fi

usage >&2
exit 1
