#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf 'Использование: %s [исходный.pfx [транспортный.pfx]]\n' "${0##*/}"
  printf 'По умолчанию: lk.pfx → lk-tk26.pfx. Путь к ЦУС-ГОСТ задаётся через CUS_GOST_BIN.\n'
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  usage
  exit 0
fi
if (( $# > 2 )); then
  usage >&2
  exit 2
fi

source_pfx=${1:-lk.pfx}
case "$source_pfx" in
  *.[pP][fF][xX] | *.[pP]12) base=${source_pfx%.*} ;;
  *) base=$source_pfx ;;
esac
destination=${2:-"$base-tk26.pfx"}
converter=${CUS_GOST_BIN:-${EDI_CA_BIN:-cus-gost}}
mac_converter=/Applications/ЦУС-ГОСТ.app/Contents/MacOS/cus-gost
if [[ -z ${CUS_GOST_BIN:-}${EDI_CA_BIN:-} && -x "$mac_converter" ]] && ! command -v "$converter" >/dev/null 2>&1; then
  converter=$mac_converter
fi
if ! command -v "$converter" >/dev/null 2>&1; then
  printf 'Установите ЦУС-ГОСТ или укажите путь к бинарнику через CUS_GOST_BIN.\n' >&2
  exit 127
fi
exec "$converter" --export-tk26 -- "$source_pfx" "$destination"
