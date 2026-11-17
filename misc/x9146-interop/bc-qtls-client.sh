#!/bin/sh
# Bouncy Castle X9.146 QTLS demo client. All arguments go to X9146QtlsDemo; run with --help.
#
#   ./bc-qtls-client.sh --trust ~/x9pki-sdk/newcerts/root.cer --cks 1 --port 4433
#
# Prints one RESULT line on stdout; exit status 0 ok, 1 failed, 2 usage, 3 not supported by the demo.
. "$(dirname "$0")/bc-qtls-common.sh"
bc_qtls_run client "$@"
