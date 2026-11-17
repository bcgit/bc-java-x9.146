#!/bin/sh
# Bouncy Castle X9.146 QTLS demo server. All arguments go to X9146QtlsDemo; run with --help.
#
#   ./bc-qtls-server.sh --bundle ~/x9pki-sdk/newcerts --use-case generic-server --cks 3,2,1
#
# Prints "LISTENING host=.. port=.." on stdout once it accepts, then one RESULT line per connection.
. "$(dirname "$0")/bc-qtls-common.sh"
bc_qtls_run server "$@"
