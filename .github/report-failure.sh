#!/bin/sh
# Publish the end of a CI log as a GitHub annotation, so failures can be read
# from the public checks API without downloading the logs. Plain sed only:
# some minimal images (openSUSE Tumbleweed) have no awk.
log="${1:-ci.log}"
[ -f "$log" ] || { echo "::error title=CI failure::no log file ($log)"; exit 0; }
msg=$(tail -n 60 "$log" | sed -e 's/%/%25/g' -e 's/\r//g' | sed -e ':a' -e 'N' -e '$!ba' -e 's/\n/%0A/g')
echo "::error title=CI failure (${GITHUB_JOB:-job})::${msg:-empty log}"
