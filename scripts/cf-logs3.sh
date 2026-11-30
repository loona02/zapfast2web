#!/bin/sh
# SPDX-FileCopyrightText: 2026 Loona Buckzø <moonlighthowling666@duck.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

# Prints the Workers Logs events of a time window, oldest first, and checks that every line
# the worker wrote has the form `LEVEL [section] message`.
#
# usage: cf-logs3.sh [MINUTES] [TEXT]
#   MINUTES  how far back to look (default 15)
#   TEXT     only the events whose message holds it (default: every event)
#
# Needs CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID in the environment. The query endpoint
# takes a token with "Workers Observability Write" (or "Observability Write"). WORKER_NAME
# limits the query to one worker (default zapfast-web, the name in worker/wrangler.jsonc);
# an empty WORKER_NAME queries every worker of the account.
#
# Exit status: 0 when the window holds a worker line and every worker line has the form,
# 1 when a worker line does not, 2 when the query failed or no worker line was found.
# The token stays in the environment: nothing here writes it out.

set -eu

minutes=${1:-15}

for name in CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID; do
  eval "value=\${$name:-}"
  if [ -z "$value" ]; then
    echo "cf-logs3: $name is not set" >&2
    exit 2
  fi
done

python3 - "$minutes" "${2:-}" "${WORKER_NAME-zapfast-web}" <<'PYTHON'
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

FORM = re.compile(r"^(INFO|WARN|ERROR|DEBUG) \[[a-z_]+\] .+")
QUERY = "https://api.cloudflare.com/client/v4/accounts/{account}/workers/observability/telemetry/query"


def clock(timestamp):
    """UTC clock of an epoch reading, in seconds or in milliseconds."""
    try:
        stamp = float(timestamp)
    except (TypeError, ValueError):
        return "?"
    if stamp > 1e12:
        stamp /= 1000
    return time.strftime("%H:%M:%S", time.gmtime(stamp))


def body(minutes, text, worker):
    now = int(time.time() * 1000)
    parameters = {}
    filters = []
    if worker:
        filters.append({"key": "$metadata.service", "operation": "eq", "type": "string", "value": worker})
    if filters:
        parameters["filters"] = filters
    if text:
        parameters["needle"] = {"value": text}
    return {
        "queryId": "adhoc-cf-logs3",
        "view": "events",
        "timeframe": {"from": now - int(minutes) * 60_000, "to": now},
        "limit": 500,
        "parameters": parameters,
    }


def query(payload):
    request = urllib.request.Request(
        QUERY.format(account=os.environ["CLOUDFLARE_ACCOUNT_ID"]),
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": "Bearer " + os.environ["CLOUDFLARE_API_TOKEN"],
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as error:
        # The answer of a refused query names the missing permission.
        return {"success": False, "errors": [{"code": error.code, "message": error.read().decode("utf-8", "replace")[:400]}]}
    except (urllib.error.URLError, TimeoutError, ValueError) as error:
        return {"success": False, "errors": [{"code": 0, "message": str(error)}]}


def main(minutes, text, worker):
    answer = query(body(minutes, text, worker))
    if not answer.get("success", False):
        for error in answer.get("errors", []):
            print(f"cf-logs3: {error.get('code', '')} {error.get('message', '')}".strip(), file=sys.stderr)
        return 2
    result = answer.get("result") or {}
    events = (result.get("events") or {}).get("events") or []
    events.sort(key=lambda event: event.get("timestamp") or 0)
    if not events:
        print("cf-logs3: no event in the window")
        return 2
    own = 0
    ill_formed = 0
    for event in events:
        meta = event.get("$metadata") or {}
        message = str(event.get("message", ""))
        level = str(event.get("level") or meta.get("level") or "-")
        if meta.get("type") == "cf-worker-event":
            # The platform's own line about the invocation, not one the worker wrote.
            print(f"{clock(event.get('timestamp'))}  invocation  {message}")
            continue
        own += 1
        if FORM.match(message):
            print(f"{clock(event.get('timestamp'))}  {level:<10}  {message}")
        else:
            ill_formed += 1
            print(f"{clock(event.get('timestamp'))}  {level:<10}  {message}   <-- not LEVEL [section] message")
    print(f"cf-logs3: {len(events)} events, {own} from the worker, {ill_formed} not in form")
    if own == 0:
        return 2
    return 1 if ill_formed else 0


sys.exit(main(*sys.argv[1:4]))
PYTHON
