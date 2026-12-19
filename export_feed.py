#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
export_feed.py  -  Publish our own approved MISP events as a subscribable feed.

Other organisations (DSOs, other installers, a CSIRT) can then add this as a
feed in their own MISP - the same way we added URLhaus, ThreatFox, Rectifyq
ICS-OT, etc. (Sync Actions -> Add Feed -> Format: MISP Feed -> URL below).

It queries our MISP for PUBLISHED events (optionally filtered by tag, so you
control exactly what leaves the organisation), and writes a local directory in
the standard MISP feed layout:

    feed_output/
      manifest.json        <- index of all events in the feed
      <event-uuid>.json     <- one file per event, full event body

That directory is then served over HTTP - either with the built-in --serve
option below (fine for a quick trial) or any regular web server for anything
production-facing.

Usage:
    # Export all published events tagged for external sharing
    python3 export_feed.py --url https://localhost --key <AUTH_KEY> \
        --tag 'tlp:green' --out feed_output

    # Export and immediately serve it locally for a subscriber to try
    python3 export_feed.py --url https://localhost --key <AUTH_KEY> \
        --tag 'tlp:green' --out feed_output --serve --port 8080

IMPORTANT: only events with a distribution level you are comfortable sharing
outside your organisation should carry the tag you filter on here. Drafts
(unpublished, org-only) are excluded by default since restSearch is filtered
to published:1.
"""
import argparse, json, os, ssl, sys, urllib.request
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


def misp_search(url, key, tag=None):
    """POST /events/restSearch and return the list of matching events."""
    body = {"returnFormat": "json", "published": 1}
    if tag:
        body["tags"] = [tag]
    req = urllib.request.Request(
        url.rstrip("/") + "/events/restSearch",
        data=json.dumps(body).encode("utf-8"), method="POST")
    req.add_header("Authorization", key)
    req.add_header("Accept", "application/json")
    req.add_header("Content-Type", "application/json")
    ctx = ssl.create_default_context(); ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # local self-signed MISP
    with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
        data = json.loads(r.read().decode("utf-8"))
    # restSearch wraps each hit as {"Event": {...}}
    return [item["Event"] for item in data.get("response", [])]


def manifest_entry(ev):
    """Minimal per-event summary the manifest.json needs."""
    return {
        "Orgc": ev.get("Orgc", {}),
        "Tag": ev.get("Tag", []),
        "info": ev.get("info", ""),
        "date": ev.get("date", ""),
        "analysis": ev.get("analysis", "0"),
        "threat_level_id": ev.get("threat_level_id", "2"),
        "publish_timestamp": ev.get("publish_timestamp", ""),
        "timestamp": ev.get("timestamp", ""),
    }


def write_feed(events, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    manifest = {}
    for ev in events:
        uuid = ev["uuid"]
        with open(os.path.join(out_dir, f"{uuid}.json"), "w", encoding="utf-8") as fh:
            json.dump({"Event": ev}, fh, ensure_ascii=False)
        manifest[uuid] = manifest_entry(ev)
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, ensure_ascii=False)
    return len(events)


def serve(out_dir, host, port):
    os.chdir(out_dir)
    srv = ThreadingHTTPServer((host, port), SimpleHTTPRequestHandler)
    print(f"Serving feed at http://{host}:{port}/  (Ctrl+C to stop)")
    print(f"Subscribers add it in MISP as: Sync Actions -> Add Feed -> "
          f"Format: MISP Feed -> URL: http://{host}:{port}/")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


def main():
    ap = argparse.ArgumentParser(description="Export our published MISP events as a feed")
    ap.add_argument("--url", default="https://localhost", help="our MISP base URL")
    ap.add_argument("--key", required=True, help="MISP auth key")
    ap.add_argument("--tag", default=None,
                    help='only export events carrying this tag, e.g. tlp:green '
                         '(recommended - controls exactly what is shared externally)')
    ap.add_argument("--out", default="feed_output", help="output directory")
    ap.add_argument("--serve", action="store_true", help="serve the feed over HTTP after export")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()

    print(f"Querying {a.url} for published events" +
          (f" tagged '{a.tag}'..." if a.tag else " (no tag filter)..."))
    try:
        events = misp_search(a.url, a.key, a.tag)
    except Exception as ex:
        sys.exit(f"Error querying MISP: {ex}")

    n = write_feed(events, a.out)
    print(f"Wrote {n} event(s) to '{a.out}/' (manifest.json + one file per event).")
    if n == 0:
        print("Nothing to export yet - publish some events in MISP first "
              "(and tag them if you used --tag).")

    if a.serve:
        serve(a.out, a.host, a.port)
    else:
        print(f"To serve it: python3 export_feed.py ... --serve --port 8080")
        print(f"Or point any web server at the '{a.out}/' directory.")


if __name__ == "__main__":
    main()
