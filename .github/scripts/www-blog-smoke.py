#!/usr/bin/env python3
"""Blog smoke test for a www.wslvault.org deploy.

A redesign can leave /blogs answering 200 while no post renders, so this checks
the content, not the status code. It reads the newest public post from the
OpsAPI CMS the ring is configured with, then requires:

  1. /blogs lists the post's title;
  2. /blogs/<slug> answers 200 with the title and the start of the post's body;
  3. /blogs/tag/<tag> lists the title (when the post has a tag);
  4. /sitemap.xml links /blogs/<slug>.

When the namespace has no public post there is nothing to look for, so it only
requires /blogs to answer 200 and says so. When OpsAPI itself can't be read the
site isn't at fault, so it warns and passes: the deploy stays gated on the site.

Usage: www-blog-smoke.py <base-url> <host> <opsapi-url> <namespace>
Standard library only: the deploy runner has python3 and nothing else promised.
"""

import html
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TRIES = 6
WAIT = 5
TIMEOUT = 15


def fetch(url, host=None):
    """GET url and return (status, body); status 0 when it couldn't connect."""
    req = urllib.request.Request(url, headers={"User-Agent": "wslvault-www-blog-smoke"})
    if host:
        req.add_header("Host", host)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as res:
            return res.status, res.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        print(f"  {url}: {e}")
        return 0, ""


def text(markup):
    """Visible text of an HTML fragment, entities decoded, whitespace collapsed."""
    markup = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", markup)
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", markup)).split())


def flat(s):
    """Decoded, whitespace-collapsed copy of a whole page, for substring checks.

    The page is searched raw as well as as text: Next streams the same strings
    into its RSC payload, so a title may sit in a JSON string rather than a tag.
    """
    return " ".join(html.unescape(s).replace('\\"', '"').split())


def opening(content_html, length=60):
    """The first words of the post body, cut at a word boundary."""
    body = text(content_html or "")
    if len(body) <= length:
        return body
    return body[:length].rsplit(" ", 1)[0]


failures = []


def expect(base, host, path, needles, what):
    """Require path to answer 200 containing every needle, retrying while it warms up."""
    url = base + path
    missing = needles
    status = 0
    for _ in range(TRIES):
        status, body = fetch(url, host)
        if status == 200:
            page = flat(body)
            missing = [n for n in needles if n and flat(n) not in page]
            if not missing:
                print(f"  ok  {path} ({what})")
                return
        time.sleep(WAIT)
    if status != 200:
        failures.append(f"{path} returned {status}, expected 200 ({what})")
    else:
        shown = "; ".join(repr(n[:80]) for n in missing)
        failures.append(f"{path} answered 200 but is missing {shown} ({what})")


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    base, host, opsapi, namespace = (a.rstrip("/") for a in sys.argv[1:])

    api = f"{opsapi}/api/v2/public/cms/{urllib.parse.quote(namespace)}/posts?perPage=1"
    status, body = fetch(api)
    try:
        listing = json.loads(body) if status == 200 else None
    except ValueError:
        listing = None
    if not listing or not listing.get("success"):
        print(f"::warning::Blog smoke test skipped: {api} answered {status}, "
              "so there is no post to look for. The site's own checks still ran.")
        return

    posts = listing.get("data") or []
    if not posts:
        print(f"::notice::No public post in OpsAPI namespace '{namespace}' ({opsapi}): "
              "checking only that /blogs renders. Publish one post there to test the full blog.")
        expect(base, host, "/blogs", [], "blog index with no posts")
        report()
        return

    post = posts[0]
    title, slug = post.get("title") or "", post.get("slug") or ""
    if not title or not slug:
        sys.exit(f"::error::OpsAPI's newest post has no title or slug: {json.dumps(post)[:300]}")
    print(f"Newest post in '{namespace}': {title!r} (/blogs/{slug})")

    status, body = fetch(f"{opsapi}/api/v2/public/cms/{urllib.parse.quote(namespace)}/posts/"
                         f"{urllib.parse.quote(slug)}?count=0")
    detail = {}
    if status == 200:
        try:
            detail = json.loads(body).get("data") or {}
        except ValueError:
            detail = {}
    start = opening(detail.get("content_html"))

    quoted = urllib.parse.quote(slug)
    expect(base, host, "/blogs", [title], "index lists the newest post")
    expect(base, host, f"/blogs/{quoted}", [title, start], "article page shows title and body")
    tags = detail.get("tags") or post.get("tags") or []
    tag = next((t.get("slug") or t.get("name") for t in tags if isinstance(t, dict)), None)
    if tag:
        expect(base, host, f"/blogs/tag/{urllib.parse.quote(tag)}", [title], f"tag page '{tag}'")
    expect(base, host, "/sitemap.xml", [f"/blogs/{slug}"], "sitemap links the post")
    report()


def report():
    if failures:
        for f in failures:
            print(f"::error::Blog broken: {f}")
        sys.exit(1)
    print("Blog smoke test passed")


if __name__ == "__main__":
    main()
