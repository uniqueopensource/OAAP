#!/usr/bin/env python3
"""Rewrite the Contributors section of README.md from the GitHub API.

The section sits between these two markers in README.md:

    <!-- CONTRIBUTORS:START -->
    <!-- CONTRIBUTORS:END -->

It is drawn like the Contributors box in a GitHub repository's sidebar: a
"Contributors" heading with a count, then a row of round avatars, each
linked to that person's profile. GitHub strips CSS from READMEs, so each
avatar is saved as a small SVG in .github/contributors/ that clips the
picture to a circle, with the picture embedded so it shows on GitHub.

Contributors are everyone with a commit on the default branch (the
contributors API) plus every author of a merged pull request, so a new
contributor shows up as soon as their pull request merges, even while the
contributors API is still catching up. Bots are left out.

Usage: update_contributors.py [--readme README.md] [--extra LOGIN ...]

Environment: GITHUB_REPOSITORY (owner/name), and GITHUB_TOKEN or GH_TOKEN.
Prints "changed" or "unchanged".
"""

import argparse
import base64
import json
import os
import re
import sys
import urllib.request

START = "<!-- CONTRIBUTORS:START -->"
END = "<!-- CONTRIBUTORS:END -->"
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
ASSETS = ".github/contributors"
SIZE = 40  # avatar size shown in the README, in pixels
EXCLUDED = {"dependabot", "github-actions", "renovate"}
LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")


def request(url, accept="application/vnd.github+json"):
    headers = {"Accept": accept, "User-Agent": "contributors-readme-updater"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith(API):
        headers["Authorization"] = f"Bearer {token}"
        headers["X-GitHub-Api-Version"] = "2022-11-28"
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30)


def get_all(path):
    """Return every item of a paginated GitHub API list."""
    items, page = [], 1
    sep = "&" if "?" in path else "?"
    while True:
        with request(f"{API}/{path}{sep}per_page=100&page={page}") as resp:
            if resp.status == 204:
                return items
            batch = json.load(resp)
        items.extend(batch)
        if len(batch) < 100:
            return items
        page += 1


def is_bot(user):
    login = user.get("login", "")
    return (
        user.get("type") != "User"
        or login.endswith("[bot]")
        or login.lower() in EXCLUDED
        or not LOGIN_RE.match(login)
    )


def collect(repo, extra):
    people = {}

    def add(user, count):
        if not user or is_bot(user):
            return
        key = user["login"].lower()
        entry = people.setdefault(
            key, {"login": user["login"], "avatar": user.get("avatar_url"), "count": 0}
        )
        entry["count"] = max(entry["count"], count)
        entry["avatar"] = entry["avatar"] or user.get("avatar_url")

    for user in get_all(f"repos/{repo}/contributors"):
        add(user, user.get("contributions", 0))

    merged = {}
    for pr in get_all(f"repos/{repo}/pulls?state=closed"):
        user = pr.get("user")
        if pr.get("merged_at") and user and not is_bot(user):
            merged.setdefault(user["login"].lower(), [user, 0])[1] += 1
    for user, count in merged.values():
        add(user, count)

    for login in extra:
        if login and LOGIN_RE.match(login) and login.lower() not in people:
            add({"login": login, "type": "User"}, 1)

    return sorted(people.values(), key=lambda p: (-p["count"], p["login"].lower()))


def avatar_svg(person):
    """A round avatar with the picture embedded, like GitHub's sidebar."""
    url = person["avatar"] or f"https://avatars.githubusercontent.com/{person['login']}"
    url += ("&" if "?" in url else "?") + f"s={SIZE * 2}"
    with request(url, accept="image/*") as resp:
        kind = resp.headers.get_content_type()
        data = resp.read()
    if kind not in ("image/png", "image/jpeg", "image/gif", "image/webp"):
        kind = "image/png"
    picture = base64.b64encode(data).decode("ascii")
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" '
        'xmlns:xlink="http://www.w3.org/1999/xlink" width="80" height="80" viewBox="0 0 80 80">\n'
        '  <defs><clipPath id="c"><circle cx="40" cy="40" r="40"/></clipPath></defs>\n'
        f'  <image width="80" height="80" clip-path="url(#c)" preserveAspectRatio="xMidYMid slice" '
        f'xlink:href="data:{kind};base64,{picture}"/>\n'
        '  <circle cx="40" cy="40" r="39.5" fill="none" stroke="#1f2328" stroke-opacity="0.15"/>\n'
        "</svg>\n"
    )


def count_svg(count):
    """The grey count pill shown next to the heading, light and dark aware."""
    text = str(count)
    width = max(22, 14 + 7 * len(text))
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" viewBox="0 0 {width} 20">\n'
        "  <style>\n"
        "    rect { fill: #818b98; fill-opacity: 0.2; }\n"
        "    text { fill: #1f2328; font: 600 12px -apple-system, BlinkMacSystemFont, "
        "'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif; }\n"
        "    @media (prefers-color-scheme: dark) {\n"
        "      rect { fill-opacity: 0.4; }\n"
        "      text { fill: #f0f6fc; }\n"
        "    }\n"
        "  </style>\n"
        f'  <rect width="{width}" height="20" rx="10"/>\n'
        f'  <text x="{width / 2:g}" y="14" text-anchor="middle">{text}</text>\n'
        "</svg>\n"
    )


def write_if_changed(path, content):
    try:
        with open(path, encoding="utf-8") as f:
            if f.read() == content:
                return False
    except FileNotFoundError:
        pass
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    return True


def render(people, repo):
    lines = [
        START,
        f'<h2>Contributors <a href="https://github.com/{repo}/graphs/contributors">'
        '<img src=".github/contributors/count.svg" '
        f'alt="{len(people)}" height="20" align="top"/></a></h2>',
        "<p>",
    ]
    for p in people:
        login = p["login"]
        lines.append(
            f'  <a href="https://github.com/{login}" title="{login}">'
            f'<img src="{ASSETS}/{login.lower()}.svg" width="{SIZE}" height="{SIZE}" alt="{login}"/></a>'
        )
    lines += ["</p>", END]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--readme", default="README.md")
    parser.add_argument("--extra", nargs="*", default=[], help="logins to make sure are listed")
    args = parser.parse_args()

    repo = os.environ.get("GITHUB_REPOSITORY")
    if not repo:
        sys.exit("GITHUB_REPOSITORY is not set")

    with open(args.readme, encoding="utf-8") as f:
        text = f.read()
    pattern = re.compile(re.escape(START) + r".*?" + re.escape(END), re.S)
    if not pattern.search(text):
        sys.exit(f"{args.readme} has no {START} ... {END} section")

    people = collect(repo, args.extra)
    assets = os.path.join(os.path.dirname(os.path.abspath(args.readme)), ASSETS)
    os.makedirs(assets, exist_ok=True)

    changed = write_if_changed(os.path.join(assets, "count.svg"), count_svg(len(people)))
    keep = {"count.svg"}
    for p in people:
        name = f"{p['login'].lower()}.svg"
        keep.add(name)
        changed |= write_if_changed(os.path.join(assets, name), avatar_svg(p))
    for name in os.listdir(assets):
        if name.endswith(".svg") and name not in keep:
            os.remove(os.path.join(assets, name))
            changed = True

    new = pattern.sub(lambda _: render(people, repo), text, count=1)
    if new != text:
        with open(args.readme, "w", encoding="utf-8", newline="\n") as f:
            f.write(new)
        changed = True
    print("changed" if changed else "unchanged")


if __name__ == "__main__":
    main()
