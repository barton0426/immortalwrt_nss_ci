#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Keep the newest N releases for each platform and delete older ones.

A public tag looks like ``X86-VIKINGYFY-owrt-26.12.12-17.06.22``. The
platform is the part before the source/branch/date suffix, so this tag is
grouped as ``X86``. Personal tags look like
``personal-x86-64-123-1`` and are grouped as ``personal-x86-64``.

Unknown tags are treated as their own group and therefore preserved. This is
intentional: a naming change must not make this job delete unrelated releases.
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

DATE_RE = re.compile(r'^(?P<prefix>.+)-(?P<date>\d{2}\.\d{2}\.\d{2}-\d{2}\.\d{2}\.\d{2})$')
PERSONAL_RE = re.compile(r'^personal-(?P<platform>.+?)-\d+-\d+$')
SOURCE_MARKERS = ('-VIKINGYFY-', '-immortalwrt-')


def platform_key(tag):
    """Return the grouping key for a release tag."""
    match = DATE_RE.match(tag)
    if match:
        prefix = match.group('prefix')
        for marker in SOURCE_MARKERS:
            if marker in prefix:
                return prefix.split(marker, 1)[0]
        # Unknown source: keep the source/branch in the key. This is safer
        # than merging unrelated builds into one group.
        return prefix
    match = PERSONAL_RE.match(tag)
    if match:
        return 'personal-' + match.group('platform')
    return tag


def release_order(release):
    """Sort key: build timestamp embedded in the tag, then creation time."""
    tag = release.get('tag_name', '')
    match = DATE_RE.match(tag)
    return (match.group('date') if match else '',
            release.get('created_at', ''), tag)


def select_older(releases, keep):
    """Return (groups, releases_to_delete) keeping ``keep`` newest per group."""
    groups = {}
    for release in releases:
        if release.get('draft') or not release.get('tag_name'):
            continue
        groups.setdefault(platform_key(release['tag_name']), []).append(release)

    delete = []
    for items in groups.values():
        items.sort(key=release_order, reverse=True)
        delete.extend(items[keep:])
    return groups, delete


class GitHub:
    def __init__(self, token, repo):
        self.token = token
        self.base = 'https://api.github.com/repos/' + repo

    def request(self, method, path, allowed=(200, 204, 404, 422)):
        request = urllib.request.Request(
            self.base + path,
            method=method,
            headers={
                'Authorization': 'token ' + self.token,
                'Accept': 'application/vnd.github+json',
                'User-Agent': 'auto-clean-releases',
                'X-GitHub-Api-Version': '2022-11-28',
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            body = error.read()
            if error.code in allowed:
                return error.code, body
            raise RuntimeError(
                '%s %s -> HTTP %s: %r' % (method, path, error.code, body[:200])
            ) from error

    def releases(self):
        page = 1
        while True:
            _, body = self.request(
                'GET', '/releases?per_page=100&page=%d' % page, allowed=(200,)
            )
            data = json.loads(body)
            if not data:
                return
            yield from data
            if len(data) < 100:
                return
            page += 1


def delete_release(github, release, dry_run):
    tag = release['tag_name']
    if dry_run:
        print('DRY-DELETE %s (%s)' % (tag, platform_key(tag)))
        return
    status, _ = github.request('DELETE', '/releases/%s' % release['id'])
    print('DELETE release %s %s' % (status, tag))
    status, _ = github.request(
        'DELETE', '/git/refs/tags/' + urllib.parse.quote(tag, safe='')
    )
    print('DELETE tag %s %s' % (status, tag))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--keep', type=int, default=2,
                        help='newest releases to keep per platform (default: 2)')
    parser.add_argument('--dry-run', action='store_true',
                        help='print deletions without changing GitHub')
    parser.add_argument('--repo', default=os.environ.get('GITHUB_REPOSITORY'),
                        help='owner/repo (default: GITHUB_REPOSITORY)')
    args = parser.parse_args(argv)

    if args.keep < 1:
        parser.error('--keep must be at least 1')
    if not args.repo or '/' not in args.repo:
        parser.error('--repo or GITHUB_REPOSITORY must be owner/repo')

    token = os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN')
    if not token:
        parser.error('GH_TOKEN or GITHUB_TOKEN is required')

    github = GitHub(token, args.repo)
    releases = list(github.releases())
    groups, delete = select_older(releases, args.keep)

    print('found %d releases in %d platform groups; keep %d each; delete %d' % (
        len(releases), len(groups), args.keep, len(delete)))
    for key in sorted(groups):
        items = sorted(groups[key], key=release_order, reverse=True)
        print('  %s: keep %d, delete %d' % (key, len(items[:args.keep]),
                                            len(items[args.keep:])))
    for release in sorted(delete, key=release_order, reverse=True):
        delete_release(github, release, args.dry_run)
    return 0


if __name__ == '__main__':
    sys.exit(main())
