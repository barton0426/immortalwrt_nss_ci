#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline tests for per-platform release retention. No network or token."""
import importlib.util
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'auto_clean_releases_test_module', HERE / 'auto-clean-releases.py')
release_cleaner = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = release_cleaner
spec.loader.exec_module(release_cleaner)


def make_release(tag, created='2026-01-01T00:00:00Z', release_id=1):
    return {'id': release_id, 'tag_name': tag, 'created_at': created}


class PlatformKeyTests(unittest.TestCase):
    def test_public_tags_group_by_build_config(self):
        self.assertEqual(
            release_cleaner.platform_key(
                'X86-VIKINGYFY-owrt-26.12.12-17.06.22'), 'X86')
        self.assertEqual(
            release_cleaner.platform_key(
                'IPQ60XX-WIFI-NO-VIKINGYFY-owrt-26.12.12-17.16.12'),
            'IPQ60XX-WIFI-NO')
        self.assertEqual(
            release_cleaner.platform_key(
                'IPQ807X-WIFI-YES-VIKINGYFY-owrt-26.12.12-17.06.26'),
            'IPQ807X-WIFI-YES')
        self.assertEqual(
            release_cleaner.platform_key(
                'ARMSR-VIKINGYFY-owrt-26.12.11-19.00.32'), 'ARMSR')

    def test_alternate_source_uses_same_platform(self):
        self.assertEqual(
            release_cleaner.platform_key(
                'X86-immortalwrt-main-26.12.12-17.00.00'), 'X86')

    def test_personal_tags_group_by_target(self):
        self.assertEqual(
            release_cleaner.platform_key('personal-x86-64-123-1'),
            'personal-x86-64')
        self.assertEqual(
            release_cleaner.platform_key('personal-ipq60xx-zn_m2-456-2'),
            'personal-ipq60xx-zn_m2')

    def test_unknown_tag_is_its_own_group(self):
        self.assertEqual(release_cleaner.platform_key('manual-test'),
                         'manual-test')


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.releases = [
            make_release('X86-VIKINGYFY-owrt-26.12.10-10.00.00',
                         release_id=1),
            make_release('X86-VIKINGYFY-owrt-26.12.11-10.00.00',
                         release_id=2),
            make_release('X86-VIKINGYFY-owrt-26.12.12-10.00.00',
                         release_id=3),
            make_release('IPQ60XX-WIFI-NO-VIKINGYFY-owrt-26.12.09-10.00.00',
                         release_id=6),
            make_release('IPQ60XX-WIFI-NO-VIKINGYFY-owrt-26.12.10-10.00.00',
                         release_id=4),
            make_release('IPQ60XX-WIFI-NO-VIKINGYFY-owrt-26.12.11-10.00.00',
                         release_id=5),
        ]

    def test_keeps_two_newest_per_group(self):
        groups, delete = release_cleaner.select_older(self.releases, 2)
        self.assertEqual(len(groups['X86']), 3)
        self.assertEqual(
            {release['id'] for release in delete}, {1, 6})

    def test_keeps_single_release_group(self):
        releases = [
            make_release('ARMSR-VIKINGYFY-owrt-26.12.11-19.00.32',
                         release_id=10),
        ]
        _, delete = release_cleaner.select_older(releases, 2)
        self.assertEqual(delete, [])

    def test_unknown_groups_are_not_merged(self):
        releases = [
            make_release('manual-a', release_id=20),
            make_release('manual-b', release_id=21),
            make_release('manual-c', release_id=22),
        ]
        _, delete = release_cleaner.select_older(releases, 2)
        self.assertEqual(delete, [])

    def test_personal_releases_keep_two_newest(self):
        releases = [
            make_release('personal-x86-64-100-1',
                         '2026-12-10T00:00:00Z', release_id=30),
            make_release('personal-x86-64-101-1',
                         '2026-12-11T00:00:00Z', release_id=31),
            make_release('personal-x86-64-102-1',
                         '2026-12-12T00:00:00Z', release_id=32),
        ]
        _, delete = release_cleaner.select_older(releases, 2)
        self.assertEqual({release['id'] for release in delete}, {30})

    def test_draft_and_empty_tag_releases_are_skipped(self):
        releases = [
            {'id': 40, 'tag_name': '', 'created_at': '2026-12-10T00:00:00Z'},
            {'id': 41, 'tag_name': None, 'created_at': '2026-12-11T00:00:00Z'},
            {'id': 42, 'tag_name': 'X86-VIKINGYFY-owrt-26.12.10-10.00.00',
             'created_at': '2026-12-10T00:00:00Z', 'draft': True},
            make_release('X86-VIKINGYFY-owrt-26.12.11-10.00.00', release_id=43),
            make_release('X86-VIKINGYFY-owrt-26.12.12-10.00.00', release_id=44),
        ]
        groups, delete = release_cleaner.select_older(releases, 2)
        self.assertEqual(list(groups.keys()), ['X86'])
        self.assertEqual(delete, [])

    def test_releases_get_only_allows_http_200(self):
        seen = []
        gh = release_cleaner.GitHub('tok', 'owner/repo')

        def fake_request(method, path, allowed=(200, 204, 404, 422)):
            seen.append((method, path, allowed))
            return 200, b'[]'

        gh.request = fake_request
        self.assertEqual(list(gh.releases()), [])
        self.assertEqual(seen, [('GET', '/releases?per_page=100&page=1', (200,))])


class WorkflowGateTests(unittest.TestCase):
    def test_manual_auto_clean_does_not_trigger_builds(self):
        for name in ('ARMSR-ALL.yml', 'OWRT-ALL.yml', 'QCA-ALL.yml'):
            text = (HERE.parent / 'workflows' / name).read_text(encoding='utf-8')
            self.assertIn(
                "github.event.workflow_run.event == 'schedule'", text,
                msg='%s must only auto-build after the scheduled Auto-Clean' % name)

    def test_armsr_docker_requires_successful_compile(self):
        text = (HERE.parent / 'workflows' / 'ARMSR-ALL.yml').read_text(
            encoding='utf-8')
        self.assertIn("needs.compile.result == 'success'", text)


if __name__ == '__main__':
    unittest.main()
