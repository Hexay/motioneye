# Copyright (c) 2013 Calin Crisan
# This file is part of motionEye.
#
# motionEye is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import json
import os
import shutil
import tempfile
import unittest
from base64 import urlsafe_b64encode
from hashlib import sha256
from io import BytesIO
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, unquote, urlparse

from motioneye import uploadservices
from motioneye.uploadservices import GoogleDrive, GooglePhoto

_CODE = '4/0Ab32j93'
_CREDENTIALS = {'access_token': 'a', 'refresh_token': 'r'}


class TestGoogleAuthorization(unittest.TestCase):
    """Google blocked the out-of-band redirect (urn:ietf:wg:oauth:2.0:oob), so
    the key could no longer be obtained (#2516)."""

    def setUp(self):
        uploadservices._code_verifiers.clear()

    def _authorize(self, service=GoogleDrive):
        return parse_qs(urlparse(service.get_authorize_url()).query)

    def test_authorize_url_redirects_to_the_loopback_address(self):
        for service in (GoogleDrive, GooglePhoto):
            with self.subTest(service=service.NAME):
                query = self._authorize(service)
                self.assertEqual(['http://127.0.0.1'], query['redirect_uri'])

    def test_authorize_url_has_the_challenge_of_a_verifier_kept_per_service(self):
        for service in (GoogleDrive, GooglePhoto):
            with self.subTest(service=service.NAME):
                query = self._authorize(service)
                verifier = uploadservices._code_verifiers[service.NAME]
                challenge = urlsafe_b64encode(sha256(verifier.encode()).digest())

                self.assertEqual(['S256'], query['code_challenge_method'])
                self.assertEqual(
                    [challenge.rstrip(b'=').decode()], query['code_challenge']
                )

        self.assertEqual(2, len(set(uploadservices._code_verifiers.values())))

    @patch('motioneye.uploadservices.utils.urlopen')
    def test_key_is_the_code_or_the_address_it_came_in(self, urlopen):
        for key in (
            _CODE,
            f' {_CODE} ',
            (
                f'http://127.0.0.1/?iss=https://accounts.google.com&code={_CODE}'
                '&scope=https://www.googleapis.com/auth/drive.file'
            ),
        ):
            with self.subTest(key=key):
                self._authorize()
                verifier = uploadservices._code_verifiers['gdrive']
                urlopen.return_value = BytesIO(
                    json.dumps({'access_token': 'a', 'refresh_token': 'r'}).encode()
                )

                GoogleDrive(camera_id=1)._request_credentials(key)

                body = parse_qs(urlopen.call_args[0][0].data.decode())
                self.assertEqual([_CODE], body['code'])
                self.assertEqual([verifier], body['code_verifier'])
                # the token request must name the redirect of the authorization
                self.assertEqual(['http://127.0.0.1'], body['redirect_uri'])
                # a verifier is good for one key only
                self.assertNotIn('gdrive', uploadservices._code_verifiers)

    @patch('motioneye.uploadservices.utils.urlopen')
    def test_key_without_a_link_from_this_run_is_refused(self, urlopen):
        # e.g. after a restart, the verifier of the link is gone
        with self.assertRaisesRegex(RuntimeError, 'obtain a new key'):
            GoogleDrive(camera_id=1)._request_credentials(_CODE)

        urlopen.assert_not_called()


class TestCredentialsFromTheTest(unittest.TestCase):
    """The test obtains the credentials with a service of its own; uploads and
    Apply use the one kept in memory, which has to get them too (#3512)."""

    def setUp(self):
        conf = tempfile.TemporaryDirectory()
        self.addCleanup(conf.cleanup)
        for target, value in (
            (uploadservices.settings, ('CONF_PATH', conf.name)),
            (uploadservices, ('_services', None)),
        ):
            p = patch.object(target, *value)
            p.start()
            self.addCleanup(p.stop)

        for method, kwargs in (
            ('_request_credentials', {'return_value': dict(_CREDENTIALS)}),
            ('_get_folder_id', {'side_effect': self._get_folder_id}),
        ):
            p = patch.object(GoogleDrive, method, autospec=True, **kwargs)
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def _get_folder_id(service, path=''):
        # what the folder lookup does first: obtain the credentials, and save them
        if not service._credentials:
            service._credentials = service._request_credentials(
                service._authorization_key
            )
            service.save()

        return 'folder'

    def test_uploads_and_apply_keep_the_credentials_of_the_test(self):
        # the service was in use before the key was obtained, e.g. applied once
        uploadservices.update(1, 'gdrive', {'location': '/cams'})

        result = uploadservices.test_access(
            1, 'gdrive', {'location': '/cams', 'authorization_key': _CODE}
        )
        self.assertIs(True, result)

        # the key field is cleared after the test, so Apply sends no key
        uploadservices.update(1, 'gdrive', {'location': '/cams'})

        service = uploadservices._get_service(1, 'gdrive')
        self.assertEqual(_CREDENTIALS, service.dump()['credentials'])
        uploadservices._services = None  # as after a restart
        stored = uploadservices._get_service(1, 'gdrive').dump()
        self.assertEqual(_CREDENTIALS, stored['credentials'])
        # the key is spent once the credentials were obtained, so it is not kept
        self.assertIsNone(stored['authorization_key'])

    def test_unsaved_settings_of_the_test_are_not_applied(self):
        uploadservices.update(1, 'gdrive', {'location': '/cams'})

        uploadservices.test_access(
            1, 'gdrive', {'location': '/other', 'authorization_key': _CODE}
        )

        service = uploadservices._get_service(1, 'gdrive')
        self.assertEqual('/cams', service.dump()['location'])
        self.assertEqual(_CREDENTIALS, service.dump()['credentials'])
        # also in the state file, which the test's own service had written
        uploadservices._services = None  # as after a restart
        stored = uploadservices._get_service(1, 'gdrive').dump()
        self.assertEqual('/cams', stored['location'])
        self.assertEqual(_CREDENTIALS, stored['credentials'])

    def test_a_failed_test_changes_nothing(self):
        uploadservices.update(1, 'gdrive', {'location': '/cams'})
        GoogleDrive._request_credentials.side_effect = RuntimeError('invalid_grant')

        result = uploadservices.test_access(
            1, 'gdrive', {'location': '/other', 'authorization_key': _CODE}
        )

        self.assertEqual('invalid_grant', result)
        stored = uploadservices._get_service(1, 'gdrive').dump()
        self.assertEqual(('/cams', None), (stored['location'], stored['credentials']))


class _DriveFolders:
    """Google Drive folders, as id: (title, parent id), answering the requests of
    GoogleDrive._request. Titles ending in .mp4 are files."""

    def __init__(self, paths):
        self.folders = {}
        for path in paths:
            parent = 'root'
            for name in path.split('/'):
                parent = self._find(parent, name) or self._add(parent, name)

    def _find(self, parent, name):
        return next(
            (i for i, (t, p) in self.folders.items() if (t, p) == (name, parent)), None
        )

    def _add(self, parent, name):
        folder_id = f'id{len(self.folders)}'
        self.folders[folder_id] = (name, parent)
        return folder_id

    def paths(self):
        def path(folder_id):
            title, parent = self.folders[folder_id]
            return title if parent == 'root' else f'{path(parent)}/{title}'

        return sorted(path(i) for i in self.folders)

    def _children(self, parent):
        return [i for i, (_, p) in self.folders.items() if p == parent]

    def _remove(self, folder_id):
        for child in self._children(folder_id):
            self._remove(child)
        del self.folders[folder_id]

    def request(self, url, body=None, headers=None, retry_auth=True, method='GET'):
        # the answers are bytes, as from the real _request
        path, _, query = url.partition('?q=')
        folder_id = path.split('/files/')[1].split('/')[0]
        if method == 'DELETE':
            self._remove(folder_id)
            return b''
        query = unquote(query)
        if 'title = ' in query:
            name = query.split("title = '")[1].split("'")[0]
            found = self._find(folder_id, name)
            answer = {'items': [{'id': found}] if found else []}
        elif path.endswith('/children'):
            only_folders = query == "mimeType = 'application/vnd.google-apps.folder'"
            answer = {
                'items': [
                    {'id': i}
                    for i in self._children(folder_id)
                    if not (only_folders and self.folders[i][0].endswith('.mp4'))
                ]
            }
        else:
            answer = {'title': self.folders[folder_id][0]}
        return json.dumps(answer).encode()


class TestCleanCloud(unittest.TestCase):
    """Clean Cloud removes the day folders of the upload location that are gone
    locally."""

    def _local_dir(self, folders):
        local_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, local_dir)
        for name in folders:
            os.mkdir(os.path.join(local_dir, name))

        return local_dir

    def _other_camera(self, location, local_folders, **settings):
        return {
            '@upload_service': 'gdrive',
            '@upload_location': location,
            '@clean_cloud_enabled': True,
            '@clean_uploaded': False,
            'target_dir': self._local_dir(local_folders),
            'videodevice': '/dev/video0',
            **{f'@{name}': value for name, value in settings.items()},
        }

    def _clean(self, location, cloud_paths, local_folders, other_cameras=()):
        drive = _DriveFolders(cloud_paths)
        service = GoogleDrive('1')
        local_dir = self._local_dir(local_folders)
        cameras = dict(enumerate([{}, *other_cameras], start=1))

        with (
            patch.object(service, '_request', side_effect=drive.request),
            patch.object(uploadservices, '_get_service', return_value=service),
            patch('motioneye.config.get_camera_ids', return_value=list(cameras)),
            patch('motioneye.config.get_camera', side_effect=cameras.get),
        ):
            uploadservices.clean_cloud(
                local_dir,
                {},
                {'camera_id': 1, 'service_name': 'gdrive', 'cloud_dir': location},
            )

        return drive.paths()

    def test_old_days_are_removed(self):
        with self.assertLogs(level='INFO') as logs:
            paths = self._clean(
                '/motioneye',
                ['motioneye/2026-11-10', 'motioneye/2026-11-14'],
                ['2026-11-14'],
            )

        self.assertEqual(['motioneye', 'motioneye/2026-11-14'], paths)
        # the count was always 0, as the empty answer of a delete is bytes
        self.assertIn('INFO:root:gdrive: deleted 1 cloud folder(s)', logs.output)

    def test_a_location_of_several_folders_keeps_them(self):
        # the first folder of the location was cleaned, so the camera's folder in
        # it was removed with all its days (#1463)
        paths = self._clean(
            '/motioneye/Camera1/',
            ['motioneye/Camera1/2026-11-10', 'motioneye/Camera1/2026-11-14', 'other'],
            ['2026-11-14'],
        )

        self.assertEqual(
            ['motioneye', 'motioneye/Camera1', 'motioneye/Camera1/2026-11-14', 'other'],
            paths,
        )

    def test_the_root_is_never_cleaned(self):
        paths = self._clean('/', ['2026-11-10', 'documents'], ['2026-11-14'])

        self.assertEqual(['2026-11-10', 'documents'], paths)

    def test_files_in_the_location_are_kept(self):
        paths = self._clean(
            '/cams', ['cams/2026-11-10', 'cams/new.mp4'], ['2026-11-14']
        )

        self.assertEqual(['cams', 'cams/new.mp4'], paths)

    def test_folders_of_a_camera_with_the_same_location_are_kept(self):
        # with or without the slashes it is the same location
        other = self._other_camera('cams/', ['2026-11-12', '2026-11-14'])
        paths = self._clean(
            '/cams',
            ['cams/2026-11-10', 'cams/2026-11-12', 'cams/2026-11-14'],
            ['2026-11-14'],
            [other],
        )

        self.assertEqual(['cams', 'cams/2026-11-12', 'cams/2026-11-14'], paths)

    def test_the_location_of_another_camera_in_this_one_is_kept(self):
        cloud = ['cams/2026-11-10', 'cams/2026-11-14', 'cams/Camera2/a/2026-11-13']
        other = self._other_camera('/cams/Camera2/a', [])
        paths = self._clean('/cams', cloud, ['2026-11-14'], [other])

        self.assertNotIn('cams/2026-11-10', paths)
        self.assertIn('cams/Camera2/a/2026-11-13', paths)

    def test_a_location_shared_with_a_camera_that_keeps_its_uploads_is_not_cleaned(
        self,
    ):
        cloud = ['cams/2026-11-10', 'cams/2026-11-14']
        days = ['2026-11-14']
        for name, other in (
            ('disabled', self._other_camera('/cams', days, clean_cloud_enabled=False)),
            ('files removed', self._other_camera('/cams', days, clean_uploaded=True)),
            ('no folders', self._other_camera('/cams', [])),
        ):
            with self.subTest(name):
                paths = self._clean('/cams', cloud, days, [other])

                self.assertEqual(['cams', *cloud], paths)

    def test_other_locations_and_services_do_not_matter(self):
        paths = self._clean(
            '/cams',
            ['cams/2026-11-10', 'cams/2026-11-14'],
            ['2026-11-14'],
            [
                self._other_camera('/cams2', ['2026-11-10']),
                self._other_camera('/cams', ['2026-11-10'], upload_service='ftp'),
            ],
        )

        self.assertEqual(['cams', 'cams/2026-11-14'], paths)


class TestExpiredAccessToken(unittest.TestCase):
    @patch.object(GoogleDrive, '_refresh_credentials', return_value=_CREDENTIALS)
    @patch('motioneye.uploadservices.utils.urlopen')
    def test_the_retry_keeps_the_method(self, urlopen, _refresh_credentials):
        service = GoogleDrive('1')
        service._credentials = dict(_CREDENTIALS)
        expired = HTTPError('url', 401, 'Unauthorized', {}, BytesIO())
        urlopen.side_effect = [expired, BytesIO(b'')]

        with patch.object(service, 'save'):
            self.assertTrue(service._delete_file('id1'))

        # the retry was a GET, so the folder was not deleted
        self.assertEqual(
            ['DELETE', 'DELETE'], [c[0][0].get_method() for c in urlopen.call_args_list]
        )


if __name__ == '__main__':
    unittest.main()
