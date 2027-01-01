#!/usr/bin/env python3
"""Narrow generator schema controls; no Server or guest runtime is modeled."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest


root, generated = map(Path, sys.argv[1:3])
sys.argv = sys.argv[:1] + sys.argv[3:]
script = root / 'scripts/generate-rpc-wrappers.py'
tree = ast.parse(script.read_text())
prefix = []
for node in tree.body:
    if isinstance(node, ast.If):
        break
    prefix.append(node)
scope = {}
exec(compile(ast.Module(body=prefix, type_ignores=[]), str(script), 'exec'), scope)
header = (generated / 'include/darlingserver/rpc.h').read_text()
internal = (generated / 'internal-include/darlingserver/rpc.internal.h').read_text()
library = (generated / 'src/rpc.c').read_text()
readonly_names = ('status', 'open', 'read_at', 'classify', 'read', 'seek', 'describe', 'set_flags')
directory_names = ('open_path', 'open_at', 'stat_at', 'descriptor_stat', 'descriptor_cwd',
                   'descriptor_path', 'classify_node', 'descriptor_flags')
enumeration_names = ('directory_read', 'directory_seek', 'statfs_path', 'statfs_descriptor')
query_names = ('readlink_path', 'readlink_at', 'access_path', 'access_at')
upstream_names = ('process_uidgid', 'take_sigexc_stop', 'kernel_control_open',
                  'kernel_control_query', 'kernel_control_attach_utun',
                  'kernel_control_set_channel', 'kernel_control_channel_id',
                  'skywalk_open_channel', 'host_create_mach_voucher',
                  'mach_voucher_extract_attr_recipe', 'mach_msg_overwrite_aux')
fork_names = ('fork_prepare', 'fork_checkin', 'fork_wait', 'fork_cancel', 'fork_parent_ready',
              'fork_prepare_selected', 'fork_checkin_selected', 'fork_cancel_selected')
current_upstream_names = (
    'spawn_ports_prepare', 'thread_set_voucher', 'thread_set_requested_qos',
    'set_executable_platform', 'get_executable_platform', 'get_process_unique_identifiers',
    'cs_get_executable_hashes', 'work_interval_ctl', 'spawn_ports_apply',
    'spawn_ports_cancel', 'work_interval_instance', 'cs_verify_simulator_loader',
    'dataless_materialization', 'spawn_exec_checkout', 'spawn_exec_cancel',
    'set_process_responsibility', 'get_process_responsibility',
    'cs_copy_entitlements_by_audit', 'cs_has_launch_requirement',
    'cs_register_launch_image', 'cs_verify_dyld_cache', 'selected_spawn_exec_checkout')
appended_names = upstream_names + fork_names + current_upstream_names


def upstream_definition(line):
    return any(re.search(r'\b' + name + r'\b', line) or
               re.search(r'\b\w*_' + name + r'(?:_t)?\b', line)
               for name in appended_names + ('legacy_held_owner', 'fork_prepare_supervised'))


caller_fd_names = tuple('readonly_filesystem_' + name for name in
                        ('open_at', 'stat_at', 'descriptor_cwd', 'classify_node',
                         'directory_read', 'directory_seek', 'statfs_descriptor', 'readlink_at', 'access_at')) + ('exec_startup', 'fork_checkin', 'fork_checkin_selected', 'legacy_held_owner')
readonly_classes = ('Status', 'Open', 'ReadAt', 'Classify', 'Read', 'Seek', 'Describe', 'SetFlags', 'OpenPolicy', 'RegularStat', 'RegularPathStat', 'PathStat', 'PathStatDispatch', 'PathStatCwd', 'Cwd', 'OpenCwd', 'ClassifyDispatch', 'ClassifyOwnedPipe', 'ReadGuest', 'ReadvGuest',
                    'OpenPath', 'OpenAt', 'StatAt', 'DescriptorStat', 'DescriptorCwd',
                    'DescriptorPath', 'ClassifyNode', 'DescriptorFlags',
                    'DirectoryRead', 'DirectorySeek', 'StatfsPath', 'StatfsDescriptor',
                    'ReadlinkPath', 'ReadlinkAt', 'AccessPath', 'AccessAt')


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class GeneratorControls(unittest.TestCase):
    def test_supervised_fork_appends_without_guest_channel_descriptors(self):
        self.assertEqual(digest(json.dumps(scope['calls'][:225], separators=(',', ':'))),
                         '7958ef4e807863d34fa7e19a1ae885b0beca0de7ab94952babd27c30e40cf0be')
        self.assertEqual(scope['calls'][225], ('fork_prepare_supervised', [],
            [('operation', 'uint64_t'), ('reservation_fd', '@fd')], scope['BOUNDED_CALL']))
        self.assertIn('dserver_callnum_fork_prepare_supervised = 226U,', header)
        self.assertIn('int dserver_rpc_fork_prepare_supervised(uint64_t* out_operation, int* out_reservation_fd)', header)
        selected = next(call for call in scope['calls'] if call[0] == 'fork_prepare_selected')
        self.assertEqual(selected, ('fork_prepare_selected',
            [('initial_fd', '@fd'), ('replacement_fd', '@fd')],
            [('operation', 'uint64_t'), ('reservation_fd', '@fd')], scope['BOUNDED_CALL']))

    def test_supervised_fork_reply_hooks_are_server_only(self):
        hook = '_attachSupervisedForkReply(reply, resultCode);'
        self.assertEqual(internal.count(hook), 3)
        for name in ('ForkParentReady', 'ForkCheckinSelected', 'ForkTerminalReceiver'):
            body = internal.split('class Call::' + name + ':', 1)[1].split('class Call::', 1)[0]
            self.assertEqual(body.count(hook), 1)
        self.assertIn('dserver_callnum_fork_terminal_receiver = 231U,', header)
        self.assertEqual(scope['calls'][230], ('fork_terminal_receiver',
            [('operation', 'uint64_t'), ('sender_fd', '@fd'), ('receiver_fd', '@fd')],
            [('receiver_cookie', 'uint64_t'), ('supervisor_uid', 'uint32_t'), ('supervisor_gid', 'uint32_t')], scope['BOUNDED_CALL']))
        self.assertNotIn('_attachSupervisedForkReply', header)
        self.assertNotIn('_attachSupervisedForkReply', library)

    def test_incoming_upstream_calls_follow_all_existing_fork_calls(self):
        self.assertEqual(tuple(call[0] for call in scope['calls'][162:162 + len(appended_names)]), appended_names)
        for number, name in enumerate(appended_names, 163):
            self.assertIn(f'dserver_callnum_{name} = {number}U,', header)
        self.assertEqual(scope['wire_type']('bool'), 'dserver_rpc_bool_t')
        self.assertIn('typedef uint8_t dserver_rpc_bool_t;',
                      (root / 'include/darlingserver/rpc-supplement.h').read_text())

    def test_legacy_owner_appends_one_descriptor_and_fixed_width_reply(self):
        self.assertEqual(scope['calls'][204], ('legacy_held_owner', [('descriptor', '@fd')],
            [('bound', 'uint32_t'), ('uid', 'uint32_t'), ('gid', 'uint32_t'), ('permissions', 'uint32_t')],
            scope['BOUNDED_CALL'] | scope['CALLER_FD_SEND_ERRORS']))
        self.assertIn('dserver_callnum_legacy_held_owner = 205U,', header)

    def test_exec_preparation_is_append_only(self):
        calls = scope['calls']
        self.assertEqual(len(calls), 165 + len(appended_names))
        self.assertEqual(calls[203], ('development_filesystem_path_stat', [
            ('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length'),
            ('final_symlink', 'uint32_t')], scope['_typed_stat'], scope['BOUNDED_CALL']))
        self.assertIn('dserver_callnum_development_filesystem_path_stat = 204U,', header)
        self.assertEqual(digest(json.dumps(calls[:160], separators=(',', ':'))),
                         '31e8118535cb1c06d0142177e768f4e0697645323ae866184745d6640857677b')
        self.assertEqual(calls[160], ('readonly_filesystem_prepare_exec',
            [('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length')],
            [('image_fd', '@fd'), ('image_size', 'uint64_t')], scope['BOUNDED_CALL']))

    def test_exec_startup_is_bounded_and_appended_after_preparation(self):
        self.assertEqual(scope['calls'][161], ('exec_startup', [
            ('process_identity', 'uint64_t'), ('exec_attempt', 'uint64_t'),
            ('image_fd', '@fd'), ('environment_fd', '@fd'),
            ('standard_input', '@optional_fd'), ('standard_output', '@optional_fd'),
            ('standard_error', '@optional_fd'),
            ('input_flags', 'uint32_t'), ('output_flags', 'uint32_t'), ('error_flags', 'uint32_t'),
            ('phase', 'uint32_t'),
            ('runtime_root_capacity', 'uint32_t'),
        ], [('contract_version', 'uint32_t'), ('disposition', 'uint32_t'),
            ('runtime_root_length', 'uint32_t'),
            ('runtime_root', '@bytes[4096]', 'runtime_root_length', 'runtime_root_capacity'),
            ('standard_plan_kind', 'uint32_t'), ('standard_plan_mask', 'uint32_t'),
            ('plan_input', '@optional_fd'), ('plan_output', '@optional_fd'),
            ('plan_error', '@optional_fd')],
            scope['BOUNDED_CALL'] | scope['CALLER_FD_SEND_ERRORS']))
        self.assertIn('dserver_callnum_exec_startup = 162U,', header)

    def test_optional_rights_require_bounded_fields(self):
        self.validate([('maybe', '@optional_fd')])
        self.validate([], [('maybe', '@optional_fd')], scope['BOUNDED_CALL'])
        for request, reply, flags in [
                ([('maybe', '@optional_fd')], [], 0),
                ([], [('maybe', '@optional_fd')], 0),
                ([], [('maybe', '@optional_fd', 'int32_t')], scope['BOUNDED_CALL']),
                ([('maybe', '@optional_fd', 'int32_t')], [], scope['BOUNDED_CALL'])]:
            with self.subTest(request=request, reply=reply, flags=flags), self.assertRaises(ValueError):
                self.validate(request, reply, flags)

    def test_path_queries_are_bounded_append_only_operations(self):
        path = [('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length')]
        request = path + [('requested_count', 'uint32_t')]
        reply = [('actual_count', 'uint32_t'), ('target', '@bytes[4096]', 'actual_count', 'requested_count')]
        access = path + [('mode', 'uint32_t'), ('credential_basis', 'uint32_t'), ('final_symlink', 'uint32_t')]
        bounded, borrowed = scope['BOUNDED_CALL'], scope['CALLER_FD_SEND_ERRORS']
        self.assertEqual(scope['calls'][156:160], [
            ('readonly_filesystem_readlink_path', request, reply, bounded),
            ('readonly_filesystem_readlink_at', [('directory', '@fd')] + request, reply, bounded | borrowed),
            ('readonly_filesystem_access_path', access, [], bounded),
            ('readonly_filesystem_access_at', [('directory', '@fd')] + access, [], bounded | borrowed)])

    def validate(self, request=(), reply=(), flags=None):
        if flags is None:
            flags = scope['BOUNDED_CALL']
        scope['validate_calls']([('control', list(request), list(reply), flags)])

    def test_previous_schemas_and_call_numbers_unchanged(self):
        # Frozen from server 6cea720693d667e5ec55ab7be7a8c2b06beb0db1.
        calls = scope['calls']
        self.assertEqual(len(calls), 165 + len(appended_names))
        # Complete enumeration protocol at e93824c is frozen.
        self.assertEqual(digest(json.dumps(calls[:156], separators=(',', ':'))),
            '25a5076bf1a77c4f177238229c2ecf7707de9b1ca0019bd6b880d0ca5259fe9d')
        # Complete directory protocol and caller-FD flags at b4a3c840 are frozen.
        self.assertEqual(digest(json.dumps(calls[:152], separators=(',', ':'))),
            '33298d32ccb572d991ae11fc743f3389eca8e2b954a2a94ce0c95c1b2d8d35ba')
        # Complete counted guest-read protocol at 301c21f is frozen as well.
        self.assertEqual(digest(json.dumps(calls[:144], separators=(',', ':'))),
            '359e13c4dd323f0b763247139753ea67908a31a12495829684690fab04e489af')
        # Complete initial owned-pipe protocol from 7577e96 remains unchanged.
        self.assertEqual(digest(json.dumps(calls[:142], separators=(',', ':'))),
            'bbcda7c07ac89767280d143ad71e206550b0cfea19cdc4a6bd9b1c01b394757a')
        # Complete open-dispatch baseline remains byte-for-byte unchanged.
        self.assertEqual(digest(json.dumps(calls[:141], separators=(',', ':'))),
            'aee8bc92c48a28b4ebdcef864eb75117d780f7ba4aa73fdd587d69082a524d6e')
        self.assertEqual(digest(json.dumps(calls[:139], separators=(',', ':'))),
            '273ecbba10a5d66b795b6f12ec210577191ffb8b302d2e900b8480b812082c13')
        self.assertEqual(digest(json.dumps(calls[:137], separators=(',', ':'))),
            '7a7b4b0d2189a930d39b1e687175db9edcca323486c8299c8dc87125e5637b1e')
        # Complete schema at typed-path baseline 8bfdde4 stays unchanged.
        self.assertEqual(digest(json.dumps(calls[:136], separators=(',', ':'))),
            '9aa0d022903fcdba610d6fbd2bbc114b726cfdf7d83c8cdb62cf64ddb1713dd6')
        self.assertEqual(digest(json.dumps(calls[:123], separators=(',', ':'))),
            '1565a4a4ee280adfe22600b0d714ce82d1f61a1fca4929a1d67cd988184162f3')
        selections = [
            (r'^struct dserver_(?:rpc_)?(?:call|reply)_\w+ \{\n.*?^\};', re.M | re.S, 399,
             '2d97953c82193c1262cdf356a3ad7e23ab99a3a87d678a90b40474009fcd3486'),
            (r'^int dserver_rpc_.*;$', re.M, 246,
             '008631a8d73e432831a2737e7926487e71983a18838b388a786a9353f45e77c8'),
            (r'^\tdserver_callnum_.*,$', re.M, 126,
             'd6b78e0e7ba7c2a8c43fefd13d6ca5530d7879d3e1da40dd96fcbeb128411013'),
        ]
        for expression, flags, count, expected in selections:
            actual = [line for line in re.findall(expression, header, flags)
                      if 'readonly_filesystem_' not in line and 'development_filesystem_path_stat' not in line and 'native_pipe_create' not in line
                      and 'exec_startup' not in line]
            actual = [line.replace('dserver_rpc_bool_t', 'bool') for line in actual
                      if not upstream_definition(line)]
            self.assertEqual(len(actual), count)
            self.assertEqual(digest('\n'.join(actual)), expected)

    def test_initial_readonly_transport_remains_wire_compatible(self):
        # Frozen from 09a4e608: status/open/read-at retain their numbers,
        # prototypes and complete field order as this slice appends operations.
        self.assertEqual(digest(json.dumps(scope['calls'][:126], separators=(',', ':'))),
            '30b336051d10a65b5f642904f69745efdd9902f22bed2ab345c98bf7f06b4879')
        new_names = ['readonly_filesystem_' + name for name in readonly_names[3:] + directory_names + enumeration_names + query_names] + [
            'native_pipe_create', 'readonly_filesystem_open_policy', 'readonly_filesystem_regular_stat', 'readonly_filesystem_regular_path_stat', 'readonly_filesystem_path_stat', 'readonly_filesystem_path_stat_dispatch', 'readonly_filesystem_path_stat_cwd', 'readonly_filesystem_cwd', 'readonly_filesystem_open_cwd', 'readonly_filesystem_classify_dispatch', 'readonly_filesystem_classify_owned_pipe', 'readonly_filesystem_read_guest', 'readonly_filesystem_readv_guest', 'readonly_filesystem_prepare_exec', 'exec_startup', 'development_filesystem_path_stat']
        selections = [
            (r'^struct dserver_(?:rpc_)?(?:call|reply)_\w+ \{\n.*?^\};', re.M | re.S, 410,
             '260c673a4dec32c89422f1d5f1acd335ad30f482da3e9326ceac52cf3506751e'),
            (r'^int dserver_rpc_.*;$', re.M, 252,
             '64abf79c31a52519d59752c9e390c56bdbd13423e5572101e9d0c493f84a7521'),
            (r'^\tdserver_callnum_.*,$', re.M, 129,
             '563335389abad6d2f6eece1a305c1d714845e8f6b95195376cb21fd30fcae227'),
        ]
        for expression, flags, count, expected in selections:
            actual = [line for line in re.findall(expression, header, flags)
                      if not any(re.search(r'\b' + name + r'\b', line) or
                                 re.search(r'\b\w*_' + name + r'(?:_t)?\b', line)
                                 for name in new_names + list(fork_names))]
            actual = [line.replace('dserver_rpc_bool_t', 'bool') for line in actual
                      if not upstream_definition(line)]
            self.assertEqual(len(actual), count)
            self.assertEqual(digest('\n'.join(actual)), expected)

    def test_appended_calls_are_managed_atomic_and_pointer_free(self):
        self.assertEqual([call[0] for call in scope['calls'][123:144]],
            ['readonly_filesystem_' + name for name in readonly_names] + [
                'native_pipe_create', 'readonly_filesystem_open_policy', 'readonly_filesystem_regular_stat', 'readonly_filesystem_regular_path_stat', 'readonly_filesystem_path_stat', 'readonly_filesystem_path_stat_dispatch', 'readonly_filesystem_path_stat_cwd', 'readonly_filesystem_cwd', 'readonly_filesystem_open_cwd', 'readonly_filesystem_classify_dispatch', 'readonly_filesystem_classify_owned_pipe', 'readonly_filesystem_read_guest', 'readonly_filesystem_readv_guest'])
        for call in scope['calls'][123:162]:
            expected_flags = scope['BOUNDED_CALL'] | (scope['CALLER_FD_SEND_ERRORS'] if call[0] in caller_fd_names else 0)
            self.assertEqual(call[3], expected_flags)
            self.assertFalse(any('*' in parameter[1] for group in call[1:3] for parameter in group))
        self.assertIn('uint8_t path[4096];', header)
        self.assertIn('uint8_t data[4096];', header)
        prior = scope['calls'][:136]
        self.assertEqual(scope['calls'][136][1], prior[-1][1])
        self.assertEqual(scope['calls'][136][2], [('route', 'uint32_t')] + prior[-1][2])
        self.assertEqual(prior[-4][2], prior[124][2])
        self.assertEqual(prior[-4][1], [('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length'), ('final_symlink', 'uint32_t')])
        self.assertEqual(prior[-3][1], [('writer', '@fd')])
        self.assertEqual(prior[-2][1], [('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length')])
        self.assertEqual(prior[-2][2], prior[-3][2])
        self.assertEqual(prior[-1][1], [('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length'), ('final_symlink', 'uint32_t')])
        self.assertEqual(prior[-1][2], [('kind', 'uint32_t')] + prior[-2][2])
        self.assertEqual(prior[-2][2], [
            ('present', 'uint32_t'),
            ('device', 'int32_t'),
            ('inode', 'uint64_t'),
            ('links', 'uint64_t'),
            ('size', 'uint64_t'),
            ('blocks512', 'uint64_t'),
            ('block_size', 'uint64_t'),
            ('uid', 'uint32_t'),
            ('gid', 'uint32_t'),
            ('permissions', 'uint32_t'),
            ('flags', 'uint32_t'),
            ('generation', 'uint32_t'),
            ('access_seconds', 'int64_t'),
            ('access_nanoseconds', 'int32_t'),
            ('modification_seconds', 'int64_t'),
            ('modification_nanoseconds', 'int32_t'),
            ('change_seconds', 'int64_t'),
            ('change_nanoseconds', 'int32_t'),
            ('birth_seconds', 'int64_t'),
            ('birth_nanoseconds', 'int32_t'),
        ])

    def test_cwd_extension_is_separately_negotiable(self):
        calls = scope['calls'][:139]
        self.assertEqual(calls[-2][0], 'readonly_filesystem_path_stat_cwd')
        self.assertEqual(calls[-2][1:3], calls[-3][1:3])
        self.assertEqual(calls[-1][0], 'readonly_filesystem_cwd')
        self.assertEqual(calls[-1][1], [('operation', 'uint32_t'),
            ('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length')])
        self.assertEqual(calls[-1][2], [('route', 'uint32_t')])

    def test_open_dispatch_reuses_bounded_owned_schemas(self):
        by_name = {call[0]: call for call in scope['calls']}
        self.assertEqual(scope['calls'][139][0], 'readonly_filesystem_open_cwd')
        self.assertEqual(scope['calls'][139][1:3], by_name['readonly_filesystem_open_policy'][1:3])
        self.assertEqual(scope['calls'][140][0], 'readonly_filesystem_classify_dispatch')
        self.assertEqual(scope['calls'][140][1:3], by_name['readonly_filesystem_classify'][1:3])

    def test_owned_pipe_classification_is_append_only(self):
        call = scope['calls'][141]
        self.assertEqual(call, ('readonly_filesystem_classify_owned_pipe',
            [('descriptor', '@fd')], [('route', 'uint32_t'), ('access', 'uint32_t')], scope['BOUNDED_CALL']))

    def test_guest_delivery_is_counted_and_vectors_are_one_bounded_request(self):
        scalar, vector = scope['calls'][142:144]
        self.assertEqual(scalar, ('readonly_filesystem_read_guest', [
            ('descriptor', '@fd'), ('destination', 'uint64_t'), ('requested', 'uint64_t'),
            ('operation', 'uint32_t'), ('offset', 'int64_t')],
            [('actual', 'uint64_t')], scope['BOUNDED_CALL']))
        self.assertEqual(vector[0], 'readonly_filesystem_readv_guest')
        self.assertEqual(vector[1][:4], [('descriptor', '@fd'), ('operation', 'uint32_t'),
            ('offset', 'int64_t'), ('vector_count', 'uint32_t')])
        self.assertEqual(vector[2], [('actual', 'uint64_t')])
        self.assertEqual(vector[3], scope['BOUNDED_CALL'])
        for index in range(4):
            name = 'slice' + str(index)
            self.assertEqual(vector[1][4 + index * 2:6 + index * 2],
                [(name + '_length', 'uint32_t'), (name, '@bytes[4096]', name + '_length')])

    def test_directory_calls_append_typed_owned_and_bounded_fields(self):
        calls = scope['calls']
        by_name = {call[0]: call for call in calls}
        self.assertEqual([call[0] for call in calls[144:152]],
                         ['readonly_filesystem_' + name for name in directory_names])
        path = [('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length'),
                ('final_symlink', 'uint32_t')]
        opened = by_name['readonly_filesystem_open'][2]
        typed = by_name['readonly_filesystem_path_stat'][2]
        expected = [
            (path + [('open_options', 'uint32_t')], opened),
            ([('directory', '@fd')] + path + [('open_options', 'uint32_t')], opened),
            ([('directory', '@fd')] + path, typed),
            ([('descriptor', '@fd')], typed),
            ([('descriptor', '@fd'), ('operation', 'uint32_t')], []),
            ([('descriptor', '@fd'), ('capacity', 'uint32_t')],
             [('actual_count', 'uint32_t'), ('path', '@bytes[1024]', 'actual_count', 'capacity')]),
            ([('descriptor', '@fd')], [('route', 'uint32_t'), ('kind', 'uint32_t'), ('access', 'uint32_t')]),
            ([('descriptor', '@fd'), ('operation', 'uint32_t'), ('flags', 'uint32_t')],
             [('kind', 'uint32_t'), ('access', 'uint32_t'), ('flags', 'uint32_t')]),
        ]
        for call, (request, reply) in zip(calls[144:152], expected):
            with self.subTest(name=call[0]):
                self.assertEqual(call[1], request)
                self.assertEqual(call[2], reply)
                expected_flags = scope['BOUNDED_CALL'] | (scope['CALLER_FD_SEND_ERRORS'] if call[0] in caller_fd_names else 0)
                self.assertEqual(call[3], expected_flags)

    def test_caller_descriptor_send_errors_are_explicit_and_keep_other_diagnostics(self):
        self.assertEqual(tuple(call[0] for call in scope['calls']
                               if (call[3] if len(call) > 3 else 0) & scope['CALLER_FD_SEND_ERRORS']),
                         caller_fd_names)
        comparison = 'if (long_status != dserver_rpc_hooks_get_bad_descriptor_status())'
        self.assertEqual(library.count(comparison), len(caller_fd_names))
        for call in scope['calls']:
            block = library.split('int dserver_rpc_explicit_' + call[0] + '(', 1)[1].split('\n};', 1)[0]
            if call[0] in caller_fd_names:
                self.assertIn(comparison, block)
            else:
                self.assertNotIn(comparison, block)
            self.assertIn('BAD SEND STATUS:', block)
            self.assertIn('BAD SEND LENGTH:', block)

    def test_caller_descriptor_send_errors_require_bounded_input_rights(self):
        flags = scope['BOUNDED_CALL'] | scope['CALLER_FD_SEND_ERRORS']
        self.validate([('descriptor', '@fd')], flags=flags)
        for request, reply, selected in (
                ([], [], flags), ([], [('descriptor', '@fd')], flags),
                ([('descriptor', '@fd')], [], scope['CALLER_FD_SEND_ERRORS'])):
            with self.subTest(request=request, reply=reply, selected=selected), self.assertRaises(ValueError):
                self.validate(request, reply, selected)

    def test_all_prior_131_schemas_and_layouts_are_unchanged(self):
        # Frozen from aeda684071f268654ea6877ef01f32ea3acfc3e0.
        self.assertEqual(digest(json.dumps(scope['calls'][:131], separators=(',', ':'))),
            'dc0aa006e53759999eed0d73103791d7e360cbecbbb17a9d294665e3e7d17365')
        # The owned-pipe extension at 79cd8ba is also unchanged.
        self.assertEqual(digest(json.dumps(scope['calls'][:132], separators=(',', ':'))),
            '6fed6cdbd212dfc856c24e1716db6f423594bcdc326ea3eca99e0d7daabc2085')
        selections = [
            (r'^struct dserver_(?:rpc_)?(?:call|reply)_\w+ \{\n.*?^\};', re.M | re.S, 429,
             'e1a99a3390aa6a856907f3a59851b4a86f26b068e0361434abd4f62babc31e6a'),
            (r'^int dserver_rpc_.*;$', re.M, 262,
             'eec2ceab1a75c6e36ed06570a6bef58d8f7937adaf55e9e8464b025aab593a1e'),
            (r'^\tdserver_callnum_.*,$', re.M, 134,
             'fc990ca75093fa2a21cb387f42491884d791c1c085ba0ed8fb9ffa92ab60a5c6'),
        ]
        for expression, flags, count, expected in selections:
            actual = [line for line in re.findall(expression, header, flags)
                      if 'native_pipe_create' not in line and 'readonly_filesystem_open_policy' not in line
                      and 'readonly_filesystem_prepare_exec' not in line and 'exec_startup' not in line
                      and 'readonly_filesystem_regular_stat' not in line and 'readonly_filesystem_regular_path_stat' not in line and 'readonly_filesystem_path_stat' not in line and 'readonly_filesystem_cwd' not in line and 'readonly_filesystem_open_cwd' not in line and 'readonly_filesystem_classify_dispatch' not in line and 'readonly_filesystem_classify_owned_pipe' not in line and 'readonly_filesystem_read_guest' not in line and 'readonly_filesystem_readv_guest' not in line
                      and 'development_filesystem_path_stat' not in line
                      and not any('readonly_filesystem_' + name in line for name in directory_names + enumeration_names + query_names)
                      and not any(re.search(r'\b' + name + r'\b', line) or
                                  re.search(r'\b\w*_' + name + r'(?:_t)?\b', line) for name in fork_names)]
            actual = [line.replace('dserver_rpc_bool_t', 'bool') for line in actual
                      if not upstream_definition(line)]
            self.assertEqual(len(actual), count)
            self.assertEqual(digest('\n'.join(actual)), expected)

    def test_enumeration_calls_append_counted_delivery_and_opaque_seek(self):
        flags = scope['BOUNDED_CALL'] | scope['CALLER_FD_SEND_ERRORS']
        self.assertEqual([call[0] for call in scope['calls'][152:156]],
                         ['readonly_filesystem_' + name for name in enumeration_names])
        self.assertEqual(scope['calls'][152], ('readonly_filesystem_directory_read', [
            ('descriptor', '@fd'), ('destination', 'uint64_t'), ('requested', 'uint64_t'),
            ('base_address', 'uint64_t'), ('layout', 'uint32_t')], [('actual', 'uint64_t')], flags))
        self.assertEqual(scope['calls'][153], ('readonly_filesystem_directory_seek', [
            ('descriptor', '@fd'), ('offset', 'int64_t'), ('origin', 'uint32_t')],
            [('position', 'uint64_t')], flags))

    def test_statfs_replies_use_independent_explicit_bounded_name_capacities(self):
        path, descriptor = scope['calls'][154:156]
        capacities = [(name + '_capacity', 'uint32_t') for name in ('type', 'mount', 'source')]
        self.assertEqual(path[1], [('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length')] + capacities)
        self.assertEqual(descriptor[1], [('descriptor', '@fd')] + capacities)
        fields = [('present', 'uint32_t'), ('block_size', 'uint32_t'), ('io_size', 'int32_t'),
                  ('blocks', 'uint64_t'), ('free_blocks', 'uint64_t'), ('available_blocks', 'uint64_t'),
                  ('files', 'uint64_t'), ('free_files', 'uint64_t'), ('fsid0', 'int32_t'), ('fsid1', 'int32_t'),
                  ('owner', 'uint32_t'), ('filesystem_type', 'uint32_t'), ('flags', 'uint32_t'), ('subtype', 'uint32_t')]
        for name, capacity in (('type', 16), ('mount', 1024), ('source', 1024)):
            fields.extend([(name + '_name_length', 'uint32_t'),
                (name + '_name', '@bytes[' + str(capacity) + ']', name + '_name_length', name + '_capacity')])
        self.assertEqual(path[2], fields)
        self.assertEqual(descriptor[2], fields)
        self.assertEqual(path[3], scope['BOUNDED_CALL'])
        self.assertEqual(descriptor[3], scope['BOUNDED_CALL'] | scope['CALLER_FD_SEND_ERRORS'])

    def test_valid_array_schema_requires_explicit_request_capacity(self):
        self.validate([('length', 'uint32_t'), ('path', '@bytes[4096]', 'length')], [])
        self.validate([('capacity', 'uint32_t')],
            [('count', 'uint32_t'), ('bytes', '@bytes[4096]', 'count', 'capacity')])

    def test_invalid_array_capacity_spellings_fail_closed(self):
        for value in ('@bytes[0]', '@bytes[4097]', '@bytes[-1]', '@bytes[04]', '@bytes[]', '@bytes[1]junk'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.validate([('length', 'uint32_t'), ('path', value, 'length')], [])

    def test_array_length_and_capacity_types_are_not_inferred(self):
        cases = [
            ([('path', '@bytes[8]', 'missing')], []),
            ([('length', 'uint64_t'), ('path', '@bytes[8]', 'length')], []),
            ([('length', 'uint32_t'), ('path', '@bytes[8]')], []),
            ([('length', 'uint32_t'), ('path', '@bytes[8]', 'length'), ('second', '@bytes[8]', 'length')], []),
            ([], [('count', 'uint32_t'), ('bytes', '@bytes[8]', 'count', 'missing')]),
            ([('capacity', 'uint64_t')], [('count', 'uint32_t'), ('bytes', '@bytes[8]', 'count', 'capacity')]),
            ([('capacity', 'uint32_t')], [('count', 'uint32_t'), ('bytes', '@bytes[8]', 'count')]),
        ]
        for request, reply in cases:
            with self.subTest(request=request, reply=reply), self.assertRaises(ValueError):
                self.validate(request, reply)

    def test_bounded_calls_cannot_escape_to_unmanaged_or_interrupted_dispatch(self):
        for flag in ('UNMANAGED_CALL', 'ALLOW_INTERRUPTIONS', 'XNU_TRAP_CALL', 'PUSH_UNKNOWN_REPLIES'):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                self.validate(flags=scope['BOUNDED_CALL'] | scope[flag])
        with self.assertRaises(ValueError):
            self.validate([('count', 'uint32_t'), ('data', '@bytes[8]', 'count')], flags=0)

    def test_bounded_calls_cannot_serialize_remote_pointers_or_boolean_representations(self):
        for parameter in (('buffer', 'void*', 'uint64_t'), ('flag', 'bool'), ('size', 'size_t', 'uint64_t')):
            with self.subTest(parameter=parameter), self.assertRaises(ValueError):
                self.validate([parameter])

    def test_payloads_are_not_logged_and_basic_errors_own_reply_descriptors(self):
        for name in ('ReadonlyFilesystem' + suffix for suffix in readonly_classes):
            block = internal.split('class Call::' + name + ':', 1)[1].split('\n\tclass Call::', 1)[0]
            logs = [line for line in block.splitlines() if 'rpcReplyLog.debug()' in line]
            self.assertEqual(len(logs), 1)
            self.assertIn('resultCode', logs[0])
            for field in ('path=', 'data=', 'writer=', 'uid=', 'size=', 'actual_count=', 'inode=', 'birth_seconds='):
                self.assertNotIn(field, logs[0])
            self.assertIn('void sendBasicReply(int resultCode) override', block)
        for suffix in ('Open', 'OpenPolicy', 'OpenPath', 'OpenAt'):
            open_block = internal.split('class Call::ReadonlyFilesystem' + suffix + ':', 1)[1].split('\n\tclass Call::', 1)[0]
            self.assertIn('_sendReply(int resultCode, FD writer,', open_block)
            self.assertLess(open_block.index('reply.pushDescriptor(writer.fd())'), open_block.index('writer.extract()'))

    def test_atomic_descriptor_receive_is_scoped_to_bounded_descriptor_outputs(self):
        for name in ('readonly_filesystem_open', 'native_pipe_create', 'readonly_filesystem_open_policy', 'readonly_filesystem_open_cwd',
                     'readonly_filesystem_open_path', 'readonly_filesystem_open_at', 'readonly_filesystem_prepare_exec', 'exec_startup',
                     'fork_prepare_selected', 'fork_prepare_supervised'):
            block = library.split('int dserver_rpc_explicit_' + name + '(', 1)[1].split('\n};', 1)[0]
            self.assertIn('#ifdef dserver_rpc_hooks_receive_message_cloexec', block)
            self.assertIn('dserver_rpc_hooks_receive_message_cloexec(server_socket,', block)
            self.assertIn('return dserver_rpc_hooks_get_unsupported_status();', block)
        # No legacy wrapper silently adopts a different descriptor flag policy.
        self.assertEqual(library.count('dserver_rpc_hooks_receive_message_cloexec(server_socket,'), 10)

    def test_native_pipe_reply_owns_both_descriptors_before_allocation(self):
        block = internal.split('class Call::NativePipeCreate:', 1)[1].split('\n\tclass Call::', 1)[0]
        self.assertIn('_sendReply(int resultCode, FD reader, FD writer)', block)
        for name in ('reader', 'writer'):
            self.assertLess(block.index('reply.pushDescriptor(' + name + '.fd())'), block.index(name + '.extract()'))
        block = library.split('int dserver_rpc_explicit_native_pipe_create(', 1)[1].split('\n};', 1)[0]
        self.assertLess(block.index('out_reader == out_writer'), block.index('dserver_rpc_hooks_send_message('))

    def test_server_inbox_uses_the_generated_envelope_and_descriptor_bounds(self):
        server = (root / 'src/server.cpp').read_text()
        constructor = server.split('DarlingServer::Server::Server(', 1)[1].split('\n{', 1)[0]
        self.assertIn('_inbox(DSERVER_RPC_CALL_MAX_LENGTH, DSERVER_RPC_CALL_MAX_FD_COUNT)', constructor)


if __name__ == '__main__':
    unittest.main(verbosity=2)
