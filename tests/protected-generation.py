#!/usr/bin/env python3
"""Protected-type refusals and held-only controls using actual ordinary input.

No successful native-root capture, mount attestation or privilege drop is
simulated. The C++ private-reader model cannot create a ProtectedGeneration.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server-root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--darling-root', type=Path)
    parser.add_argument('--consumer', type=Path)
    args = parser.parse_args()
    server = args.server_root.resolve()
    darling = args.darling_root.resolve() if args.darling_root else server.parents[2]
    spec = importlib.util.spec_from_file_location('actual_image_publication', darling / 'tests/image-generation.py')
    publication = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(publication)
    fixture = publication.ImageGeneration('runTest')
    fixture.setUp()
    try:
        receipt, generation, _ = fixture.publish()
        with tempfile.TemporaryDirectory(prefix='protected-generation-test-') as temporary:
            consumer = args.consumer.resolve() if args.consumer else Path(temporary) / 'consumer'
            # The driver includes image-generation.cpp for private helper
            # coverage; all other production dependencies are compiled normally.
            sources = ['guest-metadata', 'startup-directories', 'protected-installation',
                       'filesystem-object', 'readable-object', 'filesystem-authority',
                       'filesystem-records', 'filesystem-path-context', 'filesystem-path-resolver', 'utility']
            command = [os.environ.get('CXX', 'c++'), '-std=c++17', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                       '-pthread', '-I' + str(server / 'internal-include'), '-I' + str(server / 'include'),
                       str(server / 'tests/host/protected_generation_test.cpp')]
            command += [str(server / ('src/' + name + '.cpp')) for name in sources]
            command += ['-lcrypto', '-Wl,--wrap=openat,--wrap=open', '-o', str(consumer)]
            if not args.consumer:
                subprocess.run(command, check=True, timeout=120)
            subprocess.run([str(consumer), str(generation), receipt['generation_id']], check=True, timeout=30)
    finally:
        fixture.doCleanups()


if __name__ == '__main__':
    main()
