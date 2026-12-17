#!/usr/bin/env python3
"""Supply an actual ordinary published generation to Process integration controls."""
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('consumer', help='compiled Process filesystem host control')
parser.add_argument('--publisher-root', type=Path,
                    default=os.environ.get('DSERVER_IMAGE_PUBLISHER_ROOT', Path(__file__).resolve().parent / '../../../..'),
                    help='Darling source root containing the actual image publisher and publication fixture')
args = parser.parse_args()
root = args.publisher_root.resolve()
required = ('tests/image-generation.py', 'tools/install/publish-image-generation.py',
            'cmake/guest-metadata-payloads.py')
missing = [name for name in required if not (root / name).is_file()]
if missing:
    raise SystemExit('BLOCKED: Process filesystem controls require the actual Darling image publisher; '
                     'set --publisher-root or DSERVER_IMAGE_PUBLISHER_ROOT to a complete Darling source tree. '
                     'Missing: ' + ', '.join(missing))
spec = importlib.util.spec_from_file_location('process_generation_fixture', root / 'tests/image-generation.py')
publication = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publication)
fixture = publication.ImageGeneration('runTest')
fixture.setUp()
try:
    receipt, generation, _ = fixture.publish()
    before = publication.snapshot(generation)
    with tempfile.TemporaryDirectory(prefix='process-filesystem-') as work:
        result = subprocess.run([args.consumer, work, str(generation), receipt['generation_id']], timeout=65)
    if publication.snapshot(generation) != before:
        raise RuntimeError('Published input changed during Process controls')
    raise SystemExit(result.returncode)
finally:
    fixture.doCleanups()
