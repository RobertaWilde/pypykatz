#!/usr/bin/env python3

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

from aiowinreg.hive import AIOWinRegHive
from aiowinreg.filestruct.vk import REGTYPE

from pypykatz.registry.incremental import IncrementalRegistryHive
from registry_hive_factory import build_benchmark_hive, make_benchmark_spec, write_hive


def normalize_value(value_type, value):
    if value_type in (REGTYPE.REG_BINARY, REGTYPE.REG_UNKNOWN):
        return ['bytes', bytes(value or b'').hex()]
    if value_type == REGTYPE.REG_MULTI_SZ:
        return ['multi_sz', list(value or [])]
    if isinstance(value, (bytes, bytearray)):
        return ['bytes', bytes(value).hex()]
    return [value_type.name if isinstance(value_type, REGTYPE) else str(value_type), value]


def dump_hive(hive):
    result = {}

    def walk(path):
        key = hive.root if path == '' else hive.find_key(path)
        values = {}
        for raw_name in hive.list_values(key):
            name = '<default>' if raw_name == b'default' else raw_name.decode('utf-8', errors='replace')
            query_name = 'default' if name == '<default>' else name
            value_type, value = hive.get_value(query_name, key=key)
            values[name] = normalize_value(value_type, value)
        children = list(hive.enum_key(path))
        result[path] = {'values': values, 'children': children}
        for child in children:
            child_path = child if path == '' else path + '\\' + child
            walk(child_path)

    walk('')
    return result


def count_paths(dump):
    return len(dump)


def run_full(path):
    started = time.perf_counter()
    hive = AIOWinRegHive.from_file(path)
    hive.setup()
    dump = dump_hive(hive)
    elapsed = time.perf_counter() - started
    hive.close()
    return dump, elapsed


def run_incremental(path, cache_path):
    started = time.perf_counter()
    hive = IncrementalRegistryHive.from_path(path, cache_path=cache_path)
    hive.setup()
    dump = dump_hive(hive)
    elapsed = time.perf_counter() - started
    mode = hive.mode
    stats = dict(hive.stats)
    reason = hive.fallback_reason
    hive.close()
    return dump, elapsed, mode, stats, reason


def timed_runs(callback, repeats):
    samples = []
    last_result = None
    for _ in range(repeats):
        last_result = callback()
        samples.append(last_result[1])
    return last_result, statistics.median(samples), samples


def check_corrupt_cache(path, cache_path, expected_dump):
    Path(cache_path).parent.mkdir(parents=True, exist_ok=True)
    with open(cache_path, 'wb') as handle:
        handle.write(b'corrupt incremental checkpoint')
    dump, elapsed, mode, stats, reason = run_incremental(path, cache_path)
    return {
        'consistent': dump == expected_dump,
        'mode': mode,
        'fallback_used': mode == 'full-fallback',
        'reason': reason,
        'elapsed_seconds': elapsed,
        'stats': stats,
    }


def benchmark_generated(args):
    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    groups = max(1, args.groups)
    keys_per_group = max(1, (args.keys + groups - 1) // groups)
    report_hives = []

    for index in range(args.count):
        hive_id = index + 1
        seed = args.seed + index
        hive_path = work_dir / ('hive-%02d.hive' % hive_id)
        cache_path = work_dir / ('checkpoint-%02d.sqlite3' % hive_id)
        invalid_cache_path = work_dir / ('invalid-checkpoint-%02d.sqlite3' % hive_id)

        build_benchmark_hive(
            str(hive_path),
            seed=seed,
            group_count=groups,
            keys_per_group=keys_per_group,
            values_per_key=args.values_per_key,
            payload_size=args.payload_size,
            generation=1,
        )

        expected_full, full_seconds = run_full(str(hive_path))
        cold_result, cold_seconds, cold_mode, cold_stats, _ = run_incremental(str(hive_path), str(cache_path))
        cold_consistent = cold_result == expected_full

        warm_callback = lambda: run_incremental(str(hive_path), str(cache_path))
        warm_last, warm_median, warm_samples = timed_runs(warm_callback, args.warm_repeats)
        warm_dump, warm_last_seconds, warm_mode, warm_stats, _ = warm_last
        warm_consistent = warm_dump == expected_full

        write_hive(
            str(hive_path),
            make_benchmark_spec(
                seed=seed,
                group_count=groups,
                keys_per_group=keys_per_group,
                values_per_key=args.values_per_key,
                payload_size=args.payload_size,
                generation=1,
                add_extra_key=True,
            ),
            sequence=2,
        )
        expected_updated, full_updated_seconds = run_full(str(hive_path))
        delta_result, delta_seconds, delta_mode, delta_stats, _ = run_incremental(str(hive_path), str(cache_path))
        delta_consistent = delta_result == expected_updated

        fallback = check_corrupt_cache(str(hive_path), str(invalid_cache_path), expected_updated)

        size_bytes = hive_path.stat().st_size
        report_hives.append({
            'name': hive_path.name,
            'path': str(hive_path),
            'size_bytes': size_bytes,
            'path_count': count_paths(expected_updated),
            'full_base_seconds': full_seconds,
            'incremental_cold_seconds': cold_seconds,
            'incremental_cold_mode': cold_mode,
            'incremental_cold_consistent': cold_consistent,
            'incremental_warm_seconds_median': warm_median,
            'incremental_warm_seconds_samples': warm_samples,
            'incremental_warm_mode': warm_mode,
            'incremental_warm_consistent': warm_consistent,
            'warm_speedup_vs_full_base': full_seconds / warm_median if warm_median else None,
            'full_updated_seconds': full_updated_seconds,
            'incremental_delta_seconds': delta_seconds,
            'incremental_delta_mode': delta_mode,
            'incremental_delta_stats': delta_stats,
            'incremental_delta_consistent': delta_consistent,
            'delta_speedup_vs_full_updated': full_updated_seconds / delta_seconds if delta_seconds else None,
            'invalid_checkpoint_fallback': fallback,
        })

    return report_hives


def benchmark_paths(paths, args):
    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    report_hives = []

    for index, path_text in enumerate(paths):
        hive_path = Path(path_text)
        cache_path = work_dir / ('provided-checkpoint-%02d.sqlite3' % (index + 1))
        invalid_cache_path = work_dir / ('provided-invalid-checkpoint-%02d.sqlite3' % (index + 1))

        expected, full_seconds = run_full(str(hive_path))
        cold_dump, cold_seconds, cold_mode, cold_stats, _ = run_incremental(str(hive_path), str(cache_path))
        warm_last, warm_median, warm_samples = timed_runs(
            lambda: run_incremental(str(hive_path), str(cache_path)), args.warm_repeats
        )
        warm_dump, _, warm_mode, warm_stats, _ = warm_last
        fallback = check_corrupt_cache(str(hive_path), str(invalid_cache_path), expected)

        report_hives.append({
            'name': hive_path.name,
            'path': str(hive_path),
            'size_bytes': hive_path.stat().st_size,
            'path_count': count_paths(expected),
            'full_seconds': full_seconds,
            'incremental_cold_seconds': cold_seconds,
            'incremental_cold_mode': cold_mode,
            'incremental_cold_consistent': cold_dump == expected,
            'incremental_warm_seconds_median': warm_median,
            'incremental_warm_seconds_samples': warm_samples,
            'incremental_warm_mode': warm_mode,
            'incremental_warm_consistent': warm_dump == expected,
            'warm_speedup_vs_full': full_seconds / warm_median if warm_median else None,
            'incremental_cold_stats': cold_stats,
            'incremental_warm_stats': warm_stats,
            'invalid_checkpoint_fallback': fallback,
        })

    return report_hives


def print_report(report):
    print('\n=== Incremental hive acceptance report ===')
    for hive in report['hives']:
        print('\n[%s] %s (%.2f MiB, %d paths)' % (
            hive.get('name'), hive.get('path'), hive['size_bytes'] / 1024 / 1024, hive['path_count']
        ))
        if 'warm_speedup_vs_full_base' in hive:
            print('  full base:        %.3fs' % hive['full_base_seconds'])
            print('  inc cold:         %.3fs (%s, consistent=%s)' % (
                hive['incremental_cold_seconds'], hive['incremental_cold_mode'], hive['incremental_cold_consistent']))
            print('  inc warm median:  %.3fs (%s, consistent=%s, speedup=%.2fx)' % (
                hive['incremental_warm_seconds_median'], hive['incremental_warm_mode'],
                hive['incremental_warm_consistent'], hive['warm_speedup_vs_full_base']))
            print('  full updated:     %.3fs' % hive['full_updated_seconds'])
            print('  inc delta:        %.3fs (%s, consistent=%s, speedup=%.2fx)' % (
                hive['incremental_delta_seconds'], hive['incremental_delta_mode'],
                hive['incremental_delta_consistent'], hive['delta_speedup_vs_full_updated']))
        else:
            print('  full:             %.3fs' % hive['full_seconds'])
            print('  inc cold:         %.3fs (%s, consistent=%s)' % (
                hive['incremental_cold_seconds'], hive['incremental_cold_mode'], hive['incremental_cold_consistent']))
            print('  inc warm median:  %.3fs (%s, consistent=%s, speedup=%.2fx)' % (
                hive['incremental_warm_seconds_median'], hive['incremental_warm_mode'],
                hive['incremental_warm_consistent'], hive['warm_speedup_vs_full']))
        fallback = hive['invalid_checkpoint_fallback']
        print('  invalid cache:    mode=%s fallback=%s consistent=%s' % (
            fallback['mode'], fallback['fallback_used'], fallback['consistent']))

    print('\n=== Criteria ===')
    print('all_consistent: %s' % report['all_consistent'])
    print('all_fallbacks_correct: %s' % report['all_fallbacks_correct'])
    print('minimum_warm_speedup: %.2fx' % report['minimum_warm_speedup'])
    if report.get('minimum_delta_speedup') is not None:
        print('minimum_delta_speedup: %.2fx' % report['minimum_delta_speedup'])


def build_summary(hives, generated):
    consistency_keys = [
        'incremental_cold_consistent',
        'incremental_warm_consistent',
        'incremental_delta_consistent',
    ]
    all_consistent = True
    all_fallbacks_correct = True
    warm_speedups = []
    delta_speedups = []
    for hive in hives:
        for key in consistency_keys:
            if key in hive and hive[key] is False:
                all_consistent = False
        fallback = hive.get('invalid_checkpoint_fallback', {})
        if not fallback.get('consistent') or not fallback.get('fallback_used'):
            all_fallbacks_correct = False
        if hive.get('warm_speedup_vs_full_base'):
            warm_speedups.append(hive['warm_speedup_vs_full_base'])
        if hive.get('warm_speedup_vs_full'):
            warm_speedups.append(hive['warm_speedup_vs_full'])
        if hive.get('delta_speedup_vs_full_updated'):
            delta_speedups.append(hive['delta_speedup_vs_full_updated'])

    return {
        'generated': generated,
        'hive_count': len(hives),
        'all_consistent': all_consistent,
        'all_fallbacks_correct': all_fallbacks_correct,
        'minimum_warm_speedup': min(warm_speedups) if warm_speedups else None,
        'minimum_delta_speedup': min(delta_speedups) if delta_speedups else None,
        'hives': hives,
    }

def main():
    parser = argparse.ArgumentParser(description='Validate and benchmark pypykatz incremental registry hive parsing')
    parser.add_argument('hives', nargs='*', help='Existing REGF hive paths to compare')
    parser.add_argument('--generate', action='store_true', help='Generate three synthetic large hives and exercise updates')
    parser.add_argument('--work-dir', default='/tmp/pypykatz-incremental-acceptance', help='Working/cache directory')
    parser.add_argument('--count', type=int, default=3, help='Number of generated hives')
    parser.add_argument('--keys', type=int, default=1200, help='Approximate keys per generated hive')
    parser.add_argument('--groups', type=int, default=20, help='Groups per generated hive')
    parser.add_argument('--values-per-key', type=int, default=4, help='Binary values per key')
    parser.add_argument('--payload-size', type=int, default=256, help='Payload size for generated binary values')
    parser.add_argument('--seed', type=int, default=66746, help='Base deterministic seed')
    parser.add_argument('--warm-repeats', type=int, default=3, help='Warm incremental runs used for median timing')
    parser.add_argument('--report', default='/tmp/pypykatz-incremental-acceptance-report.json', help='JSON report path')
    parser.add_argument('--require-speedup', action='store_true', help='Exit non-zero if median warm/delta speedup is below 1.0x')
    args = parser.parse_args()

    if args.generate:
        hives = benchmark_generated(args)
    elif args.hives:
        hives = benchmark_paths(args.hives, args)
    else:
        parser.error('Provide hive paths or use --generate')

    report = build_summary(hives, args.generate)
    report['acceptance_passed'] = (
        report['all_consistent']
        and report['all_fallbacks_correct']
        and (not args.require_speedup or (report['minimum_warm_speedup'] or 0) >= 1.0)
        and (not args.require_speedup or not report.get('minimum_delta_speedup') or report['minimum_delta_speedup'] >= 1.0)
    )

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding='utf-8')
    print_report(report)
    print('\nreport written to %s' % report_path)
    if not report['acceptance_passed']:
        return 1
    print('ACCEPTANCE_OK')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
