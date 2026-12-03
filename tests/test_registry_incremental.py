import os

import pytest
from aiowinreg.hive import AIOWinRegHive
from aiowinreg.filestruct.vk import REGTYPE

from pypykatz.registry.incremental import IncrementalRegistryHive
from pypykatz.registry.offline_parser import OffineRegistry
from .registry_hive_factory import build_benchmark_hive, build_system_like_hive, make_benchmark_spec, write_hive


def normalize_value(value_type, value):
	if value_type == REGTYPE.REG_BINARY or value_type == REGTYPE.REG_UNKNOWN:
		return ('bytes', bytes(value or b'').hex())
	if value_type == REGTYPE.REG_MULTI_SZ:
		return ('multi_sz', list(value or []))
	if isinstance(value, (bytes, bytearray)):
		return ('bytes', bytes(value).hex())
	return (value_type.name if isinstance(value_type, REGTYPE) else str(value_type), value)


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


def open_full(path):
	hive = AIOWinRegHive.from_file(path)
	hive.setup()
	return hive


def test_incremental_matches_full_and_warm_cache(tmp_path):
	hive_path = str(tmp_path / 'bench.hive')
	cache_dir = str(tmp_path / 'cache')
	build_benchmark_hive(
		hive_path,
		seed=7,
		group_count=3,
		keys_per_group=4,
		values_per_key=2,
		payload_size=96,
		generation=1,
	)

	full_hive = open_full(hive_path)
	expected = dump_hive(full_hive)
	full_hive.close()

	incremental = IncrementalRegistryHive.from_path(hive_path, cache_dir=cache_dir)
	incremental.setup()
	assert incremental.mode == 'cold'
	first_dump = dump_hive(incremental)
	assert first_dump == expected
	incremental.close()

	warm = IncrementalRegistryHive.from_path(hive_path, cache_dir=cache_dir)
	warm.setup()
	assert warm.mode == 'unchanged'
	assert dump_hive(warm) == expected
	assert warm.stats['cells'] > 0
	warm.close()

	cache_files = [name for name in os.listdir(cache_dir) if name.endswith('.sqlite3')]
	assert cache_files


def test_incremental_delta_merges_updated_hive(tmp_path):
	hive_path = str(tmp_path / 'bench-updated.hive')
	cache_path = str(tmp_path / 'checkpoint.sqlite3')
	build_benchmark_hive(
		hive_path,
		seed=11,
		group_count=2,
		keys_per_group=2,
		values_per_key=1,
		payload_size=64,
		generation=1,
	)

	first = IncrementalRegistryHive.from_path(hive_path, cache_path=cache_path)
	first.setup()
	assert dump_hive(first) == dump_hive(open_full(hive_path))
	first.close()

	write_hive(
		hive_path,
		make_benchmark_spec(
			seed=11,
			group_count=2,
			keys_per_group=3,
			values_per_key=2,
			payload_size=80,
			generation=2,
			extra_groups=1,
		),
		sequence=2,
	)

	expected_updated = dump_hive(open_full(hive_path))
	updated = IncrementalRegistryHive.from_path(hive_path, cache_path=cache_path)
	updated.setup()
	assert updated.mode == 'updated'
	assert updated.stats['cells_added_or_changed'] > 0
	assert updated.stats['keys_reparsed'] > 0
	assert dump_hive(updated) == expected_updated
	updated.close()


def test_corrupt_checkpoint_falls_back_to_full(tmp_path):
	hive_path = str(tmp_path / 'bench-fallback.hive')
	cache_path = str(tmp_path / 'corrupt.sqlite3')
	build_benchmark_hive(hive_path, seed=19, group_count=1, keys_per_group=2, values_per_key=1, payload_size=32)

	with open(cache_path, 'wb') as handle:
		handle.write(b'this is not a sqlite checkpoint')

	wrapped = IncrementalRegistryHive.from_path(hive_path, cache_path=cache_path)
	wrapped.setup()
	assert wrapped.mode == 'full-fallback'
	assert wrapped.backend is not None
	assert wrapped.fallback_reason
	assert dump_hive(wrapped) == dump_hive(open_full(hive_path))
	wrapped.close()


def test_incompatible_checkpoint_format_falls_back(tmp_path):
	hive_path = str(tmp_path / 'bench-format.hive')
	cache_path = str(tmp_path / 'format.sqlite3')
	build_benchmark_hive(hive_path, seed=23, group_count=1, keys_per_group=1, values_per_key=1, payload_size=32)

	import sqlite3
	connection = sqlite3.connect(cache_path)
	connection.execute('CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)')
	connection.execute("INSERT INTO meta VALUES('format', '999')")
	connection.commit()
	connection.close()

	wrapped = IncrementalRegistryHive.from_path(hive_path, cache_path=cache_path)
	wrapped.setup()
	assert wrapped.mode == 'full-fallback'
	assert dump_hive(wrapped) == dump_hive(open_full(hive_path))
	wrapped.close()


def test_offine_registry_incremental_system_api(tmp_path):
	system_path = str(tmp_path / 'SYSTEM')
	cache_dir = str(tmp_path / 'registry-cache')
	build_system_like_hive(system_path)

	registry = OffineRegistry.from_files(system_path, incremental=True, cache_dir=cache_dir)
	assert registry.system is not None
	assert registry.system.currentcontrol == 'ControlSet001'
	assert registry.system.bootkey is not None and len(registry.system.bootkey) == 16
	assert registry.system.machinename == 'TESTHOST'

	second = OffineRegistry.from_files(system_path, incremental=True, cache_dir=cache_dir)
	assert second.system.bootkey == registry.system.bootkey


def test_cli_registry_help_exposes_incremental_options(capsys, monkeypatch):
	from pypykatz.__main__ import main

	monkeypatch.setattr('sys.argv', ['pypykatz', 'registry', '-h'])
	with pytest.raises(SystemExit):
		main()
	output = capsys.readouterr().out
	assert '--incremental' in output
	assert '--incremental-cache-dir' in output
