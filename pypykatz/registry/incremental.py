#!/usr/bin/env python3

import hashlib
import json
import ntpath
import os
import sqlite3
import tempfile
import time

from aiowinreg.hive import AIOWinRegHive
from aiowinreg.filestruct.lf import NTRegistryLF
from aiowinreg.filestruct.lh import NTRegistryLH
from aiowinreg.filestruct.hashrecord import NTRegistryHR
from aiowinreg.filestruct.nk import NTRegistryNK, NKFlag
from aiowinreg.filestruct.regcell import NTRegistryCell
from aiowinreg.filestruct.ri import NTRegistryRI
from aiowinreg.filestruct.valuelist import ValueList
from aiowinreg.filestruct.vk import NTRegistryVK, REGTYPE

from pypykatz.registry import logger


CACHE_FORMAT_VERSION = 1
DATA_BASE_OFFSET = 4096
HBIN_HEADER_SIZE = 32
HEADER_CHECKSUM_OFFSET = 0x1FC
MAX_CELL_SIZE = 256 * 1024 * 1024


class IncrementalHiveError(Exception):
	pass


class IncrementalCacheInvalid(IncrementalHiveError):
	pass


def default_cache_dir():
	cache_dir = os.environ.get('PYPYKATZ_REGISTRY_CACHE_DIR')
	if cache_dir:
		return cache_dir
	return os.path.join(tempfile.gettempdir(), 'pypykatz-registry-cache')


def cache_path_for_source(source_path, cache_dir):
	digest = hashlib.sha256(os.path.abspath(str(source_path)).encode('utf-8')).hexdigest()[:20]
	return os.path.join(cache_dir, 'hive-%s-v%d.sqlite3' % (digest, CACHE_FORMAT_VERSION))


def _u32(data, offset):
	return int.from_bytes(data[offset:offset + 4], 'little', signed=False)


def read_header_marker(reader):
	try:
		current_position = reader.tell()
	except Exception:
		current_position = None

	try:
		reader.seek(0)
		header = reader.read(DATA_BASE_OFFSET)
	finally:
		if current_position is not None:
			try:
				reader.seek(current_position)
			except Exception:
				pass

	if not isinstance(header, (bytes, bytearray)) or len(header) < HEADER_CHECKSUM_OFFSET + 4:
		raise IncrementalCacheInvalid('Registry header is truncated')
	if bytes(header[:4]) != b'regf':
		raise IncrementalCacheInvalid('Invalid REGF magic')

	checksum = 0
	for offset in range(0, HEADER_CHECKSUM_OFFSET, 4):
		checksum ^= _u32(header, offset)
	stored_checksum = _u32(header, HEADER_CHECKSUM_OFFSET)

	return {
		'magic': bytes(header[:4]).decode('ascii', errors='replace'),
		'primary_sequence': _u32(header, 4),
		'secondary_sequence': _u32(header, 8),
		'last_modified': bytes(header[12:20]).hex(),
		'version_major': _u32(header, 20),
		'version_minor': _u32(header, 24),
		'file_type': _u32(header, 28),
		'file_format': _u32(header, 32),
		'root_offset': _u32(header, 0x24),
		'data_size': _u32(header, 0x28),
		'clustering_factor': _u32(header, 0x2C),
		'checksum_stored': stored_checksum,
		'checksum_valid': checksum == stored_checksum,
		'header_digest': hashlib.sha256(bytes(header[:512])).hexdigest(),
	}


def read_file_identity(reader, source_path):
	identity = {
		'source_path': os.path.abspath(str(source_path)) if source_path else None,
		'size': None,
		'mtime_ns': None,
		'device': None,
		'inode': None,
	}
	fileno = getattr(reader, 'fileno', None)
	if callable(fileno):
		try:
			stat_result = os.fstat(fileno())
			identity.update({
				'size': stat_result.st_size,
				'mtime_ns': stat_result.st_mtime_ns,
				'device': stat_result.st_dev,
				'inode': stat_result.st_ino,
			})
		except Exception:
			pass

	if identity['size'] is None:
		try:
			current_position = reader.tell()
			reader.seek(0, os.SEEK_END)
			identity['size'] = reader.tell()
			reader.seek(current_position)
		except Exception:
			pass

	return identity


def iter_hbins(reader):
	file_size = _reader_file_size(reader)
	data_offset = 0
	hbin_count = 0

	while True:
		hbin_absolute_offset = DATA_BASE_OFFSET + data_offset
		reader.seek(hbin_absolute_offset)
		hbin_header = reader.read(HBIN_HEADER_SIZE)
		if len(hbin_header) < HBIN_HEADER_SIZE or bytes(hbin_header[:4]) != b'hbin':
			raise IncrementalCacheInvalid('Invalid HBIN header at data offset %d' % data_offset)

		hbin_size = _u32(hbin_header, 8) or _u32(hbin_header, 0x1C) or 4096
		if hbin_size < HBIN_HEADER_SIZE or hbin_size > MAX_CELL_SIZE:
			raise IncrementalCacheInvalid('Invalid HBIN size %d at offset %d' % (hbin_size, data_offset))
		if file_size is not None and DATA_BASE_OFFSET + data_offset + hbin_size > file_size:
			raise IncrementalCacheInvalid('HBIN exceeds file at data offset %d' % data_offset)

		reader.seek(hbin_absolute_offset)
		hbin_bytes = reader.read(hbin_size)
		if len(hbin_bytes) != hbin_size:
			raise IncrementalCacheInvalid('Truncated HBIN at data offset %d' % data_offset)

		yield {
			'offset': data_offset,
			'size': hbin_size,
			'digest': hashlib.blake2b(hbin_bytes, digest_size=16).digest(),
		}

		next_data_offset = data_offset + hbin_size
		if file_size is not None and DATA_BASE_OFFSET + next_data_offset >= file_size:
			break
		if next_data_offset <= data_offset:
			raise IncrementalCacheInvalid('Invalid HBIN size %d at offset %d' % (hbin_size, data_offset))
		data_offset = next_data_offset
		hbin_count += 1
		if hbin_count > 10000000:
			raise IncrementalCacheInvalid('Too many HBIN blocks')


def _reader_file_size(reader):
	try:
		reader.seek(0, os.SEEK_END)
		return reader.tell()
	except Exception:
		return None


def iter_hive_cells(reader, selected_hbin_offsets=None):
	data_offset = 0
	hbin_count = 0
	try:
		reader.seek(0, os.SEEK_END)
		file_size = reader.tell()
	except Exception:
		file_size = None

	while True:
		hbin_absolute_offset = DATA_BASE_OFFSET + data_offset
		reader.seek(hbin_absolute_offset)
		hbin_header = reader.read(HBIN_HEADER_SIZE)
		if len(hbin_header) < HBIN_HEADER_SIZE or bytes(hbin_header[:4]) != b'hbin':
			raise IncrementalCacheInvalid('Invalid HBIN header at data offset %d' % data_offset)

		hbin_size = _u32(hbin_header, 8) or _u32(hbin_header, 0x1C) or 4096
		cell_offset = data_offset + HBIN_HEADER_SIZE
		hbin_end = data_offset + hbin_size
		if selected_hbin_offsets is not None and data_offset not in selected_hbin_offsets:
			next_data_offset = data_offset + hbin_size
			if file_size is not None and DATA_BASE_OFFSET + next_data_offset >= file_size:
				break
			data_offset = next_data_offset
			hbin_count += 1
			continue

		while True:
			reader.seek(DATA_BASE_OFFSET + cell_offset)
			size_bytes = reader.read(4)
			if len(size_bytes) < 4:
				raise IncrementalCacheInvalid('Truncated cell size at offset %d' % cell_offset)
			if size_bytes == b'hbin':
				break

			raw_size = int.from_bytes(size_bytes, 'little', signed=True)
			if raw_size == 0:
				break

			total_size = abs(raw_size)
			if total_size < 4 or total_size > MAX_CELL_SIZE or cell_offset + total_size > hbin_end + 4096:
				raise IncrementalCacheInvalid('Invalid cell size %d at offset %d' % (raw_size, cell_offset))

			payload = reader.read(total_size - 4)
			if len(payload) != total_size - 4:
				raise IncrementalCacheInvalid('Truncated cell payload at offset %d' % cell_offset)

			digest = hashlib.blake2b(size_bytes + payload, digest_size=16).digest()
			yield {
				'offset': cell_offset,
				'total_size': total_size,
				'raw_size': raw_size,
				'signature': bytes(payload[:2]),
				'payload': payload,
				'digest': digest,
			}
			cell_offset += total_size
			if cell_offset >= hbin_end:
				break

		next_data_offset = data_offset + hbin_size
		if file_size is not None and DATA_BASE_OFFSET + next_data_offset >= file_size:
			break
		if next_data_offset <= data_offset:
			raise IncrementalCacheInvalid('Invalid HBIN size %d at offset %d' % (hbin_size, data_offset))
		data_offset = next_data_offset
		hbin_count += 1
		if hbin_count > 10000000:
			raise IncrementalCacheInvalid('Too many HBIN blocks')


def format_registry_value(type_raw, data_raw):
	value = NTRegistryVK()
	value.value_type_raw = type_raw
	try:
		value.value_type = REGTYPE(type_raw)
	except ValueError:
		value.value_type = REGTYPE.REG_UNKNOWN
	value.data = bytes(data_raw or b'')
	value.format_data()
	return value.value_type, value.data_fmt


class CachedKey(object):
	def __init__(self, row):
		self.nk_offset = row['nk_offset']
		self.magic = b'nk'
		self.flags = NKFlag(row['flags'])
		self.wite_time = row['timestamp']
		self.owner_offset = row['parent_offset']
		self.subkey_cnt_stable = row['subkey_stable']
		self.subkey_cnt = row['subkey_volatile']
		self.offset_lf_stable = row['lf_offset']
		self.offset_lf = row['lf_volatile_offset']
		self.value_cnt = row['value_count']
		self.offset_value_list = row['value_list_offset']
		self.offset_sk = row['sk_offset']
		self.offset_classname = row['class_offset']
		self.class_name_length = row['class_length']
		self.class_raw = bytes(row['class_raw'] or b'') if row['class_raw'] is not None else None
		self.name = row['name']
		self.path = row['path']
		self.enum_names = json.loads(row['enum_names'] or '[]')
		self.child_refs = json.loads(row['child_refs'] or '[]')


class IncrementalCatalog(object):
	def __init__(self, reader, cache_path, source_path=None):
		self.reader = reader
		self.cache_path = cache_path
		self.source_path = source_path
		self.conn = sqlite3.connect(cache_path, timeout=30, check_same_thread=False)
		self.conn.row_factory = sqlite3.Row
		self.conn.execute('PRAGMA synchronous=NORMAL')
		self.stats = {}
		self.mode = 'uninitialized'
		self._init_schema()

	def close(self):
		try:
			self.conn.close()
		except Exception:
			pass

	def _init_schema(self):
		self.conn.executescript('''
		CREATE TABLE IF NOT EXISTS meta (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS cells (
			offset INTEGER PRIMARY KEY,
			total_size INTEGER NOT NULL,
			raw_size INTEGER NOT NULL,
			signature BLOB NOT NULL,
			digest BLOB NOT NULL
		);
		CREATE TABLE IF NOT EXISTS hbins (
			data_offset INTEGER PRIMARY KEY,
			size INTEGER NOT NULL,
			digest BLOB NOT NULL
		);
		CREATE TABLE IF NOT EXISTS keys (
			nk_offset INTEGER PRIMARY KEY,
			parent_offset INTEGER NOT NULL DEFAULT 0,
			name TEXT NOT NULL,
			name_upper TEXT NOT NULL,
			flags INTEGER NOT NULL,
			timestamp BLOB,
			subkey_stable INTEGER NOT NULL DEFAULT 0,
			subkey_volatile INTEGER NOT NULL DEFAULT 0,
			lf_offset INTEGER NOT NULL DEFAULT 0,
			lf_volatile_offset INTEGER NOT NULL DEFAULT 0,
			value_count INTEGER NOT NULL DEFAULT 0,
			value_list_offset INTEGER NOT NULL DEFAULT 0,
			sk_offset INTEGER NOT NULL DEFAULT 0,
			class_offset INTEGER NOT NULL DEFAULT 0,
			class_length INTEGER NOT NULL DEFAULT 0,
			class_raw BLOB,
			path TEXT NOT NULL DEFAULT '',
			path_upper TEXT NOT NULL DEFAULT '',
			enum_names TEXT NOT NULL DEFAULT '[]',
			child_refs TEXT NOT NULL DEFAULT '[]'
		);
		CREATE TABLE IF NOT EXISTS registry_values (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			key_offset INTEGER NOT NULL,
			ordinal INTEGER NOT NULL,
			vk_offset INTEGER NOT NULL DEFAULT 0,
			data_offset INTEGER NOT NULL DEFAULT 0,
			name_raw BLOB NOT NULL,
			flag INTEGER NOT NULL DEFAULT 0,
			type_raw INTEGER NOT NULL DEFAULT 0,
			data_raw BLOB NOT NULL,
			UNIQUE(key_offset, ordinal)
		);
		CREATE INDEX IF NOT EXISTS idx_values_key_ordinal ON registry_values(key_offset, ordinal);
		CREATE INDEX IF NOT EXISTS idx_keys_parent ON keys(parent_offset);
		CREATE INDEX IF NOT EXISTS idx_keys_path_upper ON keys(path_upper);
		CREATE INDEX IF NOT EXISTS idx_values_vk ON registry_values(vk_offset);
		CREATE INDEX IF NOT EXISTS idx_values_data ON registry_values(data_offset);
		''')
		self.conn.commit()

	def _get_meta(self, key, default=None):
		row = self.conn.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
		return row['value'] if row is not None else default

	def _set_meta(self, key, value):
		self.conn.execute('INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)', (key, str(value)))

	def prepare(self):
		marker = read_header_marker(self.reader)
		identity = read_file_identity(self.reader, self.source_path)
		if not marker.get('checksum_valid'):
			raise IncrementalCacheInvalid('REGF header checksum mismatch')
		format_version = self._get_meta('format')

		if format_version is None:
			self.stats = self._rebuild_full(marker, identity)
			self.mode = 'cold'
			return self.stats

		if int(format_version) != CACHE_FORMAT_VERSION:
			raise IncrementalCacheInvalid('Unsupported cache format %s' % format_version)

		stored_marker = json.loads(self._get_meta('header_marker', '{}'))
		stored_identity = json.loads(self._get_meta('identity', '{}'))
		stored_source = stored_identity.get('source_path')
		if self.source_path and stored_source and os.path.abspath(self.source_path) != os.path.abspath(stored_source):
			raise IncrementalCacheInvalid('Checkpoint belongs to another hive path')

		if self._markers_unchanged(marker, identity, stored_marker, stored_identity):
			self._validate_catalog()
			self.stats = {
				'mode': 'unchanged',
				'cells': int(self._get_meta('cell_count', '0') or 0),
				'keys': int(self._get_meta('key_count', '0') or 0),
				'values': int(self._get_meta('value_count', '0') or 0),
			}
			self.mode = 'unchanged'
			return self.stats

		self.stats = self._update_delta(marker, identity)
		self.mode = 'updated'
		return self.stats

	@staticmethod
	def _markers_unchanged(marker, identity, stored_marker, stored_identity):
		return (
			marker.get('header_digest') == stored_marker.get('header_digest')
			and marker.get('checksum_valid') is True
			and identity.get('size') is not None
			and identity.get('size') == stored_identity.get('size')
		)

	def _validate_catalog(self):
		row = self.conn.execute('SELECT COUNT(*) AS count FROM keys').fetchone()
		if not row or row['count'] <= 0:
			raise IncrementalCacheInvalid('Checkpoint has no keys')
		root = self.conn.execute('SELECT nk_offset FROM keys WHERE flags & ? LIMIT 1', (int(NKFlag.ROOT),)).fetchone()
		if root is None:
			raise IncrementalCacheInvalid('Checkpoint has no root key')

	def _rebuild_full(self, marker, identity):
		started = time.perf_counter()
		with self.conn:
			self.conn.execute('DELETE FROM cells')
			self.conn.execute('DELETE FROM keys')
			self.conn.execute('DELETE FROM registry_values')
			self.conn.execute('DELETE FROM meta')
			self._set_meta('format', CACHE_FORMAT_VERSION)

			cell_count = 0
			for cell in iter_hive_cells(self.reader):
				cell_count += 1
				self._upsert_cell_row(cell)
				if cell['signature'] == b'nk':
					nk = NTRegistryNK.from_bytes(cell['payload'])
					self._upsert_key_row(nk, cell['offset'])

			self.conn.execute('DELETE FROM hbins')
			self.conn.executemany(
				'INSERT OR REPLACE INTO hbins(data_offset, size, digest) VALUES(?, ?, ?)',
				[(hbin['offset'], hbin['size'], hbin['digest']) for hbin in iter_hbins(self.reader)]
			)

			key_offsets = [row['nk_offset'] for row in self.conn.execute('SELECT nk_offset FROM keys')]
			for key_offset in key_offsets:
				self._replace_key_values(key_offset)

			self._rebuild_all_paths()
			for row in self.conn.execute('SELECT * FROM keys'):
				self._refresh_key_index(row['nk_offset'])

			self._set_meta('header_marker', json.dumps(marker, sort_keys=True))
			self._set_meta('identity', json.dumps(identity, sort_keys=True))
			self._set_meta('built_at', time.time())
			self._set_meta('cell_count', cell_count)
			self._set_meta('key_count', len(key_offsets))
			value_count = self.conn.execute('SELECT COUNT(*) FROM registry_values').fetchone()[0]
			self._set_meta('value_count', value_count)

		return {
			'mode': 'cold',
			'cells': cell_count,
			'keys': len(key_offsets),
			'values': value_count,
			'elapsed_seconds': time.perf_counter() - started,
		}

	def _upsert_cell_row(self, cell):
		self.conn.execute(
			'INSERT OR REPLACE INTO cells(offset, total_size, raw_size, signature, digest) VALUES(?, ?, ?, ?, ?)',
			(cell['offset'], cell['total_size'], cell['raw_size'], cell['signature'], cell['digest'])
		)

	def _upsert_key_row(self, nk, offset):
		name = nk.name
		if not isinstance(name, str):
			name = name.decode('utf-8', errors='replace')
		class_raw = None
		if nk.offset_classname and nk.class_name_length:
			try:
				self.reader.seek(DATA_BASE_OFFSET + nk.offset_classname + 4)
				class_raw = self.reader.read(nk.class_name_length)
			except Exception:
				class_raw = None

		self.conn.execute('''
			INSERT OR REPLACE INTO keys(
				nk_offset, parent_offset, name, name_upper, flags, timestamp,
				subkey_stable, subkey_volatile, lf_offset, lf_volatile_offset,
				value_count, value_list_offset, sk_offset, class_offset, class_length,
				class_raw, path, path_upper, enum_names
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '[]')
		''', (
			offset, nk.owner_offset or 0, name, name.upper(), int(nk.flags), nk.wite_time,
			nk.subkey_cnt_stable or 0, nk.subkey_cnt or 0, nk.offset_lf_stable or 0,
			nk.offset_lf or 0, nk.value_cnt or 0, nk.offset_value_list or 0,
			nk.offset_sk or 0, nk.offset_classname or 0, nk.class_name_length or 0,
			class_raw,
		))

	def _value_record_from_vk(self, key_offset, ordinal, vk_offset, vk):
		data_length = vk.data_length or 0
		if data_length < 0:
			data_length &= 0x7FFFFFFF

		data_offset = 0
		if data_length == 0:
			data_raw = b''
		elif data_length < 5:
			data_raw = (vk.offset_data or 0).to_bytes(4, 'little', signed=False)
		else:
			data_offset = vk.offset_data or 0
			self.reader.seek(data_offset + 4 + DATA_BASE_OFFSET)
			data_raw = self.reader.read(data_length)

		return {
			'key_offset': key_offset,
			'ordinal': ordinal,
			'vk_offset': vk_offset,
			'data_offset': data_offset,
			'name_raw': vk.name or b'',
			'flag': vk.flag or 0,
			'type_raw': vk.value_type_raw if vk.value_type_raw is not None else 0,
			'data_raw': data_raw,
		}

	def _populate_values_row(self, key_row):
		key_offset = key_row['nk_offset']
		if not key_row['value_list_offset'] or key_row['value_count'] <= 0:
			return 0

		value_list = ValueList.load_data_from_offset(
			self.reader,
			key_row['value_list_offset'],
			key_row['value_count'] + 1,
			True,
		)
		count = 0
		for ordinal, vk_offset in enumerate(value_list.record_offsets):
			if vk_offset < 0:
				continue
			try:
				vk = NTRegistryCell.load_data_from_offset(self.reader, vk_offset, True, False)
			except Exception:
				continue
			if not isinstance(vk, NTRegistryVK):
				continue
			record = self._value_record_from_vk(key_offset, ordinal, vk_offset, vk)
			self.conn.execute('''
				INSERT OR REPLACE INTO registry_values(
					key_offset, ordinal, vk_offset, data_offset, name_raw, flag, type_raw, data_raw
				) VALUES(:key_offset, :ordinal, :vk_offset, :data_offset, :name_raw, :flag, :type_raw, :data_raw)
			''', record)
			count += 1
		return count

	def _replace_key_values(self, key_offset):
		key_row = self.conn.execute('SELECT * FROM keys WHERE nk_offset=?', (key_offset,)).fetchone()
		if key_row is None:
			return 0
		self.conn.execute('DELETE FROM registry_values WHERE key_offset=?', (key_offset,))
		return self._populate_values_row(key_row)

	def _refresh_value_by_vk(self, vk_offset):
		rows = self.conn.execute('SELECT * FROM registry_values WHERE vk_offset=?', (vk_offset,)).fetchall()
		if not rows:
			return
		try:
			vk = NTRegistryCell.load_data_from_offset(self.reader, vk_offset, True, False)
		except Exception:
			return
		if not isinstance(vk, NTRegistryVK):
			return
		for row in rows:
			record = self._value_record_from_vk(row['key_offset'], row['ordinal'], vk_offset, vk)
			self.conn.execute('''
				UPDATE registry_values SET data_offset=?, name_raw=?, flag=?, type_raw=?, data_raw=?
				WHERE key_offset=? AND ordinal=?
			''', (
				record['data_offset'], record['name_raw'], record['flag'],
				record['type_raw'], record['data_raw'], row['key_offset'], row['ordinal'],
			))

	def _collect_index_refs(self, hash_record, depth=0):
		if depth > 64:
			return []
		for _ in range(255):
			nk_offset = hash_record.offset_nk
			subkey = NTRegistryCell.load_data_from_offset(self.reader, nk_offset, True, False)
			if isinstance(subkey, NTRegistryHR):
				hash_record = subkey
				continue
			if isinstance(subkey, (NTRegistryRI, NTRegistryLH, NTRegistryLF)):
				refs = []
				for child in subkey.hash_records:
					refs.extend(self._collect_index_refs(child, depth + 1))
				return refs
			if subkey is None:
				return []
			if isinstance(subkey, NTRegistryNK):
				return [{'name': subkey.name, 'offset': nk_offset}]
			return []
		return []

	def _enum_child_refs_for_key(self, key_row):
		index_offset = key_row['lf_offset']
		if not index_offset or key_row['subkey_stable'] <= 0:
			return []
		try:
			index_record = NTRegistryCell.load_data_from_offset(self.reader, index_offset, True, False)
		except Exception:
			return []
		if not isinstance(index_record, (NTRegistryLF, NTRegistryLH, NTRegistryRI)):
			return []
		refs = []
		for hash_record in index_record.hash_records:
			refs.extend(self._collect_index_refs(hash_record))
		return refs

	def _refresh_key_index(self, key_offset):
		key_row = self.conn.execute('SELECT * FROM keys WHERE nk_offset=?', (key_offset,)).fetchone()
		if key_row is None:
			return []
		refs = self._enum_child_refs_for_key(key_row)
		names = [ref['name'] for ref in refs]
		self.conn.execute(
			'UPDATE keys SET enum_names=?, child_refs=? WHERE nk_offset=?',
			(json.dumps(names, ensure_ascii=False), json.dumps(refs, ensure_ascii=False), key_offset),
		)
		return refs

	def _rebuild_all_paths(self):
		rows = self.conn.execute('SELECT nk_offset, parent_offset, name, flags FROM keys').fetchall()
		by_offset = {row['nk_offset']: row for row in rows}
		paths = {}

		def resolve_path(offset, active=None):
			if offset in paths:
				return paths[offset]
			if active is None:
				active = set()
			if offset in active or offset not in by_offset:
				return ''
			active.add(offset)
			row = by_offset[offset]
			if row['flags'] & int(NKFlag.ROOT) or not row['parent_offset']:
				path = ''
			elif row['parent_offset'] not in by_offset:
				path = row['name']
			else:
				parent_path = resolve_path(row['parent_offset'], active)
				path = row['name'] if not parent_path else parent_path + '\\' + row['name']
			active.discard(offset)
			paths[offset] = path
			return path

		for row in rows:
			path = resolve_path(row['nk_offset'])
			self.conn.execute('UPDATE keys SET path=?, path_upper=? WHERE nk_offset=?', (path, path.upper(), row['nk_offset']))

	def _update_paths_for_roots(self, root_offsets):
		for root_offset in root_offsets:
			root = self.conn.execute('SELECT * FROM keys WHERE nk_offset=?', (root_offset,)).fetchone()
			if root is None:
				continue
			frontier = [root_offset]
			while frontier:
				offset = frontier.pop(0)
				row = self.conn.execute('SELECT * FROM keys WHERE nk_offset=?', (offset,)).fetchone()
				if row is None:
					continue
				if offset == root_offset and (row['flags'] & int(NKFlag.ROOT) or not row['parent_offset']):
					path = ''
				else:
					parent = self.conn.execute('SELECT path FROM keys WHERE nk_offset=?', (row['parent_offset'],)).fetchone()
					parent_path = parent['path'] if parent is not None else ''
					path = row['name'] if not parent_path else parent_path + '\\' + row['name']
				self.conn.execute('UPDATE keys SET path=?, path_upper=? WHERE nk_offset=?', (path, path.upper(), offset))
				children = self.conn.execute('SELECT nk_offset FROM keys WHERE parent_offset=?', (offset,)).fetchall()
				frontier.extend(child['nk_offset'] for child in children)

	def _update_delta(self, marker, identity):
		started = time.perf_counter()
		current_hbins = list(iter_hbins(self.reader))
		old_hbin_rows = {row['data_offset']: row for row in self.conn.execute('SELECT * FROM hbins')}
		current_hbin_offsets = set(hbin['offset'] for hbin in current_hbins)
		changed_hbins = []
		for hbin in current_hbins:
			old_hbin = old_hbin_rows.get(hbin['offset'])
			if old_hbin is None or old_hbin['size'] != hbin['size'] or bytes(old_hbin['digest']) != bytes(hbin['digest']):
				changed_hbins.append(hbin)
		removed_hbins = [
			{'offset': offset, 'size': row['size']}
			for offset, row in old_hbin_rows.items()
			if offset not in current_hbin_offsets
		]

		self.conn.execute('DROP TABLE IF EXISTS temp.scan_cells')
		self.conn.execute('''
			CREATE TEMP TABLE scan_cells(
				offset INTEGER PRIMARY KEY,
				total_size INTEGER NOT NULL,
				raw_size INTEGER NOT NULL,
				signature BLOB NOT NULL,
				digest BLOB NOT NULL
			)
		''')
		self.conn.execute('DROP TABLE IF EXISTS temp.delta_ranges')
		self.conn.execute('''
			CREATE TEMP TABLE delta_ranges(
				start_offset INTEGER PRIMARY KEY,
				end_offset INTEGER NOT NULL
			)
		''')
		range_rows = [
			(hbin['offset'], hbin['offset'] + hbin['size'])
			for hbin in changed_hbins + removed_hbins
		]
		self.conn.executemany('INSERT INTO delta_ranges(start_offset, end_offset) VALUES(?, ?)', range_rows)

		scanned = 0
		scan_batch = []
		selected_hbin_offsets = set(hbin['offset'] for hbin in changed_hbins)
		for cell in iter_hive_cells(self.reader, selected_hbin_offsets=selected_hbin_offsets):
			scanned += 1
			scan_batch.append((
				cell['offset'], cell['total_size'], cell['raw_size'],
				cell['signature'], cell['digest'],
			))
			if len(scan_batch) >= 10000:
				self.conn.executemany(
					'INSERT INTO scan_cells(offset, total_size, raw_size, signature, digest) VALUES(?, ?, ?, ?, ?)',
					scan_batch,
				)
				scan_batch.clear()
		if scan_batch:
			self.conn.executemany(
				'INSERT INTO scan_cells(offset, total_size, raw_size, signature, digest) VALUES(?, ?, ?, ?, ?)',
				scan_batch,
			)

		added_or_changed = [
			row['offset'] for row in self.conn.execute('''
				SELECT s.offset AS offset
				FROM scan_cells s
				LEFT JOIN cells c ON c.offset = s.offset
				WHERE c.offset IS NULL
				   OR c.digest != s.digest
				   OR c.total_size != s.total_size
				   OR c.signature != s.signature
			''')
		]
		removed = [
			row['offset'] for row in self.conn.execute('''
				SELECT c.offset AS offset
				FROM cells c
				JOIN delta_ranges r ON c.offset >= r.start_offset + 32 AND c.offset < r.end_offset
				LEFT JOIN scan_cells s ON s.offset = c.offset
				WHERE s.offset IS NULL
			''')
		]
		unchanged = self.conn.execute('''
			SELECT COUNT(*) FROM cells c JOIN scan_cells s ON c.offset = s.offset
			WHERE c.digest = s.digest AND c.total_size = s.total_size AND c.signature = s.signature
		''').fetchone()[0]

		dirty_nk = []
		dirty_vk = []
		dirty_index = []
		dirty_data = []

		with self.conn:
			for offset in removed:
				key_row = self.conn.execute('SELECT nk_offset FROM keys WHERE nk_offset=?', (offset,)).fetchone()
				if key_row is not None:
					self.conn.execute('DELETE FROM registry_values WHERE key_offset=?', (offset,))
					self.conn.execute('DELETE FROM keys WHERE nk_offset=?', (offset,))
				self.conn.execute('DELETE FROM registry_values WHERE vk_offset=? OR data_offset=?', (offset, offset))
				self.conn.execute('DELETE FROM cells WHERE offset=?', (offset,))

			for offset in added_or_changed:
				old_cell = self.conn.execute('SELECT signature FROM cells WHERE offset=?', (offset,)).fetchone()
				scan_row = self.conn.execute('SELECT * FROM scan_cells WHERE offset=?', (offset,)).fetchone()
				self.conn.execute('''
					INSERT OR REPLACE INTO cells(offset, total_size, raw_size, signature, digest)
					VALUES(?, ?, ?, ?, ?)
				''', (offset, scan_row['total_size'], scan_row['raw_size'], scan_row['signature'], scan_row['digest']))

				if old_cell is not None and bytes(old_cell['signature']) != bytes(scan_row['signature']):
					old_key = self.conn.execute('SELECT nk_offset FROM keys WHERE nk_offset=?', (offset,)).fetchone()
					if old_key is not None:
						self.conn.execute('DELETE FROM registry_values WHERE key_offset=?', (offset,))
						self.conn.execute('DELETE FROM keys WHERE nk_offset=?', (offset,))
					self.conn.execute('DELETE FROM registry_values WHERE vk_offset=? OR data_offset=?', (offset, offset))

				record = NTRegistryCell.load_data_from_offset(self.reader, offset, True, False)
				if isinstance(record, NTRegistryNK):
					self._upsert_key_row(record, offset)
					dirty_nk.append(offset)
				elif isinstance(record, NTRegistryVK):
					dirty_vk.append(offset)
				elif isinstance(record, (NTRegistryLF, NTRegistryLH, NTRegistryRI)):
					dirty_index.append(offset)
				elif isinstance(record, bytes):
					dirty_data.append(offset)

			for key_offset in dirty_nk:
				self._replace_key_values(key_offset)

			for vk_offset in dirty_vk:
				self._refresh_value_by_vk(vk_offset)

			for data_offset in dirty_data:
				rows = self.conn.execute('SELECT DISTINCT vk_offset FROM registry_values WHERE data_offset=?', (data_offset,)).fetchall()
				for row in rows:
					if row['vk_offset']:
						self._refresh_value_by_vk(row['vk_offset'])

			for index_offset in dirty_index:
				owners = self.conn.execute(
					'SELECT nk_offset FROM keys WHERE lf_offset=? OR lf_volatile_offset=?',
					(index_offset, index_offset)
				).fetchall()
				for owner in owners:
					self._refresh_key_index(owner['nk_offset'])

			for key_offset in dirty_nk:
					self._refresh_key_index(key_offset)

			self._update_paths_for_roots(dirty_nk)

			self.conn.executemany(
				'INSERT OR REPLACE INTO hbins(data_offset, size, digest) VALUES(?, ?, ?)',
				[(hbin['offset'], hbin['size'], hbin['digest']) for hbin in current_hbins]
			)
			for hbin in removed_hbins:
				self.conn.execute('DELETE FROM hbins WHERE data_offset=?', (hbin['offset'],))

			self._set_meta('header_marker', json.dumps(marker, sort_keys=True))
			self._set_meta('identity', json.dumps(identity, sort_keys=True))
			self._set_meta('last_delta_at', time.time())
			self._set_meta('cell_count', self.conn.execute('SELECT COUNT(*) FROM cells').fetchone()[0])
			self._set_meta('key_count', self.conn.execute('SELECT COUNT(*) FROM keys').fetchone()[0])
			self._set_meta('value_count', self.conn.execute('SELECT COUNT(*) FROM registry_values').fetchone()[0])

		return {
			'mode': 'updated',
			'hbins_scanned': len(current_hbins),
			'hbins_changed': len(changed_hbins),
			'cells_scanned': scanned,
			'cells_unchanged': unchanged,
			'cells_added_or_changed': len(added_or_changed),
			'cells_removed': len(removed),
			'keys_reparsed': len(dirty_nk),
			'values_reparsed': len(dirty_vk) + len(dirty_data),
			'indexes_reparsed': len(dirty_index),
			'elapsed_seconds': time.perf_counter() - started,
		}

	def root_key(self):
		row = self.conn.execute('SELECT * FROM keys WHERE flags & ? LIMIT 1', (int(NKFlag.ROOT),)).fetchone()
		if row is None:
			row = self.conn.execute('SELECT * FROM keys ORDER BY nk_offset LIMIT 1').fetchone()
		return CachedKey(row) if row is not None else None

	def find_key_row(self, path):
		return self.conn.execute('SELECT * FROM keys WHERE path_upper=? LIMIT 1', (path.upper(),)).fetchone()


class IncrementalRegistryHive(object):
	def __init__(self, reader, source_path=None, cache_path=None, cache_dir=None):
		self.reader = reader
		source_name = source_path or getattr(reader, 'name', None)
		self.source_path = os.path.abspath(str(source_name)) if source_name else None
		if cache_path is not None:
			self.cache_path = cache_path
		elif cache_dir and self.source_path:
			os.makedirs(cache_dir, exist_ok=True)
			self.cache_path = cache_path_for_source(self.source_path or id(reader), cache_dir)
		else:
			self.cache_path = ':memory:'

		self.catalog = None
		self.backend = None
		self.header = None
		self.root = None
		self.mode = 'not_initialized'
		self.stats = {}
		self.fallback_reason = None
		self.is_file = True
		self._key_cache = {}
		self._value_rows_cache = {}
		self._key_object_cache = {}

	@classmethod
	def from_path(cls, path, cache_path=None, cache_dir=None):
		handle = open(path, 'rb')
		return cls(handle, source_path=path, cache_path=cache_path, cache_dir=cache_dir)

	def setup(self):
		if self.root is not None or self.backend is not None or self.catalog is not None:
			return
		try:
			self.catalog = IncrementalCatalog(self.reader, self.cache_path, self.source_path)
			self.stats = self.catalog.prepare()
			self.mode = self.catalog.mode
			self.root = self.catalog.root_key()
			if self.root is not None:
				self._key_object_cache[self.root.nk_offset] = self.root
			self.header = self._header_from_marker()
			if self.root is None:
				raise IncrementalCacheInvalid('Root key was not materialized')
		except Exception as exc:
			logger.warning('Incremental hive checkpoint unavailable (%s); falling back to full AIOWinRegHive parse', exc)
			self._activate_full_fallback(exc)

	def _header_from_marker(self):
		try:
			marker = json.loads(self.catalog._get_meta('header_marker', '{}'))
		except Exception:
			return None
		header = type('IncrementalHeader', (), {})()
		for key, value in marker.items():
			setattr(header, key, value)
		return header

	def _activate_full_fallback(self, exc):
		self.fallback_reason = '%s: %s' % (type(exc).__name__, exc)
		if self.catalog is not None:
			self.catalog.close()
			self.catalog = None
		self.backend = AIOWinRegHive(self.reader)
		self.backend.setup()
		self.header = self.backend.header
		self.root = self.backend.root
		self.mode = 'full-fallback'
		self.stats = {'mode': 'full-fallback', 'reason': self.fallback_reason}

	def close(self):
		try:
			if self.catalog is not None:
				self.catalog.close()
		finally:
			self.catalog = None
			if self.backend is not None:
				self.backend.close()
				self.backend = None
			elif self.reader is not None and hasattr(self.reader, 'close'):
				try:
					if not getattr(self.reader, 'closed', False):
						self.reader.close()
				except Exception:
					pass

	def _ensure_setup(self):
		if self.root is None and self.backend is None and self.catalog is None:
			self.setup()

	def find_subkey(self, parent, key_name):
		self._ensure_setup()
		if self.backend is not None:
			return self.backend.find_subkey(parent, key_name)

		child_refs = getattr(parent, 'child_refs', None)
		if child_refs is None:
			parent_offset = getattr(parent, 'nk_offset', None) or getattr(parent, 'offset_lf_stable', None)
			if parent_offset is None:
				return None
			row = self.catalog.conn.execute(
				'SELECT * FROM keys WHERE parent_offset=? AND name_upper=? LIMIT 1',
				(parent_offset, key_name.upper())
			).fetchone()
			return self._cached_key(row) if row is not None else None

		for ref in child_refs:
			if str(ref.get('name', '')).upper() == key_name.upper():
				return self._key_by_offset(ref.get('offset'))
		return None

	def _key_by_offset(self, key_offset):
		if key_offset is None:
			return None
		cached = self._key_object_cache.get(key_offset)
		if cached is not None:
			return cached
		row = self.catalog.conn.execute('SELECT * FROM keys WHERE nk_offset=?', (key_offset,)).fetchone()
		return self._cached_key(row) if row is not None else None

	def _cached_key(self, row):
		key_offset = row['nk_offset']
		cached = self._key_object_cache.get(key_offset)
		if cached is None:
			cached = CachedKey(row)
			self._key_object_cache[key_offset] = cached
		return cached

	def find_key(self, key_path, throw=True):
		self._ensure_setup()
		if self.backend is not None:
			return self.backend.find_key(key_path, throw)
		if key_path is None or len(key_path) < 2:
			return self.root
		if key_path in self._key_cache:
			return self._key_cache[key_path]

		parent = self.root
		working_path = ''
		for key_name in key_path.split('\\'):
			child = self.find_subkey(parent, key_name)
			if child is None:
				if throw:
					raise Exception(
						'Could not find subkey! Full path: %s Working path: %s Missing key name: %s'
						% (key_path, working_path, key_name)
					)
				return None
			working_path = key_name if not working_path else working_path + '\\' + key_name
			parent = child
		self._key_cache[key_path] = parent
		return parent

	def enum_key(self, key_path, throw=True):
		self._ensure_setup()
		if self.backend is not None:
			return self.backend.enum_key(key_path, throw)
		key = self.find_key(key_path, throw)
		if key is None:
			return []
		return list(key.enum_names)

	def list_values(self, key):
		self._ensure_setup()
		if self.backend is not None:
			return self.backend.list_values(key)
		if key is None:
			return []
		rows = self._value_rows(key)
		result = []
		for row in rows:
			if row['flag'] == 0:
				result.append(b'default')
			else:
				result.append(bytes(row['name_raw'] or b''))
		return result

	def _value_rows(self, key):
		key_offset = getattr(key, 'nk_offset', None)
		if key_offset is None:
			return []
		if key_offset not in self._value_rows_cache:
			self._value_rows_cache[key_offset] = self.catalog.conn.execute(
				'SELECT * FROM registry_values WHERE key_offset=? ORDER BY ordinal',
				(key_offset,)
			).fetchall()
		return self._value_rows_cache[key_offset]

	def get_value(self, value_path, throw=True, key=None):
		self._ensure_setup()
		if self.backend is not None:
			return self.backend.get_value(value_path, throw, key)

		if key is None:
			if '\t' in value_path:
				key_path, value_name = value_path.split('\t', 1)
			else:
				key_path = ntpath.dirname(value_path)
				value_name = ntpath.basename(value_path)
			key = self.find_key(key_path, throw)
		else:
			value_name = value_path

		if key is None:
			return None
		key_offset = getattr(key, 'nk_offset', None)
		if not key_offset or getattr(key, 'value_cnt', 0) <= 0:
			return None

		rows = self._value_rows(key)
		for row in rows:
			if row['flag'] == 0:
				if value_name == 'default':
					return format_registry_value(row['type_raw'], row['data_raw'])
				continue
			stored_name = bytes(row['name_raw'] or b'')
			try:
				matched = stored_name.decode('utf-8') == value_name
			except UnicodeDecodeError:
				matched = False
			if not matched:
				try:
					matched = stored_name.decode('utf-16-le').rstrip('\x00') == value_name
				except Exception:
					matched = False
			if matched:
				return format_registry_value(row['type_raw'], row['data_raw'])

		if throw:
			raise Exception('Could not find %s' % value_path)
		return None

	def get_class(self, key_path, throw=True):
		self._ensure_setup()
		if self.backend is not None:
			return self.backend.get_class(key_path, throw)
		key = self.find_key(key_path, throw)
		if key is None or not getattr(key, 'offset_classname', 0) or not getattr(key, 'class_name_length', 0):
			return None
		raw = getattr(key, 'class_raw', None)
		if raw is None:
			try:
				self.reader.seek(DATA_BASE_OFFSET + key.offset_classname + 4)
				raw = self.reader.read(key.class_name_length)
			except Exception:
				return None
		return bytes(raw).decode('utf-16-le', errors='replace')

	def get_sd(self, key):
		self._ensure_setup()
		if self.backend is not None:
			return self.backend.get_sd(key)
		if key is None or not getattr(key, 'offset_sk', 0):
			return None
		return NTRegistryCell.load_data_from_offset(self.reader, key.offset_sk, True, False).sd

	def walk(self, path, depth=-1):
		depth -= 1
		if depth == 0:
			return
		for key_name in self.enum_key(path):
			if path == '':
				next_path = key_name
			else:
				next_path = path + '\\' + key_name
			yield next_path
			for child_path in self.walk(next_path, depth):
				yield child_path

	def search(self, pattern, in_keys=True, in_valuenames=True, in_values=True):
		for key_path in self.walk('', -1):
			if in_keys and pattern.find(key_path) != -1:
				yield key_path
			if not in_valuenames and not in_values:
				continue
			key = self.find_key(key_path)
			for value_name in self.list_values(key):
				value_name_text = value_name.decode('utf-8', errors='replace')
				value_path = key_path + '\\' + value_name_text
				if in_valuenames and pattern.find(value_name_text) != -1:
					yield value_path
				if not in_values:
					continue
				value_type, value = self.get_value(value_name_text, key=key)
				if value_type == REGTYPE.REG_UNKNOWN and value is not None and pattern.encode('utf-8', errors='ignore') in bytes(value):
					yield value_path
				elif value_type == REGTYPE.REG_MULTI_SZ:
					for item in value or []:
						if pattern in str(item):
							yield value_path
							break
				else:
					text = value.hex() if isinstance(value, bytes) else str(value)
					if pattern in text:
						yield value_path
