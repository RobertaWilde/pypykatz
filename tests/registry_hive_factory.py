import struct

from aiowinreg.filestruct.nk import NKFlag
from aiowinreg.filestruct.vk import REGTYPE


HBIN_CAPACITY = 4096
DATA_BASE_OFFSET = 4096


class ValueSpec(object):
	def __init__(self, name, value_type=REGTYPE.REG_BINARY.value, data=b''):
		self.name = name
		self.value_type = value_type
		self.data = data


class KeySpec(object):
	def __init__(self, name, values=None, children=None, class_data=None, root=False, ascii_name=True):
		self.name = name
		self.values = values or []
		self.children = children or []
		self.class_data = class_data
		self.root = root
		self.ascii_name = ascii_name


class HiveImageBuilder(object):
	def __init__(self, hbin_capacity=HBIN_CAPACITY):
		self.hbin_capacity = hbin_capacity
		self.hbins = [bytearray(hbin_capacity)]
		self.cursor = 32
		self.cursors = [32]
		self._write_hbin_header(0)

	def _write_hbin_header(self, index):
		hbin = self.hbins[index]
		struct.pack_into('<4sIII16s', hbin, 0, b'hbin', index * self.hbin_capacity, self.hbin_capacity, self.hbin_capacity, b'\x00' * 16)
		struct.pack_into('<I', hbin, 0x1C, self.hbin_capacity)

	def _new_hbin(self):
		self.hbins.append(bytearray(self.hbin_capacity))
		self.cursor = 32
		self.cursors.append(32)
		self._write_hbin_header(len(self.hbins) - 1)

	def allocate(self, payload):
		total_size = (4 + len(payload) + 7) // 8 * 8
		if self.cursor + total_size > self.hbin_capacity:
			self._new_hbin()
		hbin_index = len(self.hbins) - 1
		offset = hbin_index * self.hbin_capacity + self.cursor
		hbin = self.hbins[hbin_index]
		struct.pack_into('<i', hbin, self.cursor, -total_size)
		hbin[self.cursor + 4:self.cursor + 4 + len(payload)] = payload
		self.cursor += total_size
		self.cursors[-1] = self.cursor
		return offset

	def finalize(self):
		for index, hbin in enumerate(self.hbins):
			struct.pack_into('<I', hbin, 4, index * self.hbin_capacity)
			struct.pack_into('<I', hbin, 8, self.hbin_capacity)
			struct.pack_into('<I', hbin, 12, self.hbin_capacity)
			struct.pack_into('<I', hbin, 0x1C, self.hbin_capacity)
			end = self.cursors[index]
			slack = self.hbin_capacity - end
			if slack >= 8:
				struct.pack_into('<i', hbin, end, slack)
		return b''.join(bytes(hbin) for hbin in self.hbins)

	def patch_u32(self, data_offset, value):
		hbin_index = data_offset // self.hbin_capacity
		offset_in_hbin = data_offset % self.hbin_capacity
		struct.pack_into('<I', self.hbins[hbin_index], offset_in_hbin, value)

	def _build_value(self, value):
		if value.name is None:
			name_bytes = b''
			flag = 0
		else:
			name_bytes = value.name.encode('ascii')
			flag = 1

		data = bytes(value.data or b'')
		if len(data) < 5:
			data_length = len(data)
			data_offset = int.from_bytes(data.ljust(4, b'\x00')[:4], 'little')
		else:
			data_length = len(data)
			data_offset = self.allocate(data)

		payload = b'vk'
		payload += struct.pack('<H', len(name_bytes))
		payload += struct.pack('<i', data_length)
		payload += struct.pack('<I', data_offset)
		payload += struct.pack('<I', value.value_type)
		payload += struct.pack('<H', flag)
		payload += struct.pack('<H', 0)
		payload += name_bytes
		return self.allocate(payload)

	def build_key(self, key_spec, parent_offset=0):
		child_offsets = []
		for child in key_spec.children:
			child_offsets.append(self.build_key(child, 0))

		value_offsets = [self._build_value(value) for value in key_spec.values]
		value_list_offset = 0
		if value_offsets:
			value_list_payload = b''.join(struct.pack('<i', offset) for offset in value_offsets)
			value_list_offset = self.allocate(value_list_payload)

		lf_offset = 0
		if key_spec.children:
			hash_records = b''
			for child, child_offset in zip(key_spec.children, child_offsets):
				hash_data = child.name.encode('ascii')[:4].ljust(4, b'\x00')
				hash_records += struct.pack('<I', child_offset) + hash_data
			lf_payload = b'lf' + struct.pack('<H', len(key_spec.children)) + hash_records
			lf_offset = self.allocate(lf_payload)

		class_offset = 0
		class_bytes = bytes(key_spec.class_data or b'')
		if class_bytes:
			class_offset = self.allocate(class_bytes)

		if key_spec.ascii_name:
			name_bytes = key_spec.name.encode('ascii')
			flags = int(NKFlag.ASCII_NAME)
		else:
			name_bytes = key_spec.name.encode('utf-16-le')
			flags = 0
		if key_spec.root:
			flags |= int(NKFlag.ROOT)

		nk = bytearray(76)
		nk[0:2] = b'nk'
		struct.pack_into('<H', nk, 2, flags)
		nk[4:12] = struct.pack('<Q', 133000000000000000)
		fields = {
			0x0C: 0,
			0x10: parent_offset if parent_offset else 0xFFFFFFFF,
			0x14: len(key_spec.children),
			0x18: len(key_spec.children),
			0x1C: lf_offset if lf_offset else 0xFFFFFFFF,
			0x20: 0,
			0x24: len(key_spec.values),
			0x28: value_list_offset if value_list_offset else 0xFFFFFFFF,
			0x2C: 0xFFFFFFFF,
			0x30: class_offset if class_offset else 0xFFFFFFFF,
			0x34: 0,
			0x38: len(class_bytes),
			0x3C: max((len(value.name or '') for value in key_spec.values), default=0),
			0x40: 0,
			0x44: 0,
		}
		for offset, value in fields.items():
			struct.pack_into('<I', nk, offset, value)
		struct.pack_into('<H', nk, 0x48, len(name_bytes))
		struct.pack_into('<H', nk, 0x4A, len(class_bytes))
		nk_offset = self.allocate(bytes(nk) + name_bytes)
		for child_offset in child_offsets:
			self.patch_u32(child_offset + 4 + 0x10, nk_offset)
		return nk_offset


def write_hive(path, key_spec, sequence=1, hbin_capacity=HBIN_CAPACITY):
	builder = HiveImageBuilder(hbin_capacity=hbin_capacity)
	root_offset = builder.build_key(key_spec)
	data = builder.finalize()

	header = bytearray(DATA_BASE_OFFSET)
	header[0:4] = b'regf'
	struct.pack_into('<I', header, 4, sequence)
	struct.pack_into('<I', header, 8, sequence)
	struct.pack_into('<Q', header, 12, 133000000000000000)
	struct.pack_into('<I', header, 20, 1)
	struct.pack_into('<I', header, 24, 3)
	struct.pack_into('<I', header, 28, 0)
	struct.pack_into('<I', header, 32, 1)
	struct.pack_into('<I', header, 0x24, root_offset)
	struct.pack_into('<I', header, 0x28, len(data))
	struct.pack_into('<I', header, 0x2C, 1)
	volume_name = b'\\DEVICE\\HARDDISKVOLUME\\PYPYKATZ-INCREMENTAL'
	header[0x30:0x30 + min(64, len(volume_name))] = volume_name[:64]

	checksum = 0
	for offset in range(0, 0x1FC, 4):
		checksum ^= struct.unpack_from('<I', header, offset)[0]
	struct.pack_into('<I', header, 0x1FC, checksum)

	with open(path, 'wb') as handle:
		handle.write(header)
		handle.write(data)
	return path


def make_benchmark_spec(seed=1, group_count=4, keys_per_group=25, values_per_key=4, payload_size=256, generation=1, extra_groups=0, add_extra_key=False):
	groups = []
	total_groups = group_count + extra_groups
	for group_index in range(total_groups):
		keys = []
		for key_index in range(keys_per_group):
			default_text = 'benchmark-default-%d-%d-%d' % (seed, generation, key_index)
			values = [ValueSpec(None, REGTYPE.REG_SZ.value, default_text.encode('utf-16-le'))]
			for value_index in range(values_per_key):
				prefix = struct.pack('<QQIIII', seed, generation, group_index, key_index, value_index, payload_size)
				label = ('pypykatz-incremental-hive-%d-%d-%d-%d-%d' % (seed, generation, group_index, key_index, value_index)).encode()
				payload = (prefix + label)
				payload = (payload * (payload_size // len(payload) + 1))[:payload_size]
				values.append(ValueSpec('Bin%04d' % value_index, REGTYPE.REG_BINARY.value, payload))
			values.append(ValueSpec('Dword', REGTYPE.REG_DWORD.value, struct.pack('<I', (seed * 1000000 + group_index * 1000 + key_index + generation) & 0xFFFFFFFF)))
			values.append(ValueSpec('String', REGTYPE.REG_SZ.value, ('BenchString-%d-%d-%d-%d' % (seed, generation, group_index, key_index)).encode('utf-16-le')))
			keys.append(KeySpec('Key%06d' % key_index, values=values))
		if add_extra_key and group_index == group_count - 1 and extra_groups == 0:
			key_index = 999999
			extra_default_text = 'benchmark-default-%d-%d-%d' % (seed, generation, key_index)
			values = [ValueSpec(None, REGTYPE.REG_SZ.value, extra_default_text.encode('utf-16-le'))]
			for value_index in range(values_per_key):
				prefix = struct.pack('<QQIIII', seed, generation, group_index, key_index, value_index, payload_size)
				label = ('pypykatz-incremental-hive-%d-%d-%d-%d-%d' % (seed, generation, group_index, key_index, value_index)).encode()
				payload = (prefix + label)
				payload = (payload * (payload_size // len(payload) + 1))[:payload_size]
				values.append(ValueSpec('Bin%04d' % value_index, REGTYPE.REG_BINARY.value, payload))
			values.append(ValueSpec('Dword', REGTYPE.REG_DWORD.value, struct.pack('<I', (seed * 1000000 + group_index * 1000 + key_index + generation) & 0xFFFFFFFF)))
			values.append(ValueSpec('String', REGTYPE.REG_SZ.value, ('BenchString-%d-%d-%d-%d' % (seed, generation, group_index, key_index)).encode('utf-16-le')))
			keys.append(KeySpec('Key999999', values=values))
		groups.append(KeySpec('Group%04d' % group_index, children=keys))
	bench = KeySpec('BENCH', children=groups)
	return KeySpec('ROOT', children=[bench], root=True)


def make_system_like_spec():
	boot_classes = [
		KeySpec('JD', class_data='00112233'.encode('utf-16-le')),
		KeySpec('Skew1', class_data='44556677'.encode('utf-16-le')),
		KeySpec('GBG', class_data='8899aabb'.encode('utf-16-le')),
		KeySpec('Data', class_data='ccddeeff'.encode('utf-16-le')),
	]
	lsa = KeySpec('Lsa', children=boot_classes)
	control = KeySpec('Control', children=[lsa])
	control_set = KeySpec('ControlSet001', children=[control])
	current = KeySpec('Select', values=[ValueSpec('Current', REGTYPE.REG_DWORD.value, struct.pack('<I', 1))])
	computer_name_value = ValueSpec('ComputerName', REGTYPE.REG_SZ.value, 'TESTHOST'.encode('utf-16-le'))
	computer_name_inner = KeySpec('ComputerName', values=[computer_name_value])
	computer_name_outer = KeySpec('ComputerName', children=[computer_name_inner])
	control.children.append(computer_name_outer)
	return KeySpec('ROOT', children=[current, control_set], root=True)


def build_benchmark_hive(path, **kwargs):
	spec = make_benchmark_spec(**kwargs)
	return write_hive(path, spec, sequence=int(kwargs.get('generation', 1)))


def build_system_like_hive(path):
	return write_hive(path, make_system_like_spec(), sequence=1, hbin_capacity=4096)
