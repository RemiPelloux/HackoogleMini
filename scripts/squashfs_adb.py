"""Bounded, read-only check for conventional ADB names in a SquashFS 4.0 image.

Only directory metadata is interpreted; file contents and symlink targets are
never read. This cannot establish whether debugging is enabled or authorized.
"""
import struct
import zlib

SUPER = struct.Struct('<5I6H8Q')
BLOCK = 8192
MAX_DIRECTORY = 2 * 1024 * 1024
MAX_ENTRIES = 100_000


class SquashFS:
    def __init__(self, stream):
        self.stream = stream
        stream.seek(0, 2)
        size = stream.tell()
        stream.seek(0)
        raw = stream.read(SUPER.size)
        if len(raw) != SUPER.size:
            raise ValueError('Truncated SquashFS superblock')
        (magic, inodes, _, block_size, _, compression, block_log, _, _, major,
         minor, root, used, _, _, inode_start, directory_start, *_) = SUPER.unpack(raw)
        if (magic != 0x73717368 or (major, minor) != (4, 0) or compression != 1 or
                not 12 <= block_log <= 20 or block_size != 1 << block_log or
                not 1 <= inodes <= MAX_ENTRIES or
                not SUPER.size <= inode_start < directory_start < used <= size):
            raise ValueError('Unsupported or invalid gzip SquashFS 4.0 image')
        self.inode_start = inode_start
        self.directory_start = directory_start
        self.used = used
        self.root = (root >> 16, root & 0xffff)
        self._cache = {}

    def _block(self, position, end):
        key = (position, end)
        if key in self._cache:
            return self._cache[key]
        if position < 0 or position + 2 > end:
            raise ValueError('Metadata block outside table')
        self.stream.seek(position)
        raw = self.stream.read(2)
        if len(raw) != 2:
            raise ValueError('Truncated metadata block header')
        value, = struct.unpack('<H', raw)
        size = value & 0x7fff
        if not 1 <= size <= BLOCK or position + 2 + size > end:
            raise ValueError('Invalid metadata block size')
        data = self.stream.read(size)
        if len(data) != size:
            raise ValueError('Truncated metadata block')
        if not value & 0x8000:
            decoder = zlib.decompressobj()
            data = decoder.decompress(data, BLOCK + 1)
            if (not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or
                    len(data) > BLOCK):
                raise ValueError('Invalid compressed metadata block')
        if not data:
            raise ValueError('Empty metadata block')
        result = data, position + 2 + size
        if len(self._cache) >= 128:
            self._cache.pop(next(iter(self._cache)))
        self._cache[key] = result
        return result

    def _read(self, table, end, block, offset, length):
        if block < 0 or not 0 <= offset < BLOCK or not 0 <= length <= MAX_DIRECTORY:
            raise ValueError('Invalid metadata reference')
        position = table + block
        result = bytearray()
        while length:
            data, position = self._block(position, end)
            if offset >= len(data):
                raise ValueError('Metadata offset outside block')
            part = data[offset:offset + length]
            result.extend(part)
            length -= len(part)
            offset = 0
        return bytes(result)

    def _directory(self, reference):
        block, offset = reference
        read = lambda size: self._read(self.inode_start, self.directory_start, block, offset, size)
        kind, = struct.unpack_from('<H', read(16))
        if kind == 1:
            start, _, size, offset, _ = struct.unpack_from('<IIHHI', read(32), 16)
        elif kind == 8:
            _, size, start, _, _, offset, _ = struct.unpack_from('<IIIIHHI', read(40), 16)
        else:
            raise ValueError('Directory reference is not a directory inode')
        if not 3 <= size <= MAX_DIRECTORY:
            raise ValueError('Invalid directory size')
        raw = self._read(self.directory_start, self.used, start, offset, size - 3)
        position = 0
        while position < len(raw):
            if len(raw) - position < 12:
                raise ValueError('Truncated directory header')
            count, inode_block, _ = struct.unpack_from('<III', raw, position)
            position += 12
            if count >= 256:
                raise ValueError('Invalid directory entry count')
            for _ in range(count + 1):
                if len(raw) - position < 8:
                    raise ValueError('Truncated directory entry')
                inode_offset, _, kind, size = struct.unpack_from('<HhHH', raw, position)
                position += 8
                size += 1
                if size > 256 or size > len(raw) - position:
                    raise ValueError('Invalid directory name length')
                name = raw[position:position + size]
                position += size
                if name in (b'.', b'..') or b'/' in name or b'\0' in name:
                    raise ValueError('Invalid directory name')
                yield name, kind, (inode_block, inode_offset)

    def adb_presence(self):
        counts = {'adbd_regular_entries': 0, 'adbd_symlink_entries': 0,
                  'adb_regular_entries': 0, 'adb_symlink_entries': 0}
        stack = [self.root]
        seen = set()
        entries = 0
        while stack:
            reference = stack.pop()
            if reference in seen:
                raise ValueError('Repeated directory inode reference')
            seen.add(reference)
            for name, kind, inode in self._directory(reference):
                entries += 1
                if entries > MAX_ENTRIES:
                    raise ValueError('Directory traversal limit exceeded')
                if kind in (1, 8):
                    stack.append(inode)
                elif name in (b'adb', b'adbd'):
                    category = 'regular' if kind in (2, 9) else 'symlink' if kind in (3, 10) else None
                    if category:
                        counts[f'{name.decode("ascii")}_{category}_entries'] += 1
        return {**counts, 'directory_entries_examined': entries,
                'scope': 'names in system image only; no file contents or runtime state inspected'}
