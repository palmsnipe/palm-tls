#!/usr/bin/env python3
"""Check host C or the extracted ARM image against independent crypto oracles."""
import argparse
import base64
import ctypes
import hashlib
import hmac
import itertools
import json
import random
import struct
import subprocess
from pathlib import Path

HEADER, DIGITS = 4, 528
LEFT, RIGHT, OUTPUT = 4, 532, 1060
REQUEST_SIZE, SUCCESS, ERROR = 1588, 256, 0xffffffff
P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


class Host:
    def __init__(self, path):
        self.library = ctypes.CDLL(str(path.resolve()))
        self.entry = self.library.PalmTlsArmletEntry
        self.entry.argtypes = [ctypes.c_void_p] * 3
        self.entry.restype = ctypes.c_uint32
        self.inverse = self.library.PalmTlsArmletTestInverse
        self.inverse.argtypes = [ctypes.c_void_p] * 2
        self.inverse.restype = None
        self.doubling_field = self.library.PalmTlsArmletTestDoublingField
        self.doubling_field.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
        self.doubling_field.restype = None

    def invoke(self, request, skew=0):
        storage = bytearray(skew) + request
        buffer = (ctypes.c_ubyte * len(storage)).from_buffer(storage)
        result = self.entry(None, ctypes.addressof(buffer) + skew, None)
        request[:] = storage[skew:]
        return result


class Arm:
    CODE, DATA, STACK, STOP = 0x100000, 0x200000, 0x300000, 0x400000

    def __init__(self, path, cpu):
        import unicorn as uc
        from unicorn import arm_const as regs
        self.regs = regs
        self.machine = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM | uc.UC_MODE_LITTLE_ENDIAN)
        model = {'ti925t': regs.UC_CPU_ARM_TI925T,
                 'pxa255': regs.UC_CPU_ARM_PXA255,
                 'pxa270': regs.UC_CPU_ARM_PXA270}[cpu]
        self.machine.ctl_set_cpu_model(model)
        # Reserve space for independent 64 KiB record, output and AAD buffers.
        for address, length in [(self.CODE, 0x10000), (self.DATA, 0x40000),
                                (self.STACK, 0x10000), (self.STOP, 0x1000)]:
            self.machine.mem_map(address, length)
        # Verify that the selected model really distinguishes the old ISA:
        # CLZ r0,r0 is unavailable on TI925T and available on both XScale models.
        self.machine.mem_write(self.CODE, bytes.fromhex('100f6fe1'))
        try:
            self.machine.emu_start(self.CODE, self.CODE + 4, count=1)
        except uc.UcError as error:
            if cpu != 'ti925t' or error.errno != uc.UC_ERR_INSN_INVALID:
                raise
        else:
            if cpu == 'ti925t':
                raise RuntimeError('CPU model failed the ARMv4T negative instruction probe')
        image = path.read_bytes()
        if len(image) > 0x10000:
            raise ValueError('ARM image exceeds test code mapping')
        self.machine.mem_write(self.CODE, image)
        self.machine.ctl_remove_cache(self.CODE, self.CODE + 0x10000)

    def invoke(self, request, skew=0):
        machine, regs = self.machine, self.regs
        machine.mem_write(self.DATA + skew, bytes(request))
        for register, value in [(regs.UC_ARM_REG_R0, 0), (regs.UC_ARM_REG_R1, self.DATA + skew),
                                (regs.UC_ARM_REG_R2, 0), (regs.UC_ARM_REG_SP, self.STACK + 0x10000),
                                (regs.UC_ARM_REG_LR, self.STOP)]:
            machine.reg_write(register, value)
        machine.emu_start(self.CODE, self.STOP, timeout=10_000_000, count=50_000_000)
        if machine.reg_read(regs.UC_ARM_REG_PC) != self.STOP:
            raise RuntimeError('ARMlet did not return within the execution limit')
        request[:] = machine.mem_read(self.DATA + skew, len(request))
        return machine.reg_read(regs.UC_ARM_REG_R0)


def integer(value):
    return value.to_bytes(32, 'big')


def point(value):
    return integer(value[0]) + integer(value[1])


def add(a, b):
    if a is None: return b
    if b is None: return a
    x, y = a
    u, v = b
    if x == u and (y + v) % P == 0: return None
    slope = ((3 * x * x - 3) * pow(2 * y, -1, P) if a == b else
             (v - y) * pow(u - x, -1, P)) % P
    result_x = (slope * slope - x - u) % P
    return result_x, (slope * (x - result_x) - y) % P


def multiply(scalar, base):
    result = None
    while scalar:
        if scalar & 1: result = add(result, base)
        base = add(base, base)
        scalar >>= 1
    return result


def request(command):
    data = bytearray(REQUEST_SIZE)
    data[0], data[3] = 1, command
    return data


def sha256(backend, rng):
    iv = bytes.fromhex('6a09e667 bb67ae85 3c6ef372 a54ff53a '
                       '510e527f 9b05688c 1f83d9ab 5be0cd19')
    count = 0
    # Hit each batch size, both sides of the padding boundary and messages
    # that carry a non-IV chaining state across multiple maximum-size calls.
    sizes = [64 * n + 55 for n in range(8)] + [0, 1, 3, 56, 63, 64, 65, 504, 512, 1025]
    for size in sizes:
        message = bytes(rng.getrandbits(8) for _ in range(size))
        padded = (message + b'\x80' + bytes((55 - size) % 64) +
                  (size * 8).to_bytes(8, 'big'))
        for skew in range(4):
            state = iv
            for start in range(0, len(padded), 512):
                chunk = padded[start:start + 512]
                data = request(2)
                data[2] = len(chunk) // 64
                data[LEFT:LEFT + 32] = state
                data[RIGHT:RIGHT + len(chunk)] = chunk
                data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
                before = data[:]
                assert backend.invoke(data, skew) == SUCCESS
                state = data[OUTPUT:OUTPUT + 32]
                before[OUTPUT:OUTPUT + 32] = state
                assert data == before, (size, skew, start)
            assert state == hashlib.sha256(message).digest(), (size, skew)
            count += 1
    for blocks in (0, 9, 255):
        data = request(2)
        data[2] = blocks
        data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
        before = data[:]
        assert backend.invoke(data) == ERROR and data == before
    return count


def sha512_family(backend, rng):
    variants = (
        (hashlib.sha512, '6a09e667f3bcc908 bb67ae8584caa73b 3c6ef372fe94f82b a54ff53a5f1d36f1 '
         '510e527fade682d1 9b05688c2b3e6c1f 1f83d9abfb41bd6b 5be0cd19137e2179'),
        (hashlib.sha384, 'cbbb9d5dc1059ed8 629a292a367cd507 9159015a3070dd17 152fecd8f70e5939 '
         '67332667ffc00b31 8eb44a8768581511 db0c2e0d64f98fa7 47b5481dbefa4fa4'),
    )
    count = 0
    # Exercise both sides of the padding boundary in each block, then
    # carry the full state across requests at every batch size and alignment.
    sizes = (0, 1, 3, 111, 112, 127, 128, 129, 239, 240, 367, 368, 495, 496,
             511, 512, 513, 1025)
    for digest, initial in variants:
        for size in sizes:
            message = bytes(rng.getrandbits(8) for _ in range(size))
            padded = (message + b'\x80' + bytes((111 - size) % 128) +
                      (size * 8).to_bytes(16, 'big'))
            expected = digest(message).digest()
            batches = range(1, min(4, len(padded) // 128) + 1)
            for blocks, skew in itertools.product(batches, range(4)):
                state = bytes.fromhex(initial)
                for start in range(0, len(padded), blocks * 128):
                    chunk = padded[start:start + blocks * 128]
                    data = request(14)
                    data[2] = len(chunk) // 128
                    data[LEFT:] = b'\xa5' * (REQUEST_SIZE - LEFT)
                    data[LEFT:LEFT + 64] = state
                    data[RIGHT:RIGHT + len(chunk)] = chunk
                    before = data[:]
                    assert backend.invoke(data, skew) == SUCCESS
                    state = data[OUTPUT:OUTPUT + 64]
                    before[OUTPUT:OUTPUT + 64] = state
                    assert data == before, (size, blocks, skew, start)
                assert state[:len(expected)] == expected, (digest.__name__, size, blocks, skew)
                count += 1
    for blocks in (0, 5, 255):
        data = request(14)
        data[2] = blocks
        data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
        before = data[:]
        assert backend.invoke(data) == ERROR and data == before
    return count


def hmac_vectors(backend, rng, command, digest, key_sizes, message_sizes):
    count = 0
    edges = [(k, n) for k in key_sizes for n in message_sizes]
    key_limit = max(key_sizes) + 1
    message_limit = max(message_sizes) + 1
    # Exercise each key and message length through both word and byte copies.
    lengths = [(n % key_limit, n % message_limit) for n in range(max(key_limit, message_limit))]
    for key_size, size in edges + lengths:
        key = bytes(rng.getrandbits(8) for _ in range(key_size))
        message = bytes(rng.getrandbits(8) for _ in range(size))
        for skew in range(4):
            data = request(command)
            data[1], data[2] = key_size, size
            data[LEFT:] = b'\xa5' * (REQUEST_SIZE - LEFT)
            data[LEFT:LEFT + key_size] = key
            data[RIGHT:RIGHT + size] = message
            expected = data[:]
            tag = hmac.digest(key, message, digest)
            expected[OUTPUT:OUTPUT + len(tag)] = tag
            assert backend.invoke(data, skew) == SUCCESS
            assert data == expected, (digest, key_size, size, skew)
            count += 1
    for key_size, size in ((key_limit, 0), (1, message_limit), (255, 255)):
        data = request(command)
        data[1], data[2] = key_size, size
        data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
        before = data[:]
        assert backend.invoke(data) == ERROR
        assert data == before
    return count


def aes_record(backend, vector, decrypt, skew, chunk, relocate=False):
    key, nonce, aad = (bytes.fromhex(vector[k]) for k in ('key', 'nonce', 'aad'))
    source = bytes.fromhex(vector['ciphertext' if decrypt else 'plaintext'])
    case = (len(key), len(aad), len(source), skew, decrypt, relocate)
    data = bytearray([0xa5]) * REQUEST_SIZE
    data[:4] = bytes([1, len(key), 0, 3])
    if relocate and len(key) == 16:
        data[1] = 0  # The original ABI spells AES-128 with a zero key length.
    data[LEFT:LEFT + 4] = bytes([0, len(aad) >> 8, len(aad) & 255, decrypt])
    data[LEFT + 4:LEFT + 4 + len(key)] = key
    data[RIGHT:RIGHT + len(nonce + aad)] = nonce + aad
    assert backend.invoke(data, skew) == SUCCESS, ('GCM start', case)

    if relocate:
        # Reject malformed commands before moving the initialized opaque state
        # to its new alignment. Every byte in the caller's request must survive.
        for key_size, command, length in ((24, 0, 0), (32, 0, 517), (32, 1, 513), (32, 3, 0)):
            bad = data.copy()
            bad[1] = key_size
            bad[LEFT:LEFT + 3] = bytes([command, length >> 8, length & 255])
            original = bytes(bad)
            assert backend.invoke(bad, (skew + 1) % 4) == ERROR, ('GCM rejection', case, command)
            assert bad == original, ('GCM rejected request changed', case, command)

    output = bytearray()
    # Non-final updates end at a block boundary, as in the production bridge.
    for offset in range(0, len(source), chunk):
        part = source[offset:offset + chunk]
        data[LEFT:LEFT + 3] = bytes([1, len(part) >> 8, len(part) & 255])
        data[RIGHT:RIGHT + len(part)] = part
        if relocate:
            skew = (skew + 1) % 4
        assert backend.invoke(data, skew) == SUCCESS, ('GCM update', case, offset)
        output.extend(data[OUTPUT:OUTPUT + len(part)])
    assert output.hex() == vector['plaintext' if decrypt else 'ciphertext'], ('GCM output', case)
    data[LEFT:LEFT + 3] = bytes([2, 0, 0])
    for _ in range(2 if relocate else 1):
        if relocate:
            skew = (skew + 1) % 4
        data[OUTPUT:OUTPUT + 16] = bytes(16)
        assert backend.invoke(data, skew) == SUCCESS, ('GCM final', case)
        assert data[OUTPUT:OUTPUT + 16].hex() == vector['tag'], ('GCM tag', case)


def aes(backend, rng):
    vectors = []
    # Cross block, chunk and AAD boundaries, including empty records and the
    # maximum AAD representable by the existing request ABI.
    for aad_size in (0, 1, 13, 16, 20, 31, 516):
        for size in (0, 1, 15, 16, 17, 31, 32, 511, 512, 513, 4096, 16384):
            make = lambda length: bytes(rng.getrandbits(8) for _ in range(length)).hex()
            for key_size in (16, 32):
                vectors.append(dict(key=make(key_size), nonce=make(12), aad=make(aad_size), plaintext=make(size)))
    expected = json.loads(subprocess.check_output(['node', str(Path(__file__).with_name('aes_oracle.mjs'))],
                                                 input=json.dumps(vectors).encode()))
    count = 0
    for index, vector in enumerate(expected):
        for decrypt in (False, True):
            skew = (index // 2) % 4
            chunk = (16, 32, 128, 512)[index // 2 % 4]
            aes_record(backend, vector, decrypt, skew, chunk)
            count += 1
            if len(vector['aad']) == 13 * 2 and len(vector['plaintext']) == 513 * 2:
                aes_record(backend, vector, decrypt, skew, 128, relocate=True)
                count += 1
    return count


def aes_whole_request(vector, base, decrypt, tag_size, src_skew, dst_skew, aad_skew, layout):
    key, nonce, aad = (bytes.fromhex(vector[k]) for k in ('key', 'nonce', 'aad'))
    source = bytes.fromhex(vector['ciphertext' if decrypt else 'plaintext'])
    src = 16 + src_skew
    if layout == 'disjoint':
        dst = ((src + len(source) + 11) & ~3) + dst_skew
    elif layout == 'in-place':
        dst = src
    elif layout == 'overlap-left':
        dst = src - 3
    elif layout == 'overlap-right':
        dst = src + 3
    else:
        raise ValueError(layout)
    header = ((max(src, dst) + len(source) + 11) & ~3) + aad_skew
    # Keep sentinels around every external span, including aliases.
    memory = bytearray([0xa5]) * (header + len(aad) + 16)
    memory[src:src + len(source)] = source
    memory[header:header + len(aad)] = aad

    data = bytearray([0xa5]) * REQUEST_SIZE
    data[:4] = bytes((1, len(key), tag_size, 17))
    data[LEFT] = decrypt
    data[LEFT + 4:LEFT + 4 + len(key)] = key
    data[LEFT + 36:LEFT + 48] = nonce
    fields = (base + src if source else 0, base + dst if source else 0, len(source),
              base + header if aad else 0, len(aad))
    data[LEFT + 48:LEFT + 68] = b''.join(value.to_bytes(4, 'big') for value in fields)
    if decrypt:
        data[LEFT + 68:LEFT + 68 + tag_size] = bytes.fromhex(vector['tag'])[:tag_size]
    return data, memory, dst


def invoke_with_memory(backend, data, skew, memory):
    if isinstance(backend, Arm):
        base = backend.DATA + 0x2000
        backend.machine.mem_write(base, bytes(memory))
        result = backend.invoke(data, skew)
        memory[:] = backend.machine.mem_read(base, len(memory))
        return result
    # Host pointers are offsets into one arena. Placing the request there too
    # lets the host oracle exercise the same rejected overlaps as the ARM image.
    request_at = ((len(memory) + 3) & ~3) + skew
    arena = memory + bytes(request_at - len(memory)) + data
    storage = (ctypes.c_ubyte * len(arena)).from_buffer(arena)
    host_base = ctypes.c_void_p.in_dll(backend.library, 'PalmTlsArmletHostMemory')
    previous = host_base.value
    try:
        host_base.value = ctypes.addressof(storage)
        result = backend.entry(None, host_base.value + request_at, None)
        memory[:] = arena[:len(memory)]
        data[:] = arena[request_at:]
        return result
    finally:
        host_base.value = previous


def sha_blocks(backend):
    """Match direct, in-place compression to the checked inline commands."""
    base = backend.DATA + 0x2000 if isinstance(backend, Arm) else 0
    cases = 0
    for size, command, limit in ((32, 2, 8), (64, 14, 4)):
        for count, skew in itertools.product(range(1, limit + 1), range(4)):
            block = 128 + skew
            length = 2 * size * count
            # Also put state inside the first or last block to check that
            # no bytes are committed until all input has been consumed.
            for state in (32 - skew, block, block + length - size - 1):
                memory = bytearray((i * 17 + count) & 255 for i in range(672))
                inline = request(command)
                inline[2] = count
                inline[LEFT:LEFT + size] = memory[state:state + size]
                inline[RIGHT:RIGHT + length] = memory[block:block + length]
                assert backend.invoke(inline, skew) == SUCCESS
                expected = memory.copy()
                expected[state:state + size] = inline[OUTPUT:OUTPUT + size]
                data = bytearray(struct.pack('>4BII', 1, size, count, 30, base + state, base + block))
                before = data.copy()
                assert invoke_with_memory(backend, data, skew, memory) == SUCCESS
                assert data == before and memory == expected, (size, count, skew, state)
                cases += 1
        for width, count, state, block in (
                (size, 0, base + 32, base + 128), (size, limit + 1, base + 32, base + 128),
                (size - 1, 1, base + 32, base + 128), (size, 1, 0, base + 128),
                (size, 1, base + 32, 0), (size, 1, 0xfffffff0, base + 128),
                (size, 1, base + 32, 0xfffffff0)):
            data = bytearray(struct.pack('>4BII', 1, width, count, 30, state, block))
            before = data.copy()
            memory = bytearray(b'\xa5' * 672)
            assert invoke_with_memory(backend, data, 0, memory) == ERROR
            assert data == before and memory == b'\xa5' * 672
    return cases


# Older benchmark modules, including the RSA probe's instruction meter,
# import the original name of this shared memory helper.
aes_whole_invoke = invoke_with_memory


def relocation_groups(backend):
    base = backend.DATA + 0x2000 if isinstance(backend, Arm) else 0
    cases = 0

    def check(bank, offsets, target=0x12340004, skew=0, bank_skew=0, list_skew=0,
              invalid=None, reserved=(0, 0)):
        nonlocal cases
        start = 16 + bank_skew
        table = ((start + len(bank) + 19) & ~3) + list_skew
        memory = bytearray(b'\xa5' * (table + 2 * len(offsets) + 16))
        memory[start:start + len(bank)] = bank
        struct.pack_into(f'>{len(offsets)}H', memory, table, *offsets)
        fields = [base + start, len(bank), base + table, len(offsets), target]
        if invalid:
            index, value = invalid
            fields[index] = value
        # This command runs before the full crypto request has been allocated.
        data = bytearray(struct.pack('>4B5I', 1, *reserved, 23, *fields))
        before = data.copy()
        expected = memory.copy()
        status = ERROR
        if not invalid and not any(reserved):
            for offset in offsets:
                if 2 * offset + 4 > len(bank):
                    break  # Earlier writes may already be in the scratch copy.
                pos = start + 2 * offset
                linked = struct.unpack_from('>I', expected, pos)[0]
                struct.pack_into('>I', expected, pos, (target + (linked & 0xffff)) & 0xffffffff)
            else:
                status = SUCCESS
        assert invoke_with_memory(backend, data, skew, memory) == status
        assert data == before and memory == expected, (fields, reserved, skew)
        cases += 1

    # Mix source-bank numbers, carry out of the low half and 32-bit wrap.
    bank = bytes.fromhex('1100fffe 5678 15000002 1300ffff')
    for skew in range(4):
        for bank_skew in range(4):
            for list_skew in range(4):
                check(bank, (5, 0, 3), (1, 0x12340004, 0xffff0002, 0xffffffff)[skew],
                      skew, bank_skew, list_skew)
        for field, value in ((0, 0), (1, 0), (1, 1), (1, 2), (1, 3), (1, 65537),
                             (1, 0xffffffff), (2, 0), (3, 0), (3, 65536),
                             (3, 0xffffffff), (4, 0)):
            check(bank, (0,), skew=skew, invalid=(field, value))
        for reserved in ((1, 0), (0, 1), (255, 255)):
            check(bank, (0,), skew=skew, reserved=reserved)
        check(bank, (6,), skew=skew)
        check(bank, (0, 6, 3), skew=skew)
        check(bank[:5], (1,), skew=skew)
        check(bank[:4], (0,), skew=skew)
    full = bank[:4] * 16384
    check(full, (0, 0x7ffe, 0x4123), bank_skew=1, list_skew=3)
    check(full[:-1], (0x7ffd,), bank_skew=3, list_skew=1)
    check(full[:-1], (0x7ffe,))
    check(full, (0x7fff,))
    check(full, (0xffff,))
    check(bank, (0,) * 65535, target=1)

    # Bank mode takes all target groups and the engine's segment table.
    # Even when a later group fails, only the preceding scratch writes
    # are allowed. Check the complete memory image around all three spans.
    def check_bank(groups, done, valid, skew, invalid=None):
        nonlocal cases
        start, table, targets = 16 + skew, 48 + skew, 96 + skew
        memory = bytearray(b'\xa5' * 144)
        memory[start:start + len(bank)] = bank
        struct.pack_into(f'>{len(groups)}H', memory, table, *groups)
        addresses = (0x12340004, 0, 0x34560008, 0, 0x23450004)
        struct.pack_into('>5I', memory, targets, *addresses)
        fields = [base + start, len(bank), base + table, len(groups), base + targets]
        if invalid:
            index, value = invalid
            fields[index] = value
        data = bytearray(struct.pack('>4B5I', 1, 2, 0, 23, *fields))
        before, expected = data.copy(), memory.copy()
        for target, offset in done:
            pos = start + offset * 2
            linked = struct.unpack_from('>I', expected, pos)[0]
            struct.pack_into('>I', expected, pos, addresses[target] + (linked & 0xffff))
        assert invoke_with_memory(backend, data, skew, memory) == (SUCCESS if valid else ERROR)
        assert data == before and memory == expected, (groups, skew)
        cases += 1

    for skew in range(4):
        first = (0, 1, 0)
        check_bank(first + (4, 2, 3, 5), [(0, 0), (4, 3), (4, 5)], True, skew)
        check_bank((2, 1, 0), [(2, 0)], True, skew)
        check_bank((), [], False, skew)
        for tail in ((0,), (0, 0), (1, 1, 3), (5, 1, 3), (0, 2, 3), (0, 1, 6)):
            check_bank(first + tail, [(0, 0)], False, skew)
        for field in ((0, 0xffffffff), (2, 0xfffffffc), (4, 0), (4, 0xfffffff0)):
            check_bank(first, [], False, skew, field)

    if isinstance(backend, Arm):
        # Put each external span against the unmapped page in turn.
        end = backend.DATA + 0x40000
        for scratch, table in ((end - 4, end - 6), (end - 6, end - 2)):
            backend.machine.mem_write(scratch, bank[:4])
            backend.machine.mem_write(table, b'\0\0')
            data = bytearray(struct.pack('>4B5I', 1, 0, 0, 23, scratch, 4, table, 1, 3))
            assert backend.invoke(data) == SUCCESS
            assert backend.machine.mem_read(scratch, 4) == bytes.fromhex('00010001')
            assert backend.machine.mem_read(table, 2) == b'\0\0'
            cases += 1
    return cases


def der_header(tag, size):
    if size < 128:
        return bytes([tag, size])
    if size < 256:
        return bytes([tag, 0x81, size])
    return struct.pack('>BBH', tag, 0x82, size)


def x509_layout(backend):
    # x509CertASN from the linked 68K TLS 1.3 engine (WC_RSA_PSS enabled).
    # Each four-byte item is depth, tag, constructed/header flags, optional.
    template = bytes.fromhex('''
        0010c000 0110c000 0280c001 03020000 02020000 0210c000 03060000 03050002
        03108002 02108000 0210c000 03170002 03180002 03170003 03180003 02108000
        0210c000 0310c000 04060000 04050002 04060002 04108002 03030000 02810001
        02820001 0283c001 03108000 0110c000 02060000 02050002 02108002 01030000
    ''')
    base = backend.DATA + 0x2000 if isinstance(backend, Arm) else 0
    count = 0

    # Record the expected spans while encoding, independently of the scanner.
    # Missing optional items retain their cursor. Unvisited choice siblings
    # have no record and must come back entirely zero, even on reused scratch.
    def missing(*rows):
        return b'', {i: (0, 0, 0) for i in rows}

    def item(row, tag, *children):
        body = b''.join(part if isinstance(part, bytes) else part[0] for part in children)
        n = len(body)
        header = der_header(tag, n)
        pos = len(header)
        spans = {row: (0, pos, n)}
        for part in children:
            if isinstance(part, bytes):
                pos += len(part)
                continue
            for i, (off, start, size) in part[1].items():
                spans[i] = pos + off, pos + start if start else 0, size
            pos += len(part[0])
        return header + body, spans

    def certificate(name_size, rsa=False, before=(0x17, b'200101000000Z'),
                    after=(0x18, b'20500101000000Z')):
        # Opaque field bodies are intentional. Value validation belongs to wolfSSL.
        def algorithm(i):
            params = item(i + 2, 5, b'') if rsa else missing(i + 2, i + 3)
            return item(i, 0x30, item(i + 1, 6, b'\x2a\x03\x04'), params)

        def date(row, field):
            if field[0] == 0x17:
                return (item(row, *field),)
            return missing(row), item(row + 1, *field)

        version = missing(2, 3) if rsa else item(2, 0xa0, item(3, 2, b'\x02'))
        validity = item(10, 0x30, *date(11, before), *date(13, after))
        params = (item(19, 5),) if rsa else (missing(19), item(20, 6, b'\x2a\x03\x05'))
        spki = item(16, 0x30, item(17, 0x30, item(18, 6, b'\x2a\x03\x04'), *params),
                    item(22, 3, b'\x00\xff'))
        extras = (item(23, 0x81, b'a'), item(24, 0x82, b'b'), missing(25, 26)) if rsa else (
            missing(23, 24), item(25, 0xa3, item(26, 0x30, b'ext')))
        tbs = item(1, 0x30, version, item(4, 2, b'\x01'), algorithm(5), item(9, 0x30),
                   validity, item(15, 0x30, bytes(name_size)), spki, *extras)
        return item(0, 0x30, tbs, algorithm(27), item(31, 3, b'\x00\xff'))

    def check(der, spans=None, skew=0, start=0, reserved=(0, 0), override=None,
              clock=None, valid=True):
        nonlocal count
        src, table = 160 + skew, 8 + (3 - skew)
        memory = bytearray(b'\xa5' * (src + start) + der + b'\xa5' * 16)
        memory[table:table + len(template)] = template
        data = request(25 if clock is None else 28)
        data[1:3] = bytes(reserved)
        struct.pack_into('>4I', data, LEFT, base + src, start + len(der), start, base + table)
        if clock is not None:
            struct.pack_into('>9h', data, LEFT + 16, *clock)
        if override is not None:
            index, value = override
            struct.pack_into('>I', data, LEFT + 4 * index, value)
        data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
        before, expected = memory.copy(), data.copy()
        status = invoke_with_memory(backend, data, skew, memory)
        assert memory == before and data[:OUTPUT] == expected[:OUTPUT]
        end = OUTPUT + (384 if clock is None else 388)
        assert data[end:] == expected[end:]
        if spans is None:
            assert status == ERROR, (len(der), skew, reserved)
        else:
            assert status == SUCCESS, (len(der), skew, start)
            expected[OUTPUT:OUTPUT + 384] = bytes(384)
            for i, (off, pos, size) in spans.items():
                struct.pack_into('>3I', expected, OUTPUT + 12 * i,
                                 start + off, start + pos if pos else 0, size)
            if clock is not None:
                struct.pack_into('>I', expected, OUTPUT + 384, valid)
            assert data == expected, (len(der), skew, start, clock, valid)
        count += 1

    for size, rsa, skew in itertools.product((0, 127, 128, 255, 256), (False, True), range(4)):
        check(*certificate(size, rsa), skew=skew, start=(skew + size) % 4)
    der, spans = certificate(256)
    # A caller can parse a slice of a larger buffer. The outer sequence
    # determines the next index. wolfSSL decides whether to allow a suffix.
    check(der + b'after', spans, skew=1, start=5)
    for override in ((0, 0), (0, 0xfffffffe), (2, len(der)), (2, len(der) + 1),
                     (3, 0), (3, 0xfffffffe)):
        check(der, override=override)
    for n in range(len(der)):
        check(der[:n], skew=n % 4)
    for reserved in ((1, 0), (0, 1)):
        check(der, reserved=reserved)
    # Invalid tag or constructed bit, child too short or too long for its
    # container, and indefinite, nonminimal or oversized length encodings.
    for row in (0, 1, 3, 4, 6, 9, 10, 11, 14, 15, 16, 22, 26, 31):
        offset, content, _ = spans[row]
        check(der[:offset] + bytes([der[offset] ^ 0x20]) + der[offset + 1:])
        check(der[:content - 1] + bytes([der[content - 1] ^ 1]) + der[content:])
    # Make the outer length the only defect. Each body still contains the
    # full set of correctly sized children.
    for size in (0, 128, 256):
        der, spans = certificate(size)
        _, pos, n = spans[0]
        body = der[pos:]
        check(b'\x30\x80' + body + b'\0\0')
        check(bytes([0x30, 0x80 + pos - 1]) + n.to_bytes(pos - 1, 'big') + body)
    overhead = spans[0][2] - size
    check(*certificate(32767 - overhead))
    check(certificate(32768 - overhead)[0])
    layouts = count
    cached = x509_dates(backend, certificate, check)
    return layouts, count - layouts, cached


def x509_dates(backend, certificate, layout):
    base = backend.DATA + 0x2000 if isinstance(backend, Arm) else 0
    now = (20, 45, 19, 31, 0, 124, 3, 30, 0)
    early = (0x17, b'500101000000Z')
    late = (0x18, b'20991231235959Z')
    count = 0

    def tlv(tag, body):
        return der_header(tag, len(body)) + body

    def cached(entries, valid, clock=now, skew=0, reserved=(0, 0), link=0, head=None):
        nonlocal count
        # Non-contiguous PalmAnchorDates nodes with changing alignment.
        src, stride = 8 + skew, 83
        memory = bytearray(b'\xa5' * (src + stride * len(entries) + 16))
        for i, (before, after) in enumerate(entries):
            pos = src + i * stride
            nxt = base + pos + stride if i + 1 < len(entries) else link
            struct.pack_into('>I36s36sHH', memory, pos, nxt, before.ljust(36, b'\xa5'),
                             after.ljust(36, b'\xa5'), len(before), len(after))
        data = request(29)
        data[1:3] = bytes(reserved)
        struct.pack_into('>I9h', data, LEFT, base + src if head is None else head, *clock)
        data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
        original = data + memory
        status = invoke_with_memory(backend, data, skew, memory)
        assert data + memory == original
        assert status == (SUCCESS if valid else ERROR), (len(entries), clock, skew, valid)
        count += 1

    def check(before, after, valid, clock=now, skew=0):
        # The fused decode keeps its layout on date fallback. A cache hit
        # requires every anchor to pass, with no writes to the linked list.
        layout(*certificate(128, before=before, after=after), clock=clock,
               valid=valid, skew=skew, start=(skew + 1) % 4)
        cached([(tlv(*before), tlv(*after))], valid, clock, skew)

    # Inclusive endpoints, all four date tag pairs, and the UTCTime pivot.
    utc = (0x17, b'240131194520Z')
    general = (0x18, b'20240131194520Z')
    for before, after, skew in itertools.product((utc, general), (utc, general), range(4)):
        check(before, after, True, skew=skew)
    check(early, (0x17, b'491231235959Z'), True)
    check((0x17, b'491231235959Z'), late, False)
    check(early, (0x17, b'500101000000Z'), False)
    check((0x17, b'991231235959Z'), (0x17, b'000101000000Z'), True,
          (0, 0, 0, 1, 0, 100, 6, 0, 0))
    check((0x17, b'240131194521Z'), late, False)
    check(early, (0x18, b'20240131194519Z'), False)
    check(late, early, False)
    check(early, late, True, (0, 0, 0, 1, 0, 70, 0, 0, 0))
    check(early, late, True, (59, 59, 23, 31, 11, 199, 6, 365, 0))
    for sec in (60, 61):
        check(early, late, True, (sec, *now[1:]))
    for i, (lo, hi) in enumerate(((0, 61), (0, 59), (0, 23), (1, 31), (0, 11),
                                  (70, 199), (0, 6), (0, 365))):
        for bad in (lo - 1, hi + 1):
            check(early, late, False, now[:i] + (bad,) + now[i + 1:])

    # Each malformed date is on the correct side of the current year so
    # a year-only shortcut would incorrectly return a positive result.
    for body in (b'', b'01010000Z', b'0101000000', b'0101000000z', b'0101000000+0000',
                 b'0101000000.0Z', b'01010000a0Z', b'0001000000Z', b'1301000000Z',
                 b'0100000000Z', b'0132000000Z', b'0101240000Z', b'0101006000Z',
                 b'0101000060Z'):
        check((0x17, b'20' + body), late, False)
        check(early, (0x18, b'2050' + body), False)
    check((0x17, general[1]), late, False)
    check(early, (0x18, utc[1]), False)

    # Neither the optional century nor any pair in the common suffix
    # may contain a non-digit, even if the year alone would pass.
    for bad in (b'/', b':', b'\xff'):
        for tag, stamp in (early, late):
            for i in range(len(stamp) - 1):
                invalid = (tag, stamp[:i] + bad + stamp[i + 1:])
                if tag == 0x17:
                    check(invalid, late, False, skew=i % 4)
                else:
                    check(early, invalid, False, skew=i % 4)

    der, _ = certificate(0)
    layout(der[:-1], clock=now)
    good = tlv(*early), tlv(*late)
    expired = tlv(*early), tlv(0x17, b'231231235959Z')
    for reserved in ((1, 0), (0, 1)):
        layout(der, clock=now, reserved=reserved)
        cached([good], False, reserved=reserved)
    for i in (0, 1, 2):
        cached([good] * i + [expired] + [good] * (2 - i), False)
    for i, field in enumerate(good):
        for bad in (b'', field[:-1], field + b'!', b'\x16' + field[1:],
                    field[:1] + b'\x81' + field[1:], field[:1] + b'\x01' + field[2:]):
            cached([good, (good[0], bad) if i else (bad, good[1])], False)
    cached([good] * 512, True, skew=3)
    cached([good] * 513, False)
    cached([good] * 3, False, link=base + 8)
    cached([good], False, link=base + 8)
    cached([good], False, link=0xfffffffe)
    cached([], False, head=0)
    cached([], False, head=0xfffffffe)
    return count


def check_x509_list(backend, command, capacity, der, expected=None, skew=0,
                    reserved=(0, 0), address=None):
    base = backend.DATA + 0x2000 if isinstance(backend, Arm) else 0
    src = 8 + skew
    memory = bytearray(b'\xa5' * src + der + b'\xa5' * 16)
    data = request(command)
    data[1:3] = bytes(reserved)
    struct.pack_into('>II', data, LEFT, base + src if address is None else address, len(der))
    data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
    before, original = memory.copy(), data.copy()
    status = invoke_with_memory(backend, data, skew, memory)
    assert memory == before and data[:OUTPUT] == original[:OUTPUT]
    assert data[OUTPUT + capacity:] == original[OUTPUT + capacity:]
    if expected is None:
        assert status == ERROR, (command, len(der), skew, reserved, address)
    else:
        assert status == SUCCESS, (command, len(der), skew)
        assert data[OUTPUT:OUTPUT + len(expected)] == expected, (command, len(der), skew)


def x509_extensions(backend):
    count = 0

    def tlv(tag, body):
        return der_header(tag, len(body)) + body

    def wrap(entries):
        return tlv(0xa3, tlv(0x30, entries))

    def encode(extensions):
        # Derive offsets from the encoded pieces, without parsing the DER.
        entries = b''
        rows = []
        for oid, critical, value in extensions:
            flag = b'' if critical is None else tlv(1, bytes([critical]))
            tail = flag + tlv(4, value)
            entries += tlv(0x30, tlv(6, oid) + tail)
            rows.append((len(entries) - len(tail) - len(oid), len(oid), critical or 0,
                         len(entries) - len(value), len(value)))
        der = wrap(entries)
        shift = len(der) - len(entries)
        expected = struct.pack('>I', len(rows))
        for off, size, critical, pos, n in rows:
            expected += struct.pack('>HBBHH', shift + off, size, critical, shift + pos, n)
        return der, expected

    def check(der, expected=None, **options):
        nonlocal count
        check_x509_list(backend, 26, 4 + 12 * 8, der, expected, **options)
        count += 1

    oid = bytes.fromhex('551d13')
    entries = [(oid, None, b''), (b'\x55\x1d\x0f', 0xff, b'\x03\x02\x01\x06'),
               (b'\x55\x1d\x0e', 1, bytes(20)), (b'\x55\x1d\x11', 0, b'abc')]
    for skew in range(4):
        for n in range(1, 13):
            check(*encode((entries * 3)[:n]), skew=skew)
        for size in (127, 128, 255):
            check(*encode([(bytes([42]) * size, 0x80, bytes(size))]), skew=skew)
        check(*encode([(oid, None, bytes(256)), entries[0]]), skew=skew)

    # Test both limits with otherwise complete, well-formed containers.
    check(encode(entries * 3 + entries[:1])[0])
    overhead = len(encode([(oid, None, bytes(256))])[0]) - 256
    check(*encode([(oid, None, bytes(32767 - overhead))]))
    check(encode([(oid, None, bytes(32768 - overhead))])[0])

    der, _ = encode(entries)
    for n in range(len(der)):
        check(der[:n], skew=n % 4)
    for reserved in ((1, 0), (0, 1)):
        check(der, reserved=reserved)
    for address in (0, 0xfffffffe):
        check(der, address=address)

    key, flag, value = tlv(6, oid), tlv(1, b'\xff'), tlv(4, b'')
    body = key + flag + value
    entry = tlv(0x30, body)
    # Wrong tags, invalid field lengths and extra data at each nesting level.
    for malformed in (wrap(b''), der + b'!', tlv(0x83, tlv(0x30, entry)),
                      tlv(0xa3, tlv(0x30, entry) + b'!'), tlv(0xa3, tlv(0x10, entry)),
                      wrap(tlv(0x10, body)), wrap(entry + b'!')):
        check(malformed)
    for bad_oid in (b'', b'ab', bytes(256), b'\x55\x1d\x80'):
        check(wrap(tlv(0x30, tlv(6, bad_oid) + value)))
    for bad_flag in (tlv(1, b''), tlv(1, bytes(2)), tlv(2, b'\xff'), flag * 2):
        check(wrap(tlv(0x30, key + bad_flag + value)))
    for bad_body in (body + b'!', key, tlv(4, oid) + value, key + tlv(0x24, b''),
                     key + b'\x04\x01', key + b'\x04\x80\0\0', key + b'\x04\x81\x00',
                     key + b'\x04\x82\x00\x80' + bytes(128), key + b'\x04\x82\x01'):
        check(wrap(entry + tlv(0x30, bad_body) + entry))
    return count


def x509_names(backend):
    count = 0

    def tlv(tag, body):
        return der_header(tag, len(body)) + body

    def encode(attributes):
        # Record spans during encoding. The digest covers the original outer
        # SEQUENCE tag and length as well as every SET and attribute.
        body = b''
        rows = []
        for oid, tag, value in attributes:
            tail = tlv(tag, value)
            body += tlv(0x31, tlv(0x30, tlv(6, oid) + tail))
            rows.append((len(body) - len(tail) - len(oid), len(oid), tag,
                         len(body) - len(value), len(value)))
        der = tlv(0x30, body)
        shift = len(der) - len(body)
        expected = hashlib.sha256(der).digest() + struct.pack('>HH', shift, len(rows))
        for off, size, tag, pos, n in rows:
            expected += struct.pack('>HBBHH', shift + off, size, tag, shift + pos, n)
        return der, expected

    def check(der, expected=None, **options):
        nonlocal count
        check_x509_list(backend, 27, 36 + 32 * 8, der, expected, **options)
        count += 1

    cn = bytes.fromhex('550403')
    attrs = [(b'\x55\x04\x06', 0x13, b'CA'), (cn, 0x0c, b'example.org'),
             (b'\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01', 0x16, b'a@example.org'),
             (cn, 0x14, b'\xe9'), (cn, 0x1c, b'\0\0\0A'), (cn, 0x1e, b'\0B'),
             (b'\x55\x04\x2d', 0x03, b'\x01\xfe'), (cn, 0x0c, b'')]
    overhead = len(encode([(cn, 0x0c, b'')])[0])
    for skew in range(4):
        check(*encode([]), skew=skew)
        check(*encode(attrs), skew=skew)
        check(*encode(attrs * 4), skew=skew)
        # Cross both SHA-256 padding and block boundaries, including messages
        # with a partial final block after a full block.
        for size in (55, 56, 63, 64, 65, 119, 120, 127, 128, 129):
            check(*encode([(cn, 0x0c, b'x' * (size - overhead))]), skew=skew)
        for size in (127, 128, 255):
            check(*encode([(b'*' * size, 0x13, bytes(size)), attrs[1]]), skew=skew)

    overhead = len(encode([(cn, 0x13, bytes(256))])[0]) - 256
    check(*encode([(cn, 0x13, bytes(32767 - overhead))]), skew=3)
    check(encode([(cn, 0x13, bytes(32768 - overhead))])[0])
    check(encode(attrs * 4 + attrs[:1])[0])
    der, _ = encode(attrs)
    for n in range(len(der)):
        check(der[:n], skew=n % 4)
    for reserved in ((1, 0), (0, 1)):
        check(der, reserved=reserved)
    for address in (0, 0xfffffffe):
        check(der, address=address)

    # A later unsupported RDN must invalidate the whole scan.
    for tag, value in ((0x0c, b'caf\xc3\xa9'), (0x0c, b'\x80'), (0x0c, b'a' * 64 + b'\xff'),
                       (0x04, b''), (0x12, b'7'), (0x2c, b'a')):
        check(encode([attrs[0], (cn, tag, value)])[0])

    key, value = tlv(6, cn), tlv(0x0c, b'name')
    attr = tlv(0x30, key + value)
    rdn = tlv(0x31, attr)
    for oid in (b'', b'ab', bytes(256), b'\x55\x04\x80'):
        check(tlv(0x30, rdn + tlv(0x31, tlv(0x30, tlv(6, oid) + value))))
    for malformed in (tlv(0x10, rdn), der + b'!', b'\x30\x80' + rdn + b'\0\0',
                      b'\x30\x81' + bytes([len(rdn)]) + rdn):
        check(malformed)
    for bad_set in (tlv(0x11, attr), tlv(0x31, b''), tlv(0x31, attr * 2),
                    tlv(0x31, attr + b'!'), tlv(0x31, tlv(0x10, key + value))):
        check(tlv(0x30, rdn + bad_set + rdn))
    for body in (key, tlv(4, cn) + value, key + value * 2, key + b'\x0c\x01',
                 key + b'\x0c\x80\0\0', key + b'\x0c\x81\0', key + b'\x0c\x82\0\x80' + bytes(128)):
        check(tlv(0x30, rdn + tlv(0x31, tlv(0x30, body)) + rdn))
    return count


def public_pem(backend):
    base = backend.DATA + 0x2000 if isinstance(backend, Arm) else 0
    count = 0
    for skew in range(4):
        src = 8 + skew
        bodies = [b'A' * n for n in (*range(12), 63, 64, 65, 4095, 4096, 65537)]
        bodies += [b'A' * n + marker + b'--END' for n in range(17)
                   for marker in (b'-', b'\0', b'\x01\0', b',-', b'\xff\x80')]
        # Include false positives for the word filter, then place a real
        # marker in each lane of a complete group with data beyond it.
        for fill in (b'\x80', b'\x04', b'\r', b'A'):
            bodies += [fill * offset + marker + b'B' * 32
                       for offset in range(16, 32) for marker in (b'-', b'\0')]
        bodies += [bytes(range(1, 256)), b'\xff' * 1023 + b'\0', b'B' * 64 + b'-']
        for body in bodies:
            data = request(22)
            data[LEFT:LEFT + 8] = (base + src).to_bytes(4, 'big') + len(body).to_bytes(4, 'big')
            memory = bytearray(b'\xa5' * src + body + b'\0---')
            before = data + memory
            stop = min((body + c).index(c) for c in (b'-', b'\0'))
            assert invoke_with_memory(backend, data, skew, memory) == stop
            assert data + memory == before
            count += 1

        # Exhaust all byte values in each digit position. An invalid quartet
        # must leave its preceding line break for the original decoder.
        for digit in range(256):
            quartet = bytearray(b'Az0/')
            quartet[skew] = digit
            good = digit in b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
            newline = (b'', b'\n', b'\r\n')[digit % 3]
            body = b'QUJD' + newline + quartet + b'Zg=='
            capacity = (2, 3, 5, 6)[digit % 4] if digit < 32 else 9
            consumed = 4 if capacity >= 3 else 0
            if good and capacity >= 6:
                consumed += len(newline) + 4
            expected = base64.b64decode(body[:consumed])
            dst = src + len(body) + 8
            memory = bytearray(b'\xa5' * src + body + b'\xa5' * (capacity + 16))
            data = request(16)
            fields = base + src, len(body), base + dst, capacity
            data[LEFT:LEFT + 16] = b''.join(x.to_bytes(4, 'big') for x in fields)
            wanted = memory.copy()
            wanted[dst:dst + len(expected)] = expected
            result = data.copy()
            result[OUTPUT:OUTPUT + 4] = len(expected).to_bytes(4, 'big')
            assert invoke_with_memory(backend, data, skew, memory) == consumed
            assert data == result and memory == wanted
            count += 1

        # Break each position in a four-quartet batch. Partial groups
        # must commit exactly the valid prefix, even around line breaks.
        for stop in range(17):
            for limit in (11, 12, 13):
                line = b'Az0/' * 4
                body = b'\r\n' + line[:stop] + b'!' + line[stop:]
                decoded = min(stop // 4, limit // 3)
                dst = src + len(body) + 8
                memory = bytearray(b'\xa5' * src + body + b'\xa5' * (limit + 16))
                expected = memory.copy()
                expected[dst:dst + 3 * decoded] = base64.b64decode(line[:4 * decoded])
                data = request(16)
                fields = base + src, len(body), base + dst, limit
                data[LEFT:LEFT+16] = b''.join(x.to_bytes(4, 'big') for x in fields)
                consumed = invoke_with_memory(backend, data, skew, memory)
                assert consumed == (2 + 4 * decoded if decoded else 0)
                assert int.from_bytes(data[OUTPUT:OUTPUT+4], 'big') == 3 * decoded
                assert memory == expected
                count += 1

    if isinstance(backend, Arm):
        # An overread here would cross into unmapped memory.
        end = backend.DATA + 0x40000
        for size in (*range(17), 63, 64, 65, 65537):
            if size:
                backend.machine.mem_write(end - size, b'A' * size)
            data = request(22)
            data[LEFT:LEFT + 8] = (end - size).to_bytes(4, 'big') + size.to_bytes(4, 'big')
            assert backend.invoke(data) == size
            count += 1
    return count


def aes_whole(backend, rng):
    sizes = [(0, 0), (0, 13), (1, 0), (15, 1), (16, 16), (17, 17), (31, 13),
             (511, 516), (512, 13), (513, 517), (4096, 13), (16385, 13),
             (65536, 13), (17, 65536)]
    def make(n):
        return bytes(rng.getrandbits(8) for _ in range(n)).hex()

    inputs = []
    for size, aad_size in sizes:
        for key_size in (16, 32):
            inputs.append(dict(key=make(key_size), nonce=make(12),
                               aad=make(aad_size), plaintext=make(size)))
    cases = json.loads(subprocess.check_output(['node', str(Path(__file__).with_name('aes_oracle.mjs'))],
                                              input=json.dumps(inputs).encode()))
    base = backend.DATA + 0x2000 if isinstance(backend, Arm) else 0
    count = 0

    def check(vector, decrypt, tag_size, offsets, layout, tamper=None, invalid=None):
        nonlocal count
        req_skew, src_skew, dst_skew, aad_skew = offsets
        data, memory, dst = aes_whole_request(vector, base, decrypt, tag_size, src_skew,
                                               dst_skew, aad_skew, layout)
        expected = memory.copy()
        if invalid:
            start, replacement = invalid
            data[start:start + len(replacement)] = replacement
            status = ERROR
        elif tamper is not None:
            data[LEFT + 68 + tamper] ^= 1
            status = 257  # PALM_TLS_ARMLET_AUTH_FAILED
        else:
            output = bytes.fromhex(vector['plaintext' if decrypt else 'ciphertext'])
            expected[dst:dst + len(output)] = output
            status = SUCCESS
        context = (len(vector['key']) // 2, len(vector['plaintext']) // 2, decrypt,
                   tag_size, offsets, layout, tamper, invalid)
        expected_tag = data[LEFT + 68:LEFT + 84]
        if status == SUCCESS and not decrypt:
            expected_tag[:tag_size] = bytes.fromhex(vector['tag'])[:tag_size]
        assert invoke_with_memory(backend, data, req_skew, memory) == status, ('GCM record status', context)
        assert memory == expected, ('GCM record external buffer', context)
        assert data[LEFT + 4:LEFT + 36] == bytes(32), ('GCM record key erasure', context)
        if status != ERROR:
            workspace = RIGHT + (-(RIGHT + req_skew) & 3)
            assert data[workspace:workspace + 816] == bytes(816), ('GCM record workspace erasure', context)
        assert data[LEFT + 68:LEFT + 84] == expected_tag, ('GCM record tag field', context)
        count += 1

    for i, vector in enumerate(cases):
        offsets = (i % 4, (i + 1) % 4, (i // 2) % 4, (i + 3) % 4)
        for decrypt in (False, True):
            for layout in ('disjoint', 'in-place'):
                check(vector, decrypt, 16, offsets, layout)

        if len(vector['plaintext']) // 2 == 31:
            for tag_size in range(1, 17):
                for layout in ('disjoint', 'in-place', 'overlap-left', 'overlap-right'):
                    check(vector, False, tag_size, offsets, layout)
                    check(vector, True, tag_size, offsets, layout)
                    check(vector, True, tag_size, offsets, layout, tamper=tag_size - 1)
                    if tag_size in (12, 16):
                        for changed in (0, tag_size // 2):
                            check(vector, True, tag_size, offsets, layout, tamper=changed)
            # Vary request, input and output alignments independently.
            for req in range(4):
                for src in range(4):
                    for dst in range(4):
                        offsets = (req, src, dst, (req + src + dst) % 4)
                        for decrypt in (False, True):
                            check(vector, decrypt, 16, offsets, 'disjoint')

    invalid_fields = [(1, bytes([k])) for k in (0, 15, 24, 33)]
    invalid_fields += [(2, bytes([k])) for k in (0, 17)]
    invalid_fields += [(LEFT, bytes([2])), (LEFT + 48, bytes(4)), (LEFT + 52, bytes(4)),
                       (LEFT + 56, (65537).to_bytes(4, 'big')), (LEFT + 60, bytes(4)),
                       (LEFT + 64, (65537).to_bytes(4, 'big'))]
    invalid_fields += [(LEFT + offset, (0xffffffff).to_bytes(4, 'big')) for offset in (48, 52, 60)]
    # Use at least two bytes in each span to exercise 32-bit address wrap.
    valid = next(v for v in cases if len(v['plaintext']) >= 4 and len(v['aad']) >= 4)
    for i, invalid in enumerate(invalid_fields):
        for layout in ('disjoint', 'in-place'):
            check(valid, True, 16, (i % 4, 0, 1, 2), layout, invalid=invalid)
    return count


AES_CACHE_SIZE = 756

# FIPS 197 Appendix A.1 and A.3 expanded keys, paired with the GCM subkey
# H = AES-ECB(key, 0^128), computed independently with Node's createCipheriv.
AES_KEY_VECTORS = (
    (16, bytes.fromhex("""
        2b7e1516 28aed2a6 abf71588 09cf4f3c
        a0fafe17 88542cb1 23a33939 2a6c7605
        f2c295f2 7a96b943 5935807a 7359f67f
        3d80477d 4716fe3e 1e237e44 6d7a883b
        ef44a541 a8525b7f b671253b db0bad00
        d4d1c6f8 7c839d87 caf2b8bc 11f915bc
        6d88a37a 110b3efd dbf98641 ca0093fd
        4e54f70e 5f5fc9f3 84a64fb2 4ea6dc4f
        ead27321 b58dbad2 312bf560 7f8d292f
        ac7766f3 19fadc21 28d12941 575c006e
        d014f9a8 c9ee2589 e13f0cc8 b6630ca6
    """), bytes.fromhex('7df76b0c1ab899b33e42f047b91b546f')),
    (32, bytes.fromhex("""
        603deb10 15ca71be 2b73aef0 857d7781
        1f352c07 3b6108d7 2d9810a3 0914dff4
        9ba35411 8e6925af a51a8b5f 2067fcde
        a8b09c1a 93d194cd be49846e b75d5b9a
        d59aecb8 5bf3c917 fee94248 de8ebe96
        b5a9328a 2678a647 98312229 2f6c79b3
        812c81ad dadf48ba 24360af2 fab8b464
        98c5bfc9 bebd198e 268c3ba7 09e04214
        68007bac b2df3316 96e939e4 6c518d80
        c814e204 76a9fb8a 5025c02d 59c58239
        de136967 6ccc5a71 fa256395 9674ee15
        5886ca5d 2e2f31d7 7e0af1fa 27cf73c3
        749c47ab 18501dda e2757e4f 7401905a
        cafaaae3 e4d59b34 9adf6ace bd10190d
        fe4890d1 e6188d0b 046df344 706c631e
    """), bytes.fromhex('e568f68194cf76d6174d4cc04310a854')),
)


def aes_key_setup(backend, skew, length, reserved=0, schedule=None, h=None, cache=None):
    data = bytearray(b'\xa5' * REQUEST_SIZE)
    data[:4] = bytes((1, length, reserved, 24))
    if schedule is not None:
        data[LEFT:LEFT + length] = schedule[:length]
    expected = data.copy()
    expected[LEFT:LEFT + 32] = bytes(32)
    start = LEFT + 32 + (-skew & 3)
    if schedule is not None:
        expected[start:start + AES_CACHE_SIZE] = cache
        expected[OUTPUT:OUTPUT + 256] = schedule.ljust(240, b'\0') + h
    status = ERROR if schedule is None else SUCCESS
    assert backend.invoke(data, skew) == status, ('GCM key status', length, reserved, skew)
    assert data == expected, ('GCM key export, key wipe or guards', length, reserved, skew)
    return data[start:start + AES_CACHE_SIZE]


def aes_cache_attach(data, memory, base, cache, prepare, origin=None, slot=0):
    """Place one or more caller-owned key contexts after the guarded I/O buffers."""
    if origin is None:
        origin = (len(memory) + 15) & ~3
    assert origin >= len(memory) and (origin + slot) % 4 == 0
    memory.extend(b'\xa5' * (origin - len(memory)))
    memory.extend(cache)
    memory.extend(b'\xa5' * 16)
    data[3] = 18
    data[LEFT + 1] = prepare
    if not prepare:
        # A hit must not depend on any raw key left in the shared request.
        data[LEFT + 4:LEFT + 36] = b'\x5a' * 32
    data[LEFT + 84:LEFT + 88] = (base + origin + slot).to_bytes(4, 'big')
    return origin


def aes_cached(backend, rng):
    def make(n):
        return bytes(rng.getrandbits(8) for _ in range(n)).hex()

    # Use unrelated keys of each supported size and a fresh nonce per record.
    specs = [(0, 0), (31, 13), (513, 516), (16, 0), (65536, 13), (17, 65536), (0, 13)]
    # CTR starts at 2. Block three enables prefix reuse, and after 254
    # blocks the low byte rolls over. Include a partial block at each carry.
    specs.extend((size, 13) for size in (32, 33, 4063, 4064, 4065, 8160, 8161))
    keys = [make(n) for n in (16, 16, 32, 32)]
    inputs = [dict(key=key, nonce=make(12), aad=make(aad), plaintext=make(size))
              for key in keys for size, aad in specs]
    for length, schedule, _ in AES_KEY_VECTORS:
        inputs.extend(dict(key=schedule[:length].hex(), nonce=make(12), aad=make(13),
                           plaintext=make(513)) for _ in specs)
    cases = json.loads(subprocess.check_output(['node', str(Path(__file__).with_name('aes_oracle.mjs'))],
                                              input=json.dumps(inputs).encode()))
    cases = [cases[i:i + len(specs)] for i in range(0, len(cases), len(specs))]
    base = backend.DATA + 0x2000 if isinstance(backend, Arm) else 0
    origin = 0x21000
    stride = AES_CACHE_SIZE + 12
    pool = bytearray(b'\xcd' * (2 * stride))
    count = 0

    def check(key, nonce, slot, prepare, decrypt=False, tamper=False, invalid=None, overlap_field=None):
        nonlocal count
        vector = cases[key][nonce]
        skew = count % 4
        layout = ('disjoint', 'in-place', 'overlap-left', 'overlap-right')[count % 4]
        tag_size = (16, 12, 8, 1)[(count // 2) % 4]
        data, memory, dst = aes_whole_request(vector, base, decrypt, tag_size,
                                               (skew + 1) % 4, (skew + 2) % 4, skew, layout)
        index = slot * stride
        aes_cache_attach(data, memory, base, pool, prepare, origin, index)
        start = origin + index
        end = start + AES_CACHE_SIZE
        status = SUCCESS
        if tamper:
            data[LEFT + 68 + tag_size - 1] ^= 1
            status = 257
        if overlap_field == 'request':
            address = backend.DATA if isinstance(backend, Arm) else (len(memory) + 3) & ~3
            invalid = (LEFT + 84, address + 4, 4)
        elif overlap_field is not None:
            address = int.from_bytes(data[LEFT + overlap_field:LEFT + overlap_field + 4], 'big')
            invalid = (LEFT + 84, (address + 3) & ~3, 4)
        if invalid is not None:
            if invalid:
                offset, value, size = invalid
                data[offset:offset + size] = value.to_bytes(size, 'big')
            status = ERROR
        before = memory.copy()
        expected_tag = data[LEFT + 68:LEFT + 84]
        if status == SUCCESS:
            output = bytes.fromhex(vector['plaintext' if decrypt else 'ciphertext'])
            before[dst:dst + len(output)] = output
            if not decrypt:
                expected_tag[:tag_size] = bytes.fromhex(vector['tag'])[:tag_size]
        context = (key, nonce, slot, prepare, decrypt, tamper, invalid)
        # On the ARM models follow actual store addresses as well as comparing
        # saved bytes. A hit must also work on read-only key material.
        writes = []
        hook = None
        if isinstance(backend, Arm) and nonce < 2:
            import unicorn
            def write(machine, kind, address, size, value, user_data):
                writes.append((address, size))
            hook = backend.machine.hook_add(unicorn.UC_HOOK_MEM_WRITE, write, begin=base + origin,
                                            end=base + origin + len(pool) - 1)
            backend.machine.ctl_remove_cache(backend.CODE, backend.CODE + 0x10000)
        try:
            actual = invoke_with_memory(backend, data, skew, memory)
        finally:
            if hook is not None:
                backend.machine.hook_del(hook)
        assert actual == status, ('cached GCM status', context, actual)
        if hook is not None:
            assert bool(writes) == (prepare and status != ERROR), ('unexpected cache writes', context)
            assert all(base + start <= addr and addr + size <= base + end for addr, size in writes), context
        assert data[LEFT + 4:LEFT + 36] == bytes(32), ('cached GCM key wipe', context)
        assert data[LEFT + 68:LEFT + 84] == expected_tag, ('cached GCM tag', context)
        if status != ERROR:
            scratch = RIGHT + (-(RIGHT + skew) & 3)
            assert data[scratch:scratch + 64] == bytes(64), ('cached GCM scratch wipe', context)
        if prepare and status != ERROR:
            # Only a valid preparation may alter the designated context. The
            # other key and the guard between slots must remain byte-identical.
            assert memory[:start] == before[:start] and memory[end:] == before[end:], context
            pool[index:index + AES_CACHE_SIZE] = memory[start:end]
        else:
            assert memory == before, ('cached GCM changed context or external data', context)
        count += 1

    # Two contexts of equal size, then two new keys. Interleave hits, a failed
    # open, valid opens, empty records and the maximum record/AAD sizes.
    for first in (0, 2):
        for slot in range(2):
            check(first + slot, 0, slot, True)
        for nonce in range(1, len(specs)):
            for slot in (1, 0):
                check(first + slot, nonce, slot, False)
                check(first + slot, nonce, slot, False, decrypt=True, tamper=True)
                check(first + slot, nonce, slot, False, decrypt=True)

    # Reuse an AES-256 slot for AES-128. Its entire representation must match a
    # fresh AES-128 preparation, including unused final schedule words.
    pool[stride:] = b'\xeb' * stride
    check(1, 1, 0, True, decrypt=True, tamper=True)
    check(1, 2, 0, False, decrypt=True)  # The failed first open prepared the key.
    check(1, 3, 1, True)
    assert pool[:AES_CACHE_SIZE] == pool[stride:stride + AES_CACHE_SIZE], 'stale cached schedule bytes'
    assert pool[176:240] == bytes(64), 'unused AES-128 round keys were not cleared'
    check(0, 1, 0, True)  # Different key of the same size replaces the first.
    check(0, 2, 0, False, decrypt=True)
    check(1, 2, 1, False, decrypt=True)

    # Reject an unprepared/wrong-sized context without modifying it or the record.
    check(2, 1, 1, False, invalid=())  # An AES-128 slot cannot serve AES-256.
    pool[stride + 752:stride + 756] = bytes(4)
    check(1, 1, 1, False, invalid=())  # Cleared marker on a nominal AES-128 hit.
    check(1, 1, 1, True)
    for prepare in (False, True):
        fields = [(LEFT + 1, 2, 1), (1, 24, 1), (2, 0, 1), (LEFT, 2, 1),
                  (LEFT + 48, 0, 4), (LEFT + 52, 0, 4), (LEFT + 60, 0, 4),
                  (LEFT + 56, 65537, 4), (LEFT + 64, 65537, 4),
                  (LEFT + 84, 0, 4), (LEFT + 84, base + origin + 1, 4),
                  (LEFT + 84, 0xfffffffc, 4)]
        for field in fields:
            check(1, 1, 1, prepare, decrypt=True, invalid=field)
        for field in (48, 52, 60, 'request'):
            check(1, 2, 1, prepare, decrypt=True, overlap_field=field)

    # Command 24 must emit the same context as a record that prepares its own
    # cache. Move it out of the request and use it on hits with a poisoned key.
    setups = 0
    for key, (length, schedule, h) in enumerate(AES_KEY_VECTORS, start=len(keys)):
        check(key, 0, 0, True)
        reference = pool[:AES_CACHE_SIZE]
        for skew in range(4):
            pool[:AES_CACHE_SIZE] = aes_key_setup(backend, skew, length, schedule=schedule,
                                                   h=h, cache=reference)
            setups += 1
            check(key, skew + 1, 0, False)
            check(key, skew + 1, 0, False, decrypt=True)
    for skew in range(4):
        for length, reserved in ((0, 0), (15, 0), (17, 0), (24, 0), (31, 0), (33, 0),
                                 (255, 0), (16, 1), (32, 255)):
            aes_key_setup(backend, skew, length, reserved)
            setups += 1
    return count, setups


def field_request(operation, a, b, count=1):
    data = request(7)
    data[1], data[2] = operation, count
    data[LEFT:LEFT + 32], data[RIGHT:RIGHT + 32] = integer(a), integer(b)
    data[OUTPUT:OUTPUT + 32] = b'\xa5' * 32
    return data


def field_arithmetic(backend):
    r = 1 << 256
    inverse_r = pow(r, -1, P)
    edges = [0, 1, 2, P - 1, P - 2, P - 3,
             int('aaaaaaaa' * 8, 16), int('55555555' * 8, 16)]
    for bit in (31, 32, 63, 64, 95, 96, 127, 128, 191, 192, 223, 224, 255):
        edges += [(1 << bit) - 1, 1 << bit, (1 << bit) + 1]
    rng = random.Random(0x524544554345)
    pairs = [(a, b) for a in edges[:8] for b in edges[:8]]
    pairs += [(a, edges[(index * 7 + 3) % len(edges)]) for index, a in enumerate(edges)]
    pairs += [(rng.randrange(P), rng.randrange(P)) for _ in range(512)]
    # Isolate each off-diagonal square product, including those whose
    # doubling crosses the boundary between the two 256-bit halves.
    word = (1 << 32) - 1
    for i in range(8):
        for j in range(i + 1, 8):
            high = word if j < 7 else word - 1
            pairs.append(((word << (32 * i)) | (high << (32 * j)), word << (32 * j)))
    cases = 0
    for operation in range(3):
        vectors = [(a, b, 1) for a, b in pairs]
        vectors += [(P - 1, P - 2, count) for count in (2, 128, 255)]
        if operation == 2:
            # T < p*R is the Montgomery reducer's domain; its low half need
            # not be canonical. Include T=p*R-1 and the 256-bit carry edges.
            vectors += [(r - 1, b, 1) for b in (0, 1, P - 1)]
            # The ARM reducer adds m<<96 and m<<192, then subtracts
            # m<<224 modulo R. These low halves hit the two carries and
            # borrow in order from 000 to 111. Check both extremes of H.
            top = word << 224
            lows = [0, 1, word << 32, top | word,
                    top | (1 << 128), top | (word << 192) | 1,
                    top | (word << 32), (1 << 224) | ((1 << 64) - 1)]
            vectors += [(low, high, 1) for low in lows for high in (0, P - 1)]
            # Construct T + m*p = target*R to exercise the sparse comparison
            # before the final subtraction, including its exact equality case.
            targets = [P - (1 << 192), P - (1 << 64), P - (1 << 32), P - 1,
                       P, P + 1, P + (1 << 128), P + (1 << 192), r - 1, r]
            for target in targets:
                m = min(r - 1, target * r // P)
                high, low = divmod(target * r - m * P, r)
                vectors.append((low, high, 1))
        for index, (a, b, count) in enumerate(vectors):
            expected = a
            for _ in range(count):
                expected = ((expected * b * inverse_r) if operation == 0 else
                            (expected * expected * inverse_r) if operation == 1 else
                            (expected * inverse_r + b)) % P
            data = field_request(operation, a, b, count)
            assert backend.invoke(data, index % 4) == SUCCESS, ('field status', operation, index)
            assert data[OUTPUT:OUTPUT + 32] == integer(expected), ('field oracle', operation, index)
            cases += 1
    for operation, a, b, count in ((3, 0, 0, 1), (0, 0, 0, 0),
            (0, P, 1, 1), (0, 1, P, 1), (1, P, 0, 1), (2, 0, P, 1)):
        data = field_request(operation, a, b, count)
        assert backend.invoke(data) == ERROR, 'invalid raw-field request accepted'
        assert data[OUTPUT:OUTPUT + 32] == b'\xa5' * 32, 'field error modified output'
    if isinstance(backend, Arm):
        field_traces(backend)
    else:
        # Random products almost never reach the limb ties in ceil(p/2).
        half = (P + 1) // 2
        doubles = [0, P - 1, 2**255 - 1, 2**255, half]
        for bit in (0, 95, 96, 128, 159, 160, 191, 192, 223, 224):
            doubles.extend((half - (1 << bit), half + (1 << bit)))
        # Straddle the two thresholds in (3*x + (x & 1)*p)/2, for
        # both parities. The shifted value can reach p and then 2^256.
        slopes = [0, 1, 2, P - 2, P - 1]
        for correction in (0, P):
            for bound in (P, r):
                threshold = (2 * bound - correction) // 3
                slopes.extend(range(threshold - 3, threshold + 4))
        for slope, values, factor in ((False, doubles, 2),
                                      (True, slopes, 3 * pow(2, -1, P))):
            for value in values:
                for in_place in (False, True):
                    output = ctypes.create_string_buffer(32)
                    backend.doubling_field(integer(value), output, slope, in_place)
                    assert output.raw == integer(factor * value % P), ('doubling field', slope, value, in_place)
    return cases


def field_traces(backend):
    # Instruction and data-address traces must be independent of valid field
    # values for a fixed public operation/count. This is not a proof about
    # operand-dependent timing on physical ARM processors.
    import hashlib
    import unicorn as uc
    trace = None
    events = [0, 0]
    def instruction(machine, address, size, context):
        events[0] += 1
        trace.update(b'I' + address.to_bytes(4, 'little'))
    def memory(machine, access, address, size, value, context):
        events[1] += 1
        trace.update(bytes([access, size]) + address.to_bytes(4, 'little'))
    def digest(data):
        nonlocal trace
        trace = hashlib.sha256()
        events[:] = [0, 0]
        assert backend.invoke(data) == SUCCESS
        assert all(events), 'trace hooks did not record execution'
        return trace.digest()

    machine = backend.machine
    hooks = [machine.hook_add(uc.UC_HOOK_CODE, instruction),
             machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)]
    machine.ctl_remove_cache(backend.CODE, backend.CODE + 0x10000)
    try:
        for operation in range(3):
            reference = None
            trace_rng = random.Random(0x53454c454354)
            vectors = [(0, 0), (1, 1), (P - 1, P - 2),
                       (int('aaaaaaaa' * 8, 16), int('55555555' * 8, 16))]
            vectors += [(trace_rng.randrange(P), trace_rng.randrange(P)) for _ in range(16)]
            for a, b in vectors:
                current = digest(field_request(operation, a, b, 2))
                if reference is None:
                    reference = current
                assert current == reference, ('field control/address trace varies', operation)

            # Exercise all three Ed25519 operations with zero, positive,
            # negative and alternating-sign ref10 inputs at fixed addresses.
            reference = None
            for x, y in ((0, 0), (1, -1), (-1, 1), (1 << 24, -(1 << 23))):
                data = request(10)
                data[1] = operation
                pair = struct.pack('>ii', x, y)
                data[LEFT:LEFT+40] = pair * 5
                data[RIGHT:RIGHT+40] = struct.pack('>ii', y, x) * 5
                current = digest(data)
                if reference is None:
                    reference = current
                assert current == reference, ('Ed25519 control/address trace varies', operation)
    finally:
        for hook in hooks:
            machine.hook_del(hook)
        machine.ctl_remove_cache(backend.CODE, backend.CODE + 0x10000)


def signed_window_scalar():
    # Pack both signs of every odd table entry into one 256-bit scalar.
    # Each radix-32 prefix stays odd, so recoding recovers these exact digits.
    k = (1 << 95) + 1
    for digit in range(1, 32, 2):
        k = 32 * k + digit
        k = 32 * k - digit
    return k


def signed_comb_scalars():
    # Construct scalars as integer sums, independently of the native recoder.
    # Table 3's top tooth covers bits 253..263. Only windows 0, 1 and 10
    # can be positive there. Pack three positive rows per scalar, varying
    # the row across tables so a table swap changes the expected point.
    scalars = []
    seen = set()
    for start in range(0, 32, 3):
        k = 0
        for table in range(4):
            for slot, window in enumerate((0, 1, 10, 2, 3, 4, 5, 6, 7, 8, 9)):
                row = (start + slot + 7 * table) % 32
                sign = 1 if slot < 3 else -1
                digit = (1 << 220) + sum((1 if row & (1 << i) else -1) << (44 * i)
                                         for i in range(5))
                k += (sign * digit) << (11 * table + window)
                seen.add((table, row, sign))
        assert 0 < k < N and k & 1
        scalars.append(k)
    assert seen == set(itertools.product(range(4), range(32), (-1, 1)))
    return scalars


def secret_scalar_traces(backend):
    """Compare native key generation and multiplication across private inputs."""
    import hashlib
    import unicorn as uc
    digest = None
    events = [0, 0]
    def block(machine, address, size, context):
        events[0] += 1
        digest.update(b'B' + address.to_bytes(4,'little') + size.to_bytes(4,'little'))
    def memory(machine, access, address, size, value, context):
        events[1] += 1
        digest.update(bytes([access,size]) + address.to_bytes(4,'little'))
    machine=backend.machine
    hooks=[machine.hook_add(uc.UC_HOOK_BLOCK,block),
           machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE,memory)]
    machine.ctl_remove_cache(backend.CODE,backend.CODE+0x10000)
    try:
        scalars = (1, N - 1, int('10' * 32, 16), N + 30)
        comb = signed_comb_scalars()[0]
        draws = (1, (N << 64) - 1, (N << 64) + 1, (1 << 320) - 1, comb, N - comb)
        general = scalars + (signed_window_scalar(),)
        for name, base, mapped, inputs in (
                ('fixed base', G, False, scalars + (comb, N - comb, N - 2)),
                ('general point', multiply(7, G), False, general),
                ('mapped peer', multiply(11, G), True, general),
                ('key generation', None, False, draws)):
            # Table normalization may depend on the peer. Hold it fixed
            # while testing private scalars, including the final affine map.
            reference=None
            for scalar in inputs:
                digest=hashlib.sha256();events[:]=[0,0]
                if base is None:
                    data = request(21)
                    data[LEFT:LEFT + 40] = scalar.to_bytes(40, 'big')
                else:
                    data = request(1)
                    data[1] = mapped
                    data[LEFT:LEFT + 32] = integer(scalar)
                    data[RIGHT:RIGHT + 64] = point(base)
                assert backend.invoke(data)==SUCCESS
                assert all(events), 'secret trace hooks did not execute'
                current=digest.digest()
                if reference is None: reference=current
                assert current==reference, ('secret scalar control/address trace varies', name)
    finally:
        for hook in hooks: machine.hook_del(hook)
        machine.ctl_remove_cache(backend.CODE,backend.CODE+0x10000)


def p256_keygen(backend, rng):
    # wolfSSL samples 320 bits. The largest quotient has 65 bits, so
    # exercise carries across both 32-bit words and the final subtraction.
    maximum = (1 << 320) - 1
    samples = [0, 1, 43, 379, (1 << 256) - 1, 1 << 256, 1 << 288, 1 << 319]
    # 43*G and 379*G have a leading zero byte in Y and X, respectively.
    for multiple in (N, 2 * N, N << 32, N << 64, maximum // N * N):
        samples.extend((multiple - 1, multiple, multiple + 1))
    comb = signed_comb_scalars()[0]
    samples.extend((comb, N - comb, (N << 64) - 2, (N << 64) + 2))
    samples.extend(rng.getrandbits(320) for _ in range(32))
    cases = [(sample, 1, 0, 0) for sample in samples]
    # Repeat the widest input at every alignment with different unused bytes.
    cases.extend([(maximum, 1, 0, 0)] * 4)
    cases.extend((maximum, *header) for header in
                 ((1, 1, 0), (1, 0, 1), (1, 255, 255), (0, 0, 0)))
    for index, (sample, version, first, second) in enumerate(cases):
        skew = index % 4
        data = bytearray([0xa5 ^ skew]) * (REQUEST_SIZE + 16)
        data[:4] = bytes((version, first, second, 21))
        data[LEFT:LEFT + 40] = sample.to_bytes(40, 'big')
        expected = data.copy()
        scalar = sample % N
        status = ERROR
        if (version, first, second) == (1, 0, 0) and scalar:
            status = SUCCESS
            expected[OUTPUT:OUTPUT + 96] = integer(scalar) + point(multiply(scalar, G))
        assert backend.invoke(data, skew) == status, ('P256 keygen status', index)
        assert data == expected, ('P256 keygen result or guards', index)
    return len(cases)


def p256_validation(backend, rng):
    # Derive B independently from the standard generator rather than sharing
    # the production Montgomery constant. Include small-X valid points so a
    # zero coordinate is not incorrectly treated as point-at-infinity.
    b=(G[1]**2-G[0]**3+3*G[0]) % P
    values=[G,(G[0],P-G[1]),(0,0),(1,1),(P-1,P-1)]
    for x in (0,1,2,3,P-1,P-2):
        rhs=(x**3-3*x+b)%P;y=pow(rhs,(P+1)//4,P)
        if y*y%P==rhs: values.extend(((x,y),(x,P-y)))
    for scalar in range(1,65):
        value=multiply(scalar,G);values.append(value)
        encoded=bytearray(point(value));encoded[scalar%64]^=1
        values.append((int.from_bytes(encoded[:32],'big'),int.from_bytes(encoded[32:],'big')))
    values += [(rng.randrange(P),rng.randrange(P)) for _ in range(128)]
    values += [(P,G[1]),(G[0],P),(P+1,G[1]),(G[0],P+1),
               (2**256-1,G[1]),(G[0],2**256-1),(P,P)]
    for index,(x,y) in enumerate(values):
        expected=258 if x>=P or y>=P else (SUCCESS if (y*y-x*x*x+3*x-b)%P==0 else 257)
        data=request(8);data[RIGHT:RIGHT+64]=integer(x)+integer(y)
        data[OUTPUT:]=b'\xa5'*(REQUEST_SIZE-OUTPUT)
        original=bytes(data)
        assert backend.invoke(data,index%4)==expected,('P256 validation',index,x,y)
        assert data==original,'validation modified request/output'
    for first,second,version in ((1,0,1),(0,1,1),(255,255,1),(0,0,0)):
        data=request(8);data[1],data[2],data[0]=first,second,version
        data[RIGHT:RIGHT+64]=point(G);original=bytes(data)
        assert backend.invoke(data)==ERROR,'invalid validation header accepted'
        assert data==original,'invalid validation request modified memory'
    return len(values)


def p256(backend, rng):
    # Mapping constructed Montgomery/Jacobian points exercises inversion of
    # arbitrary nonzero z in the *extracted* ARM code, not only host C.
    values = [1, 2, 3, P - 2, P - 1] + [rng.randrange(1, P) for _ in range(64)]
    montgomery = 2**256 % P
    for index, z in enumerate(values):
        data = request(5)
        coordinates = (G[0] * z * z % P, G[1] * z * z * z % P, z)
        data[RIGHT:RIGHT + 96] = b''.join(integer(c * montgomery % P) for c in coordinates)
        assert backend.invoke(data, index % 4) == SUCCESS, ('P256 map', index)
        assert data[OUTPUT:OUTPUT + 64] == point(G), ('P256 inverse/map', index)
        if isinstance(backend, Host):
            actual = ctypes.create_string_buffer(32)
            backend.inverse(integer(z), actual)
            assert actual.raw == integer(pow(z, -1, P)), ('P256 inverse oracle', index)
    data = request(5)
    assert backend.invoke(data) == ERROR, 'zero Jacobian z must fail'
    if isinstance(backend, Host):
        actual = ctypes.create_string_buffer(32)
        backend.inverse(integer(0), actual)
        assert actual.raw == integer(0), 'zero inverse convention'
    # N+30 used to reach an equal-point addition in the last radix-16 window.
    # Above-order inputs must still work after reduction.
    scalars = [1, 2, 3, N - 1, N + 1, N + 16, N + 30, 2**256 - 1,
               2**252, int('10' * 32, 16)] + [rng.randrange(1, N) for _ in range(12)]
    scalars.append(0xfedcba9876543210)
    q = multiply(7, G)
    products = list(itertools.product(scalars, (G, q)))
    # For k = 2D + 1 with all final teeth positive, the last mixed add
    # combines (D + 1)G and DG. The even complement uses the same digits
    # and negates the result.
    # At N-2 the final sum nearly cancels, and N+2 reduces to an even k.
    final_mask = sum(1 << (44 * i + 1) for i in range(6))
    near_double = 1 + final_mask
    # Flipping the last digit of n would produce equal points if the
    # generator path skipped scalar reduction.
    assert N < (N ^ final_mask) < 1 << 256
    comb = signed_comb_scalars()
    products += [(k, G) for k in comb + [N - comb[0], near_double, N - near_double,
                                         N - 3, N - 2, N + 2, N + 3, N ^ final_mask]]
    # At N-2 the final add nearly cancels. At N-16 and N-18 its digit
    # crosses from -31 to +31. Compare N-30 with the N+30 reduction above.
    signed = signed_window_scalar()
    products += [(k, q) for k in (31, 33, N - 2, N - 16, N - 18, N - 30, signed, N - signed)]
    # A finite peer with X=0 also exercises the co-Z table construction.
    b = (G[1]**2 - G[0]**3 + 3 * G[0]) % P
    y = pow(b, (P + 1) // 4, P)
    assert y * y % P == b
    products.append((signed, (0, y)))
    # Reject a zero doubling Z before attempting the public inversion.
    # For the malformed peer (3, 4), Z is nonzero but the first two
    # rescaled X coordinates coincide, so the next Z would be zero.
    for peer in ((0, 0), (G[0], 0), (G[0], P), (3, 4)):
        data = request(1)
        data[1] = 1
        data[LEFT:LEFT + 32] = integer(signed)
        data[RIGHT:RIGHT + 64] = point(peer)
        data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
        original = data.copy()
        assert backend.invoke(data) == ERROR and data == original, 'zero table Z'
    for scalar, base, mapped in itertools.product((0, N), (G, q), (False, True)):
        data = request(1)
        data[1] = mapped
        data[LEFT:LEFT + 32] = integer(scalar)
        data[RIGHT:RIGHT + 64] = point(base)
        data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
        original = data.copy()
        assert backend.invoke(data) == ERROR, 'zero or order scalar must return infinity/error'
        assert data == original, 'infinity modified request'
    for index, (scalar, base) in enumerate(products):
        expected = multiply(scalar, base)
        for mapped in (False, True):
            data = request(1)
            data[1] = mapped
            data[LEFT:LEFT + 32] = integer(scalar)
            data[RIGHT:RIGHT + 64] = point(base)
            data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
            original = data.copy()
            end = OUTPUT + (64 if mapped else 96)
            assert backend.invoke(data, index % 4) == SUCCESS, ('P256 multiply', index)
            assert data[:OUTPUT] == original[:OUTPUT] and data[end:] == original[end:]
            if not mapped:
                # Check Montgomery/Jacobian output independently of the ARM mapper.
                x, y, z = (int.from_bytes(data[i:i + 32], 'big') for i in range(OUTPUT, end, 32))
                assert max(x, y, z) < P and z != 0, ('P256 raw coordinates', index)
                assert x * montgomery % P == expected[0] * z**2 % P, ('P256 raw X', index)
                assert y * montgomery**2 % P == expected[1] * z**3 % P, ('P256 raw Y', index)
                data[RIGHT:RIGHT + 96] = data[OUTPUT:end]
                data[3] = 5
                assert backend.invoke(data, index % 4) == SUCCESS
            assert data[OUTPUT:OUTPUT + 64] == point(expected), ('P256 affine oracle', index)
    vectors = [(rng.randrange(1, N), rng.randrange(1, N), G, q)
               for _ in range(8)]
    # Exercise every stored odd multiple and every negative width-7 digit,
    # with the generator in either operand position. All values are public.
    table_scalars = list(range(1, 64, 2)) + list(range(65, 128, 2))
    for scalar in table_scalars:
        vectors += [(scalar, 0, G, q), (0, scalar, q, G)]
    minus_g = (G[0], -G[1] % P)
    minus_q = (q[0], -q[1] % P)
    minus_two_g = multiply(N - 2, G)
    other = multiply(3, G)
    vectors += [
        (1, 1, G, G), (1, N - 1, G, G), (N - 1, 1, G, G),
        (0, 0, G, G), (N, N, G, G), (1, 1, G, minus_g),
        (1, 1, minus_g, G), (1, 2, G, minus_g), (2, 1, minus_g, G),
        # Cancel at bit 5, then recover from infinity at the low nonzero digit.
        (32, 33, minus_g, G), (33, 32, G, minus_g),
        # The second shared-Z addition in 2P+Q can cancel. Exercise the
        # fallback both at the final bit and before a later nonzero digit.
        (2, 1, G, minus_two_g), (129, 64, G, minus_two_g),
        (1, 1, q, q), (1, 1, q, minus_q), (0, 0, q, other),
        (0, 1, G, q), (1, 0, q, G), (1, 1, q, other),
    ]
    for left, right in ((G, q), (q, G), (G, G), (q, other)):
        for a, b in ((2**256 - 1, 1), (1, 2**256 - 1), (N - 1, N - 1)):
            vectors.append((a, b, left, right))
    generic_rng = random.Random(0x4d49584544)
    for left, right in ((q, G), (q, other)):
        vectors += [(generic_rng.randrange(1, N), generic_rng.randrange(1, N),
                     left, right) for _ in range(8)]
    for index, (a, b, left, right) in enumerate(vectors):
        expected = add(multiply(a, left), multiply(b, right))
        data = request(4)
        data[LEFT:LEFT + 64] = integer(a) + integer(b)
        data[RIGHT:RIGHT + 128] = point(left) + point(right)
        data[OUTPUT:OUTPUT + 64] = b'\xa5' * 64
        status = backend.invoke(data, index % 4)
        if expected is None:
            assert status == ERROR, ('infinite double-scalar sum accepted', index)
            assert data[OUTPUT:OUTPUT + 64] == b'\xa5' * 64, 'error modified output'
        else:
            assert status == SUCCESS, ('double-scalar status', index)
            assert data[OUTPUT:OUTPUT + 64] == point(expected), ('double-scalar oracle', index)
    return len(values), len(products) * 2, len(vectors)


def order_scalars(backend, rng):
    edges = (1, 2, 3, N - 2, N - 1, 2**255, 2**128, 2**32 - 1)
    vectors = [(e, edges[i], s) for e in (0, 1, N - 1, N, N + 1, 2**256 - 1)
               for i, s in enumerate(edges)]
    vectors += [(2**256 - 1, N - 1, 1 << bit) for bit in range(256)]
    # With s = n - 2^i the first odd difference needs i shifts. Also
    # exercise odd operands whose low word alone looks like one.
    for bit in range(32, 256, 32):
        for i in (bit - 1, bit, bit + 1):
            vectors.extend(((N, N - 1, N - (1 << i)), (N + 1, 1, (1 << i) + 1)))
    vectors += [(rng.getrandbits(256), rng.randrange(1, N), rng.randrange(1, N))
                for _ in range(128)]
    for index, (e, r, s) in enumerate(vectors):
        data = request(6)
        data[LEFT:LEFT + 96] = integer(e) + integer(r) + integer(s)
        data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
        expected = data.copy()
        inverse = pow(s, -1, N)
        expected[OUTPUT:OUTPUT + 96] = integer(e * inverse % N) + integer(r * inverse % N) + integer(inverse)
        assert backend.invoke(data, index % 4) == SUCCESS, ('order scalars', index)
        assert data == expected, ('order oracle', index)
    for r, s in ((0, 1), (1, 0), (N, 1), (1, N), (N + 1, 1), (1, N + 1),
                 (2**256 - 1, 1), (1, 2**256 - 1)):
        data = request(6)
        data[LEFT:LEFT + 96] = integer(1) + integer(r) + integer(s)
        data[OUTPUT:OUTPUT + 96] = b'\xa5' * 96
        assert backend.invoke(data) == ERROR, 'out-of-range signature scalar accepted'
        assert data[OUTPUT:OUTPUT + 96] == b'\xa5' * 96, 'invalid scalar modified output'
    return len(vectors)


def ecdsa_math(backend, rng):
    def projective(scalars, public, r, skew, expected):
        data = request(13)
        data[LEFT:LEFT + 96] = scalars + integer(r)
        data[RIGHT:RIGHT + 128] = point(G) + point(public)
        data[OUTPUT:OUTPUT + 64] = b'\xa5' * 64
        assert backend.invoke(data, skew) == (ERROR if expected is None else SUCCESS)
        output = b'\xa5' * 64 if expected is None else bytes([expected]) + b'\xa5' * 63
        assert data[OUTPUT:OUTPUT + 64] == output, ('projective ECDSA result', r)

    for index in range(8):
        private, nonce = rng.randrange(1, N), rng.randrange(1, N)
        digest = rng.getrandbits(256)
        public = multiply(private, G)
        r = multiply(nonce, G)[0] % N
        s = ((digest + private * r) * pow(nonce, -1, N)) % N
        assert r and s
        for changed_digest, changed_r, valid in ((digest, r, True),
                (digest ^ 1, r, False), (digest, r % (N - 1) + 1, False)):
            data = request(6)
            data[LEFT:LEFT + 96] = integer(changed_digest) + integer(changed_r) + integer(s)
            assert backend.invoke(data, index % 4) == SUCCESS
            scalars = bytes(data[OUTPUT:OUTPUT + 64])
            data = request(4)
            data[LEFT:LEFT + 64] = scalars
            data[RIGHT:RIGHT + 128] = point(G) + point(public)
            status = backend.invoke(data, index % 4)
            accepted = status == SUCCESS and int.from_bytes(data[OUTPUT:OUTPUT + 32], 'big') % N == changed_r
            assert accepted == valid, ('ECDSA math', index, valid)
            projective(scalars, public, changed_r, index % 4,
                       valid if status == SUCCESS else None)

    # Find a point with x in (n, p) and arrange 3G + 7Q to reach it. This
    # hits the rare r+n branch with a nontrivial projective denominator.
    for x in range(N + 1, N + 100):
        rhs = (x**3 - 3*x + int(
            '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b', 16)) % P
        y = pow(rhs, (P + 1) // 4, P)
        if y*y % P == rhs:
            break
    else:
        raise AssertionError('missing r+n test point')
    a = multiply(3, G)
    public = multiply(pow(7, -1, N), add((x, y), (a[0], -a[1] % P)))
    scalars = integer(3) + integer(7)
    projective(scalars, public, x - N, 1, True)
    projective(scalars, public, P - N, 2, False)  # r+n == p
    projective(scalars, public, N - 1, 3, False)  # r+n overflows
    projective(scalars, public, N, 0, None)
    projective(scalars, public, 0, 1, None)
    projective(bytes(64), public, 1, 2, None)     # point at infinity
    return 30


def poly_padded(backend):
    """Compare the AEAD's zero-padded Poly1305 blocks with integer arithmetic."""
    run = backend.library.PalmTlsArmletTestPolyPadded
    run.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
    run.restype = None
    prime = (1 << 130) - 5
    mask = (1 << 128) - 1
    clamp = 0x0ffffffc0ffffffc0ffffffc0fffffff
    rng = random.Random(0x1305)
    cases = []
    # With r = 1 the two blocks sum to p-1, p, p+1 and p+3.
    for delta in (-1, 0, 1, 3):
        message = b'\xff' * 16 + (mask - 3 + delta).to_bytes(16, 'little')
        cases.append((1, mask, message))
    # For r = 4 the fold of (2^129 - 1) * 4 carries into bit 130.
    # Check both final reduction and chaining into another full block.
    for r in (0, 4, mask):
        for length in (0, 1, 15, 16, 17, 32, 64, 16384):
            cases.append((r, mask, b'\xff' * length))
    for n in range(512):
        cases.append((rng.getrandbits(128), rng.getrandbits(128),
                      rng.getrandbits(8 * n).to_bytes(n, 'little')))
    for i, (r, pad, message) in enumerate(cases):
        h = 0
        for offset in range(0, len(message), 16):
            word = int.from_bytes(message[offset:offset+16], 'little')
            h = (h + word + (1 << 128)) * (r & clamp) % prime
        raw = r | (pad << 128)
        key = (ctypes.c_uint32 * 8)(*((raw >> (32 * j)) & 0xffffffff for j in range(8)))
        skew = i % 4
        source = ctypes.create_string_buffer(bytes(skew) + message)
        tag = ctypes.create_string_buffer(16)
        run(key, ctypes.addressof(source) + skew, len(message), tag)
        assert int.from_bytes(tag.raw, 'little') == (h + pad) & mask, ('Poly1305', i)
    print(f'Poly1305 padded block oracle passed ({len(cases)} host cases)')


def chacha(backend, rng):
    vectors = []
    for size in (0,1,15,16,17,63,64,65,511,1024,16384):
        for aad in (0,13,32):
            make = lambda n: bytes(rng.getrandbits(8) for _ in range(n)).hex()
            vectors.append(dict(key=make(32),nonce=make(12),aad=make(aad),plaintext=make(size)))
    # Cover each possible ChaCha20 remainder after a full block. Use
    # all four in-place alignments below, including shifted stream words.
    for tail in range(64):
        vectors.append(dict(key=bytes(range(32)).hex(), nonce=tail.to_bytes(12, 'big').hex(),
                            aad=bytes(13).hex(), plaintext=bytes(range(64 + tail)).hex()))
    # Exercise every Poly1305 tail length at every word offset, after
    # complete blocks in both the AAD and ciphertext. The two tails
    # need independent zero padding even when they would fit together.
    for tail in range(16):
        for offset in range(4):
            vectors.append(dict(key=bytes([0xff - tail]).hex() * 32,
                                nonce=bytes([offset]).hex() * 12,
                                aad=bytes(range(31 - tail)).hex(), plaintext='ff' * (80 + tail)))
    # Hit final reduction on the extracted ARM image too. The first 16 bytes
    # of ChaCha20 block zero for a zero key and nonce give r before clamping.
    # Solve backwards through the lengths block and two full AAD blocks to
    # make the accumulator equal to -1, 0 or 1 modulo p before adding the pad.
    high = 1 << 128
    prime = 4 * high - 5
    r = int.from_bytes(bytes.fromhex('76b8e0ada0f13d90405d6ae55386bd28'), 'little')
    r &= 0x0ffffffc0ffffffc0ffffffc0fffffff
    inverse = pow(r, -1, prime)
    for target in (-1, 0, 1):
        before_lengths = (target * inverse - high - 32) % prime
        for first in range(128):
            second = (before_lengths * inverse - (high + first) * r - high) % prime
            if second < high:
                break
        else:
            raise AssertionError('no two-block AAD for Poly1305 boundary')
        aad = first.to_bytes(16, 'little') + second.to_bytes(16, 'little')
        vectors.append(dict(key=bytes(32).hex(), nonce=bytes(12).hex(), aad=aad.hex(), plaintext=''))
    expected = json.loads(subprocess.check_output(['node',str(Path(__file__).with_name('chacha_oracle.mjs'))],
        input=json.dumps(vectors).encode()))
    memory = bytearray(0xe000)
    if isinstance(backend, Host):
        storage = (ctypes.c_ubyte * len(memory)).from_buffer(memory)
        ctypes.c_void_p.in_dll(backend.library,'PalmTlsArmletHostMemory').value = ctypes.addressof(storage)
        base = 0
    else:
        base = backend.DATA + 0x2000
    cases = [(v, i % 4, i % 4) for i, v in enumerate(expected)]
    # Exercise every word offset in-place and every input/output alignment
    # pair across multiple blocks and a partial tail.
    for v in expected:
        size = len(v['plaintext']) // 2
        if len(v['aad']) // 2 != 13:
            continue
        if 64 <= size < 128 or size in (511, 16384):
            cases.extend((v, src, None) for src in range(4))
        if size == 511:
            cases.extend((v, src, dst) for src in range(4) for dst in range(4))
    for i, (v, skew, dst) in enumerate(cases):
        size = len(v['plaintext']) // 2
        inp, aad = 4 + skew, 0xa000 + skew
        out = inp if dst is None else 0x5000 + dst
        for decrypt,tamper in ((0,False),(1,False),(1,True)):
            data = request(9)
            put = lambda off,value: data.__setitem__(slice(LEFT+off,LEFT+off+4),value.to_bytes(4,'big'))
            data[LEFT] = decrypt
            state = b'expand 32-byte k'+bytes.fromhex(v['key'])+bytes(4)+bytes.fromhex(v['nonce'])
            for j in range(16): put(4+j*4,int.from_bytes(state[j*4:j*4+4],'little'))
            for off,value in ((68,base+inp),(72,base+out),(76,size),(80,base+aad),(84,len(bytes.fromhex(v['aad'])))):
                put(off,value)
            tag = bytes.fromhex(v['tag'])
            data[LEFT+88:LEFT+104] = tag if decrypt else bytes(b ^ 0xff for b in tag)
            if tamper: data[LEFT+88+(i % 16)] ^= 1
            memory[:] = bytes([0xa5])*len(memory)
            source = bytes.fromhex(v['ciphertext' if decrypt else 'plaintext'])
            memory[inp:inp+size] = source
            a = bytes.fromhex(v['aad']); memory[aad:aad+len(a)] = a
            wanted = memory.copy()
            if not tamper:
                wanted[out:out+size] = bytes.fromhex(v['plaintext' if decrypt else 'ciphertext'])
            if isinstance(backend,Arm): backend.machine.mem_write(base,bytes(memory))
            result = backend.invoke(data,skew)
            if isinstance(backend,Arm): memory[:] = backend.machine.mem_read(base,len(memory))
            assert result == (257 if tamper else SUCCESS), ('ChaCha status',i,decrypt,tamper)
            assert data[LEFT+4:LEFT+68] == bytes(64), 'ChaCha copied key not erased'
            assert memory == wanted, ('ChaCha record or guard bytes', i, decrypt, tamper)
            if not tamper:
                assert data[LEFT+88:LEFT+104].hex() == v['tag'], ('ChaCha tag',i)
    return len(cases)*3


def ed25519_field(backend, rng):
    prime = 2**255 - 19
    weights = [1 << ((51 * i + 1) // 2) for i in range(10)]
    bounds = [(164 * (1 << (26 - i % 2))) // 100 for i in range(10)]

    def number(limbs):
        return sum(x * w for x, w in zip(limbs, weights)) % prime

    def encode(limbs):
        return b''.join(x.to_bytes(4, 'big', signed=True) for x in limbs)

    def sample():
        return [rng.randint(-bound, bound) for bound in bounds]

    pairs = [([0] * 10, bounds), (bounds, bounds),
             ([-x for x in bounds], bounds),
             ([0] * 9 + [1], [0] * 9 + [1])]
    # Isolate every column and odd/odd weight, including the upper
    # products folded by 19. Signed inputs also exercise bias removal.
    for i in range(10):
        for j in range(10):
            left, right = [0] * 10, [0] * 10
            left[i], right[j] = -bounds[i], bounds[j]
            pairs.append((left, right))
    pairs.extend((sample(), sample()) for _ in range(128))
    for index, (left, right) in enumerate(pairs):
        a, b = number(left), number(right)
        for op, expected in enumerate((a * b, a * a, 2 * a * a)):
            data = request(10)
            data[1] = op
            data[LEFT:LEFT + 40] = encode(left)
            data[RIGHT:RIGHT + 40] = encode(right)
            assert backend.invoke(data, index % 4) == SUCCESS
            result = [int.from_bytes(data[OUTPUT+i:OUTPUT+i+4], 'big', signed=True)
                      for i in range(0, 40, 4)]
            assert number(result) == expected % prime, (index, op, result)
            assert all(abs(x) <= (101 * (1 << (25 - i % 2))) // 100
                       for i, x in enumerate(result)), (index, op, result)
    # Group addition can pass a loose first operand to multiplication.
    # The highest limb here overflows if the wrap factor is applied in 32 bits.
    left = [0, 0, 0, 0, 0, 0, 1 << 27, 0, 0, 0]
    right = [0, 0, 0, 0, -1, 0, 0, 0, 0, 0]
    data = request(10)
    data[LEFT:LEFT + 40] = encode(left)
    data[RIGHT:RIGHT + 40] = encode(right)
    assert backend.invoke(data, 1) == SUCCESS
    result = [int.from_bytes(data[OUTPUT+i:OUTPUT+i+4], 'big', signed=True)
              for i in range(0, 40, 4)]
    assert number(result) == number(left) * number(right) % prime
    for op, reserved in ((3, 0), (0, 1)):
        data = request(10)
        data[1:3] = bytes((op, reserved))
        data[OUTPUT:OUTPUT + 40] = b'\xa5' * 40
        assert backend.invoke(data) == ERROR
        assert data[OUTPUT:OUTPUT + 40] == b'\xa5' * 40
    return len(pairs) * 3 + 1


def tfm_digits(value):
    return b''.join(((value >> i) & 65535).to_bytes(2, 'big')
                    for i in range(0, value.bit_length(), 16))


def generic_multiply(backend, rng):
    # Exercise the one-word path, every four-word loop tail and the
    # maximum workspace. Odd counts must not read the following digit.
    sizes = [(0, 0), (0, 255), (255, 0), (1, 2), (2, 1), (1, 255), (255, 8),
             (8, 255), (128, 128), (131, 131), (131, 132), (132, 131)]
    sizes += [(n, n) for n in range(1, 18)]
    # Each word packs two digits. Cover all four entries into the
    # 16-word row loop, with each possible zero-to-three-word tail.
    sizes += [(2 * n, 2 * n) for n in range(20, 36)]
    # A zero operand clears exactly the declared output width. Sweep
    # short widths on either side of the grouped 32-byte stores. The
    # four request offsets also exercise odd tails after alignment.
    sizes += [(0, n) for n in range(1, 34)]
    count = 0
    for a, b in sizes:
        # Maximal carries, then inputs with explicit leading zero digits.
        for left, right in (((1 << (16 * a)) - 1, (1 << (16 * b)) - 1),
                            (rng.getrandbits(16 * a), rng.getrandbits(16 * max(b - 1, 0)))):
            data = request(0)
            data[1:3] = bytes((a, b))
            data[LEFT:] = b'\xa5' * (REQUEST_SIZE - LEFT)
            data[LEFT:LEFT + 2*a] = tfm_digits(left).ljust(2*a, b'\0')
            data[RIGHT:RIGHT + 2*b] = tfm_digits(right).ljust(2*b, b'\0')
            product = tfm_digits(left * right)
            expected = data.copy()
            width = 2 * (a + b)
            expected[OUTPUT:OUTPUT + width] = product.ljust(width, b'\0')
            for skew in range(4):
                actual = data.copy()
                assert backend.invoke(actual, skew) == len(product) // 2
                assert actual == expected, (a, b, skew)
                count += 1
    for a, b in ((132, 132), (255, 9), (255, 255)):
        data = request(0)
        data[1:3] = bytes((a, b))
        before = data.copy()
        assert backend.invoke(data) == ERROR and data == before
    return count


def public_arithmetic(backend, rng):
    radix = 1 << 4096
    sentinel = b'\xa5' * 1024

    def check(command, left, right, expected, skew=0, alias=False):
        a, b = tfm_digits(left), tfm_digits(right)
        out = a.ljust(len(sentinel), b'\xa5') if alias else sentinel
        if isinstance(backend, Host):
            symbol = 'PalmTlsArmletRsaMultiply' if command == 11 else 'PalmTlsArmletRsaReduce'
            fn = getattr(backend.library, symbol)
            fn.argtypes = [ctypes.c_void_p, ctypes.c_uint32] * 2 + [ctypes.c_void_p]
            fn.restype = ctypes.c_uint32
            x = ctypes.create_string_buffer(bytes(skew) + (out if alias else a))
            y = ctypes.create_string_buffer(bytes(skew) + b)
            z = x if alias else ctypes.create_string_buffer(bytes(skew) + out)
            used = fn(ctypes.addressof(x) + skew, len(a) // 2,
                      ctypes.addressof(y) + skew, len(b) // 2,
                      ctypes.addressof(z) + skew)
            output = z.raw[skew:skew + len(sentinel)]
        else:
            p, q, r = REQUEST_SIZE + 1, 3001, 4101
            if alias: r = p
            data = request(command) + bytearray(5200 - REQUEST_SIZE)
            address = backend.DATA + skew
            fields = (address + p, address + q, address + r, len(a) // 2, len(b) // 2)
            data[LEFT:LEFT+20] = b''.join(value.to_bytes(4, 'big') for value in fields)
            data[p:p+len(a)] = a
            data[q:q+len(b)] = b
            data[r:r+len(out)] = out
            used = backend.invoke(data, skew)
            output = data[r:r+len(sentinel)]
        if expected is None:
            assert used == ERROR and output == out
        else:
            encoded = tfm_digits(expected)
            assert used == len(encoded) // 2
            assert output == encoded + out[len(encoded):]

    for i in range(24):
        n = rng.getrandbits(4095) | (radix >> 1) | 1
        a, b = rng.randrange(n), rng.randrange(n)
        if i == 0: a, b = radix - 1, radix - 1
        if i == 1: b = 0
        if i == 2: b = 65535
        check(11, a, b, a * b, i % 4, i % 2 == 1)
        value = rng.randrange(n * radix) if i > 2 else (n * radix - 1, n, 0)[i]
        check(12, value, n, value * pow(radix, -1, n) % n, i % 4, i % 2 == 1)
    check(12, n * radix, n, None)
    check(12, n, n ^ 1, None)
    check(11, radix, 1, None)
    check(11, 1, radix, None)
    count = 52
    for digits in (1, 2, 3, 5, 7, 9, 11, 24, 127, 128, 255, 256):
        a = (1 << (digits * 16)) - 1
        b = rng.getrandbits(digits * 16)
        check(11, a, b, a * b, digits % 4, True)
        check(11, 1, a, a, digits % 4, True)
        count += 2
    for digits in (0, 23, 25, 127, 129, 255, 257):
        check(12, 1, (1 << (digits * 16)) - 1, None)
        count += 1
    for bits in (384, 2048, 4096):
        radix = 1 << bits
        # Exercise a long deferred carry chain near the input bound.
        for n in (radix - 1, radix - 3, radix // 2 + 1):
            value = n * radix - 1
            check(12, value, n, value * pow(radix, -1, n) % n, 3, True)
            count += 1
        for i in range(12):
            n = rng.getrandbits(bits - 1) | (radix >> 1) | 1
            value = rng.randrange(n * radix) if i > 1 else (0, n * radix - 1)[i]
            check(12, value, n, value * pow(radix, -1, n) % n, i % 4, i % 2 == 1)
        check(12, n * radix, n, None)
        check(12, n, n ^ 1, None)
        count += 14
    return count


def rsa_public_65537(backend, rng):
    count = 0
    for words in (64, 96, 128):
        width = 4 * words
        radix = 1 << (32 * words)
        modulus = radix - 159
        cases = [(0, modulus), (1, modulus), (2, modulus), (modulus - 1, modulus),
                 (radix - 2, radix - 1), (radix // 2, radix // 2 + 1)]
        for _ in range(10):
            m = rng.randrange(radix // 2, radix) | 1
            cases.append((rng.randrange(m), m))
        # With m = R - 1, Montgomery conversion preserves the input pattern.
        # Repeated 0xffff0000 limbs force a carry of two across the interior
        # word pairs when doubling cross-products and adding diagonal squares.
        cases.extend([
            (modulus - (1 << 32) - 1, modulus),
            (radix - (1 << 32), radix - 1),
            (int('ffffffff00000000' * (words // 2), 16), radix - 1),
            (int('ffff0000' * words, 16), radix - 1),
        ])
        # The first two bases have identical high words, but increasing the
        # low word by one changes floor(B*x/m) and requires a correction.
        # Cross the reciprocal boundary C = B+1 -> B, and use moduli whose
        # top two words round up to B^2 (carry) or just below it.
        b = 1 << 32
        unit = radix // (b * b)
        low = radix // 2 + 1
        boundary = radix - b * unit
        high = radix - unit + 1
        cases.extend([
            (radix // 4, low),  # xR mod m = 1
            (radix // 4 + 1, low),
            (radix // 2 - 1, low + b * unit),
            (pow(radix, -1, boundary - 1), boundary - 1),  # xR mod m = 1
            (boundary - 1, boundary + 1),
            (high - 2, high),
            (b - 1, high),
            (b, high - 2),
        ])
        for i, (x, m) in enumerate(cases):
            data = request(20)
            data[1] = words
            data[LEFT:] = b'\xa5' * (REQUEST_SIZE - LEFT)
            data[LEFT:LEFT + width] = tfm_digits(x).ljust(width, b'\0')
            data[RIGHT:RIGHT + width] = tfm_digits(m)
            expected = data.copy()
            decoded = tfm_digits(pow(x, 65537, m))
            expected[OUTPUT:OUTPUT + len(decoded)] = decoded
            assert backend.invoke(data, i % 4) == len(decoded) // 2
            assert data == expected, (words, i)
            count += 1

        for x, m in ((modulus, modulus), (modulus + 1, modulus),
                     (1, modulus - 1), (1, (modulus >> 1) | 1), (0, 0)):
            data = request(20)
            data[1] = words
            data[LEFT:LEFT + width] = tfm_digits(x).ljust(width, b'\0')
            data[RIGHT:RIGHT + width] = tfm_digits(m).ljust(width, b'\0')
            data[OUTPUT:] = b'\xa5' * (REQUEST_SIZE - OUTPUT)
            before = data.copy()
            assert backend.invoke(data) == ERROR and data == before
            count += 1
    for words, reserved in ((0, 0), (63, 0), (65, 0), (95, 0), (97, 0),
                            (127, 0), (129, 0), (255, 0), (64, 1)):
        data = request(20)
        data[1:3] = bytes((words, reserved))
        data[RIGHT:] = b'\xff' * (REQUEST_SIZE - RIGHT)
        before = data.copy()
        assert backend.invoke(data) == ERROR and data == before
        count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--host-library', type=Path)
    source.add_argument('--arm-image', type=Path)
    parser.add_argument('--cpu', choices=['ti925t', 'pxa255', 'pxa270'], default='ti925t')
    args = parser.parse_args()
    backend = Host(args.host_library) if args.host_library else Arm(args.arm_image, args.cpu)
    rng = random.Random(0x50414c4d)
    if isinstance(backend, Host):
        poly_padded(backend)
    relocation_cases = relocation_groups(backend)
    pem_cases = public_pem(backend)
    x509_cases, date_cases, cache_cases = x509_layout(backend)
    extension_cases = x509_extensions(backend)
    name_cases = x509_names(backend)
    chacha_records = chacha(backend, rng)
    records = aes(backend, rng)
    whole_records = aes_whole(backend, random.Random(0x47434d))
    cached_records, key_setups = aes_cached(backend, random.Random(0x43414348))
    fields = field_arithmetic(backend)
    ed_fields = ed25519_field(backend, rng)
    products = generic_multiply(backend, random.Random(264))
    public_cases = public_arithmetic(backend, random.Random(4096))
    rsa_cases = rsa_public_65537(backend, random.Random(65537))
    sha256_cases = sha256(backend, random.Random(256))
    sha_cases = sha512_family(backend, random.Random(384))
    direct_cases = sha_blocks(backend)
    hmac_cases = hmac_vectors(backend, random.Random(5869), 15, 'sha256',
                              (0, 1, 20, 32, 63, 64), (0, 1, 8, 32, 55, 56, 63, 64, 118, 119))
    hmac384_cases = hmac_vectors(backend, random.Random(4231), 19, 'sha384',
                                 (0, 1, 20, 48, 127, 128), (0, 1, 8, 48, 63, 64, 110, 111))
    inverses, multiplies, verifies = p256(backend, rng)
    keygen_cases = p256_keygen(backend, random.Random(320))
    validations = p256_validation(backend, rng)
    orders = order_scalars(backend, rng)
    signatures = ecdsa_math(backend, rng)
    if isinstance(backend, Arm): secret_scalar_traces(backend)
    print(f'Crypto oracles passed ({args.cpu if args.arm_image else "host"}): '
          f'{chacha_records} ChaCha records, {records} streaming, {whole_records} whole and {cached_records} cached AES-GCM cases, '
          f'{key_setups} AES-GCM key setups, '
          f'{fields} raw-field chains, {inverses} inversions/maps, '
          f'{multiplies} scalar products, {verifies} double-scalar cases, '
          f'{keygen_cases} P-256 key generation cases, {orders} order preparations, '
          f'{validations} point validations, '
          f'{signatures} ECDSA valid/tampered cases, {ed_fields} Ed25519 field cases, '
          f'{products} generic products, {public_cases} public-key arithmetic cases, '
          f'{rsa_cases} RSA-65537 cases, {pem_cases} public PEM cases, '
          f'{x509_cases} X.509 layouts, {extension_cases} extension lists, {name_cases} distinguished names, '
          f'{date_cases} validity windows, {cache_cases} cached date lists, '
          f'{relocation_cases} relocation groups, '
          f'{sha256_cases} SHA-256 vectors, '
          f'{sha_cases} SHA-384/512 vectors, '
          f'{direct_cases} direct SHA block calls, '
          f'{hmac_cases} HMAC-SHA256 and {hmac384_cases} HMAC-SHA384 vectors; '
          'alignment offsets 0..3')


if __name__ == '__main__':
    main()
