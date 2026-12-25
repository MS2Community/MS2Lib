using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using ArmAes = System.Runtime.Intrinsics.Arm.Aes;
using X86Aes = System.Runtime.Intrinsics.X86.Aes;

namespace MS2Lib;

/// <summary>
///     AES-256 in counter mode. The counter is the whole 16-byte IV, big-endian, and it wraps around.
///     Encryption and decryption are the same operation.
/// </summary>
internal struct AesCtr {
    private const int BlockSize = 16;
    private const int KeySize = 32;
    private const int Rounds = 14;

    private static readonly byte[] SBox = CreateSBox();

    private RoundKeys _roundKeys;
    private ulong _counterHigh;
    private ulong _counterLow;

    [InlineArray(Rounds + 1)]
    private struct RoundKeys {
        private Vector128<byte> _element;
    }

    public AesCtr(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv) {
        if (key.Length != KeySize) {
            throw new ArgumentException($"The key must be {KeySize} bytes long.", nameof(key));
        }
        if (iv.Length != BlockSize) {
            throw new ArgumentException($"The IV must be {BlockSize} bytes long.", nameof(iv));
        }

        _counterHigh = BinaryPrimitives.ReadUInt64BigEndian(iv);
        _counterLow = BinaryPrimitives.ReadUInt64BigEndian(iv.Slice(sizeof(ulong)));
        ExpandKey(key, MemoryMarshal.AsBytes((Span<Vector128<byte>>) _roundKeys));
    }

    /// <summary>
    ///     Encrypts or decrypts <paramref name="data" /> in place. A long input can be passed in pieces, as long as
    ///     every piece but the last is a multiple of 16 bytes.
    /// </summary>
    public void Transform(Span<byte> data) {
        int blocks = data.Length / BlockSize;
        Span<byte> whole = data.Slice(0, blocks * BlockSize);
        if (X86Aes.IsSupported) {
            TransformX86(whole);
        } else if (ArmAes.IsSupported) {
            TransformArm(whole);
        } else {
            TransformPortable(whole);
        }

        Span<byte> tail = data.Slice(whole.Length);
        if (tail.Length > 0) {
            Span<byte> block = stackalloc byte[BlockSize];
            block.Clear();
            tail.CopyTo(block);
            Transform(block);
            block.Slice(0, tail.Length).CopyTo(tail);
        }
    }

    // One block at a time is enough: the blocks do not depend on each other, so the CPU overlaps them by itself.
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void TransformX86(Span<byte> data) {
        Vector128<byte> k0 = _roundKeys[0], k1 = _roundKeys[1], k2 = _roundKeys[2], k3 = _roundKeys[3], k4 = _roundKeys[4];
        Vector128<byte> k5 = _roundKeys[5], k6 = _roundKeys[6], k7 = _roundKeys[7], k8 = _roundKeys[8], k9 = _roundKeys[9];
        Vector128<byte> k10 = _roundKeys[10], k11 = _roundKeys[11], k12 = _roundKeys[12], k13 = _roundKeys[13], k14 = _roundKeys[14];
        ulong high = _counterHigh, low = _counterLow;

        foreach (ref Vector128<byte> block in MemoryMarshal.Cast<byte, Vector128<byte>>(data)) {
            Vector128<byte> state = CounterBlock(high, low) ^ k0;
            state = X86Aes.Encrypt(state, k1);
            state = X86Aes.Encrypt(state, k2);
            state = X86Aes.Encrypt(state, k3);
            state = X86Aes.Encrypt(state, k4);
            state = X86Aes.Encrypt(state, k5);
            state = X86Aes.Encrypt(state, k6);
            state = X86Aes.Encrypt(state, k7);
            state = X86Aes.Encrypt(state, k8);
            state = X86Aes.Encrypt(state, k9);
            state = X86Aes.Encrypt(state, k10);
            state = X86Aes.Encrypt(state, k11);
            state = X86Aes.Encrypt(state, k12);
            state = X86Aes.Encrypt(state, k13);
            block ^= X86Aes.EncryptLast(state, k14);

            if (++low == 0) {
                high++;
            }
        }

        _counterHigh = high;
        _counterLow = low;
    }

    // The Arm instruction adds the round key before the substitution instead of after the column mix, so every key
    // moves one step and the last one is a plain xor.
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void TransformArm(Span<byte> data) {
        Vector128<byte> k0 = _roundKeys[0], k1 = _roundKeys[1], k2 = _roundKeys[2], k3 = _roundKeys[3], k4 = _roundKeys[4];
        Vector128<byte> k5 = _roundKeys[5], k6 = _roundKeys[6], k7 = _roundKeys[7], k8 = _roundKeys[8], k9 = _roundKeys[9];
        Vector128<byte> k10 = _roundKeys[10], k11 = _roundKeys[11], k12 = _roundKeys[12], k13 = _roundKeys[13], k14 = _roundKeys[14];
        ulong high = _counterHigh, low = _counterLow;

        foreach (ref Vector128<byte> block in MemoryMarshal.Cast<byte, Vector128<byte>>(data)) {
            Vector128<byte> state = CounterBlock(high, low);
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k0));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k1));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k2));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k3));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k4));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k5));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k6));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k7));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k8));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k9));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k10));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k11));
            state = ArmAes.MixColumns(ArmAes.Encrypt(state, k12));
            block ^= ArmAes.Encrypt(state, k13) ^ k14;

            if (++low == 0) {
                high++;
            }
        }

        _counterHigh = high;
        _counterLow = low;
    }

    // For CPUs without AES instructions. Straight from FIPS 197, one byte at a time.
    internal void TransformPortable(Span<byte> data) {
        ReadOnlySpan<byte> sbox = SBox;
        ReadOnlySpan<byte> keys = MemoryMarshal.AsBytes((Span<Vector128<byte>>) _roundKeys);
        Span<byte> state = stackalloc byte[BlockSize];
        Span<byte> shifted = stackalloc byte[BlockSize];

        for (int offset = 0; offset < data.Length; offset += BlockSize) {
            BinaryPrimitives.WriteUInt64BigEndian(state, _counterHigh);
            BinaryPrimitives.WriteUInt64BigEndian(state.Slice(sizeof(ulong)), _counterLow);
            Xor(state, keys);

            for (int round = 1; round <= Rounds; round++) {
                for (int i = 0; i < BlockSize; i++) {
                    // row i % 4 moves left by that many columns
                    shifted[i] = sbox[state[(i + i % 4 * 4) % BlockSize]];
                }
                for (int column = 0; column < BlockSize; column += 4) {
                    byte a = shifted[column], b = shifted[column + 1], c = shifted[column + 2], d = shifted[column + 3];
                    if (round < Rounds) {
                        int all = a ^ b ^ c ^ d;
                        state[column] = (byte) (a ^ all ^ Double(a ^ b));
                        state[column + 1] = (byte) (b ^ all ^ Double(b ^ c));
                        state[column + 2] = (byte) (c ^ all ^ Double(c ^ d));
                        state[column + 3] = (byte) (d ^ all ^ Double(d ^ a));
                    } else {
                        shifted.Slice(column, 4).CopyTo(state.Slice(column));
                    }
                }
                Xor(state, keys.Slice(round * BlockSize));
            }
            Xor(data.Slice(offset, BlockSize), state);

            if (++_counterLow == 0) {
                _counterHigh++;
            }
        }
    }

    private static void Xor(Span<byte> target, ReadOnlySpan<byte> other) {
        for (int i = 0; i < BlockSize; i++) {
            target[i] ^= other[i];
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> CounterBlock(ulong high, ulong low) {
        return Vector128.Create(BinaryPrimitives.ReverseEndianness(high), BinaryPrimitives.ReverseEndianness(low)).AsByte();
    }

    private static void ExpandKey(ReadOnlySpan<byte> key, Span<byte> expanded) {
        Debug.Assert(expanded.Length == (Rounds + 1) * BlockSize);
        ReadOnlySpan<byte> sbox = SBox;
        key.CopyTo(expanded);

        int roundConstant = 1;
        for (int i = KeySize; i < expanded.Length; i += 4) {
            byte a = expanded[i - 4], b = expanded[i - 3], c = expanded[i - 2], d = expanded[i - 1];
            if (i % KeySize == 0) {
                (a, b, c, d) = ((byte) (sbox[b] ^ roundConstant), sbox[c], sbox[d], sbox[a]);
                roundConstant = Double(roundConstant);
            } else if (i % KeySize == BlockSize) {
                (a, b, c, d) = (sbox[a], sbox[b], sbox[c], sbox[d]);
            }

            expanded[i] = (byte) (expanded[i - KeySize] ^ a);
            expanded[i + 1] = (byte) (expanded[i - KeySize + 1] ^ b);
            expanded[i + 2] = (byte) (expanded[i - KeySize + 2] ^ c);
            expanded[i + 3] = (byte) (expanded[i - KeySize + 3] ^ d);
        }
    }

    // Multiplies by x in the AES field.
    private static byte Double(int value) {
        return (byte) (value << 1 ^ (value >> 7 & 1) * 0x1B);
    }

    // Walks the field with a generator and its inverse side by side, so p * q is always 1, and applies the affine
    // transform to the inverse.
    private static byte[] CreateSBox() {
        byte[] result = new byte[256];
        result[0] = 0x63;

        byte p = 1, q = 1;
        do {
            p ^= Double(p);
            q ^= (byte) (q << 1);
            q ^= (byte) (q << 2);
            q ^= (byte) (q << 4);
            if ((q & 0x80) != 0) {
                q ^= 0x09;
            }
            result[p] = (byte) (q ^ byte.RotateLeft(q, 1) ^ byte.RotateLeft(q, 2) ^ byte.RotateLeft(q, 3) ^ byte.RotateLeft(q, 4) ^ 0x63);
        } while (p != 1);

        return result;
    }
}
