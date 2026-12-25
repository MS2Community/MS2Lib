using System;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;

namespace MS2Lib;

/// <summary>Adler-32, the checksum at the end of a zlib stream, with vector paths for x64 and arm64.</summary>
internal static unsafe class Adler32 {
    private const uint Modulus = 65521;
    // No sum overflows 32 bits in 5552 bytes, so that is how often it has to be reduced. A multiple of 32 below that.
    private const int BytesPerReduction = 5536;

    /// <summary>Continues the checksum <paramref name="adler"/>, which starts at 1.</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static uint Update(uint adler, byte* p, nuint length) {
        uint a = adler & 0xFFFF;
        uint b = adler >> 16;
        // The second sum adds up the first one after every byte. So a vector adds the first sum from before it once for
        // every byte, and its own bytes with weights that fall from the vector's size to 1.
        if (Avx2.IsSupported) {
            Vector256<sbyte> weights = Vector256.Create(32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, (sbyte) 1);
            Vector256<short> ones = Vector256.Create((short) 1);
            while (length >= 32) {
                nuint n = Math.Min(length, BytesPerReduction) & ~(nuint) 31;
                length -= n;
                b += a * (uint) n;
                Vector256<uint> sumA = Vector256<uint>.Zero;
                Vector256<uint> sumB = Vector256<uint>.Zero;
                Vector256<uint> before = Vector256<uint>.Zero;
                for (byte* end = p + n; p < end; p += 32) {
                    Vector256<byte> v = Vector256.Load(p);
                    before += sumA;
                    sumA += Avx2.SumAbsoluteDifferences(v, Vector256<byte>.Zero).AsUInt32();
                    sumB += Avx2.MultiplyAddAdjacent(Avx2.MultiplyAddAdjacent(v, weights), ones).AsUInt32();
                }
                a = (a + Vector256.Sum(sumA)) % Modulus;
                b = (b + 32 * (Vector256.Sum(before) % Modulus) + Vector256.Sum(sumB)) % Modulus;
            }
        } else if (Ssse3.IsSupported || AdvSimd.Arm64.IsSupported) {
            while (length >= 16) {
                nuint n = Math.Min(length, BytesPerReduction) & ~(nuint) 15;
                length -= n;
                b += a * (uint) n;
                Vector128<uint> sumA = Vector128<uint>.Zero;
                Vector128<uint> sumB = Vector128<uint>.Zero;
                Vector128<uint> before = Vector128<uint>.Zero;
                for (byte* end = p + n; p < end; p += 16) {
                    Vector128<byte> v = Vector128.Load(p);
                    before += sumA;
                    if (Ssse3.IsSupported) {
                        Vector128<sbyte> weights = Vector128.Create(16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, (sbyte) 1);
                        sumA += Sse2.SumAbsoluteDifferences(v, Vector128<byte>.Zero).AsUInt32();
                        sumB += Sse2.MultiplyAddAdjacent(Ssse3.MultiplyAddAdjacent(v, weights), Vector128.Create((short) 1)).AsUInt32();
                    } else {
                        Vector128<byte> weights = Vector128.Create(16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, (byte) 1);
                        sumA += AdvSimd.AddPairwiseWidening(AdvSimd.AddPairwiseWidening(v));
                        Vector128<ushort> products = AdvSimd.MultiplyWideningLower(v.GetLower(), weights.GetLower());
                        products = AdvSimd.MultiplyWideningUpperAndAdd(products, v, weights);
                        sumB += AdvSimd.AddPairwiseWidening(products);
                    }
                }
                a = (a + Vector128.Sum(sumA)) % Modulus;
                b = (b + 16 * (Vector128.Sum(before) % Modulus) + Vector128.Sum(sumB)) % Modulus;
            }
        }
        while (length > 0) {
            nuint n = Math.Min(length, BytesPerReduction);
            length -= n;
            for (byte* end = p + n; p < end; p++) {
                a += *p;
                b += a;
            }
            a %= Modulus;
            b %= Modulus;
        }
        return b << 16 | a;
    }
}
