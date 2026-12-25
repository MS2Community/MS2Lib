using System;

namespace MS2Lib.Tests
{
    /// <summary>Inputs for the compressor that come out the same on every run and every platform.</summary>
    internal static class CompressorInputs
    {
        /// <param name="copies">How many of a hundred steps repeat earlier bytes instead of adding a new one.</param>
        /// <param name="maxDistance">How far back those may be, or -1 for always exactly as far as zlib can reach.</param>
        public static byte[] Generate(int letters, int step, int copies, int maxDistance, int maxRun = 40, int length = 100_000, uint state = 1)
        {
            byte[] result = new byte[length];
            for (int count = 0; count < result.Length;)
            {
                if (Next(ref state, 100) < copies)
                {
                    int distance = maxDistance < 0 ? 32506 : Next(ref state, maxDistance) + 1;
                    int end = Math.Min(count + Next(ref state, maxRun) + 3, result.Length);
                    while (distance <= count && count < end)
                    {
                        result[count] = result[count - distance];
                        count++;
                    }
                }
                else
                {
                    result[count++] = (byte)(Next(ref state, letters) * step + 1);
                }
            }

            return result;
        }

        /// <summary>Mostly small ones of all kinds. Everything about them follows from the seed, which must not be 0.</summary>
        public static byte[] Generate(uint seed)
        {
            uint state = seed * 0x9E3779B1;
            int maxLength = Next(ref state, 10) switch { < 5 => 400, < 9 => 20_000, _ => 150_000 };
            int maxDistance = Next(ref state, 4) switch { 0 => -1, 1 => Next(ref state, 300) + 1, 2 => 4200, _ => 32768 };
            int letters = 1 << Next(ref state, 9);
            int step = Next(ref state, 2) == 0 ? 1 : 32;
            int copies = Next(ref state, Next(ref state, 100) + 1);
            int maxRun = Next(ref state, 4) == 0 ? 600 : 40;

            return Generate(letters, step, copies, maxDistance, maxRun, Next(ref state, maxLength) + 1, state);
        }

        /// <summary>Up to 1.5 MB without any three bytes that occur twice.</summary>
        public static byte[] GenerateWithoutRepeats(int length)
        {
            byte[] result = new byte[length];
            for (int i = 0; i < result.Length; i++)
            {
                int row = i / 3;
                result[i] = (byte)((i % 3) switch { 0 => row >> 13, 1 => 64 + (row >> 7) % 64, _ => 128 + row % 128 });
            }

            return result;
        }

        // xorshift, because the numbers from Random are not promised to stay the same
        private static int Next(ref uint state, int limit)
        {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            return (int)((state >> 8) % (uint)limit);
        }
    }
}
