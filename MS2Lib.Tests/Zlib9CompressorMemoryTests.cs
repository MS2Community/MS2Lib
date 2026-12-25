using System;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace MS2Lib.Tests
{
    // Apart from the other tests of the compressor, because a read outside the input does not fail this one, it ends the process.
    [TestClass]
    public unsafe class Zlib9CompressorMemoryTests
    {
        private const int Size = 1 << 16;

        // In an ordinary array a vector load past the end finds something, and mostly it does not even change the result.
        [TestMethod]
        [DataRow(1, 1, 0, 1, "the same byte over and over")]
        [DataRow(2, 32, 10, 32768, "many candidates")]
        [DataRow(64, 1, 30, 4200, "many matches")]
        [DataRow(256, 1, 0, 1, "nothing to compress")]
        public void Compress_InputBetweenUnreadablePages_ReadsNothingElse(int letters, int step, int copies, int maxDistance, string _)
        {
            var memory = new Span<byte>(AllocateBetweenUnreadablePages(), Size);
            CompressorInputs.Generate(letters, step, copies, maxDistance, length: Size).CopyTo(memory);
            var compressor = new Zlib9Compressor();
            byte[] compressed = Array.Empty<byte>();

            // All short ones, because the end can be anywhere in a vector. From 9216 on a part is read from the input itself, and
            // only the rest from a copy.
            foreach (int length in Enumerable.Range(1, 4200).Concat(Enumerable.Range(9200, 40)).Append(Size))
            {
                compressor.Compress(memory.Slice(Size - length), ref compressed);
                if (length % 50 == 0)
                {
                    compressor.Compress(memory.Slice(0, length), ref compressed);
                }
            }
        }

        /// <summary>Never freed, because this is all the tests need of it.</summary>
        private static byte* AllocateBetweenUnreadablePages()
        {
            nuint page = (nuint)Environment.SystemPageSize, size = Size;
            if (OperatingSystem.IsWindows())
            {
                byte* block = VirtualAlloc(null, page + size + page, 0x3000 /* MEM_COMMIT | MEM_RESERVE */, 1 /* PAGE_NOACCESS */);
                Assert.IsTrue(block != null && VirtualProtect(block + page, size, 4 /* PAGE_READWRITE */, out _), "no memory");
                return block + page;
            }
            if (OperatingSystem.IsLinux())
            {
                byte* block = mmap(null, page + size + page, 0 /* PROT_NONE */, 0x22 /* MAP_PRIVATE | MAP_ANONYMOUS */, -1, 0);
                Assert.IsTrue(block != (byte*)-1 && mprotect(block + page, size, 3 /* PROT_READ | PROT_WRITE */) == 0, "no memory");
                return block + page;
            }

            Assert.Inconclusive("Only for Windows and Linux.");
            return null;
        }

        [DllImport("kernel32")]
        private static extern byte* VirtualAlloc(void* address, nuint size, uint type, uint protection);

        [DllImport("kernel32")]
        private static extern bool VirtualProtect(void* address, nuint size, uint protection, out uint oldProtection);

        [DllImport("libc")]
        private static extern byte* mmap(void* address, nuint length, int protection, int flags, int file, nint offset);

        [DllImport("libc")]
        private static extern int mprotect(void* address, nuint length, int protection);
    }
}
