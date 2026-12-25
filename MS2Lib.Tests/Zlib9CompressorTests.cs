using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace MS2Lib.Tests
{
    [TestClass]
    public class Zlib9CompressorTests
    {
        // The lengths and hashes come from stock zlib 1.3.1 at level 9. The zlib that .NET 8 uses on Windows and the one
        // in .NET 9 and later get both inputs wrong, and so does stock zlib with any of its search limits changed.
        [TestMethod]
        [DataRow(2, 32, 10, 32768, 14051, "a4861616b6435df938ae9e1613e9556071e3adc7d6fcfe18af7f0f9d8b620057", "more matches than zlib looks at")]
        [DataRow(256, 1, 30, -1, 47608, "83e587ed4bc83b6f1fdc8f45bcc2fb97dc9459b4d4e5a1b7aef9dde3464e5430", "matches at the largest distance")]
        public void Compress_AtTheLimitsOfTheSearch_EqualsStockZlib(int letters, int step, int copies, int maxDistance, int expectedLength, string expectedHash, string description)
        {
            AssertCompressed(CompressorInputs.Generate(letters, step, copies, maxDistance), expectedLength, expectedHash, description);
        }

        // Then nothing is written until a block is full, while the search has long moved past what the block starts with.
        [TestMethod]
        public void Compress_NoThreeBytesRepeat_EqualsStockZlib()
        {
            AssertCompressed(CompressorInputs.GenerateWithoutRepeats(100_000), 73662, "31dcd00159ab95c19fbc1d879defdfac3b9f68c9b161ac52ccee2910ce487b8a", "only literals");
        }

        // The same match at the largest distance, once with the earlier bytes at the start of zlib's buffer, where they do not
        // count. They only get there in a file that ends inside the buffer, so one more byte makes the difference.
        [TestMethod]
        [DataRow(65_535, 49619, "2694198628e939e5bb0b7453c2b1ee232ea753f4a6288ea15570f4d15c9ee976", "at the start of the buffer")]
        [DataRow(65_536, 49618, "dbde469627a0f9b7d364a6830ebe48e64ebdb4e4c577730b0df294ffecd60e5a", "not at the start of the buffer")]
        public void Compress_MatchWhereBufferMoves_EqualsStockZlib(int length, int expectedLength, string expectedHash, string description)
        {
            byte[] source = CompressorInputs.Generate(64, 1, 0, 1, length: length);
            source.AsSpan(65_274 - 32_506, 20).CopyTo(source.AsSpan(65_274));

            AssertCompressed(source, expectedLength, expectedHash, description);
        }

        // A block ends after 16383 literals and matches. When a match at the very end fills it, zlib adds an empty block, and
        // when a literal does, it does not.
        [TestMethod]
        [DataRow(60_000, 16_381, 43927, "5617191904f4faa80a1a1df0a7e26fedf529cf8dd95a1bef9042842bf85a6eab", "a literal after a match fills it")]
        [DataRow(60_000, 16_382, 43928, "37ae04034ee3c4a1af7c64961e1d127d8daf28daf001f77e77b72d785a172624", "a match fills it")]
        [DataRow(60_000, 16_383, 43928, "2ee85d2ed58f46bb0c9a16980b3e99b2131164e6b6c0c191bfacb35b306297af", "a match comes right after it")]
        [DataRow(16_402, 16_382, 11881, "60755ef032cf29fda38ce904bea9ec42095011d7d9e26abed38de94612f33154", "a match at the end fills it")]
        [DataRow(16_383, 16_383, 11874, "9475666f906efea6b422fc6166a0a77669471ad838c6667a8e9e5559e88f2a2b", "a literal at the end fills it")]
        public void Compress_BlockIsFull_EqualsStockZlib(int length, int literals, int expectedLength, string expectedHash, string description)
        {
            byte[] source = CompressorInputs.GenerateWithoutRepeats(length);
            source.AsSpan(100, Math.Min(20, length - literals)).CopyTo(source.AsSpan(literals));

            AssertCompressed(source, expectedLength, expectedHash, description);
        }

        // As the packer uses it. Tables, positions and totals carry over from one input to the next, and a mistake in that
        // can still give a valid stream, only not the one of zlib.
        [TestMethod]
        public void Compress_ManyInputsOnOneInstance_EqualsStockZlib()
        {
            var compressor = new Zlib9Compressor();
            byte[] compressed = Array.Empty<byte>();
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            for (uint seed = 1; seed <= 2000; seed++)
            {
                int length = compressor.Compress(CompressorInputs.Generate(seed), ref compressed);
                hash.AppendData(compressed, 0, length);
            }

            Assert.AreEqual("6e3d90968dd5e4dccae15d8259cbd98d3a3e987b3c29ece67fbcaa6d5ade888b", Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant());
        }

        // Inputs that nobody has tried yet, for whoever changes the compressor. It needs stock zlib to compare with, and that is
        // what .NET 8 uses on Linux, unless the distribution has replaced it.
        [TestMethod]
        public void Compress_RandomInputs_EqualsPlatformZlib()
        {
            if (!int.TryParse(Environment.GetEnvironmentVariable("MS2LIB_FUZZ_SECONDS"), out int seconds))
            {
                Assert.Inconclusive("Set MS2LIB_FUZZ_SECONDS to run it.");
            }
            byte[] known = DeflateWithPlatformZlib(CompressorInputs.Generate(2, 32, 10, 32768));
            Assert.AreEqual("a4861616b6435df938ae9e1613e9556071e3adc7d6fcfe18af7f0f9d8b620057", Convert.ToHexString(SHA256.HashData(known)).ToLowerInvariant(), "This platform has another zlib.");

            // odd and always 2 more, so never 0
            int lastSeed = Environment.TickCount | 1;
            var failures = new ConcurrentQueue<string>();
            var time = Stopwatch.StartNew();
            Task[] tasks = Enumerable.Range(0, Environment.ProcessorCount).Select(_ => Task.Run(() =>
            {
                var compressor = new Zlib9Compressor();
                byte[] compressed = Array.Empty<byte>();
                while (time.Elapsed.TotalSeconds < seconds && failures.IsEmpty)
                {
                    uint seed = (uint)Interlocked.Add(ref lastSeed, 2);
                    byte[] source = CompressorInputs.Generate(seed);
                    byte[] expected = DeflateWithPlatformZlib(source);
                    if (!IsCompressedTo(compressor))
                    {
                        failures.Enqueue($"seed {seed}, {source.Length} bytes, {(IsCompressedTo(new Zlib9Compressor()) ? "not" : "also")} on a new instance");
                    }

                    bool IsCompressedTo(Zlib9Compressor instance)
                    {
                        int length = instance.Compress(source, ref compressed);
                        return compressed.AsSpan(0, length).SequenceEqual(expected);
                    }
                }
            })).ToArray();
            Task.WaitAll(tasks);

            Assert.AreEqual(0, failures.Count, string.Join(Environment.NewLine, failures));
        }

        private static byte[] DeflateWithPlatformZlib(byte[] source)
        {
            using var result = new MemoryStream();
            using (var stream = new ZLibStream(result, CompressionLevel.SmallestSize, true))
            {
                stream.Write(source);
            }

            return result.ToArray();
        }

        private static void AssertCompressed(byte[] source, int expectedLength, string expectedHash, string description)
        {
            byte[] compressed = Array.Empty<byte>();

            int length = new Zlib9Compressor().Compress(source, ref compressed);

            // First whether it is a zlib stream of the source at all, because then the rest says how it differs.
            CollectionAssert.AreEqual(source, Decompress(compressed, length, source.Length), $"{description}: does not decompress to the source");
            Assert.AreEqual(expectedLength, length, description);
            Assert.AreEqual(expectedHash, Convert.ToHexString(SHA256.HashData(compressed.AsSpan(0, length))).ToLowerInvariant(), description);
        }

        private static byte[] Decompress(byte[] compressed, int length, int maxLength)
        {
            // One byte of room for output that goes on too long
            byte[] result = new byte[maxLength + 1];
            using var stream = new ZLibStream(new MemoryStream(compressed, 0, length), CompressionMode.Decompress);
            try
            {
                return result.AsSpan(0, stream.ReadAtLeast(result, result.Length, false)).ToArray();
            }
            catch (InvalidDataException)
            {
                return null;
            }
        }

        // On Linux the platform's zlib gives the right bytes, so there only the code can show that nothing uses it.
        [TestMethod]
        public void Library_UsesPlatformZlib_OnlyToDecompress()
        {
            const byte newobj = 0x73;
            const byte ldcI4Decompress = 0x16 + (int)CompressionMode.Decompress;

            Module module = typeof(Zlib9Compressor).Module;
            int found = 0;
            foreach (Type type in module.GetTypes())
            {
                foreach (MethodBase method in type.GetMembers(BindingFlags.DeclaredOnly | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static).OfType<MethodBase>())
                {
                    byte[] code = method.GetMethodBody()?.GetILAsByteArray() ?? Array.Empty<byte>();
                    for (int i = 1; i + 4 < code.Length; i++)
                    {
                        if (code[i] == newobj && ResolveConstructor(module, BitConverter.ToInt32(code, i + 1)) is { } constructor
                            && constructor.DeclaringType.Namespace == typeof(ZLibStream).Namespace)
                        {
                            Assert.AreEqual(typeof(CompressionMode), constructor.GetParameters()[^1].ParameterType, $"{type}.{method.Name} makes a stream with {constructor}");
                            Assert.AreEqual(ldcI4Decompress, code[i - 1], $"{type}.{method.Name} compresses with {constructor.DeclaringType}");
                            found++;
                        }
                    }
                }
            }

            Assert.AreNotEqual(0, found, "this test no longer sees the stream that reading an archive uses");
        }

        private static MethodBase ResolveConstructor(Module module, int token)
        {
            try
            {
                return module.ResolveMethod(token) as ConstructorInfo;
            }
            catch (Exception ex) when (ex is ArgumentException or BadImageFormatException)
            {
                // the byte was part of something else
                return null;
            }
        }
    }
}
