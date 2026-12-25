using System;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace MS2Lib.Tests
{
    [TestClass]
    public class AesCtrTests
    {
        private static byte[] RandomBytes(Random random, int length)
        {
            byte[] result = new byte[length];
            random.NextBytes(result);

            return result;
        }

        private static byte[] Expected(byte[] key, byte[] iv, byte[] data)
        {
            IBufferedCipher cipher = CipherUtilities.GetCipher("AES/CTR/NoPadding");
            cipher.Init(true, new ParametersWithIV(ParameterUtilities.CreateKeyParameter("AES", key), iv));

            return cipher.DoFinal(data);
        }

        [TestMethod]
        public void Transform_AnyLength_EqualsBouncyCastle()
        {
            var random = new Random(1);
            foreach (int length in Enumerable.Range(1, 300).Concat(new[] { 4095, 4096, 4097, 100_001 }))
            {
                byte[] key = RandomBytes(random, 32), iv = RandomBytes(random, 16), data = RandomBytes(random, length);
                byte[] expected = Expected(key, iv, data);

                new AesCtr(key, iv).Transform(data);

                CollectionAssert.AreEqual(expected, data, $"length {length}");
            }
        }

        [TestMethod]
        [DataRow(7, "the low half of the counter overflows into the high half")]
        [DataRow(0, "the whole counter wraps around to zero")]
        public void Transform_CounterOverflow_EqualsBouncyCastle(int firstSetByte, string description)
        {
            var random = new Random(2);
            byte[] key = RandomBytes(random, 32), iv = new byte[16], data = RandomBytes(random, 1000);
            Array.Fill(iv, (byte)0xFF, firstSetByte + 1, 15 - firstSetByte);
            iv[firstSetByte] = 0xFF;
            iv[15] = 0xF0;
            byte[] expected = Expected(key, iv, data);

            new AesCtr(key, iv).Transform(data);

            CollectionAssert.AreEqual(expected, data, description);
        }

        [TestMethod]
        public void Transform_InPieces_EqualsWhole()
        {
            var random = new Random(3);
            byte[] key = RandomBytes(random, 32), iv = RandomBytes(random, 16), data = RandomBytes(random, 1000);
            byte[] expected = Expected(key, iv, data);

            var cipher = new AesCtr(key, iv);
            cipher.Transform(data.AsSpan(0, 16));
            cipher.Transform(data.AsSpan(16, 480));
            cipher.Transform(data.AsSpan(496));

            CollectionAssert.AreEqual(expected, data);
        }

        [TestMethod]
        public void TransformPortable_ManyBlocks_EqualsBouncyCastle()
        {
            var random = new Random(4);
            for (int blocks = 1; blocks < 60; blocks++)
            {
                byte[] key = RandomBytes(random, 32), iv = RandomBytes(random, 16), data = RandomBytes(random, blocks * 16);
                Array.Fill(iv, (byte)0xFF, 8, 7);
                byte[] expected = Expected(key, iv, data);

                new AesCtr(key, iv).TransformPortable(data);

                CollectionAssert.AreEqual(expected, data, $"{blocks} blocks");
            }
        }
    }
}
