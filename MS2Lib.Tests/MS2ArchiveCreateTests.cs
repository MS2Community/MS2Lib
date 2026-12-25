using System;
using System.Collections.Generic;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Microsoft.Win32.SafeHandles;

namespace MS2Lib.Tests
{
    [TestClass]
    public class MS2ArchiveCreateTests
    {
        private string _folder;
        private string _header;
        private string _data;

        [TestInitialize]
        public void Initialize()
        {
            _folder = Directory.CreateTempSubdirectory("ms2lib").FullName;
            _header = Path.Combine(_folder, "archive.m2h");
            _data = Path.Combine(_folder, "archive.m2d");
        }

        [TestCleanup]
        public void Cleanup()
        {
            Directory.Delete(_folder, true);
        }

        private MS2SourceFile AddFile(string name, byte[] content, CompressionType compressionType = CompressionType.Zlib, bool removeCarriageReturns = false)
        {
            string path = Path.Combine(_folder, "source", name);
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            File.WriteAllBytes(path, content);

            return new MS2SourceFile(path, name, compressionType, removeCarriageReturns);
        }

        private Task CreateAsync(MS2CryptoMode mode, params MS2SourceFile[] files) =>
            MS2Archive.CreateAsync(Repositories.Repos[mode], files, _header, _data);

        private static async Task<byte[]> ReadAsync(IMS2File file)
        {
            await using Stream stream = await file.GetStreamAsync();
            using var result = new MemoryStream();
            await stream.CopyToAsync(result);

            return result.ToArray();
        }

        [TestMethod]
        [DataRow(MS2CryptoMode.MS2F)]
        [DataRow(MS2CryptoMode.NS2F)]
        public async Task CreateAsync_ManyFiles_LoadsBackTheSame(MS2CryptoMode mode)
        {
            var random = new Random(5);
            var contents = new List<byte[]>();
            var files = new List<MS2SourceFile>();
            for (int i = 0; i < 700; i++)
            {
                // mostly small, a few big ones, the last one biggest
                byte[] content = new byte[i == 699 ? 3_000_000 : i % 100 == 50 ? 600_000 : random.Next(3000)];
                random.NextBytes(content.AsSpan(0, content.Length / 2));
                contents.Add(content);
                files.Add(AddFile($"folder/{i:d3}", content, i % 3 == 0 ? CompressionType.Png : CompressionType.Zlib));
            }

            await CreateAsync(mode, files.ToArray());

            using IMS2Archive archive = await MS2Archive.GetAndLoadArchiveAsync(_header, _data);
            Assert.AreEqual(files.Count, archive.Count);
            for (int i = 0; i < files.Count; i++)
            {
                Assert.IsTrue(archive.TryGetValue(i + 1, out IMS2File file));
                Assert.AreEqual(files[i].Name, file.Name);
                Assert.AreEqual(files[i].CompressionType, file.Header.CompressionType);
                CollectionAssert.AreEqual(contents[i], await ReadAsync(file), file.Name);
            }
        }

        [TestMethod]
        public async Task CreateAsync_EmptyFiles_StoresEmptyZlibStreams()
        {
            await CreateAsync(MS2CryptoMode.MS2F,
                AddFile("a.bin", Array.Empty<byte>()),
                AddFile("b.png", Array.Empty<byte>(), CompressionType.Png),
                AddFile("c.xml", new[] { (byte)'\r' }, removeCarriageReturns: true));

            using IMS2Archive archive = await MS2Archive.GetAndLoadArchiveAsync(_header, _data);
            CollectionAssert.AreEqual(new long[] { 8, 0, 8 }, archive.OrderBy(f => f.Id).Select(f => f.Header.Size.CompressedSize).ToArray());
            foreach (IMS2File file in archive)
            {
                Assert.AreEqual(0, (await ReadAsync(file)).Length);
            }
        }

        [TestMethod]
        public async Task CreateAsync_TextFile_LosesOnlyCarriageReturns()
        {
            await CreateAsync(MS2CryptoMode.MS2F, AddFile("a.xml", "a\r\n\rb\r\r\n"u8.ToArray(), removeCarriageReturns: true), AddFile("b.bin", "a\r\n"u8.ToArray()));

            using IMS2Archive archive = await MS2Archive.GetAndLoadArchiveAsync(_header, _data);
            Assert.IsTrue(archive.TryGetValue(1, out IMS2File text));
            Assert.IsTrue(archive.TryGetValue(2, out IMS2File binary));
            CollectionAssert.AreEqual("a\nb\n"u8.ToArray(), await ReadAsync(text));
            CollectionAssert.AreEqual("a\r\n"u8.ToArray(), await ReadAsync(binary));
        }

        [TestMethod]
        public async Task CreateAsync_FileCannotBeRead_KeepsPreviousArchive()
        {
            await CreateAsync(MS2CryptoMode.MS2F, AddFile("old", new byte[100]));
            byte[] header = File.ReadAllBytes(_header), data = File.ReadAllBytes(_data);
            MS2SourceFile missing = AddFile("missing", new byte[100]);
            File.Delete(missing.FilePath);

            await Assert.ThrowsExceptionAsync<FileNotFoundException>(() => CreateAsync(MS2CryptoMode.MS2F, AddFile("new", new byte[100]), missing));

            CollectionAssert.AreEqual(header, File.ReadAllBytes(_header));
            CollectionAssert.AreEqual(data, File.ReadAllBytes(_data));
            CollectionAssert.AreEquivalent(new[] { _header, _data }, Directory.GetFiles(_folder));
        }

        [TestMethod]
        public async Task CreateAsync_FileTooBig_ThrowsWithItsName()
        {
            MS2SourceFile file = AddFile("big", Array.Empty<byte>());
            using (FileStream stream = File.OpenWrite(file.FilePath))
            {
                // only a length, which takes no space on most file systems
                stream.SetLength(1_600_000_001);
            }

            var exception = await Assert.ThrowsExceptionAsync<IOException>(() => CreateAsync(MS2CryptoMode.MS2F, file));

            StringAssert.Contains(exception.Message, file.FilePath);
        }

        // Then a worker may only go ahead with the segment that is written next, and a mistake there makes all of them wait forever.
        [TestMethod]
        [Timeout(60_000)]
        [DataRow(0L)]
        [DataRow(1L << 20)]
        public async Task Write_LittleMemory_EqualsCreateAsync(long maxPendingLength)
        {
            var random = new Random(7);
            MS2SourceFile[] files = Enumerable.Range(0, 100).Select(i =>
            {
                byte[] content = new byte[i % 10 == 9 ? 700_000 : random.Next(50_000)];
                random.NextBytes(content.AsSpan(0, content.Length / 2));
                return AddFile($"{i:d2}", content, i % 3 == 0 ? CompressionType.Png : CompressionType.Zlib);
            }).ToArray();
            await CreateAsync(MS2CryptoMode.MS2F, files);

            string header2 = Path.Combine(_folder, "other.m2h"), data2 = Path.Combine(_folder, "other.m2d");
            await using (FileStream header = File.Create(header2))
            {
                using SafeFileHandle data = File.OpenHandle(data2, FileMode.Create, FileAccess.Write);
                ArchiveWriter.Write(new SourceFileInput(Repositories.Repos[MS2CryptoMode.MS2F], files), header, data, maxPendingLength);
            }

            CollectionAssert.AreEqual(File.ReadAllBytes(_header), File.ReadAllBytes(header2));
            CollectionAssert.AreEqual(File.ReadAllBytes(_data), File.ReadAllBytes(data2));
        }

        [TestMethod]
        public async Task CreateAsync_OtherRepository_StoresWhatItReturns()
        {
            var repo = new FakeCryptoRepository((MS2CryptoMode)12345, TestHelper.EncodingTest, "decrypted", "encrypted", new MS2SizeHeader(9, 20, 30));

            await MS2Archive.CreateAsync(repo, new[] { AddFile("a", new byte[100]), AddFile("b", new byte[100]) }, _header, _data);

            Assert.AreEqual("encryptedencrypted", File.ReadAllText(_data));
        }

        /// <summary>Changes nothing, and returns streams that read what they were given only when they are read.</summary>
        private sealed class LazyRepository : IMS2ArchiveCryptoRepository
        {
            private readonly IMS2ArchiveCryptoRepository _repo = Repositories.Repos[MS2CryptoMode.MS2F];

            public MS2CryptoMode CryptoMode => _repo.CryptoMode;

            public IMS2ArchiveHeaderCrypto GetArchiveHeaderCrypto() => _repo.GetArchiveHeaderCrypto();
            public IMS2FileInfoCrypto GetFileInfoReaderCrypto() => _repo.GetFileInfoReaderCrypto();
            public IMS2FileHeaderCrypto GetFileHeaderCrypto() => _repo.GetFileHeaderCrypto();

            public Task<Stream> GetDecryptionStreamAsync(Stream input, IMS2SizeHeader size, bool zlibCompressed) =>
                Task.FromResult<Stream>(new BufferedStream(input));

            public Task<(Stream output, IMS2SizeHeader size)> GetEncryptionStreamAsync(Stream input, long inputSize, bool zlibCompress) =>
                Task.FromResult<(Stream, IMS2SizeHeader)>((new BufferedStream(input), new MS2SizeHeader(inputSize, inputSize, inputSize)));
        }

        [TestMethod]
        public async Task CreateAsync_LazyRepository_StoresAndReadsTheFiles()
        {
            byte[] content = { 1, 2, 3, 4, 5 };
            var repo = new LazyRepository();
            await MS2Archive.CreateAsync(repo, new[] { AddFile("a", content) }, _header, _data);
            CollectionAssert.AreEqual(content, File.ReadAllBytes(_data));
            StringAssert.Contains(File.ReadAllText(_header), "1,a");

            using var archive = new MS2Archive(repo);
            using MemoryMappedFile mapped = MemoryMappedFile.CreateFromFile(_data);
            var file = new MS2File(archive, mapped, new MS2FileInfo("1", "a"), new MS2FileHeader(new MS2SizeHeader(5, 5, 5), 1, 0, CompressionType.Zlib), true);
            CollectionAssert.AreEqual(content, (await ReadAsync(file)).Take(5).ToArray());
        }

        [TestMethod]
        public async Task CreateAsync_FileWithoutLength_ReadsIt()
        {
            const string path = "/proc/version";
            if (!File.Exists(path) || new FileInfo(path).Length != 0)
            {
                Assert.Inconclusive("Only Linux has such files.");
            }

            await MS2Archive.CreateAsync(Repositories.Repos[MS2CryptoMode.MS2F], new[] { new MS2SourceFile(path, "a", CompressionType.Zlib, false) }, _header, _data);

            using var archive = new MS2Archive(Repositories.Repos[MS2CryptoMode.MS2F]);
            await archive.LoadAsync(_header, _data);
            CollectionAssert.AreEqual(File.ReadAllBytes(path), await ReadAsync(archive.Single()));
        }

        [TestMethod]
        public async Task SaveAsync_DataFileCutShort_Throws()
        {
            var random = new Random(7);
            byte[] content = new byte[5000];
            random.NextBytes(content);
            await CreateAsync(MS2CryptoMode.MS2F, AddFile("a", content));
            using (FileStream data = File.OpenWrite(_data))
            {
                data.SetLength(data.Length - 1000);
            }

            using var archive = new MS2Archive(Repositories.Repos[MS2CryptoMode.MS2F]);
            await archive.LoadAsync(_header, _data);

            await Assert.ThrowsExceptionAsync<EndOfStreamException>(() => archive.SaveAsync(Path.Combine(_folder, "copy.m2h"), Path.Combine(_folder, "copy.m2d")));
        }

        private sealed class OpenArchive : MS2Archive
        {
            public OpenArchive() : base(Repositories.Repos[MS2CryptoMode.MS2F]) { }

            public Task SaveAsync(FileStream headerStream, string dataFilePath) => SaveConcurrentAsync(headerStream, dataFilePath);

            public Task OpenAsync(FileStream headerStream, FileStream dataStream) => LoadAsync(headerStream, dataStream);
        }

        [TestMethod]
        public async Task LoadAsync_FromDerivedClass_ReadsTheGivenStream()
        {
            using var archive = new OpenArchive();
            await CreateAsync(MS2CryptoMode.MS2F, AddFile("a", new byte[] { 9, 9, 9, 9, 9 }));
            string otherHeader = Path.Combine(_folder, "other.m2h"), otherData = Path.Combine(_folder, "other.m2d");
            File.Copy(_header, otherHeader);
            File.Copy(_data, otherData);
            await archive.LoadAsync(otherHeader, otherData);
            archive.Clear();

            byte[] content = { 1, 2, 3, 4, 5 };
            await CreateAsync(MS2CryptoMode.MS2F, AddFile("a", content));

            await using FileStream headerStream = File.OpenRead(_header);
            // nobody else can open the file, not even the archive itself
            await using var dataStream = new FileStream(_data, FileMode.Open, FileAccess.Read, FileShare.None);
            await archive.OpenAsync(headerStream, dataStream);

            CollectionAssert.AreEqual(content, await ReadAsync(archive.Single()));
        }

        [TestMethod]
        public async Task SaveConcurrentAsync_FromDerivedClass_EqualsCreateAsync()
        {
            var random = new Random(6);
            byte[][] contents = Enumerable.Range(1, 50).Select(i => new byte[i * 100]).ToArray();
            using var archive = new OpenArchive();
            for (int i = 0; i < contents.Length; i++)
            {
                random.NextBytes(contents[i].AsSpan(0, contents[i].Length / 2));
                var info = new MS2FileInfo((i + 1).ToString(), $"folder/{i:d2}");
                var header = new MS2FileHeader(contents[i].Length, (uint)i + 1, 0, CompressionType.Zlib);
                archive.Add(new MS2File(archive, new MemoryStream(contents[i]), info, header, false));
            }
            await CreateAsync(MS2CryptoMode.MS2F, contents.Select((content, i) => AddFile($"folder/{i:d2}", content)).ToArray());

            string header2 = Path.Combine(_folder, "other.m2h"), data2 = Path.Combine(_folder, "other.m2d");
            await using (FileStream headerStream = File.Create(header2))
            {
                await archive.SaveAsync(headerStream, data2);
            }

            CollectionAssert.AreEqual(File.ReadAllBytes(_header), File.ReadAllBytes(header2));
            CollectionAssert.AreEqual(File.ReadAllBytes(_data), File.ReadAllBytes(data2));
        }

        [TestMethod]
        public async Task CreateAsync_NoFiles_Throws()
        {
            await Assert.ThrowsExceptionAsync<ArgumentException>(() => CreateAsync(MS2CryptoMode.MS2F));

            Assert.AreEqual(0, Directory.GetFiles(_folder).Length);
        }
    }
}
