using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace MS2Lib.Tests
{
    [TestClass]
    public class ArchiveOutputTests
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

        private void WriteArchive(string content)
        {
            File.WriteAllText(_header, content + " header");
            File.WriteAllText(_data, content + " data");
        }

        private static void Fill(ArchiveOutput output, string content)
        {
            output.Header.Write(Encoding.ASCII.GetBytes(content + " header"));
            RandomAccess.Write(output.Data, Encoding.ASCII.GetBytes(content + " data"), 0);
        }

        /// <summary>Checks both files of the archive, and that nothing but them and the others is in the folder.</summary>
        private void AssertArchive(string content, params string[] others)
        {
            Assert.AreEqual(content + " header, " + content + " data", File.ReadAllText(_header) + ", " + File.ReadAllText(_data));
            CollectionAssert.AreEquivalent(others.Append(_header).Append(_data).ToArray(), Directory.GetFiles(_folder));
        }

        [TestMethod]
        public void Commit_OldArchive_ReplacesOnlyThat()
        {
            WriteArchive("old");
            string[] backups = { _header + ".old", _data + ".old" };
            foreach (string backup in backups)
            {
                File.WriteAllText(backup, "made by hand");
            }

            using (var output = new ArchiveOutput(_header, _data))
            {
                Fill(output, "new");
                output.Commit();
            }

            AssertArchive("new", backups);
            foreach (string backup in backups)
            {
                Assert.AreEqual("made by hand", File.ReadAllText(backup));
            }
        }

        [TestMethod]
        public void Commit_LeftoversOfKilledRun_ReplacesThem()
        {
            foreach (string path in new[] { _header, _data })
            {
                File.WriteAllText(path + ".partial", "longer than what comes in its place");
                File.WriteAllText(path + ".replaced", "older");
            }

            using (var output = new ArchiveOutput(_header, _data))
            {
                Fill(output, "new");
                output.Commit();
            }

            AssertArchive("new");
        }

        [TestMethod]
        public void Dispose_WithoutCommit_KeepsOldArchive()
        {
            WriteArchive("old");

            using (var output = new ArchiveOutput(_header, _data))
            {
                Fill(output, "new");
            }

            AssertArchive("old");
        }

        [TestMethod]
        public void Commit_FolderHasNameOfHeader_PutsOldDataBack()
        {
            File.WriteAllText(_data, "old");

            using (var output = new ArchiveOutput(_header, _data))
            {
                Fill(output, "new");
                Directory.CreateDirectory(_header);
                try
                {
                    output.Commit();
                    Assert.Fail("The last rename cannot have worked.");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }

            Assert.AreEqual("old", File.ReadAllText(_data));
            CollectionAssert.AreEqual(new[] { _data }, Directory.GetFiles(_folder));
        }

        [TestMethod]
        public void Commit_LastRenameFails_PutsOldArchiveBack()
        {
            if (OperatingSystem.IsWindows())
            {
                Assert.Inconclusive("An open file cannot be taken away there.");
            }
            WriteArchive("old");

            using (var output = new ArchiveOutput(_header, _data))
            {
                Fill(output, "new");
                File.Delete(_header + ".partial");
                Assert.ThrowsException<FileNotFoundException>(output.Commit);
            }

            AssertArchive("old");
        }

        [TestMethod]
        public void Commit_LastRenameFailsWithoutOldArchive_LeavesNothing()
        {
            if (OperatingSystem.IsWindows())
            {
                Assert.Inconclusive("An open file cannot be taken away there.");
            }

            using (var output = new ArchiveOutput(_header, _data))
            {
                Fill(output, "new");
                File.Delete(_header + ".partial");
                Assert.ThrowsException<FileNotFoundException>(output.Commit);
            }

            Assert.AreEqual(0, Directory.GetFiles(_folder).Length);
        }

        [TestMethod]
        [DataRow(1)]
        [DataRow(2)]
        [DataRow(3)]
        public void Commit_LastRenameFailsAfterKilledRun_PutsOldArchiveBack(int renamesOfKilledRun)
        {
            if (OperatingSystem.IsWindows())
            {
                Assert.Inconclusive("An open file cannot be taken away there.");
            }
            WriteArchive("old");
            File.Move(_header, _header + ".replaced");
            if (renamesOfKilledRun > 1)
            {
                File.Move(_data, _data + ".replaced");
            }
            if (renamesOfKilledRun > 2)
            {
                File.WriteAllText(_data, "from the killed run");
            }

            using (var output = new ArchiveOutput(_header, _data))
            {
                Fill(output, "new");
                File.Delete(_header + ".partial");
                Assert.ThrowsException<FileNotFoundException>(output.Commit);
            }

            AssertArchive("old");
        }

        [TestMethod]
        [DataRow(1)]
        [DataRow(2)]
        [DataRow(3)]
        public void Commit_AfterKilledRun_ReplacesOldArchive(int renamesOfKilledRun)
        {
            WriteArchive("old");
            File.Move(_header, _header + ".replaced");
            if (renamesOfKilledRun > 1)
            {
                File.Move(_data, _data + ".replaced");
            }
            if (renamesOfKilledRun > 2)
            {
                File.WriteAllText(_data, "from the killed run");
            }

            using (var output = new ArchiveOutput(_header, _data))
            {
                Fill(output, "new");
                output.Commit();
            }

            AssertArchive("new");
        }

        [TestMethod]
        public void Constructor_OldArchiveInUse_ThrowsAndLeavesNothing()
        {
            WriteArchive("old");

            foreach (string path in new[] { _header, _data })
            {
                using FileStream reader = File.OpenRead(path);
                Assert.ThrowsException<IOException>(() => new ArchiveOutput(_header, _data));
            }

            AssertArchive("old");
        }

        [TestMethod]
        public void Constructor_OtherRunNotFinished_Throws()
        {
            using (var output = new ArchiveOutput(_header, _data))
            {
                Fill(output, "new");
                Assert.ThrowsException<IOException>(() => new ArchiveOutput(_header, _data));
                output.Commit();
                Assert.ThrowsException<IOException>(() => new ArchiveOutput(_header, _data));
            }

            AssertArchive("new");
        }

        [TestMethod]
        public void Commit_OtherRunStartsMeanwhile_LeavesOneWholeArchive()
        {
            using var barrier = new Barrier(2);
            bool isSecondCommitted = false;
            const int rounds = 1000;
            Task second = Task.Run(() =>
            {
                for (int i = 0; i < rounds; i++)
                {
                    barrier.SignalAndWait();
                    // so that it meets the other one at every step
                    Thread.SpinWait(i % 100 * 20);
                    try
                    {
                        using var output = new ArchiveOutput(_header, _data);
                        Fill(output, "second");
                        output.Commit();
                        isSecondCommitted = true;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        isSecondCommitted = false;
                    }
                    barrier.SignalAndWait();
                }
            });

            var broken = new List<string>();
            for (int i = 0; i < rounds; i++)
            {
                File.Delete(_header);
                File.Delete(_data);
                using (var output = new ArchiveOutput(_header, _data))
                {
                    Fill(output, "first");
                    barrier.SignalAndWait();
                    output.Commit();
                }
                barrier.SignalAndWait();

                string content = isSecondCommitted ? "second" : "first";
                string header = ReadIfThere(_header), data = ReadIfThere(_data);
                if (header != content + " header" || data != content + " data")
                {
                    broken.Add($"round {i}: '{header}' and '{data}' instead of the {content}");
                }
            }
            second.Wait();

            Assert.AreEqual(0, broken.Count, string.Join(Environment.NewLine, broken.Take(10)));

            static string ReadIfThere(string path) => File.Exists(path) ? File.ReadAllText(path) : "no file";
        }

        [TestMethod]
        public void Commit_Links_ReplacesWhatTheyPointTo()
        {
            if (OperatingSystem.IsWindows())
            {
                Assert.Inconclusive("Making a link takes special rights there.");
            }
            string elsewhere = Directory.CreateDirectory(Path.Combine(_folder, "elsewhere")).FullName;
            foreach (string path in new[] { _header, _data })
            {
                File.WriteAllText(Path.Combine(elsewhere, Path.GetFileName(path)), "old");
                File.CreateSymbolicLink(path, Path.Combine("elsewhere", Path.GetFileName(path)));
            }

            using (var output = new ArchiveOutput(_header, _data))
            {
                Fill(output, "new");
                output.Commit();
            }

            AssertArchive("new");
            Assert.IsNotNull(new FileInfo(_header).LinkTarget);
            Assert.IsNotNull(new FileInfo(_data).LinkTarget);
            Assert.AreEqual(2, Directory.GetFiles(elsewhere).Length);
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void Commit_OldArchive_KeepsItsFileMode(bool isAfterKilledRun)
        {
            if (OperatingSystem.IsWindows())
            {
                Assert.Inconclusive("Files have no mode there.");
            }
            const UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead;
            WriteArchive("old");
            File.SetUnixFileMode(_data, mode);
            if (isAfterKilledRun)
            {
                File.Move(_header, _header + ".replaced");
                File.Move(_data, _data + ".replaced");
            }

            using (var output = new ArchiveOutput(_header, _data))
            {
                Fill(output, "new");
                output.Commit();
            }

            Assert.AreEqual(mode, File.GetUnixFileMode(_data));
        }
    }
}
