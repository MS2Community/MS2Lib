using System;
using System.IO;
using Microsoft.Win32.SafeHandles;

namespace MS2Lib;

/// <summary>
///     The two files of an archive that is being written. They grow next to their destination under another name and
///     take its place in <see cref="Commit" />, so a run that fails leaves the previous archive as it was.
/// </summary>
internal sealed class ArchiveOutput : IDisposable {
    private const string PartialExtension = ".partial";
    private const string ReplacedExtension = ".replaced";

    // No other run may touch the files until the last one has its new name, so they are renamed while they are open. On
    // Windows that has to be allowed when opening them, and on Linux anything but None lets others in.
    private static readonly FileShare Share = OperatingSystem.IsWindows() ? FileShare.Delete : FileShare.None;

    private readonly string _headerPath;
    private readonly string _dataPath;
    private FileStream _oldHeader;
    private FileStream _oldData;
    private bool _committed;

    public ArchiveOutput(string headerPath, string dataPath) {
        _headerPath = FollowLink(headerPath);
        _dataPath = FollowLink(dataPath);

        try {
            // Without a buffer, closing it writes nothing and so cannot fail on a full disk.
            Header = new FileStream(_headerPath + PartialExtension, FileMode.OpenOrCreate, FileAccess.Write, Share, 0);
            Data = File.OpenHandle(_dataPath + PartialExtension, FileMode.OpenOrCreate, FileAccess.Write, Share);
            _oldHeader = LockExisting(_headerPath);
            _oldData = LockExisting(_dataPath);
            // What a killed run has left in them goes only now. On Linux a file is opened first and locked after that, and
            // in between another run may have given it its final name. Then it is the archive, and locking that has just failed.
            Header.SetLength(0);
            RandomAccess.SetLength(Data, 0);
            CopyMode(_headerPath);
            CopyMode(_dataPath);
        } catch {
            Dispose();
            throw;
        }
    }

    public FileStream Header { get; }
    public SafeFileHandle Data { get; }

    public void Commit() {
        if (File.Exists(_headerPath)) {
            // from a run that was stopped inside this method, and out of date now that there is a complete archive again
            File.Delete(_headerPath + ReplacedExtension);
            File.Delete(_dataPath + ReplacedExtension);
        } else if (File.Exists(_headerPath + ReplacedExtension)) {
            // Here it was stopped before the new header came. Then these are the only complete archive there is, so they
            // go back to their names first. Data that has its final name by now belongs to the header that never came.
            _oldData?.Dispose();
            MoveExisting(_dataPath + ReplacedExtension, _dataPath);
            // locked before there is a header again, so that nobody can open the two and get one of them from the new archive
            _oldData = LockExisting(_dataPath);
            File.Move(_headerPath + ReplacedExtension, _headerPath);
            _oldHeader = LockExisting(_headerPath);
        }

        // Two files cannot change places in one step. The old header leaves first and the new one comes last, so being
        // stopped in between leaves an archive without a header, which nothing opens, and never the header of another.
        try {
            MoveExisting(_headerPath, _headerPath + ReplacedExtension);
            MoveExisting(_dataPath, _dataPath + ReplacedExtension);
            File.Move(_dataPath + PartialExtension, _dataPath);
            File.Move(_headerPath + PartialExtension, _headerPath);
        } catch {
            // Windows does not replace a file that is open.
            Data.Dispose();
            if (!File.Exists(_dataPath + PartialExtension)) {
                MoveExisting(_dataPath, _dataPath + PartialExtension);
            }
            MoveExisting(_dataPath + ReplacedExtension, _dataPath);
            MoveExisting(_headerPath + ReplacedExtension, _headerPath);
            throw;
        }
        _committed = true;

        TryDelete(_headerPath + ReplacedExtension);
        TryDelete(_dataPath + ReplacedExtension);
    }

    /// <summary>Removes whatever was not committed, and lets other runs at the archive again.</summary>
    public void Dispose() {
        // Only files this instance has open. Another run may be writing the same archive.
        if (!_committed && Header != null) {
            TryDelete(_headerPath + PartialExtension);
        }
        if (!_committed && Data != null) {
            TryDelete(_dataPath + PartialExtension);
        }

        Header?.Dispose();
        Data?.Dispose();
        _oldHeader?.Dispose();
        _oldData?.Dispose();
    }

    private static void MoveExisting(string source, string destination) {
        if (File.Exists(source)) {
            File.Move(source, destination, true);
        }
    }

    private static void TryDelete(string path) {
        try {
            File.Delete(path);
        } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) {
            // The name already says that the file is not the archive, and what the run itself came to matters more.
        }
    }

    // Replacing a file needs no write access to it, and does not care who has it open. A read-only archive or one in use
    // has to be an error all the same, so this keeps the old one open for writing until the new one takes its place.
    private static FileStream LockExisting(string path) {
        return Path.Exists(path) ? new FileStream(path, FileMode.Open, FileAccess.Write, Share) : null;
    }

    private static void CopyMode(string path) {
        // after a run that was stopped while renaming, the old archive may still have its other name
        string old = File.Exists(path) ? path : path + ReplacedExtension;
        if (!OperatingSystem.IsWindows() && File.Exists(old)) {
            File.SetUnixFileMode(path + PartialExtension, File.GetUnixFileMode(old));
        }
    }

    private static string FollowLink(string path) {
        return new FileInfo(path).LinkTarget is null ? path : File.ResolveLinkTarget(path, true).FullName;
    }
}
