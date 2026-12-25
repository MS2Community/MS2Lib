using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32.SafeHandles;

namespace MS2Lib;

/// <summary>
///     A file on disk that goes into an archive. It is opened only when its turn to be packed comes.
/// </summary>
/// <param name="FilePath">Where the file is.</param>
/// <param name="Name">Its path inside the archive.</param>
/// <param name="CompressionType">How the archive stores it.</param>
/// <param name="RemoveCarriageReturns">Whether to drop every carriage return, which text files need to pack the same on every platform.</param>
/// <param name="LengthHint">How long the file is, for planning the work, if the caller already knows. Packing goes by the real length, but fails if hints far too small put more than 2 GB in one part of the work.</param>
public sealed record MS2SourceFile(string FilePath, string Name, CompressionType CompressionType, bool RemoveCarriageReturns, long? LengthHint = null);

/// <summary>The files that <see cref="ArchiveWriter" /> packs, in archive order.</summary>
internal abstract class ArchiveInput {
    protected ArchiveInput(IMS2ArchiveCryptoRepository repository) {
        Repository = repository;
    }

    public IMS2ArchiveCryptoRepository Repository { get; }

    public abstract int Count { get; }
    public abstract uint GetId(int index);
    public abstract IMS2FileInfo GetInfo(int index);
    public abstract CompressionType GetCompressionType(int index);

    /// <summary>About how long the file is, and whether it is still to be deflated. Only the order of the work depends on it.</summary>
    public abstract (long Length, bool Deflate) Estimate(int index);

    /// <summary>Appends the file to <paramref name="output" /> as the archive stores it.</summary>
    public abstract IMS2SizeHeader Pack(int index, PackBuffers buffers, PackedSegment output);
}

/// <summary>The buffers of one worker thread, kept from file to file.</summary>
internal sealed class PackBuffers {
    // Keeping big buffers takes less memory than dropping them, because dropped ones pile up until the next collection.
    private const int KeptLength = 64 << 20;

    public byte[] Input = Array.Empty<byte>();
    public byte[] Compressed = Array.Empty<byte>();

    public Zlib9Compressor Compressor { get; } = new();

    public static void EnsureLength(ref byte[] buffer, int length) {
        if (buffer.Length < length) {
            buffer = GC.AllocateUninitializedArray<byte>(Math.Max(length, Math.Min(buffer.Length * 2, KeptLength)));
        }
    }

    public void Trim() {
        if (Input.Length > KeptLength) {
            Input = Array.Empty<byte>();
        }
        if (Compressed.Length > KeptLength) {
            Compressed = Array.Empty<byte>();
        }
    }
}

/// <summary>Files that are still ordinary files on disk. Their ids are their positions, counting from 1.</summary>
internal sealed class SourceFileInput : ArchiveInput {
    // Base64 makes it a third longer, and that still has to fit in one array, also when the file does not compress at all.
    private const int MaxFileLength = 1_600_000_000;

    private readonly IReadOnlyList<MS2SourceFile> _files;

    public SourceFileInput(IMS2ArchiveCryptoRepository repository, IReadOnlyList<MS2SourceFile> files) : base(repository) {
        _files = files;
    }

    public override int Count => _files.Count;

    public override uint GetId(int index) {
        return (uint) index + 1;
    }

    public override IMS2FileInfo GetInfo(int index) {
        return new MS2FileInfo(GetId(index).ToString(), _files[index].Name);
    }

    public override CompressionType GetCompressionType(int index) {
        return _files[index].CompressionType;
    }

    public override (long Length, bool Deflate) Estimate(int index) {
        MS2SourceFile file = _files[index];
        return (file.LengthHint ?? GetLength(file.FilePath), file.CompressionType == CompressionType.Zlib);
    }

    public override IMS2SizeHeader Pack(int index, PackBuffers buffers, PackedSegment output) {
        MS2SourceFile file = _files[index];
        int length = Read(file, ref buffers.Input);
        bool compress = file.CompressionType.IsZlib();

        if (Repository is not IAesCtrRepository cipher) {
            var input = new MemoryStream(buffers.Input, 0, length, false);
            (Stream stream, IMS2SizeHeader size) = Repository.GetEncryptionStreamAsync(input, length, compress).GetAwaiter().GetResult();
            using (stream) {
                output.Append(stream, size.EncodedSize);
            }
            return size;
        }

        Span<byte> payload = buffers.Input.AsSpan(0, length);
        if (compress) {
            // The compressor would make a big enough array itself, but it would clear it, and only grow it to what one file needs.
            PackBuffers.EnsureLength(ref buffers.Compressed, length + length / 8 + 1024);
            int compressedLength = CryptoHelper.Deflate(buffers.Compressor, payload, ref buffers.Compressed);
            payload = buffers.Compressed.AsSpan(0, compressedLength);
        }
        int encodedLength = CryptoHelper.GetEncodedLength(payload.Length);
        CryptoHelper.EncryptAndEncode(payload, cipher.Key, cipher.IV, output.Append(encodedLength));

        return new MS2SizeHeader(encodedLength, payload.Length, length);
    }

    private static long GetLength(string path) {
        // a missing file is reported when it is its turn to be packed
        var info = new FileInfo(path);
        return info.Exists ? info.Length : 0;
    }

    private static int Read(MS2SourceFile file, ref byte[] buffer) {
        using SafeFileHandle handle = File.OpenHandle(file.FilePath);
        long fileLength = RandomAccess.GetLength(handle);
        if (fileLength > MaxFileLength) {
            throw new IOException($"The file '{file.FilePath}' is too big to pack.");
        }
        if (fileLength == 0) {
            // some file systems only find out how long a file is by reading it
            byte[] content = File.ReadAllBytes(file.FilePath);
            PackBuffers.EnsureLength(ref buffer, content.Length);
            content.CopyTo(buffer, 0);
            return file.RemoveCarriageReturns ? RemoveCarriageReturns(buffer.AsSpan(0, content.Length)) : content.Length;
        }

        int length = (int) fileLength;
        PackBuffers.EnsureLength(ref buffer, length);
        for (int total = 0; total < length;) {
            int read = RandomAccess.Read(handle, buffer.AsSpan(total, length - total), total);
            if (read == 0) {
                throw new EndOfStreamException($"The file '{file.FilePath}' got shorter while it was being read.");
            }
            total += read;
        }

        return file.RemoveCarriageReturns ? RemoveCarriageReturns(buffer.AsSpan(0, length)) : length;
    }

    private static int RemoveCarriageReturns(Span<byte> data) {
        int kept = data.IndexOf((byte) '\r');
        if (kept < 0) {
            return data.Length;
        }

        for (int i = kept + 1; i < data.Length; i++) {
            byte value = data[i];
            data[kept] = value;
            kept += value == (byte) '\r' ? 0 : 1;
        }

        return kept;
    }
}

/// <summary>Files that an <see cref="IMS2Archive" /> already holds, sorted by id.</summary>
internal sealed class ArchiveFileInput : ArchiveInput {
    private readonly IMS2File[] _files;

    public ArchiveFileInput(IMS2ArchiveCryptoRepository repository, IMS2File[] files) : base(repository) {
        _files = files;
    }

    public override int Count => _files.Length;

    public override uint GetId(int index) {
        return _files[index].Header.Id;
    }

    public override IMS2FileInfo GetInfo(int index) {
        return _files[index].Info;
    }

    public override CompressionType GetCompressionType(int index) {
        return _files[index].Header.CompressionType;
    }

    public override (long Length, bool Deflate) Estimate(int index) {
        IMS2File file = _files[index];
        return (file.Header.Size.EncodedSize, file is not MS2File { IsDataEncrypted: true } && file.Header.CompressionType == CompressionType.Zlib);
    }

    public override IMS2SizeHeader Pack(int index, PackBuffers buffers, PackedSegment output) {
        (Stream stream, IMS2SizeHeader size) = _files[index].GetStreamForArchivingAsync().GetAwaiter().GetResult();
        using (stream) {
            output.Append(stream, size.EncodedSize);
        }

        return size;
    }
}
