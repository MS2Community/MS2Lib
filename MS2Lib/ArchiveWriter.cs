using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace MS2Lib;

/// <summary>A run of consecutive files that one worker packs, and the bytes they become.</summary>
internal sealed class PackedSegment {
    public int Index { get; init; }
    public int FirstFile { get; init; }
    public int FileCount { get; init; }
    public long InputLength { get; init; }
    public long Work { get; init; }

    public byte[] Buffer { get; private set; }
    public int Length { get; private set; }
    public bool IsTaken { get; set; }
    public bool IsPacked { get; set; }

    /// <summary>What this segment counts for against the memory limit: the most it may need, then the size of its buffer.</summary>
    public long ClaimedLength { get; set; }

    public long MaxLength => InputLength / 3 * 4 + FileCount * 32L;

    public Span<byte> Append(int length) {
        int start = Length;
        int needed = checked(start + length);
        if (Buffer is null || Buffer.Length < needed) {
            // A segment of one file is as long as it will get. The others start small, because most files compress well.
            long wanted = FileCount == 1 ? needed : Math.Max(needed, Buffer is null ? MaxLength / 4 : 2L * Buffer.Length);
            byte[] bigger = ArrayPool<byte>.Shared.Rent((int) Math.Min(wanted, Array.MaxLength));
            Buffer.AsSpan(0, start).CopyTo(bigger);
            Release();
            Buffer = bigger;
        }
        Length = needed;

        return Buffer.AsSpan(start, length);
    }

    public void Append(Stream stream, long length) {
        stream.ReadExactly(Append(checked((int) length)));
    }

    public void Release() {
        if (Buffer != null) {
            ArrayPool<byte>.Shared.Return(Buffer);
            Buffer = null;
        }
    }
}

/// <summary>
///     Writes an archive from any number of files in a bounded amount of memory.
///     <para>
///         Worker threads each take a segment, a run of consecutive files, and turn it into the exact bytes the data
///         file holds. The calling thread writes finished segments in archive order, where each one starts at the end of
///         the one before. A table thread follows in the same order and writes down the file headers as their sizes and
///         offsets become known. Only deflating them has to wait for the last one.
///     </para>
/// </summary>
internal sealed class ArchiveWriter {
    // Files are grouped so that 144,000 small ones do not mean 144,000 handovers and writes.
    private const long SegmentWork = 256 << 10;
    private const long MinSegmentWork = 16 << 10;
    private const long SegmentInputLength = 1 << 20;

    // Opening and closing a file costs about as much as deflating this many bytes, and encrypting is that many times faster.
    private const long WorkPerFile = 2048;
    private const long StoredBytesPerWork = 16;

    // Packed segments that wait for an earlier one to be written, plus those being packed.
    private const long MaxPendingLength = 384L << 20;

    // About what a file takes in either table of the header, so that they hardly have to grow.
    private const int TableRowLength = 64;

    private readonly ArchiveInput _input;
    private readonly IMS2SizeHeader[] _sizes;
    private readonly PackedSegment[] _segments;
    private readonly PackedSegment[] _schedule;
    private readonly long _maxPendingLength;

    private readonly List<Thread> _threads = new();
    private readonly object _gate = new();
    private int _scheduled;
    private int _firstNotTaken;
    private int _written;
    private long _pendingLength;
    private Exception _failure;

    private (Stream Stream, IMS2SizeHeader Size) _fileInfos;
    private (Stream Stream, IMS2SizeHeader Size) _fileHeaders;

    private ArchiveWriter(ArchiveInput input, int workers, long maxPendingLength) {
        _input = input;
        _maxPendingLength = maxPendingLength;
        _sizes = new IMS2SizeHeader[input.Count];
        _segments = Split(input, workers);
        _schedule = Schedule(_segments, workers);
    }

    public static void Write(ArchiveInput input, string headerFilePath, string dataFilePath) {
        using var output = new ArchiveOutput(headerFilePath, dataFilePath);
        Write(input, output.Header, output.Data);
        output.Commit();
    }

    public static void Write(ArchiveInput input, FileStream header, SafeFileHandle data, long maxPendingLength = MaxPendingLength) {
        if (input.Count == 0) {
            throw new ArgumentException("There are no files to put in the archive.");
        }

        int workers = Environment.ProcessorCount;
        new ArchiveWriter(input, workers, maxPendingLength).Run(header, data, workers);
    }

    #region Planning
    private static PackedSegment[] Split(ArchiveInput input, int workers) {
        long[] lengths = new long[input.Count];
        long[] works = new long[input.Count];
        long remaining = 0;
        for (int i = 0; i < input.Count; i++) {
            (lengths[i], bool deflate) = input.Estimate(i);
            works[i] = WorkPerFile + (deflate ? lengths[i] : lengths[i] / StoredBytesPerWork);
            remaining += works[i];
        }

        var segments = new List<PackedSegment>();
        for (int first = 0; first < lengths.Length;) {
            // Smaller towards the end, so that the workers run out of segments at the same time.
            long limit = Math.Clamp(remaining / (workers * 4), MinSegmentWork, SegmentWork);
            long work = works[first];
            long length = lengths[first];
            int next = first + 1;
            while (next < lengths.Length && work + works[next] <= limit && length + lengths[next] <= SegmentInputLength) {
                work += works[next];
                length += lengths[next];
                next++;
            }

            segments.Add(new PackedSegment {
                Index = segments.Count,
                FirstFile = first,
                FileCount = next - first,
                InputLength = length,
                Work = work,
            });
            remaining -= work;
            first = next;
        }

        return segments.ToArray();
    }

    // Segments are written in archive order, and one that takes long holds up all that come after it. So each one starts
    // in time to be done when its turn comes, but no earlier, because until then it only takes up memory.
    private static PackedSegment[] Schedule(PackedSegment[] segments, int workers) {
        long end = segments.Sum(segment => segment.Work) / workers;
        long[] starts = new long[segments.Length];
        long turn = 0;
        for (int i = 0; i < segments.Length; i++) {
            long work = segments[i].Work;
            turn += work;
            // Length is a rough measure, one byte can take several times as long as another. So a big file near the end
            // gets twice the time, or it would still be running when everything else is done.
            starts[i] = Math.Min(turn / workers - work, end - 2 * work);
        }

        var schedule = (PackedSegment[]) segments.Clone();
        Array.Sort(starts, schedule);

        return schedule;
    }
    #endregion

    private void Run(FileStream header, SafeFileHandle data, int workers) {
        try {
            Start(PackFileHeaders, "table");
            for (int i = 0; i < Math.Min(workers, _segments.Length); i++) {
                bool isFirst = i == 0;
                Start(() => {
                    if (isFirst) {
                        PackFileInfos();
                    }
                    PackSegments();
                }, "pack");
            }

            WriteSegments(data);
        } catch (Exception ex) {
            Fail(ex);
        }
        foreach (Thread thread in _threads) {
            thread.Join();
        }
        if (_failure != null) {
            ExceptionDispatchInfo.Throw(_failure);
        }

        WriteHeader(header);
    }

    #region Threads
    private void Start(Action action, string name) {
        var thread = new Thread(() => {
            try {
                action();
            } catch (Exception ex) {
                Fail(ex);
            }
        }) {
            IsBackground = true,
            Name = name,
        };
        // One that does not start, for want of memory or because there are too many, must not be waited for.
        thread.Start();
        _threads.Add(thread);
    }

    private void Fail(Exception ex) {
        lock (_gate) {
            _failure ??= ex;
            Monitor.PulseAll(_gate);
        }
    }

    /// <summary>Waits for a segment to be packed. Returns null once the run has failed.</summary>
    private PackedSegment WaitForSegment(int index) {
        PackedSegment segment = _segments[index];
        lock (_gate) {
            while (!segment.IsPacked && _failure == null) {
                Monitor.Wait(_gate);
            }

            return _failure == null ? segment : null;
        }
    }
    #endregion

    #region Workers
    private void PackSegments() {
        var buffers = new PackBuffers();
        while (TakeSegment() is { } segment) {
            for (int i = 0; i < segment.FileCount; i++) {
                int file = segment.FirstFile + i;
                _sizes[file] = _input.Pack(file, buffers, segment);
            }
            buffers.Trim();

            lock (_gate) {
                segment.IsPacked = true;
                Claim(segment, segment.Buffer?.Length ?? 0);
                Monitor.PulseAll(_gate);
            }
        }
    }

    private PackedSegment TakeSegment() {
        lock (_gate) {
            while (_failure == null && FirstNotTaken(_schedule, ref _scheduled) is { } segment) {
                // Without room for it, only the segment that is next to be written may go ahead, because nothing but
                // writing that one gives memory back.
                if (_pendingLength + segment.MaxLength > _maxPendingLength) {
                    segment = FirstNotTaken(_segments, ref _firstNotTaken);
                    if (segment.Index != _written) {
                        Monitor.Wait(_gate);
                        continue;
                    }
                }

                segment.IsTaken = true;
                Claim(segment, segment.MaxLength);
                return segment;
            }

            return null;
        }
    }

    private static PackedSegment FirstNotTaken(PackedSegment[] segments, ref int index) {
        while (index < segments.Length && segments[index].IsTaken) {
            index++;
        }

        return index < segments.Length ? segments[index] : null;
    }

    private void Claim(PackedSegment segment, long length) {
        _pendingLength += length - segment.ClaimedLength;
        segment.ClaimedLength = length;
    }
    #endregion

    #region Data file
    private void WriteSegments(SafeFileHandle output) {
        long offset = 0;
        for (int i = 0; i < _segments.Length; i++) {
            PackedSegment segment = WaitForSegment(i);
            if (segment == null) {
                return;
            }

            RandomAccess.Write(output, segment.Buffer.AsSpan(0, segment.Length), offset);
            offset += segment.Length;
            segment.Release();

            lock (_gate) {
                _written = i + 1;
                Claim(segment, 0);
                Monitor.PulseAll(_gate);
            }
        }

        if (offset == 0) {
            throw new ArgumentException("The files to put in the archive are all empty.");
        }
    }
    #endregion

    #region Header file
    private void PackFileInfos() {
        IMS2FileInfoCrypto crypto = _input.Repository.GetFileInfoReaderCrypto();
        // stays open, because a repository may return a stream that reads it only when the header is written
        var table = new MemoryStream(_input.Count * TableRowLength);
        using (var writer = new StreamWriter(table, Encoding.ASCII, 1 << 10, true)) {
            writer.NewLine = "\r\n";
            for (int i = 0; i < _input.Count; i++) {
                crypto.WriteAsync(writer, _input.GetInfo(i)).GetAwaiter().GetResult();
            }
        }

        table.Position = 0;
        _fileInfos = _input.Repository.GetEncryptionStreamAsync(table, table.Length, true).GetAwaiter().GetResult();
    }

    private void PackFileHeaders() {
        IMS2FileHeaderCrypto crypto = _input.Repository.GetFileHeaderCrypto();
        // stays open, because a repository may return a stream that reads it only when the header is written
        var table = new MemoryStream(_input.Count * TableRowLength);

        long offset = 0;
        for (int i = 0; i < _segments.Length; i++) {
            PackedSegment segment = WaitForSegment(i);
            if (segment == null) {
                return;
            }

            for (int file = segment.FirstFile; file < segment.FirstFile + segment.FileCount; file++) {
                IMS2SizeHeader size = _sizes[file];
                crypto.WriteAsync(table, new MS2FileHeader(size, _input.GetId(file), offset, _input.GetCompressionType(file))).GetAwaiter().GetResult();
                offset += size.EncodedSize;
            }
        }

        table.Position = 0;
        _fileHeaders = _input.Repository.GetEncryptionStreamAsync(table, table.Length, true).GetAwaiter().GetResult();
    }

    private void WriteHeader(FileStream output) {
        using (var writer = new BinaryWriter(output, Encoding.ASCII, true)) {
            writer.Write((uint) _input.Repository.CryptoMode);
        }
        _input.Repository.GetArchiveHeaderCrypto().WriteAsync(output, _fileInfos.Size, _fileHeaders.Size, _input.Count).GetAwaiter().GetResult();

        using (_fileInfos.Stream)
        using (_fileHeaders.Stream) {
            _fileInfos.Stream.CopyTo(output);
            _fileHeaders.Stream.CopyTo(output);
        }
    }
    #endregion
}
