using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace MS2Lib;

/// <summary>
///     Reads one part of an open file. Any number of these can share a handle, and unlike mapping a view for each file
///     in an archive, making one costs no system call.
/// </summary>
internal sealed class FileRangeStream : Stream {
    private readonly SafeFileHandle _file;
    private readonly long _start;
    private long _position;

    public FileRangeStream(SafeFileHandle file, long start, long length) {
        // both come from the header of the archive
        ArgumentOutOfRangeException.ThrowIfNegative(start);
        ArgumentOutOfRangeException.ThrowIfNegative(length);

        _file = file;
        _start = start;
        Length = length;
    }

    public override bool CanRead => true;
    public override bool CanSeek => true;
    public override bool CanWrite => false;
    public override long Length { get; }

    public override long Position {
        get => _position;
        set => _position = value >= 0 ? value : throw new ArgumentOutOfRangeException(nameof(value));
    }

    public override int Read(Span<byte> buffer) {
        int count = (int) Math.Clamp(Length - _position, 0, buffer.Length);
        int read = count == 0 ? 0 : RandomAccess.Read(_file, buffer.Slice(0, count), _start + _position);
        if (read == 0 && count > 0) {
            // Whoever copies this to its end would take what there is for all of it.
            throw new EndOfStreamException("The data file ends before the file that is being read.");
        }
        _position += read;

        return read;
    }

    public override int Read(byte[] buffer, int offset, int count) {
        return Read(buffer.AsSpan(offset, count));
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(Read(buffer.Span));
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) {
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override long Seek(long offset, SeekOrigin origin) {
        return Position = offset + origin switch {
            SeekOrigin.Begin => 0,
            SeekOrigin.Current => _position,
            _ => Length,
        };
    }

    public override void Flush() { }

    public override void SetLength(long value) {
        throw new NotSupportedException();
    }

    public override void Write(byte[] buffer, int offset, int count) {
        throw new NotSupportedException();
    }
}
