using System;
using System.Buffers;
using System.Buffers.Text;
using System.IO;
using System.IO.Compression;
using System.Threading.Tasks;

namespace MS2Lib;

public static class CryptoHelper {
    // Small enough to stay in the L1 cache between the two steps, and a multiple of both a cipher block and the three
    // bytes that base64 turns into four.
    private const int PieceLength = 12 << 10;

    // How archives store an empty file. Zlib9Compressor returns nothing for one.
    private static ReadOnlySpan<byte> EmptyZlibStream => [0x78, 0xDA, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];

    [ThreadStatic]
    private static Zlib9Compressor _threadCompressor;

    #region Decrypt
    public static async Task<MemoryStream> GetDecryptionStreamAsync(Stream input, IMS2SizeHeader size, IMultiArray key, IMultiArray iv, bool zlibCompressed) {
        int encodedLength = checked((int) size.EncodedSize);
        byte[] encoded = ArrayPool<byte>.Shared.Rent(encodedLength);
        byte[] payload = ArrayPool<byte>.Shared.Rent(Base64.GetMaxDecodedFromUtf8Length(encodedLength));
        try {
            int read = await input.ReadAtLeastAsync(encoded.AsMemory(0, encodedLength), encodedLength, false).ConfigureAwait(false);
            // missing bytes are not valid base64, so they fail below
            encoded.AsSpan(read, encodedLength - read).Clear();

            if (Base64.DecodeFromUtf8(encoded.AsSpan(0, encodedLength), payload, out _, out int payloadLength) != OperationStatus.Done) {
                throw new IOException("invalid characters encountered in base64 data");
            }
            if (payloadLength != size.CompressedSize) {
                throw new ArgumentException("Compressed bytes from input do not match with header size.", nameof(input));
            }

            new AesCtr(key[(uint) size.CompressedSize], iv[(uint) size.CompressedSize]).Transform(payload.AsSpan(0, payloadLength));

            byte[] bytes = new byte[size.Size];
            using var payloadStream = new MemoryStream(payload, 0, payloadLength, false);
            using Stream readStream = zlibCompressed ? new ZLibStream(payloadStream, CompressionMode.Decompress) : payloadStream;
            if (readStream.ReadAtLeast(bytes, bytes.Length, false) != size.Size) {
                throw new ArgumentException("Size bytes from input do not match with header size.", nameof(input));
            }

            return new MemoryStream(bytes);
        } finally {
            ArrayPool<byte>.Shared.Return(encoded);
            ArrayPool<byte>.Shared.Return(payload);
        }
    }
    #endregion

    #region Encrypt
    public static async Task<(MemoryStream output, IMS2SizeHeader size)> GetEncryptionStreamAsync(Stream input, long inputSize, IMultiArray key, IMultiArray iv, bool zlibCompress) {
        byte[] payload = new byte[inputSize];
        int read = await input.ReadAtLeastAsync(payload, payload.Length, false).ConfigureAwait(false);
        if (read != inputSize) {
            throw new EndOfStreamException();
        }

        int payloadLength = payload.Length;
        if (zlibCompress) {
            byte[] compressed = Array.Empty<byte>();
            payloadLength = Deflate(_threadCompressor ??= new Zlib9Compressor(), payload, ref compressed);
            payload = compressed;
        }

        byte[] encoded = new byte[GetEncodedLength(payloadLength)];
        EncryptAndEncode(payload.AsSpan(0, payloadLength), key, iv, encoded);

        // the last argument lets callers at the buffer
        return (new MemoryStream(encoded, 0, encoded.Length, true, true), new MS2SizeHeader(encoded.Length, payloadLength, inputSize));
    }

    /// <summary>Deflates one file or header table, and returns the length of the result.</summary>
    internal static int Deflate(Zlib9Compressor compressor, ReadOnlySpan<byte> source, ref byte[] destination) {
        if (!source.IsEmpty) {
            return compressor.Compress(source, ref destination);
        }

        PackBuffers.EnsureLength(ref destination, EmptyZlibStream.Length);
        EmptyZlibStream.CopyTo(destination);
        return EmptyZlibStream.Length;
    }

    internal static int GetEncodedLength(int payloadLength) {
        return Base64.GetMaxEncodedToUtf8Length(payloadLength);
    }

    /// <summary>
    ///     Encrypts <paramref name="payload" /> in place and writes it as base64 to <paramref name="destination" />, which
    ///     must be exactly as long as <see cref="GetEncodedLength" /> says.
    /// </summary>
    internal static void EncryptAndEncode(Span<byte> payload, IMultiArray key, IMultiArray iv, Span<byte> destination) {
        var cipher = new AesCtr(key[payload.Length], iv[payload.Length]);
        while (payload.Length > 0) {
            Span<byte> piece = payload.Slice(0, Math.Min(payload.Length, PieceLength));
            cipher.Transform(piece);
            Base64.EncodeToUtf8(piece, destination, out _, out int written);
            payload = payload.Slice(piece.Length);
            destination = destination.Slice(written);
        }
    }
    #endregion
}
