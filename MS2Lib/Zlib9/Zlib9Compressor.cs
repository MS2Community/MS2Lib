using System;
using System.Diagnostics.CodeAnalysis;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace MS2Lib;

/// <summary>
/// Compresses to exactly the bytes of stock zlib 1.3.1 at level 9 (windowBits 15, memLevel 8, default strategy, the whole
/// input in one call), several times as fast and the same on every platform. One instance serves one thread and is meant to
/// be used for many inputs.
///
/// <para><b>What has to be reproduced.</b> zlib keeps a chain of earlier positions for every 15-bit hash of 3 bytes. At a
/// position it looks at the first 4096 of them (1024 when it already holds a match of 32 or more) and takes the longest
/// match, the nearest of those. deflate_slow holds a match back for as long as the next position has a longer one. So which
/// match is found depends on nothing but the input, and any other way to the longest and nearest match gives the same
/// bytes, as long as the limit on candidates is kept.</para>
///
/// <para><b>Links.</b> A pass ahead of the parse stores for every position the distance to the previous one with the same
/// 4 bytes, and the same for 3 bytes, both by hash. They do not depend on what the parse does.</para>
///
/// <para><b>Search.</b> A match at distance D repeats every 4-byte group inside it at distance D. To beat a match of length L
/// it needs L + 1 bytes, so D is at least the largest link among the groups of those. Most searches end right there, because
/// some group has no earlier occurrence in the window. The others follow the links of that group, usually a rare one, which
/// skips nearly everything zlib looks at. See <see cref="Search"/>.</para>
///
/// <para><b>Limits.</b> The search ignores zlib's limit on candidates, and only the match that is about to be used is
/// checked. How that is done without counting everything is in Zlib9Compressor.Limits.cs, together with the way out for
/// inputs on which following the links would take longer than zlib does.</para>
///
/// <para><b>Output.</b> <see cref="Zlib9BlockWriter"/> turns every 16383 literals and matches into a block.</para>
///
/// <para><b>Positions</b> are indices into the link arrays, not offsets in the input. They keep counting from one input to the
/// next, and move down by 32768 when they reach 65536. That way they fit the 16 bits of a table entry, and entries left by
/// an earlier input are only positions too far back, so nothing has to be cleared in between.</para>
/// </summary>
internal sealed unsafe partial class Zlib9Compressor {
    // zlib's constants for level 9.
    private const int WindowSize = 32768;
    private const int MaxDistance = 32506;
    private const int MaxMatch = 258;
    // A match of 3 bytes only counts up to this distance.
    private const int TooFar = 4096;
    private const int MaxChain = 4096;
    private const int GoodChain = 1024;
    private const int GoodLength = 32;
    private const int BlockSymbols = 16383;

    // Links are built this many positions at a time. The parse follows while they are still in the cache.
    private const int SegmentSize = 8192;
    // How far the parse stays behind the links. It looks at 16 positions at once for the start of a match, and from there
    // lazy evaluation moves at most 255 ahead, with matches of up to 258.
    private const int Reach = 544;
    // From this close to the end on, the work continues on a copy with padding, because vector loads would read past it.
    private const int TailMargin = 1024;
    private const int TailPadding = 320;
    private const int TailSize = WindowSize + Reach + SegmentSize + TailMargin + TailPadding;

    private const int Hash4Bits = 16;
    private const int Hash3Bits = 15;
    private const uint Multiplier = 0x9E3779B1;

    // The link arrays have room at both ends, for vector loads and because the parse trails behind when positions move.
    private const int LinkSlack = 1024;
    private const int LinkEntries = LinkSlack + 2 * WindowSize + LinkSlack;
    // From the link for 4 bytes to the one for 3 bytes at the same position. A constant, so that one pointer serves both.
    private const int To3 = LinkEntries;

    // One block for all tables, freed by the finalizer. They are only reachable through raw pointers, which the garbage
    // collector does not see, so Compress keeps this object alive until it is done.
    private readonly byte* _memory;
    // The latest position with every hash.
    private readonly ushort* _head4;
    private readonly ushort* _head3;
    // For every position the distance to the previous one with the same hash of 4 bytes, and To3 further on of 3 bytes.
    // Anything above MaxDistance means that there is none.
    private readonly ushort* _links;
    // The matches of the current block as Zlib9BlockWriter takes them, and its literals.
    private readonly uint* _matches;
    private readonly byte* _literals;
    private readonly byte* _tail;
    // Room for the hashes of a stretch of positions while they are linked.
    private readonly ushort* _hashes;
    private readonly ushort* _laneMasks;
    private readonly Zlib9BlockWriter _writer = new();

    // The first position of the next input, from 32768 to 65536. So an empty table entry, 0, is never in the window.
    private int _next = WindowSize;

    // The current input, and the position of its first byte.
    private byte* _source;
    private int _length;
    private int _start;
    // Where position 0 would be, in the input or in the copy of its tail, and the first and the last end of the bytes there.
    private byte* _window;
    private byte* _first;
    private byte* _end;

    // The current block: where it starts, where the literals start that are not in it yet, and what it holds.
    private int _blockStart;
    private int _literalStart;
    private int _symbols;
    private int _matchEntries;
    private int _literalCount;

    public Zlib9Compressor() {
        const int size = 2 * (1 << Hash4Bits) + 2 * (1 << Hash3Bits) + 2 * 2 * LinkEntries
            + 4 * (BlockSymbols + 1) + BlockSymbols + 1 + 32 + TailSize + 2 * 2 * (MaxStretch + 16) + 2 * 16 + LimitTablesSize + 64 * 16;
        _memory = (byte*) NativeMemory.AlignedAlloc(size, 4096);
        NativeMemory.Clear(_memory, size);
        byte* p = _memory;
        _head4 = (ushort*) Take(ref p, 2 * (1 << Hash4Bits));
        _head3 = (ushort*) Take(ref p, 2 * (1 << Hash3Bits));
        _links = (ushort*) Take(ref p, 2 * 2 * LinkEntries);
        _links += LinkSlack;
        _matches = (uint*) Take(ref p, 4 * (BlockSymbols + 1));
        _literals = Take(ref p, BlockSymbols + 1 + 32);
        _laneMasks = (ushort*) Take(ref p, 2 * 16);
        // The 8 from _laneMasks + count on hide the first 8 - count lanes.
        new Span<ushort>(_laneMasks, 8).Fill(ushort.MaxValue);
        _tail = Take(ref p, TailSize);
        _hashes = (ushort*) Take(ref p, 2 * 2 * (MaxStretch + 16));
        _hashTotals = (ushort*) Take(ref p, 2 * CountedHashes * TotalBlocks);
        _hashCounts = (ushort*) Take(ref p, 2 * HashClasses * WindowSegments);
        _hashSum = (ushort*) Take(ref p, 2 * HashClasses);
        _pairCounts = (ushort*) Take(ref p, 2 * PairStride * WindowSegments);
        _pairSum = (ushort*) Take(ref p, 2 * PairStride);
        if (p > _memory + size) {
            throw new InvalidOperationException("The tables do not fit.");
        }
        _pairs = _pairSum;
    }

    ~Zlib9Compressor() {
        NativeMemory.AlignedFree(_memory);
    }

    private static byte* Take(ref byte* p, int bytes) {
        byte* table = p;
        p += bytes + 63 & ~63;
        return table;
    }

    /// <summary>
    /// Compresses <paramref name="source"/> into <paramref name="destination"/>, which is replaced when it is too small, and
    /// returns the number of bytes written. Returns 0 for an empty input, where the .NET streams write nothing either. Takes up
    /// to 1.9 GB, because the destination has to have room for the worst case.
    /// </summary>
    public int Compress(ReadOnlySpan<byte> source, ref byte[] destination) {
        // No block is larger than its static encoding, which has at most 9 bits for a byte, and 10 for the block itself. Only
        // the last block can need those 10. A full block of literals is stored when that is smaller, with 8 bits a byte, and
        // one with matches takes less for the bytes in them.
        long bound = source.Length + ((long) source.Length >> 3) + 128;
        if (destination == null || destination.Length < bound) {
            destination = new byte[bound];
        }
        if (source.Length == 0) {
            return 0;
        }
        fixed (byte* src = source)
        fixed (byte* dst = destination) {
            _writer.Start(dst);
            uint adler = Run(src, source.Length);
            int written = (int) (_writer.Finish(adler) - dst);
            GC.KeepAlive(this);
            return written;
        }
    }

    // Everything that runs often is optimized at once instead of after 30 calls. A build of an archive takes a second or
    // two, and slow first versions would cost it more than what the profile of a run gains later.
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private uint Run(byte* source, int length) {
        int linked = _next;
        int s = linked;
        _source = source;
        _length = length;
        _start = s;
        _blockStart = s;
        _literalStart = s;
        _symbols = 0;
        _matchEntries = 0;
        _literalCount = 0;
        ResetLimits();
        byte* window = source - s;
        bool isInTail = false;
        uint adler = 1;
        while (true) {
            if (linked == 2 * WindowSize) {
                MoveDown();
                linked -= WindowSize;
                s -= WindowSize;
                window += WindowSize;
            }
            int inputEnd = _start + length;
            int end = Math.Min((linked | SegmentSize - 1) + 1, inputEnd);
            if (!isInTail && inputEnd - end < TailMargin) {
                // Matches reach back one window from s, and the literals that are not in a block yet even less.
                int first = Math.Max(_start, s - WindowSize);
                Unsafe.CopyBlockUnaligned(_tail, window + first, (uint) (inputEnd - first));
                new Span<byte>(_tail + (inputEnd - first), TailPadding).Clear();
                window = _tail - first;
                isInTail = true;
            }
            _window = window;
            _first = window + _start;
            _end = window + inputEnd;
            adler = Adler32.Update(adler, window + linked, (nuint) (end - linked));
            Link(window, linked, end, inputEnd);
            linked = end;
            // Right away, so that the next input does not meet entries of its own positions if this one ends in an exception.
            _next = linked;
            s = Parse(window, s, end == inputEnd ? end : end - Reach);
            if (_credit < 0) {
                ParseLikeZlib(s);
                adler = Adler32.Update(adler, source + (linked - _start), (nuint) (inputEnd - linked));
                break;
            }
            if (end == inputEnd) {
                break;
            }
            FlushLiterals(s);
        }
        FinishBlocks();
        return adler;
    }

    /// <summary>Moves all positions down by 32768.</summary>
    private void MoveDown() {
        MoveDown(_head4, 1 << Hash4Bits);
        MoveDown(_head3, 1 << Hash3Bits);
        // Buffer.MemoryCopy, because the two ranges overlap.
        const int kept = WindowSize + LinkSlack;
        Buffer.MemoryCopy(_links + 2 * WindowSize - kept, _links + WindowSize - kept, 2 * kept, 2 * kept);
        // Of the links for 3 bytes nothing is used beyond TooFar.
        const int kept3 = TooFar + LinkSlack;
        Buffer.MemoryCopy(_links + To3 + 2 * WindowSize - kept3, _links + To3 + WindowSize - kept3, 2 * kept3, 2 * kept3);
        _start -= WindowSize;
        _blockStart -= WindowSize;
        _literalStart -= WindowSize;
    }

    /// <summary>Entries that would become negative become 0, which reads as too far back.</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void MoveDown(ushort* head, int entries) {
        if (Avx2.IsSupported) {
            Vector256<ushort> by = Vector256.Create((ushort) WindowSize);
            for (int i = 0; i < entries; i += 16) {
                Vector256.StoreAligned(Avx2.SubtractSaturate(Vector256.LoadAligned(head + i), by), head + i);
            }
        } else {
            Vector128<ushort> by = Vector128.Create((ushort) WindowSize);
            for (int i = 0; i < entries; i += 8) {
                Vector128.StoreAligned(Vector128.Max(Vector128.LoadAligned(head + i), by) - by, head + i);
            }
        }
    }

    /// <summary>Links the positions from..to and counts what the limit on candidates needs.</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void Link(byte* window, int from, int to, int inputEnd) {
        // The last 3 positions do not start a group of 4 bytes any more, and the last 2 none of 3.
        int end4 = Math.Max(from, Math.Min(to, inputEnd - 3));
        int end3 = Math.Max(from, Math.Min(to, inputEnd - 2));
        LinkBoth(window, from, end4);
        ushort* links3 = _links + To3;
        for (nint v = end4; v < end3; v++) {
            uint hash = Hash3(Unsafe.ReadUnaligned<uint>(window + v));
            links3[v] = (ushort) ((uint) v - _head3[hash]);
            _head3[hash] = (ushort) v;
        }
        if (from < _start + WindowSize) {
            DropLinksBeforeInput(_links, from, end4);
            DropLinksBeforeInput(links3, from, end3);
        }
        // Positions without a group, and what vector loads see past the end.
        new Span<ushort>(_links + end4, to - end4 + 32).Fill(ushort.MaxValue);
        new Span<ushort>(links3 + end3, to - end3 + 32).Fill(ushort.MaxValue);
        CountCandidates(window, from, Math.Min(to, inputEnd - 1), end3);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint Hash4(uint bytes) => bytes * Multiplier >> 32 - Hash4Bits;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint Hash3(uint bytes) => (bytes << 8) * Multiplier >> 32 - Hash3Bits;

    /// <summary>
    /// Links the positions from..to by both hashes. In a stretch where every byte equals the one 16 before it, as in flat
    /// parts of textures, the links repeat as well, so they are copied, and the tables only get the last 16 positions.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void LinkBoth(byte* window, int from, int to) {
        ushort* links4 = _links;
        ushort* links3 = _links + To3;
        nint v = from;
        while (v < to) {
            nint limit = Math.Min(v + MaxStretch, to);
            nint end = v + 16;
            int repeats = 0;
            while (end + 16 <= limit && repeats < 3) {
                repeats = RepeatsAt(window + end) ? repeats + 1 : 0;
                end += 16;
            }
            if (repeats < 3) {
                LinkStretch(window, v, limit);
                v = limit;
                continue;
            }
            // Three blocks in a row equal the one before them. For the last of them that means that all from 29 before it to
            // 18 behind its start equals what is 16 before. So the groups of the last two do, and the previous occurrence of
            // each group in the last one is as far away as it is for the group 16 before.
            end -= 16;
            LinkStretch(window, v, end);
            v = end;
            do {
                Vector256.Store(Vector256.Load(links4 + v - 16), links4 + v);
                Vector256.Store(Vector256.Load(links3 + v - 16), links3 + v);
                v += 16;
            } while (v + 16 <= to && RepeatsAt(window + v));
            for (nint u = v - 16; u < v; u++) {
                uint group = Unsafe.ReadUnaligned<uint>(window + u);
                _head4[Hash4(group)] = (ushort) u;
                _head3[Hash3(group)] = (ushort) u;
            }
        }
    }

    /// <summary>Whether the 16 bytes that complete the groups of the 16 positions from here on are those 16 before.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool RepeatsAt(byte* p) => Vector128.Load(p + 3) == Vector128.Load(p - 13);

    // Few enough for the hashes and links of a stretch to stay in the first level cache from one step to the next.
    private const int MaxStretch = 2048;

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void LinkStretch(byte* window, nint from, nint to) {
        ushort* links4 = _links + from;
        ushort* links3 = links4 + To3;
        nint count = to - from;
        if (Avx2.IsSupported) {
            // In steps, each a small loop that has all it needs in registers.
            ushort* hashes4 = _hashes;
            ushort* hashes3 = _hashes + MaxStretch + 16;
            HashStretch(window + from, count, hashes4, hashes3);
            Enter(hashes4, _head4, links4, count, (uint) from);
            ToDistances(hashes4, links4, count, (uint) from);
            Enter(hashes3, _head3, links3, count, (uint) from);
            ToDistances(hashes3, links3, count, (uint) from);
            return;
        }
        ushort* head4 = _head4;
        ushort* head3 = _head3;
        byte* p = window + from;
        for (nint i = 0; i < count; i++) {
            uint v = (uint) (from + i);
            uint group = Unsafe.ReadUnaligned<uint>(p + i);
            uint hash = Hash4(group);
            links4[i] = (ushort) (v - head4[hash]);
            head4[hash] = (ushort) v;
            hash = Hash3(group);
            links3[i] = (ushort) (v - head3[hash]);
            head3[hash] = (ushort) v;
        }
    }

    /// <summary>Hash4 and Hash3 of <paramref name="count"/> positions. Writes up to 15 more, as ToDistances does.</summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private static void HashStretch(byte* p, nint count, ushort* hashes4, ushort* hashes3) {
        // The groups at 0..3 and 8..11, and those at 4..7 and 12..15, because packing puts these halves in order.
        Vector256<byte> first = Vector256.Create((byte) 0, 1, 2, 3, 1, 2, 3, 4, 2, 3, 4, 5, 3, 4, 5, 6, 0, 1, 2, 3, 1, 2, 3, 4, 2, 3, 4, 5, 3, 4, 5, 6);
        Vector256<byte> second = first + Vector256.Create((byte) 4);
        Vector256<uint> by4 = Vector256.Create(Multiplier);
        Vector256<uint> by3 = Vector256.Create(unchecked(Multiplier << 8));
        for (nint i = 0; i < count; i += 16) {
            Vector256<byte> bytes = Avx2.InsertVector128(Vector128.Load(p + i).ToVector256Unsafe(), Vector128.Load(p + i + 8), 1);
            Vector256<uint> low = Avx2.Shuffle(bytes, first).AsUInt32();
            Vector256<uint> high = Avx2.Shuffle(bytes, second).AsUInt32();
            Avx2.PackUnsignedSaturate((Avx2.MultiplyLow(low, by4) >>> 32 - Hash4Bits).AsInt32(), (Avx2.MultiplyLow(high, by4) >>> 32 - Hash4Bits).AsInt32()).Store(hashes4 + i);
            Avx2.PackUnsignedSaturate((Avx2.MultiplyLow(low, by3) >>> 32 - Hash3Bits).AsInt32(), (Avx2.MultiplyLow(high, by3) >>> 32 - Hash3Bits).AsInt32()).Store(hashes3 + i);
        }
    }

    /// <summary>
    /// Enters the positions from <paramref name="v"/> on in a table, and stores the entries they replace. Four at a time, all
    /// loads before all stores, because a load that follows a store to the same entry has to wait for it. When a hash
    /// repeats within the four, that stores an entry from before them, which ToDistances puts right.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private static void Enter(ushort* hashes, ushort* head, ushort* replaced, nint count, uint v) {
        nint i = 0;
        for (; i <= count - 4; i += 4) {
            nuint hash0 = hashes[i];
            nuint hash1 = hashes[i + 1];
            nuint hash2 = hashes[i + 2];
            nuint hash3 = hashes[i + 3];
            uint entry0 = head[hash0];
            uint entry1 = head[hash1];
            uint entry2 = head[hash2];
            uint entry3 = head[hash3];
            head[hash0] = (ushort) v;
            head[hash1] = (ushort) (v + 1);
            head[hash2] = (ushort) (v + 2);
            head[hash3] = (ushort) (v + 3);
            replaced[i] = (ushort) entry0;
            replaced[i + 1] = (ushort) entry1;
            replaced[i + 2] = (ushort) entry2;
            replaced[i + 3] = (ushort) entry3;
            v += 4;
        }
        for (; i < count; i++) {
            nuint hash = hashes[i];
            replaced[i] = head[hash];
            head[hash] = (ushort) v++;
        }
    }

    /// <summary>Turns the entries that Enter has stored into distances from the positions that replaced them.</summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private static void ToDistances(ushort* hashes, ushort* links, nint count, uint v) {
        Vector256<ushort> position = Vector256.Create((ushort) v) + Vector256.Create((ushort) 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        for (nint i = 0; i < count; i += 16) {
            Vector256<ushort> hash = Vector256.Load(hashes + i);
            Vector256<ushort> distance = position - Vector256.Load(links + i);
            // From the farthest to the nearest, which is the one to keep.
            distance = FindRepeats(distance, hash, 3 * 16);
            distance = FindRepeats(distance, hash, 2 * 16);
            distance = FindRepeats(distance, hash, 16);
            distance.Store(links + i);
            position += Vector256.Create((ushort) 16);
        }
    }

    /// <summary>
    /// Where the hash equals the one <paramref name="bits"/> before it in the same four, the distance is that far, in positions.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<ushort> FindRepeats(Vector256<ushort> distance, Vector256<ushort> hash, [ConstantExpected] byte bits) {
        Vector256<ushort> isRepeated = Vector256.Equals(hash, Avx2.ShiftLeftLogical(hash.AsUInt64(), bits).AsUInt16());
        // The first of the four have none that far back, and are compared with zeros.
        isRepeated &= Vector256.Create(ulong.MaxValue << bits).AsUInt16();
        return Avx2.BlendVariable(distance, Vector256.Create((ushort) (bits / 16)), isRepeated);
    }

    /// <summary>
    /// Entries left by earlier inputs lead to before this one. zlib never matches its first byte either, because the offset
    /// 0 also stands for the end of a chain.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void DropLinksBeforeInput(ushort* links, int from, int to) {
        to = Math.Min(to, _start + WindowSize);
        Vector256<ushort> offset = Vector256.Create((ushort) (from - _start)) + Vector256.Create((ushort) 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        for (nint v = from; v < to; v += 16) {
            Vector256<ushort> distance = Vector256.Load(links + v);
            Vector256.Store(distance | Vector256.Equals(Vector256.Max(distance, offset), distance), links + v);
            offset += Vector256.Create((ushort) 16);
        }
    }

    /// <summary>
    /// deflate_slow over the linked positions, from <paramref name="s"/> until no match is held back at or after
    /// <paramref name="limit"/>. Returns where it stopped. That is earlier when the credit for searches is used up.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private int Parse(byte* window, nint s, nint limit) {
        ushort* links = _links;
        uint safeDistance = (uint) _safeDistance;
        uint safeShortDistance = (uint) _safeShortDistance;
        while (s < limit) {
            // Most literals are at positions without a link in reach, so look at 16 at once for the others.
            uint linked = FindLinked(links + s);
            nint origin = s;
            ulong match = 0;
            while (linked != 0) {
                origin = s + (nint) ((uint) BitOperations.TrailingZeroCount(linked) / LinkedStride);
                linked &= linked - 1;
                match = FindMatch(window + origin, links + origin);
                if (match != 0) {
                    break;
                }
            }
            if (match == 0) {
                s += 16;
                continue;
            }
            if (_credit < 0) {
                // The search has given up, so this match may not be the longest.
                return (int) origin;
            }
            s = origin + (nint) (match >> 32);
            uint distance = (ushort) match;
            // The search ignores how many candidates zlib looks at. That is no difference while the match it ends with is
            // within the limit, because then every nearer candidate was too.
            if (distance > ((match & ShortChain) == 0 ? safeDistance : safeShortDistance) && IsSuspect(window + s, match) && !IsAccepted(s, match)) {
                match = SearchWithinLimits(origin);
                if (_credit < 0) {
                    return (int) origin;
                }
                s = origin + (nint) (match >> 32);
                distance = (ushort) match;
                if (match == 0) {
                    s++;
                    continue;
                }
            }
            nint length = (nint) (match >> 16 & 0x1FF);
            AddMatch((int) s, (int) length, distance);
            s += length;
        }
        return (int) Math.Min(s, _end - window);
    }

    // How many bits there are for a position in what FindLinked returns.
    private static uint LinkedStride {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => Avx2.IsSupported ? 2u : 1u;
    }

    /// <summary>
    /// Which of the 16 positions from here on may start a match, going by the links alone. A match of 4 bytes needs a
    /// link for those, and also for the 3 bytes at both its positions, which weeds out most accidents of the hash.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint FindLinked(ushort* links) {
        if (Avx2.IsSupported) {
            Vector256<ushort> by4 = Vector256.Load(links);
            Vector256<ushort> by3 = Vector256.Load(links + To3);
            Vector256<ushort> next3 = Vector256.Load(links + To3 + 1);
            // The sign bit is set for distances from 32768 on.
            by4 |= Vector256.ShiftRightArithmetic((by3 | next3).AsInt16(), 15).AsUInt16();
            Vector256<ushort> near = Vector256.Equals(Vector256.Min(by4, Vector256.Create((ushort) MaxDistance)), by4)
                | Vector256.Equals(Vector256.Min(by3, Vector256.Create((ushort) TooFar)), by3);
            return near.AsByte().ExtractMostSignificantBits() & 0x55555555;
        }
        return Vector128.Narrow(FindLinked8(links), FindLinked8(links + 8)).ExtractMostSignificantBits();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<ushort> FindLinked8(ushort* links) {
        Vector128<ushort> by4 = Vector128.Load(links);
        Vector128<ushort> by3 = Vector128.Load(links + To3);
        Vector128<ushort> next3 = Vector128.Load(links + To3 + 1);
        by4 |= Vector128.ShiftRightArithmetic((by3 | next3).AsInt16(), 15).AsUInt16();
        return Vector128.LessThanOrEqual(by4, Vector128.Create((ushort) MaxDistance)) | Vector128.LessThanOrEqual(by3, Vector128.Create((ushort) TooFar));
    }

    // After this many steps along the links a search looks for better ones, and then after 4 times as many. Few get there.
    private const int FirstSteps = 128;
    // What the credit is charged for other work: a link that only the hash accounts for, a comparison that finds nothing
    // longer, and finding better links. Links of the first kind are few in real files, and all there is in some attacks.
    private const int StepsPerAccident = 4;
    private const int StepsPerMiss = 8;
    private const int StepsPerChoice = 64;

    // A match is packed as: bits 0..15 distance, bits 16..24 length, bits 32.. where it starts, from the position where the
    // search began. ShortChain is set when zlib looks at 1024 candidates for it instead of 4096.
    private const uint ShortChain = 1u << 31;
    // For a search that has to be repeated by SearchWithinLimits. IsAccepted refuses it.
    private const ulong Refused = ShortChain | MaxDistance;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong PackMatch(nint start, nint length, nint offset) => (ulong) start << 32 | (ulong) length << 16 | (uint) -offset;

    /// <summary>
    /// Whether the group of 4 bytes at a position may have occurred before in the window. That takes links for the 3 bytes at
    /// both its positions as well. Those have the sign bit set when there is none.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool HasLink(ushort* links) => links[0] <= MaxDistance && (short) (links[To3] | links[To3 + 1]) >= 0;

    /// <summary>The match that zlib writes when it holds none at this position, or 0 when that is a literal.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ulong FindMatch(byte* scan, ushort* links) {
        uint group = Unsafe.ReadUnaligned<uint>(scan);
        for (nint e = -(nint) links[0]; e >= -MaxDistance; e -= links[e]) {
            if (Unsafe.ReadUnaligned<uint>(scan + e) == group) {
                nint length = MatchLength(scan, scan + e);
                // Beating it, here or at the next position, takes the group across its end.
                return length < MaxMatch && HasLink(links + length - 3) ? Search(scan, links, e, length) : PackMatch(0, length, e);
            }
            _credit -= StepsPerAccident;
            if (_credit < 0) {
                return Refused;
            }
        }
        for (nint e = -(nint) links[To3]; e >= -TooFar; e -= links[To3 + e]) {
            if ((Unsafe.ReadUnaligned<uint>(scan + e) ^ group) << 8 == 0) {
                // There is nothing longer here, and beating it at the next position takes the group there.
                return HasLink(links + 1) ? Search(scan, links, e, 3) : PackMatch(0, 3, e);
            }
            _credit -= StepsPerAccident;
            if (_credit < 0) {
                return Refused;
            }
        }
        return 0;
    }

    /// <summary>
    /// The lazy evaluation that starts at <paramref name="scan"/>, where the nearest match of 4 bytes, or of 3 when there is
    /// none, is at <paramref name="offset"/>. Takes the longest match at every position no matter how many candidates zlib
    /// would look at. Offsets are negative distances.
    /// </summary>
    /// <remarks>
    /// Half of all the time goes here. That is why it is written with jumps, and the walk along the links twice and four steps
    /// at a time. With loops and a method for the walk, compressing takes 3 % longer, because the compiler then keeps more of
    /// the variables in memory.
    /// </remarks>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private ulong Search(byte* scan, ushort* links, nint offset, nint length) {
        nint start = 0;
        uint chain = 0;
        // The candidate, how far back one may be, and the links that lead to the next one.
        nint e;
        nint low;
        ushort* path;
        // What a longer match must have, see PrepareWanted.
        byte* tail;
        ulong wanted;
        int unused;
        // Steps along the links until better ones are needed, in fours. The credit is charged for them at the end.
        int left = FirstSteps / 4;
        nint found;
        if (length == 3) {
            // There is nothing longer at the position itself.
            goto Next;
        }

    Longer:
        // A longer match here has to repeat the group across the end of this one, and so does a longer match at the next
        // position. When that group has no link, both are out of the question. The bound is one lower than for candidates
        // here, because those of the next position start one byte later.
        low = (nint) Math.Max(_first - scan, -MaxDistance - 1);
        path = links + length - 3;
        e = -(nint) path[0];
        if (e < low || length >= MaxMatch) {
            goto Done;
        }
        low++;
        // The groups inside the match occur at the candidate too, so look at the links from there.
        uint farthest = Farthest(links + offset, length - 3);
        if (offset - (ushort) farthest < e) {
            e = offset - (ushort) farthest;
            path = links + (farthest >> 16);
        }
        if (e < low) {
            goto Exhausted;
        }
        tail = PrepareWanted(scan, length, out wanted, out unused);
        while (true) {
            // This calls nothing and counts only every fourth step, so that it runs in registers.
            while (true) {
                if (IsWanted(tail + e, wanted, unused)) {
                    break;
                }
                e -= path[e];
                if (e < low) {
                    goto Exhausted;
                }
                if (IsWanted(tail + e, wanted, unused)) {
                    break;
                }
                e -= path[e];
                if (e < low) {
                    goto Exhausted;
                }
                if (IsWanted(tail + e, wanted, unused)) {
                    break;
                }
                e -= path[e];
                if (e < low) {
                    goto Exhausted;
                }
                if (IsWanted(tail + e, wanted, unused)) {
                    break;
                }
                e -= path[e];
                if (e < low) {
                    goto Exhausted;
                }
                if (--left == 0) {
                    e = WalkFurther(scan, links, e, low, length);
                    left = FirstSteps / 4;
                    if (e < low) {
                        goto Exhausted;
                    }
                    break;
                }
            }
            if (Unsafe.ReadUnaligned<uint>(scan + e) == Unsafe.ReadUnaligned<uint>(scan)) {
                found = MatchLength(scan, scan + e);
                if (found > length) {
                    length = found;
                    offset = e;
                    goto Longer;
                }
                _credit -= StepsPerMiss;
            }
            e -= path[e];
            if (e < low) {
                break;
            }
        }

    Exhausted:
        // What the next position has to beat must be within zlib's limit. The first match of all is an exception: without it
        // the next position has less to beat, and still finds the same.
        if (start != 0 && -offset > (chain == 0 ? _safeDistance : _safeShortDistance) && !IsAccepted((nint) (scan - _window), chain | (uint) -offset)) {
            return Refused;
        }

    Next:
        // Of the groups that a longer match at the next position needs, all but the last are known to have links.
        if (!HasLink(links + length - 2)) {
            goto Done;
        }
        scan++;
        links++;
        low = (nint) Math.Max(_first - scan + 1, -MaxDistance);
        farthest = Farthest(links, length - 2);
        e = -(nint) (ushort) farthest;
        if (e < low) {
            goto Done;
        }
        path = links + (farthest >> 16);
        tail = PrepareWanted(scan, length, out wanted, out unused);
        while (true) {
            while (true) {
                if (IsWanted(tail + e, wanted, unused)) {
                    break;
                }
                e -= path[e];
                if (e < low) {
                    goto Done;
                }
                if (IsWanted(tail + e, wanted, unused)) {
                    break;
                }
                e -= path[e];
                if (e < low) {
                    goto Done;
                }
                if (IsWanted(tail + e, wanted, unused)) {
                    break;
                }
                e -= path[e];
                if (e < low) {
                    goto Done;
                }
                if (IsWanted(tail + e, wanted, unused)) {
                    break;
                }
                e -= path[e];
                if (e < low) {
                    goto Done;
                }
                if (--left == 0) {
                    e = WalkFurther(scan, links, e, low, length);
                    left = FirstSteps / 4;
                    if (e < low) {
                        goto Done;
                    }
                    break;
                }
            }
            if (Unsafe.ReadUnaligned<uint>(scan + e) == Unsafe.ReadUnaligned<uint>(scan)) {
                found = MatchLength(scan, scan + e);
                if (found > length) {
                    start++;
                    chain = length >= GoodLength ? ShortChain : 0;
                    length = found;
                    offset = e;
                    goto Longer;
                }
                _credit -= StepsPerMiss;
            }
            e -= path[e];
            if (e < low) {
                break;
            }
        }

    Done:
        _credit -= FirstSteps - 4 * left;
        return PackMatch(start, length, offset) | chain;
    }

    /// <summary>
    /// Up to 8 bytes that a match longer than <paramref name="length"/> must have, with the one past that length last. For
    /// lengths below 8 that is all of them, so that they are only found where there is a longer match. The last
    /// <paramref name="unused"/> bits do not count. Returns where the bytes are.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static byte* PrepareWanted(byte* scan, nint length, out ulong wanted, out int unused) {
        // Without a jump, because short and long matches come in no order.
        nint above = length - 7;
        byte* tail = scan + (above & ~(above >> 63));
        unused = 8 * (int) (-above & above >> 63);
        wanted = Unsafe.ReadUnaligned<ulong>(tail);
        return tail;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsWanted(byte* candidate, ulong wanted, int unused) {
        return (Unsafe.ReadUnaligned<ulong>(candidate) ^ wanted) << unused == 0;
    }

    /// <summary>
    /// Goes on with a walk that has become long, along links that promise fewer steps, and looks for better ones again after
    /// 4 times as many. Returns the offset of a longer match, or less than <paramref name="low"/> when there is none.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private nint WalkFurther(byte* scan, ushort* links, nint e, nint low, nint length) {
        byte* tail = PrepareWanted(scan, length, out ulong wanted, out int unused);
        for (int steps = 4 * FirstSteps; ; steps *= 4) {
            uint rarest = ChooseRarest(links, length - 3, e, low);
            e = -(nint) (ushort) rarest;
            ushort* path = links + (rarest >> 16);
            int left = steps;
            for (; e >= low && left != 0; left--) {
                if (IsWanted(tail + e, wanted, unused)) {
                    if (Unsafe.ReadUnaligned<uint>(scan + e) == Unsafe.ReadUnaligned<uint>(scan) && MatchLength(scan, scan + e) > length) {
                        break;
                    }
                    _credit -= StepsPerMiss;
                }
                e -= path[e];
            }
            _credit -= FirstSteps + StepsPerChoice + steps - left;
            if (_credit < 0) {
                return nint.MinValue;
            }
            if (e < low || left != 0) {
                return e;
            }
        }
    }

    /// <summary>
    /// The first link of a group says little about the ones after it. This looks 4 links back for the last 32 groups up to
    /// <paramref name="last"/>, and takes the one that gets farthest. Returns its first link at or beyond
    /// <paramref name="from"/> as <see cref="Farthest"/> does.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private static uint ChooseRarest(ushort* links, nint last, nint from, nint low) {
        nint farthest = 0;
        nint choice = last;
        for (nint group = last; group >= 0 && group > last - 32 && farthest >= low; group--) {
            ushort* path = links + group;
            nint e = 0;
            for (int i = 0; i < 4 && e >= low; i++) {
                e -= path[e];
            }
            if (e < farthest) {
                farthest = e;
                choice = group;
            }
        }
        links += choice;
        nint offset = -(nint) links[0];
        while (offset > from) {
            offset -= links[offset];
        }
        return (uint) choice << 16 | (uint) Math.Min(-offset, ushort.MaxValue);
    }

    /// <summary>Length of a match that has at least 4 bytes, up to 258 or the end of the input.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private nint MatchLength(byte* a, byte* b) {
        ulong difference = Unsafe.ReadUnaligned<ulong>(a + 4) ^ Unsafe.ReadUnaligned<ulong>(b + 4);
        nint length = difference != 0 ? 4 + (nint) ((uint) BitOperations.TrailingZeroCount(difference) >> 3) : LongMatchLength(a, b);
        return (nint) Math.Min(length, _end - a);
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private static nint LongMatchLength(byte* a, byte* b) {
        if (Vector256.IsHardwareAccelerated) {
            for (nint i = 0; i < MaxMatch; i += 32) {
                uint equal = Vector256.Equals(Vector256.Load(a + i), Vector256.Load(b + i)).ExtractMostSignificantBits();
                if (equal != uint.MaxValue) {
                    return Math.Min(i + (nint) (uint) BitOperations.TrailingZeroCount(~equal), MaxMatch);
                }
            }
        } else {
            for (nint i = 0; i < MaxMatch; i += 8) {
                ulong difference = Unsafe.ReadUnaligned<ulong>(a + i) ^ Unsafe.ReadUnaligned<ulong>(b + i);
                if (difference != 0) {
                    return Math.Min(i + (BitOperations.TrailingZeroCount(difference) >> 3), MaxMatch);
                }
            }
        }
        return MaxMatch;
    }

    /// <summary>The largest of <paramref name="count"/> links, with its index in the high half.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private uint Farthest(ushort* links, nint count) {
        if (Sse41.IsSupported && count <= 8) {
            // Loads the 8 up to the last one, and hides those in front of the first. The instruction finds the smallest of 8,
            // so they are turned around.
            Vector128<ushort> hidden = Vector128.Load(_laneMasks + count);
            uint smallest = Sse41.MinHorizontal(~Vector128.Load(links + count - 8) | hidden).AsUInt32().ToScalar();
            return (smallest ^ 0xFFFF) + ((uint) (count - 8) << 16);
        }
        return FarthestOfMany(links, count);
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private static uint FarthestOfMany(ushort* links, nint count) {
        if (Sse41.IsSupported) {
            // First the value, then where it is. Taking the smaller of two in a loop compiles to a jump, which nobody can predict.
            Vector128<ushort> most;
            if (Avx2.IsSupported && count >= 16) {
                Vector256<ushort> wide = Vector256.Load(links + count - 16);
                for (nint i = 0; i < count - 16; i += 16) {
                    wide = Vector256.Max(wide, Vector256.Load(links + i));
                }
                most = Vector128.Max(wide.GetLower(), wide.GetUpper());
            } else {
                most = Vector128.Load(links + count - 8);
                for (nint i = 0; i < count - 8; i += 8) {
                    most = Vector128.Max(most, Vector128.Load(links + i));
                }
            }
            uint farthest = (ushort) ~Sse41.MinHorizontal(~most).ToScalar();
            for (nint i = 0; ; i += 8) {
                uint lanes = Vector128.Equals(Vector128.Load(links + i), Vector128.Create((ushort) farthest)).AsByte().ExtractMostSignificantBits();
                if (lanes != 0) {
                    return (uint) (i + (BitOperations.TrailingZeroCount(lanes) >> 1)) << 16 | farthest;
                }
            }
        }
        uint best = 0;
        uint index = 0;
        for (uint i = 0; i < count; i++) {
            if (links[i] > best) {
                best = links[i];
                index = i;
            }
        }
        return index << 16 | best;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void AddMatch(int start, int length, uint distance) {
        int run = start - _literalStart;
        int symbols = _symbols + run + 1;
        if (symbols >= BlockSymbols) {
            AddMatchAcrossBlocks(start, length, distance);
            return;
        }
        _symbols = symbols;
        // Most runs are short, so 16 bytes are copied whatever the length.
        byte* from = _window + _literalStart;
        byte* to = _literals + _literalCount;
        Vector128.Store(Vector128.Load(from), to);
        if (run > 16) {
            Unsafe.CopyBlockUnaligned(to + 16, from + 16, (uint) run - 16);
        }
        _literalCount += run;
        StoreMatch(run, length, distance);
        _literalStart = start + length;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void StoreMatch(int run, int length, uint distance) {
        uint* match = _matches + _matchEntries;
        match[0] = (uint) Math.Min(run, Zlib9BlockWriter.LongRun) << 23 | distance - 1 << 8 | (uint) length - 3;
        match[1] = (uint) run;
        _matchEntries += run >= Zlib9BlockWriter.LongRun ? 2 : 1;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void AddMatchAcrossBlocks(int start, int length, uint distance) {
        FlushLiterals(start);
        int run = start - _literalStart;
        AddLiterals(run);
        StoreMatch(run, length, distance);
        _symbols += run + 1;
        _literalStart = start + length;
        if (_symbols == BlockSymbols) {
            // zlib has only moved on by one when it decides on a match.
            WriteBlock(_literalStart, start + 1, false);
        }
    }

    /// <summary>Writes every block that is filled up by the literals before <paramref name="end"/>.</summary>
    private void FlushLiterals(int end) {
        while (_symbols + (end - _literalStart) >= BlockSymbols) {
            AddLiterals(BlockSymbols - _symbols);
            WriteBlock(_literalStart, _literalStart, false);
        }
    }

    private void AddLiterals(int count) {
        Unsafe.CopyBlockUnaligned(_literals + _literalCount, _window + _literalStart, (uint) count);
        _literalCount += count;
        _literalStart += count;
    }

    private void FinishBlocks() {
        int end = _start + _length;
        if (_literalStart < end) {
            // zlib adds the very last literal without looking whether that fills the block.
            FlushLiterals(end - 1);
        }
        AddLiterals(end - _literalStart);
        WriteBlock(end, end, true);
    }

    /// <summary>
    /// Writes the current block, up to <paramref name="end"/>, and starts the next one. <paramref name="current"/> is the
    /// position zlib is at when it does that.
    /// </summary>
    private void WriteBlock(int end, int current, bool isLast) {
        // zlib can only store a block that is still in its 64 KB buffer as a whole. The buffer moves by 32 KB when less than
        // 262 bytes are left in it, but not before 65274 bytes of it are used.
        int blockStart = _blockStart - _start;
        int bufferStart = Math.Max(0, (current - _start) / WindowSize - 2) * WindowSize;
        while (current - _start - bufferStart >= (_length < bufferStart + 65536 ? 65274 : 65275)) {
            bufferStart += WindowSize;
        }
        _writer.WriteBlock(_source + blockStart, end - _blockStart, _matches, _matches + _matchEntries, _literals, _literals + _literalCount, blockStart >= bufferStart, isLast);
        _blockStart = end;
        _symbols = 0;
        _matchEntries = 0;
        _literalCount = 0;
    }
}
