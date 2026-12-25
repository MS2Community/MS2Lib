// BuildTree, LimitLengths, GenerateCodes and ScanLengths follow build_tree, gen_bitlen, gen_codes and scan_tree of zlib
// 1.3.1. They are altered versions, not the original software. zlib's notice:
//
//   Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler
//
//   This software is provided 'as-is', without any express or implied warranty. In no event will the authors be held
//   liable for any damages arising from the use of this software.
//
//   Permission is granted to anyone to use this software for any purpose, including commercial applications, and to
//   alter it and redistribute it freely, subject to the following restrictions:
//
//   1. The origin of this software must not be misrepresented; you must not claim that you wrote the original software.
//      If you use this software in a product, an acknowledgment in the product documentation would be appreciated but is
//      not required.
//   2. Altered source versions must be plainly marked as such, and must not be misrepresented as being the original
//      software.
//   3. This notice may not be removed or altered from any source distribution.
using System;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

namespace MS2Lib;

/// <summary>
/// The output half of deflate. Takes one block as literals and matches and writes it stored, static or dynamic, whichever
/// zlib picks, with zlib's code lengths. Those depend on how ties are broken in the heap that builds the Huffman trees, so
/// the heap has to go through the same states as zlib's.
///
/// Literals come in one buffer without gaps, apart from the matches. How many literals precede a match is as good as
/// random, and this way neither counting nor writing them branches on it.
/// </summary>
internal sealed unsafe class Zlib9BlockWriter {
    /// <summary>
    /// A match is packed as: bits 0..7 length - 3, bits 8..22 distance - 1, bits 23..31 the number of literals in front of
    /// it. When that is LongRun, the number is in an entry of its own that follows.
    /// </summary>
    public const int LongRun = 511;

    private const int LiteralCodes = 286;
    private const int DistanceCodes = 30;
    private const int LengthCodes = 19;
    private const int EndOfBlock = 256;
    private const int FirstLengthCode = 257;
    private const int MaxNodes = 2 * LiteralCodes + 1;
    private const int MaxCodeLength = 15;

    // A heap entry packs frequency, depth and node, in this order. A block has at most 16384 symbols with the end marker,
    // which also keeps its tree at a depth of 20 or less (the frequencies would have to grow like Fibonacci numbers).
    private const int DepthShift = 10;
    private const int FrequencyShift = 15;
    private const uint NodeMask = (1u << DepthShift) - 1;
    private const uint DepthMask = (1u << FrequencyShift) - 1 & ~NodeMask;

    // The order in which the lengths of the length codes are sent, least likely last.
    private static ReadOnlySpan<byte> LengthCodeOrder => new byte[] { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

    // One block for all tables, freed by the finalizer. They are only reachable through raw pointers, so whoever calls in
    // here has to keep this object alive until the call returns, which Zlib9Compressor does for the whole of a Compress.
    private readonly byte* _memory;

    // Codes are stored as code << 8 | length. In the tables by match length, code and length include the extra bits.
    private readonly uint* _literalCodes;
    private readonly uint* _distanceCodes;
    private readonly uint* _lengthCodes;
    private readonly uint* _matchCodes;
    private readonly uint* _staticLiteralCodes;
    private readonly uint* _staticDistanceCodes;
    private readonly uint* _staticMatchCodes;

    private readonly uint* _literalCounts;
    private readonly uint* _moreLiteralCounts;
    private readonly uint* _distanceCounts;
    private readonly uint* _lengthCounts;
    private readonly byte* _literalLengths;
    private readonly byte* _distanceLengths;
    private readonly byte* _lengthLengths;
    private readonly ushort* _lengthRuns;

    // Scratch space of BuildTree.
    private readonly uint* _heap;
    private readonly ushort* _order;
    private readonly ushort* _parent;
    private readonly byte* _depth;
    private readonly uint* _frequency;
    private readonly uint* _codesOfLength;

    // Constant tables.
    private readonly byte* _codeOfMatch;
    private readonly byte* _literalExtraBits;
    private readonly byte* _distanceExtraBits;
    private readonly byte* _lengthExtraBits;
    private readonly byte* _staticLiteralLengths;
    private readonly byte* _staticDistanceLengths;
    private readonly byte* _reversed;
    private readonly uint* _runMasks;

    private BitWriter _output;

    // Size in bits of the block so far with its own codes and with the static ones.
    private long _dynamicSize;
    private long _staticSize;

    public Zlib9BlockWriter() {
        const int size = 24 * 1024;
        _memory = (byte*) NativeMemory.AlignedAlloc(size, 64);
        NativeMemory.Clear(_memory, size);
        byte* p = _memory;
        _literalCounts = (uint*) Take(ref p, 4 * (LiteralCodes + 2));
        _moreLiteralCounts = (uint*) Take(ref p, 4 * 256);
        _literalCodes = (uint*) Take(ref p, 4 * (LiteralCodes + 2));
        _matchCodes = (uint*) Take(ref p, 4 * 256);
        _distanceCodes = (uint*) Take(ref p, 4 * DistanceCodes);
        _distanceCounts = (uint*) Take(ref p, 4 * DistanceCodes);
        _lengthCounts = (uint*) Take(ref p, 4 * LengthCodes);
        _lengthCodes = (uint*) Take(ref p, 4 * LengthCodes);
        _heap = (uint*) Take(ref p, 4 * (LiteralCodes + 2));
        _order = (ushort*) Take(ref p, 2 * MaxNodes);
        _parent = (ushort*) Take(ref p, 2 * MaxNodes);
        _depth = Take(ref p, MaxNodes);
        _frequency = (uint*) Take(ref p, 4 * MaxNodes);
        _codesOfLength = (uint*) Take(ref p, 4 * (MaxCodeLength + 1));
        _literalLengths = Take(ref p, LiteralCodes);
        _distanceLengths = Take(ref p, DistanceCodes);
        _lengthLengths = Take(ref p, LengthCodes);
        _lengthRuns = (ushort*) Take(ref p, 2 * (LiteralCodes + DistanceCodes));
        _codeOfMatch = Take(ref p, 256);
        _literalExtraBits = Take(ref p, LiteralCodes);
        _distanceExtraBits = Take(ref p, DistanceCodes);
        _lengthExtraBits = Take(ref p, LengthCodes);
        _staticLiteralLengths = Take(ref p, LiteralCodes + 2);
        _staticDistanceLengths = Take(ref p, DistanceCodes);
        _reversed = Take(ref p, 256);
        _runMasks = (uint*) Take(ref p, 4 * 4 * 4);
        _staticLiteralCodes = (uint*) Take(ref p, 4 * (LiteralCodes + 2));
        _staticDistanceCodes = (uint*) Take(ref p, 4 * DistanceCodes);
        _staticMatchCodes = (uint*) Take(ref p, 4 * 256);
        if (p > _memory + size) {
            throw new InvalidOperationException("The tables do not fit.");
        }
        FillConstantTables();
    }

    ~Zlib9BlockWriter() {
        NativeMemory.AlignedFree(_memory);
    }

    private static byte* Take(ref byte* p, int bytes) {
        byte* table = p;
        p += bytes + 63 & ~63;
        return table;
    }

    private void FillConstantTables() {
        for (int i = 0; i < 256; i++) {
            for (int bit = 0; bit < 8; bit++) {
                _reversed[i] |= (byte) ((i >> bit & 1) << 7 - bit);
            }
            // Four codes for every number of extra bits, except that length 258 has a code of its own.
            int extra = i < 8 ? 0 : BitOperations.Log2((uint) i) - 2;
            _codeOfMatch[i] = (byte) (i == 255 ? 28 : 4 * extra + (i >> extra));
        }
        for (int run = 0; run < 4; run++) {
            new Span<uint>(_runMasks + 4 * run, run).Fill(uint.MaxValue);
        }
        for (int code = 8; code < 28; code++) {
            _literalExtraBits[FirstLengthCode + code] = (byte) ((code >> 2) - 1);
        }
        for (int code = 4; code < DistanceCodes; code++) {
            _distanceExtraBits[code] = (byte) ((code >> 1) - 1);
        }
        _lengthExtraBits[16] = 2;
        _lengthExtraBits[17] = 3;
        _lengthExtraBits[18] = 7;

        // The static code has two more symbols than can occur.
        for (int i = 0; i < LiteralCodes + 2; i++) {
            _staticLiteralLengths[i] = (byte) (i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
            _codesOfLength[_staticLiteralLengths[i]]++;
        }
        GenerateCodes(_staticLiteralLengths, LiteralCodes + 1, _staticLiteralCodes);
        for (int i = 0; i < DistanceCodes; i++) {
            _staticDistanceLengths[i] = 5;
            _staticDistanceCodes[i] = (uint) _reversed[i] >> 3 << 8 | 5;
        }
        FillMatchCodes(_staticLiteralCodes, _staticMatchCodes);
    }

    /// <summary>Starts a stream with the zlib header for level 9.</summary>
    public void Start(byte* destination) {
        destination[0] = 0x78;
        destination[1] = 0xDA;
        _output = new BitWriter(destination + 2);
    }

    /// <summary>Pads the last byte, appends the Adler-32 and returns the end of the stream.</summary>
    public byte* Finish(uint adler) {
        byte* end = _output.Align();
        for (int shift = 24; shift >= 0; shift -= 8) {
            *end++ = (byte) (adler >> shift);
        }
        return end;
    }

    /// <summary>
    /// Writes the block for the <paramref name="length"/> bytes at <paramref name="source"/>. The destination needs room
    /// for the static encoding of them, at most 9 bits a byte, and 8 bytes more, because every store writes 8.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public void WriteBlock(byte* source, int length, uint* matches, uint* matchesEnd, byte* literals, byte* literalsEnd, bool canStore, bool isLast) {
        Count(matches, matchesEnd, literals, literalsEnd);
        _dynamicSize = 0;
        _staticSize = 0;
        int lastLiteral = BuildTree(_literalCounts, LiteralCodes, MaxCodeLength, _literalExtraBits, _staticLiteralLengths, _literalLengths, _literalCodes);
        int lastDistance = BuildTree(_distanceCounts, DistanceCodes, MaxCodeLength, _distanceExtraBits, _staticDistanceLengths, _distanceLengths, _distanceCodes);

        new Span<uint>(_lengthCounts, LengthCodes).Clear();
        ushort* runsEnd = ScanLengths(_literalLengths, lastLiteral, _lengthRuns);
        runsEnd = ScanLengths(_distanceLengths, lastDistance, runsEnd);
        BuildTree(_lengthCounts, LengthCodes, 7, _lengthExtraBits, null, _lengthLengths, _lengthCodes);
        int lastLength = LengthCodes - 1;
        while (lastLength >= 3 && _lengthLengths[LengthCodeOrder[lastLength]] == 0) {
            lastLength--;
        }
        _dynamicSize += 3 * (lastLength + 1) + 5 + 5 + 4;

        // zlib's rule, in bytes with the 3 bits of the block header. Ties go to stored, then to static.
        long dynamicBytes = _dynamicSize + 3 + 7 >> 3;
        long staticBytes = _staticSize + 3 + 7 >> 3;
        uint lastBit = isLast ? 1u : 0u;
        if (canStore && length + 4 <= Math.Min(dynamicBytes, staticBytes)) {
            _output.Put(lastBit, 3);
            _output.PutStored(source, length);
        } else if (staticBytes <= dynamicBytes) {
            _output.Put(1 << 1 | lastBit, 3);
            WriteSymbols(matches, matchesEnd, literals, literalsEnd, _staticLiteralCodes, _staticMatchCodes, _staticDistanceCodes);
        } else {
            _output.Put(2 << 1 | lastBit, 3);
            WriteTrees(lastLiteral, lastDistance, lastLength, runsEnd);
            FillMatchCodes(_literalCodes, _matchCodes);
            WriteSymbols(matches, matchesEnd, literals, literalsEnd, _literalCodes, _matchCodes, _distanceCodes);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void Count(uint* matches, uint* matchesEnd, byte* literals, byte* literalsEnd) {
        uint* counts = _literalCounts;
        uint* more = _moreLiteralCounts;
        uint* distances = _distanceCounts;
        byte* codeOfMatch = _codeOfMatch;
        new Span<uint>(counts, LiteralCodes).Clear();
        new Span<uint>(more, 256).Clear();
        new Span<uint>(distances, DistanceCodes).Clear();
        // Two tables, because adding to the same counter twice in a row has to wait for the first.
        byte* p = literals;
        for (; p + 8 <= literalsEnd; p += 8) {
            ulong x = Unsafe.ReadUnaligned<ulong>(p);
            counts[(byte) x]++;
            more[(byte) (x >> 8)]++;
            counts[(byte) (x >> 16)]++;
            more[(byte) (x >> 24)]++;
            counts[(byte) (x >> 32)]++;
            more[(byte) (x >> 40)]++;
            counts[(byte) (x >> 48)]++;
            more[x >> 56]++;
        }
        for (; p < literalsEnd; p++) {
            counts[*p]++;
        }
        for (int i = 0; i < 256; i += 8) {
            Vector256.Store(Vector256.Load(counts + i) + Vector256.Load(more + i), counts + i);
        }
        counts[EndOfBlock] = 1;
        for (uint* q = matches; q < matchesEnd; q++) {
            uint match = *q;
            counts[FirstLengthCode + codeOfMatch[(byte) match]]++;
            distances[DistanceCode(match >> 8 & 0x7FFF, out _)]++;
            if (match >> 23 == LongRun) {
                q++;
            }
        }
    }

    /// <summary>
    /// The code for a distance less one, and how many extra bits it takes. There are two codes for every power of two, told
    /// apart by the bit below the highest one.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint DistanceCode(uint distance, out int extra) {
        extra = BitOperations.Log2(distance | 2) - 1;
        return 2 * (uint) extra + (distance >> extra);
    }

    /// <summary>
    /// build_tree. Fills in the length and the code of every symbol, adds the size of the coded symbols to the totals and
    /// returns the largest symbol in use.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private int BuildTree(uint* counts, int symbols, int maxLength, byte* extraBits, byte* staticLengths, byte* lengths, uint* codes) {
        uint* heap = _heap;
        ushort* order = _order;
        ushort* parent = _parent;
        uint* frequency = _frequency;
        nuint heapSize = 0;
        for (nint i = 0; i < symbols; i++) {
            uint count = counts[i];
            // Always stored, but only kept when it counts, which saves a branch.
            heap[heapSize + 1] = count << FrequencyShift | (uint) i;
            frequency[i] = count;
            heapSize += count != 0 ? 1u : 0u;
        }
        int last = heapSize == 0 ? -1 : (int) (heap[heapSize] & NodeMask);
        // The format wants two codes at least, so zlib makes up what is missing.
        while (heapSize < 2) {
            int added = last < 2 ? ++last : 0;
            heap[++heapSize] = 1u << FrequencyShift | (uint) added;
            frequency[added] = 1;
            _dynamicSize--;
            if (staticLengths != null) {
                _staticSize -= staticLengths[added];
            }
        }
        // The entry after the last one is always larger than any other, so that a node with one child needs no test.
        heap[heapSize + 1] = uint.MaxValue;
        for (nuint i = heapSize / 2; i >= 1; i--) {
            SinkFar(heap, heapSize, i, heap[i]);
        }

        nuint node = (nuint) symbols;
        nint top = MaxNodes;
        do {
            uint a = heap[1];
            uint moved = heap[heapSize];
            heap[heapSize--] = uint.MaxValue;
            SinkFar(heap, heapSize, 1, moved);
            uint b = heap[1];
            order[--top] = (ushort) (a & NodeMask);
            order[--top] = (ushort) (b & NodeMask);
            parent[a & NodeMask] = (ushort) node;
            parent[b & NodeMask] = (ushort) node;
            uint sum = (a >> FrequencyShift) + (b >> FrequencyShift);
            frequency[node] = sum;
            // One more than the greater of the two depths.
            int more = (int) (a & DepthMask) - (int) (b & DepthMask);
            uint depthBelow = (b & DepthMask) + (uint) (more & ~(more >> 31));
            SinkNear(heap, heapSize, (sum << FrequencyShift) + depthBelow + (1u << DepthShift) + (uint) node);
            node++;
        } while (heapSize >= 2);
        order[--top] = (ushort) (heap[1] & NodeMask);

        // gen_bitlen: the depth of every node, from the root down.
        byte* depth = _depth;
        int overflow = 0;
        depth[order[top]] = 0;
        for (nint i = top + 1; i < MaxNodes; i++) {
            nuint n = order[i];
            int length = depth[parent[n]] + 1;
            if (length > maxLength) {
                length = maxLength;
                overflow++;
            }
            depth[n] = (byte) length;
        }
        uint* codesOfLength = _codesOfLength;
        new Span<uint>(codesOfLength, MaxCodeLength + 1).Clear();
        long dynamicSize = 0;
        long staticSize = 0;
        for (nint i = 0; i < symbols; i++) {
            uint count = frequency[i];
            // The depth is left over from an earlier tree when the symbol does not occur, so that is masked. This and the depth
            // above have no jumps, because the compiler makes some of Math.Max and ?: in a loop.
            uint length = depth[i] & (uint) (-(int) count >> 31);
            lengths[i] = (byte) length;
            codesOfLength[length]++;
            dynamicSize += count * (length + extraBits[i]);
        }
        codesOfLength[0] = 0;
        if (staticLengths != null) {
            for (nint i = 0; i < symbols; i++) {
                staticSize += frequency[i] * (uint) (staticLengths[i] + extraBits[i]);
            }
        }
        if (overflow != 0) {
            dynamicSize += LimitLengths(lengths, last, maxLength, overflow);
        }
        _dynamicSize += dynamicSize;
        _staticSize += staticSize;
        GenerateCodes(lengths, last, codes);
        return last;
    }

    /// <summary>
    /// The end of gen_bitlen: makes room for codes that would be longer than allowed. Returns by how many bits the block
    /// grows.
    /// </summary>
    private long LimitLengths(byte* lengths, int last, int maxLength, int overflow) {
        uint* codesOfLength = _codesOfLength;
        do {
            int length = maxLength - 1;
            while (codesOfLength[length] == 0) {
                length--;
            }
            codesOfLength[length]--;
            codesOfLength[length + 1] += 2;
            codesOfLength[maxLength]--;
            overflow -= 2;
        } while (overflow > 0);
        long growth = 0;
        int next = MaxNodes;
        for (int length = maxLength; length != 0; length--) {
            uint left = codesOfLength[length];
            while (left != 0) {
                int symbol = _order[--next];
                if (symbol <= last) {
                    growth += ((long) length - lengths[symbol]) * _frequency[symbol];
                    lengths[symbol] = (byte) length;
                    left--;
                }
            }
        }
        return growth;
    }

    /// <summary>
    /// zlib's pqdownheap for an entry that will probably end near the bottom, like the one that used to be last. Goes down
    /// along the smaller children first and climbs back up, which ends in the same place, because entries never get smaller
    /// along that path.
    ///
    /// zlib compares frequency, then depth, and goes with the right child or stops when they are equal. That is an integer
    /// comparison with the node bits of the other side all set.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SinkFar(uint* heap, nuint heapSize, nuint top, uint entry) {
        nuint at = top;
        nuint child = at + at;
        while (child <= heapSize) {
            child += heap[child + 1] <= (heap[child] | NodeMask) ? 1u : 0u;
            heap[at] = heap[child];
            at = child;
            child += child;
        }
        while (at > top) {
            uint above = heap[at >> 1];
            if (entry > (above | NodeMask)) {
                break;
            }
            heap[at] = above;
            at >>= 1;
        }
        heap[at] = entry;
    }

    /// <summary>pqdownheap from the top as zlib does it, for a new inner node, which seldom gets far.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SinkNear(uint* heap, nuint heapSize, uint entry) {
        nuint at = 1;
        nuint child = 2;
        while (child <= heapSize) {
            child += heap[child + 1] <= (heap[child] | NodeMask) ? 1u : 0u;
            uint smaller = heap[child];
            if (entry <= (smaller | NodeMask)) {
                break;
            }
            heap[at] = smaller;
            at = child;
            child += child;
        }
        heap[at] = entry;
    }

    /// <summary>gen_codes. Expects the number of codes of every length in _codesOfLength.</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void GenerateCodes(byte* lengths, int last, uint* codes) {
        uint* next = stackalloc uint[MaxCodeLength + 1];
        next[0] = 0;
        uint code = 0;
        for (int length = 1; length <= MaxCodeLength; length++) {
            code = code + (length == 1 ? 0 : _codesOfLength[length - 1]) << 1;
            next[length] = code;
        }
        byte* reversed = _reversed;
        for (int i = 0; i <= last; i++) {
            int length = lengths[i];
            uint c = next[length]++;
            // Codes are sent from the highest bit on, everything else from the lowest.
            uint bits = ((uint) reversed[(byte) c] << 8 | reversed[(byte) (c >> 8)]) >> 16 - length;
            codes[i] = length == 0 ? 0 : bits << 8 | (uint) length;
        }
    }

    /// <summary>Puts the extra bits of every match length behind its code, so that a match takes one look for both.</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void FillMatchCodes(uint* literalCodes, uint* matchCodes) {
        for (int i = 0; i < 256; i++) {
            int symbol = FirstLengthCode + _codeOfMatch[i];
            uint code = literalCodes[symbol];
            int extra = _literalExtraBits[symbol];
            uint extraBits = (uint) i & (1u << extra) - 1;
            matchCodes[i] = (code >> 8 | extraBits << (byte) code) << 8 | (uint) ((byte) code + extra);
        }
    }

    /// <summary>
    /// scan_tree. Keeps what it finds as symbol | extra bits &lt;&lt; 5, so that sending the lengths does not have to scan
    /// them again as zlib does.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private ushort* ScanLengths(byte* lengths, int last, ushort* runs) {
        uint* counts = _lengthCounts;
        for (int i = 0; i <= last;) {
            uint length = lengths[i];
            int run = 1;
            while (i + run <= last && lengths[i + run] == length) {
                run++;
            }
            i += run;
            if (length == 0) {
                for (; run >= 11; run -= Math.Min(run, 138)) {
                    *runs++ = (ushort) (18 | Math.Min(run, 138) - 11 << 5);
                    counts[18]++;
                }
                if (run >= 3) {
                    *runs++ = (ushort) (17 | run - 3 << 5);
                    counts[17]++;
                    run = 0;
                }
            } else {
                *runs++ = (ushort) length;
                counts[length]++;
                run--;
                for (; run >= 3; run -= Math.Min(run, 6)) {
                    *runs++ = (ushort) (16 | Math.Min(run, 6) - 3 << 5);
                    counts[16]++;
                }
            }
            for (; run > 0; run--) {
                *runs++ = (ushort) length;
                counts[length]++;
            }
        }
        return runs;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void WriteTrees(int lastLiteral, int lastDistance, int lastLength, ushort* runsEnd) {
        _output.Put((uint) (lastLiteral + 1 - 257), 5);
        _output.Put((uint) (lastDistance + 1 - 1), 5);
        _output.Put((uint) (lastLength + 1 - 4), 4);
        for (int i = 0; i <= lastLength; i++) {
            _output.Put(_lengthLengths[LengthCodeOrder[i]], 3);
        }
        for (ushort* p = _lengthRuns; p < runsEnd; p++) {
            int symbol = *p & 31;
            uint code = _lengthCodes[symbol];
            _output.Put(code >> 8 | (uint) *p >> 5 << (byte) code, (byte) code + _lengthExtraBits[symbol]);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void WriteSymbols(uint* matches, uint* matchesEnd, byte* literals, byte* literalsEnd, uint* literalCodes, uint* matchCodes, uint* distanceCodes) {
        // A copy, because fields would be written back to memory after every code.
        BitWriter output = _output;
        uint* runMasks = _runMasks;
        byte* p = literals;
        for (uint* q = matches; q < matchesEnd; q++) {
            uint match = *q;
            nuint run = match >> 23;
            if (run == LongRun) {
                run = *++q;
            }
            // At most 45 bits for three literals, and 48 for a match, on top of the 7 that a flush can leave behind.
            for (; run > 3; run -= 3) {
                output.PutThree(literalCodes, p);
                p += 3;
            }
            // The last few are always looked up, and those that are too many are masked to nothing.
            uint* mask = runMasks + 4 * run;
            output.Add(literalCodes[p[0]] & mask[0]);
            output.Add(literalCodes[p[1]] & mask[1]);
            output.Add(literalCodes[p[2]] & mask[2]);
            output.Flush();
            p += run;

            output.Add(matchCodes[(byte) match]);
            uint distance = match >> 8 & 0x7FFF;
            uint code = distanceCodes[DistanceCode(distance, out int extra)];
            output.Add(code >> 8 | (ulong) (distance & (1u << extra) - 1) << (byte) code, (byte) code + extra);
            output.Flush();
        }
        for (; p + 3 <= literalsEnd; p += 3) {
            output.PutThree(literalCodes, p);
        }
        for (; p < literalsEnd; p++) {
            output.Add(literalCodes[*p]);
            output.Flush();
        }
        output.Add(literalCodes[EndOfBlock]);
        output.Flush();
        _output = output;
    }

    /// <summary>Collects bits, the lowest first. Between two flushes there is room for 56.</summary>
    private struct BitWriter {
        private byte* _next;
        private ulong _bits;
        // Only the low 8 bits count the bits. See Add.
        private uint _count;

        public BitWriter(byte* destination) {
            _next = destination;
            _bits = 0;
            _count = 0;
        }

        /// <summary>
        /// Adds a table entry, code &lt;&lt; 8 | length. The entry is added to the count as a whole, because a shift only
        /// looks at the low 6 bits of its count, and the length is in the low 8 bits.
        /// </summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void Add(uint entry) {
            _bits |= (ulong) (entry >> 8) << (int) _count;
            _count += entry;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void Add(ulong value, int length) {
            _bits |= value << (int) _count;
            _count += (uint) length;
        }

        /// <summary>Writes 8 bytes and moves on by the full ones, which leaves less than 8 bits.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void Flush() {
            Unsafe.WriteUnaligned(_next, _bits);
            _next += (byte) _count >> 3;
            _bits >>= (int) (_count & 0x38);
            _count &= 7;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void Put(uint value, int length) {
            Add(value, length);
            Flush();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void PutThree(uint* codes, byte* symbols) {
            Add(codes[symbols[0]]);
            Add(codes[symbols[1]]);
            Add(codes[symbols[2]]);
            Flush();
        }

        /// <summary>Pads to a full byte and returns the end of the output.</summary>
        public byte* Align() {
            Put(0, (int) (8 - _count & 7));
            return _next;
        }

        /// <summary>The body of a stored block: its length, the complement of that, and the bytes.</summary>
        public void PutStored(byte* source, int length) {
            byte* to = Align();
            Unsafe.WriteUnaligned(to, (ushort) length | (uint) (ushort) ~length << 16);
            Unsafe.CopyBlockUnaligned(to + 4, source, (uint) length);
            _next = to + 4 + length;
        }
    }
}
