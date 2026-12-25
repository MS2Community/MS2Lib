// ParseLikeZlib follows deflate_slow and longest_match of zlib 1.3.1, altered. Copyright (C) 1995-2024 Jean-loup Gailly and
// Mark Adler. The notice that goes with it is at the top of Zlib9BlockWriter.cs.
using System;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace MS2Lib;

// The two limits on a search: how many candidates zlib looks at, and how much time ours may take.
//
// zlib looks at the first 4096 candidates with the hash of a position, or 1024 with a match of 32 or more in hand. So a
// match is out of its reach when more positions than that, from the match on, have the same hash. Few real files have such a
// hash, but a wrong match would be wrong bytes, so every match that is used has to be cleared. That happens in steps, from
// the cheapest to the exact one:
//
// 1. The distance is within the limit already.
// 2. An upper bound for the positions in the window with that hash. It comes from counts of byte pairs, one count for two
//    positions. When no hash can be frequent, the segment needs no checks at all.
// 3. The same from counts of every position by 12 bits of its hash, for files where step 2 fails often.
// 4. The exact number, by comparing the hashes.
//
// A match that is out of reach after all is searched for again by SearchWithinLimits.
internal sealed unsafe partial class Zlib9Compressor {
    // The most segments that a window touches, with the parse up to Reach behind the links.
    private const int WindowSegments = (MaxDistance + Reach) / SegmentSize + 2;
    // Classes of byte pairs, followed by the sums of 8 classes each.
    private const int PairClasses = 1024;
    private const int PairStride = PairClasses + PairClasses / 8;
    // Classes of hashes: the high bits of a product with 16 bits, which spreads neighbouring hashes.
    private const int HashClassBits = 12;
    private const int HashClasses = 1 << HashClassBits;
    private const uint ClassMultiplier = 0x9E37;
    // How often the pairs may fail in a segment before the file is counted by hash.
    private const int FreeQuestions = 4;
    // Running totals for this many hashes, every 16 positions, for the last 65536 positions.
    private const int CountedHashes = 32;
    private const int TotalBlocks = 4096;
    private const int LimitTablesSize = 2 * CountedHashes * TotalBlocks + 2 * (HashClasses + PairStride) * (WindowSegments + 1);

    // What all searches of an input together may take, in steps along the links for every byte of it. In a sample of the
    // game's files the average is 0.4, and about ten of all 317,143 take more than this. It is granted at once and not as the
    // parse gets on, because some files take most of it near the start. See ParseLikeZlib for what happens to an input that
    // needs more.
    private const int CreditPerByte = 32;
    private const int FirstCredit = 4096;

    // Counts by class for every segment in the window, and their sums.
    private readonly ushort* _pairCounts;
    private readonly ushort* _pairSum;
    private readonly ushort* _hashCounts;
    private readonly ushort* _hashSum;
    // The counts for the window: those of the first segment while there is no other.
    private ushort* _pairs;
    private readonly ushort* _hashTotals;

    // Where the segments in the window start and end, as offsets in the input.
    private readonly int[] _segmentStarts = new int[WindowSegments];
    private readonly int[] _segmentEnds = new int[WindowSegments];
    private int _segments;
    private int _questions;
    // Whether this input is counted by hash, and from which segment on.
    private bool _isCrowded;
    private int _crowdedFrom;
    // Up to these distances a match needs no check, when zlib looks at 4096 and at 1024 candidates.
    private int _safeDistance;
    private int _safeShortDistance;

    // The hashes with running totals, and the blocks of 16 positions these cover.
    private readonly int[] _countedHashes = new int[CountedHashes];
    private readonly int[] _countedFrom = new int[CountedHashes];
    private readonly int[] _countedTo = new int[CountedHashes];
    private bool _hasTotals = true;

    private long _credit;

    private void ResetLimits() {
        _segments = 0;
        _isCrowded = false;
        _credit = FirstCredit + (long) CreditPerByte * _length;
        if (_hasTotals) {
            _hasTotals = false;
            Array.Fill(_countedHashes, -1);
        }
    }

    /// <summary>
    /// Counts a segment that has just been linked. Pairs of bytes start before <paramref name="pairsEnd"/> and groups of 3
    /// before <paramref name="groupsEnd"/>.
    /// </summary>
    private void CountCandidates(byte* window, int from, int pairsEnd, int groupsEnd) {
        int slot = _segments % WindowSegments;
        _segmentStarts[slot] = from - _start;
        _segmentEnds[slot] = groupsEnd - _start;
        uint most;
        if (_isCrowded) {
            CountByHash(_segments);
            most = Largest(_hashSum, HashClasses);
        } else {
            CountPairs(window, slot, from, pairsEnd);
            most = Largest(_pairs, PairClasses) + Largest(_pairs + PairClasses, PairClasses / 8) + 2;
        }
        _segments++;
        _questions = 0;
        _safeDistance = most <= MaxChain ? MaxDistance - 1 : MaxChain;
        _safeShortDistance = most <= GoodChain ? MaxDistance - 1 : GoodChain;
    }

    private void CountPairs(byte* window, int slot, int from, int to) {
        ushort* counts = _pairCounts + PairStride * slot;
        if (_segments >= WindowSegments) {
            Subtract(_pairSum, counts, PairClasses);
        }
        new Span<ushort>(counts, PairClasses).Clear();
        CountPairs(window, counts, from, to);
        _pairs = counts;
        if (_segments > 0) {
            if (_segments == 1) {
                Unsafe.CopyBlockUnaligned(_pairSum, _pairCounts, 2 * PairClasses);
            }
            Add(_pairSum, counts, PairClasses);
            _pairs = _pairSum;
        }
        SumGroups(_pairs);
    }

    /// <summary>
    /// Counts the byte pairs at even positions by what would be 10 bits of zlib's hash. For an odd position that is the pair
    /// after it, which makes the low 10 bits of its hash. For an even one it is the pair right there, which makes the high 10
    /// bits, though without the low 3 of those. So no hash has more positions than its low 10 bits and its high 7 bits
    /// together, give or take one at both ends. <see cref="IsSuspect"/> looks it up like that.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void CountPairs(byte* window, ushort* counts, int from, int to) {
        nint v = from + 1 & -2;
        ulong* classes = stackalloc ulong[4];
        // The same 32 bytes over and over are counted at once.
        Vector256<ushort> last = Vector256<ushort>.Zero;
        int times = 0;
        while (true) {
            Vector256<ushort> pairs = last;
            bool isMore = v + 32 <= to;
            if (isMore) {
                pairs = Vector256.Load((ushort*) (window + v));
                v += 32;
                if (pairs == last) {
                    times++;
                    continue;
                }
            }
            if (times != 0) {
                Vector256.Store((((last & Vector256.Create((ushort) 31)) << 5) ^ (last >>> 8)).AsUInt64(), classes);
                AddClasses(counts, classes, times);
            }
            if (!isMore) {
                break;
            }
            last = pairs;
            times = 1;
        }
        for (; v < to; v += 2) {
            counts[(window[v] & 31) << 5 ^ window[v + 1]]++;
        }
    }

    /// <summary>Adds the number of times to each of 16 counts.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AddClasses(ushort* counts, ulong* classes, int times) {
        for (int i = 0; i < 4; i++) {
            ulong four = classes[i];
            counts[(ushort) four] += (ushort) times;
            counts[(ushort) (four >> 16)] += (ushort) times;
            counts[(ushort) (four >> 32)] += (ushort) times;
            counts[four >> 48] += (ushort) times;
        }
    }

    /// <summary>Appends the sums of 8 neighbouring classes each.</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void SumGroups(ushort* counts) {
        ushort* sums = counts + PairClasses;
        for (int i = 0; i < PairClasses; i += 64) {
            if (Ssse3.IsSupported) {
                Vector128<short>* v = (Vector128<short>*) (counts + i);
                Vector128<short> low = Ssse3.HorizontalAdd(Ssse3.HorizontalAdd(v[0], v[1]), Ssse3.HorizontalAdd(v[2], v[3]));
                Vector128<short> high = Ssse3.HorizontalAdd(Ssse3.HorizontalAdd(v[4], v[5]), Ssse3.HorizontalAdd(v[6], v[7]));
                Vector128.Store(Ssse3.HorizontalAdd(low, high).AsUInt16(), sums);
                sums += 8;
            } else {
                for (int j = i; j < i + 64; j += 8) {
                    *sums++ = Vector128.Sum(Vector128.Load(counts + j));
                }
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void Add(ushort* to, ushort* from, int size) {
        for (int i = 0; i < size; i += 16) {
            Vector256.Store(Vector256.Load(to + i) + Vector256.Load(from + i), to + i);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void Subtract(ushort* to, ushort* from, int size) {
        for (int i = 0; i < size; i += 16) {
            Vector256.Store(Vector256.Load(to + i) - Vector256.Load(from + i), to + i);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static uint Largest(ushort* counts, int size) {
        Vector256<ushort> most = Vector256<ushort>.Zero;
        for (int i = 0; i < size; i += 16) {
            most = Vector256.Max(most, Vector256.Load(counts + i));
        }
        uint largest = 0;
        for (int i = 0; i < 16; i++) {
            largest = Math.Max(largest, most.GetElement(i));
        }
        return largest;
    }

    /// <summary>zlib's hash of the first 3 bytes.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint ZlibHash(uint bytes) => (bytes << 10 ^ (bytes >> 3 & 0x1FE0) ^ (byte) (bytes >> 16)) & 0x7FFF;

    /// <summary>The same for the last positions of the input, where 4 bytes cannot be read.</summary>
    private static uint ZlibHash(byte* p) => (uint) (p[0] << 10 ^ p[1] << 5 ^ p[2]) & 0x7FFF;

    /// <summary>
    /// Whether so many positions may have the hash of <paramref name="scan"/> that zlib does not get to the match. The very
    /// largest distance has a rule of its own, so it is suspect too.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool IsSuspect(byte* scan, ulong match) {
        uint hash = ZlibHash(Unsafe.ReadUnaligned<uint>(scan));
        uint bound = _isCrowded
            ? _hashSum[(uint) (ushort) (hash * ClassMultiplier) >> 16 - HashClassBits]
            : (uint) _pairs[PairClasses + (hash >> 8)] + _pairs[hash & PairClasses - 1] + 2;
        return bound > ((match & ShortChain) != 0 ? GoodChain : MaxChain) || (ushort) match == MaxDistance;
    }

    /// <summary>Whether zlib gets to the match for position <paramref name="s"/> before it gives up.</summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private bool IsAccepted(nint s, ulong match) {
        if (match == Refused) {
            return false;
        }
        int chain = (match & ShortChain) != 0 ? GoodChain : MaxChain;
        int distance = (ushort) match;
        if (distance <= chain || !IsSuspect(_window + s, match)) {
            return true;
        }
        // Counting one hash exactly is cheaper than counting all of them, unless there are more questions to come.
        if (!_isCrowded && ++_questions > FreeQuestions) {
            _isCrowded = true;
            _crowdedFrom = Math.Max(0, _segments - WindowSegments);
            new Span<ushort>(_hashSum, HashClasses).Clear();
            for (int segment = _crowdedFrom; segment < _segments; segment++) {
                CountByHash(segment);
            }
            if (!IsSuspect(_window + s, match)) {
                return true;
            }
        }
        int offset = (int) s - _start;
        int candidates = CountHash(offset - distance, offset);
        // zlib takes the largest distance only from the first candidate, "<=" there and "<" for the others.
        return candidates <= chain && (distance < MaxDistance || candidates == 1 && !IsAtBufferStart(offset));
    }

    /// <summary>
    /// Whether the candidate at the largest distance from <paramref name="s"/> is at index 0 of zlib's 64 KB buffer, where zlib
    /// takes it for the end of the chain. The buffer moves by 32 KB once 65274 bytes of it are used and less than 262 are left,
    /// so that happens when the input ends in it.
    /// </summary>
    private bool IsAtBufferStart(int s) {
        return s >= 65274 && (s - 65274) % WindowSize == 0 && _length < s - 65274 + 65536;
    }

    /// <summary>Adds a segment to the counts by hash, and takes out the one that has left the window.</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void CountByHash(int segment) {
        int slot = segment % WindowSegments;
        ushort* counts = _hashCounts + slot * HashClasses;
        if (segment - WindowSegments >= _crowdedFrom) {
            Subtract(_hashSum, counts, HashClasses);
        }
        new Span<ushort>(counts, HashClasses).Clear();
        CountByHash(_source, _segmentStarts[slot], _segmentEnds[slot], counts);
        Add(_hashSum, counts, HashClasses);
    }

    /// <summary>
    /// Counts by 12 bits of a product of the hash. The files that need this have long flat parts, so 16 positions with the
    /// same hashes as the 16 before them are counted together with those.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void CountByHash(byte* source, nint from, nint to, ushort* counts) {
        nint v = from;
        if (Avx2.IsSupported) {
            ulong* classes = stackalloc ulong[4];
            Vector256<ushort> last = Vector256<ushort>.Zero;
            int times = 0;
            while (true) {
                Vector256<ushort> current = last;
                bool isMore = v + 32 <= to;
                if (isMore) {
                    current = Avx2.MultiplyLow(ZlibHashes(source + v), Vector256.Create((ushort) ClassMultiplier)) >>> 16 - HashClassBits;
                    v += 16;
                    if (current == last) {
                        times++;
                        continue;
                    }
                }
                if (times != 0) {
                    Vector256.Store(last.AsUInt64(), classes);
                    AddClasses(counts, classes, times);
                }
                if (!isMore) {
                    break;
                }
                last = current;
                times = 1;
            }
        }
        for (; v < to; v++) {
            counts[(uint) (ushort) (ZlibHash(source + v) * ClassMultiplier) >> 16 - HashClassBits]++;
        }
    }

    /// <summary>zlib's hash at 16 positions. Reads 18 bytes.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<ushort> ZlibHashes(byte* p) {
        Vector256<ushort> b0 = Avx2.ConvertToVector256Int16(p).AsUInt16();
        Vector256<ushort> b1 = Avx2.ConvertToVector256Int16(p + 1).AsUInt16();
        Vector256<ushort> b2 = Avx2.ConvertToVector256Int16(p + 2).AsUInt16();
        return (b0 << 10 ^ b1 << 5 ^ b2) & Vector256.Create((ushort) 0x7FFF);
    }

    /// <summary>
    /// How many positions from..to, without the last one, have the hash of <paramref name="to"/>. All are offsets in the
    /// input. It is always the same few hashes that are asked for, so it keeps running totals for them.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private int CountHash(int from, int to) {
        uint hash = ZlibHash(_first + to);
        int slot = (int) (hash * Multiplier >> 27);
        ushort* totals = _hashTotals + slot * TotalBlocks;
        int firstBlock = from >> 4;
        int lastBlock = to >> 4;
        if (_countedHashes[slot] != (int) hash || _countedTo[slot] < firstBlock || _countedFrom[slot] > lastBlock || lastBlock - _countedFrom[slot] >= TotalBlocks - 1) {
            _hasTotals = true;
            _countedHashes[slot] = (int) hash;
            _countedFrom[slot] = lastBlock;
            _countedTo[slot] = lastBlock;
            totals[lastBlock & TotalBlocks - 1] = 0;
        }
        // Only differences between totals matter, so they can grow at both ends.
        int added = 0;
        for (int block = _countedTo[slot]; block < lastBlock; block++, added++) {
            totals[block + 1 & TotalBlocks - 1] = (ushort) (totals[block & TotalBlocks - 1] + BitOperations.PopCount(WhereHashIs(hash, block)));
        }
        for (int block = _countedFrom[slot] - 1; block >= firstBlock; block--, added++) {
            totals[block & TotalBlocks - 1] = (ushort) (totals[block + 1 & TotalBlocks - 1] - BitOperations.PopCount(WhereHashIs(hash, block)));
        }
        _countedTo[slot] = Math.Max(_countedTo[slot], lastBlock);
        _countedFrom[slot] = Math.Min(_countedFrom[slot], firstBlock);
        _credit -= 16 + added;
        int before = totals[firstBlock & TotalBlocks - 1] + BitOperations.PopCount(WhereHashIs(hash, firstBlock) & (1u << (from & 15)) - 1);
        int upTo = totals[lastBlock & TotalBlocks - 1] + BitOperations.PopCount(WhereHashIs(hash, lastBlock) & (1u << (to & 15)) - 1);
        return (ushort) (upTo - before);
    }

    /// <summary>Which of the 16 positions of a block have this hash.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private uint WhereHashIs(uint hash, int block) {
        byte* p = _first + 16 * (nint) block;
        if (Avx2.IsSupported) {
            Vector256<ushort> isEqual = Vector256.Equals(ZlibHashes(p), Vector256.Create((ushort) hash));
            return Vector128.Narrow(isEqual.GetLower(), isEqual.GetUpper()).ExtractMostSignificantBits();
        }
        Vector128<byte> b0 = Vector128.Load(p);
        Vector128<byte> b1 = Vector128.Load(p + 1);
        Vector128<byte> b2 = Vector128.Load(p + 2);
        Vector128<ushort> low = Vector128.WidenLower(b0) << 10 ^ Vector128.WidenLower(b1) << 5 ^ Vector128.WidenLower(b2);
        Vector128<ushort> high = Vector128.WidenUpper(b0) << 10 ^ Vector128.WidenUpper(b1) << 5 ^ Vector128.WidenUpper(b2);
        Vector128<ushort> bits = Vector128.Create((ushort) 0x7FFF);
        Vector128<ushort> wanted = Vector128.Create((ushort) hash);
        return Vector128.Narrow(Vector128.Equals(low & bits, wanted), Vector128.Equals(high & bits, wanted)).ExtractMostSignificantBits();
    }

    /// <summary>
    /// The lazy evaluation that starts at <paramref name="origin"/>, as <see cref="Search"/> does it, but every match on the
    /// way is checked. Returns 0 when the position is a literal after all, and also when the credit is used up.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private ulong SearchWithinLimits(nint origin) {
        ulong match = 0;
        nint length = 2;
        for (nint s = origin; ; s++) {
            byte* scan = _window + s;
            ushort* links = _links + s;
            uint chain = length >= GoodLength ? ShortChain : 0;
            nint cap = (nint) Math.Min(MaxMatch, _end - scan);
            nint low = (nint) Math.Max(_first - scan + 1, -MaxDistance);
            nint best = length;
            nint offset = 0;
            while (best < cap) {
                // The next longer match, along the links that go farthest from the best one so far.
                nint group = Math.Max(best - 3, 0);
                nint e = -(nint) links[group];
                if (group > 0) {
                    uint farthest = Farthest(links + offset, group);
                    if (offset - (ushort) farthest < e) {
                        e = offset - (ushort) farthest;
                        group = (nint) (farthest >> 16);
                    }
                }
                nint found = 0;
                while (e >= low && found <= best) {
                    if (--_credit < 0) {
                        return 0;
                    }
                    if (Unsafe.ReadUnaligned<uint>(scan + e) == Unsafe.ReadUnaligned<uint>(scan)) {
                        found = MatchLength(scan, scan + e);
                    }
                    e -= found > best ? 0 : links[group + e];
                }
                if (found <= best || !IsAccepted(s, chain | (uint) -e)) {
                    break;
                }
                best = found;
                offset = e;
            }
            if (best == 2 && cap >= 3) {
                // Up to 4096 positions back there cannot be more than 4096 candidates.
                for (nint e = -(nint) links[To3]; e >= -TooFar && best == 2; e -= links[To3 + e]) {
                    if (--_credit < 0) {
                        return 0;
                    }
                    if ((Unsafe.ReadUnaligned<uint>(scan + e) ^ Unsafe.ReadUnaligned<uint>(scan)) << 8 == 0) {
                        best = 3;
                        offset = e;
                    }
                }
            }
            if (best == length) {
                return match;
            }
            length = best;
            match = (ulong) (s - origin) << 32 | (ulong) length << 16 | (uint) -offset;
        }
    }

    /// <summary>
    /// deflate_slow as zlib does it, along the chains of its hash, from <paramref name="position"/> to the end of the input.
    ///
    /// Following the links finds the same with far fewer steps in nearly every real file. But an input can be made of accidents of
    /// our hashes, or have one rare group in front of a flat part, so that we follow thousands of links where zlib has a
    /// handful of candidates. An input that has used up its credit ends here. So it costs what it costs zlib, and on top of
    /// that no more than the credit, which is in proportion to its length.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private void ParseLikeZlib(int position) {
        byte* source = _source;
        int length = _length;
        int s = position - _start;
        // From here on literals come from the input itself. Nothing below reads past its end.
        _window = source - _start;
        int inserted = Math.Max(0, s - WindowSize);
        int[] latest = new int[1 << 15];
        int[] previous = new int[WindowSize];
        fixed (int* head = latest, chains = previous) {
            // 0 ends a chain, and so the first byte of the input is never a candidate.
            while (s < length) {
                int best = 2;
                int distance = 0;
                for (int t = s; t < length - 2 && best < Math.Min(MaxMatch, length - t); t++) {
                    for (; inserted <= t; inserted++) {
                        uint hash = ZlibHash(source + inserted);
                        chains[inserted & WindowSize - 1] = head[hash];
                        head[hash] = inserted;
                    }
                    int found = best;
                    int candidate = LongestInChain(source, chains, t, ref found);
                    if (found == best || found == 3 && t - candidate > TooFar) {
                        break;
                    }
                    best = found;
                    distance = t - candidate;
                    s = t;
                }
                if (distance == 0) {
                    s++;
                } else {
                    AddMatchAcrossBlocks(_start + s, best, (uint) distance);
                    s += best;
                }
            }
        }
    }

    /// <summary>longest_match. Returns the candidate and its length in <paramref name="best"/>, when it is longer.</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private int LongestInChain(byte* source, int* chains, int s, ref int best) {
        int cap = Math.Min(MaxMatch, _length - s);
        int length = best;
        int result = 0;
        int left = length >= GoodLength ? GoodChain : MaxChain;
        nint low = Math.Max(0, s - MaxDistance);
        nint candidate = chains[s & WindowSize - 1];
        if (candidate < low || candidate == 0 || candidate == s - MaxDistance && IsAtBufferStart(s)) {
            return 0;
        }
        do {
            // The last 4 bytes that a longer match must have, or 3 while there is none. A candidate is at 1 or later.
            byte* tail = source + length - 3;
            uint wanted = Unsafe.ReadUnaligned<uint>(tail + s);
            uint care = length == 2 ? 0xFFFFFF00 : 0xFFFFFFFF;
            while (((Unsafe.ReadUnaligned<uint>(tail + candidate) ^ wanted) & care) != 0) {
                candidate = chains[candidate & WindowSize - 1];
                if (candidate <= low || --left == 0) {
                    best = length;
                    return result;
                }
            }
            int found = 0;
            while (found + 8 <= cap && Unsafe.ReadUnaligned<ulong>(source + candidate + found) == Unsafe.ReadUnaligned<ulong>(source + s + found)) {
                found += 8;
            }
            while (found < cap && source[candidate + found] == source[s + found]) {
                found++;
            }
            if (found > length) {
                length = found;
                result = (int) candidate;
            }
            candidate = chains[candidate & WindowSize - 1];
        } while (length < cap && candidate > low && --left != 0);
        best = length;
        return result;
    }
}
