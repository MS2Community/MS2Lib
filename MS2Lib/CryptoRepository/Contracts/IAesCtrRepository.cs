namespace MS2Lib;

/// <summary>
///     A repository whose payloads are optionally zlib, then AES-CTR, then base64, all through <see cref="CryptoHelper" />.
///     Knowing that lets <see cref="ArchiveWriter" /> run the steps on its own buffers instead of on streams.
/// </summary>
internal interface IAesCtrRepository {
    IMultiArray Key { get; }
    IMultiArray IV { get; }
}
