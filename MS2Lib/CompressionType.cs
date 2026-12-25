using System;

namespace MS2Lib;

public enum CompressionType : long {
    None = 0u,
    Zlib = 3992977417u,
    Png = 3992977408u,
    Usm = 4278190080u,
}

internal static class CompressionTypeExtensions {
    public static bool IsZlib(this CompressionType compressionType) {
        return compressionType switch {
            CompressionType.None => false,
            CompressionType.Usm => false,
            CompressionType.Png => false,
            CompressionType.Zlib => true,
            _ => throw new Exception($"Unrecognised compression type [{compressionType}]."),
        };
    }
}
