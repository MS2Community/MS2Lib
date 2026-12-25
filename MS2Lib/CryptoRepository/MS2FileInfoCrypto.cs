using System;
using System.IO;
using System.Threading.Tasks;

namespace MS2Lib;

public sealed class MS2FileInfoCrypto : IMS2FileInfoCrypto {
    private const char PropertySeparator = ',';

    public async Task<IMS2FileInfo> ReadAsync(TextReader textReader) {
        string line = await textReader.ReadLineAsync().ConfigureAwait(false);
        string[] properties = line.Split(PropertySeparator, StringSplitOptions.RemoveEmptyEntries);
        string id = properties[0];
        string path = GetPathFromProperties(properties);
        IMS2FileInfo fileInfo = new MS2FileInfo(id, path);

        return fileInfo;
    }

    public Task WriteAsync(TextWriter textWriter, IMS2FileInfo fileInfo) {
        textWriter.Write(fileInfo.Id);
        textWriter.Write(PropertySeparator);
        if (!string.IsNullOrWhiteSpace(fileInfo.RootFolderId)) {
            textWriter.Write(fileInfo.RootFolderId);
            textWriter.Write(PropertySeparator);
        }
        textWriter.WriteLine(fileInfo.Path);

        return Task.CompletedTask;
    }

    private static string GetPathFromProperties(string[] properties) {
        if (properties.Length == 3) {
            return properties[2];
        }
        if (properties.Length == 2) {
            return properties[1];
        }
        throw new ArgumentException(nameof(properties), $"Unrecognised number of properties [{properties.Length}].");
    }
}
