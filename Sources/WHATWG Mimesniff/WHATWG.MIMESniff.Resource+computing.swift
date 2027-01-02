public import Byte

extension WHATWG.MIMESniff.Resource {
    // SOURCE: MIME Sniffing Standard, "read the resource header"
    private static let headerLength = 1445

    public static func hasWholeHeader(_ buffer: some Swift.Collection<Byte>) -> Bool {
        buffer.count >= headerLength
    }

    static func header(of resource: some Swift.Sequence<Byte>) -> [Byte] {
        Swift.Array(resource.prefix(headerLength))
    }

    // SOURCE: MIME Sniffing Standard, "MIME type sniffing algorithm"
    public func computedType(
        of resource: some Swift.Sequence<Byte>,
        isSupported: (WHATWG.MIMESniff.MIMEType) -> Bool
    ) -> WHATWG.MIMESniff.MIMEType {
        if let supplied, supplied.isXML || supplied.isHTML { return supplied }
        let header = Self.header(of: resource)
        guard let supplied, !["unknown/unknown", "application/unknown", "*/*"].contains(supplied.essence) else {
            return Self.identified(header, isSniffingScriptable: sniffing == .allowed)
        }
        if sniffing == .refused { return supplied }
        if hasApacheBug { return Self.textOrBinary(header) }
        let family: WHATWG.MIMESniff.Pattern.Family? =
            supplied.isImage ? .image : supplied.isAudioOrVideo ? .audioOrVideo : nil
        guard let family, isSupported(supplied) else { return supplied }
        return WHATWG.MIMESniff.Pattern.match(family, in: header) ?? supplied
    }

    // SOURCE: MIME Sniffing Standard, "context-specific sniffing"; nil where it names no type
    public func computedType(
        of resource: some Swift.Sequence<Byte>,
        in context: WHATWG.MIMESniff.Context
    ) -> WHATWG.MIMESniff.MIMEType? {
        let family: WHATWG.MIMESniff.Pattern.Family
        switch context {
        case .image: family = .image
        case .audioOrVideo: family = .audioOrVideo
        case .font: family = .font
        case .plugin: return supplied ?? .known("application", "octet-stream")
        case .style, .script: return supplied
        case .textTrack: return .known("text", "vtt")
        case .cacheManifest: return .known("text", "cache-manifest")
        }
        if let supplied, supplied.isXML { return supplied }
        return WHATWG.MIMESniff.Pattern.match(family, in: Self.header(of: resource)) ?? supplied
    }
}
