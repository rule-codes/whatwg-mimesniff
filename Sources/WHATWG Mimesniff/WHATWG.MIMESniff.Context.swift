extension WHATWG.MIMESniff {
    // UNFROZEN: the standard can gain a context. A browsing context takes the sniffing algorithm itself.
    public enum Context: Hashable, Sendable, CaseIterable {
        case image
        case audioOrVideo
        case plugin
        case style
        case script
        case font
        case textTrack
        case cacheManifest
    }
}
