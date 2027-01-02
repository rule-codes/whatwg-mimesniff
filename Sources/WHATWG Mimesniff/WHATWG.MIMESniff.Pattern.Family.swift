extension WHATWG.MIMESniff.Pattern {
    // UNFROZEN: the standard can gain a table of patterns.
    public enum Family: Hashable, Sendable, CaseIterable {
        case image
        case audioOrVideo
        case font
        case archive
    }
}
