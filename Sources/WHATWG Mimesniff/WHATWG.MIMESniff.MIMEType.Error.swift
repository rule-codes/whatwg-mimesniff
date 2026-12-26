extension WHATWG.MIMESniff.MIMEType {
    // UNFROZEN: a new way to fail joins as the package grows.
    public enum Error: Swift.Error, Equatable {
        case invalidType
        case missingSlash
        case invalidSubtype
    }
}
