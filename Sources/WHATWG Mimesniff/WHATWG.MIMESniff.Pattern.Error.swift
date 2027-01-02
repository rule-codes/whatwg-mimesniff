extension WHATWG.MIMESniff.Pattern {
    // UNFROZEN: a new way to fail joins as the package grows.
    public enum Error: Swift.Error, Equatable {
        case unequalLengths
    }
}
