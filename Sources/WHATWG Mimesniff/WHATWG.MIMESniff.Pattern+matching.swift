public import Byte

extension WHATWG.MIMESniff.Pattern {
    public init(bytes: [Byte], mask: [Byte], ignoring ignored: Swift.Set<Byte> = []) throws(Error) {
        guard bytes.count == mask.count else { throw .unequalLengths }
        self.init(bytes: bytes, mask: mask, ignored: ignored, isTagTerminated: false)
    }

    // SOURCE: MIME Sniffing Standard, "pattern matching algorithm"
    public func matches(_ input: some Swift.Collection<Byte>) -> Bool {
        var rest = input.drop { ignored.contains($0) }
        for (expected, mask) in zip(bytes, mask) {
            guard let byte = rest.first, byte.bitPattern & mask.bitPattern == expected.bitPattern else { return false }
            rest = rest.dropFirst()
        }
        guard isTagTerminated else { return true }
        // SOURCE: MIME Sniffing Standard, "tag-terminating byte"
        guard let byte = rest.first else { return false }
        return byte.bitPattern == 0x20 || byte.bitPattern == 0x3E
    }
}
