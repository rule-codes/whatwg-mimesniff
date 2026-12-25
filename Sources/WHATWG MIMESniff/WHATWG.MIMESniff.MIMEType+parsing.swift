public import Byte
import IETF_RFC_9110

extension WHATWG.MIMESniff.MIMEType {
    // SOURCE: MIME Sniffing Standard, "parse a MIME type"
    public init(_ input: some Swift.StringProtocol) throws(Error) {
        var rest = Self.trimmed(ArraySlice(input.utf8))
        let slash = rest.firstIndex(of: UInt8(ascii: "/"))
        guard let type = Self.token(rest[..<(slash ?? rest.endIndex)]) else { throw .invalidType }
        guard let slash else { throw .missingSlash }
        rest = rest[rest.index(after: slash)...]
        let essenceEnd = rest.firstIndex(of: UInt8(ascii: ";")) ?? rest.endIndex
        guard let subtype = Self.token(Self.trimmedEnd(rest[..<essenceEnd])) else { throw .invalidSubtype }
        self.init(type: type, subtype: subtype, parameters: Self.parameters(in: rest[essenceEnd...]))
    }

    // SOURCE: MIME Sniffing Standard, "parse a MIME type from bytes"
    public init(isomorphic bytes: some Swift.Collection<Byte>) throws(Error) {
        var units: [UInt8] = []
        for byte in bytes.lazy.map(\.underlying) {
            if byte < 0x80 {
                units.append(byte)
            } else {
                units.append(0xC0 | byte >> 6)
                units.append(0x80 | byte & 0x3F)
            }
        }
        try self.init(Swift.String(decoding: units, as: UTF8.self))
    }

    private static func parameters(in input: ArraySlice<UInt8>) -> [Parameter] {
        var parameters: [Parameter] = []
        var rest = input
        while !rest.isEmpty {
            rest = rest.dropFirst().drop(while: isWhitespace)
            let name = rest.prefix { $0 != UInt8(ascii: ";") && $0 != UInt8(ascii: "=") }
            rest = rest[name.endIndex...]
            if rest.first == UInt8(ascii: ";") { continue }
            rest = rest.dropFirst()
            if rest.isEmpty { break }
            let value: Swift.String
            if rest.first == UInt8(ascii: "\"") {
                value = quotedString(&rest)
                rest = rest.drop { $0 != UInt8(ascii: ";") }
            } else {
                let unquoted = rest.prefix { $0 != UInt8(ascii: ";") }
                rest = rest[unquoted.endIndex...]
                value = string(trimmedEnd(unquoted))
                if value.isEmpty { continue }
            }
            guard let name = token(name) else { continue }
            do throws(Parameter.Error) {
                parameters.append(try Parameter(name: name, value: value))
            } catch {
                continue
            }
        }
        return parameters
    }

    // SOURCE: Fetch Standard, "collect an HTTP quoted string", with extract-value
    private static func quotedString(_ rest: inout ArraySlice<UInt8>) -> Swift.String {
        var value: [UInt8] = []
        rest = rest.dropFirst()
        while let unit = rest.popFirst(), unit != UInt8(ascii: "\"") {
            if unit == UInt8(ascii: "\\") {
                value.append(rest.popFirst() ?? UInt8(ascii: "\\"))
            } else {
                value.append(unit)
            }
        }
        return string(value[...])
    }

    private static func token(_ units: ArraySlice<UInt8>) -> IETF.RFC.`9110`.Token? {
        do throws(IETF.RFC.`9110`.Token.Error) {
            return try IETF.RFC.`9110`.Token(string(units))
        } catch {
            return nil
        }
    }

    private static func string(_ units: ArraySlice<UInt8>) -> Swift.String {
        Swift.String(decoding: units, as: UTF8.self)
    }

    // SOURCE: Fetch Standard, "HTTP whitespace"
    private static func isWhitespace(_ unit: UInt8) -> Bool {
        unit == 0x09 || unit == 0x0A || unit == 0x0D || unit == 0x20
    }

    private static func trimmedEnd(_ units: ArraySlice<UInt8>) -> ArraySlice<UInt8> {
        var rest = units
        while let last = rest.last, isWhitespace(last) { rest = rest.dropLast() }
        return rest
    }

    private static func trimmed(_ units: ArraySlice<UInt8>) -> ArraySlice<UInt8> {
        trimmedEnd(units.drop(while: isWhitespace))
    }
}
