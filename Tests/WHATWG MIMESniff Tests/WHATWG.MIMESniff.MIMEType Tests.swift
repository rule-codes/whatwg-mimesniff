import Byte
import IETF_RFC_9110
import Testing
import WHATWG_MIMESniff

@Suite
struct `WHATWG.MIMESniff.MIMEType Tests` {
    @Test
    func `lowercases names and keeps the first of two parameters of a name`() throws {
        let value = WHATWG.MIMESniff.MIMEType(
            type: try .init("Text"),
            subtype: try .init("HTML"),
            parameters: [
                try .init(name: try .init("Charset"), value: "UTF-8"),
                try .init(name: try .init("charset"), value: "gbk"),
            ]
        )
        #expect(value.essence == "text/html")
        #expect(value.description == "text/html;charset=UTF-8")
    }

    @Test(arguments: [
        ("", WHATWG.MIMESniff.MIMEType.Error.invalidType),
        ("text", .missingSlash),
        ("te xt/plain", .invalidType),
        ("text/", .invalidSubtype),
        ("text/pl ain", .invalidSubtype),
    ])
    func `names why an input is no MIME type`(input: String, error: WHATWG.MIMESniff.MIMEType.Error) {
        #expect(throws: error) { try WHATWG.MIMESniff.MIMEType(input) }
    }

    @Test
    func `refuses a parameter value outside the quoted-string code points`() throws {
        let name = try IETF.RFC.`9110`.Token("title")
        #expect(throws: WHATWG.MIMESniff.MIMEType.Parameter.Error.invalidValue) {
            try WHATWG.MIMESniff.MIMEType.Parameter(name: name, value: "a\nb")
        }
    }

    @Test
    func `reads and writes bytes one code point each`() throws {
        let bytes = [Byte](utf8: "text/plain;a=\"") + [Byte(bitPattern: 0xE9), Byte(bitPattern: 0x22)]
        let value = try WHATWG.MIMESniff.MIMEType(isomorphic: bytes)
        #expect(value.parameters.map(\.value) == ["\u{E9}"])
        #expect(value.isomorphicBytes == bytes)
    }
}
