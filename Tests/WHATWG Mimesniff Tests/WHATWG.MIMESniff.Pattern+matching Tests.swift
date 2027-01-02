import Byte
import Testing
import WHATWG_Mimesniff

@Suite
struct `WHATWG.MIMESniff.Pattern+matching Tests` {
    @Test
    func `masks each byte and skips the ignored leading ones`() throws {
        let pattern = try WHATWG.MIMESniff.Pattern(
            bytes: [Byte](utf8: "<A"),
            mask: [Byte](bitPatterns: [0xFF, 0xDF]),
            ignoring: [Byte(bitPattern: 0x20)]
        )
        #expect(pattern.matches([Byte](utf8: "  <a")))
        #expect(pattern.matches([Byte](utf8: "<A")))
        #expect(!pattern.matches([Byte](utf8: "x<A")))
        #expect(!pattern.matches([Byte](utf8: " <")))
        #expect(!pattern.matches([Byte](utf8: "  ")))
    }

    @Test
    func `refuses a mask of another length`() {
        #expect(throws: WHATWG.MIMESniff.Pattern.Error.unequalLengths) {
            try WHATWG.MIMESniff.Pattern(bytes: [Byte](utf8: "ab"), mask: [Byte](utf8: "a"))
        }
    }
}
