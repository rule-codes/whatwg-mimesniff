public import Byte
import IETF_RFC_9110

extension WHATWG.MIMESniff.MIMEType: CustomStringConvertible {
    // SOURCE: MIME Sniffing Standard, "serialize a MIME type"
    public var description: Swift.String {
        var serialization = essence
        for parameter in parameters {
            serialization += ";\(parameter.name)="
            let value = parameter.value
            if !value.isEmpty, value.utf8.allSatisfy(IETF.RFC.`9110`.Token.isTchar) {
                serialization += value
                continue
            }
            var quoted: [UInt8] = [UInt8(ascii: "\"")]
            for byte in value.utf8 {
                if byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "\\") { quoted.append(UInt8(ascii: "\\")) }
                quoted.append(byte)
            }
            quoted.append(UInt8(ascii: "\""))
            serialization += Swift.String(decoding: quoted, as: UTF8.self)
        }
        return serialization
    }

    // SOURCE: MIME Sniffing Standard, "serialize a MIME type to bytes"
    public var isomorphicBytes: [Byte] {
        var bytes: [Byte] = []
        var lead: UInt8?
        for unit in description.utf8 {
            if let first = lead {
                bytes.append(Byte(bitPattern: (first & 0x03) << 6 | (unit & 0x3F)))
                lead = nil
            } else if unit < 0x80 {
                bytes.append(Byte(bitPattern: unit))
            } else {
                lead = unit
            }
        }
        return bytes
    }
}
