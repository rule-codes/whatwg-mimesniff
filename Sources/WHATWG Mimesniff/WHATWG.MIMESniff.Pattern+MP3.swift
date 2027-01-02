import Byte

extension WHATWG.MIMESniff.Pattern {
    // SOURCE: MIME Sniffing Standard, "matches the signature for MP3 without ID3". Where the standard's
    // steps contradict the frames of ISO/IEC 11172-3 and 13818-3, this reads them as those frames are:
    // both sync bytes are required, MPEG-1 takes the higher rates and 144 for its frame size.
    static func isMP3(_ sequence: [Byte]) -> Bool {
        guard let size = frameSize(in: sequence, at: 0) else { return false }
        guard size >= 4, size <= sequence.count else { return false }
        return frameSize(in: sequence, at: size) != nil
    }

    private static let rates = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320]

    private static let lowRates = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160]

    private static let samples = [44_100, 48_000, 32_000]

    // SOURCE: MIME Sniffing Standard, "match an mp3 header", "parse an mp3 frame" and its frame size
    private static func frameSize(in sequence: [Byte], at offset: Swift.Int) -> Swift.Int? {
        guard sequence.count - offset >= 4 else { return nil }
        let sync = sequence[offset].bitPattern
        let second = sequence[offset + 1].bitPattern
        let third = sequence[offset + 2].bitPattern
        let rate = Swift.Int(third >> 4)
        let sample = Swift.Int(third >> 2 & 0x03)
        guard sync == 0xFF, second & 0xE0 == 0xE0, second >> 1 & 0x03 == 1, rate != 15, sample != 3 else {
            return nil
        }
        let version = second >> 3 & 0x03
        let isFirstVersion = version == 3
        let frequency = samples[sample] / (version == 2 ? 2 : version == 0 ? 4 : 1)
        let kilobits = isFirstVersion ? rates[rate] : lowRates[rate]
        return kilobits * 1000 * (isFirstVersion ? 144 : 72) / frequency + Swift.Int(third >> 1 & 0x01)
    }
}
