import Byte
import IETF_RFC
import IETF_RFC_8259

extension IETF.RFC.`7523` {

    enum JSON {}
}

extension IETF.RFC.`7523`.JSON {

    static func object(
        _ bytes: [Byte],
        part: String
    ) throws(IETF.RFC.`7523`.Error) -> IETF.RFC.`8259`.Object {
        let value: IETF.RFC.`8259`.Value
        do throws(IETF.RFC.`8259`.Error) {
            value = try IETF.RFC.`8259`.Decode.parse(bytes)
        } catch {
            throw .notAnObject(part)
        }
        guard let object = value.object else { throw .notAnObject(part) }
        return object
    }

    static func bytes(_ object: IETF.RFC.`8259`.Object) -> [Byte] {
        IETF.RFC.`8259`.Encode.encode(.object(object)).map(Byte.init(bitPattern:))
    }

    static func string(
        _ object: IETF.RFC.`8259`.Object,
        _ name: String
    ) throws(IETF.RFC.`7523`.Error) -> String? {
        guard let value = object[name] else { return nil }
        guard let string = value.string else { throw .invalidClaim(name, reason: "is not a string") }
        guard !string.isEmpty else { throw .invalidClaim(name, reason: "is empty") }
        return string
    }

    static func seconds(
        _ object: IETF.RFC.`8259`.Object,
        _ name: String
    ) throws(IETF.RFC.`7523`.Error) -> Int64? {
        guard let value = object[name] else { return nil }
        guard let number = value.number else { throw .invalidClaim(name, reason: "is not a number") }
        guard let seconds = number.int64 else {
            throw .invalidClaim(name, reason: "is not a whole number of seconds")
        }
        return seconds
    }
}
