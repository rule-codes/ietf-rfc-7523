public import Byte
public import IETF_RFC
public import IETF_RFC_7519
internal import IETF_RFC_7521

extension IETF.RFC.`7523` {

    @frozen public struct Assertion: Hashable {

        public let token: IETF.RFC.`7519`.JWT

        public let algorithm: String

        public let claims: Claims
    }
}

extension IETF.RFC.`7523`.Assertion {

    public init(_ token: IETF.RFC.`7519`.JWT) throws(IETF.RFC.`7523`.Error) {
        guard !token.signature.isEmpty else { throw .unsigned }
        let header = try IETF.RFC.`7523`.JSON.object(token.header, part: "header")
        guard let algorithm = header["alg"]?.string else { throw .invalidAlgorithm("") }
        try IETF.RFC.`7523`.Assertion.Unsigned.check(algorithm)
        let claims = try IETF.RFC.`7523`.Claims(
            json: IETF.RFC.`7523`.JSON.object(token.payload, part: "payload")
        )
        self.init(token: token, algorithm: algorithm, claims: claims)
    }

    public init(_ text: String) throws(IETF.RFC.`7523`.Error) {
        let token: IETF.RFC.`7519`.JWT
        do throws(IETF.RFC.`7519`.JWT.Error) {
            token = try IETF.RFC.`7519`.JWT(text)
        } catch {
            throw .invalidToken(error)
        }
        try self.init(token)
    }

    public var signingInput: [Byte] { token.signingInput }

    public var signature: [Byte] { token.signature }

    public var text: String { String(decoding: token.serialized.lazy.map(\.bitPattern), as: UTF8.self) }

    func framework() throws(IETF.RFC.`6749`.Error) -> IETF.RFC.`7521`.Assertion {
        try IETF.RFC.`7521`.Assertion(text)
    }

    init(
        _ assertion: IETF.RFC.`7521`.Assertion,
        parameter: String
    ) throws(IETF.RFC.`6749`.Error) {
        do throws(IETF.RFC.`7523`.Error) {
            try self.init(assertion.rawValue)
        } catch {
            throw .invalidParameter(parameter, reason: "\(error)")
        }
    }
}

extension IETF.RFC.`7523`.Assertion: CustomStringConvertible {
    public var description: String { text }
}
