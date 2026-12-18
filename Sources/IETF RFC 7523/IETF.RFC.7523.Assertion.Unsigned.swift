public import Byte
public import IETF_RFC
public import IETF_RFC_7519
internal import IETF_RFC_8259

extension IETF.RFC.`7523`.Assertion {

    @frozen public struct Unsigned: Hashable, Sendable {

        public let algorithm: String

        public let key: String?

        public let claims: IETF.RFC.`7523`.Claims

        let token: IETF.RFC.`7519`.JWT

        public init(
            algorithm: String,
            key: String? = nil,
            claims: IETF.RFC.`7523`.Claims
        ) throws(IETF.RFC.`7523`.Error) {
            try Self.check(algorithm)
            var header: [(key: String, value: IETF.RFC.`8259`.Value)] = [(key: "alg", value: .string(algorithm))]
            if let key { header.append((key: "kid", value: .string(key))) }
            self.algorithm = algorithm
            self.key = key
            self.claims = claims
            self.token = try Self.token(
                header: IETF.RFC.`7523`.JSON.bytes(.init(header)),
                payload: IETF.RFC.`7523`.JSON.bytes(claims.json),
                signature: []
            )
        }
    }
}

extension IETF.RFC.`7523`.Assertion.Unsigned {

    public var signingInput: [Byte] { token.signingInput }

    public func signed(_ signature: [Byte]) throws(IETF.RFC.`7523`.Error) -> IETF.RFC.`7523`.Assertion {
        guard !signature.isEmpty else { throw .unsigned }
        let signed = try Self.token(header: token.header, payload: token.payload, signature: signature)
        return .init(token: signed, algorithm: algorithm, claims: claims)
    }

    static func check(_ algorithm: String) throws(IETF.RFC.`7523`.Error) {
        guard !algorithm.isEmpty, algorithm != "none" else { throw .invalidAlgorithm(algorithm) }
    }

    static func token(
        header: [Byte],
        payload: [Byte],
        signature: [Byte]
    ) throws(IETF.RFC.`7523`.Error) -> IETF.RFC.`7519`.JWT {
        do throws(IETF.RFC.`7519`.JWT.Error) {
            return try IETF.RFC.`7519`.JWT(header: header, payload: payload, signature: signature)
        } catch {
            throw .invalidToken(error)
        }
    }
}
