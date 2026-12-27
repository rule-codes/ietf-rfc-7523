public import Byte
public import IETF_RFC
public import IETF_RFC_7515
public import IETF_RFC_7519
internal import IETF_RFC_7521

extension IETF.RFC.`7523` {

    @frozen public struct Assertion: Hashable {

        public let token: IETF.RFC.`7519`.JWT

        public let claims: IETF.RFC.`7519`.JWT.Claims
    }
}

extension IETF.RFC.`7523`.Assertion {

    public init(_ token: IETF.RFC.`7519`.JWT) throws(IETF.RFC.`7523`.Error) {
        guard !token.signature.isEmpty else { throw .unsigned }
        try Self.check(token.header)
        let claims: IETF.RFC.`7519`.JWT.Claims
        do throws(IETF.RFC.`7519`.JWT.Claims.Error) {
            claims = try IETF.RFC.`7519`.JWT.Claims(token.payload)
        } catch {
            throw .claims(error)
        }
        try Self.check(claims)
        self.init(token: token, claims: claims)
    }

    public init(_ text: String) throws(IETF.RFC.`7523`.Error) {
        try self.init(Self.token { () throws(IETF.RFC.`7519`.JWT.Error) in try .init(text) })
    }

    static func token(
        _ read: () throws(IETF.RFC.`7519`.JWT.Error) -> IETF.RFC.`7519`.JWT
    ) throws(IETF.RFC.`7523`.Error) -> IETF.RFC.`7519`.JWT {
        do throws(IETF.RFC.`7519`.JWT.Error) {
            return try read()
        } catch {
            throw .invalidToken(error)
        }
    }

    public var header: IETF.RFC.`7515`.Header { token.header }

    public var signingInput: [Byte] { token.signingInput }

    public var signature: [Byte] { token.signature }

    public var text: String { token.jws.description }

    static func check(_ header: IETF.RFC.`7515`.Header) throws(IETF.RFC.`7523`.Error) {
        guard header.algorithm != "none" else { throw .invalidAlgorithm(header.algorithm) }
    }

    static func check(_ claims: IETF.RFC.`7519`.JWT.Claims) throws(IETF.RFC.`7523`.Error) {
        try require(claims.issuer, "iss")
        try require(claims.subject, "sub")
        guard let audience = claims.audience else { throw .claims(.missing("aud")) }
        guard !audience.isEmpty else { throw .claims(.invalid("aud", reason: "names no audience")) }
        guard !audience.contains(where: \.isEmpty) else {
            throw .claims(.invalid("aud", reason: "names an empty audience"))
        }
        guard claims.expiration != nil else { throw .claims(.missing("exp")) }
        if claims.identifier?.isEmpty == true { throw .claims(.invalid("jti", reason: "is empty")) }
    }

    private static func require(_ value: String?, _ name: String) throws(IETF.RFC.`7523`.Error) {
        guard let value else { throw .claims(.missing(name)) }
        guard !value.isEmpty else { throw .claims(.invalid(name, reason: "is empty")) }
    }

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
