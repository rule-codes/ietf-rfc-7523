public import Byte
public import IETF_RFC
public import IETF_RFC_7515
public import IETF_RFC_7519

extension IETF.RFC.`7523`.Assertion {

    @frozen public struct Unsigned: Hashable {

        public let claims: IETF.RFC.`7519`.JWT.Claims

        let token: IETF.RFC.`7519`.JWT

        public init(
            header: IETF.RFC.`7515`.Header,
            claims: IETF.RFC.`7519`.JWT.Claims
        ) throws(IETF.RFC.`7523`.Error) {
            try IETF.RFC.`7523`.Assertion.check(header)
            try IETF.RFC.`7523`.Assertion.check(claims)
            self.claims = claims
            self.token = try IETF.RFC.`7523`.Assertion.token { () throws(IETF.RFC.`7519`.JWT.Error) in
                try .init(.init(header: header, payload: claims.bytes))
            }
        }
    }
}

extension IETF.RFC.`7523`.Assertion.Unsigned {

    public var header: IETF.RFC.`7515`.Header { token.header }

    public var signingInput: [Byte] { token.signingInput }

    public func signed(_ signature: [Byte]) throws(IETF.RFC.`7523`.Error) -> IETF.RFC.`7523`.Assertion {
        guard !signature.isEmpty else { throw .unsigned }
        let signed = try IETF.RFC.`7523`.Assertion.token { () throws(IETF.RFC.`7519`.JWT.Error) in
            try .init(token.jws.signed(signature))
        }
        return .init(token: signed, claims: claims)
    }
}
