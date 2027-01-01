public import IETF_RFC
public import IETF_RFC_6749
public import IETF_RFC_7521

extension IETF.RFC.`7523` {

    public enum Client {}
}

extension IETF.RFC.`7523`.Client {

    public static let type = IETF.RFC.`3986`.URI(
        unchecked: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    )

    public static func authentication(
        jwt: IETF.RFC.`7523`.Assertion
    ) throws(IETF.RFC.`6749`.Error) -> IETF.RFC.`7521`.Client.Authentication {
        try check(jwt)
        return try .init(type: type, assertion: jwt.framework())
    }

    public static func jwt(
        in authentication: IETF.RFC.`7521`.Client.Authentication
    ) throws(IETF.RFC.`6749`.Error) -> IETF.RFC.`7523`.Assertion? {
        guard authentication.type.value == type.value else { return nil }
        let jwt = try IETF.RFC.`7523`.Assertion(authentication.assertion, parameter: "client_assertion")
        try check(jwt)
        return jwt
    }

    private static func check(_ jwt: IETF.RFC.`7523`.Assertion) throws(IETF.RFC.`6749`.Error) {
        guard jwt.claims.audience?.count == 1 else {
            let error = IETF.RFC.`7523`.Error.claims(.invalid("aud", reason: "names more than one audience"))
            throw .invalidParameter("client_assertion", reason: "\(error)")
        }
    }
}
